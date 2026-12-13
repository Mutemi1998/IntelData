from django.db import transaction
from django.shortcuts import render
from django.contrib.auth import login, logout
from django.contrib.auth.decorators import login_required
from django.shortcuts import redirect, render
from accounts.models import TenantUser
from customers.models import Domain, Tenant
from django.utils.text import slugify
from .forms import LoginForm, RegisterForm


def login_view(request):
    if request.user.is_authenticated:
        return redirect("dashboard")
    if request.method == "POST":
        form = LoginForm(request.POST)
        if form.is_valid():
            user = form.get_user()
            login(request, user)
            return redirect("dashboard")
    else:
        form = LoginForm()

    return render(
        request,
        "accounts/login.html",
        {
            "form": form
        }
    )

@transaction.atomic
def register_view(request):
    if request.user.is_authenticated:
        return redirect("dashboard")
    if request.method == "POST":
        form = RegisterForm(request.POST)
        if form.is_valid():
            user = form.save()
            organization_name = form.cleaned_data[
                "organization_name"
            ]

            schema_name = generate_unique_schema_name(
                organization_name
            )

            # Create the tenant as a logical row in the public schema.
            # Row-level tenancy means no per-tenant Postgres schema or
            # subdomain is created — the whole platform runs on one host.
            tenant = Tenant(
                schema_name=schema_name,
                name=organization_name,
            )
            tenant.save()

            # Make registering user tenant admin
            TenantUser.objects.create(
                tenant=tenant,
                user=user,
                role="tenant_admin"
            )
            # No subscription yet: a platform admin must approve the
            # organisation first, which starts its trial.
            from .approval import notify_platform_admins_of_signup
            transaction.on_commit(lambda: notify_platform_admins_of_signup(tenant, user))

            login(request, user)

            return redirect("pending_approval")

    else:
        form = RegisterForm()

    return render(
        request,
        "accounts/register.html",
        {"form": form}
    )



@login_required
def logout_view(request):

    logout(request)

    return redirect("login")



def generate_unique_schema_name(name):

    base = slugify(name).replace("-", "_")

    schema_name = base

    counter = 1

    while Tenant.objects.filter(
        schema_name=schema_name
    ).exists():

        counter += 1

        schema_name = f"{base}_{counter}"

    return schema_name


# ─────────────────────────────────────────────────────────────────────────────
# Approval workflow
# ─────────────────────────────────────────────────────────────────────────────

@login_required
def pending_approval_view(request):
    """Waiting page for users whose organisation isn't approved yet."""
    from .membership import get_membership, is_platform_admin
    m = get_membership(request)
    if is_platform_admin(request.user) or not m or m.tenant.is_approved:
        return redirect("dashboard")
    return render(request, "accounts/pending_approval.html", {"tenant": m.tenant})


@login_required
def platform_accounts_view(request):
    """Platform admin console: every organisation and user, with approvals."""
    from django.contrib import messages
    from django.core.exceptions import PermissionDenied
    from django.db.models import Count, Prefetch
    from soc.models import AuditLog
    from .approval import approve_tenant, reject_tenant
    from .membership import ACTING_TENANT_SESSION_KEY, get_membership, is_platform_admin
    from .models import User

    if not is_platform_admin(request.user):
        raise PermissionDenied

    if request.method == "POST":
        action = request.POST.get("action")
        tenant = Tenant.objects.exclude(schema_name="public").filter(
            pk=request.POST.get("tenant_id")).first()
        msg, level = "Unknown action.", "error"

        if action in ("approve", "reject") and tenant:
            if action == "approve":
                approve_tenant(tenant, request.user)
                msg, level = f"Approved {tenant.name}. Their trial has started.", "success"
            else:
                reject_tenant(tenant, request.user)
                msg, level = f"Rejected {tenant.name}. Its users can no longer use the platform.", "success"
            AuditLog.objects.create(tenant=tenant, user=request.user, action="settings_change",
                                    detail=msg, ip_address=request.META.get("REMOTE_ADDR"))
        elif action == "act_as" and tenant:
            request.session[ACTING_TENANT_SESSION_KEY] = tenant.pk
            messages.success(request, f"You are now working in {tenant.name}.")
            return redirect("dashboard")
        elif action == "toggle_active":
            target = User.objects.filter(pk=request.POST.get("user_id")).first()
            if target and target.pk != request.user.pk:
                target.is_active = not target.is_active
                target.save(update_fields=["is_active"])
                state = "enabled" if target.is_active else "disabled"
                msg, level = f"Account {target.username} {state}.", "success"
            elif target:
                msg = "You can't disable your own account."

        getattr(messages, level)(request, msg)
        return redirect("platform_accounts")

    status_order = {"pending": 0, "rejected": 1, "approved": 2}
    tenants = sorted(
        Tenant.objects.exclude(schema_name="public")
        .select_related("approved_by")
        .prefetch_related(Prefetch(
            "tenantuser_set",
            queryset=TenantUser.objects.select_related("user").order_by("created_at")))
        .annotate(member_count=Count("tenantuser")),
        key=lambda t: (status_order.get(t.approval_status, 9), -t.pk),
    )
    from subscriptions.models import Subscription
    subs = {s.tenant_id: s for s in Subscription.objects.select_related("plan")}
    for t in tenants:
        t.sub = subs.get(t.pk)
        t.owners = [tu.user for tu in t.tenantuser_set.all() if tu.role == "tenant_admin"]

    users = (User.objects.all().order_by("-date_joined")
             .prefetch_related(Prefetch(
                 "tenantuser_set", queryset=TenantUser.objects.select_related("tenant"))))

    return render(request, "accounts/platform_accounts.html", {
        "tenants": tenants,
        "users": users,
        "membership": get_membership(request),
        "pending_count": sum(1 for t in tenants if t.approval_status == "pending"),
    })
