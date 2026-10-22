from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.shortcuts import get_object_or_404, redirect, render
from .models import (
    Service,
    Subscription,
    SubscriptionPlan,
    SubscriptionService,
)
from accounts.models import TenantUser


# ─────────────────────────────────────────────
# Helpers
# ─────────────────────────────────────────────

def is_tenant_admin(user, tenant):
    from accounts.membership import is_platform_admin
    if is_platform_admin(user):
        return True
    return tenant is not None and TenantUser.objects.filter(
        user=user,
        tenant=tenant,
        role="tenant_admin",
    ).exists()


def _request_tenant(request):
    """The organisation this request acts on (not request.tenant, which is
    always the shared public row under row-level tenancy)."""
    from accounts.membership import get_membership
    m = get_membership(request)
    return m.tenant if m else None


# ─────────────────────────────────────────────
# Plan list  (public catalogue, no tenant ctx)
# ─────────────────────────────────────────────

@login_required
def plan_list(request):
    """Available plans — standalone page."""
    plans = SubscriptionPlan.objects.filter(active=True).prefetch_related("services")
    return render(request, "subscriptions/plan_list.html", {"plans": plans})


# ─────────────────────────────────────────────
# Current subscription  (standalone page)
# ─────────────────────────────────────────────

@login_required
def current_subscription(request):
    """Show the tenant's current subscription — standalone page."""
    tenant = _request_tenant(request)

    subscription = get_object_or_404(Subscription, tenant=tenant)

    addons = SubscriptionService.objects.filter(
        subscription=subscription,
        enabled=True,
    ).select_related("service")

    return render(
        request,
        "subscriptions/current_subscription.html",
        {
            "subscription": subscription,
            "addons":       addons,
        },
    )


# ─────────────────────────────────────────────
# Upgrade / change plan
# ─────────────────────────────────────────────

@login_required
def upgrade_subscription(request, plan_id):
    tenant = _request_tenant(request)

    if not is_tenant_admin(request.user, tenant):
        messages.error(request, "Only tenant admins can change the subscription plan.")
        return redirect("settings")          # ← was "current_subscription"

    subscription = get_object_or_404(Subscription, tenant=tenant)
    plan = get_object_or_404(SubscriptionPlan, pk=plan_id, active=True)

    old_plan = subscription.plan
    subscription.plan = plan
    subscription.status = "active"
    subscription.save()

    if plan.monthly_price > old_plan.monthly_price:
        print(f"Upgraded from {old_plan.name} to {plan.name}.")
        messages.success(request, f"Plan upgraded to {plan.name}.")
    elif plan.monthly_price < old_plan.monthly_price:
        print(f"Downgraded from {old_plan.name} to {plan.name}.")
        messages.warning(request, f"Plan downgraded to {plan.name}.")
    else:
        print(f"Switched from {old_plan.name} to {plan.name}.")
        messages.success(request, f"Switched to {plan.name}.")

    return redirect("settings") 

# ─────────────────────────────────────────────
# Service catalogue
# ─────────────────────────────────────────────

@login_required
def service_catalog(request):
    """Standalone service catalogue page."""
    services = Service.objects.filter(active=True)
    return render(
        request,
        "subscriptions/service_catalog.html",
        {"services": services},
    )


# ─────────────────────────────────────────────
# Add / remove add-on services
# ─────────────────────────────────────────────

@login_required
def add_service(request, service_id):
    tenant = _request_tenant(request)

    if not is_tenant_admin(request.user, tenant):
        messages.error(request, "Only tenant admins can add services.")
        return redirect("settings")          # ← was "service_catalog"

    subscription = get_object_or_404(Subscription, tenant=tenant)
    service = get_object_or_404(Service, pk=service_id, active=True)

    _, created = SubscriptionService.objects.get_or_create(
        subscription=subscription,
        service=service,
        defaults={"enabled": True},
    )

    if created:
        messages.success(request, f"{service.name} added to your subscription.")
    else:
        messages.info(request, f"{service.name} is already active.")

    return redirect("settings")


@login_required
def remove_service(request, service_id):
    tenant = _request_tenant(request)

    if not is_tenant_admin(request.user, tenant):
        messages.error(request, "Only tenant admins can remove services.")
        return redirect("settings")

    subscription = get_object_or_404(Subscription, tenant=tenant)

    deleted, _ = SubscriptionService.objects.filter(
        subscription=subscription,
        service_id=service_id,
    ).delete()

    if deleted:
        messages.success(request, "Service removed.")
    else:
        messages.warning(request, "Service not found on your subscription.")

    return redirect("settings")


# ─────────────────────────────────────────────
# Context helper  (called from customers/views.py → settings view)
# ─────────────────────────────────────────────

def billing_context(request, tenant):
    """
    Return all billing-related context variables needed by the
    sec-billing section in customers/settings.html.

    Usage in customers/views.py::settings():
        from subscriptions.views import billing_context
        ctx.update(billing_context(request, tenant))
    """
    try:
        subscription = Subscription.objects.select_related(
            "plan"
        ).prefetch_related(
            "plan__services"
        ).get(tenant=tenant)
    except Subscription.DoesNotExist:
        subscription = None

    # Add-ons already active for this tenant
    if subscription:
        addons = SubscriptionService.objects.filter(
            subscription=subscription,
            enabled=True,
        ).select_related("service")
        active_addon_ids = set(addons.values_list("service_id", flat=True))
    else:
        addons = SubscriptionService.objects.none()
        active_addon_ids = set()

    # Services that exist but are NOT bundled in the current plan
    # (shown in the "Add-on services" catalogue card)
    if subscription:
        plan_service_ids = set(
            subscription.plan.services.values_list("pk", flat=True)
        )
    else:
        plan_service_ids = set()

    available_services = Service.objects.filter(active=True).exclude(
        pk__in=plan_service_ids
    )

    # All plans for the plan-selector grid
    plans = SubscriptionPlan.objects.filter(
        active=True
    ).prefetch_related("services").order_by("monthly_price")

    # Usage counts  (asset_count and user_count come from the outer settings view,
    # but we include safe defaults here in case billing_context is called standalone)
    incident_count = 0  # wire this to your Incident model when ready

    return {
        "subscription":      subscription,
        "addons":            addons,
        "active_addon_ids":  active_addon_ids,
        "available_services": available_services,
        "plans":             plans,
        "incident_count":    incident_count,
        "is_admin":          is_tenant_admin(request.user, tenant),
    }

# ═════════════════════════════════════════════════════════════════════════════
# Billing / Stripe checkout
# ═════════════════════════════════════════════════════════════════════════════
from django.conf import settings
from django.http import HttpResponse, JsonResponse
from django.views.decorators.csrf import csrf_exempt
from django.views.decorators.http import require_POST
from . import billing


def _current_membership(request):
    from accounts.membership import get_membership
    return get_membership(request)


@login_required
def billing_home(request):
    """Billing overview: current plan, usage vs. limits, available plans."""
    m = _current_membership(request)
    if not m:
        from django.core.exceptions import PermissionDenied
        raise PermissionDenied
    tenant = m.tenant
    subscription = Subscription.objects.filter(tenant=tenant).select_related("plan").first()
    plans = SubscriptionPlan.objects.filter(active=True).prefetch_related("services").order_by("monthly_price")

    from soc.models import Incident
    usage = {
        "users": TenantUser.objects.filter(tenant=tenant).count(),
        "incidents": Incident.objects.filter(tenant=tenant).count(),
    }
    return render(request, "subscriptions/billing.html", {
        "membership": m,
        "subscription": subscription,
        "plans": plans,
        "usage": usage,
        "is_admin": is_tenant_admin(request.user, tenant),
        "stripe_enabled": billing.stripe_enabled(),
    })


@login_required
@require_POST
def billing_checkout(request, plan_id):
    """Start a plan change. Stripe Checkout when configured, else apply directly."""
    m = _current_membership(request)
    if not m or not is_tenant_admin(request.user, m.tenant):
        messages.error(request, "Only tenant admins can change the subscription.")
        return redirect("billing_home")

    tenant = m.tenant
    plan = get_object_or_404(SubscriptionPlan, pk=plan_id, active=True)
    cycle = request.POST.get("cycle", "monthly")

    if billing.stripe_enabled():
        try:
            base = request.build_absolute_uri("/subscriptions/")
            url = billing.create_checkout_session(
                tenant, plan, cycle,
                success_url=base + "billing/success/?session_id={CHECKOUT_SESSION_ID}",
                cancel_url=base + "billing/",
                email=request.user.email,
            )
            return redirect(url)
        except Exception as e:
            messages.error(request, f"Could not start checkout: {e}")
            return redirect("billing_home")

    # Demo mode — apply immediately, no charge.
    billing.apply_plan(tenant, plan, cycle=cycle, status="active")
    messages.success(request, f"Switched to the {plan.name} plan (demo mode — no payment taken).")
    return redirect("billing_home")


@login_required
def billing_success(request):
    messages.success(request, "Payment successful — your subscription is now active.")
    return redirect("billing_home")


@login_required
@require_POST
def billing_portal(request):
    m = _current_membership(request)
    if not m or not is_tenant_admin(request.user, m.tenant):
        from django.core.exceptions import PermissionDenied
        raise PermissionDenied
    if not billing.stripe_enabled():
        messages.info(request, "Billing portal is available once Stripe is configured.")
        return redirect("billing_home")
    url = billing.create_portal_session(m.tenant, request.build_absolute_uri("/subscriptions/billing/"))
    if not url:
        messages.info(request, "No billing account yet — choose a plan first.")
        return redirect("billing_home")
    return redirect(url)


@csrf_exempt
@require_POST
def stripe_webhook(request):
    """Receive Stripe webhook events (signature-verified when secret is set)."""
    payload = request.body
    sig = request.META.get("HTTP_STRIPE_SIGNATURE", "")
    secret = getattr(settings, "STRIPE_WEBHOOK_SECRET", "")
    try:
        import stripe
        if secret:
            event = stripe.Webhook.construct_event(payload, sig, secret)
        else:
            import json as _json
            event = _json.loads(payload)
    except Exception as e:
        return HttpResponse(f"Webhook error: {e}", status=400)

    try:
        status = billing.handle_webhook_event(event if isinstance(event, dict) else event.to_dict())
    except Exception as e:
        return HttpResponse(f"Handler error: {e}", status=500)
    return JsonResponse({"status": status})
