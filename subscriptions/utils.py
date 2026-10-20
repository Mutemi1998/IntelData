"""
Subscription helpers: service entitlements, plan-limit checks and a view
decorator that gates premium features by the tenant's plan.
"""
import functools

from django.contrib import messages
from django.shortcuts import redirect
from django.utils import timezone

from .models import SubscriptionService


# ── Entitlements ──────────────────────────────────────────────────────────────

def tenant_has_service(tenant, service_code):
    """True if the tenant's plan includes, or has added, a given service."""
    subscription = getattr(tenant, "subscription", None)
    if not subscription:
        return False

    if subscription.plan.services.filter(code=service_code, active=True).exists():
        return True

    return SubscriptionService.objects.filter(
        subscription=subscription, service__code=service_code, enabled=True,
    ).exists()


# ── Subscription state ──────────────────────────────────────────────────────

def get_subscription_state(tenant):
    """
    Snapshot of the tenant's subscription for banners / gating:
    {has_subscription, status, is_active, is_trial, days_left, expired}.
    """
    sub = getattr(tenant, "subscription", None)
    if not sub:
        return {"has_subscription": False, "status": "none", "is_active": False,
                "is_trial": False, "days_left": None, "expired": True}
    today = timezone.now().date()
    days_left = (sub.end_date - today).days if sub.end_date else None
    expired = sub.status in ("expired", "cancelled", "suspended") or (
        days_left is not None and days_left < 0)
    return {
        "has_subscription": True,
        "status": sub.status,
        "is_active": sub.status in ("active", "trial") and not expired,
        "is_trial": sub.status == "trial",
        "days_left": days_left,
        "expired": expired,
        "plan": sub.plan,
    }


# ── Plan limits ───────────────────────────────────────────────────────────────

def within_user_limit(tenant):
    """(ok, current, limit) for the tenant's seat count."""
    from accounts.models import TenantUser
    sub = getattr(tenant, "subscription", None)
    limit = sub.plan.max_users if sub else 0
    current = TenantUser.objects.filter(tenant=tenant).count()
    return (current < limit if limit else True), current, limit


def within_incident_limit(tenant):
    from soc.models import Incident
    sub = getattr(tenant, "subscription", None)
    limit = sub.plan.max_incidents if sub else 0
    current = Incident.objects.filter(tenant=tenant).count()
    return (current < limit if limit else True), current, limit


# ── View decorator ────────────────────────────────────────────────────────────

def require_service(service_code, feature_name=None):
    """
    Decorator for SOC views that require a plan entitlement. If the tenant's
    plan doesn't include ``service_code`` the user is redirected to billing
    with an upgrade message. Resolves the tenant from the user's membership.
    """
    def decorator(view):
        @functools.wraps(view)
        def wrapped(request, *args, **kwargs):
            from accounts.models import TenantUser
            m = (TenantUser.objects.filter(user=request.user)
                 .select_related("tenant")
                 .exclude(tenant__schema_name="public").first())
            if m and not tenant_has_service(m.tenant, service_code):
                messages.warning(
                    request,
                    f"{feature_name or service_code.replace('_', ' ').title()} "
                    "isn't included in your current plan. Upgrade to enable it.")
                return redirect("billing_home")
            return view(request, *args, **kwargs)
        return wrapped
    return decorator
