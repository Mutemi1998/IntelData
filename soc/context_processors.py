"""
Template context available on every page.

Kept defensive: it must never raise for anonymous users, the public schema, or
a user without a tenant membership, since it runs on every single request.
"""
from django.conf import settings


def platform_context(request):
    ctx = {
        "PLATFORM_NAME": "IntelData",
        "STRIPE_PUBLIC_KEY": getattr(settings, "STRIPE_PUBLIC_KEY", ""),
        "STRIPE_ENABLED": getattr(settings, "STRIPE_ENABLED", False),
        "current_membership": None,
        "current_tenant": None,
        "tenant_prefs": {},
    }

    user = getattr(request, "user", None)
    if not user or not user.is_authenticated:
        return ctx

    try:
        from accounts.models import TenantUser
        membership = (
            TenantUser.objects.filter(user=user)
            .select_related("tenant")
            .exclude(tenant__schema_name="public")
            .order_by("created_at")
            .first()
        )
        if membership:
            ctx["current_membership"] = membership
            ctx["current_tenant"] = membership.tenant
            try:
                from soc import tenant_config
                ctx["tenant_prefs"] = tenant_config.get(membership.tenant, "prefs_config")
            except Exception:
                pass
            try:
                from subscriptions.utils import get_subscription_state
                ctx["subscription_state"] = get_subscription_state(membership.tenant)
            except Exception:
                pass
    except Exception:
        # Never let navigation chrome break a page render.
        pass

    return ctx
