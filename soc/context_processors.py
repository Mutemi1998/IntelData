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
        "SUPPORT_WHATSAPP": getattr(settings, "SUPPORT_WHATSAPP", ""),
        "SUPPORT_WHATSAPP_DISPLAY": getattr(settings, "SUPPORT_WHATSAPP_DISPLAY", ""),
    }

    user = getattr(request, "user", None)
    if not user or not user.is_authenticated:
        return ctx

    try:
        from accounts.membership import get_membership, is_platform_admin
        membership = get_membership(request)
        if is_platform_admin(user):
            from customers.models import Tenant
            ctx["is_platform_admin"] = True
            # The Wazuh dashboard shows every tenant's data, so only platform admins get the link.
            ctx["wazuh_dashboard_url"] = getattr(settings, "WAZUH_DASHBOARD_URL", "")
            ctx["pending_approvals"] = Tenant.objects.filter(approval_status="pending").count()
        if membership:
            ctx["current_membership"] = membership
            ctx["current_tenant"] = membership.tenant
            try:
                from soc import tenant_config
                ctx["tenant_prefs"] = tenant_config.get(membership.tenant, "prefs_config")
            except Exception:
                pass
            try:
                from soc.models import SIEMAlert
                from intergration.wazuh import indexer
                if not worker_running():   # fallback when the background worker is down
                    indexer.sync_in_background(membership.tenant)
                ctx["open_alerts_count"] = SIEMAlert.badge_queryset(membership.tenant).count()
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


_WORKER_SEEN = [0.0, False]   # [checked at (monotonic), running?] per process


def worker_running():
    """True when manage.py run_worker finished an alerts run in the last 5 minutes (cached 60 s)."""
    import time
    from datetime import timedelta
    from django.utils import timezone
    now = time.monotonic()
    if now - _WORKER_SEEN[0] > 60:
        from soc.models import JobRun
        _WORKER_SEEN[:] = [now, JobRun.objects.filter(
            name="alerts", last_end__gte=timezone.now() - timedelta(minutes=5)).exists()]
    return _WORKER_SEEN[1]

