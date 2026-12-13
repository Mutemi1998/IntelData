"""
Resolve which organisation (tenant) a request acts on.

Normal users act inside their own organisation. Platform admins may have no
organisation of their own, so they act inside whichever organisation they
picked on the Accounts page (stored in the session), defaulting to the first.
"""
from accounts.models import TenantUser

ACTING_TENANT_SESSION_KEY = "acting_tenant_id"


def is_platform_admin(user):
    return bool(
        user and user.is_authenticated
        and (user.is_superuser or getattr(user, "is_platform_admin", False))
    )


def _own_membership(user):
    return (
        TenantUser.objects.filter(user=user)
        .select_related("tenant")
        .exclude(tenant__schema_name="public")
        .order_by("created_at")
        .first()
    )


def _acting_membership(request, own):
    from customers.models import Tenant

    tenants = Tenant.objects.exclude(schema_name="public")
    tenant_id = request.session.get(ACTING_TENANT_SESSION_KEY)
    tenant = tenants.filter(pk=tenant_id).first() if tenant_id else None
    if tenant is None:
        if own:
            return own
        tenant = tenants.order_by("id").first()
    if tenant is None:
        return None
    if own and own.tenant_id == tenant.pk:
        return own
    # Unsaved stand-in membership: platform admins get full rights anywhere.
    return TenantUser(tenant=tenant, user=request.user, role="tenant_admin")


def get_membership(request):
    """The TenantUser this request acts as, or None. Cached per request."""
    if hasattr(request, "_membership_cache"):
        return request._membership_cache
    user = getattr(request, "user", None)
    m = None
    if user is not None and user.is_authenticated:
        own = _own_membership(user)
        m = _acting_membership(request, own) if is_platform_admin(user) else own
    request._membership_cache = m
    return m
