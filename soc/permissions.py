"""
Role → permission map. Views enforce these, and the Settings → User
Management permissions table is rendered from the same map.
"""
from django.core.exceptions import PermissionDenied

PERMISSIONS = [
    ("view",          "View dashboards & alerts"),
    ("incidents",     "Manage incidents"),
    ("run_scans",     "Run scans & tools"),
    ("manage_users",  "Manage users"),
    ("settings",      "Change settings"),
    ("manage_tools",  "Edit scanner tools & commands (IntelData staff only)"),
]

# "manage_tools" is deliberately in no tenant role: scanner tools are Docker
# images + commands that run on IntelData's own servers, so only platform
# admins (who pass every check in can()) may create, edit or override them.
ROLE_PERMS = {
    "tenant_admin": {"view", "incidents", "run_scans", "manage_users", "settings"},
    "soc_manager":  {"view", "incidents", "run_scans", "manage_users", "settings"},
    "soc_analyst":  {"view", "incidents", "run_scans"},
    "tenant_user":  {"view", "incidents"},
    "readonly":     {"view"},
}


def can(request, membership, perm) -> bool:
    if getattr(request.user, "is_platform_admin", False) or request.user.is_superuser:
        return True
    return bool(membership) and perm in ROLE_PERMS.get(membership.role, set())


def require(request, membership, perm):
    if not can(request, membership, perm):
        raise PermissionDenied


def permission_table():
    """Rows for the template: [(role_value, role_label, [bool per permission])]."""
    from accounts.models import TenantUser
    return [
        (role, label, [p in ROLE_PERMS.get(role, set()) for p, _ in PERMISSIONS])
        for role, label in TenantUser.ROLE_CHOICES
    ]
