import logging
import re

from django.conf import settings
from django.utils import timezone

from .client import get_platform_wazuh_client
from intergration.models import TenantWazuhGroup, PlatformIntegration

logger = logging.getLogger(__name__)

LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "::1", "0.0.0.0"}


def tenant_group_name(tenant):
    """Wazuh group name for a tenant. Wazuh allows only [A-Za-z0-9_.-]."""
    return re.sub(r"[^A-Za-z0-9_.-]", "_", tenant.schema_name)[:100]


_GROUP_OK = {}  # group name -> monotonic time it was last confirmed in Wazuh


def get_or_create_tenant_group(tenant):
    """
    Return this tenant's Wazuh group name.

    Each tenant gets its own Wazuh group, which is how its agents are kept
    apart from other tenants' agents on the shared manager. The local DB
    mapping is always created so the name is reserved. The group is created
    inside Wazuh only when Wazuh is reachable; otherwise it is created the
    next time this runs (or via `manage.py sync_wazuh_groups`).
    """
    if tenant.schema_name == "public":
        raise ValueError("The public tenant has no Wazuh group.")

    obj, _ = TenantWazuhGroup.objects.get_or_create(
        tenant=tenant,
        defaults={"group_name": tenant_group_name(tenant)},
    )

    import time
    if time.monotonic() - _GROUP_OK.get(obj.group_name, -1e9) < 600:
        return obj.group_name   # confirmed to exist in Wazuh within the last 10 minutes
    client = get_platform_wazuh_client()
    if client is not None and ensure_wazuh_group(client, obj.group_name):
        _GROUP_OK[obj.group_name] = time.monotonic()
        PlatformIntegration.objects.filter(
            integration_type="wazuh", enabled=True,
        ).update(status="active", last_sync=timezone.now(), last_error="")

    return obj.group_name


def ensure_wazuh_group(client, group_name):
    """Create the group in Wazuh if it is missing. Returns True on success."""
    try:
        resp = client.get("/groups", params={"groups_list": group_name})
        if resp.get("data", {}).get("total_affected_items", 0) > 0:
            return True

        resp = client.post("/groups", json={"group_id": group_name})
        # The Wazuh API returns errors in the body, not as exceptions.
        if resp.get("error") not in (0, None) and "already exists" not in str(resp).lower():
            logger.warning("Wazuh could not create group %s: %s", group_name, resp)
            return False
        logger.info("Wazuh group created: %s", group_name)
        return True
    except Exception as exc:
        logger.warning("Wazuh group check failed for %s: %s", group_name, exc)
        return False


def agent_manager_host():
    """
    Address client agents should connect to.

    Uses WAZUH_AGENT_HOST when set. Otherwise falls back to the API host,
    unless that is a loopback address (agents on other machines can't use it).
    """
    if settings.WAZUH_AGENT_HOST:
        return settings.WAZUH_AGENT_HOST

    pi = PlatformIntegration.objects.filter(integration_type="wazuh", enabled=True).first()
    if not pi or not pi.base_url:
        return None
    host = pi.base_url.replace("https://", "").replace("http://", "").split(":")[0].split("/")[0]
    return None if host in LOOPBACK_HOSTS else host


def get_enrollment_key(tenant):
    """
    Information a tenant needs to enroll agents into their Wazuh group.

    Always returns the (reserved) group name. ``configured`` tells the UI
    whether a live Wazuh manager is available to point agents at.
    """
    group_name = get_or_create_tenant_group(tenant)
    host = agent_manager_host()
    configured = get_platform_wazuh_client() is not None and bool(host)

    return {
        "configured": configured,
        "group":      group_name,
        "wazuh_host": host if configured else None,
        "wazuh_port": 1514,
        "reg_port":   1515,
    }


def assign_agent_to_tenant(tenant, agent_id):
    """Move an agent into this tenant's Wazuh group. Requires a live Wazuh."""
    group_name = get_or_create_tenant_group(tenant)
    client     = get_platform_wazuh_client(raise_on_error=True)
    client.put(f"/agents/{agent_id}/group/{group_name}")
    from .agents import invalidate_agents_cache
    invalidate_agents_cache()   # the agent may have left another tenant's list too
    return group_name
