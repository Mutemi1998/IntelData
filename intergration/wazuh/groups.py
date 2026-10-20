from django.utils import timezone
from .client import get_platform_wazuh_client, is_wazuh_configured
from intergration.models import TenantWazuhGroup, PlatformIntegration


def get_or_create_tenant_group(tenant):
    """
    Return this tenant's Wazuh group name.

    The local DB mapping is always created so the group name is reserved and
    stable. The matching group is created *inside* Wazuh only when Wazuh is
    actually reachable — the platform runs fine without it and will reconcile
    the group the first time an admin connects Wazuh.
    """
    # Guard against public tenant
    if tenant.schema_name == "public":
        raise ValueError(
            "Cannot create Wazuh group for the public tenant. "
            "Check your membership query."
        )

    group_name = f"{tenant.schema_name}"

    obj, created = TenantWazuhGroup.objects.get_or_create(
        tenant   = tenant,
        defaults = {"group_name": group_name},
    )

    # Only talk to Wazuh if it is configured and reachable.
    client = get_platform_wazuh_client()
    if client is not None:
        if created:
            _create_wazuh_group(client, group_name)
        else:
            _ensure_wazuh_group(client, group_name)

        PlatformIntegration.objects.filter(
            integration_type="wazuh", enabled=True,
        ).update(status="active", last_sync=timezone.now(), last_error="")

    return obj.group_name


def _create_wazuh_group(client, group_name):
    try:
        client.post("/groups", json={"group_id": group_name})
        print(f"[Wazuh] Created group: {group_name}")
    except Exception as e:
        if "already exists" not in str(e).lower():
            # Do not crash page rendering — log and move on.
            print(f"[Wazuh] Could not create group {group_name}: {e}")


def _ensure_wazuh_group(client, group_name):
    """Re-create the group in Wazuh if it was deleted manually."""
    try:
        groups = client.get("/groups").get("data", {}).get("affected_items", [])
        names  = [g.get("name") for g in groups]
        if group_name not in names:
            _create_wazuh_group(client, group_name)
            print(f"[Wazuh] Re-created missing group: {group_name}")
    except Exception as e:
        print(f"[Wazuh] Could not verify group: {e}")


def get_enrollment_key(tenant):
    """
    Information a tenant needs to enroll agents into their Wazuh group.

    Always returns the (reserved) group name. ``configured`` tells the UI
    whether a live Wazuh manager is available to point agents at.
    """
    group_name = get_or_create_tenant_group(tenant)
    client     = get_platform_wazuh_client()

    if client is None:
        return {
            "configured": False,
            "group":      group_name,
            "wazuh_host": None,
            "wazuh_port": 1514,
            "reg_port":   1515,
        }

    return {
        "configured": True,
        "group":      group_name,
        "wazuh_host": client.base_url.replace("https://", "").replace("http://", "").split(":")[0],
        "wazuh_port": 1514,
        "reg_port":   1515,
    }


def assign_agent_to_tenant(tenant, agent_id):
    """Move an agent into this tenant's Wazuh group. Requires a live Wazuh."""
    group_name = get_or_create_tenant_group(tenant)
    client     = get_platform_wazuh_client(raise_on_error=True)
    client.put(f"/agents/{agent_id}/group/{group_name}")
    return group_name
