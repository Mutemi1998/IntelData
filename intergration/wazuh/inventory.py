from .client import get_platform_wazuh_client
from .agents import get_agents


class InventoryAccessError(PermissionError):
    """Raised when the agent does not belong to the caller's tenant."""


def _assert_tenant_owns_agent(tenant, agent_id):
    allowed = {str(a["id"]) for a in get_agents(tenant)}
    if str(agent_id) not in allowed:
        raise InventoryAccessError(f"Agent {agent_id} does not belong to this tenant.")


def _fetch(agent_id, endpoint, params=None):
    client = get_platform_wazuh_client()
    if client is None:
        return []
    try:
        data = client.get(f"/syscollector/{agent_id}/{endpoint}", params=params or {})
        return data.get("data", {}).get("affected_items", [])
    except Exception:
        return []


# ── Single-item tables (return a dict, not a list) ────────────────────────────

def get_agent_os(tenant, agent_id):
    _assert_tenant_owns_agent(tenant, agent_id)
    items = _fetch(agent_id, "os")
    return items[0] if items else {}


def get_agent_hardware(tenant, agent_id):
    _assert_tenant_owns_agent(tenant, agent_id)
    items = _fetch(agent_id, "hardware")
    return items[0] if items else {}


# ── List tables (capped — pass limit=None for all) ────────────────────────────

def get_agent_packages(tenant, agent_id, limit=200, search=None):
    _assert_tenant_owns_agent(tenant, agent_id)
    params = {"limit": limit, "sort": "+name"}
    if search:
        params["search"] = search
    return _fetch(agent_id, "packages", params)


def get_agent_processes(tenant, agent_id, limit=200):
    _assert_tenant_owns_agent(tenant, agent_id)
    return _fetch(agent_id, "processes", {"limit": limit, "sort": "+pid"})


def get_agent_ports(tenant, agent_id, limit=200):
    _assert_tenant_owns_agent(tenant, agent_id)
    return _fetch(agent_id, "ports", {"limit": limit, "sort": "+local_port"})


def get_agent_netiface(tenant, agent_id):
    _assert_tenant_owns_agent(tenant, agent_id)
    return _fetch(agent_id, "netiface", {"sort": "+name"})


# ── Freshness / trigger ───────────────────────────────────────────────────────

def get_agent_inventory_summary(tenant, agent_id):
    """
    Cheap bundle the detail view needs to decide what to show.
    ``has_data`` is False while Syscollector has not yet scanned this agent
    (typical for an agent enrolled minutes ago).
    """
    _assert_tenant_owns_agent(tenant, agent_id)
    # Ownership checked once above; fetch directly to avoid repeat agent lookups.
    os_items = _fetch(agent_id, "os")
    hw_items = _fetch(agent_id, "hardware")
    os_info  = os_items[0] if os_items else {}
    hardware = hw_items[0] if hw_items else {}
    ports    = _fetch(agent_id, "ports", {"limit": 20, "sort": "+local_port"})
    packages = _fetch(agent_id, "packages", {"limit": 5, "sort": "+name"})
    return {
        "os":           os_info,
        "hardware":     hardware,
        "ports":        ports,
        "packages_top": packages,
        "has_data":     bool(os_info or hardware or ports or packages),
    }


def request_inventory_scan(tenant, agent_id):
    """Ask Wazuh to re-scan this agent now (Syscollector). Safe no-op if offline."""
    _assert_tenant_owns_agent(tenant, agent_id)
    client = get_platform_wazuh_client()
    if client is None:
        return False
    try:
        data = client.put(f"/syscollector/{agent_id}/scan", json={"type": "all"})
    except Exception:
        return False
    # The client doesn't raise on HTTP errors; Wazuh reports them in the body.
    return isinstance(data, dict) and not data.get("error") and "title" not in data
