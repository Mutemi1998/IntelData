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
    """Interfaces with their IPv4/IPv6 addresses (netaddr) and gateway/DHCP (netproto) merged in."""
    _assert_tenant_owns_agent(tenant, agent_id)
    ifaces = _fetch(agent_id, "netiface", {"sort": "+name"})
    addrs = _fetch(agent_id, "netaddr", {"limit": 500})
    protos = _fetch(agent_id, "netproto", {"limit": 500})
    by_name = {i.get("name"): i for i in ifaces}
    for i in ifaces:
        i["ipv4"], i["ipv6"], i["gateway"], i["dhcp"] = [], [], "", ""
    for a in addrs:
        iface = by_name.setdefault(a.get("iface"), {"name": a.get("iface"), "ipv4": [], "ipv6": [],
                                                    "gateway": "", "dhcp": ""})
        key = "ipv6" if a.get("proto") == "ipv6" else "ipv4"
        iface[key].append({"address": a.get("address"), "netmask": a.get("netmask"),
                           "broadcast": a.get("broadcast")})
    for p in protos:
        iface = by_name.get(p.get("iface"))
        if iface is not None:
            gw = (p.get("gateway") or "").strip()
            if gw and gw not in iface["gateway"]:
                iface["gateway"] = (iface["gateway"] + " " + gw).strip()
            if p.get("dhcp") and p.get("dhcp") != "unknown":
                iface["dhcp"] = p["dhcp"]
    return sorted(by_name.values(), key=lambda i: (not (i["ipv4"] or i["ipv6"]), i.get("name") or ""))


def primary_ips(netiface):
    """Usable addresses for the page header: the interface with the default gateway first, IPv4 before IPv6."""
    import ipaddress
    found = []
    for n, i in enumerate(netiface):
        for a in i.get("ipv4", []) + i.get("ipv6", []):
            try:
                ip = ipaddress.ip_address(a["address"])
            except (ValueError, TypeError, KeyError):
                continue
            if not (ip.is_loopback or ip.is_link_local):
                found.append(((not i.get("gateway"), ip.version, n), str(ip)))
    return [ip for _key, ip in sorted(found, key=lambda x: x[0])]


def _fetch_page(endpoint, params=None):
    """(items, total) for any agent endpoint (path already includes the agent id)."""
    client = get_platform_wazuh_client()
    if client is None:
        return [], 0
    try:
        data = client.get(endpoint, params=params or {}).get("data", {})
        return data.get("affected_items", []), data.get("total_affected_items", 0)
    except Exception:
        return [], 0


def get_agent_list_page(tenant, agent_id, table, limit=200, offset=0, search=None, sort=None):
    """One page of a Syscollector table plus its total, e.g. packages (4,000+ on a desktop)."""
    _assert_tenant_owns_agent(tenant, agent_id)
    params = {"limit": limit, "offset": offset}
    if search:
        params["search"] = search
    if sort:
        params["sort"] = sort
    return _fetch_page(f"/syscollector/{agent_id}/{table}", params)


def get_agent_sca(tenant, agent_id, failed_limit=100):
    """Security Configuration Assessment policies, each with its failed checks."""
    _assert_tenant_owns_agent(tenant, agent_id)
    policies, _ = _fetch_page(f"/sca/{agent_id}")
    for p in policies:
        p["failed_checks"], _ = _fetch_page(f"/sca/{agent_id}/checks/{p.get('policy_id')}",
                                            {"result": "failed", "limit": failed_limit})
    return policies


def get_agent_rootcheck(tenant, agent_id, limit=100):
    _assert_tenant_owns_agent(tenant, agent_id)
    return _fetch_page(f"/rootcheck/{agent_id}", {"limit": limit, "status": "outstanding",
                                                  "sort": "-date_last"})


def get_agent_fim(tenant, agent_id, limit=100, search=None):
    """Files watched by File Integrity Monitoring, most recently changed first."""
    _assert_tenant_owns_agent(tenant, agent_id)
    params = {"limit": limit, "sort": "-date"}
    if search:
        params["search"] = search
    return _fetch_page(f"/syscheck/{agent_id}", params)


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
