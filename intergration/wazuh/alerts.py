from .agents import get_agents


def get_alerts(tenant, limit=20, offset=0):
    """
    Recent Wazuh alerts (raw Wazuh documents, newest first) for the agents
    that belong to this tenant.

    Wazuh 4.x keeps alerts in the Wazuh Indexer, not the manager API, so this
    needs Settings → Integrations → "Wazuh Indexer (alerts)". Returns [] when
    it isn't connected.
    """
    from .indexer import search_alerts, IndexerError

    agent_ids = [str(a["id"]) for a in get_agents(tenant) if str(a.get("id")) != "000"]
    if not agent_ids:
        return []
    try:
        return search_alerts(agent_ids, size=limit + offset)[offset:]
    except IndexerError:
        return []
