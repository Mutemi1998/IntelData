"""
Wazuh Indexer (OpenSearch) client — where Wazuh 4.x keeps its alerts.

The Wazuh manager API (port 55000) has no alerts endpoint since 4.0; alerts
are stored in the ``wazuh-alerts-*`` indices of the Wazuh Indexer (port 9200).
An admin connects it from Settings → Integrations → "Wazuh Indexer (alerts)".
"""
import logging
from datetime import timedelta, timezone as dt_timezone

import requests
import urllib3
from django.utils import timezone

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
logger = logging.getLogger(__name__)

ALERT_INDEX = "wazuh-alerts-*"
INTEGRATION_TYPE = "wazuh_indexer"
MIN_LEVEL = 3          # Wazuh levels 0-2 are system noise
SYNC_EVERY = 60        # seconds between automatic syncs per tenant
FIRST_SYNC_DAYS = 7    # how far back the first sync looks


class IndexerError(Exception):
    pass


def _config():
    from intergration.models import PlatformIntegration
    pi = (PlatformIntegration.objects.filter(integration_type=INTEGRATION_TYPE, enabled=True)
          .select_related("credential").first())
    if not pi:
        return None
    cred = getattr(pi, "credential", None)
    url = pi.base_url.rstrip("/")
    if pi.port and url.count(":") < 2:      # scheme:// + no explicit port
        url = f"{url}:{pi.port}"
    return {"pi": pi, "url": url, "verify": pi.verify_ssl,
            "auth": (cred.username, cred.password) if cred and cred.username else None}


def is_configured() -> bool:
    return _config() is not None


def _search(cfg, body, timeout=15):
    try:
        r = requests.post(f"{cfg['url']}/{ALERT_INDEX}/_search", json=body, auth=cfg["auth"],
                          verify=cfg["verify"], timeout=timeout)
    except requests.RequestException as exc:
        raise IndexerError(f"Cannot reach the Wazuh Indexer at {cfg['url']}: {exc}") from exc
    if r.status_code == 401:
        raise IndexerError("The Wazuh Indexer rejected the username or password.")
    if r.status_code >= 400:
        raise IndexerError(f"Wazuh Indexer error {r.status_code}: {r.text[:200]}")
    return r.json()


def test_connection():
    """Raise IndexerError with a readable message, or return the alert count."""
    cfg = _config()
    if not cfg:
        raise IndexerError("The Wazuh Indexer integration is not configured.")
    data = _search(cfg, {"size": 0, "track_total_hits": True})
    return (data.get("hits", {}).get("total") or {}).get("value", 0)


def search_alerts(agent_ids, since=None, size=100, min_level=MIN_LEVEL):
    """Raw Wazuh alert documents (newest first) for the given agent ids."""
    cfg = _config()
    if not cfg or not agent_ids:
        return []
    filters = [{"terms": {"agent.id": [str(a).zfill(3) for a in agent_ids]}},
               {"range": {"rule.level": {"gte": min_level}}}]
    if since:
        filters.append({"range": {"timestamp": {"gt": since.isoformat()}}})
    body = {"size": min(size, 1000), "sort": [{"timestamp": {"order": "desc"}}],
            "query": {"bool": {"filter": filters}}}
    hits = _search(cfg, body).get("hits", {}).get("hits", [])
    out = []
    for h in hits:
        doc = h.get("_source", {})
        doc.setdefault("id", h.get("_id"))
        doc["_id"] = h.get("_id")
        out.append(doc)
    return out


def _parse_ts(value):
    from django.utils.dateparse import parse_datetime
    if not value:
        return None
    value = str(value)
    # Wazuh writes "+0000"; Python wants "+00:00".
    if len(value) > 5 and value[-5] in "+-" and value[-4:].isdigit():
        value = value[:-2] + ":" + value[-2:]
    dt = parse_datetime(value)
    if dt and timezone.is_naive(dt):
        dt = timezone.make_aware(dt, dt_timezone.utc)
    return dt


def _src_ip(doc):
    import ipaddress
    data = doc.get("data") or {}
    for v in (data.get("srcip"), data.get("src_ip"), (data.get("win") or {}).get("eventdata", {}).get("ipAddress")):
        try:
            if v:
                return str(ipaddress.ip_address(str(v).strip()))
        except ValueError:
            continue
    return None


def sync_tenant_alerts(tenant, force=False, limit=500) -> dict:
    """
    Copy the tenant's new Wazuh alerts into SIEMAlert. Runs at most once a
    minute per tenant unless ``force``. Returns {"new": n, "error": str|None}.
    """
    from django.core.cache import cache
    from soc.models import SIEMAlert
    from intergration.wazuh.agents import get_agents

    if not is_configured():
        return {"new": 0, "error": "not_configured"}
    key = f"siem-sync:{tenant.pk}"
    if not force and cache.get(key):
        return {"new": 0, "error": None}
    cache.set(key, 1, SYNC_EVERY)

    agent_ids = [str(a.get("id")) for a in get_agents(tenant) if str(a.get("id")) != "000"]
    if not agent_ids:
        return {"new": 0, "error": None}
    latest = (SIEMAlert.objects.filter(tenant=tenant, source="wazuh").exclude(timestamp=None)
              .order_by("-timestamp").values_list("timestamp", flat=True).first())
    since = latest or (timezone.now() - timedelta(days=FIRST_SYNC_DAYS))
    try:
        docs = search_alerts(agent_ids, since=since - timedelta(seconds=1), size=limit)
    except IndexerError as exc:
        logger.warning("Wazuh Indexer sync failed for tenant %s: %s", tenant.pk, exc)
        return {"new": 0, "error": str(exc)}

    known = set(SIEMAlert.objects.filter(tenant=tenant, source="wazuh",
                                         external_id__in=[d["_id"] for d in docs])
                .values_list("external_id", flat=True))
    rows = []
    for d in docs:
        if d["_id"] in known:
            continue
        rule, agent = d.get("rule") or {}, d.get("agent") or {}
        level = int(rule.get("level") or 0)
        rows.append(SIEMAlert(
            tenant=tenant, source="wazuh", external_id=d["_id"][:128],
            rule_id=str(rule.get("id", ""))[:50], rule_desc=str(rule.get("description", ""))[:500],
            level=level, severity=SIEMAlert.level_to_severity(level),
            agent_name=str(agent.get("name", ""))[:255], agent_id=str(agent.get("id", ""))[:20],
            source_ip=_src_ip(d), full_log=str(d.get("full_log", ""))[:10000],
            data={k: d.get(k) for k in ("rule", "agent", "data", "location", "decoder", "manager",
                                        "syscheck", "predecoder") if d.get(k)},
            timestamp=_parse_ts(d.get("timestamp")) or timezone.now(),
        ))
    SIEMAlert.objects.bulk_create(rows, batch_size=200, ignore_conflicts=True)
    return {"new": len(rows), "error": None}


def sync_in_background(tenant):
    """Non-blocking sync for page loads (throttled; never raises)."""
    import threading
    from django.core.cache import cache
    if not is_configured() or cache.get(f"siem-sync:{tenant.pk}"):
        return

    def run():
        from django.db import connection
        try:
            sync_tenant_alerts(tenant)
        except Exception:
            logger.exception("Background alert sync failed for tenant %s", tenant.pk)
        finally:
            connection.close()

    threading.Thread(target=run, name=f"siem-sync-{tenant.pk}", daemon=True).start()


# ── Vulnerability Detector (wazuh-states-vulnerabilities-*) ─────────────────
VULN_INDEX = "wazuh-states-vulnerabilities-*"
_VULN_SEV = {"critical": "critical", "high": "high", "medium": "medium", "low": "low"}


def _search_index(cfg, index, body, timeout=20):
    try:
        r = requests.post(f"{cfg['url']}/{index}/_search", json=body, auth=cfg["auth"],
                          verify=cfg["verify"], timeout=timeout)
    except requests.RequestException as exc:
        raise IndexerError(f"Cannot reach the Wazuh Indexer at {cfg['url']}: {exc}") from exc
    if r.status_code == 404:
        return {}
    if r.status_code >= 400:
        raise IndexerError(f"Wazuh Indexer error {r.status_code}: {r.text[:200]}")
    return r.json()


def agent_vulnerabilities(agent_ids, size=10000):
    """
    Every vulnerability Wazuh's Vulnerability Detector currently reports for the
    agents, flattened: [{agent_id, agent_name, cve, severity, score, package, version,
    package_type, path, description, reference, published, detected, under_evaluation}].
    """
    cfg = _config()
    if not cfg or not agent_ids:
        return []
    body = {"size": min(size, 10000), "query": {"terms": {"agent.id": [str(a).zfill(3) for a in agent_ids]}},
            "sort": [{"vulnerability.score.base": {"order": "desc", "missing": "_last"}}]}
    hits = _search_index(cfg, VULN_INDEX, body).get("hits", {}).get("hits", [])
    out = []
    for h in hits:
        d = h.get("_source", {})
        v, pkg, agent = d.get("vulnerability") or {}, d.get("package") or {}, d.get("agent") or {}
        sev = _VULN_SEV.get(str(v.get("severity", "")).lower(), "info")
        out.append({
            "agent_id": agent.get("id", ""), "agent_name": agent.get("name", ""),
            "cve": v.get("id", ""), "severity": sev, "score": (v.get("score") or {}).get("base"),
            "package": pkg.get("name", ""), "version": pkg.get("version", ""),
            "package_type": pkg.get("type", ""), "path": pkg.get("path", ""),
            "description": v.get("description", ""), "reference": v.get("reference", ""),
            "published": (v.get("published_at") or "")[:10], "detected": (v.get("detected_at") or "")[:10],
            "under_evaluation": bool(v.get("under_evaluation")),
        })
    order = ["critical", "high", "medium", "low", "info"]
    out.sort(key=lambda x: (order.index(x["severity"]), -(x["score"] or 0), x["cve"]))
    return out


def vulnerability_counts(agent_ids) -> dict:
    """{agent_id: {"critical": n, "high": n, ..., "total": n}} from the Vulnerability Detector."""
    cfg = _config()
    if not cfg or not agent_ids:
        return {}
    body = {"size": 0, "query": {"terms": {"agent.id": [str(a).zfill(3) for a in agent_ids]}},
            "aggs": {"a": {"terms": {"field": "agent.id", "size": 1000},
                           "aggs": {"s": {"terms": {"field": "vulnerability.severity", "size": 10}}}}}}
    data = _search_index(cfg, VULN_INDEX, body)
    out = {}
    for b in (data.get("aggregations") or {}).get("a", {}).get("buckets", []):
        c = {"critical": 0, "high": 0, "medium": 0, "low": 0, "total": b["doc_count"]}
        for s in b["s"]["buckets"]:
            k = _VULN_SEV.get(str(s["key"]).lower())
            if k:
                c[k] += s["doc_count"]
        out[b["key"]] = c
    return out
