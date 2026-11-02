"""
Cross-check a tenant's own data against the public threat feeds.

Answers "is anything we know to be bad showing up in *our* environment?":
alert source IPs, incident IPs/hosts, scan targets, CVEs found by scans,
look-alike domains, monitored services, endpoint IPs and the IOC watchlist.
"""
import re
from collections import defaultdict
from datetime import timedelta

from django.core.cache import cache
from django.utils import timezone

from . import feeds

CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}", re.I)
SEV_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def _observables(tenant):
    """{raw indicator: [where it was seen, ...]} from the tenant's own data."""
    from soc.models import SIEMAlert, Incident, VulnScan, BrandDomain, MonitorCheck, IOCWatchlist

    seen = defaultdict(list)
    since = timezone.now() - timedelta(days=30)

    alert_ips = defaultdict(int)
    for ip in SIEMAlert.objects.filter(tenant=tenant, created_at__gte=since).exclude(source_ip=None) \
            .values_list("source_ip", flat=True)[:20000]:
        alert_ips[ip] += 1
    for ip, n in alert_ips.items():
        seen[ip].append(f"Source of {n} SIEM alert(s) in 30 days")

    for inc in Incident.objects.filter(tenant=tenant).exclude(status="false_positive") \
            .only("pk", "title", "source_ip", "affected_host").order_by("-created_at")[:500]:
        if inc.source_ip:
            seen[inc.source_ip].append(f"Incident #{inc.pk} source IP")
        if inc.affected_host:
            seen[inc.affected_host].append(f"Incident #{inc.pk} affected host")

    for s in VulnScan.objects.filter(tenant=tenant, created_at__gte=since - timedelta(days=60)) \
            .only("pk", "tool", "target", "report").order_by("-created_at")[:300]:
        host = feeds.host_of(s.target) or s.target
        if host:
            seen[host].append(f"Scan target ({s.tool})")
        report = s.report if isinstance(s.report, dict) else {}
        for f in (report.get("findings") or [])[:500]:
            if not isinstance(f, dict):
                continue
            text = " ".join(str(f.get(k) or "") for k in ("cve_id", "template_id", "name"))
            for cve in set(CVE_RE.findall(text)):
                seen[cve.upper()].append(f"Found by {s.tool} on {host} (run #{s.pk})")

    for d in BrandDomain.objects.filter(tenant=tenant).exclude(status="false_positive") \
            .only("domain", "dns_a").order_by("-first_seen")[:2000]:
        seen[d.domain].append("Look-alike of your brand")
        for ip in (d.dns_a or "").replace(";", ",").split(","):
            if ip.strip():
                seen[ip.strip()].append(f"IP of look-alike domain {d.domain}")

    for mc in MonitorCheck.objects.filter(tenant=tenant).only("name", "target"):
        host = feeds.host_of(mc.target) or mc.target
        if host:
            seen[host].append(f"Monitored service “{mc.name}”")

    try:
        from soc.reports import _wazuh_agents
        _c, agents = _wazuh_agents(tenant)
        for a in agents or []:
            if a.get("ip") and a.get("ip") != "any":
                seen[a["ip"]].append(f"Endpoint agent {a.get('name')}")
    except Exception:
        pass

    for w in IOCWatchlist.objects.filter(tenant=tenant, active=True).only("value"):
        seen[w.value].append("On your watchlist")
    return seen


def _watchlist_sightings(tenant):
    """Update hit_count/last_hit for watchlist items seen in this tenant's alerts (30 days)."""
    from django.db.models import Q, Max, Count
    from soc.models import SIEMAlert, IOCWatchlist

    since = timezone.now() - timedelta(days=30)
    for w in IOCWatchlist.objects.filter(tenant=tenant, active=True)[:300]:
        q = Q(full_log__icontains=w.value) | Q(rule_desc__icontains=w.value)
        if w.ioc_type == "ip":
            q |= Q(source_ip=w.value)
        agg = SIEMAlert.objects.filter(tenant=tenant, created_at__gte=since).filter(q) \
            .aggregate(n=Count("id"), last=Max("created_at"))
        if agg["n"] != w.hit_count or (agg["last"] and agg["last"] != w.last_hit):
            w.hit_count, w.last_hit = agg["n"], agg["last"] or w.last_hit
            w.save(update_fields=["hit_count", "last_hit"])


def environment_matches(tenant, use_cache=True):
    """Known-bad indicators found in the tenant's data, worst first."""
    from soc.models import ThreatFeedStatus

    stamp = ThreatFeedStatus.objects.order_by("-last_success").values_list("last_success", flat=True).first()
    key = f"ti-matches:{tenant.pk}:{stamp}"
    if use_cache:
        hit = cache.get(key)
        if hit is not None:
            return hit

    seen = _observables(tenant)
    found = feeds.match_many(seen.keys())
    rows = []
    for raw, entries in found.items():
        # Tor on a watchlist item is worth showing; Tor elsewhere is context, not a threat.
        where = list(dict.fromkeys(seen.get(raw, [])))
        if all(e.feed == "tor" for e in entries) and all(w.startswith("Endpoint agent") for w in where):
            continue
        verdict, score, reasons = feeds.verdict(entries)
        worst = min(entries, key=lambda e: SEV_RANK.get(e.severity, 9))
        t, _v = feeds.classify(raw)
        rows.append({
            "indicator": raw, "type": t or worst.ioc_type, "verdict": verdict, "score": score,
            "severity": worst.severity, "threat": worst.threat,
            "feeds": sorted({feeds.feed_name(e.feed) for e in entries}),
            "where": where[:6], "where_count": len(where),
            "context": worst.context if worst.feed == "cisa_kev" else {},
        })
    rows.sort(key=lambda r: (SEV_RANK.get(r["severity"], 9), -r["score"], r["indicator"]))
    try:
        _watchlist_sightings(tenant)
    except Exception:
        pass
    cache.set(key, rows, 300)
    return rows


def split_dismissed(tenant, rows):
    """(visible rows, dismissed rows). Dismissed rows get a 'dismissal' key. Expired dismissals no longer hide."""
    from soc.models import ThreatDismissal
    active = {d.indicator: d for d in ThreatDismissal.objects.filter(tenant=tenant).select_related("dismissed_by")
              if d.active}
    shown, hidden = [], []
    for r in rows:
        d = active.get(r["indicator"])
        if d:
            hidden.append({**r, "dismissal": d})
        else:
            shown.append(r)
    return shown, hidden
