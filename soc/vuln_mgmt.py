"""
Vulnerability Management — turns scan findings into tracked vulnerabilities.

Every finished vulnerability scan is ingested: each finding becomes (or
updates) one ``Vulnerability`` row, de-duplicated by a fingerprint of
tool + target + issue + location. A finding that comes back after being fixed
is reopened; an open finding the same tool no longer reports on the same
target is marked fixed ("verified by rescan").
"""
import hashlib
import logging
import re
from datetime import timedelta

from django.db import transaction
from django.utils import timezone

logger = logging.getLogger(__name__)

SEVERITIES = ["critical", "high", "medium", "low", "info"]
_SEV_ALIASES = {"informational": "info", "unknown": "info", "none": "info",
                "moderate": "medium", "important": "high", "urgent": "critical"}
_CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}", re.I)
# Only these tool categories produce vulnerabilities (recon/brand/monitoring don't).
INGEST_CATEGORIES = {"vuln"}


def norm_severity(sev) -> str:
    s = str(sev or "info").strip().lower()
    s = _SEV_ALIASES.get(s, s)
    return s if s in SEVERITIES else "info"


def _as_list(v):
    if not v:
        return []
    if isinstance(v, (list, tuple)):
        return [str(x) for x in v if x]
    return [x.strip() for x in re.split(r"[\s,]+", str(v)) if x.strip()]


def finding_fields(f: dict, scan) -> dict:
    """Map one normalised scan finding onto Vulnerability fields."""
    title = (f.get("name") or f.get("template_id") or f.get("description")
             or (f"SQL injection in '{f['parameter']}'" if f.get("parameter") else "")
             or f.get("finding") or f.get("id") or "Finding")
    title = str(title).strip()[:300]
    location = str(f.get("matched_at") or f.get("url") or f.get("host") or f.get("parameter") or "")[:1000]
    refs = _as_list(f.get("references")) or _as_list(f.get("reference"))
    text = " ".join([title, str(f.get("template_id") or ""), str(f.get("description") or "")] + refs)
    cves = {c.upper() for c in _as_list(f.get("cve_id")) if _CVE_RE.fullmatch(c.strip())}
    cves |= {c.upper() for c in _CVE_RE.findall(text)}
    try:
        cvss = float(f.get("cvss_score") or f.get("cvss") or 0) or None
    except (TypeError, ValueError):
        cvss = None
    evidence = {k: f[k] for k in ("method", "payload", "injection_type", "parameter", "type",
                                  "cweid", "wascid", "tags", "finding") if f.get(k)}
    return {
        "title": title,
        "severity": norm_severity(f.get("severity")),
        "location": location,
        "template_id": str(f.get("template_id") or f.get("id") or "")[:200],
        "cve": ", ".join(sorted(cves))[:200],
        "cvss": cvss,
        "description": str(f.get("description") or "")[:5000],
        "solution": str(f.get("solution") or f.get("remediation") or "")[:5000],
        "references": refs[:20],
        "evidence": evidence,
    }


def fingerprint(tool: str, target: str, fields: dict) -> str:
    key = "|".join([tool.lower(), target.strip().lower(),
                    (fields["template_id"] or fields["title"]).lower(),
                    fields["location"].strip().lower()])
    return hashlib.sha256(key.encode("utf-8", "ignore")).hexdigest()


def due_for(severity: str, start=None):
    from soc.models import Vulnerability
    start = start or timezone.now()
    return (start + timedelta(days=Vulnerability.SLA_DAYS.get(severity, 90))).date()


def _should_ingest(scan) -> bool:
    from soc.models import ScannerTool
    if scan.status != "done":
        return False
    tool = ScannerTool.resolve(scan.tool, scan.tenant)
    return getattr(tool, "category", "vuln") in INGEST_CATEGORIES


def ingest_scan(scan, include_info: bool = False) -> dict:
    """Create/update Vulnerability rows from a finished scan. Returns counts."""
    from soc.models import Vulnerability

    stats = {"new": 0, "updated": 0, "reopened": 0, "fixed": 0}
    if not _should_ingest(scan) or (scan.report or {}).get("vm_ingested"):
        return stats
    findings = [f for f in (scan.report or {}).get("findings", []) if isinstance(f, dict)]
    seen_at = scan.scanned_at or timezone.now()
    seen = set()

    with transaction.atomic():
        for f in findings:
            fields = finding_fields(f, scan)
            if fields["severity"] == "info" and not include_info:
                continue
            fp = fingerprint(scan.tool, scan.target, fields)
            if fp in seen:
                continue
            seen.add(fp)
            v = Vulnerability.objects.select_for_update().filter(tenant=scan.tenant, fingerprint=fp).first()
            if v is None:
                Vulnerability.objects.create(
                    tenant=scan.tenant, fingerprint=fp, tool=scan.tool, target=scan.target[:500],
                    first_seen=seen_at, last_seen=seen_at, last_scan=scan,
                    due_date=due_for(fields["severity"], seen_at), **fields)
                stats["new"] += 1
                continue
            if v.last_seen > seen_at:
                continue  # an older scan: never roll a newer state back
            for k in ("title", "description", "solution", "references", "evidence", "cve", "cvss", "template_id"):
                if fields[k]:
                    setattr(v, k, fields[k])
            if fields["severity"] != v.severity:
                v.severity = fields["severity"]
            v.last_seen, v.last_scan = max(v.last_seen, seen_at), scan
            v.occurrences += 1
            if v.status == "fixed":
                v.status, v.resolved_at = "open", None
                v.reopened += 1
                v.due_date = due_for(v.severity, seen_at)
                v.notes = (v.notes + f"\n[{seen_at:%Y-%m-%d}] Reopened — seen again by scan #{scan.pk}.").strip()
                stats["reopened"] += 1
            else:
                stats["updated"] += 1
            v.save()

        # Active vulns this tool used to report on this target, but no longer does.
        gone = (Vulnerability.objects.filter(tenant=scan.tenant, tool=scan.tool, target=scan.target,
                                             status__in=Vulnerability.ACTIVE_STATUSES,
                                             last_seen__lt=seen_at)
                .exclude(fingerprint__in=seen))
        if not include_info:
            gone = gone.exclude(severity="info")
        for v in gone:
            v.status, v.resolved_at = "fixed", seen_at
            v.notes = (v.notes + f"\n[{seen_at:%Y-%m-%d}] Fixed — not found by rescan #{scan.pk}.").strip()
            v.save(update_fields=["status", "resolved_at", "notes", "updated_at"])
            stats["fixed"] += 1

        # Mark the scan so a re-sync never counts it twice.
        report = dict(scan.report or {})
        report["vm_ingested"] = True
        type(scan).objects.filter(pk=scan.pk).update(report=report)
        scan.report = report
    return stats


def scan_summary(tenant) -> dict:
    """Which finished scans feed Vulnerability Management, and which tools don't."""
    from soc.models import ScannerTool, VulnScan
    done = list(VulnScan.objects.filter(tenant=tenant, status="done").values_list("tool", flat=True))
    cats = {}
    for key in set(done):
        tool = ScannerTool.resolve(key, tenant)
        cats[key] = getattr(tool, "category", "vuln")
    vuln = [k for k in done if cats[k] in INGEST_CATEGORIES]
    names = lambda keys: sorted({ScannerTool.display_name(k, tenant.pk) for k in keys})
    vuln_tools = [t for t in ScannerTool.for_tenant(tenant, include_disabled=False)
                  if t.category in INGEST_CATEGORIES]
    return {"done": len(done), "vuln_scans": len(vuln), "other": len(done) - len(vuln),
            "other_tools": names(k for k in done if cats[k] not in INGEST_CATEGORIES),
            "vuln_tools": sorted(t.name for t in vuln_tools)[:10]}


def sync_tenant(tenant) -> dict:
    """Ingest every finished scan of a tenant, oldest first (safe to repeat)."""
    from soc.models import VulnScan
    total = {"scans": 0, "new": 0, "updated": 0, "reopened": 0, "fixed": 0}
    for scan in VulnScan.objects.filter(tenant=tenant, status="done").order_by("scanned_at", "pk"):
        if not _should_ingest(scan):
            continue
        try:
            s = ingest_scan(scan)
        except Exception:
            logger.exception("Vulnerability ingest failed for scan %s", scan.pk)
            continue
        total["scans"] += 1
        for k, n in s.items():
            total[k] += n
    return total


def kev_cves(cves) -> set:
    """CVE ids from ``cves`` that are on the CISA Known Exploited list."""
    from soc.models import ThreatFeedEntry
    cves = {c.upper() for c in cves if c}
    if not cves:
        return set()
    return set(ThreatFeedEntry.objects.filter(feed="cisa_kev", ioc_type="cve", value__in=cves)
               .values_list("value", flat=True))


# ── Endpoint vulnerabilities from Wazuh's Vulnerability Detector ────────────
WAZUH_TOOL = "wazuh"
WAZUH_SYNC_EVERY = 600   # seconds between automatic syncs per tenant


def sync_wazuh_vulnerabilities(tenant, force=False) -> dict:
    """
    Track every CVE Wazuh reports on the tenant's agents: one Vulnerability per
    agent + CVE + package. CVEs Wazuh no longer reports are marked fixed; ones
    that come back are reopened. Throttled unless ``force``.
    """
    from django.core.cache import cache
    from intergration.wazuh import indexer
    from intergration.wazuh.agents import get_agents
    from soc.models import Vulnerability

    stats = {"agents": 0, "new": 0, "updated": 0, "reopened": 0, "fixed": 0, "error": None}
    if not indexer.is_configured():
        stats["error"] = "not_configured"
        return stats
    key = f"wazuh-vuln-sync:{tenant.pk}"
    if not force and cache.get(key):
        return stats
    cache.set(key, 1, WAZUH_SYNC_EVERY)

    agents = {str(a.get("id")): a.get("name") or str(a.get("id")) for a in get_agents(tenant)
              if str(a.get("id")) != "000"}
    if not agents:
        return stats
    try:
        rows = indexer.agent_vulnerabilities(list(agents))
    except indexer.IndexerError as exc:
        stats["error"] = str(exc)
        return stats
    stats["agents"] = len(agents)
    now = timezone.now()
    seen = set()

    with transaction.atomic():
        existing = {v.fingerprint: v for v in Vulnerability.objects.select_for_update()
                    .filter(tenant=tenant, tool=WAZUH_TOOL)}
        new_rows = []
        for r in rows:
            target = agents.get(str(r["agent_id"]), r["agent_name"] or r["agent_id"])
            fp = hashlib.sha256(f"wazuh|{r['agent_id']}|{r['cve']}|{r['package']}|{r['path']}".lower()
                                .encode()).hexdigest()
            if fp in seen:
                continue
            seen.add(fp)
            fields = {
                "title": f"{r['cve']} in {r['package']} {r['version']}".strip()[:300],
                "severity": r["severity"] if r["severity"] in SEVERITIES else "info",
                "location": (r["path"] or f"{r['package']} {r['version']}")[:1000],
                "template_id": r["cve"][:200], "cve": r["cve"][:200] if _CVE_RE.fullmatch(r["cve"] or "") else "",
                "cvss": r["score"], "description": (r["description"] or "")[:5000],
                "solution": f"Update the {r['package']} package (installed {r['version']}) to a version that fixes {r['cve']}."[:5000],
                "references": [x for x in re.split(r"[\s,]+", r["reference"] or "") if x.startswith("http")][:20],
                "evidence": {"package": r["package"], "version": r["version"], "type": r["package_type"],
                             "agent_id": r["agent_id"], "published": r["published"], "detected": r["detected"]},
            }
            v = existing.get(fp)
            if v is None:
                new_rows.append(Vulnerability(tenant=tenant, fingerprint=fp, tool=WAZUH_TOOL, target=target[:500],
                                              first_seen=now, last_seen=now,
                                              due_date=due_for(fields["severity"], now), **fields))
                continue
            for k, val in fields.items():
                setattr(v, k, val)
            v.target, v.last_seen = target[:500], now
            if v.status == "fixed":
                v.status, v.resolved_at = "open", None
                v.reopened += 1
                v.due_date = due_for(v.severity, now)
                v.notes = (v.notes + f"\n[{now:%Y-%m-%d}] Reopened — Wazuh reports it again.").strip()
                stats["reopened"] += 1
            else:
                stats["updated"] += 1
            v.save()
        Vulnerability.objects.bulk_create(new_rows, batch_size=500, ignore_conflicts=True)
        stats["new"] = len(new_rows)

        # Only close findings on agents we actually got data for this time.
        live_agents = {str(r["agent_id"]) for r in rows}
        for fp, v in existing.items():
            if fp in seen or v.status not in Vulnerability.ACTIVE_STATUSES:
                continue
            if str(v.evidence.get("agent_id", "")) not in live_agents and str(v.evidence.get("agent_id", "")) in agents:
                continue   # agent returned no data at all this round: don't guess
            v.status, v.resolved_at = "fixed", now
            v.notes = (v.notes + f"\n[{now:%Y-%m-%d}] Fixed — Wazuh no longer reports it.").strip()
            v.save(update_fields=["status", "resolved_at", "notes", "updated_at"])
            stats["fixed"] += 1
    return stats
