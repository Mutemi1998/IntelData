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


def sync_tenant(tenant) -> dict:
    """Ingest every finished scan of a tenant, oldest first (safe to repeat)."""
    from soc.models import VulnScan
    total = {"scans": 0, "new": 0, "updated": 0, "reopened": 0, "fixed": 0}
    for scan in VulnScan.objects.filter(tenant=tenant, status="done").order_by("scanned_at", "pk"):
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
