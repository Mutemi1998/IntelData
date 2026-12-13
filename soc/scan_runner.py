"""
Vulnerability-scan execution.

``execute_scan`` dispatches a tool + target to the right client and returns a
normalised parsed report. ``run_scan_async`` runs it in a background thread and
updates the :class:`~soc.models.VulnScan` row as it progresses, so the web
request returns immediately and the UI polls for status.
"""
import logging
import threading

from django.utils import timezone

logger = logging.getLogger(__name__)


def execute_scan(tool: str, target: str, options: dict | None = None,
                 tenant=None, command: str | None = None) -> dict:
    """Run one scan synchronously and return a parsed report dict.

    Tools defined in ``soc.ScannerTool`` (editable in Settings → Scanner Tools)
    run through the generic engine in Docker. Without Docker, the original
    built-in clients below are used (they can fall back to local binaries).
    """
    options = options or {}
    from soc.models import ScannerTool
    from intergration.vulnerability import docker_runner, tool_engine
    from intergration.vulnerability.registry import use_docker

    row = ScannerTool.resolve(tool, tenant)
    if row is not None and row.runner == "docker":
        if use_docker() and docker_runner.docker_available():
            try:
                return tool_engine.run(row, target, options, command=command)
            except tool_engine.ToolError as exc:
                return {"error": str(exc)}
        if not row.builtin:
            return {"error": f"{row.name} needs Docker, which is not available on this host."}
    return _legacy_scan(tool, target, options)


def _legacy_scan(tool: str, target: str, options: dict) -> dict:

    if tool == "nuclei":
        from intergration.vulnerability.nuclei_client import scan_target
        return scan_target(target, severity=options.get("severity", "critical,high,medium"))

    if tool == "nikto":
        from intergration.vulnerability.nikto_client import scan_target
        return scan_target(target, ssl=options.get("ssl", target.startswith("https")))

    if tool == "testssl":
        from intergration.vulnerability.testssl_client import scan_host
        host = target.replace("https://", "").replace("http://", "").split("/")[0]
        port = 443 if target.startswith("https") else int(options.get("port", 443))
        return scan_host(host, port=port)

    if tool == "sqlmap":
        from intergration.vulnerability.sqlmap_client import scan_url
        return scan_url(target, level=int(options.get("level", 1)), risk=int(options.get("risk", 1)))

    if tool == "trivy":
        from intergration.vulnerability.trivy_client import scan_image, parse_trivy_report
        return parse_trivy_report(scan_image(target))

    if tool == "zap":
        from intergration.vulnerability import zap_client
        # Prefer an on-demand Docker baseline scan; fall back to a configured API.
        from intergration.vulnerability.registry import use_docker
        from intergration.vulnerability import docker_runner
        if use_docker() and docker_runner.docker_available():
            return zap_client.scan_target(target)
        client = zap_client.get_zap_client()
        if client:
            return client.get_alerts_summary(base_url=target)
        return {"error": "ZAP is unavailable: no Docker and no ZAP API integration configured."}

    if tool == "openvas":
        from intergration.vulnerability.openvas_client import get_openvas_client
        client = get_openvas_client()
        if client:
            return client.get_severity_summary()
        return {"error": "OpenVAS is not configured. Add an OpenVAS/GVM integration."}

    # ProjectDiscovery recon family + nmap (generic line-based runner).
    from intergration.vulnerability.generic_client import TOOL_SPECS, scan as generic_scan
    if tool in TOOL_SPECS:
        return generic_scan(tool, target)

    return {"error": f"Unknown tool '{tool}'."}


def _normalise_findings(parsed: dict) -> list:
    out = []
    for f in parsed.get("findings", []):
        if not isinstance(f, dict):
            continue
        f.setdefault("name", f.get("template_id", "Finding"))
        f.setdefault("template_id", f.get("name", ""))
        f.setdefault("description", "")
        f.setdefault("severity", "info")
        f.setdefault("references", f.get("reference", []))
        out.append(f)
    return out


def apply_result(scan, parsed: dict):
    """Write a parsed report onto a VulnScan row and save it."""
    if "error" in parsed:
        scan.status = "failed"
        scan.error_msg = str(parsed["error"])[:1000]
        # Keep the command and raw output so a broken custom command can be debugged.
        scan.report = {k: parsed[k] for k in ("command", "raw_output", "raw_stderr", "raw") if k in parsed}
        scan.save()
        return scan

    counts = parsed.get("counts", {})
    scan.status = "done"
    scan.critical = counts.get("critical", counts.get("Critical", 0))
    scan.high = counts.get("high", counts.get("High", 0))
    scan.medium = counts.get("medium", counts.get("Medium", 0))
    scan.low = counts.get("low", counts.get("Low", 0))
    scan.total = parsed.get("total", parsed.get("total_issues", sum(
        v for v in counts.values() if isinstance(v, int))))
    parsed["findings"] = _normalise_findings(parsed)
    scan.report = parsed
    scan.save()
    return scan


def after_scan(scan):
    """Settings-driven follow-ups once a scan has finished."""
    for step in (_record_brand_hits, _track_vulnerabilities, _auto_incident, _digest):
        try:
            step(scan)
        except Exception:  # pragma: no cover - never fail the scan over a follow-up
            logger.exception("Post-scan step %s failed for scan %s", step.__name__, scan.pk)


def _record_brand_hits(scan):
    """dnstwist-style tools: add look-alike domains to Brand Protection."""
    hits = (scan.report or {}).get("brand_hits") or []
    if scan.status != "done" or not hits:
        return
    from soc.models import BrandDomain
    from soc import tenant_config
    check_pt = tenant_config.get(scan.tenant, "scan_config").get("bp_phishtank_check")
    pt = None
    if check_pt:
        try:
            from intergration.brand_protection.phishtank_client import get_phishtank_client
            pt = get_phishtank_client()
        except Exception:
            pt = None
    for hit in hits[:500]:
        domain = (hit.get("domain") or "").strip().lower()
        if not domain:
            continue
        risk = hit.get("risk", "low")
        notes = ""
        bd, created = BrandDomain.objects.get_or_create(
            tenant=scan.tenant, domain=domain,
            defaults={"fuzzer_type": hit.get("fuzzer", "")[:100]},
        )
        if created and pt:
            try:
                r = pt.check_domain(domain)
                if r.get("in_database") and r.get("valid"):
                    risk, notes = "critical", "Listed on PhishTank."
            except Exception:
                pass
        bd.dns_a = ",".join(hit.get("dns_a", []) or [])[:100]
        bd.dns_mx = ",".join(hit.get("dns_mx", []) or [])[:255]
        bd.country = (hit.get("geoip") or hit.get("geoip_country") or "")[:100]
        bd.risk = risk if risk in dict(BrandDomain.RISK_CHOICES) else "low"
        if notes and notes not in bd.notes:
            bd.notes = (bd.notes + "\n" + notes).strip()
        bd.save()


def _track_vulnerabilities(scan):
    """Feed the findings into Vulnerability Management."""
    from soc.vuln_mgmt import ingest_scan
    ingest_scan(scan)


def _auto_incident(scan):
    """Open an incident when findings reach Settings → Alert Thresholds."""
    from datetime import timedelta
    from django.utils import timezone
    from soc import tenant_config, notify
    from soc.models import Incident, ScannerTool

    if scan.status != "done":
        return
    cfg = tenant_config.get(scan.tenant, "scan_config")
    threshold = cfg.get("incident_threshold", "high")
    order = tenant_config.SEVERITY_ORDER
    hits = [f for f in (scan.report or {}).get("findings", [])
            if tenant_config.severity_at_least(f.get("severity", "info"), threshold)]
    if not hits:
        return
    top = max((f.get("severity", "info") for f in hits), key=lambda s: order.index(s) if s in order else 0)

    tool = ScannerTool.resolve(scan.tool, scan.tenant)
    category = {"brand": "brand_abuse"}.get(getattr(tool, "category", ""), "vuln")
    title = f"{scan.get_tool_display()} findings on {scan.target}"[:300]

    window = int(cfg.get("dedup_window") or 0)
    if window and Incident.objects.filter(
        tenant=scan.tenant, title=title, status__in=["open", "investigating"],
        created_at__gte=timezone.now() - timedelta(minutes=window),
    ).exists():
        return
    try:
        from subscriptions.utils import within_incident_limit
        if not within_incident_limit(scan.tenant)[0]:
            return
    except Exception:
        pass

    lines = [f"- [{f.get('severity')}] {f.get('name') or f.get('template_id') or ''}: "
             f"{(f.get('description') or '')[:200]}" for f in hits[:25]]
    inc = Incident.objects.create(
        tenant=scan.tenant, title=title, severity=top if top in dict(Incident.SEVERITY_CHOICES) else "medium",
        category=category, affected_host=scan.target[:255], assigned_to=scan.initiated_by,
        detected_at=timezone.now(),
        description=(f"Auto-created from scan #{scan.pk} ({len(hits)} finding(s) at or above "
                     f"'{threshold}').\n\n" + "\n".join(lines)),
    )
    notify.notify_incident(inc)


def _digest(scan):
    from soc import notify
    notify.send_scan_digest(scan)


def run_scan_async(scan_id: int, tool: str, target: str, options: dict | None = None,
                   command: str | None = None):
    """Launch a scan in a daemon thread; the VulnScan row tracks progress."""
    options = options or {}

    def _worker():
        from django.db import connection
        from soc.models import VulnScan
        try:
            scan = VulnScan.objects.get(pk=scan_id)
            try:
                parsed = execute_scan(tool, target, options, tenant=scan.tenant, command=command)
                if parsed.get("command"):
                    scan.command = parsed["command"][:4000]
                apply_result(scan, parsed)
                after_scan(scan)
            except Exception as exc:  # pragma: no cover - defensive
                logger.exception("Scan %s failed", scan_id)
                scan.status = "failed"
                scan.error_msg = str(exc)[:1000]
                scan.save()
        finally:
            connection.close()

    t = threading.Thread(target=_worker, name=f"scan-{scan_id}", daemon=True)
    t.start()
    return t
