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


# Built-in sample report so the UI can be demoed with no tools installed.
DEMO_REPORT = {
    "total": 5,
    "counts": {"critical": 1, "high": 2, "medium": 1, "low": 1},
    "findings": [
        {"severity": "critical", "template_id": "CVE-2021-44228", "name": "Log4Shell RCE",
         "description": "Log4Shell (Log4j JNDI) remote code execution detected on target endpoint."},
        {"severity": "high", "template_id": "CVE-2022-26134", "name": "Confluence OGNL Injection",
         "description": "Atlassian Confluence OGNL injection vulnerability."},
        {"severity": "high", "template_id": "exposed-credentials", "name": "Default Credentials",
         "description": "Default administrative credentials accepted."},
        {"severity": "medium", "template_id": "cors-misconfiguration", "name": "Permissive CORS",
         "description": "CORS policy reflects arbitrary origins."},
        {"severity": "low", "template_id": "x-frame-options-missing", "name": "Missing X-Frame-Options",
         "description": "X-Frame-Options header absent (clickjacking risk)."},
    ],
}


def execute_scan(tool: str, target: str, options: dict | None = None) -> dict:
    """Run one scan synchronously and return a parsed report dict."""
    options = options or {}

    if tool == "demo":
        return dict(DEMO_REPORT)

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


def run_scan_async(scan_id: int, tool: str, target: str, options: dict | None = None):
    """Launch a scan in a daemon thread; the VulnScan row tracks progress."""
    options = options or {}

    def _worker():
        from django.db import connection
        from soc.models import VulnScan
        try:
            scan = VulnScan.objects.get(pk=scan_id)
            try:
                parsed = execute_scan(tool, target, options)
                apply_result(scan, parsed)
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
