"""
Report engine.

Every report is built into one plain, JSON-safe structure:

    {"key", "title", "tenant", "generated_at", "period", "filters",
     "summary": [[label, value], ...],
     "sections": [{"title", "columns": [...], "rows": [[...], ...]}, ...]}

That structure is saved as a snapshot in report history and rendered to
HTML, PDF, Excel, CSV or JSON, so a past report downloads exactly as it was.
"""
import csv
import io
import json
import re
from collections import Counter
from datetime import datetime, timedelta

from django.utils import timezone

SEVERITIES = ["critical", "high", "medium", "low", "info"]
FORMATS = {
    "html": "View in browser",
    "pdf": "PDF",
    "xlsx": "Excel",
    "csv": "CSV",
    "json": "JSON",
}
PERIODS = [("1", "Last 24 hours"), ("7", "Last 7 days"), ("30", "Last 30 days"),
           ("90", "Last 90 days"), ("365", "Last 12 months"), ("0", "All time"),
           ("custom", "Custom range")]
MAX_ROWS = 20000


# ── Helpers ───────────────────────────────────────────────────────────────────

def _dt(value):
    if not value:
        return ""
    if isinstance(value, str):
        return value[:16].replace("T", " ")
    if timezone.is_aware(value):
        value = timezone.localtime(value)
    return value.strftime("%Y-%m-%d %H:%M")


_ANSI = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]|[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


def _s(value, limit=2000):
    """Plain text: lists joined, terminal colour codes and control characters removed."""
    if value is None:
        return ""
    if isinstance(value, (list, tuple)):
        value = ", ".join(str(v) for v in value)
    elif isinstance(value, dict):
        value = json.dumps(value)[:limit]
    return _ANSI.sub("", str(value))[:limit]


def _pct(part, whole):
    return f"{round(100 * part / whole)}%" if whole else "—"


def _sev_counts(values):
    c = Counter(values)
    return ", ".join(f"{s.title()} {c[s]}" for s in SEVERITIES if c.get(s)) or "None"


class Params:
    """Validated report filters taken from a GET/POST dict."""

    def __init__(self, data):
        get = data.get
        getlist = getattr(data, "getlist", lambda k: data.get(k) or [])
        self.period = get("period") or "30"
        self.start = self.end = None
        now = timezone.now()
        if self.period == "custom":
            self.start = _parse_date(get("start"))
            end = _parse_date(get("end"))
            self.end = end + timedelta(days=1) if end else None
        elif self.period != "0":
            try:
                self.start = now - timedelta(days=int(self.period))
            except ValueError:
                self.period, self.start = "30", now - timedelta(days=30)
        sev = getlist("severity")
        if isinstance(sev, str):
            sev = sev.split(",")
        self.severity = [s for s in sev if s in SEVERITIES]
        self.status = (get("status") or "").strip()
        self.tool = (get("tool") or "").strip()
        self.q = (get("q") or "").strip()[:100]
        ids = get("ids") or ""
        self.ids = [int(x) for x in str(ids).split(",") if x.strip().isdigit()][:500]
        self.include_raw = get("include_raw") in ("1", "on", "true", True)

    def to_dict(self):
        d = {"period": self.period, "severity": self.severity, "status": self.status,
             "tool": self.tool, "q": self.q, "ids": ",".join(map(str, self.ids)),
             "include_raw": "1" if self.include_raw else ""}
        if self.period == "custom":
            d["start"] = self.start.strftime("%Y-%m-%d") if self.start else ""
            d["end"] = (self.end - timedelta(days=1)).strftime("%Y-%m-%d") if self.end else ""
        return {k: v for k, v in d.items() if v}

    def window(self, qs, field):
        if self.start:
            qs = qs.filter(**{f"{field}__gte": self.start})
        if self.end:
            qs = qs.filter(**{f"{field}__lt": self.end})
        return qs

    def period_label(self):
        if self.period == "custom":
            a = self.start.strftime("%d %b %Y") if self.start else "the beginning"
            b = (self.end - timedelta(days=1)).strftime("%d %b %Y") if self.end else "today"
            return f"{a} – {b}"
        return dict(PERIODS).get(self.period, "Last 30 days")

    def filters_label(self):
        parts = []
        if self.severity:
            parts.append("Severity: " + ", ".join(s.title() for s in self.severity))
        if self.status:
            parts.append(f"Status: {self.status}")
        if self.tool:
            parts.append(f"Tool: {self.tool}")
        if self.q:
            parts.append(f'Search: "{self.q}"')
        if self.ids:
            parts.append(f"{len(self.ids)} selected run(s)")
        return " · ".join(parts)


def _parse_date(value):
    try:
        return timezone.make_aware(datetime.strptime(value, "%Y-%m-%d"))
    except (TypeError, ValueError):
        return None


def _section(title, columns, rows, note=""):
    rows = list(rows)
    truncated = len(rows) > MAX_ROWS
    return {"title": title, "columns": columns, "rows": rows[:MAX_ROWS],
            "note": note or (f"Showing the first {MAX_ROWS} rows." if truncated else "")}


# ── Report builders ───────────────────────────────────────────────────────────

def _incidents_qs(tenant, p):
    from soc.models import Incident
    qs = p.window(Incident.objects.filter(tenant=tenant), "created_at")
    if p.severity:
        qs = qs.filter(severity__in=p.severity)
    if p.status:
        qs = qs.filter(status=p.status)
    if p.q:
        from django.db.models import Q
        qs = qs.filter(Q(title__icontains=p.q) | Q(affected_host__icontains=p.q) | Q(description__icontains=p.q))
    return qs.select_related("assigned_to").order_by("-created_at")


def _mttr_hours(incidents):
    hours = [(i.resolved_at - (i.detected_at or i.created_at)).total_seconds() / 3600
             for i in incidents if i.resolved_at]
    return round(sum(hours) / len(hours), 1) if hours else None


def build_incidents(tenant, p, request=None):
    incs = list(_incidents_qs(tenant, p))
    status_c = Counter(i.status for i in incs)
    mttr = _mttr_hours(incs)
    summary = [
        ["Incidents", len(incs)],
        ["By severity", _sev_counts(i.severity for i in incs)],
        ["Open / investigating", status_c.get("open", 0) + status_c.get("investigating", 0)],
        ["Contained / resolved", status_c.get("contained", 0) + status_c.get("resolved", 0)],
        ["False positives", status_c.get("false_positive", 0)],
        ["Mean time to resolve", f"{mttr} h" if mttr is not None else "—"],
    ]
    rows = []
    for i in incs:
        ttr = round((i.resolved_at - (i.detected_at or i.created_at)).total_seconds() / 3600, 1) if i.resolved_at else ""
        rows.append([i.pk, i.title, i.severity, i.status, i.category, i.source_ip or "", i.affected_host,
                     i.mitre_tactic, i.mitre_technique,
                     (i.assigned_to.get_full_name() or i.assigned_to.username) if i.assigned_to else "",
                     _dt(i.detected_at), _dt(i.created_at), _dt(i.resolved_at), ttr])
    by_cat = Counter(i.category for i in incs)
    return summary, [
        _section("Incidents", ["ID", "Title", "Severity", "Status", "Category", "Source IP", "Affected host",
                               "MITRE tactic", "MITRE technique", "Assigned to", "Detected", "Created",
                               "Resolved", "Hours to resolve"], rows),
        _section("By category", ["Category", "Incidents"], sorted(by_cat.items(), key=lambda x: -x[1])),
    ]


def build_sla(tenant, p, request=None):
    incs = [i for i in _incidents_qs(tenant, p) if hasattr(i, "sla")]
    ack_known = [i for i in incs if i.sla.ack_met is not None]
    res_known = [i for i in incs if i.sla.resolve_met is not None]
    ack_ok = sum(1 for i in ack_known if i.sla.ack_met)
    res_ok = sum(1 for i in res_known if i.sla.resolve_met)
    summary = [
        ["Incidents with an SLA", len(incs)],
        ["Acknowledged on time", f"{ack_ok}/{len(ack_known)} ({_pct(ack_ok, len(ack_known))})"],
        ["Resolved on time", f"{res_ok}/{len(res_known)} ({_pct(res_ok, len(res_known))})"],
    ]
    yn = lambda v: "" if v is None else ("Met" if v else "Breached")
    rows = [[i.pk, i.title, i.severity, i.status, _dt(i.created_at), _dt(i.sla.ack_deadline), _dt(i.sla.ack_at),
             yn(i.sla.ack_met), _dt(i.sla.resolve_deadline), _dt(i.resolved_at), yn(i.sla.resolve_met)]
            for i in incs]
    return summary, [_section("SLA compliance", ["ID", "Title", "Severity", "Status", "Created", "Ack due",
                                                 "Acknowledged", "Ack SLA", "Resolve due", "Resolved",
                                                 "Resolve SLA"], rows)]


def _scans_qs(tenant, p):
    from soc.models import VulnScan
    qs = VulnScan.objects.filter(tenant=tenant)
    if p.ids:
        qs = qs.filter(pk__in=p.ids)
    else:
        qs = p.window(qs, "created_at")
    if p.tool:
        qs = qs.filter(tool=p.tool)
    if p.status:
        qs = qs.filter(status=p.status)
    if p.q:
        qs = qs.filter(target__icontains=p.q)
    return qs.select_related("initiated_by").order_by("-created_at")


def _tool_names(tenant):
    from soc.models import ScannerTool
    try:
        return {t.key: t.name for t in ScannerTool.for_tenant(tenant)}
    except Exception:
        return {}


def build_scans(tenant, p, request=None):
    names = _tool_names(tenant)
    scans = list(_scans_qs(tenant, p))
    runs, findings, raw = [], [], []
    for s in scans:
        tool = names.get(s.tool, s.tool)
        runs.append([s.pk, tool, s.target, s.status, s.critical, s.high, s.medium, s.low, s.total,
                     s.initiated_by.username if s.initiated_by else "scheduler", _dt(s.created_at),
                     _s(s.command or (s.report or {}).get("command", ""), 500), _s(s.error_msg, 300)])
        report = s.report if isinstance(s.report, dict) else {}
        for f in report.get("findings", []) or []:
            if not isinstance(f, dict):
                continue
            sev = (f.get("severity") or "info").lower()
            if p.severity and sev not in p.severity:
                continue
            refs = f.get("references") or f.get("reference") or ""
            findings.append([
                s.pk, tool, s.target, sev,
                _s(f.get("template_id") or f.get("id") or f.get("cve_id") or ""),
                _s(f.get("name") or f.get("finding") or ""),
                _s(f.get("description") or f.get("finding") or "", 1000),
                _s(f.get("matched_at") or f.get("url") or f.get("host") or ""),
                _s(f.get("cve_id") or ""), _s(f.get("cvss_score") or ""),
                _s(f.get("solution") or "", 600), _s(refs, 600),
            ])
        if p.include_raw:
            out = report.get("raw_output") or report.get("raw") or ""
            err = report.get("raw_stderr") or ""
            raw.append([s.pk, tool, s.target, _s(out, 32000), _s(err, 4000)])
    sev_rank = {s: i for i, s in enumerate(SEVERITIES)}
    findings.sort(key=lambda r: (sev_rank.get(r[3], 9), r[0]))
    summary = [
        ["Tool runs", len(scans)],
        ["Completed / failed", f"{sum(1 for s in scans if s.status == 'done')} / "
                               f"{sum(1 for s in scans if s.status == 'failed')}"],
        ["Findings", len(findings)],
        ["By severity", _sev_counts(r[3] for r in findings)],
        ["Targets", len({s.target for s in scans})],
        ["Tools used", ", ".join(sorted({names.get(s.tool, s.tool) for s in scans})) or "—"],
    ]
    sections = [
        _section("Tool runs", ["Run ID", "Tool", "Target", "Status", "Critical", "High", "Medium", "Low",
                               "Total", "Run by", "Started", "Command", "Error"], runs),
        _section("Findings", ["Run ID", "Tool", "Target", "Severity", "ID / template", "Name", "Description",
                              "Location", "CVE", "CVSS", "Solution", "References"], findings),
    ]
    if p.include_raw:
        sections.append(_section("Raw output", ["Run ID", "Tool", "Target", "Output", "Errors"], raw))
    return summary, sections


def build_siem(tenant, p, request=None):
    from soc.models import SIEMAlert
    qs = p.window(SIEMAlert.objects.filter(tenant=tenant), "created_at")
    if p.severity:
        qs = qs.filter(severity__in=p.severity)
    if p.status == "acknowledged":
        qs = qs.filter(acknowledged=True)
    elif p.status == "unacknowledged":
        qs = qs.filter(acknowledged=False)
    if p.q:
        from django.db.models import Q
        qs = qs.filter(Q(rule_desc__icontains=p.q) | Q(agent_name__icontains=p.q) | Q(rule_id=p.q))
    alerts = list(qs.order_by("-timestamp", "-created_at")[:MAX_ROWS])
    top_rules = Counter((a.rule_id, a.rule_desc) for a in alerts).most_common(15)
    top_agents = Counter(a.agent_name or "—" for a in alerts).most_common(15)
    summary = [
        ["Alerts", len(alerts)],
        ["By severity", _sev_counts(a.severity for a in alerts)],
        ["Unacknowledged", sum(1 for a in alerts if not a.acknowledged)],
        ["Agents reporting", len({a.agent_name for a in alerts if a.agent_name})],
    ]
    return summary, [
        _section("Top rules", ["Rule ID", "Description", "Alerts"], [[r, d, n] for (r, d), n in top_rules]),
        _section("Top agents", ["Agent", "Alerts"], top_agents),
        _section("Alerts", ["Time", "Severity", "Level", "Rule ID", "Description", "Agent", "Source IP",
                            "Acknowledged", "Log"],
                 [[_dt(a.timestamp or a.created_at), a.severity, a.level, a.rule_id, a.rule_desc, a.agent_name,
                   a.source_ip or "", "Yes" if a.acknowledged else "No", _s(a.full_log, 500)] for a in alerts]),
    ]


def _wazuh_agents(tenant):
    from intergration.wazuh.client import get_platform_wazuh_client
    from intergration.wazuh.groups import get_or_create_tenant_group
    client = get_platform_wazuh_client()
    if client is None:
        return None, None
    group = get_or_create_tenant_group(tenant)
    resp = client.get("/agents", params={"group": group, "limit": 5000,
                                         "select": "id,name,ip,status,os.name,os.version,os.platform,version,"
                                                   "lastKeepAlive,dateAdd,group"})
    return client, (resp.get("data", {}).get("affected_items", []) if isinstance(resp, dict) else [])


def build_agents(tenant, p, request=None):
    client, agents = _wazuh_agents(tenant)
    if agents is None:
        return [["Status", "Wazuh is not connected"]], []
    if p.status:
        agents = [a for a in agents if a.get("status") == p.status]
    if p.q:
        agents = [a for a in agents if p.q.lower() in (a.get("name", "") + a.get("ip", "")).lower()]
    c = Counter(a.get("status") for a in agents)
    osc = Counter((a.get("os") or {}).get("name", "Unknown") for a in agents)
    summary = [["Agents", len(agents)], ["Active", c.get("active", 0)], ["Disconnected", c.get("disconnected", 0)],
               ["Never connected", c.get("never_connected", 0)], ["Pending", c.get("pending", 0)]]
    rows = [[a.get("id"), a.get("name"), a.get("ip"), a.get("status"),
             (a.get("os") or {}).get("name", ""), (a.get("os") or {}).get("version", ""),
             a.get("version", ""), _dt(a.get("lastKeepAlive", "")), _dt(a.get("dateAdd", ""))] for a in agents]
    return summary, [
        _section("Endpoints", ["Agent ID", "Name", "IP", "Status", "OS", "OS version", "Agent version",
                               "Last seen", "Enrolled"], rows),
        _section("By operating system", ["OS", "Agents"], osc.most_common()),
    ]


def build_compliance(tenant, p, request=None):
    from soc.models import PatchStatus
    patches = list(PatchStatus.objects.filter(tenant=tenant).order_by("hostname"))
    sca_rows = []
    client, agents = _wazuh_agents(tenant)
    for a in (agents or [])[:200]:
        try:
            resp = client.get(f"/sca/{a['id']}")
            for pol in resp.get("data", {}).get("affected_items", []):
                sca_rows.append([a.get("name"), pol.get("name") or pol.get("policy_id"), pol.get("pass", 0),
                                 pol.get("fail", 0), pol.get("invalid", 0), f"{pol.get('score', 0)}%",
                                 _dt(pol.get("end_scan", ""))])
        except Exception:
            continue
    scores = [r[5] for r in sca_rows]
    avg = round(sum(int(s.rstrip("%")) for s in scores) / len(scores)) if scores else None
    summary = [
        ["Hosts tracked", len(patches) or len(agents or [])],
        ["Hosts needing patches", sum(1 for x in patches if x.status in ("missing", "pending"))],
        ["Known CVEs", sum(x.cve_count for x in patches)],
        ["Average CIS/SCA score", f"{avg}%" if avg is not None else "—"],
    ]
    return summary, [
        _section("Configuration assessment (SCA)", ["Host", "Policy", "Passed", "Failed", "Not applicable",
                                                    "Score", "Last scan"], sca_rows),
        _section("Patch status", ["Agent ID", "Host", "Platform", "OS version", "Status", "CVEs", "SCA score",
                                  "Last sync"],
                 [[x.agent_id, x.hostname, x.os_platform, x.os_version, x.status, x.cve_count,
                   x.sca_score if x.sca_score is not None else "", _dt(x.last_sync)] for x in patches]),
    ]


def build_brand(tenant, p, request=None):
    from soc.models import BrandDomain
    qs = p.window(BrandDomain.objects.filter(tenant=tenant), "first_seen")
    if p.severity:
        qs = qs.filter(risk__in=p.severity)
    if p.status:
        qs = qs.filter(status=p.status)
    if p.q:
        qs = qs.filter(domain__icontains=p.q)
    doms = list(qs.order_by("-first_seen"))
    summary = [["Look-alike domains", len(doms)], ["By risk", _sev_counts(d.risk for d in doms)],
               ["With mail servers (MX)", sum(1 for d in doms if d.dns_mx)],
               ["Resolving (A record)", sum(1 for d in doms if d.dns_a)]]
    return summary, [_section("Look-alike domains", ["Domain", "Risk", "Status", "Technique", "A record", "MX",
                                                    "Registrar", "Country", "First seen", "Last seen", "Notes"],
                              [[d.domain, d.risk, d.status, d.fuzzer_type, d.dns_a, d.dns_mx, d.registrar,
                                d.country, _dt(d.first_seen), _dt(d.last_seen), d.notes] for d in doms])]


def build_uptime(tenant, p, request=None):
    from soc.models import MonitorCheck
    checks = list(MonitorCheck.objects.filter(tenant=tenant).order_by("name"))
    if p.status:
        checks = [c for c in checks if c.status == p.status]
    c = Counter(x.status for x in checks)
    ms = [x.response_ms for x in checks if x.response_ms is not None]
    summary = [["Checks", len(checks)], ["Up", c.get("up", 0)], ["Down", c.get("down", 0)],
               ["Degraded", c.get("degraded", 0)],
               ["Average response", f"{round(sum(ms) / len(ms))} ms" if ms else "—"]]
    return summary, [_section("Monitors", ["Name", "Target", "Type", "Status", "Response (ms)", "Last check"],
                              [[x.name, x.target, x.get_check_type_display(), x.status,
                                x.response_ms if x.response_ms is not None else "", _dt(x.last_check)]
                               for x in checks])]


def build_containers(tenant, p, request=None):
    from soc.models import ContainerScan
    scans = list(p.window(ContainerScan.objects.filter(tenant=tenant), "created_at").order_by("-created_at"))
    summary = [["Images scanned", len({s.image for s in scans})], ["Scans", len(scans)],
               ["Critical", sum(s.critical for s in scans)], ["High", sum(s.high for s in scans)]]
    return summary, [_section("Container scans", ["Image", "Status", "Critical", "High", "Medium", "Low",
                                                 "Total", "Scanned"],
                              [[s.image, s.status, s.critical, s.high, s.medium, s.low, s.total, _dt(s.scanned_at)]
                               for s in scans])]


def build_ioc(tenant, p, request=None):
    from soc.models import IOCWatchlist
    qs = IOCWatchlist.objects.filter(tenant=tenant)
    if p.severity:
        qs = qs.filter(severity__in=p.severity)
    if p.q:
        qs = qs.filter(value__icontains=p.q)
    iocs = list(qs.order_by("-hit_count", "-created_at"))
    summary = [["Indicators", len(iocs)], ["Active", sum(1 for i in iocs if i.active)],
               ["With hits", sum(1 for i in iocs if i.hit_count)], ["Total hits", sum(i.hit_count for i in iocs)]]
    return summary, [_section("IOC watchlist", ["Type", "Value", "Severity", "Source", "Active", "Hits",
                                               "Last hit", "Added", "Description"],
                              [[i.get_ioc_type_display(), i.value, i.severity, i.source,
                                "Yes" if i.active else "No", i.hit_count, _dt(i.last_hit), _dt(i.created_at),
                                i.description] for i in iocs])]


def build_backups(tenant, p, request=None):
    from soc.models import BackupJob
    jobs = list(BackupJob.objects.filter(tenant=tenant).order_by("name"))
    c = Counter(j.status for j in jobs)
    summary = [["Backup jobs", len(jobs)], ["Failed", c.get("failed", 0)],
               ["Restore-verified", sum(1 for j in jobs if j.verified)],
               ["Total size", f"{round(sum(j.size_gb or 0 for j in jobs), 1)} GB"]]
    return summary, [_section("Backup jobs", ["Name", "Target", "Destination", "Status", "Size (GB)",
                                             "Duration (min)", "Last run", "Next run", "Verified", "Error"],
                              [[j.name, j.target, j.destination, j.status, j.size_gb or "", j.duration_min or "",
                                _dt(j.last_run), _dt(j.next_run), "Yes" if j.verified else "No", j.error_msg]
                               for j in jobs])]


def build_audit(tenant, p, request=None):
    from soc.models import AuditLog
    qs = p.window(AuditLog.objects.filter(tenant=tenant), "created_at").select_related("user")
    if p.q:
        from django.db.models import Q
        qs = qs.filter(Q(detail__icontains=p.q) | Q(user__username__icontains=p.q))
    logs = list(qs.order_by("-created_at")[:MAX_ROWS])
    by_action = Counter(l.get_action_display() for l in logs).most_common()
    summary = [["Events", len(logs)], ["Users", len({l.user_id for l in logs if l.user_id})]]
    return summary, [
        _section("Activity by type", ["Action", "Events"], by_action),
        _section("Audit trail", ["Time", "User", "Action", "Detail", "IP"],
                 [[_dt(l.created_at), l.user.username if l.user else "system", l.get_action_display(),
                   l.detail, getattr(l, "ip_address", "") or ""] for l in logs]),
    ]


def build_executive(tenant, p, request=None):
    from soc.models import TenantRiskScore, MonitorCheck
    summary = []
    try:
        risk = TenantRiskScore.compute(tenant)
        summary.append(["Risk score", f"{risk.score}/100 (grade {risk.grade})"])
    except Exception:
        risk = None
    inc_sum, inc_secs = build_incidents(tenant, p)
    scan_sum, scan_secs = build_scans(tenant, Params({**p.to_dict(), "severity": ["critical", "high"]}))
    siem_sum, siem_secs = build_siem(tenant, p)
    try:
        ag_sum, _ = build_agents(tenant, Params({}))
    except Exception:
        ag_sum = [["Agents", "—"]]
    d = lambda s: dict((k, v) for k, v in s)
    summary += [
        ["Incidents (period)", d(inc_sum)["Incidents"]],
        ["Incidents by severity", d(inc_sum)["By severity"]],
        ["Open incidents", d(inc_sum)["Open / investigating"]],
        ["Mean time to resolve", d(inc_sum)["Mean time to resolve"]],
        ["SIEM alerts", d(siem_sum)["Alerts"]],
        ["Tool runs", d(scan_sum)["Tool runs"]],
        ["Critical / high findings", d(scan_sum)["Findings"]],
        ["Endpoints active", f"{d(ag_sum).get('Active', '—')} of {d(ag_sum).get('Agents', '—')}"],
        ["Monitors down now", MonitorCheck.objects.filter(tenant=tenant, status="down").count()],
    ]
    sections = []
    if risk is not None:
        sections.append(_section("Risk score breakdown", ["Area", "Points"], [
            ["Incidents", risk.incident_pts], ["Monitoring", risk.monitor_pts],
            ["Patching", risk.patch_pts], ["Brand", risk.brand_pts]]))
    open_incs = [r for r in inc_secs[0]["rows"] if r[3] in ("open", "investigating")][:15]
    sections.append(_section("Open incidents", inc_secs[0]["columns"][:6], [r[:6] for r in open_incs]))
    sections.append(_section("Top critical & high findings", scan_secs[1]["columns"][:8],
                             [r[:8] for r in scan_secs[1]["rows"][:25]]))
    sections.append(siem_secs[0])
    return summary, sections


def build_threat_intel(tenant, p, request=None):
    from datetime import timedelta as _td
    from soc.models import IOCWatchlist, ThreatFeedEntry, ThreatFeedStatus
    from intergration.threat_intel import correlate, feeds
    matches, _dismissed = correlate.split_dismissed(tenant, correlate.environment_matches(tenant))
    if p.severity:
        matches = [r for r in matches if r["severity"] in p.severity]
    watch = list(IOCWatchlist.objects.filter(tenant=tenant).order_by("-hit_count", "-created_at"))
    hits = feeds.match_many([w.value for w in watch])
    cutoff = (timezone.now() - _td(days=30)).strftime("%Y-%m-%d")
    kev = sorted([e for e in ThreatFeedEntry.objects.filter(feed="cisa_kev").values("value", "threat", "context")
                  if (e["context"].get("date_added") or "") >= cutoff],
                 key=lambda e: e["context"].get("date_added") or "", reverse=True)
    env_cves = {r["indicator"] for r in matches if r["type"] == "cve"}
    summary = [
        ["Threats in your environment", len(matches)],
        ["Malicious", sum(1 for r in matches if r["verdict"] == "malicious")],
        ["Exploited CVEs found in your scans", len(env_cves)],
        ["Watchlist indicators", len(watch)],
        ["Watchlist items in threat feeds", sum(1 for w in watch if hits.get(w.value))],
        ["Live indicators tracked", ThreatFeedEntry.objects.count()],
        ["Feeds healthy", f"{ThreatFeedStatus.objects.filter(status='ok').count()} of {len(feeds.FEEDS)}"],
    ]
    return summary, [
        _section("Threats in your environment", ["Indicator", "Type", "Verdict", "Score", "Severity", "Threat",
                                                 "Feeds", "Where seen"],
                 [[r["indicator"], r["type"], r["verdict"], r["score"], r["severity"], r["threat"],
                   ", ".join(r["feeds"]), "; ".join(r["where"])] for r in matches]),
        _section("Exploited vulnerabilities added in 30 days (CISA KEV)",
                 ["CVE", "Product", "Vulnerability", "Added", "Fix by", "Ransomware", "In your scans"],
                 [[k["value"], k["threat"], k["context"].get("name", ""), k["context"].get("date_added", ""),
                   k["context"].get("due", ""), "Yes" if k["context"].get("ransomware") else "",
                   "YES" if k["value"] in env_cves else ""] for k in kev]),
        _section("IOC watchlist", ["Type", "Indicator", "Severity", "Active", "In feeds", "Sightings (30d)",
                                   "Last sighting", "Description"],
                 [[w.get_ioc_type_display(), w.value, w.severity, "Yes" if w.active else "No",
                   ", ".join(sorted({feeds.feed_name(e.feed) for e in hits.get(w.value, [])})), w.hit_count,
                   _dt(w.last_hit), w.description] for w in watch]),
    ]


# key → (title, description, builder, filters it understands, permission)
REPORTS = {
    "executive":  ("Executive summary", "One-page security posture: risk score, incidents, alerts, findings, "
                   "endpoints and uptime.", build_executive, ["period"], "view"),
    "incidents":  ("Incident report", "Every incident with severity, status, MITRE mapping, owner and "
                   "time to resolve.", build_incidents, ["period", "severity", "status", "q"], "view"),
    "sla":        ("SLA compliance", "Acknowledgement and resolution targets met or breached, per incident.",
                   build_sla, ["period", "severity", "status"], "view"),
    "scans":      ("Vulnerability & scan results", "Tool runs and every finding, with CVE, CVSS, location and "
                   "fix.", build_scans, ["period", "severity", "status", "tool", "q", "ids", "include_raw"],
                   "view"),
    "siem":       ("SIEM alert report", "Wazuh alerts with top rules and noisiest endpoints.", build_siem,
                   ["period", "severity", "status", "q"], "view"),
    "agents":     ("Endpoint inventory", "Every enrolled agent: OS, version, status and last seen.",
                   build_agents, ["status", "q"], "view"),
    "compliance": ("Compliance & patching", "CIS/SCA configuration scores and patch status per host.",
                   build_compliance, [], "view"),
    "brand":      ("Brand protection", "Look-alike and phishing domains with risk, DNS and registrar.",
                   build_brand, ["period", "severity", "status", "q"], "view"),
    "uptime":     ("Uptime & monitoring", "Monitored services, current status and response times.",
                   build_uptime, ["status"], "view"),
    "containers": ("Container security", "Image scan results by severity.", build_containers, ["period"],
                   "view"),
    "threat_intel": ("Threat intelligence", "Known-bad indicators in your environment, newly exploited CVEs "
                     "and your IOC watchlist.", build_threat_intel, ["severity"], "view"),
    "ioc":        ("Threat intel watchlist", "Indicators of compromise and how often they were seen.",
                   build_ioc, ["severity", "q"], "view"),
    "backups":    ("Backup status", "Backup jobs, sizes, failures and restore verification.", build_backups, [],
                   "view"),
    "audit":      ("Audit log", "Who did what and when, for compliance evidence.", build_audit,
                   ["period", "q"], "manage_users"),
}

STATUS_OPTIONS = {
    "incidents": ["open", "investigating", "contained", "resolved", "false_positive"],
    "sla": ["open", "investigating", "contained", "resolved", "false_positive"],
    "scans": ["done", "failed", "running"],
    "siem": ["unacknowledged", "acknowledged"],
    "agents": ["active", "disconnected", "never_connected", "pending"],
    "brand": ["new", "confirmed", "monitoring", "takedown_requested", "taken_down", "false_positive"],
    "uptime": ["up", "down", "degraded", "unknown"],
}


def build(key, tenant, params, request=None):
    title, _desc, builder, _filters, _perm = REPORTS[key]
    p = params if isinstance(params, Params) else Params(params)
    summary, sections = builder(tenant, p, request)
    return {
        "key": key, "title": title, "tenant": str(tenant),
        "generated_at": _dt(timezone.now()),
        "period": p.period_label() if "period" in REPORTS[key][3] and not p.ids else "Current state",
        "filters": p.filters_label(),
        "summary": [[str(k), v if isinstance(v, (int, float)) else _s(v)] for k, v in summary],
        "sections": sections,
        "row_count": sum(len(s["rows"]) for s in sections),
    }


# ── Renderers ─────────────────────────────────────────────────────────────────

def filename(report, ext):
    stamp = report["generated_at"][:10]
    slug = "".join(ch if ch.isalnum() else "-" for ch in report["title"].lower()).strip("-")
    return f"intelData-{slug}-{stamp}.{ext}"


def to_json(report):
    return json.dumps(report, indent=2, default=str).encode()


def to_csv(report):
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow([report["title"], report["tenant"], report["period"], report["generated_at"]])
    if report["filters"]:
        w.writerow([report["filters"]])
    w.writerow([])
    w.writerow(["Summary"])
    w.writerows(report["summary"])
    for s in report["sections"]:
        w.writerow([])
        w.writerow([s["title"]])
        w.writerow(s["columns"])
        w.writerows(s["rows"])
    return ("﻿" + buf.getvalue()).encode("utf-8")  # BOM so Excel opens UTF-8 correctly


SEV_FILL = {"critical": "F8D7DA", "high": "FDE2C8", "medium": "FFF3CD", "low": "D1E7DD", "info": "E2E3E5"}


def to_xlsx(report):
    from openpyxl import Workbook
    from openpyxl.styles import Font, PatternFill, Alignment
    from openpyxl.utils import get_column_letter

    wb = Workbook()
    ws = wb.active
    ws.title = "Summary"
    ws.append([report["title"]])
    ws["A1"].font = Font(bold=True, size=14)
    ws.append([f"{report['tenant']} · {report['period']} · generated {report['generated_at']}"])
    if report["filters"]:
        ws.append([report["filters"]])
    ws.append([])
    for k, v in report["summary"]:
        ws.append([k, v])
        ws.cell(ws.max_row, 1).font = Font(bold=True)
    ws.column_dimensions["A"].width = 32
    ws.column_dimensions["B"].width = 60

    head_fill = PatternFill("solid", fgColor="1F2937")
    used = set()
    for s in report["sections"]:
        name = "".join(ch for ch in s["title"] if ch not in "[]:*?/\\")[:31] or "Data"
        while name in used:
            name = name[:28] + str(len(used))
        used.add(name)
        sh = wb.create_sheet(name)
        sh.append(s["columns"])
        for c in sh[1]:
            c.font = Font(bold=True, color="FFFFFF")
            c.fill = head_fill
        sev_col = next((i for i, c in enumerate(s["columns"]) if c.lower() in ("severity", "risk")), None)
        for row in s["rows"]:
            row = [_ANSI.sub("", v) if isinstance(v, str) else v for v in row]
            sh.append([("'" + v) if isinstance(v, str) and v[:1] in "=+-@" else v for v in row])
            if sev_col is not None:
                fill = SEV_FILL.get(str(row[sev_col]).lower())
                if fill:
                    sh.cell(sh.max_row, sev_col + 1).fill = PatternFill("solid", fgColor=fill)
        for i, col in enumerate(s["columns"], 1):
            width = max([len(str(col))] + [len(str(r[i - 1])) for r in s["rows"][:200] if i - 1 < len(r)])
            sh.column_dimensions[get_column_letter(i)].width = min(max(10, width + 2), 60)
        for row in sh.iter_rows(min_row=2):
            for c in row:
                c.alignment = Alignment(vertical="top", wrap_text=len(str(c.value or "")) > 60)
        sh.freeze_panes = "A2"
        if s["rows"]:
            sh.auto_filter.ref = sh.dimensions
    out = io.BytesIO()
    wb.save(out)
    return out.getvalue()


def to_pdf(report):
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import A4, landscape
    from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
    from reportlab.lib.units import mm
    from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, PageBreak
    from xml.sax.saxutils import escape

    styles = getSampleStyleSheet()
    cell = ParagraphStyle("cell", parent=styles["BodyText"], fontSize=7, leading=8.5)
    head = ParagraphStyle("head", parent=cell, textColor=colors.white, fontName="Helvetica-Bold")
    sev_colors = {k: colors.HexColor("#" + v) for k, v in SEV_FILL.items()}
    page_w = landscape(A4)[0] - 24 * mm
    pdf_rows = 2000

    out = io.BytesIO()
    doc = SimpleDocTemplate(out, pagesize=landscape(A4), leftMargin=12 * mm, rightMargin=12 * mm,
                            topMargin=12 * mm, bottomMargin=14 * mm, title=report["title"], author="IntelData SOC")

    def footer(canvas, d):
        canvas.saveState()
        canvas.setFont("Helvetica", 7)
        canvas.setFillColor(colors.grey)
        canvas.drawString(12 * mm, 7 * mm, f"IntelData SOC · {report['tenant']} · {report['title']} · "
                                           f"generated {report['generated_at']} · Confidential")
        canvas.drawRightString(landscape(A4)[0] - 12 * mm, 7 * mm, f"Page {d.page}")
        canvas.restoreState()

    story = [Paragraph(escape(report["title"]), styles["Title"]),
             Paragraph(escape(f"{report['tenant']} · {report['period']}"
                              + (f" · {report['filters']}" if report["filters"] else "")), styles["Normal"]),
             Spacer(1, 6 * mm)]
    summ = Table([[Paragraph(f"<b>{escape(str(k))}</b>", cell), Paragraph(escape(str(v)), cell)]
                  for k, v in report["summary"]], colWidths=[70 * mm, page_w - 70 * mm])
    summ.setStyle(TableStyle([("GRID", (0, 0), (-1, -1), 0.3, colors.lightgrey),
                              ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#F3F4F6"))]))
    story += [summ, Spacer(1, 6 * mm)]

    for s in report["sections"]:
        story.append(Paragraph(escape(s["title"]), styles["Heading2"]))
        if not s["rows"]:
            story += [Paragraph("No data.", styles["Italic"]), Spacer(1, 4 * mm)]
            continue
        cols = s["columns"]
        rows = s["rows"][:pdf_rows]
        # Width by content, capped so wide text columns wrap instead of overflowing.
        lens = [min(60, max([len(str(c))] + [len(str(r[i])) for r in rows[:100] if i < len(r)])) for i, c in
                enumerate(cols)]
        widths = _fit_widths(lens, page_w, min_w=12 * mm)
        limit = 600 if len(cols) <= 6 else 300
        data = [[Paragraph(escape(str(c)), head) for c in cols]]
        data += [[Paragraph(escape(str(v)[:limit]), cell) for v in r] for r in rows]
        t = Table(data, colWidths=widths, repeatRows=1)
        st = [("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1F2937")),
              ("GRID", (0, 0), (-1, -1), 0.25, colors.lightgrey),
              ("VALIGN", (0, 0), (-1, -1), "TOP"),
              ("LEFTPADDING", (0, 0), (-1, -1), 3), ("RIGHTPADDING", (0, 0), (-1, -1), 3),
              ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#F9FAFB")])]
        sev_col = next((i for i, c in enumerate(cols) if c.lower() in ("severity", "risk")), None)
        if sev_col is not None:
            for ri, r in enumerate(rows, 1):
                col = sev_colors.get(str(r[sev_col]).lower())
                if col:
                    st.append(("BACKGROUND", (sev_col, ri), (sev_col, ri), col))
        t.setStyle(TableStyle(st))
        story.append(t)
        if len(s["rows"]) > pdf_rows:
            story.append(Paragraph(f"Showing {pdf_rows} of {len(s['rows'])} rows; download Excel or CSV for all.",
                                   styles["Italic"]))
        if s.get("note"):
            story.append(Paragraph(escape(s["note"]), styles["Italic"]))
        story.append(Spacer(1, 5 * mm))
    doc.build(story, onFirstPage=footer, onLaterPages=footer)
    return out.getvalue()


def _fit_widths(lens, total_w, min_w):
    """Column widths proportional to content, none narrower than min_w, summing to total_w."""
    lens = [max(1, n) for n in lens]
    fixed = set()
    while True:
        free_w = total_w - min_w * len(fixed)
        free_len = sum(n for i, n in enumerate(lens) if i not in fixed) or 1
        widths = [min_w if i in fixed else free_w * n / free_len for i, n in enumerate(lens)]
        small = {i for i, w in enumerate(widths) if w < min_w and i not in fixed}
        if not small or len(fixed) + len(small) >= len(lens):
            return [max(w, 1) for w in widths]
        fixed |= small


CONTENT_TYPES = {
    "pdf": "application/pdf",
    "xlsx": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
    "csv": "text/csv; charset=utf-8",
    "json": "application/json",
}
RENDERERS = {"pdf": to_pdf, "xlsx": to_xlsx, "csv": to_csv, "json": to_json}


def render(report, fmt):
    """(bytes, content_type, filename) for a downloadable format."""
    return RENDERERS[fmt](report), CONTENT_TYPES[fmt], filename(report, fmt)
