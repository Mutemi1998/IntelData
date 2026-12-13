from django.db import models
from django.utils import timezone
from accounts.models import User
from intergration.vulnerability.tool_defaults import PARSER_CHOICES, CATEGORY_CHOICES


class Incident(models.Model):
    """
    SOC Incident — tracked per tenant (lives in tenant schema).
    """
    SEVERITY_CHOICES = [
        ("critical", "Critical"),
        ("high", "High"),
        ("medium", "Medium"),
        ("low", "Low"),
        ("info", "Info"),
    ]
    STATUS_CHOICES = [
        ("open", "Open"),
        ("investigating", "Investigating"),
        ("contained", "Contained"),
        ("resolved", "Resolved"),
        ("false_positive", "False Positive"),
    ]
    CATEGORY_CHOICES = [
        ("intrusion", "Intrusion Attempt"),
        ("malware", "Malware"),
        ("phishing", "Phishing"),
        ("dos", "Denial of Service"),
        ("data_exfil", "Data Exfiltration"),
        ("insider", "Insider Threat"),
        ("vuln", "Vulnerability Exploited"),
        ("brand_abuse", "Brand Abuse"),
        ("other", "Other"),
    ]

    # Row-level tenancy: every incident belongs to exactly one tenant.
    tenant      = models.ForeignKey(
        "customers.Tenant", null=True, blank=True,
        on_delete=models.CASCADE, related_name="incidents",
    )
    title       = models.CharField(max_length=300)
    description = models.TextField(blank=True)
    severity    = models.CharField(max_length=20, choices=SEVERITY_CHOICES, default="medium")
    status      = models.CharField(max_length=30, choices=STATUS_CHOICES, default="open")
    category    = models.CharField(max_length=30, choices=CATEGORY_CHOICES, default="other")

    # Source references
    wazuh_alert_id  = models.CharField(max_length=100, blank=True, help_text="Wazuh alert ID if from SIEM")
    source_ip       = models.GenericIPAddressField(null=True, blank=True)
    affected_host   = models.CharField(max_length=255, blank=True)
    mitre_tactic    = models.CharField(max_length=100, blank=True)
    mitre_technique = models.CharField(max_length=100, blank=True)

    # Assignment
    assigned_to = models.ForeignKey(
        User, null=True, blank=True, on_delete=models.SET_NULL, related_name="incidents"
    )

    # Timestamps
    detected_at = models.DateTimeField(null=True, blank=True)
    resolved_at = models.DateTimeField(null=True, blank=True)
    created_at  = models.DateTimeField(auto_now_add=True)
    updated_at  = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ["-created_at"]

    def __str__(self):
        return f"[{self.severity.upper()}] {self.title}"


class IncidentComment(models.Model):
    """Timeline comment / update on an Incident."""
    incident   = models.ForeignKey(Incident, on_delete=models.CASCADE, related_name="comments")
    author     = models.ForeignKey(User, on_delete=models.SET_NULL, null=True)
    body       = models.TextField()
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["created_at"]

    def __str__(self):
        return f"Comment on {self.incident} by {self.author}"


class BrandDomain(models.Model):
    """
    Suspected brand-abuse domain found by dnstwist or manual entry.
    Lives in the public schema (shared), tagged by tenant.
    """
    STATUS_CHOICES = [
        ("new", "New"),
        ("confirmed", "Confirmed Abuse"),
        ("takedown_requested", "Takedown Requested"),
        ("taken_down", "Taken Down"),
        ("false_positive", "False Positive"),
        ("monitoring", "Monitoring"),
    ]
    RISK_CHOICES = [
        ("critical", "Critical"),
        ("high", "High"),
        ("medium", "Medium"),
        ("low", "Low"),
    ]

    tenant      = models.ForeignKey("customers.Tenant", on_delete=models.CASCADE, related_name="brand_domains")
    domain      = models.CharField(max_length=255)
    fuzzer_type = models.CharField(max_length=100, blank=True, help_text="dnstwist fuzzer name")
    dns_a       = models.CharField(max_length=100, blank=True)
    dns_mx      = models.CharField(max_length=255, blank=True)
    registrar   = models.CharField(max_length=255, blank=True)
    country     = models.CharField(max_length=100, blank=True)
    risk        = models.CharField(max_length=20, choices=RISK_CHOICES, default="low")
    status      = models.CharField(max_length=30, choices=STATUS_CHOICES, default="new")
    notes       = models.TextField(blank=True)
    first_seen  = models.DateTimeField(auto_now_add=True)
    last_seen   = models.DateTimeField(auto_now=True)

    class Meta:
        unique_together = ("tenant", "domain")
        ordering = ["-first_seen"]

    def __str__(self):
        return f"{self.domain} [{self.risk}] — {self.tenant}"


class MonitorCheck(models.Model):
    """
    Result of a monitoring check (ping, HTTP, port) for a tenant asset.
    Lives in public schema.
    """
    STATUS_CHOICES = [
        ("up", "Up"),
        ("down", "Down"),
        ("degraded", "Degraded"),
        ("unknown", "Unknown"),
    ]

    tenant      = models.ForeignKey("customers.Tenant", on_delete=models.CASCADE, related_name="monitor_checks")
    name        = models.CharField(max_length=255)
    target      = models.CharField(max_length=500, help_text="URL, IP, or hostname")
    check_type  = models.CharField(max_length=30, default="http", choices=[
        ("http", "HTTP/HTTPS"),
        ("ping", "Ping"),
        ("tcp", "TCP Port"),
        ("dns", "DNS"),
    ])
    status      = models.CharField(max_length=20, choices=STATUS_CHOICES, default="unknown")
    response_ms = models.IntegerField(null=True, blank=True)
    notified_status = models.CharField(max_length=20, blank=True, default="",
                                       help_text="Status the last up/down notification reported")
    last_check  = models.DateTimeField(null=True, blank=True)
    uptime_24h  = models.FloatField(null=True, blank=True, help_text="% uptime last 24h")
    uptime_7d   = models.FloatField(null=True, blank=True, help_text="% uptime last 7d")
    created_at  = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["name"]

    def __str__(self):
        return f"{self.name} ({self.status})"


class PatchStatus(models.Model):
    """Patch compliance status per agent/host, synced from Wazuh SCA."""
    STATUS_CHOICES = [
        ("patched", "Patched"),
        ("missing", "Missing Patches"),
        ("pending", "Pending Reboot"),
        ("unknown", "Unknown"),
    ]

    tenant      = models.ForeignKey("customers.Tenant", on_delete=models.CASCADE, related_name="patch_statuses")
    agent_id    = models.CharField(max_length=20)
    hostname    = models.CharField(max_length=255)
    os_platform = models.CharField(max_length=100, blank=True)
    os_version  = models.CharField(max_length=255, blank=True)
    status      = models.CharField(max_length=20, choices=STATUS_CHOICES, default="unknown")
    cve_count   = models.IntegerField(default=0)
    sca_score   = models.IntegerField(null=True, blank=True, help_text="SCA % compliance score")
    last_sync   = models.DateTimeField(null=True, blank=True)
    created_at  = models.DateTimeField(auto_now_add=True)

    class Meta:
        unique_together = ("tenant", "agent_id")
        ordering = ["hostname"]

    def __str__(self):
        return f"{self.hostname} — {self.status}"


class BackupJob(models.Model):
    """Backup job tracking per tenant."""
    STATUS_CHOICES = [
        ("success", "Success"),
        ("failed", "Failed"),
        ("running", "Running"),
        ("pending", "Pending"),
        ("warning", "Warning"),
    ]

    tenant       = models.ForeignKey("customers.Tenant", on_delete=models.CASCADE, related_name="backup_jobs")
    name         = models.CharField(max_length=255)
    target       = models.CharField(max_length=500, blank=True, help_text="What is being backed up")
    destination  = models.CharField(max_length=500, blank=True)
    status       = models.CharField(max_length=20, choices=STATUS_CHOICES, default="pending")
    size_gb      = models.FloatField(null=True, blank=True)
    duration_min = models.IntegerField(null=True, blank=True)
    last_run     = models.DateTimeField(null=True, blank=True)
    next_run     = models.DateTimeField(null=True, blank=True)
    verified     = models.BooleanField(default=False, help_text="Restore verification passed")
    error_msg    = models.TextField(blank=True)
    created_at   = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-last_run"]

    def __str__(self):
        return f"{self.name} — {self.status}"


# ─── Competitive differentiators ─────────────────────────────────────────────

class TenantRiskScore(models.Model):
    """
    Computed risk score for a tenant — updated on each analysis run.
    Factors: open incidents × severity, monitors down, missing patches, brand domains.
    """
    tenant        = models.OneToOneField("customers.Tenant", on_delete=models.CASCADE, related_name="risk_score")
    score         = models.IntegerField(default=0, help_text="0–100 composite risk score")
    grade         = models.CharField(max_length=2, default="A", help_text="A/B/C/D/F")
    incident_pts  = models.IntegerField(default=0)
    monitor_pts   = models.IntegerField(default=0)
    patch_pts     = models.IntegerField(default=0)
    brand_pts     = models.IntegerField(default=0)
    computed_at   = models.DateTimeField(auto_now=True)

    class Meta:
        verbose_name = "Tenant risk score"

    def __str__(self):
        return f"{self.tenant} — {self.score}/100 ({self.grade})"

    @classmethod
    def compute(cls, tenant):
        """Recompute and save the risk score for a tenant."""
        WEIGHTS = {"critical": 20, "high": 10, "medium": 5, "low": 2, "info": 0}

        from soc.models import Incident, MonitorCheck, PatchStatus, BrandDomain
        active_incidents = Incident.objects.filter(tenant=tenant, status__in=["open", "investigating"])
        inc_pts = sum(WEIGHTS.get(i.severity, 0) for i in active_incidents)
        inc_pts = min(inc_pts, 40)  # cap at 40 pts

        mon_down = MonitorCheck.objects.filter(tenant=tenant, status="down").count()
        mon_pts  = min(mon_down * 5, 20)

        missing  = PatchStatus.objects.filter(tenant=tenant, status="missing").count()
        pat_pts  = min(missing * 3, 20)

        brand_hi = BrandDomain.objects.filter(tenant=tenant, risk__in=["critical", "high"], status="new").count()
        bra_pts  = min(brand_hi * 5, 20)

        total = inc_pts + mon_pts + pat_pts + bra_pts
        if total <= 10:
            grade = "A"
        elif total <= 25:
            grade = "B"
        elif total <= 45:
            grade = "C"
        elif total <= 65:
            grade = "D"
        else:
            grade = "F"

        obj, _ = cls.objects.update_or_create(
            tenant=tenant,
            defaults={
                "score": total, "grade": grade,
                "incident_pts": inc_pts, "monitor_pts": mon_pts,
                "patch_pts": pat_pts, "brand_pts": bra_pts,
            },
        )
        return obj


class SLAPolicy(models.Model):
    """SLA definitions per severity — time-to-acknowledge and time-to-resolve targets."""
    tenant           = models.ForeignKey("customers.Tenant", on_delete=models.CASCADE, related_name="sla_policies")
    severity         = models.CharField(max_length=20, choices=Incident.SEVERITY_CHOICES)
    ack_minutes      = models.IntegerField(default=15,  help_text="Target acknowledgement time (min)")
    resolve_hours    = models.IntegerField(default=4,   help_text="Target resolution time (hours)")

    class Meta:
        unique_together = ("tenant", "severity")

    def __str__(self):
        return f"{self.tenant} {self.severity}: ack {self.ack_minutes}m / resolve {self.resolve_hours}h"


class IncidentSLA(models.Model):
    """Tracks whether an incident met SLA targets."""
    incident         = models.OneToOneField(Incident, on_delete=models.CASCADE, related_name="sla")
    ack_deadline     = models.DateTimeField(null=True, blank=True)
    resolve_deadline = models.DateTimeField(null=True, blank=True)
    ack_at           = models.DateTimeField(null=True, blank=True, help_text="When status changed from open")
    ack_met          = models.BooleanField(null=True, blank=True)
    resolve_met      = models.BooleanField(null=True, blank=True)

    def __str__(self):
        return f"SLA for incident #{self.incident_id}"


class IOCWatchlist(models.Model):
    """Tenant watchlist of IOCs — automatically matched against incoming alerts."""
    TYPE_CHOICES = [
        ("ip", "IP Address"),
        ("domain", "Domain"),
        ("hash", "File Hash"),
        ("url", "URL"),
        ("email", "Email"),
        ("cve", "CVE ID"),
    ]
    tenant      = models.ForeignKey("customers.Tenant", on_delete=models.CASCADE, related_name="ioc_watchlist")
    ioc_type    = models.CharField(max_length=20, choices=TYPE_CHOICES)
    value       = models.CharField(max_length=512)
    description = models.TextField(blank=True)
    severity    = models.CharField(max_length=20, choices=Incident.SEVERITY_CHOICES, default="high")
    source      = models.CharField(max_length=100, blank=True, help_text="e.g. MISP, OTX, manual")
    active      = models.BooleanField(default=True)
    hit_count   = models.IntegerField(default=0)
    last_hit    = models.DateTimeField(null=True, blank=True)
    added_by    = models.ForeignKey(User, null=True, blank=True, on_delete=models.SET_NULL)
    created_at  = models.DateTimeField(auto_now_add=True)

    class Meta:
        unique_together = ("tenant", "ioc_type", "value")
        ordering = ["-created_at"]

    def __str__(self):
        return f"[{self.ioc_type}] {self.value}"


class ThreatFeedEntry(models.Model):
    """Indicator pulled from a public threat feed. Shared by all tenants (public intel)."""
    FEED_CHOICES = [
        ("misp", "MISP"),
        ("otx", "AlienVault OTX"),
        ("abuseipdb", "AbuseIPDB"),
        ("greynoise", "GreyNoise"),
        ("emergingthreats", "Emerging Threats"),
        ("feodo", "Feodo Tracker"),
        ("urlhaus", "URLhaus"),
        ("threatfox", "ThreatFox"),
        ("malwarebazaar", "MalwareBazaar"),
        ("openphish", "OpenPhish"),
        ("tor", "Tor exit nodes"),
        ("spamhaus", "Spamhaus DROP"),
        ("blocklistde", "blocklist.de"),
        ("cisa_kev", "CISA KEV"),
    ]
    feed        = models.CharField(max_length=30, choices=FEED_CHOICES)
    ioc_type    = models.CharField(max_length=20)   # ip, cidr, domain, url, hash, cve
    value       = models.CharField(max_length=512)
    host        = models.CharField(max_length=255, blank=True, db_index=True,
                                   help_text="Hostname of a URL/domain indicator, for matching")
    threat      = models.CharField(max_length=120, blank=True, help_text="Malware family or category")
    context     = models.JSONField(default=dict)
    confidence  = models.IntegerField(default=0, help_text="0–100")
    severity    = models.CharField(max_length=20, default="medium")
    first_seen  = models.DateTimeField(auto_now_add=True)
    last_seen   = models.DateTimeField(auto_now=True)
    expires_at  = models.DateTimeField(null=True, blank=True)

    class Meta:
        unique_together = ("feed", "ioc_type", "value")
        ordering = ["-last_seen"]
        indexes = [
            models.Index(fields=["value"]),
            models.Index(fields=["ioc_type", "-first_seen"]),
            models.Index(fields=["-first_seen"]),
        ]

    def __str__(self):
        return f"[{self.feed}] {self.ioc_type}:{self.value}"


class ThreatFeedStatus(models.Model):
    """Health of each public feed sync, shown live on the Threat Intelligence page."""
    feed         = models.CharField(max_length=30, unique=True)
    status       = models.CharField(max_length=20, default="never")  # never, running, ok, error, needs_key
    last_sync    = models.DateTimeField(null=True, blank=True)
    last_success = models.DateTimeField(null=True, blank=True)
    total        = models.IntegerField(default=0)
    added        = models.IntegerField(default=0)
    removed      = models.IntegerField(default=0)
    duration_s   = models.FloatField(default=0)
    error        = models.CharField(max_length=300, blank=True)

    def __str__(self):
        return f"{self.feed}: {self.status}"


class ContainerScan(models.Model):
    """Trivy container scan results per tenant."""
    STATUS_CHOICES = [("pending", "Pending"), ("running", "Running"), ("done", "Done"), ("failed", "Failed")]

    tenant      = models.ForeignKey("customers.Tenant", on_delete=models.CASCADE, related_name="container_scans")
    image       = models.CharField(max_length=500)
    status      = models.CharField(max_length=20, choices=STATUS_CHOICES, default="pending")
    critical    = models.IntegerField(default=0)
    high        = models.IntegerField(default=0)
    medium      = models.IntegerField(default=0)
    low         = models.IntegerField(default=0)
    total       = models.IntegerField(default=0)
    report      = models.JSONField(default=dict, blank=True)
    error_msg   = models.TextField(blank=True)
    scanned_at  = models.DateTimeField(auto_now=True)
    created_at  = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-scanned_at"]

    def __str__(self):
        return f"{self.image} — {self.critical}C/{self.high}H"


class AuditLog(models.Model):
    """Immutable audit trail of all SOC user actions."""
    ACTION_CHOICES = [
        ("incident_create", "Incident Created"),
        ("incident_update", "Incident Updated"),
        ("incident_close",  "Incident Closed"),
        ("ioc_search",      "IOC Searched"),
        ("ioc_watchlist",   "IOC Added to Watchlist"),
        ("brand_scan",      "Brand Scan Run"),
        ("monitor_add",     "Monitor Added"),
        ("patch_sync",      "Patch Sync Run"),
        ("report_export",   "Report Exported"),
        ("user_login",      "User Login"),
        ("settings_change", "Settings Changed"),
        ("scan_run",        "Scan / Tool Run"),
        ("tool_change",     "Scanner Tool Changed"),
        ("agent_remove",    "Agent Removed"),
        ("report_schedule", "Report Scheduled"),
        ("threat_dismiss",  "Threat Dismissed / Restored"),
        ("vuln_update",     "Vulnerability Updated"),
        ("alert_update",    "Alert Acknowledged / Reopened"),
    ]

    tenant      = models.ForeignKey("customers.Tenant", null=True, blank=True, on_delete=models.SET_NULL)
    user        = models.ForeignKey(User, null=True, blank=True, on_delete=models.SET_NULL)
    action      = models.CharField(max_length=40, choices=ACTION_CHOICES)
    detail      = models.TextField(blank=True)
    ip_address  = models.GenericIPAddressField(null=True, blank=True)
    created_at  = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-created_at"]

    def __str__(self):
        return f"{self.user} — {self.action} @ {self.created_at:%Y-%m-%d %H:%M}"


class VulnScan(models.Model):
    """Vulnerability scan results from Nuclei, Nikto, ZAP, SQLMap, testssl.sh, OpenVAS."""

    STATUS_CHOICES = [
        ("pending",  "Pending"),
        ("running",  "Running"),
        ("done",     "Done"),
        ("failed",   "Failed"),
    ]

    tenant      = models.ForeignKey("customers.Tenant", on_delete=models.CASCADE, related_name="vuln_scans")
    # Key of a ScannerTool (built-in or custom) — not a fixed choice list so
    # admins can add tools without a migration.
    tool        = models.CharField(max_length=40)
    target      = models.CharField(max_length=500)
    command     = models.TextField(blank=True, help_text="Exact command that was executed")
    status      = models.CharField(max_length=20, choices=STATUS_CHOICES, default="pending")
    critical    = models.IntegerField(default=0)
    high        = models.IntegerField(default=0)
    medium      = models.IntegerField(default=0)
    low         = models.IntegerField(default=0)
    total       = models.IntegerField(default=0)
    report      = models.JSONField(default=dict, blank=True)
    error_msg   = models.TextField(blank=True)
    initiated_by = models.ForeignKey(
        User, null=True, blank=True, on_delete=models.SET_NULL, related_name="vuln_scans"
    )
    scanned_at  = models.DateTimeField(auto_now=True)
    created_at  = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-scanned_at"]

    def __str__(self):
        return f"[{self.tool}] {self.target} — {self.status}"

    def get_tool_display(self):
        return ScannerTool.display_name(self.tool, self.tenant_id)


class ScanSchedule(models.Model):
    """Recurring vulnerability-scan schedule for a tenant target."""
    FREQ_CHOICES = [
        ("hourly",  "Hourly"),
        ("daily",   "Daily"),
        ("weekly",  "Weekly"),
        ("monthly", "Monthly"),
    ]
    PROFILE_CHOICES = [
        ("quick",    "Quick"),
        ("standard", "Standard"),
        ("deep",     "Deep"),
    ]
    # Severity list each profile passes to tools via the {severity} placeholder.
    PROFILE_SEVERITY = {
        "quick":    "critical,high",
        "standard": "critical,high,medium",
        "deep":     "critical,high,medium,low,info",
    }

    tenant     = models.ForeignKey("customers.Tenant", on_delete=models.CASCADE, related_name="scan_schedules")
    target     = models.CharField(max_length=500)
    tool       = models.CharField(max_length=40, default="nuclei")
    frequency  = models.CharField(max_length=20, choices=FREQ_CHOICES, default="weekly")
    profile    = models.CharField(max_length=20, choices=PROFILE_CHOICES, default="standard")
    active     = models.BooleanField(default=True)
    last_run   = models.DateTimeField(null=True, blank=True)
    next_run   = models.DateTimeField(null=True, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["target"]

    def __str__(self):
        return f"{self.target} — {self.frequency} ({self.profile})"


class SIEMAlert(models.Model):
    """
    Cached SIEM alert (e.g. pulled from Wazuh) for a tenant. Lets the platform
    present alert history even when the live SIEM is unreachable, and gives the
    retention/purge tooling something to operate on.
    """
    SEVERITY_CHOICES = Incident.SEVERITY_CHOICES

    tenant      = models.ForeignKey("customers.Tenant", on_delete=models.CASCADE, related_name="siem_alerts")
    external_id = models.CharField(max_length=128, blank=True, help_text="Source alert id (e.g. Wazuh)")
    source      = models.CharField(max_length=50, default="wazuh")
    rule_id     = models.CharField(max_length=50, blank=True)
    rule_desc   = models.CharField(max_length=500, blank=True)
    level       = models.IntegerField(default=0, help_text="Wazuh rule level 0-15")
    severity    = models.CharField(max_length=20, choices=SEVERITY_CHOICES, default="info")
    agent_name  = models.CharField(max_length=255, blank=True)
    agent_id    = models.CharField(max_length=20, blank=True)
    source_ip   = models.GenericIPAddressField(null=True, blank=True)
    full_log    = models.TextField(blank=True)
    data        = models.JSONField(default=dict, blank=True)
    acknowledged = models.BooleanField(default=False)
    notified_at  = models.DateTimeField(null=True, blank=True, help_text="When a notification covered this alert")
    timestamp   = models.DateTimeField(null=True, blank=True, help_text="When the alert fired at source")
    created_at  = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-timestamp", "-created_at"]
        indexes = [
            models.Index(fields=["tenant", "severity"]),
            models.Index(fields=["tenant", "acknowledged"]),
            models.Index(fields=["tenant", "-timestamp"]),
        ]
        constraints = [
            models.UniqueConstraint(fields=["tenant", "source", "external_id"],
                                    condition=~models.Q(external_id=""), name="uniq_siem_alert_external_id"),
        ]

    def __str__(self):
        return f"[{self.severity}] {self.rule_desc[:60]}"

    # The sidebar badge and the Alerts page's default view use the same filter.
    BADGE_SEVERITIES = ("critical", "high", "medium")
    BADGE_HOURS = 24

    @classmethod
    def badge_queryset(cls, tenant):
        from datetime import timedelta
        return cls.objects.filter(tenant=tenant, acknowledged=False, severity__in=cls.BADGE_SEVERITIES,
                                  timestamp__gte=timezone.now() - timedelta(hours=cls.BADGE_HOURS))

    @staticmethod
    def level_to_severity(level):
        try:
            level = int(level)
        except (TypeError, ValueError):
            return "info"
        if level >= 12:
            return "critical"
        if level >= 9:
            return "high"
        if level >= 6:
            return "medium"
        if level >= 3:
            return "low"
        return "info"


class ScannerTool(models.Model):
    """
    An editable scanner / recon / brand / monitoring tool that runs in an
    on-demand Docker container.

    Rows with ``tenant=None`` are platform defaults (seeded from
    ``intergration.vulnerability.tool_defaults``). A tenant can override a
    default — or add its own tool — with a row carrying its tenant; that row
    wins for that tenant only.
    """
    PARSER_CHOICES = PARSER_CHOICES
    CATEGORY_CHOICES = CATEGORY_CHOICES
    RUNNER_CHOICES = [("docker", "Docker container"), ("api", "External API")]
    SEVERITY_CHOICES = Incident.SEVERITY_CHOICES

    tenant      = models.ForeignKey("customers.Tenant", null=True, blank=True,
                                    on_delete=models.CASCADE, related_name="scanner_tools")
    key         = models.SlugField(max_length=40, help_text="Short id, e.g. nmap_full")
    name        = models.CharField(max_length=80)
    category    = models.CharField(max_length=20, choices=CATEGORY_CHOICES, default="vuln")
    icon        = models.CharField(max_length=8, blank=True, default="🧰")
    tags        = models.CharField(max_length=120, blank=True)
    description = models.CharField(max_length=300, blank=True)
    target_hint = models.CharField(max_length=200, blank=True)
    runner      = models.CharField(max_length=10, choices=RUNNER_CHOICES, default="docker")
    image       = models.CharField(max_length=255, blank=True, help_text="Docker image, e.g. instrumentisto/nmap:latest")
    command     = models.TextField(blank=True, help_text="Arguments passed to the image. Supports {target} {url} {host} {port} ...")
    parser      = models.CharField(max_length=20, choices=PARSER_CHOICES, default="lines")
    severity    = models.CharField(max_length=20, choices=SEVERITY_CHOICES, default="info",
                                   help_text="Severity given to findings by the generic parsers")
    timeout     = models.PositiveIntegerField(default=0, help_text="Seconds; 0 = use Scan Defaults timeout")
    mem_limit   = models.CharField(max_length=10, default="1g")
    output_mount = models.CharField(max_length=100, blank=True,
                                    help_text="Container path for a writable output dir (e.g. /out); blank = none")
    read_only   = models.BooleanField(default=True, help_text="Read-only container root filesystem")
    env         = models.JSONField(default=dict, blank=True)
    enabled     = models.BooleanField(default=True)
    builtin     = models.BooleanField(default=False)
    updated_by  = models.ForeignKey(User, null=True, blank=True, on_delete=models.SET_NULL, related_name="+")
    created_at  = models.DateTimeField(auto_now_add=True)
    updated_at  = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ["category", "name"]
        constraints = [
            models.UniqueConstraint(fields=["tenant", "key"], name="uniq_tool_per_tenant"),
            models.UniqueConstraint(fields=["key"], condition=models.Q(tenant__isnull=True),
                                    name="uniq_global_tool_key"),
        ]

    def __str__(self):
        scope = self.tenant or "platform"
        return f"{self.name} ({self.key}) — {scope}"

    @property
    def is_override(self):
        return self.tenant_id is not None and self.builtin

    @classmethod
    def for_tenant(cls, tenant, include_disabled=True):
        """All tools visible to *tenant*: platform defaults merged with its own rows."""
        merged = {t.key: t for t in cls.objects.filter(tenant__isnull=True)}
        if tenant is not None:
            for t in cls.objects.filter(tenant=tenant):
                merged[t.key] = t
        tools = sorted(merged.values(), key=lambda t: (t.category, t.name.lower()))
        if not include_disabled:
            tools = [t for t in tools if t.enabled]
        return tools

    @classmethod
    def resolve(cls, key, tenant=None):
        """The effective tool row for *key* (tenant override first), or None."""
        if tenant is not None:
            row = cls.objects.filter(tenant=tenant, key=key).first()
            if row:
                return row
        return cls.objects.filter(tenant__isnull=True, key=key).first()

    @classmethod
    def display_name(cls, key, tenant_id=None):
        row = None
        if tenant_id:
            row = cls.objects.filter(tenant_id=tenant_id, key=key).only("name").first()
        row = row or cls.objects.filter(tenant__isnull=True, key=key).only("name").first()
        return row.name if row else (key or "").replace("_", " ").title()


class GeneratedReport(models.Model):
    """A report someone generated. The snapshot lets it download exactly as it was."""
    tenant      = models.ForeignKey("customers.Tenant", on_delete=models.CASCADE, related_name="generated_reports")
    report_key  = models.CharField(max_length=40)
    title       = models.CharField(max_length=200)
    params      = models.JSONField(default=dict, blank=True)
    snapshot    = models.JSONField(default=dict, blank=True)
    row_count   = models.IntegerField(default=0)
    created_by  = models.ForeignKey(User, null=True, blank=True, on_delete=models.SET_NULL)
    scheduled   = models.BooleanField(default=False)
    created_at  = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-created_at"]
        indexes = [models.Index(fields=["tenant", "-created_at"])]

    def __str__(self):
        return f"{self.title} ({self.created_at:%Y-%m-%d})"


class ScheduledReport(models.Model):
    """Email a report on a schedule (sent by `manage.py send_scheduled_reports`)."""
    FREQ_CHOICES = [("daily", "Daily"), ("weekly", "Weekly (Monday)"), ("monthly", "Monthly (1st)")]
    FORMAT_CHOICES = [("pdf", "PDF"), ("xlsx", "Excel"), ("csv", "CSV"), ("json", "JSON")]

    tenant      = models.ForeignKey("customers.Tenant", on_delete=models.CASCADE, related_name="scheduled_reports")
    report_key  = models.CharField(max_length=40)
    params      = models.JSONField(default=dict, blank=True)
    fmt         = models.CharField(max_length=10, choices=FORMAT_CHOICES, default="pdf")
    frequency   = models.CharField(max_length=10, choices=FREQ_CHOICES, default="weekly")
    recipients  = models.TextField(help_text="Comma-separated email addresses")
    enabled     = models.BooleanField(default=True)
    last_run    = models.DateTimeField(null=True, blank=True)
    next_run    = models.DateTimeField(null=True, blank=True)
    last_error  = models.CharField(max_length=300, blank=True)
    created_by  = models.ForeignKey(User, null=True, blank=True, on_delete=models.SET_NULL)
    created_at  = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["report_key"]

    def compute_next_run(self, after=None):
        from datetime import timedelta
        from django.utils import timezone
        now = timezone.localtime(after or timezone.now())
        base = now.replace(hour=7, minute=0, second=0, microsecond=0)
        if self.frequency == "daily":
            nxt = base if base > now else base + timedelta(days=1)
        elif self.frequency == "weekly":
            nxt = base + timedelta(days=(7 - base.weekday()) % 7)
            if nxt <= now:
                nxt += timedelta(days=7)
        else:
            nxt = base.replace(day=1)
            if nxt <= now:
                nxt = (nxt + timedelta(days=32)).replace(day=1)
        return nxt

    def recipient_list(self):
        return [e.strip() for e in self.recipients.replace(";", ",").split(",") if e.strip()]


class ThreatDismissal(models.Model):
    """A tenant hid a threat-intel match (false positive, accepted risk, fixed…), optionally until a date."""
    REASON_CHOICES = [
        ("false_positive", "False positive"),
        ("remediated", "Fixed / remediated"),
        ("accepted_risk", "Accepted risk"),
        ("test_data", "Test / demo data"),
        ("not_applicable", "Not applicable to us"),
    ]
    tenant       = models.ForeignKey("customers.Tenant", on_delete=models.CASCADE, related_name="threat_dismissals")
    indicator    = models.CharField(max_length=512)
    reason       = models.CharField(max_length=20, choices=REASON_CHOICES, default="false_positive")
    note         = models.CharField(max_length=500, blank=True)
    until        = models.DateTimeField(null=True, blank=True, help_text="Blank = until restored")
    dismissed_by = models.ForeignKey(User, null=True, blank=True, on_delete=models.SET_NULL)
    created_at   = models.DateTimeField(auto_now_add=True)

    class Meta:
        unique_together = ("tenant", "indicator")
        ordering = ["-created_at"]

    def __str__(self):
        return f"{self.indicator} ({self.reason})"

    @property
    def active(self):
        from django.utils import timezone
        return self.until is None or self.until > timezone.now()


class Vulnerability(models.Model):
    """
    A tracked vulnerability: one row per distinct finding (same tool, target,
    issue and location), de-duplicated across scans so it can be triaged,
    assigned, given a due date and followed until it is fixed.
    """
    STATUS_CHOICES = [
        ("open",           "Open"),
        ("in_progress",    "In progress"),
        ("fixed",          "Fixed"),
        ("accepted",       "Risk accepted"),
        ("false_positive", "False positive"),
    ]
    ACTIVE_STATUSES = ("open", "in_progress")
    # Days to remediate, by severity (used for the due date).
    SLA_DAYS = {"critical": 7, "high": 30, "medium": 90, "low": 180, "info": 365}

    tenant       = models.ForeignKey("customers.Tenant", on_delete=models.CASCADE, related_name="vulnerabilities")
    fingerprint  = models.CharField(max_length=64)
    title        = models.CharField(max_length=300)
    severity     = models.CharField(max_length=20, choices=Incident.SEVERITY_CHOICES, default="medium")
    tool         = models.CharField(max_length=40)
    target       = models.CharField(max_length=500)
    location     = models.CharField(max_length=1000, blank=True, help_text="URL, host:port or package the finding was seen at")
    template_id  = models.CharField(max_length=200, blank=True)
    cve          = models.CharField(max_length=200, blank=True, help_text="Comma-separated CVE ids")
    cvss         = models.FloatField(null=True, blank=True)
    description  = models.TextField(blank=True)
    solution     = models.TextField(blank=True)
    references   = models.JSONField(default=list, blank=True)
    evidence     = models.JSONField(default=dict, blank=True)
    status       = models.CharField(max_length=20, choices=STATUS_CHOICES, default="open", db_index=True)
    assigned_to  = models.ForeignKey(User, null=True, blank=True, on_delete=models.SET_NULL, related_name="assigned_vulns")
    due_date     = models.DateField(null=True, blank=True)
    notes        = models.TextField(blank=True)
    occurrences  = models.PositiveIntegerField(default=1)
    first_seen   = models.DateTimeField(default=timezone.now)
    last_seen    = models.DateTimeField(default=timezone.now)
    resolved_at  = models.DateTimeField(null=True, blank=True)
    reopened     = models.PositiveIntegerField(default=0, help_text="Times it came back after being fixed")
    notified_at = models.DateTimeField(null=True, blank=True)
    last_scan    = models.ForeignKey("VulnScan", null=True, blank=True, on_delete=models.SET_NULL, related_name="+")
    incident     = models.ForeignKey(Incident, null=True, blank=True, on_delete=models.SET_NULL, related_name="vulnerabilities")
    updated_at   = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ["-last_seen"]
        constraints = [
            models.UniqueConstraint(fields=["tenant", "fingerprint"], name="uniq_vuln_fingerprint"),
        ]
        indexes = [models.Index(fields=["tenant", "status", "severity"])]

    def __str__(self):
        return f"[{self.severity}] {self.title} @ {self.target}"

    @property
    def is_active(self):
        return self.status in self.ACTIVE_STATUSES

    @property
    def overdue(self):
        return bool(self.is_active and self.due_date and self.due_date < timezone.localdate())

    @property
    def cve_list(self):
        return [c.strip() for c in self.cve.split(",") if c.strip()]

    def get_tool_display(self):
        return ScannerTool.display_name(self.tool, self.tenant_id)


class JobRun(models.Model):
    """Last run of each background job (manage.py run_worker); shown to platform admins."""
    name       = models.CharField(max_length=50, unique=True)
    last_start = models.DateTimeField(null=True, blank=True)
    last_end   = models.DateTimeField(null=True, blank=True)
    ok         = models.BooleanField(default=True)
    message    = models.TextField(blank=True)
    runs       = models.PositiveIntegerField(default=0)
    failures   = models.PositiveIntegerField(default=0)

    class Meta:
        ordering = ["name"]

    def __str__(self):
        return f"{self.name} ({'ok' if self.ok else 'failed'})"
