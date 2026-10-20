from django.db import models
from django.utils import timezone
from accounts.models import User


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
    """Cached threat feed entry pulled from MISP/OTX/external feeds."""
    FEED_CHOICES = [
        ("misp", "MISP"),
        ("otx", "AlienVault OTX"),
        ("abuseipdb", "AbuseIPDB"),
        ("greynoise", "GreyNoise"),
        ("emergingthreats", "Emerging Threats"),
        ("feodo", "Feodo Tracker"),
        ("urlhaus", "URLhaus"),
    ]
    feed        = models.CharField(max_length=30, choices=FEED_CHOICES)
    ioc_type    = models.CharField(max_length=20)
    value       = models.CharField(max_length=512)
    context     = models.JSONField(default=dict)
    confidence  = models.IntegerField(default=0, help_text="0–100")
    severity    = models.CharField(max_length=20, default="medium")
    first_seen  = models.DateTimeField(auto_now_add=True)
    last_seen   = models.DateTimeField(auto_now=True)
    expires_at  = models.DateTimeField(null=True, blank=True)

    class Meta:
        unique_together = ("feed", "ioc_type", "value")
        ordering = ["-last_seen"]

    def __str__(self):
        return f"[{self.feed}] {self.ioc_type}:{self.value}"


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

    TOOL_CHOICES = [
        ("nuclei",   "Nuclei"),
        ("nikto",    "Nikto"),
        ("zap",      "OWASP ZAP"),
        ("sqlmap",   "SQLMap"),
        ("testssl",  "testssl.sh"),
        ("openvas",  "OpenVAS/GVM"),
        ("subfinder","Subfinder"),
        ("httpx",    "httpx"),
        ("naabu",    "Naabu"),
        ("katana",   "Katana"),
        ("dnsx",     "dnsx"),
        ("tlsx",     "tlsx"),
        ("nmap",     "Nmap"),
    ]
    STATUS_CHOICES = [
        ("pending",  "Pending"),
        ("running",  "Running"),
        ("done",     "Done"),
        ("failed",   "Failed"),
    ]

    tenant      = models.ForeignKey("customers.Tenant", on_delete=models.CASCADE, related_name="vuln_scans")
    tool        = models.CharField(max_length=20, choices=TOOL_CHOICES)
    target      = models.CharField(max_length=500)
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

    tenant     = models.ForeignKey("customers.Tenant", on_delete=models.CASCADE, related_name="scan_schedules")
    target     = models.CharField(max_length=500)
    tool       = models.CharField(max_length=20, default="nuclei")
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
    timestamp   = models.DateTimeField(null=True, blank=True, help_text="When the alert fired at source")
    created_at  = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-timestamp", "-created_at"]
        indexes = [
            models.Index(fields=["tenant", "severity"]),
            models.Index(fields=["tenant", "acknowledged"]),
        ]

    def __str__(self):
        return f"[{self.severity}] {self.rule_desc[:60]}"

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
