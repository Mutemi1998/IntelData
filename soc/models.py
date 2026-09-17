from django.db import models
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
