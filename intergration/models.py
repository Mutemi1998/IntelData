from django.db import models


class PlatformIntegration(models.Model):
    """
    Platform-level integrations — configured once by the platform admin.
    No tenant FK. Tenants never see or touch this.
    """

    TYPE_CHOICES = [
        # SIEM
        ("wazuh", "Wazuh SIEM"), ("wazuh_indexer", "Wazuh Indexer (alerts)"), ("elastic", "Elastic Security"), ("splunk", "Splunk"),
        ("graylog", "Graylog"), ("securityonion", "Security Onion"), ("suricata", "Suricata IDS"),
        ("zeek", "Zeek"), ("sigma", "Sigma Rules"), ("chronicle", "Google SecOps"),
        ("sentinel", "Microsoft Sentinel"),
        # Threat Intel
        ("virustotal", "VirusTotal"), ("shodan", "Shodan"), ("greynoise", "GreyNoise"),
        ("abuseipdb", "AbuseIPDB"), ("otx", "AlienVault OTX"), ("urlscan", "URLScan.io"),
        ("misp", "MISP"), ("opencti", "OpenCTI"), ("censys", "Censys"),
        ("threatfox", "ThreatFox"), ("pulsedive", "Pulsedive"), ("intelx", "IntelligenceX"),
        # Vulnerability Scanning
        ("nuclei", "Nuclei"), ("openvas", "OpenVAS / GVM"), ("zap", "OWASP ZAP"),
        ("nikto", "Nikto"), ("trivy", "Trivy"), ("nmap", "Nmap"), ("nessus", "Tenable Nessus"),
        ("wpscan", "WPScan"), ("semgrep", "Semgrep"), ("qualys", "Qualys"),
        # Monitoring
        ("uptime_kuma", "Uptime Kuma"), ("netdata", "Netdata"), ("grafana", "Grafana"),
        ("zabbix", "Zabbix"), ("prometheus", "Prometheus"), ("nagios", "Nagios"),
        ("checkmk", "Checkmk"), ("datadog", "Datadog"), ("librenms", "LibreNMS"), ("cacti", "Cacti"),
        # Incident Response
        ("thehive", "TheHive"), ("shuffle", "Shuffle SOAR"), ("cortex", "Cortex"),
        ("velociraptor", "Velociraptor"), ("iris", "DFIR-IRIS"), ("timesketch", "Timesketch"),
        ("pagerduty", "PagerDuty"), ("opsgenie", "Opsgenie"), ("slack", "Slack"), ("jira", "Jira"),
        # Brand Protection
        ("dnstwist", "dnstwist"), ("certstream", "CertStream / CT"), ("phishtank", "PhishTank"),
        ("openphish", "OpenPhish"), ("urlhaus", "URLhaus"), ("whoisxmlapi", "WHOIS XML API"),
        ("urlscanio_bp", "URLScan.io (Brand)"), ("phishstats", "PhishStats"), ("spur", "Spur"),
        ("rdap", "RDAP"),
    ]

    STATUS_CHOICES = [
        ("pending",  "Pending"),
        ("active",   "Active"),
        ("disabled", "Disabled"),
        ("error",    "Error"),
    ]

    name             = models.CharField(max_length=150)
    integration_type = models.CharField(max_length=50, choices=TYPE_CHOICES, unique=True)
    base_url         = models.URLField()
    port             = models.PositiveIntegerField(null=True, blank=True,default=55000)
    status           = models.CharField(max_length=30, choices=STATUS_CHOICES, default="pending")
    verify_ssl       = models.BooleanField(default=False)
    enabled          = models.BooleanField(default=True)
    last_sync        = models.DateTimeField(null=True, blank=True)
    last_error       = models.TextField(blank=True)
    created_at       = models.DateTimeField(auto_now_add=True)
    updated_at       = models.DateTimeField(auto_now=True)

    def __str__(self):
        return f"{self.get_integration_type_display()} — {self.base_url}"


class PlatformIntegrationCredential(models.Model):
    """
    Credentials for the platform-level integration.
    Only one credential per integration (OneToOne).
    """

    integration = models.OneToOneField(
        PlatformIntegration,
        on_delete=models.CASCADE,
        related_name="credential",
    )
    username   = models.CharField(max_length=255, blank=True)
    password   = models.CharField(max_length=255, blank=True)
    token      = models.TextField(blank=True)
    extra      = models.JSONField(default=dict, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    def __str__(self):
        return f"Credentials → {self.integration}"


class TenantWazuhGroup(models.Model):
    """
    Maps each tenant to their Wazuh group.
    This is how tenant data is isolated inside the shared Wazuh instance.
    """

    tenant     = models.OneToOneField(
        "customers.Tenant",
        on_delete=models.CASCADE,
        related_name="wazuh_group",
    )
    group_name = models.CharField(
        max_length=100,
        unique=True,
        help_text="Wazuh group name for this tenant e.g. tenant_acme",
    )
    created_at = models.DateTimeField(auto_now_add=True)

    def __str__(self):
        return f"{self.tenant} → {self.group_name}"

class AgentEnrollmentToken(models.Model):
    """
    Single-use, short-lived token behind the "copy this command" agent install.

    Only a SHA-256 hash of the token is stored. The token is bound to one
    tenant, so an agent enrolled with it can only ever land in that tenant's
    Wazuh group.
    """

    tenant     = models.ForeignKey("customers.Tenant", on_delete=models.CASCADE,
                                   related_name="agent_enrollment_tokens")
    token_hash = models.CharField(max_length=64, unique=True)
    created_by = models.ForeignKey("accounts.User", null=True, blank=True,
                                   on_delete=models.SET_NULL, related_name="+")
    created_at = models.DateTimeField(auto_now_add=True)
    expires_at = models.DateTimeField()
    used_at    = models.DateTimeField(null=True, blank=True)
    used_from  = models.GenericIPAddressField(null=True, blank=True)
    agent_id   = models.CharField(max_length=16, blank=True)
    agent_name = models.CharField(max_length=128, blank=True)

    class Meta:
        ordering = ["-created_at"]

    def __str__(self):
        return f"{self.tenant} token ({'used' if self.used_at else 'unused'})"
