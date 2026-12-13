"""
One place to read and write a tenant's settings blobs (``TenantSettings``).

Settings → Scan Management / System / Preferences save through here, and the
rest of the platform (scanner, scheduler, retention, notifications, dashboard,
alerts, sidebar) reads through here, so the two never drift apart.
"""
from django.conf import settings as dj_settings

SCAN_DEFAULTS = {
    "profile": "standard",          # quick | standard | deep  (ScanSchedule.PROFILE_CHOICES)
    "default_target": "",
    "threads": 10,
    "timeout": 0,                   # 0 → settings.SCANNER_TIMEOUT
    "disabled_tools": [],           # tool keys switched off for this tenant
    "bp_auto_scan": False,
    "bp_phishtank_check": False,
    "incident_threshold": "high",   # critical | high | medium | all | off
    "dedup_window": 60,             # minutes
}
SYS_DEFAULTS = {
    "alert_retention_days": 90,
    "audit_retention_days": 365,
    "scan_retention_days": 180,
}
PREFS_DEFAULTS = {
    "alert_email": "", "slack_webhook": "", "pagerduty_key": "", "webhook_url": "",
    "notify_severities": ["critical", "high"],
    "notify_alerts": True,    # new Wazuh alerts at notify_severities (background worker)
    "notify_kev": True,       # newly found actively-exploited (CISA KEV) vulnerabilities
    "notify_monitor": True,   # monitored services going down / recovering
    "dashboard_refresh": 60,
    "alerts_per_page": 25,
    "sound_alerts": False,
    "compact_sidebar": False,
    "vuln_digest": False,
    "report_emails": "",
    "api_token": "",
}
_DEFAULTS = {"scan_config": SCAN_DEFAULTS, "sys_config": SYS_DEFAULTS, "prefs_config": PREFS_DEFAULTS}

SEVERITY_ORDER = ["info", "low", "medium", "high", "critical"]


def _row(tenant, create=False):
    from customers.models import TenantSettings
    if tenant is None:
        return None
    if create:
        return TenantSettings.objects.get_or_create(tenant=tenant)[0]
    return TenantSettings.objects.filter(tenant=tenant).first()


def raw(tenant, key) -> dict:
    """Stored values only (no defaults)."""
    ts = _row(tenant)
    return dict(getattr(ts, key, None) or {}) if ts else {}


def get(tenant, key) -> dict:
    """Stored values merged over the defaults."""
    out = dict(_DEFAULTS.get(key, {}))
    out.update({k: v for k, v in raw(tenant, key).items() if v is not None})
    return out


def update(tenant, key, **values) -> dict:
    ts = _row(tenant, create=True)
    data = dict(getattr(ts, key, None) or {})
    data.update(values)
    setattr(ts, key, data)
    ts.save(update_fields=[key, "updated_at"])
    return data


def scan_options(tenant, profile=None) -> dict:
    """Options every scan for *tenant* starts from (form values override)."""
    from soc.models import ScanSchedule
    cfg = get(tenant, "scan_config")
    prof = profile or cfg["profile"]
    if prof not in ScanSchedule.PROFILE_SEVERITY:
        prof = "standard"
    return {
        "profile": prof,
        "severity": ScanSchedule.PROFILE_SEVERITY[prof],
        "threads": int(cfg.get("threads") or 10),
        "timeout": int(cfg.get("timeout") or getattr(dj_settings, "SCANNER_TIMEOUT", 600)),
    }


def default_target(tenant) -> str:
    return get(tenant, "scan_config").get("default_target") or getattr(dj_settings, "SCANNER_DEFAULT_TARGET", "")


def tool_enabled_for(tenant, key) -> bool:
    return key not in (get(tenant, "scan_config").get("disabled_tools") or [])


def severity_at_least(sev, threshold) -> bool:
    if threshold == "all":
        return True
    if threshold in (None, "", "off"):
        return False
    try:
        return SEVERITY_ORDER.index(sev) >= SEVERITY_ORDER.index(threshold)
    except ValueError:
        return False
