"""Apply Settings → System → Data Retention for a tenant."""
from datetime import timedelta

from django.db.models import Q
from django.utils import timezone

from soc import tenant_config


def apply_retention(tenant) -> dict:
    """Delete alerts, scans and audit entries older than the tenant's limits."""
    from soc.models import SIEMAlert, VulnScan, ContainerScan, AuditLog

    cfg = tenant_config.get(tenant, "sys_config")
    now = timezone.now()
    alert_cut = now - timedelta(days=int(cfg["alert_retention_days"]))
    scan_cut = now - timedelta(days=int(cfg["scan_retention_days"]))
    audit_cut = now - timedelta(days=int(cfg["audit_retention_days"]))

    alerts = SIEMAlert.objects.filter(tenant=tenant).filter(
        Q(timestamp__lt=alert_cut) | Q(timestamp__isnull=True, created_at__lt=alert_cut)).delete()[0]
    scans = VulnScan.objects.filter(tenant=tenant, created_at__lt=scan_cut).exclude(status="running").delete()[0]
    ContainerScan.objects.filter(tenant=tenant, **_older(ContainerScan, scan_cut)).delete()
    audit = AuditLog.objects.filter(tenant=tenant, created_at__lt=audit_cut).delete()[0]
    return {"alerts": alerts, "scans": scans, "audit": audit}


def _older(model, cutoff):
    for f in ("created_at", "scanned_at"):
        if any(fld.name == f for fld in model._meta.fields):
            return {f"{f}__lt": cutoff}
    return {"pk__in": []}
