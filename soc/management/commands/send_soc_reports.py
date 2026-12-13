"""
Email the SOC digest to tenants that enabled it in Settings → Preferences →
Automated Reports. Schedule with cron, e.g.:

    0 8 * * 1  python manage.py send_soc_reports --period weekly
    0 8 1 * *  python manage.py send_soc_reports --period monthly
"""
from datetime import timedelta

from django.conf import settings
from django.core.mail import send_mail
from django.core.management.base import BaseCommand
from django.utils import timezone


class Command(BaseCommand):
    help = "Send weekly or monthly SOC summary emails."

    def add_arguments(self, parser):
        parser.add_argument("--period", choices=["weekly", "monthly"], default="weekly")

    def handle(self, *args, period, **opts):
        from customers.models import Tenant
        from soc import tenant_config
        from soc.models import Incident, VulnScan, BrandDomain, MonitorCheck, TenantRiskScore

        flag = "weekly_report" if period == "weekly" else "monthly_report"
        since = timezone.now() - timedelta(days=7 if period == "weekly" else 30)
        sent = 0
        for tenant in Tenant.objects.exclude(schema_name="public"):
            prefs = tenant_config.get(tenant, "prefs_config")
            recipients = [e.strip() for e in (prefs.get("report_emails") or "").split(",") if e.strip()]
            if not prefs.get(flag) or not recipients:
                continue
            inc = Incident.objects.filter(tenant=tenant, created_at__gte=since)
            scans = VulnScan.objects.filter(tenant=tenant, created_at__gte=since)
            try:
                risk = TenantRiskScore.compute(tenant)
                risk_line = f"Risk score: {risk.score} ({risk.grade})"
            except Exception:
                risk_line = ""
            body = "\n".join(filter(None, [
                f"IntelData SOC {period} report for {tenant} — since {since:%d %b %Y}",
                "",
                risk_line,
                f"New incidents: {inc.count()} "
                f"(critical {inc.filter(severity='critical').count()}, high {inc.filter(severity='high').count()})",
                f"Open incidents: {Incident.objects.filter(tenant=tenant, status__in=['open', 'investigating']).count()}",
                f"Scans / tool runs: {scans.count()} "
                f"(failed {scans.filter(status='failed').count()})",
                f"Findings: critical {sum(scans.values_list('critical', flat=True))}, "
                f"high {sum(scans.values_list('high', flat=True))}",
                f"New look-alike domains: {BrandDomain.objects.filter(tenant=tenant, first_seen__gte=since).count()}",
                f"Monitors down now: {MonitorCheck.objects.filter(tenant=tenant, status='down').count()}",
            ]))
            send_mail(f"IntelData SOC {period} report — {tenant}", body,
                      settings.DEFAULT_FROM_EMAIL, recipients, fail_silently=True)
            sent += 1
        self.stdout.write(self.style.SUCCESS(f"Sent {sent} {period} report(s)."))
