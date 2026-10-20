"""
Bootstrap the IntelData platform:

  * public tenant + localhost/127.0.0.1 domains
  * service catalogue
  * subscription plans (Trial / Starter / Professional / Enterprise)
  * a platform-admin superuser

Idempotent — safe to run repeatedly. Run once after the first migrate:

    python manage.py bootstrap_platform
"""
import os
from decimal import Decimal

from django.core.management.base import BaseCommand
from django.db import transaction


SERVICES = [
    ("SIEM & Alerting",       "siem",                "Wazuh-backed security monitoring and alerting"),
    ("Threat Intelligence",   "threat_intel",        "IOC lookups across VirusTotal, Shodan, OTX, MISP and more"),
    ("Vulnerability Scanning","vuln_scanning",       "On-demand Nuclei / Nikto / ZAP / SQLMap / testssl scans"),
    ("Brand Protection",      "brand_protection",    "Typosquat, phishing and certificate-transparency monitoring"),
    ("Infrastructure Monitoring", "monitoring",      "Uptime, host and service health monitoring"),
    ("Incident Response",     "incident_response",   "Case management, TheHive and Shuffle SOAR integration"),
    ("Container Scanning",    "container_scanning",  "Trivy image and filesystem CVE scanning"),
    ("Patch Management",      "patch_management",    "CVE / patch-compliance tracking per host"),
    ("Backup Monitoring",     "backup",              "Backup job tracking and restore verification"),
]

# name -> (monthly, yearly, users, assets, incidents, [service codes], description)
PLANS = {
    "Trial": (
        Decimal("0.00"), Decimal("0.00"), 3, 25, 100,
        [c for _, c, _ in SERVICES],
        "14-day full-feature trial. Everything unlocked so you can evaluate the platform.",
    ),
    "Starter": (
        Decimal("99.00"), Decimal("990.00"), 5, 100, 1000,
        ["siem", "threat_intel", "monitoring", "backup"],
        "Core SOC monitoring for small teams.",
    ),
    "Professional": (
        Decimal("299.00"), Decimal("2990.00"), 20, 500, 10000,
        ["siem", "threat_intel", "monitoring", "backup",
         "vuln_scanning", "brand_protection", "incident_response", "container_scanning"],
        "Full SOC capability for growing security teams.",
    ),
    "Enterprise": (
        Decimal("999.00"), Decimal("9990.00"), 1000, 100000, 1000000,
        [c for _, c, _ in SERVICES],
        "Unlimited-scale SOC with every module and priority support.",
    ),
}


class Command(BaseCommand):
    help = "Create the public tenant, service catalogue, plans and an admin user."

    def add_arguments(self, parser):
        parser.add_argument("--admin-user", default=os.getenv("ADMIN_USERNAME", "admin"))
        parser.add_argument("--admin-email", default=os.getenv("ADMIN_EMAIL", "admin@inteldata.local"))
        parser.add_argument("--admin-password", default=os.getenv("ADMIN_PASSWORD", "admin12345"))

    @transaction.atomic
    def handle(self, *args, **opts):
        from customers.models import Tenant, Domain
        from subscriptions.models import Service, SubscriptionPlan

        # ── Public tenant ────────────────────────────────────────────────
        public, created = Tenant.objects.get_or_create(
            schema_name="public", defaults={"name": "IntelData Platform"},
        )
        self.stdout.write(f"{'Created' if created else 'Found'} public tenant.")
        for host in ("localhost", "127.0.0.1"):
            Domain.objects.get_or_create(
                domain=host, tenant=public,
                defaults={"is_primary": host == "localhost"},
            )
        self.stdout.write("Public domains ready: localhost, 127.0.0.1")

        # ── Services ─────────────────────────────────────────────────────
        svc_by_code = {}
        for name, code, desc in SERVICES:
            svc, _ = Service.objects.update_or_create(
                code=code, defaults={"name": name, "description": desc, "active": True},
            )
            svc_by_code[code] = svc
        self.stdout.write(f"Seeded {len(svc_by_code)} services.")

        # ── Plans ────────────────────────────────────────────────────────
        for name, (monthly, yearly, users, assets, incidents, codes, desc) in PLANS.items():
            plan, _ = SubscriptionPlan.objects.update_or_create(
                name=name,
                defaults={
                    "description": desc,
                    "monthly_price": monthly,
                    "yearly_price": yearly,
                    "max_users": users,
                    "max_assets": assets,
                    "max_incidents": incidents,
                    "active": True,
                },
            )
            plan.services.set([svc_by_code[c] for c in codes if c in svc_by_code])
        self.stdout.write(f"Seeded {len(PLANS)} subscription plans.")

        # ── Admin user ───────────────────────────────────────────────────
        from accounts.models import User
        u, created = User.objects.get_or_create(
            username=opts["admin_user"],
            defaults={"email": opts["admin_email"], "is_staff": True,
                      "is_superuser": True, "is_platform_admin": True},
        )
        if created:
            u.set_password(opts["admin_password"])
            u.save()
            self.stdout.write(self.style.SUCCESS(
                f"Created platform admin '{u.username}' (password: {opts['admin_password']})."
            ))
        else:
            # Keep flags correct without resetting an existing password.
            User.objects.filter(pk=u.pk).update(
                is_staff=True, is_superuser=True, is_platform_admin=True,
            )
            self.stdout.write(f"Admin user '{u.username}' already exists.")

        self.stdout.write(self.style.SUCCESS("Bootstrap complete."))
