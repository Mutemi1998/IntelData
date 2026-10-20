"""
Mark every tool that needs no credentials as configured & active:

  * Docker-based scanners (Nuclei, Nikto, Trivy, Nmap, ZAP baseline)
  * Keyless brand-protection sources (dnstwist, CertStream, URLhaus, PhishStats,
    RDAP)

These run on demand with no API key, so there is nothing for an admin to enter —
this command simply registers them so they appear as "Active" in Settings →
Integrations. Idempotent.

    python manage.py configure_builtin_tools
"""
from django.core.management.base import BaseCommand
from django.utils import timezone


BUILTIN = {
    # vulnerability scanners (on-demand Docker)
    "nuclei":   "Nuclei",
    "nikto":    "Nikto",
    "trivy":    "Trivy",
    "nmap":     "Nmap",
    "zap":      "OWASP ZAP",
    # keyless brand-protection / intel sources
    "dnstwist":   "dnstwist",
    "certstream": "CertStream / CT",
    "urlhaus":    "URLhaus",
    "phishstats": "PhishStats",
    "rdap":       "RDAP",
}


class Command(BaseCommand):
    help = "Register all keyless / Docker-based tools as active integrations."

    def handle(self, *args, **opts):
        from intergration.models import PlatformIntegration

        n = 0
        for itype, label in BUILTIN.items():
            pi, created = PlatformIntegration.objects.get_or_create(
                integration_type=itype,
                defaults={"name": label, "base_url": "https://localhost",
                          "enabled": True, "status": "active"},
            )
            if not created and pi.status != "active":
                pi.status = "active"
                pi.enabled = True
                pi.last_sync = timezone.now()
                pi.save(update_fields=["status", "enabled", "last_sync"])
            n += 1
            self.stdout.write(f"  ✓ {label} ({itype}) active")
        self.stdout.write(self.style.SUCCESS(f"{n} built-in tools configured."))
