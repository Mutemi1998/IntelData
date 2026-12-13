"""Purge data older than each tenant's retention settings (Settings → System)."""
from django.core.management.base import BaseCommand


class Command(BaseCommand):
    help = "Apply per-tenant data retention limits."

    def handle(self, *args, **opts):
        from customers.models import Tenant
        from soc.retention import apply_retention
        for tenant in Tenant.objects.exclude(schema_name="public"):
            removed = apply_retention(tenant)
            if any(removed.values()):
                self.stdout.write(f"{tenant}: {removed}")
        self.stdout.write(self.style.SUCCESS("Retention applied."))
