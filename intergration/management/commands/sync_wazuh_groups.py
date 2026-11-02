from django.core.management.base import BaseCommand

from customers.models import Tenant
from intergration.wazuh.groups import get_or_create_tenant_group


class Command(BaseCommand):
    help = "Make sure every tenant has its own Wazuh group (creates missing ones)."

    def handle(self, *args, **options):
        for tenant in Tenant.objects.exclude(schema_name="public").order_by("id"):
            try:
                group = get_or_create_tenant_group(tenant)
                self.stdout.write(f"  {tenant.name:<25} -> {group}")
            except Exception as exc:
                self.stderr.write(f"  {tenant.name:<25} !! {exc}")
