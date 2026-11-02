import logging

from django.db import transaction
from django.db.models.signals import post_save
from django.dispatch import receiver

from .models import Tenant

logger = logging.getLogger(__name__)


@receiver(post_save, sender=Tenant)
def create_tenant_wazuh_group(sender, instance, created, **kwargs):
    """Give every new tenant its own Wazuh group as soon as it is created."""
    if not created or instance.schema_name == "public":
        return

    def _create():
        from intergration.wazuh.groups import get_or_create_tenant_group
        try:
            get_or_create_tenant_group(instance)
        except Exception as exc:
            # Signup must never fail because Wazuh is down.
            logger.warning("Wazuh group for %s not created yet: %s", instance, exc)

    transaction.on_commit(_create)
