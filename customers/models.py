from django.db import models
from django_tenants.models import TenantMixin, DomainMixin

class Tenant(TenantMixin):
    name = models.CharField(max_length=100)
    created_on = models.DateField(
        auto_now_add=True
    )

    # Billing linkage (Stripe). Kept on the tenant so it is reachable from the
    # public schema without a cross-schema join.
    stripe_customer_id     = models.CharField(max_length=255, blank=True)
    stripe_subscription_id = models.CharField(max_length=255, blank=True)

    # Row-level tenancy: tenants are logical rows in the public schema, not
    # separate Postgres schemas, so no schema is created when a tenant is saved.
    auto_create_schema = False
    auto_drop_schema = False

    def __str__(self):
        return self.name


class Domain(DomainMixin):
    pass


class TenantSettings(models.Model):
    """
    Per-tenant configuration blobs. Each field is a free-form JSON document so
    new settings can be added without a migration. Referenced throughout the
    SOC views (brand protection, scan defaults, retention, notifications).
    """
    tenant = models.OneToOneField(
        Tenant,
        on_delete=models.CASCADE,
        related_name="settings",
    )
    brand_protection_config = models.JSONField(default=dict, blank=True)
    scan_config             = models.JSONField(default=dict, blank=True)
    sys_config              = models.JSONField(default=dict, blank=True)
    prefs_config            = models.JSONField(default=dict, blank=True)
    created_at              = models.DateTimeField(auto_now_add=True)
    updated_at              = models.DateTimeField(auto_now=True)

    class Meta:
        verbose_name = "Tenant settings"
        verbose_name_plural = "Tenant settings"

    def __str__(self):
        return f"Settings → {self.tenant}"