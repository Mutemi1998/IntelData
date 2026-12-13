from django.conf import settings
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

    # New organisations must be approved by a platform admin before their
    # users can use the platform or start a subscription.
    APPROVAL_CHOICES = [
        ("pending", "Pending approval"),
        ("approved", "Approved"),
        ("rejected", "Rejected"),
    ]
    approval_status = models.CharField(
        max_length=20, choices=APPROVAL_CHOICES, default="pending", db_index=True,
    )
    approved_at = models.DateTimeField(null=True, blank=True)
    approved_by = models.ForeignKey(
        settings.AUTH_USER_MODEL, null=True, blank=True,
        on_delete=models.SET_NULL, related_name="+",
    )

    # Row-level tenancy: tenants are logical rows in the public schema, not
    # separate Postgres schemas, so no schema is created when a tenant is saved.
    auto_create_schema = False
    auto_drop_schema = False

    def __str__(self):
        return self.name

    @property
    def is_approved(self):
        return self.approval_status == "approved"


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