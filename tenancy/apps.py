from django.apps import AppConfig


class TenancyConfig(AppConfig):
    """
    Placeholder tenant-schema app.

    IntelData uses row-level multi-tenancy (all data in the public schema,
    isolated by a tenant FK), but django-tenants requires TENANT_APPS to be
    non-empty. This app has no models, so no per-tenant tables are ever
    created — it exists purely to satisfy that requirement.
    """
    default_auto_field = "django.db.models.BigAutoField"
    name = "tenancy"
