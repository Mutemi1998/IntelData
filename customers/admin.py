from django.contrib import admin
from django_tenants.admin import TenantAdminMixin
from .models import Tenant

@admin.register(Tenant)
class TenantAdmin(TenantAdminMixin, admin.ModelAdmin):
        list_display = [field.name for field in Tenant._meta.fields]


from .models import TenantSettings


@admin.register(TenantSettings)
class TenantSettingsAdmin(admin.ModelAdmin):
    list_display = ("tenant", "updated_at")
    search_fields = ("tenant__name", "tenant__schema_name")
    readonly_fields = ("created_at", "updated_at")
