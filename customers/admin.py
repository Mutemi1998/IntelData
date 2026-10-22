from django.contrib import admin, messages
from django_tenants.admin import TenantAdminMixin

from .models import Tenant, TenantSettings


@admin.register(Tenant)
class TenantAdmin(TenantAdminMixin, admin.ModelAdmin):
    list_display = ("name", "schema_name", "approval_status", "approved_by", "approved_at", "created_on")
    list_filter = ("approval_status",)
    search_fields = ("name", "schema_name")
    readonly_fields = ("approved_at", "approved_by")
    actions = ("approve_selected", "reject_selected")

    @admin.action(description="Approve selected organisations (starts trial)")
    def approve_selected(self, request, queryset):
        from accounts.approval import approve_tenant
        n = 0
        for tenant in queryset.exclude(schema_name="public"):
            approve_tenant(tenant, request.user)
            n += 1
        self.message_user(request, f"Approved {n} organisation(s).", messages.SUCCESS)

    @admin.action(description="Reject / revoke selected organisations")
    def reject_selected(self, request, queryset):
        from accounts.approval import reject_tenant
        n = 0
        for tenant in queryset.exclude(schema_name="public"):
            reject_tenant(tenant, request.user)
            n += 1
        self.message_user(request, f"Rejected {n} organisation(s).", messages.WARNING)


@admin.register(TenantSettings)
class TenantSettingsAdmin(admin.ModelAdmin):
    list_display = ("tenant", "updated_at")
    search_fields = ("tenant__name", "tenant__schema_name")
    readonly_fields = ("created_at", "updated_at")
