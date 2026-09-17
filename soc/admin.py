from django.contrib import admin
from .models import (
    Incident, IncidentComment,
    BrandDomain, MonitorCheck,
    PatchStatus, BackupJob,
)


@admin.register(Incident)
class IncidentAdmin(admin.ModelAdmin):
    list_display = ("pk", "title", "severity", "status", "category", "assigned_to", "created_at")
    list_filter = ("severity", "status", "category")
    search_fields = ("title", "description", "source_ip", "affected_host")
    ordering = ("-created_at",)
    date_hierarchy = "created_at"


@admin.register(IncidentComment)
class IncidentCommentAdmin(admin.ModelAdmin):
    list_display = ("pk", "incident", "author", "created_at")
    ordering = ("-created_at",)


@admin.register(BrandDomain)
class BrandDomainAdmin(admin.ModelAdmin):
    list_display = ("domain", "tenant", "risk", "status", "fuzzer_type", "dns_a", "first_seen")
    list_filter = ("risk", "status")
    search_fields = ("domain", "dns_a")
    ordering = ("-first_seen",)


@admin.register(MonitorCheck)
class MonitorCheckAdmin(admin.ModelAdmin):
    list_display = ("name", "tenant", "target", "check_type", "status", "response_ms", "last_check")
    list_filter = ("check_type", "status")
    search_fields = ("name", "target")
    ordering = ("-last_check",)


@admin.register(PatchStatus)
class PatchStatusAdmin(admin.ModelAdmin):
    list_display = ("hostname", "tenant", "agent_id", "os_platform", "status", "cve_count", "sca_score", "last_sync")
    list_filter = ("status", "os_platform")
    search_fields = ("hostname", "agent_id")
    ordering = ("-last_sync",)


@admin.register(BackupJob)
class BackupJobAdmin(admin.ModelAdmin):
    list_display = ("name", "tenant", "target", "status", "size_gb", "verified", "last_run", "next_run")
    list_filter = ("status", "verified")
    search_fields = ("name", "target", "destination")
    ordering = ("-last_run",)
