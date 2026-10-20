from django.contrib import admin
from .models import (
    Incident, IncidentComment,
    BrandDomain, MonitorCheck,
    PatchStatus, BackupJob,
    TenantRiskScore, SLAPolicy, IncidentSLA,
    IOCWatchlist, ThreatFeedEntry, ContainerScan, AuditLog,
    VulnScan,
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


@admin.register(TenantRiskScore)
class TenantRiskScoreAdmin(admin.ModelAdmin):
    list_display = ("tenant", "score", "grade", "incident_pts", "monitor_pts", "patch_pts", "brand_pts", "computed_at")
    list_filter = ("grade",)
    ordering = ("-computed_at",)
    readonly_fields = ("computed_at",)


@admin.register(SLAPolicy)
class SLAPolicyAdmin(admin.ModelAdmin):
    list_display = ("tenant", "severity", "ack_minutes", "resolve_hours")
    list_filter = ("severity",)
    ordering = ("tenant", "severity")


@admin.register(IncidentSLA)
class IncidentSLAAdmin(admin.ModelAdmin):
    list_display = ("incident", "ack_deadline", "resolve_deadline", "ack_at", "ack_met", "resolve_met")
    list_filter = ("ack_met", "resolve_met")
    ordering = ("-ack_deadline",)


@admin.register(IOCWatchlist)
class IOCWatchlistAdmin(admin.ModelAdmin):
    list_display = ("value", "ioc_type", "tenant", "severity", "active", "hit_count", "last_hit", "added_by", "created_at")
    list_filter = ("ioc_type", "severity", "active")
    search_fields = ("value", "description", "source")
    ordering = ("-created_at",)
    readonly_fields = ("hit_count", "last_hit", "created_at")


@admin.register(ThreatFeedEntry)
class ThreatFeedEntryAdmin(admin.ModelAdmin):
    list_display = ("value", "ioc_type", "feed", "severity", "confidence", "last_seen")
    list_filter = ("feed", "ioc_type", "severity")
    search_fields = ("value",)
    ordering = ("-last_seen",)


@admin.register(ContainerScan)
class ContainerScanAdmin(admin.ModelAdmin):
    list_display = ("image", "tenant", "status", "critical", "high", "medium", "low", "total", "scanned_at")
    list_filter = ("status",)
    search_fields = ("image",)
    ordering = ("-scanned_at",)
    readonly_fields = ("scanned_at", "created_at")


@admin.register(AuditLog)
class AuditLogAdmin(admin.ModelAdmin):
    list_display = ("action", "tenant", "user", "ip_address", "created_at")
    list_filter = ("action",)
    search_fields = ("detail", "ip_address")
    ordering = ("-created_at",)
    readonly_fields = ("created_at",)

    def has_change_permission(self, request, obj=None):
        return False  # Immutable audit log — no edits in admin

    def has_delete_permission(self, request, obj=None):
        return request.user.is_superuser  # Superuser only


@admin.register(VulnScan)
class VulnScanAdmin(admin.ModelAdmin):
    list_display = ("pk", "tool", "target", "tenant", "status", "critical", "high", "medium", "low", "total", "initiated_by", "scanned_at")
    list_filter = ("tool", "status")
    search_fields = ("target", "error_msg")
    ordering = ("-scanned_at",)
    readonly_fields = ("scanned_at", "created_at", "report")


from .models import ScanSchedule, SIEMAlert


@admin.register(ScanSchedule)
class ScanScheduleAdmin(admin.ModelAdmin):
    list_display = ("target", "tenant", "tool", "frequency", "profile", "active", "last_run", "next_run")
    list_filter = ("frequency", "profile", "active", "tool")
    search_fields = ("target",)
    ordering = ("target",)


@admin.register(SIEMAlert)
class SIEMAlertAdmin(admin.ModelAdmin):
    list_display = ("rule_desc", "tenant", "severity", "level", "agent_name", "acknowledged", "timestamp")
    list_filter = ("severity", "source", "acknowledged")
    search_fields = ("rule_desc", "rule_id", "agent_name", "full_log")
    ordering = ("-timestamp", "-created_at")
    readonly_fields = ("created_at",)
