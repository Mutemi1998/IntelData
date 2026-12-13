from django.urls import path
from django.views.generic import TemplateView
from . import views

urlpatterns = [
    # Dashboard
    path("", views.dashboard, name="dashboard"),
    path("doc/", TemplateView.as_view(template_name="soc/doc.html"), name="doc"),

    # Alerts / SIEM
    path("alerts/", views.alerts_view, name="alerts"),
    path("api/alerts/", views.api_alerts_json, name="api_alerts"),

    # Incidents
    path("incidents/", views.incidents_list, name="incidents"),
    path("incidents/new/", views.incident_create, name="incident_create"),
    path("incidents/<int:pk>/", views.incident_detail, name="incident_detail"),

    # Threat Intelligence
    path("threat-intel/", views.threat_intel_view, name="threat_intel"),
    path("threat-intel/blocklist/<str:ioc_type>.txt", views.ti_blocklist, name="ti_blocklist"),
    path("threat-intel/watchlist.csv", views.ti_watchlist_csv, name="ti_watchlist_csv"),
    path("api/threat-intel/feed/", views.api_ti_feed, name="api_ti_feed"),
    path("api/threat-intel/status/", views.api_ti_status, name="api_ti_status"),

    # Brand Protection
    path("brand-protection/", views.brand_protection_view, name="brand_protection"),
    path("brand-protection/settings/", views.brand_protection_settings_view, name="brand_protection_settings"),

    # Monitoring
    path("monitoring/", views.monitoring_view, name="monitoring"),
    path("api/monitors/", views.api_monitors, name="api_monitors"),

    # Patch Management
    path("patch-management/", views.patch_management_view, name="patch_management"),

    # Container Scanning (Trivy)
    path("container-scans/", views.container_scan_view, name="container_scans"),

    # Backup Management
    path("backup/", views.backup_management_view, name="backup_management"),

    # Reports & Exports
    path("reports/", views.reports_view, name="reports"),
    path("reports/generate/", views.report_generate, name="report_generate"),
    path("reports/<int:pk>/<str:fmt>/", views.report_download, name="report_download"),
    path("api/scans/export/", views.api_scans_export, name="api_scans_export"),
    path("reports/export/incidents.csv", views.export_incidents_csv, name="export_incidents_csv"),
    path("reports/export/vulnerabilities.csv", views.export_vulnerabilities_csv, name="export_vulnerabilities_csv"),

    # Risk Score (JSON API + page)
    path("api/risk-score/", views.risk_score_view, name="risk_score"),

    # Audit Log
    path("audit-log/", views.audit_log_view, name="audit_log"),

    # Vulnerability Scanner (Nuclei + Nikto + ZAP + SQLMap + testssl.sh + OpenVAS)
    path("vuln-scan/", views.vuln_scan_view, name="vuln_scan"),
    path("api/scan-status/", views.api_scan_status, name="api_scan_status"),
    path("api/tools/run/", views.api_tool_run, name="api_tool_run"),
    path("api/tools/preview/", views.api_tool_preview, name="api_tool_preview"),

    # Vulnerability Management (tracked findings from the scanner)
    path("vuln-management/", views.vuln_management_view, name="vuln_management"),
    path("vuln-management/export.csv", views.export_vuln_management_csv, name="vuln_management_csv"),

    # OpenCTI Intelligence Hub
    path("opencti/", views.opencti_view, name="opencti"),

    # User Management
    path("users/", views.users_management_view, name="users_management"),

    # Settings / Integrations
    path("settings/", views.settings_view, name="settings"),
]
