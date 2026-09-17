from django.urls import path
from . import views

urlpatterns = [
    # Dashboard
    path("", views.dashboard, name="dashboard"),

    # Alerts
    path("alerts/", views.alerts_view, name="alerts"),
    path("api/alerts/", views.api_alerts_json, name="api_alerts"),

    # Incidents
    path("incidents/", views.incidents_list, name="incidents"),
    path("incidents/new/", views.incident_create, name="incident_create"),
    path("incidents/<int:pk>/", views.incident_detail, name="incident_detail"),

    # Brand Protection
    path("brand-protection/", views.brand_protection_view, name="brand_protection"),

    # Monitoring
    path("monitoring/", views.monitoring_view, name="monitoring"),

    # Patch Management
    path("patch-management/", views.patch_management_view, name="patch_management"),

    # Backup Management
    path("backup/", views.backup_management_view, name="backup_management"),

    # Threat Intelligence
    path("threat-intel/", views.threat_intel_view, name="threat_intel"),

    # Reports
    path("reports/", views.reports_view, name="reports"),
    path("reports/export/incidents.csv", views.export_incidents_csv, name="export_incidents_csv"),
    path("reports/export/vulnerabilities.csv", views.export_vulnerabilities_csv, name="export_vulnerabilities_csv"),
]
