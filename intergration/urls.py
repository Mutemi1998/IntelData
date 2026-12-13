from django.urls import path
from . import views

urlpatterns = [
    # Platform
    path("status/",              views.wazuh_status,               name="wazuh-status"),

    # Tenant pages
    path("agents/",              views.agents_view,                 name="wazuh-agents"),
    path("agents/assign/",       views.assign_agent_view,           name="wazuh-assign-agent"),
    path("agents/<str:agent_id>/", views.agent_detail_view,         name="wazuh-agent-detail"),
    path("agents/<str:agent_id>/remove/", views.remove_agent_view, name="wazuh-agent-remove"),
    path("enroll/",              views.enrollment_instructions_view, name="wazuh-enroll"),
    path("enroll/generate/",     views.enroll_generate,             name="wazuh-enroll-generate"),
    path("enroll/script/",       views.enroll_script,               name="wazuh-enroll-script"),
    path("enroll/register/",     views.enroll_register,             name="wazuh-enroll-register"),
    path("agents/<str:agent_id>/rescan/", views.agent_rescan_view, name="wazuh-agent-rescan"),

    # JSON API
    path("api/agents/",          views.api_agents,                  name="api-agents"),
    path("api/alerts/",          views.api_alerts,                  name="api-alerts"),
    path("api/summary/",         views.api_summary,                 name="api-summary"),
]
