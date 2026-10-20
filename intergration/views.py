from django.shortcuts import render, redirect
from django.http import JsonResponse
from django.contrib.auth.decorators import login_required
from django.contrib import messages

from .wazuh.client import get_platform_wazuh_client, is_wazuh_configured
from .wazuh.agents import get_agents, get_agents_summary, get_agent_detail
from .wazuh.alerts import get_alerts
from .wazuh.groups import get_enrollment_key, assign_agent_to_tenant


def _membership(request):
    from accounts.models import TenantUser
    return (TenantUser.objects.filter(user=request.user)
            .select_related("tenant")
            .exclude(tenant__schema_name="public")
            .order_by("created_at")
            .first())


def _tenant_from_request(request):
    """
    Resolve the acting tenant from the user's membership (row-level tenancy),
    not request.tenant — which, with public-schema fallback, is always the
    public tenant. Returns None if the user has no real tenant.
    """
    m = _membership(request)
    return m.tenant if m else None


# ── Platform admin ────────────────────────────────────────────────────────────

def wazuh_status(request):
    """Platform-level Wazuh health check. Reports unconfigured instead of 500."""
    client = get_platform_wazuh_client()
    if client is None:
        return JsonResponse({
            "configured": is_wazuh_configured(),
            "status": "unavailable",
            "detail": "Wazuh is not configured or is unreachable. "
                      "Connect it in Settings → Integrations.",
        })
    try:
        info = client.get("/")
        summary = client.get("/agents/summary/status")
        return JsonResponse({
            "configured": True,
            "api_version": info.get("data", {}).get("api_version"),
            "hostname": info.get("data", {}).get("hostname"),
            "agents": summary.get("data", {}),
        })
    except Exception as e:
        return JsonResponse({"configured": True, "status": "error", "error": str(e)}, status=200)


# ── Tenant views ──────────────────────────────────────────────────────────────

@login_required
def agents_view(request):
    m = _membership(request)
    if not m:
        from django.core.exceptions import PermissionDenied
        raise PermissionDenied
    tenant = m.tenant
    agents  = get_agents(tenant)
    summary = get_agents_summary(tenant)
    enroll  = get_enrollment_key(tenant)
    return render(request, "intergration/agents.html", {
        "agents":  agents,
        "summary": summary,
        "enroll":  enroll,
        "membership": m,
        "wazuh_configured": is_wazuh_configured(),
    })


@login_required
def agent_detail_view(request, agent_id):
    tenant = _tenant_from_request(request)
    if not tenant:
        from django.core.exceptions import PermissionDenied
        raise PermissionDenied
    try:
        agent  = get_agent_detail(tenant, agent_id)
        alerts = [a for a in get_alerts(tenant, limit=10)
                  if str(a.get("agent", {}).get("id")) == str(agent_id)]
        return render(request, "intergration/agent_detail.html", {"agent": agent, "alerts": alerts})
    except PermissionError:
        return JsonResponse({"error": "Agent not found."}, status=404)


@login_required
def assign_agent_view(request):
    if request.method != "POST":
        return JsonResponse({"error": "POST required"}, status=405)
    tenant = _tenant_from_request(request)
    if not tenant:
        return JsonResponse({"error": "No tenant."}, status=400)
    if not is_wazuh_configured():
        return JsonResponse({"error": "Wazuh is not connected."}, status=400)
    try:
        assign_agent_to_tenant(tenant, request.POST.get("agent_id"))
        return JsonResponse({"success": True})
    except Exception as e:
        return JsonResponse({"error": str(e)}, status=400)


@login_required
def enrollment_instructions_view(request):
    m = _membership(request)
    if not m:
        from django.core.exceptions import PermissionDenied
        raise PermissionDenied
    return render(request, "intergration/enroll.html", {
        "enroll": get_enrollment_key(m.tenant),
        "membership": m,
        "wazuh_configured": is_wazuh_configured(),
    })


# ── API endpoints ─────────────────────────────────────────────────────────────

@login_required
def api_agents(request):
    tenant = _tenant_from_request(request)
    return JsonResponse({"agents": get_agents(tenant) if tenant else [],
                         "wazuh_configured": is_wazuh_configured()})


@login_required
def api_alerts(request):
    tenant = _tenant_from_request(request)
    limit = int(request.GET.get("limit", 20))
    return JsonResponse({"alerts": get_alerts(tenant, limit=limit) if tenant else [],
                         "wazuh_configured": is_wazuh_configured()})


@login_required
def api_summary(request):
    tenant = _tenant_from_request(request)
    if not tenant:
        return JsonResponse({"total": 0, "active": 0, "disconnected": 0,
                             "never_connected": 0, "pending": 0})
    return JsonResponse(get_agents_summary(tenant))
