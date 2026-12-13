from django.conf import settings as django_settings
from django.shortcuts import render, redirect
from django.http import JsonResponse
from django.contrib.auth.decorators import login_required
from django.contrib import messages

from .wazuh.client import get_platform_wazuh_client, is_wazuh_configured
from .wazuh.agents import get_agents, get_agents_summary, get_agent_detail
from .wazuh.alerts import get_alerts
from .wazuh.groups import get_enrollment_key, assign_agent_to_tenant

from .wazuh.inventory import (
    get_agent_inventory_summary, get_agent_packages,
    get_agent_processes, get_agent_ports, get_agent_netiface,
    get_agent_os, get_agent_hardware, request_inventory_scan,
    InventoryAccessError,
)

def _membership(request):
    from accounts.membership import get_membership
    return get_membership(request)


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
        "can_remove": m.role in ("tenant_admin", "soc_manager"),
    })

@login_required
def agent_detail_view(request, agent_id):
    tenant = _tenant_from_request(request)
    if not tenant:
        from django.core.exceptions import PermissionDenied
        raise PermissionDenied

    try:
        agent = get_agent_detail(tenant, agent_id)
    except PermissionError:
        return JsonResponse({"error": "Agent not found."}, status=404)

    # Recent alerts for this agent only (ownership was checked just above).
    try:
        from .wazuh.indexer import search_alerts
        alerts = search_alerts([agent_id], size=10)
    except Exception:
        alerts = []

    # Inventory: cheap bundle for the summary cards + lists for the sections.
    from .wazuh import inventory as inv
    from .wazuh import indexer
    pkg_q = request.GET.get("pkg", "").strip()[:100]

    # The sections are independent Wazuh lookups (0.2–1 s each): fetch them in parallel.
    from concurrent.futures import ThreadPoolExecutor
    from django.db import connection as _conn

    def _run(fn, *a, **kw):
        try:
            return fn(*a, **kw)
        finally:
            _conn.close()   # each worker thread has its own DB connection

    def _vulns():
        if not indexer.is_configured():
            return [], None
        try:
            return indexer.agent_vulnerabilities([agent_id]), None
        except indexer.IndexerError as exc:
            return [], str(exc)

    jobs = {
        "summary":   (get_agent_inventory_summary, (tenant, agent_id), {}),
        "packages":  (inv.get_agent_list_page, (tenant, agent_id, "packages"),
                      {"limit": 500, "search": pkg_q or None, "sort": "+name"}),
        "processes": (inv.get_agent_list_page, (tenant, agent_id, "processes"), {"limit": 500, "sort": "+pid"}),
        "ports":     (inv.get_agent_list_page, (tenant, agent_id, "ports"), {"limit": 500, "sort": "+local_port"}),
        "netiface":  (inv.get_agent_netiface, (tenant, agent_id), {}),
        "sca":       (inv.get_agent_sca, (tenant, agent_id), {}),
        "rootcheck": (inv.get_agent_rootcheck, (tenant, agent_id), {}),
        "fim":       (inv.get_agent_fim, (tenant, agent_id), {}),
        "vulns":     (_vulns, (), {}),
    }
    with ThreadPoolExecutor(max_workers=len(jobs)) as pool:
        futures = {k: pool.submit(_run, fn, *a, **kw) for k, (fn, a, kw) in jobs.items()}
        got = {k: f.result() for k, f in futures.items()}
    summary = got["summary"]
    packages, packages_total = got["packages"]
    processes, processes_total = got["processes"]
    ports, ports_total = got["ports"]
    netiface, sca = got["netiface"], got["sca"]
    rootcheck, rootcheck_total = got["rootcheck"]
    fim, fim_total = got["fim"]
    vulns, vuln_error = got["vulns"]
    vuln_counts = {k: sum(1 for v in vulns if v["severity"] == k) for k in ("critical", "high", "medium", "low")}

    # Every top-level field Wazuh keeps about the agent, flattened for the "Agent details" table.
    def flat(d, prefix=""):
        for k, v in sorted((d or {}).items()):
            if isinstance(v, dict):
                yield from flat(v, f"{prefix}{k}.")
            elif isinstance(v, list):
                yield f"{prefix}{k}", ", ".join(str(x) for x in v)
            else:
                yield f"{prefix}{k}", v

    m = _membership(request)
    return render(request, "intergration/agent_detail.html", {
        "agent": agent,
        "agent_fields": list(flat(agent)),
        "ips": inv.primary_ips(netiface),
        "alerts": alerts,
        "inventory": summary,
        "packages": packages, "packages_total": packages_total, "pkg_q": pkg_q,
        "processes": processes, "processes_total": processes_total,
        "ports": ports, "ports_total": ports_total,
        "netiface": netiface,
        "sca": sca,
        "rootcheck": rootcheck, "rootcheck_total": rootcheck_total,
        "fim": fim, "fim_total": fim_total,
        "vulns": vulns, "vuln_counts": vuln_counts, "vuln_error": vuln_error,
        "indexer_configured": indexer.is_configured(),
        "can_remove": bool(m) and m.role in ("tenant_admin", "soc_manager"),
        "can_rescan": bool(m) and m.role in ("tenant_admin", "soc_manager"),
    })


@login_required
def remove_agent_view(request, agent_id):
    """POST: remove an agent from Wazuh and from IntelData (patch data). Alert history is kept."""
    from django.contrib import messages
    from django.shortcuts import redirect
    from soc.models import AuditLog, PatchStatus
    from .wazuh.agents import remove_agent

    if request.method != "POST":
        return JsonResponse({"error": "POST required"}, status=405)
    m = _membership(request)
    if not m:
        from django.core.exceptions import PermissionDenied
        raise PermissionDenied
    if m.role not in ("tenant_admin", "soc_manager"):
        messages.error(request, "Only tenant admins and SOC managers can remove agents.")
        return redirect("wazuh-agents")
    try:
        name = remove_agent(m.tenant, agent_id)
    except PermissionError as exc:
        messages.error(request, str(exc))
        return redirect("wazuh-agents")
    except Exception as exc:
        messages.error(request, f"Could not remove the agent: {exc}")
        return redirect("wazuh-agents")
    PatchStatus.objects.filter(tenant=m.tenant, agent_id=str(agent_id)).delete()
    AuditLog.objects.create(tenant=m.tenant, user=request.user, action="agent_remove",
                            detail=f"Removed agent {agent_id} ({name}) from Wazuh",
                            ip_address=request.META.get("REMOTE_ADDR"))
    messages.success(request, f"Agent {name} was removed. Uninstall the Wazuh agent on that machine too, "
                              f"or it will keep trying to connect.")
    return redirect("wazuh-agents")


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
        # Agents must not be newer than the manager (4.9.2).
        "agent_version": django_settings.WAZUH_AGENT_VERSION,
        "can_enroll": m.role in {"tenant_admin", "soc_manager"},
        "membership": m,
        "wazuh_configured": is_wazuh_configured(),
    })

@login_required
def agent_rescan_view(request, agent_id):
    if request.method != "POST":
        return JsonResponse({"error": "POST required"}, status=405)
    tenant = _tenant_from_request(request)
    if not tenant:
        return JsonResponse({"error": "No tenant."}, status=400)
    m = _membership(request)
    if not m or m.role not in ("tenant_admin", "soc_manager"):
        return JsonResponse({"error": "Not allowed."}, status=403)
    try:
        ok = request_inventory_scan(tenant, agent_id)
    except InventoryAccessError:
        return JsonResponse({"error": "Agent not found."}, status=404)

    # The detail page submits a plain form; send the user back with a message.
    if request.headers.get("x-requested-with") != "XMLHttpRequest":
        from django.contrib import messages
        from django.shortcuts import redirect
        if ok:
            messages.success(request, "Inventory scan requested. Results appear once Wazuh finishes the scan.")
        else:
            messages.error(request, "Could not request an inventory scan. Wazuh may be unreachable.")
        return redirect("wazuh-agent-detail", agent_id=agent_id)
    return JsonResponse({"queued": ok})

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


# ── One-command agent enrollment ──────────────────────────────────────────────
import re as _re
from django.http import HttpResponse
from django.template.loader import render_to_string
from django.views.decorators.csrf import csrf_exempt
from django.views.decorators.http import require_GET, require_POST
from django.views.decorators.cache import never_cache

from .wazuh import enrollment as _enroll
from .wazuh.groups import agent_manager_host

_AGENT_ROLES = {"tenant_admin", "soc_manager"}
_SAFE_HOST = _re.compile(r"^[A-Za-z0-9.:-]+$")
_SAFE_PIN = _re.compile(r"^[A-Za-z0-9+/=]{44}$")
_SAFE_VER = _re.compile(r"^\d+\.\d+\.\d+$")
_SAFE_SHA256 = _re.compile(r"^[0-9a-f]{64}$")
_OSES = ("linux", "windows", "macos")


def _enroll_base():
    """Public base URL + curl options (with TLS pin when configured)."""
    base = django_settings.ENROLL_PUBLIC_URL.rstrip("/")
    pin = django_settings.ENROLL_TLS_PIN
    if base.startswith("https://") and _SAFE_PIN.match(pin or ""):
        # Self-signed cert on a bare IP: skip CA/hostname checks but require the exact key.
        return base, f"-k --pinnedpubkey sha256//{pin}", True
    return base, "", base.startswith("https://")


def _client_ip(request):
    ip = request.META.get("REMOTE_ADDR", "")
    if ip in ("127.0.0.1", "::1"):  # behind our own nginx
        ip = request.META.get("HTTP_X_REAL_IP", ip)
    return ip or None


def _shell_error(msg, status):
    body = f'#!/usr/bin/env bash\necho "[IntelData] {msg}" >&2\nexit 1\n'
    return HttpResponse(body, status=status, content_type="text/plain; charset=utf-8")


@login_required
@require_POST
def enroll_generate(request):
    m = _membership(request)
    if not m:
        return JsonResponse({"error": "No organisation."}, status=403)
    if m.role not in _AGENT_ROLES:
        return JsonResponse({"error": "Only tenant admins and SOC managers can enroll agents."}, status=403)
    if not m.tenant.is_approved:
        return JsonResponse({"error": "Your organisation is awaiting approval."}, status=403)
    if not agent_manager_host() or get_platform_wazuh_client() is None:
        return JsonResponse({"error": "Wazuh is not connected."}, status=503)

    os_name = request.POST.get("os", "linux")
    if os_name not in _OSES:
        return JsonResponse({"error": "Unknown operating system."}, status=400)

    base, curl_opts, secure = _enroll_base()
    cert_sha = django_settings.ENROLL_TLS_CERT_SHA256
    if os_name == "windows" and base.startswith("https://") and not _SAFE_SHA256.match(cert_sha):
        return JsonResponse({"error": "Windows enrollment needs ENROLL_TLS_CERT_SHA256 set; contact support."},
                            status=503)

    token = _enroll.create_token(m.tenant, request.user)
    script_url = f"{base}/intergration/enroll/script/?os={os_name}"
    if os_name == "windows":
        # Run in PowerShell as Administrator. The first request is checked against
        # the pinned certificate fingerprint; the script then takes over.
        pin = (f"[Net.ServicePointManager]::ServerCertificateValidationCallback={{param($s,$c)"
               f"(-join([Security.Cryptography.SHA256]::Create().ComputeHash($c.GetRawCertData())"
               f"|%{{$_.ToString('x2')}}))-eq'{cert_sha}'}};") if base.startswith("https://") else ""
        command = ("[Net.ServicePointManager]::SecurityProtocol='Tls12';" + pin +
                   f"$w=New-Object Net.WebClient;$w.Headers['X-Enroll-Token']='{token}';"
                   f"iex $w.DownloadString('{script_url}')")
    else:
        opts = f"{curl_opts} " if curl_opts else ""
        command = f"curl -fsS {opts}-H 'X-Enroll-Token: {token}' '{script_url}' | sudo bash"
    return JsonResponse({"command": command, "secure": secure, "os": os_name,
                         "expires_in_minutes": int(_enroll.TOKEN_TTL.total_seconds() // 60)})


@csrf_exempt
@never_cache
@require_GET
def enroll_script(request):
    token = request.headers.get("X-Enroll-Token", "")
    row = _enroll.peek_token(token)
    if row is None:
        return _shell_error("This command is invalid, already used, or expired. Generate a new one.", 403)

    host = agent_manager_host() or ""
    version = django_settings.WAZUH_AGENT_VERSION
    if not _SAFE_HOST.match(host) or not _SAFE_VER.match(version):
        return _shell_error("Platform Wazuh settings are invalid; contact support.", 500)

    os_name = request.GET.get("os", "linux")
    if os_name not in _OSES:
        return _shell_error("Unknown operating system.", 400)

    base, curl_opts, _ = _enroll_base()
    cert_sha = django_settings.ENROLL_TLS_CERT_SHA256
    # The token is URL-safe base64, so it is safe inside single quotes.
    opts = " ".join(f"'{o}'" for o in curl_opts.split()) if curl_opts else ""
    opts = (opts + " " if opts else "") + f"'-H' 'X-Enroll-Token: {token}'"
    template = {"linux": "install_agent.sh", "macos": "install_agent_macos.sh",
                "windows": "install_agent.ps1"}[os_name]
    script = render_to_string(f"intergration/{template}", {
        "group": row.tenant.wazuh_group.group_name if hasattr(row.tenant, "wazuh_group") else "",
        "manager": host, "version": version,
        "register_url": f"{base}/intergration/enroll/register/",
        "curl_opts": opts,
        "token": token,
        "platform_host": base.split("://", 1)[-1].split("/")[0].rsplit(":", 1)[0],
        "cert_sha256": cert_sha if _SAFE_SHA256.match(cert_sha) else "",
    })
    return HttpResponse(script, content_type="text/plain; charset=utf-8")


@csrf_exempt
@never_cache
@require_POST
def enroll_register(request):
    token = request.headers.get("X-Enroll-Token", "")
    try:
        _, key = _enroll.register_agent(token, request.POST.get("name", ""), _client_ip(request))
    except _enroll.EnrollmentError as exc:
        return HttpResponse(str(exc), status=exc.status, content_type="text/plain")
    return HttpResponse(key, content_type="text/plain")
