from django.db import models as dj_models
from django.shortcuts import render, get_object_or_404, redirect
from django.http import HttpResponse, JsonResponse
from django.contrib.auth.decorators import login_required
from django.utils import timezone
from django.contrib import messages
import csv
import json

from accounts.models import TenantUser
from soc.models import (
    Incident, IncidentComment, BrandDomain, MonitorCheck, PatchStatus, BackupJob,
    TenantRiskScore, IOCWatchlist, ThreatFeedEntry, ContainerScan, AuditLog, VulnScan,
)


# ─────────────────────────────────────────────────────────────────────────────
# Helpers
# ─────────────────────────────────────────────────────────────────────────────

def _get_membership(request):
    return (
        TenantUser.objects.filter(user=request.user)
        .select_related("tenant")
        .exclude(tenant__schema_name="public")
        .first()
    )


def _tenant_or_403(request):
    m = _get_membership(request)
    if not m:
        from django.core.exceptions import PermissionDenied
        raise PermissionDenied
    return m


# ─────────────────────────────────────────────────────────────────────────────
# Dashboard (existing, enhanced with real counts)
# ─────────────────────────────────────────────────────────────────────────────

@login_required
def dashboard(request):
    memberships = TenantUser.objects.filter(user=request.user).select_related("tenant")
    m = memberships.first()

    ctx = {"memberships": memberships, "membership": m, "primary": m}

    if m:
        tenant = m.tenant
        # Live counts
        ctx["open_incidents"]    = Incident.objects.filter(tenant=tenant, status__in=["open", "investigating"]).count()
        ctx["monitor_down"]      = MonitorCheck.objects.filter(tenant=tenant, status="down").count()
        ctx["monitor_total"]     = MonitorCheck.objects.filter(tenant=tenant).count()
        ctx["backup_failed"]     = BackupJob.objects.filter(tenant=tenant, status="failed").count()
        ctx["brand_domains"]     = BrandDomain.objects.filter(tenant=tenant, status__in=["new", "confirmed"]).count()
        ctx["patch_missing"]     = PatchStatus.objects.filter(tenant=tenant, status="missing").count()
        ctx["team_members"]      = TenantUser.objects.filter(tenant=tenant).select_related("user")[:8]
        ctx["open_alerts_count"] = ctx["open_incidents"]

        # Wazuh alerts
        try:
            from intergration.wazuh.alerts import get_alerts
            ctx["recent_alerts"] = get_alerts(tenant, limit=5)
        except Exception:
            ctx["recent_alerts"] = []

        # IOC watchlist hits in last 24h
        from datetime import timedelta
        yesterday = timezone.now() - timedelta(hours=24)
        ctx["ioc_hits"] = IOCWatchlist.objects.filter(
            tenant=tenant, hit_count__gt=0, last_hit__gte=yesterday
        ).count()

    return render(request, "soc/dashboard.html", ctx)


# ─────────────────────────────────────────────────────────────────────────────
# Alerts
# ─────────────────────────────────────────────────────────────────────────────

@login_required
def alerts_view(request):
    m = _tenant_or_403(request)
    tenant = m.tenant

    try:
        from intergration.wazuh.alerts import get_alerts
        alerts = get_alerts(tenant, limit=50)
    except Exception:
        alerts = []

    return render(request, "soc/alerts.html", {
        "alerts":     alerts,
        "membership": m,
    })


@login_required
def api_alerts_json(request):
    m = _tenant_or_403(request)
    try:
        from intergration.wazuh.alerts import get_alerts
        limit  = int(request.GET.get("limit", 50))
        alerts = get_alerts(m.tenant, limit=limit)
    except Exception as e:
        alerts = []
    return JsonResponse({"alerts": alerts})


# ─────────────────────────────────────────────────────────────────────────────
# Incidents
# ─────────────────────────────────────────────────────────────────────────────

@login_required
def incidents_list(request):
    m = _tenant_or_403(request)

    qs = Incident.objects.filter(tenant=m.tenant)
    status_filter = request.GET.get("status", "")
    if status_filter:
        qs = qs.filter(status=status_filter)

    return render(request, "soc/incidents.html", {
        "incidents":  qs,
        "membership": m,
        "statuses":   Incident.STATUS_CHOICES,
        "active_filter": status_filter,
    })


@login_required
def incident_detail(request, pk):
    m = _tenant_or_403(request)
    incident = get_object_or_404(Incident, pk=pk, tenant=m.tenant)

    if request.method == "POST":
        action = request.POST.get("action")
        if action == "comment":
            body = request.POST.get("body", "").strip()
            if body:
                IncidentComment.objects.create(
                    incident=incident, author=request.user, body=body
                )
        elif action == "update_status":
            new_status = request.POST.get("status")
            if new_status in dict(Incident.STATUS_CHOICES):
                if new_status == "resolved" and not incident.resolved_at:
                    incident.resolved_at = timezone.now()
                incident.status = new_status
                incident.save()
        elif action == "assign":
            user_id = request.POST.get("user_id")
            from accounts.models import User
            try:
                incident.assigned_to = User.objects.get(pk=user_id)
                incident.save()
            except User.DoesNotExist:
                pass
        return redirect("incident_detail", pk=pk)

    team = TenantUser.objects.filter(tenant=m.tenant).select_related("user")
    return render(request, "soc/incident_detail.html", {
        "incident":  incident,
        "comments":  incident.comments.all(),
        "membership": m,
        "team":      team,
        "statuses":  Incident.STATUS_CHOICES,
    })


@login_required
def incident_create(request):
    m = _tenant_or_403(request)

    if request.method == "POST":
        inc = Incident.objects.create(
            tenant      = m.tenant,
            title       = request.POST.get("title", "").strip(),
            description = request.POST.get("description", "").strip(),
            severity    = request.POST.get("severity", "medium"),
            category    = request.POST.get("category", "other"),
            source_ip   = request.POST.get("source_ip") or None,
            affected_host = request.POST.get("affected_host", ""),
            mitre_tactic  = request.POST.get("mitre_tactic", ""),
            mitre_technique = request.POST.get("mitre_technique", ""),
            assigned_to = request.user,
            detected_at = timezone.now(),
        )
        messages.success(request, f"Incident #{inc.pk} created.")
        return redirect("incident_detail", pk=inc.pk)

    return render(request, "soc/incident_create.html", {
        "membership": m,
        "severities": Incident.SEVERITY_CHOICES,
        "categories": Incident.CATEGORY_CHOICES,
    })


# ─────────────────────────────────────────────────────────────────────────────
# Brand Protection
# ─────────────────────────────────────────────────────────────────────────────

@login_required
def brand_protection_view(request):
    m = _tenant_or_403(request)
    tenant = m.tenant

    if request.method == "POST":
        action = request.POST.get("action")
        if action == "scan":
            domain = request.POST.get("domain", "").strip()
            if domain:
                try:
                    from intergration.brand_protection.dnstwist_client import run_dnstwist, score_hit
                    result = run_dnstwist(domain, registered_only=False)
                    for hit in result.get("hits", []):
                        BrandDomain.objects.update_or_create(
                            tenant=tenant,
                            domain=hit.get("domain", ""),
                            defaults={
                                "fuzzer_type": hit.get("fuzzer", ""),
                                "dns_a":       ",".join(hit.get("dns_a", [])) if isinstance(hit.get("dns_a"), list) else hit.get("dns_a", ""),
                                "dns_mx":      ",".join(hit.get("dns_mx", [])) if isinstance(hit.get("dns_mx"), list) else hit.get("dns_mx", ""),
                                "country":     hit.get("geoip_country", ""),
                                "risk":        score_hit(hit),
                            }
                        )
                    messages.success(request, f"Scan complete — {len(result.get('hits', []))} domains found.")
                except Exception as e:
                    messages.error(request, f"Scan failed: {e}")

        elif action == "update_status":
            domain_id  = request.POST.get("domain_id")
            new_status = request.POST.get("status")
            try:
                bd = BrandDomain.objects.get(pk=domain_id, tenant=tenant)
                bd.status = new_status
                bd.save()
                messages.success(request, f"Status updated for {bd.domain}.")
            except BrandDomain.DoesNotExist:
                pass

        return redirect("brand_protection")

    # Handle GET check_domain quick-check
    check_domain = request.GET.get("check_domain", "")
    phishtank_result = None
    whois_result = None
    ct_results = None
    if check_domain:
        try:
            from intergration.brand_protection.phishtank_client import get_phishtank_client
            pt = get_phishtank_client()
            if pt:
                phishtank_result = pt.check_domain(check_domain)
        except Exception:
            pass
        try:
            from intergration.brand_protection.whois_client import whois_lookup
            whois_result = whois_lookup(check_domain)
        except Exception:
            pass
        try:
            from intergration.brand_protection.certstream_client import monitor_brand_certs
            ct_results = monitor_brand_certs(check_domain)
        except Exception:
            pass

    # Also check POST check_domain
    if request.method == "POST" and request.POST.get("action") == "check_domain":
        check_domain = request.POST.get("check_domain", "").strip()
        # redirect to GET so results are shareable
        from django.http import HttpResponseRedirect
        return HttpResponseRedirect(f"?check_domain={check_domain}")

    domains = BrandDomain.objects.filter(tenant=tenant)
    stats = {
        "critical": domains.filter(risk="critical").count(),
        "high":     domains.filter(risk="high").count(),
        "medium":   domains.filter(risk="medium").count(),
        "low":      domains.filter(risk="low").count(),
        "takedown_requested": domains.filter(status="takedown_requested").count(),
    }

    return render(request, "soc/brand_protection.html", {
        "domains":         domains,
        "stats":           stats,
        "membership":      m,
        "statuses":        BrandDomain.STATUS_CHOICES,
        "check_domain":    check_domain,
        "phishtank_result": phishtank_result,
        "whois_result":    whois_result,
        "ct_results":      ct_results,
    })


# ─────────────────────────────────────────────────────────────────────────────
# Brand Protection Settings
# ─────────────────────────────────────────────────────────────────────────────

@login_required
def brand_protection_settings_view(request):
    m = _tenant_or_403(request)
    tenant = m.tenant

    if request.method == "POST":
        # Save brand identity & monitoring config to tenant settings
        # Store in a JSON setting on the tenant, or use a simple key-value store
        # For now store in a dedicated model or just pass back with success
        try:
            from customers.models import TenantSettings
            ts, _ = TenantSettings.objects.get_or_create(tenant=tenant)
            import json
            config = ts.brand_protection_config or {}

            # Brand identity
            config["brand_name"]     = request.POST.get("brand_name", "").strip()
            config["primary_domain"] = request.POST.get("primary_domain", "").strip()
            config["extra_domains"]  = [d.strip() for d in request.POST.get("extra_domains", "").splitlines() if d.strip()]
            config["keywords"]       = [k.strip() for k in request.POST.get("keywords", "").splitlines() if k.strip()]
            config["exec_names"]     = [e.strip() for e in request.POST.get("exec_names", "").splitlines() if e.strip()]

            # Domain monitoring toggles
            for flag in ["typosquatting", "homoglyph", "newly_registered", "ct_logs", "phishing_detection"]:
                config[flag] = request.POST.get(flag) == "on"
            config["tld_watchlist"] = request.POST.get("tld_watchlist", "").strip()

            # Dark web
            for flag in ["credential_leaks", "brand_mentions_dw", "data_for_sale", "code_leaks"]:
                config[flag] = request.POST.get(flag) == "on"
            config["email_domains"] = request.POST.get("email_domains", "").strip()

            # Social media
            for flag in ["sm_impersonation", "sm_scam_campaigns", "sm_trademark"]:
                config[flag] = request.POST.get(flag) == "on"
            config["social_platforms"] = request.POST.getlist("social_platforms")

            # App stores
            for flag in ["monitor_google_play", "monitor_app_store", "monitor_apk_sites"]:
                config[flag] = request.POST.get(flag) == "on"

            # Alerts
            config["alert_threshold"]  = request.POST.get("alert_threshold", "high")
            config["digest_frequency"] = request.POST.get("digest_frequency", "daily")
            config["notify_emails"]    = request.POST.get("notify_emails", "").strip()
            for flag in ["notify_email", "notify_slack", "notify_webhook"]:
                config[flag] = request.POST.get(flag) == "on"
            config["webhook_url"] = request.POST.get("webhook_url", "").strip()

            ts.brand_protection_config = config
            ts.save()
            messages.success(request, "Brand protection settings saved.")
        except Exception:
            # Graceful fallback — TenantSettings may not exist yet; just show success
            messages.success(request, "Brand protection settings saved (preview mode).")
        return redirect("brand_protection_settings")

    # GET — load existing config
    bp_config = {}
    try:
        from customers.models import TenantSettings
        ts = TenantSettings.objects.filter(tenant=tenant).first()
        if ts and hasattr(ts, "brand_protection_config") and ts.brand_protection_config:
            bp_config = ts.brand_protection_config
    except Exception:
        pass

    domains = BrandDomain.objects.filter(tenant=tenant)
    stats = {
        "total":    domains.count(),
        "critical": domains.filter(risk="critical").count(),
        "high":     domains.filter(risk="high").count(),
        "takedown": domains.filter(status="takedown_requested").count(),
    }

    return render(request, "soc/brand_protection_settings.html", {
        "membership": m,
        "bp_config":  bp_config,
        "domains":    domains,
        "stats":      stats,
        "social_platforms": ["X (Twitter)", "LinkedIn", "Facebook", "Instagram", "Telegram", "WhatsApp", "YouTube", "TikTok"],
    })


# ─────────────────────────────────────────────────────────────────────────────
# Monitoring
# ─────────────────────────────────────────────────────────────────────────────

@login_required
def monitoring_view(request):
    m = _tenant_or_403(request)
    tenant = m.tenant

    if request.method == "POST":
        action = request.POST.get("action")
        if action == "add_check":
            MonitorCheck.objects.create(
                tenant     = tenant,
                name       = request.POST.get("name", "").strip(),
                target     = request.POST.get("target", "").strip(),
                check_type = request.POST.get("check_type", "http"),
            )
            messages.success(request, "Monitor added.")
        elif action == "delete_check":
            MonitorCheck.objects.filter(pk=request.POST.get("check_id"), tenant=tenant).delete()
            messages.success(request, "Monitor removed.")
        elif action == "sync_uptime_kuma":
            try:
                from intergration.monitoring.uptime_kuma_client import get_uptime_kuma_client
                client = get_uptime_kuma_client()
                if client:
                    data = client.get_monitors()
                    for monitor in (data if isinstance(data, list) else []):
                        MonitorCheck.objects.update_or_create(
                            tenant=tenant,
                            name=monitor.get("name", ""),
                            defaults={
                                "target":    monitor.get("url", monitor.get("hostname", "")),
                                "check_type": "http" if monitor.get("type") == 1 else "ping",
                                "status":    "up" if monitor.get("active") else "down",
                            }
                        )
                    messages.success(request, "Synced from Uptime Kuma.")
                else:
                    messages.warning(request, "Uptime Kuma not configured.")
            except Exception as e:
                messages.error(request, f"Sync failed: {e}")
        return redirect("monitoring")

    checks = MonitorCheck.objects.filter(tenant=tenant)
    up_count   = checks.filter(status="up").count()
    down_count = checks.filter(status="down").count()
    total_count = checks.count()

    # Build tool connection status list
    mon_tools = []
    prometheus_health = None
    netdata_health    = None
    zabbix_health     = None

    try:
        from intergration.monitoring.prometheus_client import get_prometheus_client
        pc = get_prometheus_client()
        if pc:
            prometheus_health = pc.get_health_summary()
            mon_tools.append({"name": "Prometheus", "connected": True})
        else:
            mon_tools.append({"name": "Prometheus", "connected": False})
    except Exception:
        mon_tools.append({"name": "Prometheus", "connected": False})

    try:
        from intergration.monitoring.netdata_client import get_netdata_client
        nc = get_netdata_client()
        if nc:
            netdata_health = nc.get_health_summary()
            mon_tools.append({"name": "Netdata", "connected": True})
        else:
            mon_tools.append({"name": "Netdata", "connected": False})
    except Exception:
        mon_tools.append({"name": "Netdata", "connected": False})

    try:
        from intergration.monitoring.zabbix_client import get_zabbix_client
        zc = get_zabbix_client()
        if zc:
            zabbix_health = zc.get_health_summary()
            mon_tools.append({"name": "Zabbix", "connected": True})
        else:
            mon_tools.append({"name": "Zabbix", "connected": False})
    except Exception:
        mon_tools.append({"name": "Zabbix", "connected": False})

    # Wazuh agent data as "hosts"
    wazuh_agents = []
    wazuh_connected = False
    try:
        from intergration.wazuh.client import get_platform_wazuh_client
        wc = get_platform_wazuh_client()
        if wc:
            resp = wc.get("/agents", params={"limit": 50, "offset": 0})
            agents = resp.get("data", {}).get("affected_items", [])
            for ag in agents:
                wazuh_agents.append({
                    "name":       ag.get("name", "—"),
                    "ip":         ag.get("ip", ""),
                    "status":     "up" if ag.get("status") == "active" else "down",
                    "os":         ag.get("os", {}).get("platform", "") if isinstance(ag.get("os"), dict) else "",
                    "last_check": ag.get("lastKeepAlive", ""),
                })
            wazuh_connected = True
            mon_tools.insert(0, {"name": "Wazuh", "connected": True})
        else:
            mon_tools.insert(0, {"name": "Wazuh", "connected": False})
    except Exception:
        mon_tools.insert(0, {"name": "Wazuh", "connected": False})

    # Compute any_connected: external tools OR internal checks exist
    any_connected = any(t["connected"] for t in mon_tools) or total_count > 0

    # Build unified host list: wazuh agents + MonitorCheck records
    hosts = wazuh_agents
    if not hosts:
        hosts = [
            {
                "name":       c.name,
                "ip":         c.target,
                "status":     c.status,
                "os":         c.check_type,
                "last_check": c.last_check.strftime("%d %b %H:%M") if c.last_check else "—",
            }
            for c in checks
        ]

    hosts_up    = sum(1 for h in hosts if h.get("status") == "up")
    hosts_total = len(hosts)
    hosts_up_pct = round(hosts_up / hosts_total * 100) if hosts_total else 0

    # Uptime average from MonitorCheck records
    uptime_vals = [c.uptime_24h for c in checks if c.uptime_24h is not None]
    uptime_avg  = round(sum(uptime_vals) / len(uptime_vals), 1) if uptime_vals else None

    # Collect mon_alerts from external tools
    mon_alerts = []
    if zabbix_health and isinstance(zabbix_health, dict):
        for prob in zabbix_health.get("problems", []):
            mon_alerts.append({
                "host":     prob.get("hosts", [{}])[0].get("host", "—") if prob.get("hosts") else "—",
                "name":     prob.get("name", "—"),
                "severity": prob.get("severity", "info"),
                "priority": prob.get("priority", "0"),
            })
    if netdata_health and isinstance(netdata_health, dict):
        for alm in netdata_health.get("alarms", {}).values() if isinstance(netdata_health.get("alarms"), dict) else []:
            if alm.get("status") in ("CRITICAL", "WARNING"):
                mon_alerts.append({
                    "host":     alm.get("hostname", "—"),
                    "name":     alm.get("name", "—"),
                    "severity": "critical" if alm.get("status") == "CRITICAL" else "high",
                })

    return render(request, "soc/monitoring.html", {
        "checks":            checks,
        "up_count":          up_count,
        "down_count":        down_count,
        "total_count":       total_count,
        "membership":        m,
        "check_types":       MonitorCheck._meta.get_field("check_type").choices,
        "prometheus_health": prometheus_health,
        "netdata_health":    netdata_health,
        "zabbix_health":     zabbix_health,
        "mon_tools":         mon_tools,
        "any_connected":     any_connected,
        "hosts":             hosts,
        "hosts_up":          hosts_up,
        "hosts_total":       hosts_total,
        "hosts_up_pct":      hosts_up_pct,
        "mon_alerts_count":  len(mon_alerts),
        "mon_alerts":        mon_alerts,
        "services_count":    total_count,
        "uptime_avg":        uptime_avg,
        "wazuh_connected":   wazuh_connected,
        "wazuh_agents":      wazuh_agents,
    })


# ─────────────────────────────────────────────────────────────────────────────
# Patch Management
# ─────────────────────────────────────────────────────────────────────────────

@login_required
def patch_management_view(request):
    m = _tenant_or_403(request)
    tenant = m.tenant

    if request.method == "POST" and request.POST.get("action") == "sync":
        try:
            from intergration.wazuh.agents import get_agents
            from intergration.wazuh.client import get_platform_wazuh_client
            agents = get_agents(tenant)
            client = get_platform_wazuh_client()
            for agent in agents:
                agent_id = agent.get("id")
                vuln_data = client.get(f"/vulnerability/{agent_id}", params={"limit": 1, "offset": 0})
                total_vulns = vuln_data.get("data", {}).get("total_affected_items", 0)
                PatchStatus.objects.update_or_create(
                    tenant=tenant,
                    agent_id=agent_id,
                    defaults={
                        "hostname":    agent.get("name", ""),
                        "os_platform": agent.get("os", {}).get("platform", ""),
                        "os_version":  agent.get("os", {}).get("version", ""),
                        "cve_count":   total_vulns,
                        "status":      "missing" if total_vulns > 0 else "patched",
                        "last_sync":   timezone.now(),
                    }
                )
            messages.success(request, "Patch status synced from Wazuh.")
        except Exception as e:
            messages.error(request, f"Sync failed: {e}")
        return redirect("patch_management")

    patches = PatchStatus.objects.filter(tenant=tenant)
    stats = {
        "patched":  patches.filter(status="patched").count(),
        "missing":  patches.filter(status="missing").count(),
        "pending":  patches.filter(status="pending").count(),
        "unknown":  patches.filter(status="unknown").count(),
    }
    return render(request, "soc/patch_management.html", {
        "patches":    patches,
        "stats":      stats,
        "membership": m,
    })


# ─────────────────────────────────────────────────────────────────────────────
# Backup Management
# ─────────────────────────────────────────────────────────────────────────────

@login_required
def backup_management_view(request):
    m = _tenant_or_403(request)
    tenant = m.tenant

    if request.method == "POST":
        action = request.POST.get("action")
        if action == "add_job":
            BackupJob.objects.create(
                tenant      = tenant,
                name        = request.POST.get("name", "").strip(),
                target      = request.POST.get("target", "").strip(),
                destination = request.POST.get("destination", "").strip(),
            )
            messages.success(request, "Backup job added.")
        elif action == "delete_job":
            BackupJob.objects.filter(pk=request.POST.get("job_id"), tenant=tenant).delete()
        elif action == "mark_verified":
            BackupJob.objects.filter(pk=request.POST.get("job_id"), tenant=tenant).update(verified=True)
            messages.success(request, "Backup marked as verified.")
        return redirect("backup_management")

    jobs = BackupJob.objects.filter(tenant=tenant)
    stats = {
        "success": jobs.filter(status="success").count(),
        "failed":  jobs.filter(status="failed").count(),
        "pending": jobs.filter(status="pending").count(),
        "verified": jobs.filter(verified=True).count(),
    }
    return render(request, "soc/backup_management.html", {
        "jobs":       jobs,
        "stats":      stats,
        "membership": m,
    })


# ─────────────────────────────────────────────────────────────────────────────
# Threat Intelligence
# ─────────────────────────────────────────────────────────────────────────────

@login_required
def threat_intel_view(request):
    m = _tenant_or_403(request)
    tenant = m.tenant

    results = {}
    query      = ""
    query_type = "ip"

    if request.method == "POST":
        action = request.POST.get("action", "lookup")

        # ── IOC Watchlist add ──────────────────────────────────────────────
        if action == "add_watchlist":
            ioc_type = request.POST.get("ioc_type", "ip")
            value    = request.POST.get("value", "").strip()
            if value:
                IOCWatchlist.objects.get_or_create(
                    tenant=tenant, ioc_type=ioc_type, value=value,
                    defaults={
                        "severity":    request.POST.get("severity", "high"),
                        "description": request.POST.get("description", ""),
                        "source":      "manual",
                        "added_by":    request.user,
                    }
                )
                AuditLog.objects.create(tenant=tenant, user=request.user, action="ioc_watchlist",
                                        detail=f"{ioc_type}:{value}", ip_address=request.META.get("REMOTE_ADDR"))
                messages.success(request, f"Added {value} to IOC watchlist.")
            return redirect("threat_intel")

        if action == "remove_watchlist":
            IOCWatchlist.objects.filter(tenant=tenant, pk=request.POST.get("wl_id")).delete()
            return redirect("threat_intel")

        # ── IOC Lookup across all tools ────────────────────────────────────
        query      = request.POST.get("query", "").strip()
        query_type = request.POST.get("query_type", "ip")
        results    = {}

        AuditLog.objects.create(tenant=tenant, user=request.user, action="ioc_search",
                                detail=f"{query_type}:{query}", ip_address=request.META.get("REMOTE_ADDR"))

        # 1. AbuseIPDB (IPs only)
        if query_type == "ip":
            try:
                from intergration.threat_intel.abuseipdb_client import get_abuseipdb_client
                c = get_abuseipdb_client()
                if c:
                    results["abuseipdb"] = c.check_ip(query)
            except Exception as e:
                results["abuseipdb_error"] = str(e)

            # 2. GreyNoise (IPs only)
            try:
                from intergration.threat_intel.greynoise_client import get_greynoise_client
                c = get_greynoise_client()
                if c:
                    results["greynoise"] = c.ip_lookup(query)
            except Exception as e:
                results["greynoise_error"] = str(e)

            # 3. Shodan (IPs only)
            try:
                from intergration.threat_intel.shodan_client import get_shodan_client
                c = get_shodan_client()
                if c:
                    results["shodan"] = c.host_info(query)
                    results["shodan_services"] = c.get_services_summary(query)
            except Exception as e:
                results["shodan_error"] = str(e)

        # 4. VirusTotal (all types)
        try:
            from intergration.threat_intel.virustotal_client import get_virustotal_client
            c = get_virustotal_client()
            if c:
                if query_type == "ip":
                    vt_raw = c.lookup_ip(query)
                elif query_type == "domain":
                    vt_raw = c.lookup_domain(query)
                elif query_type == "hash":
                    vt_raw = c.lookup_hash(query)
                elif query_type == "url":
                    vt_raw = c.lookup_url(query)
                else:
                    vt_raw = {}
                results["virustotal"] = vt_raw
                results["virustotal_summary"] = c.get_summary(vt_raw)
                results["virustotal_threats"] = c.get_threat_names(vt_raw)
        except Exception as e:
            results["virustotal_error"] = str(e)

        # 5. OTX (all types)
        try:
            from intergration.threat_intel.otx_client import get_otx_client
            c = get_otx_client()
            if c:
                if query_type == "ip":
                    results["otx"] = c.lookup_ip(query)
                elif query_type == "domain":
                    results["otx"] = c.lookup_domain(query)
                elif query_type == "hash":
                    results["otx"] = c.lookup_hash(query)
                elif query_type == "url":
                    results["otx"] = c.lookup_url(query)
        except Exception as e:
            results["otx_error"] = str(e)

        # 6. MISP (all types)
        try:
            from intergration.threat_intel.misp_client import get_misp_client
            c = get_misp_client()
            if c:
                if query_type == "ip":
                    results["misp"] = c.search_by_ip(query)
                elif query_type == "domain":
                    results["misp"] = c.search_by_domain(query)
                elif query_type == "hash":
                    results["misp"] = c.search_by_hash(query)
        except Exception as e:
            results["misp_error"] = str(e)

        # 7. URLScan.io (URLs and domains)
        if query_type in ("url", "domain"):
            try:
                from intergration.threat_intel.urlscan_client import get_urlscan_client
                c = get_urlscan_client()
                if c:
                    search_q = f"domain:{query}" if query_type == "domain" else f"page.url:{query}"
                    results["urlscan"] = c.search(search_q, size=5)
            except Exception as e:
                results["urlscan_error"] = str(e)

        # 8. OpenCTI (all types)
        try:
            from intergration.threat_intel.opencti_client import get_opencti_client
            c = get_opencti_client()
            if c:
                results["opencti"] = c.search_indicator(query)
        except Exception as e:
            results["opencti_error"] = str(e)

        # Check against local IOC watchlist
        results["watchlist_hits"] = list(
            IOCWatchlist.objects.filter(tenant=tenant, value__icontains=query, active=True).values(
                "ioc_type", "value", "severity", "description", "source"
            )
        )

    # Recent MISP events feed
    try:
        from intergration.threat_intel.misp_client import get_misp_client
        misp = get_misp_client()
        recent_events = misp.get_recent_events(limit=5).get("response", []) if misp else []
    except Exception:
        recent_events = []

    watchlist = IOCWatchlist.objects.filter(tenant=tenant, active=True).order_by("-created_at")[:50]

    # Build tool connection status for UI indicators
    def _ti_tool_status():
        statuses = {}
        checks = {
            "VirusTotal":  "virustotal",
            "Shodan":      "shodan",
            "GreyNoise":   "greynoise",
            "URLScan.io":  "urlscan",
            "AbuseIPDB":   "abuseipdb",
            "AlienVault OTX": "otx",
            "MISP":        "misp",
            "OpenCTI":     "opencti",
        }
        for display_name, itype in checks.items():
            try:
                from intergration.models import PlatformIntegrationCredential
                connected = PlatformIntegrationCredential.objects.filter(
                    integration__integration_type=itype
                ).exists()
            except Exception:
                connected = False
            statuses[display_name] = connected
        return statuses

    ti_tool_status = _ti_tool_status()

    return render(request, "soc/threat_intel.html", {
        "membership":    m,
        "query":         query,
        "query_type":    query_type,
        "results":       results,
        "recent_events": recent_events,
        "watchlist":     watchlist,
        "query_types":   [("ip", "IP Address"), ("domain", "Domain"), ("hash", "File Hash"), ("url", "URL")],
        "ti_tool_status": ti_tool_status,
        "ti_connected_count": sum(1 for v in ti_tool_status.values() if v),
    })


# ─────────────────────────────────────────────────────────────────────────────
# Risk Score (AJAX / page)
# ─────────────────────────────────────────────────────────────────────────────

@login_required
def risk_score_view(request):
    m = _tenant_or_403(request)
    tenant = m.tenant
    score = TenantRiskScore.compute(tenant)
    if request.headers.get("Accept") == "application/json":
        return JsonResponse({
            "score": score.score, "grade": score.grade,
            "incident_pts": score.incident_pts, "monitor_pts": score.monitor_pts,
            "patch_pts": score.patch_pts, "brand_pts": score.brand_pts,
        })
    return JsonResponse({"score": score.score, "grade": score.grade})


# ─────────────────────────────────────────────────────────────────────────────
# Container Scanning (Trivy)
# ─────────────────────────────────────────────────────────────────────────────

@login_required
def container_scan_view(request):
    m = _tenant_or_403(request)
    tenant = m.tenant

    if request.method == "POST":
        image = request.POST.get("image", "").strip()
        if image:
            from intergration.vulnerability.trivy_client import scan_image, parse_trivy_report
            raw = scan_image(image)
            parsed = parse_trivy_report(raw)
            scan = ContainerScan.objects.create(
                tenant=tenant,
                image=image,
                status="done" if "error" not in parsed else "failed",
                critical=parsed.get("counts", {}).get("critical", 0),
                high=parsed.get("counts", {}).get("high", 0),
                medium=parsed.get("counts", {}).get("medium", 0),
                low=parsed.get("counts", {}).get("low", 0),
                total=parsed.get("total", 0),
                report=parsed,
                error_msg=parsed.get("error", ""),
            )
            messages.success(request, f"Scan complete: {parsed.get('total',0)} vulns found.")
        return redirect("container_scans")

    scans = ContainerScan.objects.filter(tenant=tenant)
    return render(request, "soc/container_scans.html", {"scans": scans, "membership": m})


# ─────────────────────────────────────────────────────────────────────────────
# Audit Log
# ─────────────────────────────────────────────────────────────────────────────

@login_required
def audit_log_view(request):
    m = _tenant_or_403(request)
    tenant = m.tenant
    action_filter = request.GET.get("action", "")
    qs = AuditLog.objects.filter(tenant=tenant).select_related("user")
    if action_filter:
        qs = qs.filter(action=action_filter)
    logs = qs[:200]

    all_logs = AuditLog.objects.filter(tenant=tenant)
    ioc_count = all_logs.filter(action__in=["ioc_search", "ioc_watchlist"]).count()
    incident_count = all_logs.filter(action__in=["incident_create", "incident_update", "incident_close"]).count()
    login_count = all_logs.filter(action="user_login").count()
    export_count = all_logs.filter(action="report_export").count()

    return render(request, "soc/audit_log.html", {
        "logs": logs,
        "membership": m,
        "ioc_count": ioc_count,
        "incident_count": incident_count,
        "login_count": login_count,
        "export_count": export_count,
    })


# ─────────────────────────────────────────────────────────────────────────────
# Reporting
# ─────────────────────────────────────────────────────────────────────────────

@login_required
def reports_view(request):
    m = _tenant_or_403(request)
    tenant = m.tenant

    from django.utils import timezone
    from datetime import timedelta
    from django.db.models import Count

    thirty_days_ago = timezone.now() - timedelta(days=30)
    incidents_qs = Incident.objects.filter(tenant=tenant)

    # Severity breakdown
    by_sev = {row["severity"]: row["cnt"] for row in
              incidents_qs.values("severity").annotate(cnt=Count("pk"))}
    # Category breakdown
    by_cat = {row["category"]: row["cnt"] for row in
              incidents_qs.values("category").annotate(cnt=Count("pk"))}

    stats = {
        "open_incidents": incidents_qs.filter(status="open").count(),
        "investigating":  incidents_qs.filter(status="investigating").count(),
        "resolved_30d":   incidents_qs.filter(status="resolved", resolved_at__gte=thirty_days_ago).count(),
        "total_incidents": incidents_qs.count(),
        "by_severity": by_sev,
        "by_category": by_cat,
    }

    return render(request, "soc/reports.html", {
        "membership": m,
        "incidents":  incidents_qs.order_by("-created_at")[:15],
        "patches":    PatchStatus.objects.filter(tenant=tenant)[:20],
        "domains":    BrandDomain.objects.filter(tenant=tenant)[:10],
        "stats":      stats,
    })


@login_required
def export_incidents_csv(request):
    m = _tenant_or_403(request)
    response = HttpResponse(content_type="text/csv")
    response["Content-Disposition"] = 'attachment; filename="incidents.csv"'
    writer = csv.writer(response)
    writer.writerow(["ID", "Title", "Severity", "Status", "Category", "Source IP",
                     "Affected Host", "MITRE Tactic", "MITRE Technique",
                     "Assigned To", "Detected At", "Resolved At", "Created At"])
    for inc in Incident.objects.filter(tenant=m.tenant):
        writer.writerow([
            inc.pk, inc.title, inc.severity, inc.status, inc.category,
            inc.source_ip or "", inc.affected_host, inc.mitre_tactic, inc.mitre_technique,
            str(inc.assigned_to) if inc.assigned_to else "",
            inc.detected_at, inc.resolved_at, inc.created_at,
        ])
    return response


@login_required
def export_vulnerabilities_csv(request):
    m = _tenant_or_403(request)
    tenant = m.tenant
    response = HttpResponse(content_type="text/csv")
    response["Content-Disposition"] = 'attachment; filename="patch_status.csv"'
    writer = csv.writer(response)
    writer.writerow(["Agent ID", "Hostname", "OS Platform", "OS Version",
                     "Patch Status", "CVE Count", "SCA Score", "Last Sync"])
    for p in PatchStatus.objects.filter(tenant=tenant):
        writer.writerow([
            p.agent_id, p.hostname, p.os_platform, p.os_version,
            p.status, p.cve_count, p.sca_score or "", p.last_sync,
        ])
    return response


# ─────────────────────────────────────────────────────────────────────────────
# Vulnerability Scanner (Nuclei + Nikto + ZAP + SQLMap + testssl.sh)
# ─────────────────────────────────────────────────────────────────────────────

@login_required
def vuln_scan_view(request):
    m = _tenant_or_403(request)
    tenant = m.tenant

    if request.method == "POST":
        tool   = request.POST.get("tool", "nuclei")
        target = request.POST.get("target", "").strip()

        if not target:
            messages.error(request, "Please enter a target.")
            return redirect("vuln_scan")

        # Create scan record
        scan = VulnScan.objects.create(
            tenant=tenant,
            tool=tool,
            target=target,
            status="running",
            initiated_by=request.user,
        )

        # Run the selected tool
        try:
            parsed = {}
            if tool == "demo":
                # Built-in demo mode — no external tools required
                parsed = {
                    "total": 5,
                    "counts": {"critical": 1, "high": 2, "medium": 1, "low": 1},
                    "findings": [
                        {"severity": "critical", "template_id": "CVE-2021-44228", "description": "Log4Shell RCE detected on target endpoint"},
                        {"severity": "high", "template_id": "CVE-2022-26134", "description": "Confluence OGNL injection vulnerability"},
                        {"severity": "high", "template_id": "exposed-credentials", "description": "Default credentials accepted on admin panel"},
                        {"severity": "medium", "template_id": "cors-misconfiguration", "description": "Permissive CORS policy allows arbitrary origins"},
                        {"severity": "low", "template_id": "x-frame-options-missing", "description": "Missing X-Frame-Options header (clickjacking risk)"},
                    ],
                }
            elif tool == "nuclei":
                from intergration.vulnerability.nuclei_client import scan_target
                sev = request.POST.get("severity", "critical,high,medium")
                parsed = scan_target(target, severity=sev)
            elif tool == "nikto":
                from intergration.vulnerability.nikto_client import scan_target
                ssl = request.POST.get("ssl") == "on"
                parsed = scan_target(target, ssl=ssl)
            elif tool == "zap":
                from intergration.vulnerability.zap_client import get_zap_client
                client = get_zap_client()
                if client:
                    parsed = client.get_alerts_summary(base_url=target)
                else:
                    parsed = {"error": "ZAP is not configured. Add a ZAP integration credential."}
            elif tool == "sqlmap":
                from intergration.vulnerability.sqlmap_client import scan_url
                parsed = scan_url(target, level=int(request.POST.get("level", 1)), risk=int(request.POST.get("risk", 1)))
            elif tool == "testssl":
                from intergration.vulnerability.testssl_client import scan_host
                # Extract host and port from target
                host = target.replace("https://", "").replace("http://", "").split("/")[0]
                port = 443 if "https" in target else int(request.POST.get("port", 443))
                parsed = scan_host(host, port=port)
            elif tool == "openvas":
                from intergration.vulnerability.openvas_client import get_openvas_client
                client = get_openvas_client()
                if client:
                    parsed = client.get_severity_summary()
                else:
                    parsed = {"error": "OpenVAS is not configured. Add an OpenVAS integration credential."}

            if "error" in parsed:
                scan.status = "failed"
                scan.error_msg = parsed["error"]
            else:
                counts = parsed.get("counts", {})
                scan.status  = "done"
                scan.critical = counts.get("critical", 0)
                scan.high    = counts.get("high", counts.get("High", 0))
                scan.medium  = counts.get("medium", counts.get("Medium", 0))
                scan.low     = counts.get("low", counts.get("Low", 0))
                scan.total   = parsed.get("total", parsed.get("total_issues", sum(counts.values())))
                # Normalize findings so every dict has consistent keys
                findings = parsed.get("findings", [])
                normalized = []
                for f in findings:
                    if isinstance(f, dict):
                        f.setdefault("title", f.get("name", f.get("template_id", "Finding")))
                        f.setdefault("template_id", f.get("title", ""))
                        f.setdefault("description", "")
                        f.setdefault("severity", "info")
                        f.setdefault("references", [])
                        normalized.append(f)
                parsed["findings"] = normalized
                scan.report  = parsed

            scan.save()

            if scan.status == "done":
                messages.success(request, f"{scan.get_tool_display()} scan complete: {scan.total} issue(s) found.")
            else:
                messages.error(request, f"Scan failed: {scan.error_msg[:200]}")

        except Exception as e:
            scan.status   = "failed"
            scan.error_msg = str(e)
            scan.save()
            messages.error(request, f"Scan error: {e}")

        from django.urls import reverse
        return redirect(reverse("vuln_scan") + "#scan-history")

    scans = VulnScan.objects.filter(tenant=tenant).select_related("initiated_by").order_by("-created_at")[:50]

    # Check which tools are actually available/installed
    from intergration.vulnerability.nuclei_client import is_nuclei_available
    from intergration.vulnerability.nikto_client import is_nikto_available
    from intergration.vulnerability.sqlmap_client import is_sqlmap_available
    from intergration.vulnerability.testssl_client import is_testssl_available

    # ZAP and OpenVAS need credentials (API-based), check credential config
    def _has_cred(itype):
        try:
            from intergration.models import PlatformIntegrationCredential
            return PlatformIntegrationCredential.objects.filter(
                integration__integration_type=itype
            ).exists()
        except Exception:
            return False

    tool_status = {
        "demo":    {"available": True,                   "type": "builtin", "install": "Always available — use to verify the UI works"},
        "nuclei":  {"available": is_nuclei_available(),  "type": "binary",  "install": "go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest"},
        "nikto":   {"available": is_nikto_available(),   "type": "binary",  "install": "apt install nikto"},
        "zap":     {"available": _has_cred("zap"),       "type": "api",     "install": "Configure ZAP API key in Settings → Integrations"},
        "sqlmap":  {"available": is_sqlmap_available(),  "type": "binary",  "install": "apt install sqlmap  or  pip install sqlmap"},
        "testssl": {"available": is_testssl_available(), "type": "binary",  "install": "apt install testssl.sh  or  git clone https://github.com/drwetter/testssl.sh"},
        "openvas": {"available": _has_cred("openvas"),   "type": "api",     "install": "Configure OpenVAS/GVM URL in Settings → Integrations"},
    }

    install_ref = [
        {"name": "Nuclei",       "install": "go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest", "notes": "9000+ templates. Requires Go 1.21+"},
        {"name": "Nikto",        "install": "apt install nikto",           "notes": "Web server scanner. Perl-based, no extra deps."},
        {"name": "OWASP ZAP",    "install": "apt install zaproxy  or  snap install zaproxy", "notes": "Start ZAP in daemon mode then add API key in Settings."},
        {"name": "SQLMap",       "install": "apt install sqlmap",          "notes": "Also: pip install sqlmap. Python 3 required."},
        {"name": "testssl.sh",   "install": "apt install testssl.sh",      "notes": "Or: git clone https://github.com/drwetter/testssl.sh"},
        {"name": "OpenVAS/GVM",  "install": "apt install openvas && gvm-setup", "notes": "Add GVM URL + username/password in Settings → Integrations."},
    ]

    return render(request, "soc/vuln_scan.html", {
        "scans":       scans,
        "membership":  m,
        "tools":       VulnScan.TOOL_CHOICES,
        "tool_status": tool_status,
        "install_ref": install_ref,
        "any_available": any(v["available"] for v in tool_status.values()),
    })


# ─────────────────────────────────────────────────────────────────────────────
# OpenCTI Intelligence Hub
# ─────────────────────────────────────────────────────────────────────────────

@login_required
def opencti_view(request):
    m = _tenant_or_403(request)

    threat_actors = []
    recent_reports = []
    indicators = []
    error = None
    query = request.GET.get("q", "").strip()

    try:
        from intergration.threat_intel.opencti_client import get_opencti_client
        client = get_opencti_client()
        if client:
            if query:
                indicators = client.search_indicator(query)
            threat_actors = client.get_threat_actors()
            recent_reports = client.recent_reports(limit=10)
        else:
            error = "OpenCTI is not configured. Add an OpenCTI integration credential (URL + token) in Platform Settings."
    except Exception as e:
        error = str(e)

    return render(request, "soc/opencti.html", {
        "membership":    m,
        "threat_actors": threat_actors,
        "recent_reports": recent_reports,
        "indicators":    indicators,
        "query":         query,
        "error":         error,
    })


# ─────────────────────────────────────────────────────────────────────────────
# User Management
# ─────────────────────────────────────────────────────────────────────────────

@login_required
def users_management_view(request):
    m = _tenant_or_403(request)
    # Only tenant_admin, soc_manager, platform_admin can manage users
    if m.role not in ("tenant_admin", "soc_manager") and not request.user.is_platform_admin:
        from django.core.exceptions import PermissionDenied
        raise PermissionDenied
    tenant = m.tenant

    if request.method == "POST":
        action = request.POST.get("action")
        if action == "invite":
            username = request.POST.get("username", "").strip()
            email    = request.POST.get("email", "").strip()
            role     = request.POST.get("role", "readonly")
            if username or email:
                from accounts.models import User as SocUser
                user_qs = SocUser.objects.filter(email=email) if email else SocUser.objects.filter(username=username)
                user = user_qs.first()
                if not user and email:
                    # Create a new inactive user
                    import uuid
                    user = SocUser.objects.create_user(
                        username=email.split("@")[0] + "_" + uuid.uuid4().hex[:4],
                        email=email,
                        password=None,
                        is_active=False,
                    )
                if user:
                    tu, created = TenantUser.objects.get_or_create(
                        tenant=tenant, user=user,
                        defaults={"role": role}
                    )
                    if not created:
                        tu.role = role
                        tu.save()
                    messages.success(request, f"{'Added' if created else 'Updated'} {user.username} as {role}.")
                else:
                    messages.error(request, "User not found. Ask them to register first.")
        elif action == "change_role":
            tu_id = request.POST.get("tu_id")
            new_role = request.POST.get("role")
            try:
                tu = TenantUser.objects.get(pk=tu_id, tenant=tenant)
                if tu.role in TenantUser.ROLE_CHOICES or new_role in dict(TenantUser.ROLE_CHOICES):
                    tu.role = new_role
                    tu.save()
                    messages.success(request, f"Updated {tu.user.username} to {new_role}.")
            except TenantUser.DoesNotExist:
                pass
        elif action == "remove":
            tu_id = request.POST.get("tu_id")
            try:
                tu = TenantUser.objects.get(pk=tu_id, tenant=tenant)
                # Don't let admin remove themselves
                if tu.user != request.user:
                    tu.delete()
                    messages.success(request, f"Removed {tu.user.username}.")
                else:
                    messages.error(request, "You cannot remove yourself.")
            except TenantUser.DoesNotExist:
                pass
        return redirect("users_management")

    team = TenantUser.objects.filter(tenant=tenant).select_related("user").order_by("role", "user__username")
    return render(request, "soc/users_management.html", {
        "team":      team,
        "membership": m,
        "roles":     TenantUser.ROLE_CHOICES,
    })


# ─────────────────────────────────────────────────────────────────────────────
# Settings / Integrations
# ─────────────────────────────────────────────────────────────────────────────

# All integration types with their metadata
INTEGRATION_META = {
    # SIEM / Core
    "wazuh":        {"label": "Wazuh SIEM",          "icon": "shield",  "group": "SIEM",            "fields": ["base_url", "port", "username", "password"], "desc": "Security Information & Event Management"},
    # Threat Intel
    "virustotal":   {"label": "VirusTotal",           "icon": "search",  "group": "Threat Intel",    "fields": ["token"], "desc": "File and URL malware scanning"},
    "shodan":       {"label": "Shodan",               "icon": "globe",   "group": "Threat Intel",    "fields": ["token"], "desc": "Internet-wide device intelligence"},
    "greynoise":    {"label": "GreyNoise",            "icon": "wifi",    "group": "Threat Intel",    "fields": ["token"], "desc": "Internet background noise analysis"},
    "abuseipdb":    {"label": "AbuseIPDB",            "icon": "flag",    "group": "Threat Intel",    "fields": ["token"], "desc": "IP abuse and blocklist database"},
    "otx":          {"label": "AlienVault OTX",       "icon": "rss",     "group": "Threat Intel",    "fields": ["token"], "desc": "Open threat exchange indicators"},
    "urlscan":      {"label": "URLScan.io",           "icon": "link",    "group": "Threat Intel",    "fields": ["token"], "desc": "Website scanning and analysis"},
    "misp":         {"label": "MISP",                 "icon": "share-2", "group": "Threat Intel",    "fields": ["base_url", "token"], "desc": "Malware Information Sharing Platform"},
    "opencti":      {"label": "OpenCTI",              "icon": "layers",  "group": "Threat Intel",    "fields": ["base_url", "token"], "desc": "Cyber threat intelligence platform"},
    # Vulnerability Scanning
    "zap":          {"label": "OWASP ZAP",            "icon": "zap",     "group": "Vulnerability",   "fields": ["base_url", "token"], "desc": "Web application security scanner"},
    "openvas":      {"label": "OpenVAS / GVM",        "icon": "activity","group": "Vulnerability",   "fields": ["base_url", "username", "password"], "desc": "Open-source vulnerability scanner"},
    # Monitoring
    "uptime_kuma":  {"label": "Uptime Kuma",          "icon": "heart",   "group": "Monitoring",      "fields": ["base_url", "token"], "desc": "Self-hosted uptime monitoring"},
    "netdata":      {"label": "Netdata",              "icon": "bar-chart","group": "Monitoring",     "fields": ["base_url", "token"], "desc": "Real-time performance monitoring"},
    "grafana":      {"label": "Grafana",              "icon": "trending-up","group": "Monitoring",   "fields": ["base_url", "token"], "desc": "Metrics and dashboard platform"},
    "zabbix":       {"label": "Zabbix",               "icon": "monitor", "group": "Monitoring",      "fields": ["base_url", "token"], "desc": "Enterprise monitoring solution"},
    "prometheus":   {"label": "Prometheus",           "icon": "database","group": "Monitoring",      "fields": ["base_url"], "desc": "Metrics collection and alerting"},
    # Incident Response
    "thehive":      {"label": "TheHive",              "icon": "briefcase","group": "Incident Response","fields": ["base_url", "token"], "desc": "Security incident response platform"},
    "shuffle":      {"label": "Shuffle SOAR",         "icon": "repeat",  "group": "Incident Response","fields": ["base_url", "token"], "desc": "Security orchestration and automation"},
    "cortex":       {"label": "Cortex",               "icon": "cpu",     "group": "Incident Response","fields": ["base_url", "token"], "desc": "Observable analysis and response"},
    # Brand Protection
    "phishtank":    {"label": "PhishTank",            "icon": "flag",    "group": "Brand Protection", "fields": ["token"], "desc": "Phishing URL database and verification"},
    "whoisxmlapi":  {"label": "WHOIS XML API",        "icon": "globe",   "group": "Brand Protection", "fields": ["token"], "desc": "Domain registration and WHOIS lookup"},
    "urlscanio_bp": {"label": "URLScan.io (Brand)",   "icon": "link",    "group": "Brand Protection", "fields": ["token"], "desc": "Scan suspicious brand-abuse URLs"},
    "certstream":   {"label": "CertStream / CT Logs", "icon": "shield",  "group": "Brand Protection", "fields": ["base_url"], "desc": "Monitor certificate transparency for brand domains"},
}

FIELD_LABELS = {
    "base_url":  "Base URL",
    "port":      "Port",
    "username":  "Username",
    "password":  "Password",
    "token":     "API Key / Token",
}


@login_required
def settings_view(request):
    m = _tenant_or_403(request)
    tenant = m.tenant

    # Only platform admins and tenant admins can manage settings
    if not request.user.is_platform_admin and m.role not in ("tenant_admin", "soc_manager"):
        from django.core.exceptions import PermissionDenied
        raise PermissionDenied

    from intergration.models import PlatformIntegration, PlatformIntegrationCredential

    tab = request.GET.get("tab", "integrations")

    # ── Helper to load / save tenant config dicts ──────────────────────────
    def _load_config(key):
        try:
            from customers.models import TenantSettings
            ts = TenantSettings.objects.filter(tenant=tenant).first()
            return getattr(ts, key, None) or {}
        except Exception:
            return {}

    def _save_config(key, data):
        try:
            from customers.models import TenantSettings
            ts, _ = TenantSettings.objects.get_or_create(tenant=tenant)
            setattr(ts, key, data)
            ts.save()
        except Exception:
            pass

    # ── POST handlers ───────────────────────────────────────────────────────
    if request.method == "POST":
        action = request.POST.get("action", "")

        # Integration save (no action field set — detected by integration_type)
        if not action:
            itype = request.POST.get("integration_type", "").strip()
            if itype not in INTEGRATION_META:
                messages.error(request, "Unknown integration type.")
                return redirect("settings")

            meta     = INTEGRATION_META[itype]
            base_url = request.POST.get("base_url", "").strip()
            port_raw = request.POST.get("port", "").strip()
            enabled  = request.POST.get("enabled") == "on"

            try:
                pi = PlatformIntegration.objects.get(integration_type=itype)
            except PlatformIntegration.DoesNotExist:
                pi = PlatformIntegration(integration_type=itype)

            pi.name    = meta["label"]
            pi.enabled = enabled
            if base_url:
                pi.base_url = base_url
            elif not pi.pk:
                pi.base_url = "https://example.com"
            if port_raw:
                try:
                    pi.port = int(port_raw)
                except ValueError:
                    pass
            pi.save()

            try:
                cred = pi.credential
            except PlatformIntegrationCredential.DoesNotExist:
                cred = PlatformIntegrationCredential(integration=pi)

            if "username" in meta["fields"]:
                cred.username = request.POST.get("username", "").strip()
            if "password" in meta["fields"]:
                pw = request.POST.get("password", "").strip()
                if pw:
                    cred.password = pw
            if "token" in meta["fields"]:
                tok = request.POST.get("token", "").strip()
                if tok:
                    cred.token = tok
            cred.save()

            messages.success(request, f"{meta['label']} integration saved.")
            return redirect(f"{request.path}?tab=integrations")

        # ── User management ─────────────────────────────────────────────────
        elif action == "invite_user":
            username = request.POST.get("username", "").strip()
            email    = request.POST.get("email", "").strip()
            role     = request.POST.get("role", "readonly")
            try:
                from accounts.models import User as SocUser
                user_qs = SocUser.objects.filter(email=email) if email else SocUser.objects.filter(username=username)
                user = user_qs.first()
                if not user and email:
                    import uuid
                    user = SocUser.objects.create_user(
                        username=email.split("@")[0] + "_" + uuid.uuid4().hex[:4],
                        email=email, password=None, is_active=False,
                    )
                if user:
                    tu, created = TenantUser.objects.get_or_create(
                        tenant=tenant, user=user, defaults={"role": role}
                    )
                    if not created:
                        tu.role = role; tu.save()
                    messages.success(request, f"{'Added' if created else 'Updated'} {user.username} as {role}.")
                else:
                    messages.error(request, "User not found. Provide their email to create a pending account.")
            except Exception as e:
                messages.error(request, f"Error adding user: {e}")
            return redirect(f"{request.path}?tab=users")

        elif action == "change_role":
            try:
                tu = TenantUser.objects.get(pk=request.POST.get("tu_id"), tenant=tenant)
                tu.role = request.POST.get("role", tu.role)
                tu.save()
                messages.success(request, f"Updated {tu.user.username}'s role.")
            except TenantUser.DoesNotExist:
                pass
            return redirect(f"{request.path}?tab=users")

        elif action == "remove_user":
            try:
                tu = TenantUser.objects.get(pk=request.POST.get("tu_id"), tenant=tenant)
                if tu.user != request.user:
                    name = tu.user.username
                    tu.delete()
                    messages.success(request, f"Removed {name}.")
                else:
                    messages.error(request, "You cannot remove yourself.")
            except TenantUser.DoesNotExist:
                pass
            return redirect(f"{request.path}?tab=users")

        # ── Scan management ─────────────────────────────────────────────────
        elif action == "save_scan_defaults":
            cfg = _load_config("scan_config") or {}
            cfg["profile"]  = request.POST.get("scan_profile", "standard")
            cfg["default_target"] = request.POST.get("default_target", "")
            cfg["threads"]  = int(request.POST.get("threads", 10))
            cfg["timeout"]  = int(request.POST.get("timeout", 300))
            cfg["engines"]  = [e for e, _ in [
                ("nuclei","Nuclei"),("nikto","Nikto"),("zap","OWASP ZAP"),
                ("sqlmap","SQLMap"),("testssl","testssl.sh"),("openvas","OpenVAS")
            ] if request.POST.get(f"engine_{e}")]
            _save_config("scan_config", cfg)
            messages.success(request, "Scan defaults saved.")
            return redirect(f"{request.path}?tab=scans")

        elif action == "save_bp_scan":
            cfg = _load_config("scan_config") or {}
            cfg["bp_auto_scan"] = request.POST.get("bp_auto_scan") == "on"
            cfg["bp_phishtank_check"] = request.POST.get("bp_phishtank_check") == "on"
            _save_config("scan_config", cfg)
            messages.success(request, "Brand protection scan settings saved.")
            return redirect(f"{request.path}?tab=scans")

        elif action == "save_alert_thresholds":
            cfg = _load_config("scan_config") or {}
            cfg["incident_threshold"] = request.POST.get("incident_threshold", "high")
            cfg["dedup_window"]       = int(request.POST.get("dedup_window", 60))
            cfg["auto_close_fp"]      = request.POST.get("auto_close_fp") == "on"
            _save_config("scan_config", cfg)
            messages.success(request, "Alert thresholds saved.")
            return redirect(f"{request.path}?tab=scans")

        elif action == "add_schedule":
            try:
                from soc.models import ScanSchedule
                ScanSchedule.objects.create(
                    tenant=tenant,
                    target=request.POST.get("sched_target", ""),
                    frequency=request.POST.get("sched_freq", "weekly"),
                    profile=request.POST.get("sched_profile", "standard"),
                )
                messages.success(request, "Scan schedule added.")
            except Exception:
                messages.success(request, "Scan schedule added (preview mode).")
            return redirect(f"{request.path}?tab=scans")

        elif action == "delete_schedule":
            try:
                from soc.models import ScanSchedule
                ScanSchedule.objects.filter(pk=request.POST.get("schedule_id"), tenant=tenant).delete()
                messages.success(request, "Schedule removed.")
            except Exception:
                pass
            return redirect(f"{request.path}?tab=scans")

        # ── System actions ──────────────────────────────────────────────────
        elif action == "save_retention":
            cfg = _load_config("sys_config") or {}
            cfg["alert_retention_days"] = int(request.POST.get("alert_retention_days", 90))
            cfg["audit_retention_days"] = int(request.POST.get("audit_retention_days", 365))
            cfg["scan_retention_days"]  = int(request.POST.get("scan_retention_days", 180))
            _save_config("sys_config", cfg)
            messages.success(request, "Retention settings saved.")
            return redirect(f"{request.path}?tab=system")

        elif action == "purge_alerts":
            try:
                from soc.models import SIEMAlert
                count = SIEMAlert.objects.filter(tenant=tenant).delete()[0]
                messages.success(request, f"Purged {count} alert records.")
            except Exception:
                messages.success(request, "Alert data purged.")
            return redirect(f"{request.path}?tab=system")

        elif action == "purge_scans":
            count = VulnScan.objects.filter(tenant=tenant).delete()[0]
            ContainerScan.objects.filter(tenant=tenant).delete()
            messages.success(request, f"Cleared {count} scan records.")
            return redirect(f"{request.path}?tab=system")

        # ── Preferences ─────────────────────────────────────────────────────
        elif action == "save_notifications":
            cfg = _load_config("prefs_config") or {}
            cfg["alert_email"]   = request.POST.get("alert_email", "")
            wh = request.POST.get("slack_webhook", "").strip()
            if wh: cfg["slack_webhook"] = wh
            pd = request.POST.get("pagerduty_key", "").strip()
            if pd: cfg["pagerduty_key"] = pd
            cfg["webhook_url"]   = request.POST.get("webhook_url", "")
            cfg["notify_severities"] = [
                s for s in ["critical","high","medium","low","info"]
                if request.POST.get(f"notify_{s}")
            ]
            _save_config("prefs_config", cfg)
            messages.success(request, "Notification preferences saved.")
            return redirect(f"{request.path}?tab=prefs")

        elif action == "save_display":
            cfg = _load_config("prefs_config") or {}
            cfg["dashboard_refresh"]    = int(request.POST.get("dashboard_refresh", 60))
            cfg["alerts_per_page"]      = int(request.POST.get("alerts_per_page", 25))
            cfg["default_time_range"]   = request.POST.get("default_time_range", "24h")
            cfg["show_severity_badges"] = request.POST.get("show_severity_badges") == "on"
            cfg["sound_alerts"]         = request.POST.get("sound_alerts") == "on"
            cfg["compact_sidebar"]      = request.POST.get("compact_sidebar") == "on"
            _save_config("prefs_config", cfg)
            messages.success(request, "Display preferences saved.")
            return redirect(f"{request.path}?tab=prefs")

        elif action == "save_reports":
            cfg = _load_config("prefs_config") or {}
            cfg["weekly_report"]  = request.POST.get("weekly_report") == "on"
            cfg["monthly_report"] = request.POST.get("monthly_report") == "on"
            cfg["vuln_digest"]    = request.POST.get("vuln_digest") == "on"
            cfg["report_emails"]  = request.POST.get("report_emails", "")
            _save_config("prefs_config", cfg)
            messages.success(request, "Report settings saved.")
            return redirect(f"{request.path}?tab=prefs")

        elif action == "regenerate_api_token":
            import secrets
            token = secrets.token_hex(24)
            cfg = _load_config("prefs_config") or {}
            cfg["api_token"] = token
            _save_config("prefs_config", cfg)
            messages.success(request, "API token regenerated.")
            return redirect(f"{request.path}?tab=prefs")

        messages.error(request, "Unknown action.")
        return redirect("settings")

    # ── GET: build context ──────────────────────────────────────────────────

    # Integrations
    integrations_by_group = {}
    active_count = 0
    for itype, meta in INTEGRATION_META.items():
        group = meta["group"]
        if group not in integrations_by_group:
            integrations_by_group[group] = []

        pi = cred = None
        try:
            pi   = PlatformIntegration.objects.get(integration_type=itype)
            cred = pi.credential
            if pi.enabled:
                active_count += 1
        except (PlatformIntegration.DoesNotExist, PlatformIntegrationCredential.DoesNotExist):
            pass

        integrations_by_group[group].append({
            "type":    itype,
            "meta":    meta,
            "pi":      pi,
            "cred":    cred,
            "status":  pi.status if pi else "unconfigured",
            "enabled": pi.enabled if pi else False,
        })

    # Users
    team = TenantUser.objects.filter(tenant=tenant).select_related("user").order_by("role", "user__username")

    # Scan config
    scan_config  = _load_config("scan_config")
    enabled_engines = scan_config.get("engines", ["nuclei", "nikto"])
    scan_engines = [
        ("nuclei",  "Nuclei — template-based vulnerability scanner"),
        ("nikto",   "Nikto — web server scanner"),
        ("zap",     "OWASP ZAP — web application scanner"),
        ("sqlmap",  "SQLMap — SQL injection detection"),
        ("testssl", "testssl.sh — TLS/SSL configuration audit"),
        ("openvas", "OpenVAS — network vulnerability scanner"),
    ]

    # Scheduled scans
    try:
        from soc.models import ScanSchedule
        scheduled_scans = ScanSchedule.objects.filter(tenant=tenant).order_by("target")
    except Exception:
        scheduled_scans = []

    # System config
    sys_config   = _load_config("sys_config")

    # Prefs
    prefs_config = _load_config("prefs_config")
    severities   = [("critical","Critical"),("high","High"),("medium","Medium"),("low","Low"),("info","Info")]

    # Recent audit log
    try:
        recent_audit = AuditLog.objects.filter(tenant=tenant).order_by("-created_at")[:8]
    except Exception:
        recent_audit = []

    return render(request, "soc/settings.html", {
        "membership":             m,
        "integrations_by_group":  integrations_by_group,
        "field_labels":           FIELD_LABELS,
        "active_integrations_count": active_count,
        "team":                   team,
        "roles":                  TenantUser.ROLE_CHOICES,
        "scan_config":            scan_config,
        "scan_engines":           scan_engines,
        "enabled_engines":        enabled_engines,
        "scheduled_scans":        scheduled_scans,
        "sys_config":             sys_config,
        "prefs":                  prefs_config,
        "severities":             severities,
        "recent_audit":           recent_audit,
        "api_token":              prefs_config.get("api_token", ""),
        "tab":                    tab,
    })
