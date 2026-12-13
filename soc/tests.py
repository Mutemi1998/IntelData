from datetime import timedelta
from unittest import mock

from django.test import TestCase, override_settings
from django.utils import timezone

from accounts.models import TenantUser, User
from customers.models import Tenant
from soc import vuln_mgmt
from soc.models import Incident, ThreatFeedEntry, Vulnerability, VulnScan


def _scan(tenant, findings, tool="nuclei", target="https://app.example.com", when=None):
    scan = VulnScan.objects.create(tenant=tenant, tool=tool, target=target, status="done",
                                   report={"findings": findings})
    # scanned_at is auto_now; move it when a test needs a specific order.
    if when:
        VulnScan.objects.filter(pk=scan.pk).update(scanned_at=when)
        scan.refresh_from_db()
    return scan


XSS = {"template_id": "xss-reflected", "name": "Reflected XSS", "severity": "high",
       "matched_at": "https://app.example.com/search?q=1", "description": "Reflected XSS",
       "reference": ["https://owasp.org/xss"]}
LOG4J = {"template_id": "CVE-2021-44228", "name": "Log4j RCE", "severity": "critical",
         "matched_at": "https://app.example.com/", "cve_id": ["CVE-2021-44228"], "cvss_score": 10.0}
INFO = {"template_id": "tech-detect", "name": "nginx", "severity": "info", "matched_at": "https://app.example.com/"}


class Base(TestCase):
    @classmethod
    def setUpTestData(cls):
        Tenant.auto_create_schema = False
        cls.tenant = Tenant.objects.create(schema_name="acme", name="Acme", approval_status="approved")
        cls.other = Tenant.objects.create(schema_name="other", name="Other", approval_status="approved")
        cls.user = User.objects.create_user(username="ana", password="x")
        TenantUser.objects.create(tenant=cls.tenant, user=cls.user, role="soc_analyst")
        cls.reader = User.objects.create_user(username="rob", password="x")
        TenantUser.objects.create(tenant=cls.tenant, user=cls.reader, role="readonly")


class IngestTests(Base):
    def test_new_findings_are_tracked_and_deduplicated(self):
        stats = vuln_mgmt.ingest_scan(_scan(self.tenant, [XSS, LOG4J, INFO, dict(XSS)]))
        self.assertEqual(stats["new"], 2)                      # info skipped, duplicate merged
        v = Vulnerability.objects.get(tenant=self.tenant, severity="critical")
        self.assertEqual(v.cve, "CVE-2021-44228")
        self.assertEqual(v.cvss, 10.0)
        self.assertEqual(v.status, "open")
        self.assertEqual(v.due_date, (v.first_seen + timedelta(days=7)).date())

    def test_rescan_updates_fixes_and_reopens(self):
        t0 = timezone.now() - timedelta(days=3)
        vuln_mgmt.ingest_scan(_scan(self.tenant, [XSS, LOG4J], when=t0))
        # Second scan: XSS still there, Log4j gone -> fixed.
        s = vuln_mgmt.ingest_scan(_scan(self.tenant, [XSS], when=t0 + timedelta(days=1)))
        self.assertEqual((s["updated"], s["fixed"]), (1, 1))
        log4j = Vulnerability.objects.get(template_id="CVE-2021-44228")
        self.assertEqual(log4j.status, "fixed")
        self.assertIsNotNone(log4j.resolved_at)
        self.assertEqual(Vulnerability.objects.get(template_id="xss-reflected").occurrences, 2)
        # Third scan: Log4j back -> reopened.
        s = vuln_mgmt.ingest_scan(_scan(self.tenant, [XSS, LOG4J], when=t0 + timedelta(days=2)))
        self.assertEqual(s["reopened"], 1)
        log4j.refresh_from_db()
        self.assertEqual((log4j.status, log4j.reopened), ("open", 1))
        self.assertIsNone(log4j.resolved_at)

    def test_rescan_of_another_target_does_not_close(self):
        vuln_mgmt.ingest_scan(_scan(self.tenant, [XSS], when=timezone.now() - timedelta(days=1)))
        vuln_mgmt.ingest_scan(_scan(self.tenant, [], target="https://other.example.com"))
        self.assertEqual(Vulnerability.objects.get().status, "open")

    def test_triaged_status_is_kept_when_seen_again(self):
        vuln_mgmt.ingest_scan(_scan(self.tenant, [XSS], when=timezone.now() - timedelta(days=1)))
        Vulnerability.objects.update(status="false_positive")
        vuln_mgmt.ingest_scan(_scan(self.tenant, [XSS]))
        self.assertEqual(Vulnerability.objects.get().status, "false_positive")

    def test_sync_is_idempotent_and_tenant_scoped(self):
        _scan(self.tenant, [XSS, LOG4J])
        _scan(self.other, [XSS])
        self.assertEqual(vuln_mgmt.sync_tenant(self.tenant)["new"], 2)
        again = vuln_mgmt.sync_tenant(self.tenant)
        self.assertEqual((again["new"], again["updated"]), (0, 0))
        self.assertEqual(Vulnerability.objects.filter(tenant=self.tenant).count(), 2)
        self.assertEqual(Vulnerability.objects.get(template_id="xss-reflected", tenant=self.tenant).occurrences, 1)

    def test_failed_scans_and_other_tool_shapes(self):
        failed = VulnScan.objects.create(tenant=self.tenant, tool="nuclei", target="x", status="failed")
        self.assertEqual(vuln_mgmt.ingest_scan(failed)["new"], 0)
        sqlmap = {"parameter": "id", "severity": "critical", "injection_type": "boolean",
                  "payload": "id=1 AND 1=1", "description": "SQL injection in parameter 'id'"}
        nikto = {"description": "OSVDB-3092: /admin/ may be interesting CVE-2020-1234", "severity": "Medium",
                 "url": "/admin/", "method": "GET"}
        vuln_mgmt.ingest_scan(_scan(self.tenant, [sqlmap, nikto], tool="sqlmap"))
        sq = Vulnerability.objects.get(severity="critical")
        self.assertEqual(sq.evidence["payload"], "id=1 AND 1=1")
        nk = Vulnerability.objects.get(severity="medium")
        self.assertEqual(nk.cve, "CVE-2020-1234")
        self.assertEqual(nk.location, "/admin/")

    def test_post_scan_hook_ingests(self):
        from soc import scan_runner
        scan = _scan(self.tenant, [XSS])
        scan_runner.after_scan(scan)
        self.assertTrue(Vulnerability.objects.filter(tenant=self.tenant).exists())


@override_settings(ALLOWED_HOSTS=["*"])
@mock.patch("subscriptions.utils.tenant_has_service", return_value=True)
class ViewTests(Base):
    def setUp(self):
        vuln_mgmt.ingest_scan(_scan(self.tenant, [XSS, LOG4J]))
        vuln_mgmt.ingest_scan(_scan(self.other, [XSS]))
        self.client.force_login(self.user)

    def test_page_lists_only_own_tenant_and_flags_kev(self, _svc):
        ThreatFeedEntry.objects.create(feed="cisa_kev", ioc_type="cve", value="CVE-2021-44228")
        r = self.client.get("/vuln-management/")
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.context["page"].paginator.count, 2)
        self.assertEqual(r.context["stats"]["kev"], 1)
        self.assertContains(r, "Log4j RCE")
        self.assertContains(r, ">KEV<")
        # Highest risk first.
        self.assertEqual(r.context["page"].object_list[0].severity, "critical")

    def test_filters(self, _svc):
        r = self.client.get("/vuln-management/", {"severity": "high"})
        self.assertEqual(r.context["page"].paginator.count, 1)
        r = self.client.get("/vuln-management/", {"q": "log4j"})
        self.assertEqual(r.context["page"].paginator.count, 1)
        r = self.client.get("/vuln-management/", {"status": "fixed"})
        self.assertEqual(r.context["page"].paginator.count, 0)

    def test_bulk_update_and_audit(self, _svc):
        ids = list(Vulnerability.objects.filter(tenant=self.tenant).values_list("pk", flat=True))
        r = self.client.post("/vuln-management/", {"action": "update", "ids": ids, "status": "in_progress",
                                                   "assigned_to": str(self.user.pk), "due_date": "2027-01-31",
                                                   "note": "patching"})
        self.assertEqual(r.status_code, 302)
        for v in Vulnerability.objects.filter(pk__in=ids):
            self.assertEqual((v.status, v.assigned_to_id, str(v.due_date)), ("in_progress", self.user.pk, "2027-01-31"))
            self.assertIn("patching", v.notes)
        # Closing sets resolved_at.
        self.client.post("/vuln-management/", {"action": "update", "ids": ids[:1], "status": "accepted",
                                                "assigned_to": "keep"})
        self.assertIsNotNone(Vulnerability.objects.get(pk=ids[0]).resolved_at)

    def test_cannot_touch_another_tenants_vulns(self, _svc):
        foreign = Vulnerability.objects.get(tenant=self.other)
        self.client.post("/vuln-management/", {"action": "update", "ids": [foreign.pk], "status": "fixed",
                                               "assigned_to": "keep"})
        foreign.refresh_from_db()
        self.assertEqual(foreign.status, "open")

    def test_cannot_assign_outsider(self, _svc):
        outsider = User.objects.create_user(username="eve", password="x")
        v = Vulnerability.objects.filter(tenant=self.tenant).first()
        self.client.post("/vuln-management/", {"action": "update", "ids": [v.pk], "assigned_to": str(outsider.pk)})
        v.refresh_from_db()
        self.assertIsNone(v.assigned_to_id)

    def test_readonly_cannot_edit(self, _svc):
        self.client.force_login(self.reader)
        v = Vulnerability.objects.filter(tenant=self.tenant).first()
        self.client.post("/vuln-management/", {"action": "update", "ids": [v.pk], "status": "fixed",
                                               "assigned_to": "keep"})
        v.refresh_from_db()
        self.assertEqual(v.status, "open")

    def test_create_incident_links_vulns(self, _svc):
        ids = list(Vulnerability.objects.filter(tenant=self.tenant).values_list("pk", flat=True))
        r = self.client.post("/vuln-management/", {"action": "create_incident", "ids": ids})
        inc = Incident.objects.get(tenant=self.tenant)
        self.assertRedirects(r, f"/incidents/{inc.pk}/", fetch_redirect_response=False)
        self.assertEqual(inc.severity, "critical")
        self.assertEqual(Vulnerability.objects.filter(incident=inc).count(), 2)

    def test_sync_button_and_csv(self, _svc):
        r = self.client.post("/vuln-management/", {"action": "sync"})
        self.assertEqual(r.status_code, 302)
        r = self.client.get("/vuln-management/export.csv")
        self.assertEqual(r.status_code, 200)
        lines = r.content.decode().strip().splitlines()
        self.assertEqual(len(lines), 3)
        self.assertIn("critical", lines[1])


# ── Alerts (Wazuh Indexer → SIEMAlert) ───────────────────────────────────────

def _doc(_id, level, desc, agent="001", minutes_ago=5, srcip=None):
    ts = (timezone.now() - timedelta(minutes=minutes_ago)).strftime("%Y-%m-%dT%H:%M:%S.000+0000")
    d = {"_id": _id, "timestamp": ts, "rule": {"id": "5710", "level": level, "description": desc,
                                               "groups": ["sshd"]},
         "agent": {"id": agent, "name": f"host-{agent}"}, "full_log": f"log {desc}"}
    if srcip:
        d["data"] = {"srcip": srcip}
    return d


@override_settings(ALLOWED_HOSTS=["*"])
class AlertTests(Base):
    def setUp(self):
        from django.core.cache import cache
        from intergration.models import PlatformIntegration, PlatformIntegrationCredential
        cache.clear()
        pi = PlatformIntegration.objects.create(name="Idx", integration_type="wazuh_indexer",
                                                base_url="https://127.0.0.1", port=9200, enabled=True)
        PlatformIntegrationCredential.objects.create(integration=pi, username="admin", password="x")
        self.docs = [_doc("a1", 12, "Brute force", srcip="203.0.113.9"), _doc("a2", 7, "SSH fail"),
                     _doc("a3", 3, "Login ok"), _doc("a4", 10, "Old one", minutes_ago=60 * 48)]
        self.p1 = mock.patch("intergration.wazuh.agents.get_agents", return_value=[{"id": "001"}])
        self.p2 = mock.patch("intergration.wazuh.indexer.search_alerts", side_effect=lambda *a, **k: list(self.docs))
        self.p1.start(); self.p2.start()
        self.addCleanup(self.p1.stop); self.addCleanup(self.p2.stop)
        self.client.force_login(self.user)

    def test_sync_maps_fields_and_deduplicates(self):
        from intergration.wazuh import indexer
        from soc.models import SIEMAlert
        self.assertEqual(indexer.sync_tenant_alerts(self.tenant, force=True)["new"], 4)
        self.assertEqual(indexer.sync_tenant_alerts(self.tenant, force=True)["new"], 0)
        a = SIEMAlert.objects.get(external_id="a1")
        self.assertEqual((a.severity, a.agent_name, a.source_ip, a.rule_id), ("critical", "host-001", "203.0.113.9", "5710"))
        self.assertIsNotNone(a.timestamp)
        self.assertEqual(SIEMAlert.objects.filter(tenant=self.other).count(), 0)

    def test_badge_matches_default_page_view(self):
        r = self.client.get("/alerts/")
        self.assertEqual(r.status_code, 200)
        # medium+ (levels 12 and 7), unacknowledged, last 24 h → 2; the level-3 and 2-day-old ones are excluded.
        self.assertEqual(r.context["stats"]["badge"], 2)
        self.assertEqual(r.context["page"].paginator.count, 2)
        r = self.client.get("/incidents/")
        self.assertEqual(r.context["open_alerts_count"], 2)
        r = self.client.get("/alerts/", {"status": "all", "min_sev": "info", "range": "all"})
        self.assertEqual(r.context["page"].paginator.count, 4)

    def test_acknowledge_clears_badge_and_reopen(self):
        from soc.models import SIEMAlert
        self.client.get("/alerts/")
        ids = list(SIEMAlert.objects.values_list("pk", flat=True))
        self.client.post("/alerts/", {"action": "acknowledge", "ids": ids})
        self.assertEqual(SIEMAlert.badge_queryset(self.tenant).count(), 0)
        self.client.post("/alerts/", {"action": "reopen", "ids": ids[:1]})
        self.assertEqual(SIEMAlert.objects.filter(acknowledged=False).count(), 1)

    def test_create_incident_from_alerts(self):
        from soc.models import SIEMAlert
        self.client.get("/alerts/")
        a = SIEMAlert.objects.get(external_id="a1")
        r = self.client.post("/alerts/", {"action": "create_incident", "ids": [a.pk]})
        inc = Incident.objects.get(tenant=self.tenant)
        self.assertRedirects(r, f"/incidents/{inc.pk}/", fetch_redirect_response=False)
        self.assertEqual((inc.severity, inc.source_ip), ("critical", "203.0.113.9"))
        a.refresh_from_db()
        self.assertTrue(a.acknowledged)

    def test_readonly_and_other_tenant_cannot_change(self):
        from soc.models import SIEMAlert
        self.client.get("/alerts/")
        ids = list(SIEMAlert.objects.values_list("pk", flat=True))
        self.client.force_login(self.reader)
        self.client.post("/alerts/", {"action": "acknowledge", "ids": ids})
        self.assertEqual(SIEMAlert.objects.filter(acknowledged=True).count(), 0)

    def test_search_does_not_match_everything(self):
        self.client.get("/alerts/")
        r = self.client.get("/alerts/", {"status": "all", "min_sev": "info", "range": "all", "q": "Brute"})
        self.assertEqual(r.context["page"].paginator.count, 1)
        r = self.client.get("/alerts/", {"status": "all", "min_sev": "info", "range": "all", "q": "203.0.113.9"})
        self.assertEqual(r.context["page"].paginator.count, 1)

    def test_not_configured_shows_setup_and_no_badge(self):
        from intergration.models import PlatformIntegration
        PlatformIntegration.objects.all().delete()
        r = self.client.get("/alerts/")
        self.assertContains(r, "Alerts aren't connected yet")
        self.assertFalse(r.context["open_alerts_count"])


class VulnSyncMessageTests(Base):
    @mock.patch("subscriptions.utils.tenant_has_service", return_value=True)
    @override_settings(ALLOWED_HOSTS=["*"])
    def test_discovery_only_scans_are_explained(self, _svc):
        from soc.models import ScannerTool
        ScannerTool.objects.get_or_create(tenant=None, key="dnsx", defaults={"name": "dnsx", "category": "recon"})
        _scan(self.tenant, [{"name": "www [A] 1.2.3.4", "severity": "info"}], tool="dnsx")
        self.client.force_login(self.user)
        r = self.client.post("/vuln-management/", {"action": "sync"}, follow=True)
        msgs = [str(m) for m in r.context["messages"]]
        self.assertTrue(any("discovery tools" in m and "dnsx" in m for m in msgs), msgs)
        self.assertContains(r, "aren't vulnerabilities")


# ── Wazuh agent data ─────────────────────────────────────────────────────────

class WazuhAgentDataTests(Base):
    def test_netiface_merges_addresses_and_gateway(self):
        from intergration.wazuh import inventory as inv
        data = {
            "netiface": [{"name": "wlan0", "mac": "aa", "state": "up"}, {"name": "eth0", "state": "down"}],
            "netaddr": [{"iface": "wlan0", "proto": "ipv4", "address": "10.0.0.5", "netmask": "255.255.255.0"},
                        {"iface": "wlan0", "proto": "ipv6", "address": "fe80::1"},
                        {"iface": "tun0", "proto": "ipv4", "address": "100.64.0.2"}],
            "netproto": [{"iface": "wlan0", "type": "ipv4", "gateway": "10.0.0.1", "dhcp": "enabled"}],
        }
        with mock.patch.object(inv, "_assert_tenant_owns_agent"), \
             mock.patch.object(inv, "_fetch", side_effect=lambda aid, ep, p=None: data[ep]):
            ifaces = inv.get_agent_netiface(self.tenant, "012")
        wlan = next(i for i in ifaces if i["name"] == "wlan0")
        self.assertEqual([a["address"] for a in wlan["ipv4"]], ["10.0.0.5"])
        self.assertEqual((wlan["gateway"], wlan["dhcp"]), ("10.0.0.1", "enabled"))
        self.assertTrue(any(i["name"] == "tun0" for i in ifaces))     # address-only interface kept
        self.assertEqual(inv.primary_ips(ifaces), ["10.0.0.5", "100.64.0.2"])   # link-local dropped

    def test_wazuh_vulnerabilities_tracked_fixed_and_reopened(self):
        from django.core.cache import cache
        from intergration.wazuh import indexer
        cache.clear()
        row = lambda cve, sev, pkg: {"agent_id": "012", "agent_name": "kali", "cve": cve, "severity": sev,
                                     "score": 7.5, "package": pkg, "version": "1.0", "package_type": "deb",
                                     "path": "", "description": "d", "reference": "https://x/y",
                                     "published": "", "detected": "", "under_evaluation": False}
        current = [row("CVE-2024-0001", "high", "openssl"), row("CVE-2024-0002", "low", "zlib")]
        with mock.patch.object(indexer, "is_configured", return_value=True), \
             mock.patch("intergration.wazuh.agents.get_agents", return_value=[{"id": "012", "name": "kali"}]), \
             mock.patch.object(indexer, "agent_vulnerabilities", side_effect=lambda ids: list(current)):
            s = vuln_mgmt.sync_wazuh_vulnerabilities(self.tenant, force=True)
            self.assertEqual(s["new"], 2)
            low = Vulnerability.objects.get(cve="CVE-2024-0002")
            self.assertEqual((low.severity, low.target, low.tool), ("low", "kali", "wazuh"))   # minor ones kept
            current.pop()   # zlib patched
            s = vuln_mgmt.sync_wazuh_vulnerabilities(self.tenant, force=True)
            self.assertEqual((s["updated"], s["fixed"]), (1, 1))
            self.assertEqual(Vulnerability.objects.get(cve="CVE-2024-0002").status, "fixed")
            current.append(row("CVE-2024-0002", "low", "zlib"))
            s = vuln_mgmt.sync_wazuh_vulnerabilities(self.tenant, force=True)
            self.assertEqual(s["reopened"], 1)
            # Throttled without force
            self.assertEqual(vuln_mgmt.sync_wazuh_vulnerabilities(self.tenant)["new"], 0)


@mock.patch("subscriptions.utils.tenant_has_service", return_value=True)
class UXRegressionTests(Base):
    """Dashboard, incidents list, integrations lock-down and monitoring scope."""

    def setUp(self):
        from django.core.cache import cache
        cache.clear()
        self.admin = User.objects.create_user(username="tad", password="x")
        TenantUser.objects.create(tenant=self.tenant, user=self.admin, role="tenant_admin")
        Incident.objects.create(tenant=self.tenant, title="P1 thing", severity="critical", status="open")
        Incident.objects.create(tenant=self.tenant, title="Working on it", severity="high", status="investigating")
        Incident.objects.create(tenant=self.tenant, title="Done", severity="low", status="resolved")
        Incident.objects.create(tenant=self.other, title="Not ours", severity="critical", status="open")
        vuln_mgmt.ingest_scan(_scan(self.tenant, [XSS, LOG4J]))
        ThreatFeedEntry.objects.create(feed="cisa_kev", ioc_type="cve", value="CVE-2021-44228")
        self.p = mock.patch("intergration.wazuh.agents.get_agents",
                            return_value=[{"id": "001", "name": "web-1", "status": "active"},
                                          {"id": "002", "name": "db-1", "status": "disconnected"}])
        self.p.start(); self.addCleanup(self.p.stop)

    def test_incident_counters_and_filters(self, _svc):
        self.client.force_login(self.user)
        r = self.client.get("/incidents/")
        self.assertEqual(r.context["counts"], {"open": 1, "in_progress": 1, "resolved": 1, "active": 2, "all": 3})
        self.assertEqual([i.title for i in r.context["incidents"]], ["P1 thing", "Working on it"])
        r = self.client.get("/incidents/?status=all&severity=low")
        self.assertEqual([i.title for i in r.context["incidents"]], ["Done"])
        r = self.client.get("/incidents/?status=all&q=Not ours")
        self.assertEqual(list(r.context["incidents"]), [])

    def test_dashboard_needs_attention(self, _svc):
        self.client.force_login(self.user)
        r = self.client.get("/")
        self.assertEqual(r.status_code, 200)
        titles = " | ".join(a["title"] for a in r.context["attention"])
        self.assertIn("1 critical incident open", titles)
        self.assertIn("actively exploited", titles)
        self.assertIn("1 endpoint agent not reporting", titles)
        self.assertEqual(r.context["open_incidents"], 2)
        self.assertEqual((r.context["agents_active"], r.context["agents_total"]), (1, 2))
        self.assertEqual(r.context["attention"][0]["level"], "critical")

    def test_kev_filter_in_vuln_management(self, _svc):
        self.client.force_login(self.user)
        r = self.client.get("/vuln-management/?kev=1")
        self.assertEqual(r.status_code, 200)
        self.assertIn("CVE-2021-44228", r.content.decode())
        self.assertNotIn("Reflected XSS", r.content.decode())

    def test_tenant_admin_cannot_change_platform_integrations(self, _svc):
        from intergration.models import PlatformIntegration
        PlatformIntegration.objects.create(name="Wazuh", integration_type="wazuh",
                                           base_url="https://127.0.0.1", port=55000, enabled=True)
        self.client.force_login(self.admin)
        r = self.client.get("/settings/")
        self.assertNotIn('name="base_url"', r.content.decode())
        self.client.post("/settings/", {"integration_type": "wazuh", "base_url": "https://evil.example",
                                        "port": "55000", "enabled": "on"})
        self.assertEqual(PlatformIntegration.objects.get(integration_type="wazuh").base_url, "https://127.0.0.1")

    def test_monitoring_lists_only_tenant_agents(self, _svc):
        fake = mock.Mock()
        fake.get.return_value = {"data": {"affected_items": [{"name": "someone-elses-box", "status": "active"}]}}
        with mock.patch("intergration.wazuh.client.get_platform_wazuh_client", return_value=fake):
            self.client.force_login(self.user)
            html = self.client.get("/monitoring/").content.decode()
        self.assertIn("web-1", html)
        self.assertNotIn("someone-elses-box", html)


@mock.patch("subscriptions.utils.tenant_has_service", return_value=True)
class ScannerToolLockdownTests(Base):
    """Scanner tools run Docker on IntelData's servers: only platform admins may change them."""

    def setUp(self):
        from soc.models import ScannerTool
        self.admin = User.objects.create_user(username="tad2", password="x")
        TenantUser.objects.create(tenant=self.tenant, user=self.admin, role="tenant_admin")
        self.tool = ScannerTool.objects.create(key="nmaptest", name="Nmap test", category="recon",
                                               image="instrumentisto/nmap:latest", command="-sT {host}",
                                               runner="docker", builtin=False, enabled=True)
        self.client.force_login(self.admin)

    def test_tenant_admin_cannot_create_or_edit_tools(self, _svc):
        from soc.models import ScannerTool
        self.client.post("/settings/", {"action": "save_tool", "is_new": "1", "key": "evil", "name": "Evil",
                                        "image": "alpine", "command": "sh -c id"})
        self.assertFalse(ScannerTool.objects.filter(key="evil").exists())
        self.client.post("/settings/", {"action": "save_tool", "key": "nmaptest",
                                        "image": "alpine", "command": "sh -c id"})
        self.assertFalse(ScannerTool.objects.filter(key="nmaptest", tenant=self.tenant).exists())
        self.assertEqual(ScannerTool.objects.get(pk=self.tool.pk).image, "instrumentisto/nmap:latest")

    def test_tenant_admin_can_still_toggle_a_tool(self, _svc):
        from soc import tenant_config
        self.client.post("/settings/", {"action": "toggle_tool", "key": "nmaptest"})
        self.assertIn("nmaptest", tenant_config.get(self.tenant, "scan_config")["disabled_tools"])

    def test_custom_command_rejected_for_tenant_users(self, _svc):
        with mock.patch("soc.scan_runner.run_scan_async") as run:
            r = self.client.post("/api/tools/run/", {"tool": "nmaptest", "target": "example.com",
                                                     "page": "vuln_scan", "command": "--script evil {host}"})
            self.assertEqual(r.status_code, 403)
            run.assert_not_called()

    def test_role_table_has_no_tool_editing(self, _svc):
        from soc.permissions import ROLE_PERMS
        self.assertFalse(any("manage_tools" in perms for perms in ROLE_PERMS.values()))


class BackgroundAlertingTests(Base):
    """soc/alerting.py: digests, dedupe, prefs and the worker's job bookkeeping."""

    def setUp(self):
        from soc.models import SIEMAlert
        self.send = mock.patch("soc.notify.send_event", return_value=["email"])
        self.sent = self.send.start(); self.addCleanup(self.send.stop)
        now = timezone.now()

        def alert(i, sev, level, minutes=5, tenant=None):
            return SIEMAlert.objects.create(tenant=tenant or self.tenant, source="wazuh", external_id=f"x{i}",
                                            rule_id=str(5000 + i), rule_desc=f"Rule {i}", level=level,
                                            severity=sev, agent_name="web-1",
                                            timestamp=now - timedelta(minutes=minutes))
        self.alert = alert

    def test_one_digest_for_many_alerts_and_never_twice(self):
        from soc import alerting
        for i in range(5):
            self.alert(i, "critical", 12)
        self.alert(9, "medium", 7)
        self.assertEqual(alerting.notify_new_alerts(self.tenant), 5)
        self.assertEqual(self.sent.call_count, 1)
        kw = self.sent.call_args.kwargs
        self.assertTrue(kw["title"].startswith("[CRITICAL] 5 new alerts on web-1"))
        self.assertEqual(kw["severity"], "critical")
        self.assertEqual(alerting.notify_new_alerts(self.tenant), 0)   # already covered
        self.assertEqual(self.sent.call_count, 1)

    def test_old_backlog_and_other_tenants_not_sent(self):
        from soc import alerting
        self.alert(1, "critical", 12, minutes=60 * 5)          # outside the 2 h window
        self.alert(2, "critical", 12, tenant=self.other)
        self.assertEqual(alerting.notify_new_alerts(self.tenant), 0)
        self.sent.assert_not_called()

    def test_tenant_can_turn_alert_notifications_off(self):
        from soc import alerting, tenant_config
        tenant_config.update(self.tenant, "prefs_config", notify_alerts=False)
        self.alert(1, "critical", 12)
        self.assertEqual(alerting.notify_new_alerts(self.tenant), 0)
        self.sent.assert_not_called()

    def test_exploited_vulnerability_notified_once(self):
        from soc import alerting
        ThreatFeedEntry.objects.create(feed="cisa_kev", ioc_type="cve", value="CVE-2021-44228")
        vuln_mgmt.ingest_scan(_scan(self.tenant, [XSS, LOG4J]))
        self.assertEqual(alerting.notify_exploited_vulns(self.tenant), 1)
        self.assertIn("CVE-2021-44228", self.sent.call_args.kwargs["text"])
        self.assertEqual(alerting.notify_exploited_vulns(self.tenant), 0)
        self.assertEqual(self.sent.call_count, 1)

    def test_service_down_then_recovered(self):
        from soc import alerting
        from soc.models import MonitorCheck
        c = MonitorCheck.objects.create(tenant=self.tenant, name="Shop", target="https://shop.example",
                                        check_type="http", status="up", notified_status="up")
        self.assertEqual(alerting.notify_monitor_changes(self.tenant), 0)
        MonitorCheck.objects.filter(pk=c.pk).update(status="down")
        alerting.notify_monitor_changes(self.tenant)
        self.assertIn("service down: Shop", self.sent.call_args.kwargs["title"])
        alerting.notify_monitor_changes(self.tenant)          # still down: no repeat
        self.assertEqual(self.sent.call_count, 1)
        MonitorCheck.objects.filter(pk=c.pk).update(status="up")
        alerting.notify_monitor_changes(self.tenant)
        self.assertTrue(self.sent.call_args.kwargs["title"].startswith("[RESOLVED]"))

    def test_worker_records_job_outcome(self):
        from soc.management.commands import run_worker
        from soc.models import JobRun
        # the worker closes DB connections between jobs; inside a test transaction that must be a no-op
        p = mock.patch.object(run_worker, "close_old_connections"); p.start(); self.addCleanup(p.stop)
        with mock.patch.dict(run_worker.JOBS, {"alerts": (60, lambda: "3 new", 0)}):
            self.assertTrue(run_worker.run_job("alerts"))
        with mock.patch.dict(run_worker.JOBS, {"alerts": (60, mock.Mock(side_effect=ValueError("boom")), 0)}):
            self.assertFalse(run_worker.run_job("alerts"))
        row = JobRun.objects.get(name="alerts")
        self.assertEqual((row.runs, row.failures, row.ok), (2, 1, False))
        self.assertIn("boom", row.message)
