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
