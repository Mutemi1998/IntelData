"""TheHive 5 REST API client — case and task management for IR."""
import requests
from intergration.models import PlatformIntegrationCredential


class TheHiveClient:
    def __init__(self, url: str, api_key: str):
        self.base = url.rstrip("/") + "/api/v1"
        self.session = requests.Session()
        self.session.headers.update({
            "Authorization": f"Bearer {api_key}",
            "Content-Type": "application/json",
        })

    def _get(self, path, **params):
        r = self.session.get(f"{self.base}{path}", params=params, timeout=15)
        r.raise_for_status()
        return r.json()

    def _post(self, path, data):
        r = self.session.post(f"{self.base}{path}", json=data, timeout=15)
        r.raise_for_status()
        return r.json()

    def _patch(self, path, data):
        r = self.session.patch(f"{self.base}{path}", json=data, timeout=15)
        r.raise_for_status()
        return r.json()

    # ── Cases ──────────────────────────────────────────────────────────────
    def list_cases(self, limit: int = 25, status: str = None) -> list:
        q = {"query": [{"_name": "listCase"}], "excludeFields": []}
        if status:
            q["query"].append({"_name": "filter", "_field": "status", "_value": status})
        r = self.session.post(f"{self.base}/query?name=cases", json=q, timeout=15)
        r.raise_for_status()
        return r.json()

    def get_case(self, case_id: str) -> dict:
        return self._get(f"/case/{case_id}")

    def create_case(self, title: str, description: str, severity: int = 2,
                    tags: list = None, tlp: int = 2, pap: int = 2) -> dict:
        """severity: 1=low 2=medium 3=high 4=critical. tlp/pap: 0=white,1=green,2=amber,3=red"""
        return self._post("/case", {
            "title": title,
            "description": description,
            "severity": severity,
            "tlp": tlp,
            "pap": pap,
            "tags": tags or [],
            "flag": False,
        })

    def update_case_status(self, case_id: str, status: str) -> dict:
        """status: Open, Resolved, Deleted, Duplicated"""
        return self._patch(f"/case/{case_id}", {"status": status})

    def close_case(self, case_id: str, resolution: str = "TruePositive", summary: str = "") -> dict:
        return self._patch(f"/case/{case_id}", {
            "status": "Resolved",
            "resolutionStatus": resolution,
            "summary": summary,
        })

    # ── Observables (IOCs) ─────────────────────────────────────────────────
    def add_observable(self, case_id: str, data_type: str, data: str,
                       message: str = "", tags: list = None, tlp: int = 2) -> dict:
        return self._post(f"/case/{case_id}/observable", {
            "dataType": data_type,  # ip, domain, hash, url, mail, filename
            "data": data,
            "message": message,
            "tlp": tlp,
            "tags": tags or [],
            "ioc": True,
        })

    def list_observables(self, case_id: str) -> list:
        q = {"query": [{"_name": "getCase", "idOrName": case_id}, {"_name": "observables"}]}
        r = self.session.post(f"{self.base}/query?name=case-observables", json=q, timeout=15)
        r.raise_for_status()
        return r.json()

    # ── Alerts ─────────────────────────────────────────────────────────────
    def list_alerts(self, limit: int = 20) -> list:
        q = {"query": [{"_name": "listAlert"}]}
        r = self.session.post(f"{self.base}/query?name=alerts", json=q, timeout=15)
        r.raise_for_status()
        return r.json()

    def create_alert_from_incident(self, incident) -> dict:
        """Push an IntelData SOC incident to TheHive as an alert."""
        return self._post("/alert", {
            "title": incident.title,
            "description": incident.description or "",
            "type": incident.category,
            "source": "IntelData-SOC",
            "sourceRef": str(incident.pk),
            "severity": {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 1}.get(incident.severity, 2),
            "tlp": 2,
            "pap": 2,
            "tags": [incident.category, incident.severity],
            "customFields": {
                "source_ip": {"string": incident.source_ip or ""},
                "affected_host": {"string": incident.affected_host or ""},
                "mitre_tactic": {"string": incident.mitre_tactic or ""},
                "mitre_technique": {"string": incident.mitre_technique or ""},
            },
        })

    # ── Tasks ──────────────────────────────────────────────────────────────
    def list_tasks(self, case_id: str) -> list:
        q = {"query": [{"_name": "getCase", "idOrName": case_id}, {"_name": "tasks"}]}
        r = self.session.post(f"{self.base}/query?name=case-tasks", json=q, timeout=15)
        r.raise_for_status()
        return r.json()

    def create_task(self, case_id: str, title: str, description: str = "", group: str = "default") -> dict:
        return self._post(f"/case/{case_id}/task", {
            "title": title,
            "description": description,
            "group": group,
            "status": "Waiting",
        })

    def get_stats(self) -> dict:
        cases = self.list_cases()
        open_cases = [c for c in cases if c.get("status") == "Open"]
        return {
            "total_cases": len(cases),
            "open_cases": len(open_cases),
            "high_severity": sum(1 for c in cases if c.get("severity", 0) >= 3),
        }


def get_thehive_client():
    try:
        cred = PlatformIntegrationCredential.objects.get(
            integration__integration_type="thehive"
        )
        url = cred.integration.base_url or ""
        token = cred.token or ""
        if url and token:
            return TheHiveClient(url, token)
    except Exception:
        pass
    return None
