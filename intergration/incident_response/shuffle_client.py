"""Shuffle SOAR client — trigger workflows and manage executions."""
import requests
from intergration.models import PlatformIntegrationCredential


class ShuffleClient:
    def __init__(self, base_url: str, api_key: str):
        self.base = base_url.rstrip("/") + "/api/v1"
        self.session = requests.Session()
        self.session.headers.update({
            "Authorization": f"Bearer {api_key}",
            "Content-Type": "application/json",
        })

    def _get(self, path: str) -> dict:
        r = self.session.get(f"{self.base}{path}", timeout=15)
        r.raise_for_status()
        return r.json()

    def _post(self, path: str, data: dict = None) -> dict:
        r = self.session.post(f"{self.base}{path}", json=data or {}, timeout=15)
        r.raise_for_status()
        return r.json()

    def list_workflows(self) -> list:
        return self._get("/workflows")

    def get_workflow(self, workflow_id: str) -> dict:
        return self._get(f"/workflows/{workflow_id}")

    def execute_workflow(self, workflow_id: str, data: dict = None) -> dict:
        """Trigger a Shuffle workflow with optional input data."""
        return self._post(f"/workflows/{workflow_id}/execute", data or {})

    def get_executions(self, workflow_id: str, limit: int = 20) -> list:
        result = self._get(f"/workflows/{workflow_id}/executions")
        return result[:limit] if isinstance(result, list) else []

    def get_execution_status(self, workflow_id: str, execution_id: str) -> dict:
        return self._get(f"/workflows/{workflow_id}/executions/{execution_id}")

    def list_apps(self) -> list:
        return self._get("/apps")

    def trigger_incident_workflow(self, incident, workflow_id: str) -> dict:
        """Trigger a Shuffle IR workflow with IntelData incident context."""
        payload = {
            "incident_id": incident.pk,
            "title": incident.title,
            "severity": incident.severity,
            "category": incident.category,
            "source_ip": incident.source_ip or "",
            "affected_host": incident.affected_host or "",
            "mitre_tactic": incident.mitre_tactic or "",
            "mitre_technique": incident.mitre_technique or "",
            "description": incident.description or "",
            "status": incident.status,
        }
        return self.execute_workflow(workflow_id, payload)

    def get_running_executions(self) -> list:
        """Find all workflows with a running execution (polling approach)."""
        running = []
        try:
            workflows = self.list_workflows()
            for wf in workflows[:10]:
                execs = self.get_executions(wf.get("id", ""), limit=5)
                for ex in execs:
                    if ex.get("status") == "EXECUTING":
                        running.append({"workflow": wf.get("name"), "execution_id": ex.get("execution_id")})
        except Exception:
            pass
        return running


def get_shuffle_client():
    try:
        cred = PlatformIntegrationCredential.objects.get(
            integration__integration_type="shuffle"
        )
        url = cred.integration.base_url or ""
        token = cred.token or ""
        if url and token:
            return ShuffleClient(url, token)
    except Exception:
        pass
    return None
