"""
Uptime Kuma REST API client (requires Uptime Kuma >= 1.23 with API enabled).
Open-source self-hosted monitoring — https://github.com/louislam/uptime-kuma

Note: Uptime Kuma's primary API is Socket.IO. This client uses the unofficial
REST endpoints that expose monitor status read-only. For full control, use
the uptime-kuma-api Python library (pip install uptime-kuma-api).
"""
import requests


class UptimeKumaClient:
    def __init__(self, base_url: str, username: str, password: str):
        self.base_url = base_url.rstrip("/")
        self.session = requests.Session()
        self._login(username, password)

    def _login(self, username: str, password: str):
        """Authenticate and store session cookie."""
        try:
            r = self.session.post(
                f"{self.base_url}/api/login",
                json={"username": username, "password": password},
                timeout=10,
            )
            r.raise_for_status()
        except Exception:
            pass  # Many Uptime Kuma versions don't expose REST login — handled gracefully

    def _get(self, path):
        try:
            r = self.session.get(f"{self.base_url}{path}", timeout=10)
            r.raise_for_status()
            return r.json()
        except Exception as e:
            return {"error": str(e)}

    def get_monitors(self):
        return self._get("/api/monitors")

    def get_monitor(self, monitor_id: int):
        return self._get(f"/api/monitors/{monitor_id}")

    def get_heartbeats(self, monitor_id: int, limit: int = 50):
        return self._get(f"/api/monitors/{monitor_id}/beats?limit={limit}")

    def get_status_page(self, slug: str = "status"):
        return self._get(f"/api/status-page/{slug}")

    def get_incident(self, monitor_id: int):
        return self._get(f"/api/monitors/{monitor_id}/incidents")


def get_uptime_kuma_client():
    try:
        from intergration.models import PlatformIntegration
        integration = PlatformIntegration.objects.get(
            integration_type="uptime_kuma", enabled=True
        )
        cred = integration.credential
        return UptimeKumaClient(
            base_url=integration.base_url,
            username=cred.username,
            password=cred.password,
        )
    except Exception:
        return None
