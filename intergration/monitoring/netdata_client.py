"""Netdata REST API client — real-time performance monitoring."""
import requests
from intergration.models import PlatformIntegrationCredential


class NetdataClient:
    def __init__(self, base_url: str, token: str = ""):
        self.base = base_url.rstrip("/") + "/api/v1"
        self.session = requests.Session()
        if token:
            self.session.headers["X-Netdata-Auth"] = token

    def _get(self, path: str, **params):
        r = self.session.get(f"{self.base}{path}", params=params, timeout=10)
        r.raise_for_status()
        return r.json()

    def info(self) -> dict:
        """Node info: version, os, hostname, cores, memory."""
        return self._get("/info")

    def charts(self) -> dict:
        """All available charts on this node."""
        return self._get("/charts")

    def get_chart_data(self, chart: str, points: int = 60, after: int = -300) -> dict:
        """Get time-series for a chart. after=-300 = last 5 min."""
        return self._get("/data", chart=chart, points=points, after=after, format="json")

    def alarms(self) -> dict:
        return self._get("/alarms", all=True)

    def active_alarms(self) -> list:
        data = self.alarms()
        return [a for a in data.get("alarms", {}).values() if a.get("status") in ("CRITICAL", "WARNING")]

    def get_cpu_summary(self) -> dict:
        try:
            data = self.get_chart_data("system.cpu", points=1)
            dims = data.get("dimension_names", [])
            values = data.get("data", [[]])[0][1:] if data.get("data") else []
            breakdown = dict(zip(dims, values))
            idle = breakdown.get("idle", 100)
            return {"used_pct": round(100 - idle, 1), "breakdown": breakdown}
        except Exception:
            return {}

    def get_memory_summary(self) -> dict:
        try:
            data = self.get_chart_data("system.ram", points=1)
            dims = data.get("dimension_names", [])
            values = data.get("data", [[]])[0][1:] if data.get("data") else []
            return dict(zip(dims, values))
        except Exception:
            return {}

    def get_network_summary(self) -> dict:
        try:
            data = self.get_chart_data("system.net", points=10)
            return {"series": data.get("data", [])}
        except Exception:
            return {}

    def get_health_summary(self) -> dict:
        alarms = self.active_alarms()
        critical = [a for a in alarms if a.get("status") == "CRITICAL"]
        warning = [a for a in alarms if a.get("status") == "WARNING"]
        info = self.info()
        return {
            "hostname": info.get("hostname", ""),
            "os": info.get("os_name", ""),
            "critical_alarms": len(critical),
            "warning_alarms": len(warning),
            "alarms": alarms[:10],
        }


def get_netdata_client():
    try:
        cred = PlatformIntegrationCredential.objects.get(
            integration__integration_type="netdata"
        )
        url = cred.integration.base_url or ""
        if not url:
            return None
        return NetdataClient(url, cred.token or "")
    except Exception:
        pass
    return None
