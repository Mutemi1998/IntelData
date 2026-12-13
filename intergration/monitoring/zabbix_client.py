"""Zabbix API client (JSON-RPC 2.0)."""
import requests
from intergration.models import PlatformIntegrationCredential


class ZabbixClient:
    def __init__(self, url: str, username: str, password: str):
        self.url = url.rstrip("/") + "/api_jsonrpc.php"
        self.session = requests.Session()
        self.session.headers["Content-Type"] = "application/json"
        self._auth = None
        self._login(username, password)

    def _rpc(self, method: str, params: dict, auth: bool = True) -> dict:
        payload = {
            "jsonrpc": "2.0",
            "method": method,
            "params": params,
            "id": 1,
        }
        if auth and self._auth:
            payload["auth"] = self._auth
        r = self.session.post(self.url, json=payload, timeout=20)
        r.raise_for_status()
        data = r.json()
        if "error" in data:
            raise ValueError(data["error"].get("data", data["error"].get("message")))
        return data.get("result", {})

    def _login(self, username: str, password: str):
        self._auth = self._rpc("user.login", {"user": username, "password": password}, auth=False)

    def logout(self):
        if self._auth:
            self._rpc("user.logout", [])
            self._auth = None

    def get_hosts(self, limit: int = 100) -> list:
        return self._rpc("host.get", {
            "output": ["hostid", "host", "name", "status", "available", "error"],
            "selectInterfaces": ["ip"],
            "limit": limit,
        })

    def get_problems(self, severity_min: int = 2, limit: int = 50) -> list:
        """severity: 0=not classified 1=info 2=warning 3=average 4=high 5=disaster"""
        return self._rpc("problem.get", {
            "output": "extend",
            "severities": list(range(severity_min, 6)),
            "recent": True,
            "limit": limit,
            "sortfield": "eventid",
            "sortorder": "DESC",
        })

    def get_triggers(self, priority_min: int = 2, only_true: bool = True) -> list:
        params = {
            "output": ["triggerid", "description", "priority", "value", "lastchange"],
            "expandDescription": True,
            "min_severity": priority_min,
            "limit": 50,
        }
        if only_true:
            params["value"] = 1
        return self._rpc("trigger.get", params)

    def get_events(self, limit: int = 30) -> list:
        return self._rpc("event.get", {
            "output": "extend",
            "sortfield": ["clock", "eventid"],
            "sortorder": "DESC",
            "limit": limit,
            "value": 1,
        })

    def get_health_summary(self) -> dict:
        hosts = self.get_hosts()
        problems = self.get_problems()
        available = sum(1 for h in hosts if h.get("available") == "1")
        return {
            "total_hosts": len(hosts),
            "available_hosts": available,
            "unavailable_hosts": len(hosts) - available,
            "active_problems": len(problems),
            "disaster": sum(1 for p in problems if p.get("severity") == "5"),
            "high": sum(1 for p in problems if p.get("severity") == "4"),
            "problems": problems[:10],
        }

    SEVERITY_MAP = {"0": "not classified", "1": "info", "2": "warning",
                    "3": "average", "4": "high", "5": "disaster"}


def get_zabbix_client():
    try:
        cred = PlatformIntegrationCredential.objects.get(
            integration__integration_type="zabbix"
        )
        url = cred.integration.base_url or ""
        token = cred.token or ""
        if url and token:
            return ZabbixClient(url, cred.username or "Admin", token)
    except Exception:
        pass
    return None
