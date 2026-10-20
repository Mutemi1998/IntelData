"""Shodan API client for host intel and exposure scanning."""
import requests
from intergration.models import PlatformIntegrationCredential


class ShodanClient:
    BASE = "https://api.shodan.io"

    def __init__(self, api_key: str):
        self.key = api_key
        self.session = requests.Session()

    def _get(self, path: str, **params):
        params["key"] = self.key
        r = self.session.get(f"{self.BASE}{path}", params=params, timeout=20)
        r.raise_for_status()
        return r.json()

    def host_info(self, ip: str) -> dict:
        """Full host intel: open ports, services, vulns, tags."""
        return self._get(f"/shodan/host/{ip}")

    def host_count(self, query: str, facets: str = "country,port") -> dict:
        return self._get("/shodan/host/count", query=query, facets=facets)

    def search(self, query: str, page: int = 1) -> dict:
        return self._get("/shodan/host/search", query=query, page=page)

    def get_open_ports(self, ip: str) -> list:
        try:
            data = self.host_info(ip)
            return sorted(set(data.get("ports", [])))
        except Exception:
            return []

    def get_vulns(self, ip: str) -> list:
        try:
            data = self.host_info(ip)
            return list(data.get("vulns", {}).keys())
        except Exception:
            return []

    def get_services_summary(self, ip: str) -> list:
        try:
            data = self.host_info(ip)
            summary = []
            for banner in data.get("data", [])[:10]:
                summary.append({
                    "port": banner.get("port"),
                    "transport": banner.get("transport"),
                    "product": banner.get("product", ""),
                    "version": banner.get("version", ""),
                    "cpe": banner.get("cpe", []),
                })
            return summary
        except Exception:
            return []

    def api_info(self) -> dict:
        return self._get("/api-info")


def get_shodan_client():
    try:
        cred = PlatformIntegrationCredential.objects.get(
            integration__integration_type="shodan"
        )
        key = cred.token or cred.extra.get("api_key", "")
        if key:
            return ShodanClient(key)
    except Exception:
        pass
    return None
