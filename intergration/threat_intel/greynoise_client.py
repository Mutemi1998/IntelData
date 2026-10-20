"""GreyNoise API client — separates internet noise from targeted attacks."""
import requests
from intergration.models import PlatformIntegrationCredential


class GreyNoiseClient:
    BASE = "https://api.greynoise.io/v3"

    def __init__(self, api_key: str):
        self.session = requests.Session()
        self.session.headers.update({"key": api_key, "Accept": "application/json"})

    def _get(self, path: str, **params):
        r = self.session.get(f"{self.BASE}{path}", params=params, timeout=15)
        r.raise_for_status()
        return r.json()

    def ip_lookup(self, ip: str) -> dict:
        """Context for a single IP — noise/riot/malicious classification."""
        return self._get(f"/community/{ip}")

    def ip_context(self, ip: str) -> dict:
        """Full context (Enterprise): actor, tags, CVEs being scanned."""
        return self._get(f"/noise/context/{ip}")

    def quick_check(self, ip: str) -> dict:
        return self._get(f"/noise/quick/{ip}")

    def multi_quick_check(self, ips: list) -> list:
        r = self.session.post(
            f"{self.BASE}/noise/multi/quick",
            json={"ips": ips},
            timeout=15,
        )
        r.raise_for_status()
        return r.json()

    def gnql_query(self, query: str, size: int = 10) -> dict:
        """GNQL search — e.g. 'tags:CVE-2021-44228 last_seen:1d'"""
        return self._get("/experimental/gnql", query=query, size=size)

    def classify(self, ip_result: dict) -> str:
        """Return human-readable classification from community lookup."""
        if ip_result.get("riot"):
            return "benign (RIOT)"
        code = ip_result.get("code", "")
        mapping = {
            "0x05": "malicious",
            "0x06": "malicious",
            "0x07": "malicious",
            "0x08": "unknown",
            "0x09": "noise",
            "0x10": "noise",
        }
        return mapping.get(code, ip_result.get("message", "unknown"))


def get_greynoise_client():
    try:
        cred = PlatformIntegrationCredential.objects.get(
            integration__integration_type="greynoise"
        )
        key = cred.token or cred.extra.get("api_key", "")
        if key:
            return GreyNoiseClient(key)
    except Exception:
        pass
    return None
