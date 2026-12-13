"""VirusTotal API v3 client."""
import requests
from intergration.models import PlatformIntegration, PlatformIntegrationCredential


class VirusTotalClient:
    BASE = "https://www.virustotal.com/api/v3"

    def __init__(self, api_key: str):
        self.session = requests.Session()
        self.session.headers.update({"x-apikey": api_key, "Accept": "application/json"})

    def _get(self, path: str, **kwargs):
        r = self.session.get(f"{self.BASE}{path}", timeout=20, **kwargs)
        r.raise_for_status()
        return r.json()

    def lookup_ip(self, ip: str) -> dict:
        return self._get(f"/ip_addresses/{ip}")

    def lookup_domain(self, domain: str) -> dict:
        return self._get(f"/domains/{domain}")

    def lookup_hash(self, file_hash: str) -> dict:
        return self._get(f"/files/{file_hash}")

    def lookup_url(self, url: str) -> dict:
        import base64
        url_id = base64.urlsafe_b64encode(url.encode()).decode().rstrip("=")
        return self._get(f"/urls/{url_id}")

    def get_summary(self, result: dict) -> dict:
        """Extract malicious/suspicious vote counts from a VT response."""
        stats = result.get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
        return {
            "malicious": stats.get("malicious", 0),
            "suspicious": stats.get("suspicious", 0),
            "harmless": stats.get("harmless", 0),
            "undetected": stats.get("undetected", 0),
            "total": sum(stats.values()),
        }

    def get_threat_names(self, result: dict) -> list:
        results = result.get("data", {}).get("attributes", {}).get("last_analysis_results", {})
        names = set()
        for engine, detail in results.items():
            if detail.get("category") == "malicious" and detail.get("result"):
                names.add(detail["result"])
        return sorted(names)[:10]


def get_virustotal_client():
    try:
        cred = PlatformIntegrationCredential.objects.get(
            integration__integration_type="virustotal"
        )
        key = cred.token or (cred.extra or {}).get("api_key", "")
        if key:
            return VirusTotalClient(key)
    except PlatformIntegrationCredential.DoesNotExist:
        pass
    return None
