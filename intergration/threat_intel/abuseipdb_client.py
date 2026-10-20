"""
AbuseIPDB client.
Free IP reputation checking — https://www.abuseipdb.com/
"""
import requests


ABUSEIPDB_BASE = "https://api.abuseipdb.com/api/v2"


class AbuseIPDBClient:
    def __init__(self, api_key: str):
        self.headers = {"Key": api_key, "Accept": "application/json"}

    def _get(self, path, params=None):
        try:
            r = requests.get(
                f"{ABUSEIPDB_BASE}{path}",
                headers=self.headers,
                params=params,
                timeout=10,
            )
            r.raise_for_status()
            return r.json()
        except Exception as e:
            return {"error": str(e)}

    def check_ip(self, ip: str, max_age_days: int = 90):
        return self._get("/check", params={"ipAddress": ip, "maxAgeInDays": max_age_days})

    def check_block(self, network: str, max_age_days: int = 30):
        return self._get("/check-block", params={"network": network, "maxAgeInDays": max_age_days})

    def get_blacklist(self, confidence_minimum: int = 90, limit: int = 100):
        return self._get("/blacklist", params={
            "confidenceMinimum": confidence_minimum,
            "limit": limit,
        })

    def report_ip(self, ip: str, categories: list, comment: str = ""):
        try:
            r = requests.post(
                f"{ABUSEIPDB_BASE}/report",
                headers=self.headers,
                data={
                    "ip": ip,
                    "categories": ",".join(str(c) for c in categories),
                    "comment": comment,
                },
                timeout=10,
            )
            r.raise_for_status()
            return r.json()
        except Exception as e:
            return {"error": str(e)}


def get_abuseipdb_client():
    try:
        from intergration.models import PlatformIntegrationCredential
        cred = PlatformIntegrationCredential.objects.get(
            integration__integration_type="abuseipdb"
        )
        api_key = cred.token or cred.extra.get("api_key", "")
        if api_key:
            return AbuseIPDBClient(api_key=api_key)
    except Exception:
        pass
    return None
