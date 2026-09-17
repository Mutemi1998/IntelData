"""
MISP (Malware Information Sharing Platform) client.
Open-source threat intelligence platform — https://www.misp-project.org/
"""
import requests
import urllib3

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)


class MISPClient:
    def __init__(self, base_url: str, api_key: str, verify_ssl: bool = False):
        self.base_url = base_url.rstrip("/")
        self.verify_ssl = verify_ssl
        self.headers = {
            "Authorization": api_key,
            "Accept": "application/json",
            "Content-Type": "application/json",
        }

    def _get(self, path, params=None):
        try:
            r = requests.get(
                f"{self.base_url}{path}",
                headers=self.headers,
                params=params,
                verify=self.verify_ssl,
                timeout=10,
            )
            r.raise_for_status()
            return r.json()
        except Exception as e:
            return {"error": str(e)}

    def _post(self, path, data=None):
        try:
            r = requests.post(
                f"{self.base_url}{path}",
                headers=self.headers,
                json=data,
                verify=self.verify_ssl,
                timeout=15,
            )
            r.raise_for_status()
            return r.json()
        except Exception as e:
            return {"error": str(e)}

    def get_server_info(self):
        return self._get("/servers/getPyMISPVersion.json")

    def search_ioc(self, value: str, type_attribute: str = None):
        """Search for an IOC value across all MISP events."""
        payload = {"returnFormat": "json", "value": value, "limit": 20}
        if type_attribute:
            payload["type"] = type_attribute
        return self._post("/attributes/restSearch", data=payload)

    def search_by_ip(self, ip: str):
        return self.search_ioc(ip, "ip-dst")

    def search_by_domain(self, domain: str):
        return self.search_ioc(domain, "domain")

    def search_by_hash(self, hash_value: str):
        return self.search_ioc(hash_value)

    def get_recent_events(self, limit: int = 10):
        payload = {"returnFormat": "json", "limit": limit, "page": 1}
        return self._post("/events/restSearch", data=payload)

    def get_event(self, event_id: int):
        return self._get(f"/events/view/{event_id}")

    def get_threat_actors(self):
        payload = {
            "returnFormat": "json",
            "tags": ["misp-galaxy:threat-actor"],
            "limit": 20,
        }
        return self._post("/events/restSearch", data=payload)


def get_misp_client():
    from intergration.models import PlatformIntegration

    integration = PlatformIntegration.objects.get(
        integration_type="misp", enabled=True
    )
    cred = integration.credential
    return MISPClient(
        base_url=integration.base_url,
        api_key=cred.token,
        verify_ssl=integration.verify_ssl,
    )
