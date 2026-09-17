"""
AlienVault OTX (Open Threat Exchange) client.
Free open threat intelligence — https://otx.alienvault.com/
"""
import requests


OTX_BASE = "https://otx.alienvault.com/api/v1"


class OTXClient:
    def __init__(self, api_key: str):
        self.headers = {"X-OTX-API-KEY": api_key}

    def _get(self, path, params=None):
        try:
            r = requests.get(
                f"{OTX_BASE}{path}",
                headers=self.headers,
                params=params,
                timeout=10,
            )
            r.raise_for_status()
            return r.json()
        except Exception as e:
            return {"error": str(e)}

    def lookup_ip(self, ip: str):
        return {
            "general": self._get(f"/indicators/IPv4/{ip}/general"),
            "reputation": self._get(f"/indicators/IPv4/{ip}/reputation"),
            "geo": self._get(f"/indicators/IPv4/{ip}/geo"),
        }

    def lookup_domain(self, domain: str):
        return {
            "general": self._get(f"/indicators/domain/{domain}/general"),
            "whois": self._get(f"/indicators/domain/{domain}/whois"),
        }

    def lookup_url(self, url: str):
        import urllib.parse
        encoded = urllib.parse.quote(url, safe="")
        return self._get(f"/indicators/url/{encoded}/general")

    def lookup_hash(self, file_hash: str):
        return self._get(f"/indicators/file/{file_hash}/general")

    def get_subscribed_pulses(self, limit: int = 10):
        return self._get("/pulses/subscribed", params={"limit": limit})

    def search_pulses(self, query: str, limit: int = 10):
        return self._get("/search/pulses", params={"q": query, "limit": limit})


def get_otx_client():
    """Get OTX client using stored platform credentials."""
    try:
        from intergration.models import PlatformIntegration, PlatformIntegrationCredential
        # OTX is stored as a sub-type; we look for it in the extra field of
        # any integration credential, or as a dedicated record.
        # For now check for a credential with otx_key in extra.
        cred = PlatformIntegrationCredential.objects.filter(
            extra__has_key="otx_api_key"
        ).first()
        if cred:
            return OTXClient(api_key=cred.extra["otx_api_key"])
    except Exception:
        pass
    return None
