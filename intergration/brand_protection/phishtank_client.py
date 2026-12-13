"""PhishTank client — check URLs against community phishing database."""
import requests
import urllib.parse
from intergration.models import PlatformIntegrationCredential


class PhishTankClient:
    CHECK_URL = "https://checkurl.phishtank.com/checkurl/"

    def __init__(self, app_key: str = ""):
        self.app_key = app_key
        self.session = requests.Session()
        self.session.headers.update({"User-Agent": "IntelData-SOC/1.0"})

    def check_url(self, url: str) -> dict:
        """
        Check if a URL is in the PhishTank database.
        Returns dict with: in_database, valid, verified, phish_detail_url
        """
        data = {
            "url": urllib.parse.quote(url, safe=""),
            "format": "json",
        }
        if self.app_key:
            data["app_key"] = self.app_key
        r = self.session.post(self.CHECK_URL, data=data, timeout=15)
        r.raise_for_status()
        result = r.json()
        meta = result.get("results", {})
        return {
            "url": url,
            "in_database": meta.get("in_database", False),
            "valid": meta.get("valid", False),
            "verified": meta.get("verified", False),
            "verified_at": meta.get("verified_at", ""),
            "phish_id": meta.get("phish_id", ""),
            "phish_detail_url": meta.get("phish_detail_url", ""),
            "phish_score": 1.0 if meta.get("valid") else 0.0,
        }

    def is_phishing(self, url: str) -> bool:
        try:
            return self.check_url(url).get("valid", False)
        except Exception:
            return False

    def check_domain(self, domain: str) -> dict:
        """Check the root URL of a domain."""
        return self.check_url(f"http://{domain}")


def get_phishtank_client():
    try:
        cred = PlatformIntegrationCredential.objects.filter(
            extra__icontains="phishtank"
        ).first()
        key = ""
        if cred:
            key = (cred.extra or {}).get("phishtank_app_key", "")
        return PhishTankClient(app_key=key)
    except Exception:
        return PhishTankClient()
