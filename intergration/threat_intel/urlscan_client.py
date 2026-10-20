"""URLScan.io client — scan and analyse URLs for malicious content."""
import requests
import time
from intergration.models import PlatformIntegrationCredential


class URLScanClient:
    BASE = "https://urlscan.io/api/v1"

    def __init__(self, api_key: str):
        self.session = requests.Session()
        self.session.headers.update({"API-Key": api_key, "Content-Type": "application/json"})

    def submit_scan(self, url: str, visibility: str = "private") -> dict:
        """Submit a URL for scanning. Returns {uuid, result, api, visibility}."""
        r = self.session.post(
            f"{self.BASE}/scan/",
            json={"url": url, "visibility": visibility},
            timeout=15,
        )
        r.raise_for_status()
        return r.json()

    def get_result(self, scan_uuid: str) -> dict:
        r = self.session.get(f"{self.BASE}/result/{scan_uuid}/", timeout=15)
        r.raise_for_status()
        return r.json()

    def scan_and_wait(self, url: str, max_wait: int = 30) -> dict:
        """Submit + poll until result is ready (up to max_wait seconds)."""
        sub = self.submit_scan(url)
        uuid = sub.get("uuid")
        if not uuid:
            return sub
        for _ in range(max_wait // 5):
            time.sleep(5)
            try:
                return self.get_result(uuid)
            except requests.HTTPError as e:
                if e.response.status_code == 404:
                    continue
                raise
        return {"error": "scan timed out", "uuid": uuid}

    def search(self, query: str, size: int = 10) -> dict:
        """Search existing scan results. e.g. query='domain:evil.com'"""
        r = self.session.get(
            f"{self.BASE}/search/",
            params={"q": query, "size": size},
            timeout=15,
        )
        r.raise_for_status()
        return r.json()

    def screenshot_url(self, scan_uuid: str) -> str:
        return f"https://urlscan.io/screenshots/{scan_uuid}.png"

    def get_verdict(self, result: dict) -> dict:
        verdicts = result.get("verdicts", {}).get("overall", {})
        return {
            "score": verdicts.get("score", 0),
            "malicious": verdicts.get("malicious", False),
            "tags": verdicts.get("tags", []),
            "categories": verdicts.get("categories", []),
        }


def get_urlscan_client():
    try:
        cred = PlatformIntegrationCredential.objects.get(
            integration__integration_type="urlscan"
        )
        key = cred.token or cred.extra.get("api_key", "")
        if key:
            return URLScanClient(key)
    except Exception:
        pass
    return None
