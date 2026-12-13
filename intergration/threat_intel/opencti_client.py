"""
OpenCTI GraphQL API client (OpenCTI 6.x / 7.x).

The platform's own OpenCTI runs in Docker next to it (see deploy/opencti/README.md);
it is connected from Settings → Integrations → OpenCTI (URL + API token).
"""
import logging

import requests

logger = logging.getLogger(__name__)


class OpenCTIError(Exception):
    pass


def _fg(key, values, operator="eq"):
    """An OpenCTI FilterGroup with one filter."""
    return {"mode": "and", "filterGroups": [],
            "filters": [{"key": key, "values": list(values), "operator": operator, "mode": "or"}]}


COUNT_QUERY = """
query Counts {
  reports(first: 1) { pageInfo { globalCount } }
  indicators(first: 1) { pageInfo { globalCount } }
  intrusionSets(first: 1) { pageInfo { globalCount } }
  threatActors(first: 1) { pageInfo { globalCount } }
  malwares(first: 1) { pageInfo { globalCount } }
  vulnerabilities(first: 1) { pageInfo { globalCount } }
  attackPatterns(first: 1) { pageInfo { globalCount } }
}
"""

SEARCH_QUERY = """
query Search($search: String!, $first: Int!) {
  stixCoreObjects(search: $search, first: $first, orderBy: _score, orderMode: desc) {
    edges { node {
      id entity_type created_at
      representative { main secondary }
      objectLabel { value color }
      ... on StixDomainObject { confidence }
      ... on Indicator { pattern x_opencti_score valid_until }
      ... on StixCyberObservable { x_opencti_score }
    } }
  }
}
"""

REPORTS_QUERY = """
query Reports($first: Int!) {
  reports(first: $first, orderBy: published, orderMode: desc) {
    edges { node {
      id name description published confidence report_types
      createdBy { name }
      objectMarking { definition }
      objectLabel { value color }
    } }
  }
}
"""

INTRUSION_SETS_QUERY = """
query IntrusionSets($first: Int!) {
  intrusionSets(first: $first, orderBy: modified, orderMode: desc) {
    edges { node { id name description aliases modified objectLabel { value } } }
  }
}
"""

VULNS_BY_NAME_QUERY = """
query VulnsByName($filters: FilterGroup, $first: Int!) {
  vulnerabilities(filters: $filters, first: $first) {
    edges { node {
      id name description
      x_opencti_cvss_base_score x_opencti_cvss_base_severity
      x_opencti_cisa_kev x_opencti_epss_score
    } }
  }
}
"""

INDICATOR_QUERY = """
query SearchIndicators($filters: FilterGroup) {
  indicators(filters: $filters, first: 20) {
    edges { node {
      id name description valid_from valid_until pattern pattern_type confidence x_opencti_score
      objectLabel { value color }
      createdBy { name }
    } }
  }
}
"""


class OpenCTIClient:
    def __init__(self, url: str, token: str, verify_ssl: bool = True, timeout: int = 20):
        self.base_url = url.rstrip("/")
        self.url = self.base_url + "/graphql"
        self.timeout = timeout
        self.session = requests.Session()
        self.session.verify = verify_ssl
        self.session.headers.update({"Authorization": f"Bearer {token}", "Content-Type": "application/json"})

    def _query(self, query: str, variables: dict = None) -> dict:
        payload = {"query": query, "variables": variables or {}}
        try:
            r = self.session.post(self.url, json=payload, timeout=self.timeout)
        except requests.RequestException as exc:
            raise OpenCTIError(f"Cannot reach OpenCTI at {self.base_url}: {exc}") from exc
        if r.status_code in (401, 403):
            raise OpenCTIError("OpenCTI rejected the API token.")
        if r.status_code >= 400:
            raise OpenCTIError(f"OpenCTI error {r.status_code}: {r.text[:200]}")
        data = r.json()
        if data.get("errors"):
            msg = "; ".join(str(e.get("message", e)) for e in data["errors"][:3])
            if not data.get("data"):
                raise OpenCTIError(f"OpenCTI query failed: {msg}")
            logger.warning("OpenCTI partial errors: %s", msg)
        return data.get("data") or {}

    # ── Read helpers ──────────────────────────────────────────────────────
    def ping(self) -> str:
        return (self._query("query { about { version } }").get("about") or {}).get("version", "")

    def counts(self) -> dict:
        d = self._query(COUNT_QUERY)
        return {k: ((v or {}).get("pageInfo") or {}).get("globalCount", 0) for k, v in d.items()}

    def search(self, text: str, first: int = 25) -> list:
        d = self._query(SEARCH_QUERY, {"search": text, "first": first})
        return [e["node"] for e in (d.get("stixCoreObjects") or {}).get("edges", [])]

    def recent_reports(self, limit: int = 10) -> list:
        d = self._query(REPORTS_QUERY, {"first": limit})
        return [e["node"] for e in (d.get("reports") or {}).get("edges", [])]

    def intrusion_sets(self, limit: int = 12) -> list:
        d = self._query(INTRUSION_SETS_QUERY, {"first": limit})
        return [e["node"] for e in (d.get("intrusionSets") or {}).get("edges", [])]

    def vulnerabilities_by_cve(self, cves) -> list:
        cves = sorted({c.upper() for c in cves if c})[:500]
        if not cves:
            return []
        d = self._query(VULNS_BY_NAME_QUERY, {"filters": _fg("name", cves), "first": len(cves)})
        return [e["node"] for e in (d.get("vulnerabilities") or {}).get("edges", [])]

    def search_indicator(self, value: str) -> list:
        d = self._query(INDICATOR_QUERY, {"filters": _fg("value", [value])})
        return [e["node"] for e in (d.get("indicators") or {}).get("edges", [])]


def get_opencti_client():
    """Connected client, or None when OpenCTI isn't configured / enabled."""
    from intergration.models import PlatformIntegration
    pi = (PlatformIntegration.objects.filter(integration_type="opencti", enabled=True)
          .select_related("credential").first())
    cred = getattr(pi, "credential", None) if pi else None
    if not pi or not cred or not cred.token or not pi.base_url:
        return None
    url = pi.base_url.rstrip("/")
    if pi.port and url.count(":") < 2 and pi.port not in (80, 443, 55000):
        url = f"{url}:{pi.port}"
    return OpenCTIClient(url, cred.token, verify_ssl=pi.verify_ssl)
