"""OpenCTI GraphQL API client — open-source cyber threat intelligence platform."""
import requests
from intergration.models import PlatformIntegrationCredential


INDICATOR_QUERY = """
query SearchIndicators($value: String!) {
  indicators(filters: {key: "value", values: [$value]}) {
    edges {
      node {
        id name description valid_from valid_until
        pattern pattern_type
        confidence
        objectLabel { edges { node { value color } } }
        createdBy { ... on Organization { name } }
        externalReferences { edges { node { source_name url } } }
      }
    }
  }
}
"""

RECENT_REPORTS_QUERY = """
query RecentReports($first: Int!) {
  reports(first: $first, orderBy: published, orderMode: desc) {
    edges {
      node {
        id name description published confidence
        objectLabel { edges { node { value } } }
        createdBy { ... on Organization { name } }
      }
    }
  }
}
"""


class OpenCTIClient:
    def __init__(self, url: str, token: str):
        self.url = url.rstrip("/") + "/graphql"
        self.session = requests.Session()
        self.session.headers.update({"Authorization": f"Bearer {token}", "Content-Type": "application/json"})

    def _query(self, query: str, variables: dict = None) -> dict:
        payload = {"query": query}
        if variables:
            payload["variables"] = variables
        r = self.session.post(self.url, json=payload, timeout=20)
        r.raise_for_status()
        data = r.json()
        if "errors" in data:
            raise ValueError(data["errors"])
        return data.get("data", {})

    def search_indicator(self, value: str) -> list:
        data = self._query(INDICATOR_QUERY, {"value": value})
        edges = data.get("indicators", {}).get("edges", [])
        return [e["node"] for e in edges]

    def recent_reports(self, limit: int = 10) -> list:
        data = self._query(RECENT_REPORTS_QUERY, {"first": limit})
        edges = data.get("reports", {}).get("edges", [])
        return [e["node"] for e in edges]

    def get_threat_actors(self, limit: int = 20) -> list:
        q = """
        query { threatActors(first: %d, orderBy: created, orderMode: desc) {
          edges { node { id name description confidence
            objectLabel { edges { node { value } } } } }
        }}
        """ % limit
        data = self._query(q)
        return [e["node"] for e in data.get("threatActors", {}).get("edges", [])]


def get_opencti_client():
    try:
        cred = PlatformIntegrationCredential.objects.get(
            integration__integration_type="opencti"
        )
        url = cred.integration.base_url or ""
        token = cred.token or ""
        if url and token:
            return OpenCTIClient(url, token)
    except Exception:
        pass
    return None
