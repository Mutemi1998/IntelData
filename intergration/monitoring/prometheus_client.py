"""Prometheus HTTP API client for metrics querying."""
import requests
from intergration.models import PlatformIntegrationCredential


class PrometheusClient:
    def __init__(self, base_url: str, username: str = "", password: str = ""):
        self.base = base_url.rstrip("/")
        self.session = requests.Session()
        if username:
            self.session.auth = (username, password)

    def _get(self, path: str, **params):
        r = self.session.get(f"{self.base}{path}", params=params, timeout=15)
        r.raise_for_status()
        return r.json()

    def query(self, promql: str) -> dict:
        """Instant query."""
        return self._get("/api/v1/query", query=promql)

    def query_range(self, promql: str, start: str, end: str, step: str = "5m") -> dict:
        """Range query for time-series data."""
        return self._get("/api/v1/query_range", query=promql, start=start, end=end, step=step)

    def get_targets(self) -> dict:
        """All scrape targets and their health."""
        return self._get("/api/v1/targets")

    def get_alerts(self) -> list:
        data = self._get("/api/v1/alerts")
        return data.get("data", {}).get("alerts", [])

    def get_rules(self) -> list:
        data = self._get("/api/v1/rules")
        return data.get("data", {}).get("groups", [])

    def get_metric(self, metric: str) -> list:
        """Return all time series for a metric name."""
        result = self.query(metric)
        return result.get("data", {}).get("result", [])

    # Pre-built useful queries
    def cpu_usage(self) -> list:
        return self.get_metric('100 - (avg by(instance)(rate(node_cpu_seconds_total{mode="idle"}[5m])) * 100)')

    def memory_usage(self) -> list:
        return self.get_metric(
            '(1 - (node_memory_MemAvailable_bytes / node_memory_MemTotal_bytes)) * 100'
        )

    def disk_usage(self) -> list:
        return self.get_metric(
            '(1 - node_filesystem_avail_bytes{mountpoint="/"} / node_filesystem_size_bytes{mountpoint="/"}) * 100'
        )

    def http_error_rate(self) -> list:
        return self.get_metric(
            'rate(http_requests_total{status=~"5.."}[5m])'
        )

    def up_instances(self) -> list:
        return self.get_metric("up")

    def get_health_summary(self) -> dict:
        """Scrape targets, firing alerts and per-host CPU/memory/disk, shaped for display."""
        from datetime import datetime, timezone as tz

        targets = self.get_targets()
        active = targets.get("data", {}).get("activeTargets", [])
        now = datetime.now(tz.utc)
        rows = []
        for t in active[:50]:
            labels = t.get("labels", {})
            ago = ""
            try:
                # e.g. 2026-11-02T16:08:13.724693454Z — drop the nanoseconds.
                stamp = t.get("lastScrape", "").split(".")[0].rstrip("Z")
                last = datetime.fromisoformat(stamp).replace(tzinfo=tz.utc)
                secs = int((now - last).total_seconds())
                ago = f"{secs}s ago" if secs < 120 else f"{secs // 60}m ago"
            except Exception:
                pass
            rows.append({
                "job": labels.get("job", t.get("scrapePool", "")),
                "instance": labels.get("instance", ""),
                "health": t.get("health", "unknown"),
                "last_scrape": ago,
                "duration_ms": round((t.get("lastScrapeDuration") or 0) * 1000),
                "interval": t.get("scrapeInterval", ""),
                "error": t.get("lastError", ""),
            })
        up = sum(1 for r in rows if r["health"] == "up")

        try:
            alerts = [{"name": a.get("labels", {}).get("alertname", "alert"),
                       "severity": a.get("labels", {}).get("severity", ""),
                       "instance": a.get("labels", {}).get("instance", ""),
                       "summary": (a.get("annotations", {}) or {}).get("summary", "")}
                      for a in self.get_alerts() if a.get("state") == "firing"]
        except Exception:
            alerts = []

        hosts = {}
        for key, fn in (("cpu", self.cpu_usage), ("mem", self.memory_usage), ("disk", self.disk_usage)):
            try:
                for series in fn():
                    inst = series.get("metric", {}).get("instance", "host")
                    hosts.setdefault(inst, {"instance": inst})[key] = round(float(series["value"][1]), 1)
            except Exception:
                continue

        return {"total": len(rows), "up": up, "down": len(rows) - up, "targets": rows,
                "alerts": alerts, "alert_count": len(alerts), "hosts": list(hosts.values())}


def get_prometheus_client():
    try:
        cred = PlatformIntegrationCredential.objects.filter(
            integration__integration_type="prometheus"
        ).first()
        if not cred:
            # Try by extra field
            cred = PlatformIntegrationCredential.objects.filter(
                extra__icontains="prometheus_url"
            ).first()
        if cred:
            ex = cred.extra or {}
            url = ex.get("prometheus_url", "")
            if url:
                return PrometheusClient(url, cred.username or "", cred.password or "")
    except Exception:
        pass
    return None
