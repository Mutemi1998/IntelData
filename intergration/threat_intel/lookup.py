"""
Single-indicator investigation: local feeds, your own data, free public
sources, CVE intelligence and any premium APIs that are configured.
"""
import logging
from datetime import timedelta
from urllib.parse import quote

import requests
from django.utils import timezone

from . import feeds, free_intel

log = logging.getLogger(__name__)
_UA = {"User-Agent": "IntelData-SOC/1.0"}


def pivot_links(t, v):
    """Links to look the indicator up on well-known public sites (no keys needed)."""
    q = quote(v, safe="")
    links = []
    if t in ("ip", "domain", "url", "hash"):
        vt_path = {"ip": "ip-address", "domain": "domain", "url": "search", "hash": "file"}[t]
        links.append(("VirusTotal", f"https://www.virustotal.com/gui/{vt_path}/{q}"))
    if t == "ip":
        links += [("AbuseIPDB", f"https://www.abuseipdb.com/check/{q}"),
                  ("Shodan", f"https://www.shodan.io/host/{q}"),
                  ("GreyNoise", f"https://viz.greynoise.io/ip/{q}"),
                  ("AlienVault OTX", f"https://otx.alienvault.com/indicator/ip/{q}")]
    if t in ("domain", "url"):
        host = feeds.host_of(v) if t == "url" else v
        links += [("urlscan.io", f"https://urlscan.io/search/#{quote(host)}"),
                  ("AlienVault OTX", f"https://otx.alienvault.com/indicator/domain/{quote(host)}"),
                  ("crt.sh certificates", f"https://crt.sh/?q={quote(host)}")]
    if t == "hash":
        links += [("MalwareBazaar", f"https://bazaar.abuse.ch/browse.php?search=sha256%3A{q}"),
                  ("AlienVault OTX", f"https://otx.alienvault.com/indicator/file/{q}")]
    if t == "cve":
        links += [("NVD", f"https://nvd.nist.gov/vuln/detail/{q}"),
                  ("CISA KEV", f"https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search_api_fulltext={q}"),
                  ("MITRE", f"https://www.cve.org/CVERecord?id={q}")]
    if t == "email":
        links.append(("Have I Been Pwned", "https://haveibeenpwned.com/"))
    return links


def cve_intel(cve):
    """NVD details + FIRST EPSS exploit probability."""
    out = {}
    try:
        r = requests.get("https://services.nvd.nist.gov/rest/json/cves/2.0", params={"cveId": cve},
                         headers=_UA, timeout=12)
        vulns = r.json().get("vulnerabilities") or []
        if vulns:
            c = vulns[0]["cve"]
            desc = next((d["value"] for d in c.get("descriptions", []) if d.get("lang") == "en"), "")
            metrics = c.get("metrics", {})
            cvss = None
            for k in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
                if metrics.get(k):
                    d = metrics[k][0]["cvssData"]
                    cvss = {"version": d.get("version"), "score": d.get("baseScore"),
                            "severity": d.get("baseSeverity") or metrics[k][0].get("baseSeverity"),
                            "vector": d.get("vectorString")}
                    break
            out["nvd"] = {"description": desc, "published": c.get("published", "")[:10],
                          "modified": c.get("lastModified", "")[:10], "cvss": cvss,
                          "cwes": [d["value"] for w in c.get("weaknesses", []) for d in w.get("description", [])][:5],
                          "references": [x["url"] for x in c.get("references", [])][:8]}
    except Exception as exc:
        out["nvd_error"] = str(exc)[:160]
    try:
        r = requests.get("https://api.first.org/data/v1/epss", params={"cve": cve}, headers=_UA, timeout=10)
        data = r.json().get("data") or []
        if data:
            out["epss"] = {"score": round(float(data[0]["epss"]) * 100, 2),
                           "percentile": round(float(data[0]["percentile"]) * 100, 1),
                           "date": data[0].get("date")}
    except Exception as exc:
        out["epss_error"] = str(exc)[:160]
    return out


def _sightings(tenant, t, v):
    """Where this indicator appears in the tenant's own data."""
    from django.db.models import Q
    from soc.models import SIEMAlert, Incident, VulnScan, BrandDomain, IOCWatchlist

    out = []
    since = timezone.now() - timedelta(days=90)
    if t == "ip":
        n = SIEMAlert.objects.filter(tenant=tenant, source_ip=v, created_at__gte=since).count()
        if n:
            out.append({"label": f"Source IP of {n} SIEM alert(s) in the last 90 days", "url": "alerts"})
    if t in ("ip", "domain", "url"):
        needle = feeds.host_of(v) if t == "url" else v
        for inc in Incident.objects.filter(tenant=tenant).filter(
                Q(source_ip=v) if t == "ip" else Q(affected_host__icontains=needle))[:10]:
            out.append({"label": f"Incident #{inc.pk}: {inc.title}", "incident": inc.pk})
        n = VulnScan.objects.filter(tenant=tenant, target__icontains=needle).count()
        if n:
            out.append({"label": f"Target of {n} scan/tool run(s)", "url": "vuln_scan"})
        if t != "ip" and BrandDomain.objects.filter(tenant=tenant, domain=needle).exists():
            out.append({"label": "Detected as a look-alike of your brand", "url": "brand_protection"})
    for w in IOCWatchlist.objects.filter(tenant=tenant, value__iexact=v):
        out.append({"label": f"On your watchlist ({w.severity}){' — ' + w.description if w.description else ''}",
                    "watch": True})
    return out


def _client(getter):
    """A configured client, or None. Some getters raise when the integration isn't set up."""
    try:
        return getter()
    except Exception:
        return None


def premium(t, v):
    """Configured paid APIs. Returns {source: normalised result} and raw details."""
    norm, raw = {}, {}

    def attempt(name, fn):
        try:
            res = fn()
            if res is not None:
                raw[name] = res
        except Exception as exc:
            raw[name + "_error"] = str(exc)[:200]

    if t == "ip":
        from .abuseipdb_client import get_abuseipdb_client
        from .greynoise_client import get_greynoise_client
        from .shodan_client import get_shodan_client
        c = _client(get_abuseipdb_client)
        if c:
            attempt("abuseipdb", lambda: c.check_ip(v))
        g = _client(get_greynoise_client)
        if g:
            attempt("greynoise", lambda: g.ip_lookup(v))
        s = _client(get_shodan_client)
        if s:
            attempt("shodan", lambda: s.get_services_summary(v))
    if t in ("ip", "domain", "url", "hash"):
        from .virustotal_client import get_virustotal_client
        vt = _client(get_virustotal_client)
        if vt:
            fn = {"ip": vt.lookup_ip, "domain": vt.lookup_domain, "url": vt.lookup_url, "hash": vt.lookup_hash}[t]
            attempt("virustotal", lambda: {"summary": vt.get_summary(fn(v))})
        from .otx_client import get_otx_client
        otx = _client(get_otx_client)
        if otx:
            fn = {"ip": otx.lookup_ip, "domain": otx.lookup_domain, "url": otx.lookup_url, "hash": otx.lookup_hash}[t]
            attempt("otx", lambda: fn(v))
    if t in ("ip", "domain", "hash"):
        from .misp_client import get_misp_client
        mc = _client(get_misp_client)
        if mc:
            fn = {"ip": mc.search_by_ip, "domain": mc.search_by_domain, "hash": mc.search_by_hash}[t]
            attempt("misp", lambda: fn(v))
    from .opencti_client import get_opencti_client
    oc = _client(get_opencti_client)
    if oc:
        attempt("opencti", lambda: oc.search_indicator(v))

    ab = raw.get("abuseipdb") or {}
    if isinstance(ab, dict) and "error" not in ab:
        d = ab.get("data", ab)
        if d.get("abuseConfidenceScore") is not None:
            sc = d["abuseConfidenceScore"]
            norm["AbuseIPDB"] = {"malicious": sc >= 50, "suspicious": 0 < sc < 50,
                                 "reputation": f"Abuse confidence {sc}% · {d.get('totalReports', 0)} reports",
                                 "country": d.get("countryCode", "")}
    vt = (raw.get("virustotal") or {}).get("summary") or {}
    if vt:
        mal = vt.get("malicious", 0)
        norm["VirusTotal"] = {"malicious": mal > 0, "suspicious": vt.get("suspicious", 0) > 0,
                              "reputation": f"{mal} engine(s) flagged malicious, {vt.get('suspicious', 0)} suspicious"}
    gn = raw.get("greynoise") or {}
    if isinstance(gn, dict) and gn.get("classification"):
        norm["GreyNoise"] = {"malicious": gn["classification"] == "malicious",
                             "suspicious": gn["classification"] == "unknown",
                             "reputation": f"{gn['classification'].title()} {gn.get('name') or ''}".strip()}
    errors = {k[:-6]: v for k, v in raw.items() if k.endswith("_error")}
    return norm, errors


def investigate(tenant, raw_value, forced_type=""):
    t, v = feeds.classify(raw_value)
    if forced_type and forced_type != "auto":
        t = forced_type
    result = {"query": raw_value.strip(), "value": v, "type": t, "links": pivot_links(t, v)}
    if not t:
        result["error"] = "Couldn't tell what this is. Enter an IP, domain, URL, file hash, CVE ID or email."
        return result

    entries = feeds.match_many([v]).get(v, [])
    result["feed_hits"] = [{"feed": feeds.feed_name(e.feed), "threat": e.threat, "type": e.ioc_type,
                            "value": e.value, "confidence": e.confidence, "severity": e.severity,
                            "first_seen": e.first_seen, "context": e.context} for e in entries]
    result["sightings"] = _sightings(tenant, t, v)

    free = {}
    try:
        if t in ("ip", "domain", "url"):
            free = free_intel.lookup(v, t)
        elif t == "email":
            free = free_intel.lookup(v.split("@")[-1], "domain")
    except Exception as exc:
        free = {"Free sources": {"error": str(exc)[:160]}}
    result["free"] = free

    if t == "cve":
        kev = next((e for e in entries if e.feed == "cisa_kev"), None)
        result["kev"] = kev.context if kev else None
        result["cve"] = cve_intel(v)

    prem, prem_errors = premium(t, v)
    result["premium"], result["premium_errors"] = prem, prem_errors

    any_mal = any(x.get("malicious") for x in prem.values())
    # Free sources add context (hosting, open ports) but don't make something suspicious on their own.
    any_sus = any(x.get("suspicious") for x in prem.values())
    verdict, score, reasons = feeds.verdict(entries, any_mal, any_sus)
    reasons += [f"{k}: {x.get('reputation')}" for k, x in prem.items() if x.get("malicious") or x.get("suspicious")]
    if t == "cve":
        cvss = ((result["cve"].get("nvd") or {}).get("cvss") or {}).get("score")
        epss = (result["cve"].get("epss") or {}).get("score")
        if result["kev"]:
            verdict, score = "malicious", 100
            reasons = ["Actively exploited in the wild (CISA KEV)"] + \
                      (["Used in ransomware campaigns"] if result["kev"].get("ransomware") else [])
        elif cvss is not None:
            score = int(cvss * 10)
            verdict = "suspicious" if cvss >= 7 or (epss or 0) >= 10 else "clean"
            reasons = [f"CVSS {cvss}"] + ([f"EPSS {epss}% chance of exploitation in 30 days"] if epss is not None else [])
    if result["sightings"] and verdict != "clean":
        reasons.append("Seen in your environment")
    result.update(verdict=verdict, score=score, reasons=reasons)
    return result


def bulk(tenant, text, limit=200):
    """Fast check of many indicators against local feeds and your watchlist (no external calls)."""
    from soc.models import IOCWatchlist

    items, seen = [], set()
    for line in text.replace(",", "\n").replace(";", "\n").splitlines():
        raw = line.strip()
        if raw and raw not in seen:
            seen.add(raw)
            items.append(raw)
    items = items[:limit]
    hits = feeds.match_many(items)
    watch = {w.lower() for w in IOCWatchlist.objects.filter(tenant=tenant).values_list("value", flat=True)}
    rows = []
    for raw in items:
        t, v = feeds.classify(raw)
        entries = hits.get(raw, [])
        verdict, score, reasons = feeds.verdict(entries)
        rows.append({"value": raw, "type": t or "unknown", "verdict": verdict if t else "invalid",
                     "score": score, "reasons": reasons[:3], "watched": v.lower() in watch})
    order = {"malicious": 0, "suspicious": 1, "clean": 2, "invalid": 3}
    rows.sort(key=lambda r: (order.get(r["verdict"], 9), -r["score"]))
    return rows
