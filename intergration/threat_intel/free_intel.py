"""
Free, no-API-key threat-intel lookups so IOC search works out of the box.

Sources (all keyless, public):
  * Shodan InternetDB  — open ports, CPEs, tags and known CVEs for an IP
  * ip-api.com         — geolocation / ASN / ISP for an IP
  * Google DNS (DoH)   — A/AAAA/MX resolution for a domain
  * rdap.org           — domain registration (registrar, dates, status)

Each returns a normalised dict: {source, malicious, suspicious, reputation,
country, asn, tags, detail, error}.
"""
import requests

_TIMEOUT = 8
_UA = {"User-Agent": "IntelData-SOC/1.0"}


def _get(url, **kw):
    kw.setdefault("timeout", _TIMEOUT)
    kw.setdefault("headers", _UA)
    return requests.get(url, **kw)


def internetdb(ip: str) -> dict:
    try:
        r = _get(f"https://internetdb.shodan.io/{ip}")
        if r.status_code == 404:
            return {"source": "Shodan InternetDB", "detail": "No exposure data for this IP.", "tags": []}
        r.raise_for_status()
        d = r.json()
        vulns = d.get("vulns", []) or []
        ports = d.get("ports", []) or []
        return {
            "source": "Shodan InternetDB",
            "malicious": False,
            "suspicious": bool(vulns),
            "reputation": f"{len(vulns)} known CVE(s), {len(ports)} open port(s)",
            "tags": (d.get("tags") or [])[:8],
            "detail": {
                "ports": ports[:20],
                "cves": vulns[:15],
                "hostnames": d.get("hostnames", [])[:10],
                "cpes": d.get("cpes", [])[:10],
            },
        }
    except Exception as e:
        return {"source": "Shodan InternetDB", "error": str(e)[:160]}


def ipapi(ip: str) -> dict:
    try:
        r = _get(f"http://ip-api.com/json/{ip}?fields=status,country,regionName,city,isp,org,as,query,proxy,hosting")
        d = r.json()
        if d.get("status") != "success":
            return {"source": "ip-api.com", "error": d.get("message", "lookup failed")}
        risky = bool(d.get("proxy") or d.get("hosting"))
        return {
            "source": "ip-api.com",
            "malicious": False,
            "suspicious": risky,
            "country": d.get("country", ""),
            "asn": d.get("as", ""),
            "reputation": f"{d.get('isp','')} · {d.get('city','')}, {d.get('regionName','')}".strip(" ·"),
            "tags": [t for t, on in (("proxy/vpn", d.get("proxy")), ("hosting/datacenter", d.get("hosting"))) if on],
            "detail": {"org": d.get("org", "")},
        }
    except Exception as e:
        return {"source": "ip-api.com", "error": str(e)[:160]}


def dns_doh(name: str) -> dict:
    try:
        recs = {}
        for rtype in ("A", "AAAA", "MX", "NS", "TXT"):
            r = _get(f"https://dns.google/resolve?name={name}&type={rtype}")
            ans = r.json().get("Answer", []) or []
            vals = [a.get("data", "") for a in ans if a.get("data")]
            if vals:
                recs[rtype] = vals[:8]
        if not recs:
            return {"source": "DNS (Google DoH)", "detail": "No DNS records resolved.", "reputation": "Unresolvable"}
        return {
            "source": "DNS (Google DoH)",
            "reputation": f"{sum(len(v) for v in recs.values())} record(s)",
            "detail": recs,
        }
    except Exception as e:
        return {"source": "DNS (Google DoH)", "error": str(e)[:160]}


def rdap_domain(domain: str) -> dict:
    try:
        r = _get(f"https://rdap.org/domain/{domain}")
        if r.status_code >= 400:
            return {"source": "RDAP (registration)", "detail": "No RDAP record (domain may be unregistered)."}
        d = r.json()
        registrar = ""
        for ent in d.get("entities", []):
            if "registrar" in (ent.get("roles") or []):
                for v in ent.get("vcardArray", [[], []])[1]:
                    if v and v[0] == "fn":
                        registrar = v[3]
        events = {e.get("eventAction"): e.get("eventDate") for e in d.get("events", [])}
        return {
            "source": "RDAP (registration)",
            "reputation": registrar or "registered",
            "tags": d.get("status", [])[:6],
            "detail": {
                "registrar": registrar,
                "registered": events.get("registration", ""),
                "expires": events.get("expiration", ""),
                "last_changed": events.get("last changed", ""),
            },
        }
    except Exception as e:
        return {"source": "RDAP (registration)", "error": str(e)[:160]}


def lookup(query: str, query_type: str) -> dict:
    """Return {label: normalised_result} from free sources for the query."""
    out = {}
    q = query.strip()
    if not q:
        return out
    if query_type == "ip":
        out["Shodan InternetDB"] = internetdb(q)
        out["IP Geolocation"] = ipapi(q)
    elif query_type in ("domain", "url"):
        host = q.replace("https://", "").replace("http://", "").split("/")[0]
        out["DNS"] = dns_doh(host)
        out["Registration (RDAP)"] = rdap_domain(host)
    return out
