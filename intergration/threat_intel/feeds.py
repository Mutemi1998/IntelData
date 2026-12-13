"""
Public threat feeds: download, store and match indicators.

Keyless feeds work out of the box. ThreatFox, URLhaus and MalwareBazaar need a
free abuse.ch Auth-Key (https://auth.abuse.ch/) in ABUSECH_AUTH_KEY.

Entries live in soc.ThreatFeedEntry (shared, public intel); each feed's health
is in soc.ThreatFeedStatus so the UI can show sync progress live.
"""
import hashlib
import ipaddress
import json
import logging
import re
import threading
import time
from datetime import timedelta
from urllib.parse import urlsplit

import requests
from django.conf import settings
from django.db import close_old_connections
from django.utils import timezone

log = logging.getLogger(__name__)
_UA = {"User-Agent": "IntelData-SOC/1.0 (+threat-intel)"}
_TIMEOUT = 45
RETENTION_DAYS = 30          # incremental feeds keep entries this long
STALE_AFTER = timedelta(minutes=60)


# ── Indicator helpers ─────────────────────────────────────────────────────────

_CVE = re.compile(r"^CVE-\d{4}-\d{4,}$", re.I)
_HEX = re.compile(r"^[0-9a-f]+$", re.I)
_DOMAIN = re.compile(r"^(?=.{1,253}$)([a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{1,62}$", re.I)
_EMAIL = re.compile(r"^[^@\s]+@[^@\s]+\.[a-z]{2,}$", re.I)


def host_of(url):
    try:
        return (urlsplit(url if "://" in url else "http://" + url).hostname or "").lower()
    except ValueError:
        return ""


def classify(raw):
    """(ioc_type, normalised value) for anything a user might paste. Type '' if unknown."""
    v = (raw or "").strip().strip("'\"<>[]()").replace("[.]", ".").replace("hxxp", "http")
    if not v:
        return "", ""
    try:
        return "ip", str(ipaddress.ip_address(v))
    except ValueError:
        pass
    try:
        if "/" in v and not v.lower().startswith("http"):
            return "cidr", str(ipaddress.ip_network(v, strict=False))
    except ValueError:
        pass
    if _CVE.match(v):
        return "cve", v.upper()
    if _HEX.match(v) and len(v) in (32, 40, 64, 128):
        return "hash", v.lower()
    if "://" in v:
        return "url", v
    if _EMAIL.match(v):
        return "email", v.lower()
    if _DOMAIN.match(v.rstrip(".")):
        return "domain", v.rstrip(".").lower()
    return "", v


def _ip_or_none(v):
    try:
        return str(ipaddress.ip_address(v.strip()))
    except ValueError:
        return None


# ── Feed definitions ──────────────────────────────────────────────────────────

def _get(url, **kw):
    r = requests.get(url, headers=_UA, timeout=_TIMEOUT, **kw)
    r.raise_for_status()
    return r


def _lines(url):
    for line in _get(url).text.splitlines():
        line = line.strip()
        if line and not line.startswith(("#", ";", "//")):
            yield line


def _abusech_key():
    return getattr(settings, "ABUSECH_AUTH_KEY", "")


def fetch_feodo():
    for d in _get("https://feodotracker.abuse.ch/downloads/ipblocklist.json").json():
        ip = _ip_or_none(d.get("ip_address", ""))
        if ip:
            yield dict(ioc_type="ip", value=ip, threat=d.get("malware") or "Botnet C2",
                       severity="critical", confidence=90,
                       context={k: d.get(k) for k in ("port", "status", "as_name", "country", "first_seen",
                                                       "last_online")})


def fetch_et():
    for line in _lines("https://rules.emergingthreats.net/blockrules/compromised-ips.txt"):
        ip = _ip_or_none(line)
        if ip:
            yield dict(ioc_type="ip", value=ip, threat="Compromised host", severity="high", confidence=70)


def fetch_openphish():
    for url in _lines("https://openphish.com/feed.txt"):
        if url.startswith("http"):
            yield dict(ioc_type="url", value=url[:512], host=host_of(url), threat="Phishing",
                       severity="high", confidence=85)


def fetch_tor():
    for line in _lines("https://check.torproject.org/torbulkexitlist"):
        ip = _ip_or_none(line)
        if ip:
            yield dict(ioc_type="ip", value=ip, threat="Tor exit node", severity="low", confidence=100)


def fetch_spamhaus():
    for line in _get("https://www.spamhaus.org/drop/drop_v4.json").text.splitlines():
        try:
            d = json.loads(line)
        except ValueError:
            continue
        if d.get("cidr"):
            yield dict(ioc_type="cidr", value=d["cidr"], threat="Hijacked network (DROP)", severity="high",
                       confidence=95, context={"sblid": d.get("sblid"), "rir": d.get("rir")})


def fetch_blocklistde():
    for line in _lines("https://lists.blocklist.de/lists/all.txt"):
        ip = _ip_or_none(line)
        if ip:
            yield dict(ioc_type="ip", value=ip, threat="Attacker (brute force / scanning)",
                       severity="medium", confidence=60)


def fetch_kev():
    data = _get("https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json").json()
    for v in data.get("vulnerabilities", []):
        ransomware = (v.get("knownRansomwareCampaignUse") or "").lower() == "known"
        yield dict(ioc_type="cve", value=v["cveID"].upper(),
                   threat=f"{v.get('vendorProject', '')} {v.get('product', '')}".strip()[:120],
                   severity="critical" if ransomware else "high", confidence=100,
                   context={"name": v.get("vulnerabilityName"), "date_added": v.get("dateAdded"),
                            "due": v.get("dueDate"), "ransomware": ransomware,
                            "description": (v.get("shortDescription") or "")[:600],
                            "action": (v.get("requiredAction") or "")[:300], "cwes": v.get("cwes") or []})


def fetch_threatfox():
    r = requests.post("https://threatfox-api.abuse.ch/api/v1/", json={"query": "get_iocs", "days": 3},
                      headers={**_UA, "Auth-Key": _abusech_key()}, timeout=_TIMEOUT)
    r.raise_for_status()
    body = r.json()
    if body.get("query_status") not in ("ok", "no_result"):
        raise RuntimeError(f"ThreatFox: {body.get('query_status')}")
    for d in body.get("data") or []:
        t, value = d.get("ioc_type", ""), (d.get("ioc") or "").strip()
        ctx = {"threat_type": d.get("threat_type_desc"), "reference": d.get("reference"),
               "tags": d.get("tags"), "id": d.get("id")}
        if t == "ip:port":
            ip, _, port = value.rpartition(":")
            ip = _ip_or_none(ip)
            if not ip:
                continue
            ctx["port"], ioc_type, value, host = port, "ip", ip, ""
        elif t == "domain":
            ioc_type, host = "domain", value.lower()
        elif t == "url":
            ioc_type, host = "url", host_of(value)
        elif t.endswith("_hash"):
            ioc_type, value, host = "hash", value.lower(), ""
        else:
            continue
        yield dict(ioc_type=ioc_type, value=value[:512], host=host, threat=d.get("malware_printable") or "Malware",
                   severity="high", confidence=int(d.get("confidence_level") or 50), context=ctx)


def fetch_urlhaus():
    r = requests.post("https://urlhaus-api.abuse.ch/v1/urls/recent/limit/1000/",
                      headers={**_UA, "Auth-Key": _abusech_key()}, timeout=_TIMEOUT)
    r.raise_for_status()
    body = r.json()
    if body.get("query_status") not in ("ok", "no_results"):
        raise RuntimeError(f"URLhaus: {body.get('query_status')}")
    for d in body.get("urls") or []:
        tags = d.get("tags") or []
        yield dict(ioc_type="url", value=d["url"][:512], host=(d.get("host") or host_of(d["url"])).lower(),
                   threat=(tags[0] if tags else "Malware distribution")[:120], severity="high", confidence=80,
                   context={"status": d.get("url_status"), "tags": tags, "reference": d.get("urlhaus_reference")})


def fetch_malwarebazaar():
    r = requests.post("https://mb-api.abuse.ch/api/v1/", data={"query": "get_recent", "selector": "100"},
                      headers={**_UA, "Auth-Key": _abusech_key()}, timeout=_TIMEOUT)
    r.raise_for_status()
    body = r.json()
    if body.get("query_status") not in ("ok", "no_results"):
        raise RuntimeError(f"MalwareBazaar: {body.get('query_status')}")
    for d in body.get("data") or []:
        if d.get("sha256_hash"):
            yield dict(ioc_type="hash", value=d["sha256_hash"].lower(), threat=d.get("signature") or "Malware",
                       severity="high", confidence=90,
                       context={"file_name": d.get("file_name"), "file_type": d.get("file_type"),
                                "md5": d.get("md5_hash"), "tags": d.get("tags")})


# key → name, fetcher, snapshot (whole list each time → drop entries no longer listed), needs abuse.ch key, about
FEEDS = {
    "feodo":         ("Feodo Tracker", fetch_feodo, True, False, "Botnet command-and-control servers"),
    "emergingthreats": ("Emerging Threats", fetch_et, True, False, "Known compromised hosts"),
    "openphish":     ("OpenPhish", fetch_openphish, True, False, "Live phishing URLs"),
    "spamhaus":      ("Spamhaus DROP", fetch_spamhaus, True, False, "Hijacked networks — never route to these"),
    "blocklistde":   ("blocklist.de", fetch_blocklistde, True, False, "IPs attacking servers (SSH, mail, web)"),
    "tor":           ("Tor exit nodes", fetch_tor, True, False, "Anonymised traffic — context, not proof of harm"),
    "cisa_kev":      ("CISA KEV", fetch_kev, True, False, "Vulnerabilities exploited in the wild"),
    "threatfox":     ("ThreatFox", fetch_threatfox, False, True, "Malware IOCs: C2s, payload URLs, hashes"),
    "urlhaus":       ("URLhaus", fetch_urlhaus, False, True, "Malware distribution URLs"),
    "malwarebazaar": ("MalwareBazaar", fetch_malwarebazaar, False, True, "Fresh malware samples (hashes)"),
}


def feed_name(key):
    return FEEDS.get(key, (key,))[0]


# ── Storage ───────────────────────────────────────────────────────────────────

def _store(feed, items, snapshot, started):
    from soc.models import ThreatFeedEntry

    seen = {}
    for it in items:
        seen[(it["ioc_type"], it["value"])] = it
    existing = set(ThreatFeedEntry.objects.filter(feed=feed).values_list("ioc_type", "value"))
    new = [ThreatFeedEntry(feed=feed, ioc_type=t, value=v, host=it.get("host", "")[:255],
                           threat=(it.get("threat") or "")[:120], context=it.get("context") or {},
                           confidence=it.get("confidence", 50), severity=it.get("severity", "medium"))
           for (t, v), it in seen.items() if (t, v) not in existing]
    ThreatFeedEntry.objects.bulk_create(new, batch_size=2000, ignore_conflicts=True)

    still = [v for (t, v) in seen if (t, v) in existing]
    for i in range(0, len(still), 2000):
        ThreatFeedEntry.objects.filter(feed=feed, value__in=still[i:i + 2000]).update(last_seen=started)

    if snapshot:
        removed, _ = ThreatFeedEntry.objects.filter(feed=feed, last_seen__lt=started).delete()
    else:
        removed, _ = ThreatFeedEntry.objects.filter(
            feed=feed, last_seen__lt=started - timedelta(days=RETENTION_DAYS)).delete()
    return len(seen), len(new), removed


def sync_feed(key):
    from soc.models import ThreatFeedStatus

    name, fetcher, snapshot, needs_key, _about = FEEDS[key]
    st, _ = ThreatFeedStatus.objects.get_or_create(feed=key)
    if needs_key and not _abusech_key():
        st.status, st.error = "needs_key", "Add a free abuse.ch Auth-Key (ABUSECH_AUTH_KEY) to enable."
        st.save(update_fields=["status", "error"])
        return st
    started = timezone.now()
    st.status, st.last_sync, st.error = "running", started, ""
    st.save(update_fields=["status", "last_sync", "error"])
    t0 = time.time()
    try:
        total, added, removed = _store(key, list(fetcher()), snapshot, started)
        if total == 0 and snapshot:
            raise RuntimeError("Feed returned no indicators; kept the previous data.")
        st.status, st.last_success, st.total = "ok", timezone.now(), total
        st.added, st.removed = added, removed
    except Exception as exc:
        log.warning("Feed %s failed: %s", key, exc)
        st.status, st.error = "error", str(exc)[:300]
    st.duration_s = round(time.time() - t0, 1)
    st.save()
    return st


_lock = threading.Lock()


def sync_all(keys=None, only_stale=False):
    """Sync feeds one after another. Returns {key: status}."""
    from soc.models import ThreatFeedStatus

    if not _lock.acquire(blocking=False):
        return {}
    try:
        out = {}
        for key in keys or FEEDS:
            if only_stale:
                st = ThreatFeedStatus.objects.filter(feed=key).first()
                if st and st.last_sync and timezone.now() - st.last_sync < STALE_AFTER and st.status != "error":
                    continue
            out[key] = sync_feed(key).status
        _cidr_cache.clear()
        return out
    finally:
        _lock.release()


def sync_in_background(keys=None, only_stale=False):
    """Start a sync thread unless one is already running in this process. Returns True if started."""
    from soc.models import ThreatFeedStatus

    recent = timezone.now() - timedelta(minutes=10)
    if _lock.locked() or ThreatFeedStatus.objects.filter(status="running", last_sync__gte=recent).exists():
        return False

    def run():
        try:
            sync_all(keys, only_stale)
        finally:
            close_old_connections()

    threading.Thread(target=run, name="threat-feed-sync", daemon=True).start()
    return True


def is_stale():
    from soc.models import ThreatFeedStatus
    newest = ThreatFeedStatus.objects.filter(last_sync__isnull=False).order_by("-last_sync").first()
    return newest is None or timezone.now() - newest.last_sync > STALE_AFTER


# ── Matching ──────────────────────────────────────────────────────────────────

_cidr_cache = {}


def _cidrs():
    from soc.models import ThreatFeedEntry
    if not _cidr_cache or time.time() - _cidr_cache.get("_t", 0) > 600:
        nets = []
        for e in ThreatFeedEntry.objects.filter(ioc_type="cidr").only("id", "value", "feed", "threat"):
            try:
                nets.append((ipaddress.ip_network(e.value, strict=False), e.id))
            except ValueError:
                continue
        _cidr_cache.clear()
        _cidr_cache.update({"_t": time.time(), "nets": nets})
    return _cidr_cache["nets"]


def match_many(values):
    """{value: [ThreatFeedEntry, ...]} for indicators found in any feed. values: iterable of raw strings."""
    from soc.models import ThreatFeedEntry

    by_value, ips, hosts = {}, {}, {}
    for raw in values:
        t, v = classify(raw)
        if not t:
            continue
        key = v.upper() if t == "cve" else v
        by_value.setdefault(key, raw)
        if t == "ip":
            ips[v] = raw
        if t in ("domain", "url", "email"):
            h = v.split("@")[-1] if t == "email" else (host_of(v) if t == "url" else v)
            if h:
                hosts.setdefault(h, []).append(raw)

    found = {}
    keys = list(by_value)
    for i in range(0, len(keys), 1000):
        for e in ThreatFeedEntry.objects.filter(value__in=keys[i:i + 1000]):
            found.setdefault(by_value.get(e.value, e.value), []).append(e)
    hk = list(hosts)
    for i in range(0, len(hk), 1000):
        for e in ThreatFeedEntry.objects.filter(host__in=hk[i:i + 1000]).exclude(value__in=keys)[:2000]:
            for raw in hosts.get(e.host, []):
                found.setdefault(raw, []).append(e)
    if ips:
        nets = _cidrs()
        if nets:
            hit_ids = {}
            for ip, raw in ips.items():
                addr = ipaddress.ip_address(ip)
                for net, eid in nets:
                    if addr.version == net.version and addr in net:
                        hit_ids.setdefault(eid, []).append(raw)
            for e in ThreatFeedEntry.objects.filter(id__in=list(hit_ids)):
                for raw in hit_ids[e.id]:
                    found.setdefault(raw, []).append(e)
    return found


def verdict(entries, extra_malicious=False, extra_suspicious=False):
    """Overall verdict and 0-100 risk score from feed hits (+ optional premium-source flags)."""
    if not entries and not (extra_malicious or extra_suspicious):
        return "clean", 0, []
    reasons = [f"{feed_name(e.feed)}: {e.threat or e.ioc_type}" for e in entries]
    score = max([e.confidence for e in entries if e.severity in ("critical", "high")] + [0])
    informational = all(e.feed == "tor" for e in entries) and entries
    if extra_malicious:
        score = max(score, 90)
    if informational and not extra_malicious:
        return "suspicious", 40, reasons
    if score >= 70:
        return "malicious", min(100, score + 5 * (len({e.feed for e in entries}) - 1)), reasons
    if entries or extra_suspicious:
        return "suspicious", max(score, 40), reasons
    return "clean", 0, reasons


def blocklist_text(ioc_type, feeds=None, min_confidence=0):
    """Plain-text blocklist (one indicator per line) for firewalls, proxies and DNS filters."""
    from soc.models import ThreatFeedEntry
    qs = ThreatFeedEntry.objects.filter(ioc_type__in=["ip", "cidr"] if ioc_type == "ip" else [ioc_type],
                                        confidence__gte=min_confidence)
    if feeds:
        qs = qs.filter(feed__in=feeds)
    qs = qs.exclude(feed="tor") if not feeds else qs
    values = sorted(set(qs.values_list("value", flat=True)))
    digest = hashlib.sha256("\n".join(values).encode()).hexdigest()[:12]
    head = [f"# IntelData SOC blocklist — type={ioc_type} feeds={','.join(feeds) if feeds else 'all (excluding Tor)'}",
            f"# generated {timezone.now():%Y-%m-%d %H:%M} UTC · {len(values)} entries · sha256:{digest}"]
    return "\n".join(head + values) + "\n"
