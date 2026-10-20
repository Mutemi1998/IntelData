"""WHOIS lookup using python-whois (no API key needed) + enrichment."""
import subprocess
import json
import re
from datetime import datetime


def whois_lookup(domain: str) -> dict:
    """
    Run whois via subprocess (uses system whois binary).
    Returns structured dict with registrar, creation_date, expiry, nameservers, status.
    """
    try:
        result = subprocess.run(
            ["whois", domain],
            capture_output=True, text=True, timeout=15
        )
        raw = result.stdout
        return _parse_whois(raw, domain)
    except FileNotFoundError:
        return _whois_via_rdap(domain)
    except Exception as e:
        return {"domain": domain, "error": str(e)}


def _parse_whois(raw: str, domain: str) -> dict:
    def _find(patterns: list, text: str) -> str:
        for p in patterns:
            m = re.search(p, text, re.IGNORECASE | re.MULTILINE)
            if m:
                return m.group(1).strip()
        return ""

    registrar = _find([r"Registrar:\s*(.+)", r"registrar:\s*(.+)"], raw)
    creation = _find([r"Creation Date:\s*(.+)", r"created:\s*(.+)", r"Registered:\s*(.+)"], raw)
    expiry = _find([r"Expiry Date:\s*(.+)", r"Expiration Date:\s*(.+)", r"Registry Expiry Date:\s*(.+)"], raw)
    updated = _find([r"Updated Date:\s*(.+)", r"last.updated:\s*(.+)"], raw)
    status = re.findall(r"Domain Status:\s*(.+)", raw, re.IGNORECASE)
    ns = re.findall(r"Name Server:\s*(.+)", raw, re.IGNORECASE)
    registrant = _find([r"Registrant Name:\s*(.+)", r"registrant:\s*(.+)"], raw)
    country = _find([r"Registrant Country:\s*(.+)", r"country:\s*(.+)"], raw)

    # Flag newly registered domains (< 30 days) as higher risk
    age_days = None
    try:
        created_dt = datetime.fromisoformat(creation.split("T")[0].strip())
        age_days = (datetime.utcnow() - created_dt).days
    except Exception:
        pass

    return {
        "domain": domain,
        "registrar": registrar,
        "creation_date": creation,
        "expiry_date": expiry,
        "updated_date": updated,
        "status": [s.strip() for s in status[:3]],
        "nameservers": [n.strip().lower() for n in ns[:4]],
        "registrant_name": registrant,
        "registrant_country": country,
        "age_days": age_days,
        "newly_registered": age_days is not None and age_days < 30,
        "raw": raw[:2000],
    }


def _whois_via_rdap(domain: str) -> dict:
    """Fallback: RDAP (Registration Data Access Protocol) — no binary needed."""
    import requests
    try:
        r = requests.get(f"https://rdap.org/domain/{domain}", timeout=10)
        r.raise_for_status()
        data = r.json()
        ns = [n.get("ldhName", "") for n in data.get("nameservers", [])]
        events = {e["eventAction"]: e["eventDate"] for e in data.get("events", [])}
        return {
            "domain": domain,
            "registrar": data.get("entities", [{}])[0].get("vcardArray", [[]])[0] if data.get("entities") else "",
            "creation_date": events.get("registration", ""),
            "expiry_date": events.get("expiration", ""),
            "updated_date": events.get("last changed", ""),
            "status": data.get("status", []),
            "nameservers": ns,
            "registrant_name": "",
            "registrant_country": "",
            "age_days": None,
            "newly_registered": False,
            "source": "rdap",
        }
    except Exception as e:
        return {"domain": domain, "error": str(e)}
