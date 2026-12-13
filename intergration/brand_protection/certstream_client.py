"""
CertStream / CT log monitor for brand protection.
Uses crt.sh (free, no key needed) to find SSL certs issued for
domains similar to a brand — often the first sign of a phishing setup.
"""
import requests
import re
from difflib import SequenceMatcher


CRT_SH_URL = "https://crt.sh/"


def search_crt_sh(keyword: str, limit: int = 100) -> list:
    """Query crt.sh for certificates containing a keyword in the CN/SAN."""
    params = {"q": f"%{keyword}%", "output": "json", "deduplicate": "Y"}
    try:
        r = requests.get(CRT_SH_URL, params=params, timeout=20)
        r.raise_for_status()
        return r.json()[:limit]
    except Exception as e:
        return [{"error": str(e)}]


def extract_domains(crt_results: list) -> list:
    """Pull unique domain names from crt.sh results."""
    seen = set()
    domains = []
    for cert in crt_results:
        name_value = cert.get("name_value", "")
        for part in name_value.split("\n"):
            part = part.strip().lstrip("*.")
            if part and part not in seen:
                seen.add(part)
                domains.append({
                    "domain": part,
                    "issuer": cert.get("issuer_name", ""),
                    "not_before": cert.get("not_before", ""),
                    "not_after": cert.get("not_after", ""),
                    "serial": cert.get("serial_number", ""),
                    "logged_at": cert.get("entry_timestamp", ""),
                })
    return domains


def similarity_score(brand: str, domain: str) -> float:
    """0–1 score: how similar is `domain` to `brand`?"""
    brand_clean = re.sub(r"\.[a-z]{2,}$", "", brand)
    domain_clean = re.sub(r"\.[a-z]{2,}$", "", domain)
    return SequenceMatcher(None, brand_clean.lower(), domain_clean.lower()).ratio()


def score_cert_domain(brand: str, domain: str) -> str:
    """Return critical/high/medium/low risk based on similarity."""
    score = similarity_score(brand, domain)
    if score >= 0.9:
        return "critical"
    elif score >= 0.75:
        return "high"
    elif score >= 0.5:
        return "medium"
    return "low"


def monitor_brand_certs(brand_domain: str, limit: int = 200) -> dict:
    """
    Main entry: search CT logs for brand, score each result.
    Returns {"hits": [...], "total": N, "error": None}
    """
    keyword = brand_domain.split(".")[0]
    raw = search_crt_sh(keyword, limit=limit)

    if raw and "error" in raw[0]:
        return {"hits": [], "total": 0, "error": raw[0]["error"]}

    domains = extract_domains(raw)
    # Filter out the legitimate brand domain itself
    hits = []
    for d in domains:
        if brand_domain in d["domain"]:
            continue
        risk = score_cert_domain(keyword, d["domain"])
        hits.append({**d, "risk": risk, "similarity": round(similarity_score(keyword, d["domain"]), 2)})

    hits.sort(key=lambda x: x["similarity"], reverse=True)
    return {"hits": hits[:50], "total": len(hits), "error": None}
