"""
dnstwist integration for brand/domain monitoring.
Open-source domain name fuzzer — https://github.com/elceef/dnstwist

dnstwist must be installed: pip install dnstwist
"""
import subprocess
import json
import re


def run_dnstwist(domain: str, registered_only: bool = True, threads: int = 20):
    """
    Run dnstwist against a domain and return a list of fuzzing hits.
    Each hit: {fuzzer, domain, dns_a, dns_mx, geoip_country, ...}
    """
    cmd = [
        "dnstwist",
        "--format", "json",
        "--threads", str(threads),
    ]
    if registered_only:
        cmd.append("--registered")
    cmd.append(domain)

    try:
        result = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=120,
        )
        if result.returncode != 0:
            return {"error": result.stderr or "dnstwist failed", "hits": []}

        data = json.loads(result.stdout)
        # Filter out the original domain itself
        hits = [h for h in data if h.get("fuzzer") != "original"]
        return {"hits": hits, "total": len(hits), "error": None}

    except FileNotFoundError:
        return {
            "error": "dnstwist is not installed. Run: pip install dnstwist",
            "hits": [],
        }
    except subprocess.TimeoutExpired:
        return {"error": "dnstwist timed out (> 120s)", "hits": []}
    except json.JSONDecodeError as e:
        return {"error": f"JSON parse error: {e}", "hits": []}
    except Exception as e:
        return {"error": str(e), "hits": []}


def score_hit(hit: dict) -> str:
    """Simple risk scoring based on dnstwist hit fields."""
    if hit.get("phishing"):
        return "critical"
    if hit.get("dns_mx") or hit.get("dns_spf"):
        return "high"
    if hit.get("dns_a"):
        return "medium"
    return "low"
