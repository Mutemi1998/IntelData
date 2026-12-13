"""
One-command agent enrollment.

Flow:
  1. A tenant user clicks "Generate command" → we create a random token
     (only its SHA-256 hash is stored), bound to their tenant, valid 1 hour.
  2. The copied command downloads an install script for that token.
  3. The script installs the Wazuh agent, then POSTs its hostname back with the
     token. We consume the token (once, atomically), register the agent via
     the Wazuh API directly into the tenant's group, and return that agent's
     key. The script writes the key and starts the agent.

The agent never chooses its own group, so a tenant cannot enroll into another
tenant's group, and the open authd enrollment port is not needed at all.
"""
import hashlib
import re
import secrets
from datetime import timedelta

from django.db import transaction
from django.utils import timezone

from intergration.models import AgentEnrollmentToken
from .client import get_platform_wazuh_client
from .groups import get_or_create_tenant_group

TOKEN_TTL = timedelta(hours=1)
_NAME_OK = re.compile(r"[^A-Za-z0-9_.-]")


class EnrollmentError(Exception):
    def __init__(self, message, status=400):
        super().__init__(message)
        self.status = status


def _hash(token):
    return hashlib.sha256(token.encode()).hexdigest()


def create_token(tenant, user):
    """Return a new plaintext token. It is shown once and never stored."""
    token = secrets.token_urlsafe(32)  # 256 bits
    AgentEnrollmentToken.objects.create(
        tenant=tenant, created_by=user, token_hash=_hash(token),
        expires_at=timezone.now() + TOKEN_TTL,
    )
    return token


def peek_token(token):
    """Valid, unused, unexpired token row — or None. Does not consume it."""
    if not token or len(token) > 128:
        return None
    return (AgentEnrollmentToken.objects.select_related("tenant")
            .filter(token_hash=_hash(token), used_at__isnull=True,
                    expires_at__gt=timezone.now())
            .first())


def agent_name_for(group, hostname):
    host = _NAME_OK.sub("-", (hostname or "").strip())[:60].strip("-.") or "host"
    return f"{group}-{host}"[:128]


def _wazuh_ok(resp):
    return isinstance(resp, dict) and resp.get("error") in (0, None)


def register_agent(token, hostname, source_ip):
    """Consume the token and register one agent. Returns (agent_id, key)."""
    client = get_platform_wazuh_client()
    if client is None:
        raise EnrollmentError("Wazuh is not reachable right now. Try again later.", 503)

    with transaction.atomic():
        row = (AgentEnrollmentToken.objects.select_for_update().select_related("tenant")
               .filter(token_hash=_hash(token or ""), used_at__isnull=True,
                       expires_at__gt=timezone.now())
               .first())
        if row is None:
            raise EnrollmentError("This command is invalid, already used, or expired. "
                                  "Generate a new one from the Enroll page.", 403)
        if not row.tenant.is_approved:
            raise EnrollmentError("This organisation is not approved yet.", 403)

        # Mark used first: even if Wazuh fails below, the token cannot be replayed.
        row.used_at = timezone.now()
        row.used_from = source_ip
        row.save(update_fields=["used_at", "used_from"])

        group = get_or_create_tenant_group(row.tenant)
        name = agent_name_for(group, hostname)

        resp = client.post("/agents", json={"name": name, "ip": "any"})
        if not _wazuh_ok(resp) and "already" in str(resp).lower():
            _remove_stale_agent(client, group, name)
            resp = client.post("/agents", json={"name": name, "ip": "any"})
        if not _wazuh_ok(resp):
            raise EnrollmentError(f"Wazuh refused the agent: {_detail(resp)}", 502)

        data = resp.get("data", {})
        agent_id, key = data.get("id"), data.get("key")

        # Only this tenant's group — never "default" or another tenant's.
        g = client.put(f"/agents/{agent_id}/group/{group}", params={"force_single_group": "true"})
        if not _wazuh_ok(g):
            client.delete("/agents", params={"agents_list": agent_id, "status": "all", "older_than": "0s"})
            raise EnrollmentError(f"Could not place agent in group: {_detail(g)}", 502)

        row.agent_id, row.agent_name = agent_id, name
        row.save(update_fields=["agent_id", "agent_name"])
        from .agents import invalidate_agents_cache
        invalidate_agents_cache(row.tenant)
        return agent_id, key


def _remove_stale_agent(client, group, name):
    """Re-running on the same machine replaces its old agent, but only inside this tenant's group."""
    found = client.get("/agents", params={"name": name, "select": "id,group"})
    for a in found.get("data", {}).get("affected_items", []):
        if a.get("id") != "000" and group in (a.get("group") or []):
            client.delete("/agents", params={"agents_list": a["id"], "status": "all", "older_than": "0s"})


def _detail(resp):
    try:
        items = resp["data"]["failed_items"]
        return items[0]["error"]["message"]
    except Exception:
        return str(resp.get("detail") or resp.get("message") or resp)[:200] if isinstance(resp, dict) else str(resp)[:200]
