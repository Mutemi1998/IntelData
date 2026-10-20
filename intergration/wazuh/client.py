import json
import urllib3
import requests
from .authentication import WazuhAuthenticator

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)


class WazuhClient:

    def __init__(self, base_url, username, password, verify_ssl=False, port=None):
        self.base_url   = base_url.rstrip("/")
        self.verify_ssl = verify_ssl
        self.port       = port

        # Authenticate and get JWT — exactly as Wazuh docs show
        auth  = WazuhAuthenticator(base_url, username, password, verify_ssl, port)
        token = auth.login()

        # All subsequent requests use this header
        self.requests_headers = {
            "Content-Type":  "application/json",
            "Authorization": f"Bearer {token}",
        }

    def get(self, endpoint, **kwargs):
        url      = f"{self.base_url}:{self.port}{endpoint}"
        response = requests.get(
            url,
            headers = self.requests_headers,
            verify  = self.verify_ssl,
            **kwargs,
        )
        return json.loads(response.content.decode())

    def post(self, endpoint, **kwargs):
        url      = f"{self.base_url}:{self.port}{endpoint}"
        response = requests.post(
            url,
            headers = self.requests_headers,
            verify  = self.verify_ssl,
            **kwargs,
        )
        return json.loads(response.content.decode())

    def put(self, endpoint, **kwargs):
        url      = f"{self.base_url}:{self.port}{endpoint}"
        response = requests.put(
            url,
            headers = self.requests_headers,
            verify  = self.verify_ssl,
            **kwargs,
        )
        return json.loads(response.content.decode())

    def delete(self, endpoint, **kwargs):
        url      = f"{self.base_url}:{self.port}{endpoint}"
        response = requests.delete(
            url,
            headers = self.requests_headers,
            verify  = self.verify_ssl,
            **kwargs,
        )
        return json.loads(response.content.decode())


def is_wazuh_configured():
    """True if an enabled Wazuh integration with credentials exists."""
    from intergration.models import PlatformIntegration
    pi = (
        PlatformIntegration.objects
        .filter(integration_type="wazuh", enabled=True)
        .select_related("credential")
        .first()
    )
    if not pi:
        return False
    cred = getattr(pi, "credential", None)
    return bool(cred and cred.username and cred.password)


def get_platform_wazuh_client(raise_on_error=False):
    """
    Return a connected :class:`WazuhClient`, or ``None`` when Wazuh is not
    configured or cannot be reached.

    The platform is designed to run fully without Wazuh — an admin can connect
    it later from Settings → Integrations. Callers must treat ``None`` as
    "SIEM unavailable" and degrade gracefully. Pass ``raise_on_error=True``
    only from an explicit "test connection" action that wants the error.
    """
    from intergration.models import PlatformIntegration

    pi = (
        PlatformIntegration.objects
        .filter(integration_type="wazuh", enabled=True)
        .select_related("credential")
        .first()
    )
    if not pi:
        if raise_on_error:
            raise RuntimeError("Wazuh integration is not configured.")
        return None

    cred = getattr(pi, "credential", None)
    if not cred or not cred.username:
        if raise_on_error:
            raise RuntimeError("Wazuh credentials are missing.")
        return None

    try:
        return WazuhClient(
            base_url   = pi.base_url,
            username   = cred.username,
            password   = cred.password,
            verify_ssl = pi.verify_ssl,
            port       = pi.port,
        )
    except Exception as exc:
        # Record the failure on the integration row so the admin can see it,
        # but never bubble the error up into normal page rendering.
        try:
            from django.utils import timezone
            PlatformIntegration.objects.filter(pk=pi.pk).update(
                status="error", last_error=str(exc)[:500], updated_at=timezone.now()
            )
        except Exception:
            pass
        if raise_on_error:
            raise
        return None