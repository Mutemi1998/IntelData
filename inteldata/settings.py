"""
Django settings for the IntelData hybrid SOC platform.

Configuration is environment-driven (12-factor). A local .env file at the
project root is loaded automatically in development; in production set real
environment variables instead.
"""
import os
from pathlib import Path

from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent.parent

# Load .env if present (no-op in production where real env vars are set).
load_dotenv(BASE_DIR / ".env")


def env_bool(key, default=False):
    return os.getenv(key, str(default)).strip().lower() in ("1", "true", "yes", "on")


def env_list(key, default=""):
    raw = os.getenv(key, default)
    return [item.strip() for item in raw.split(",") if item.strip()]


# ── Core ──────────────────────────────────────────────────────────────────────
SECRET_KEY = os.getenv(
    "DJANGO_SECRET_KEY",
    "django-insecure--y7=272idzbr$h=@e_qtqpnrp@a^viktc@np9gqiwo+qb*toc6",
)
DEBUG = env_bool("DJANGO_DEBUG", True)

# Hosts: always allow loopback + this deployment's public IP. Extra hosts can be
# added via DJANGO_ALLOWED_HOSTS (comma-separated). "*" is accepted for quick
# single-server deployments.
ALLOWED_HOSTS = list({
    "localhost", "127.0.0.1", "[::1]", "199.231.191.239",
    *env_list("DJANGO_ALLOWED_HOSTS"),
})

# Trust CSRF for the IP/host over both schemes by default.
CSRF_TRUSTED_ORIGINS = env_list("DJANGO_CSRF_TRUSTED_ORIGINS") or [
    "http://199.231.191.239", "https://199.231.191.239",
    "http://localhost", "http://127.0.0.1",
]


# ── Applications ────────────────────────────────────────────────────────────
# Row-level multi-tenancy: all application data lives in the public schema and
# is isolated per tenant via a `tenant` FK + the user's TenantUser membership.
# django-tenants still manages the Tenant/Domain models and routes any host to
# the public schema (see SHOW_PUBLIC_IF_NO_TENANT_FOUND), which lets the whole
# platform run on a single host or bare IP with no per-tenant DNS.
SHARED_APPS = [
    "django_tenants",
    "customers",
    "accounts",
    "subscriptions",
    "intergration",
    "soc",
    "django.contrib.admin",
    "django.contrib.auth",
    "django.contrib.contenttypes",
    "django.contrib.sessions",
    "django.contrib.messages",
    "django.contrib.staticfiles",
    "django.contrib.humanize",
]

# No real per-tenant schema apps — soc is shared and isolated by row. The
# model-less `tenancy` app only satisfies django-tenants' non-empty check.
TENANT_APPS = ["tenancy"]

INSTALLED_APPS = list(SHARED_APPS) + [
    app for app in TENANT_APPS if app not in SHARED_APPS
]

MIDDLEWARE = [
    "django_tenants.middleware.main.TenantMainMiddleware",
    "django.middleware.security.SecurityMiddleware",
    "whitenoise.middleware.WhiteNoiseMiddleware",
    "django.contrib.sessions.middleware.SessionMiddleware",
    "django.middleware.common.CommonMiddleware",
    "django.middleware.csrf.CsrfViewMiddleware",
    "django.contrib.auth.middleware.AuthenticationMiddleware",
    "django.contrib.messages.middleware.MessageMiddleware",
    "accounts.middleware.ApprovalGateMiddleware",
    "django.middleware.clickjacking.XFrameOptionsMiddleware",
]

ROOT_URLCONF = "inteldata.urls"

TEMPLATES = [
    {
        "BACKEND": "django.template.backends.django.DjangoTemplates",
        "DIRS": [],
        "APP_DIRS": True,
        "OPTIONS": {
            "context_processors": [
                "django.template.context_processors.request",
                "django.contrib.auth.context_processors.auth",
                "django.contrib.messages.context_processors.messages",
                "soc.context_processors.platform_context",
            ],
        },
    },
]

WSGI_APPLICATION = "inteldata.wsgi.application"


# ── Database ──────────────────────────────────────────────────────────────────
DATABASES = {
    "default": {
        "ENGINE": "django_tenants.postgresql_backend",
        "NAME": os.getenv("POSTGRES_DB", "inteldata_platform"),
        "USER": os.getenv("POSTGRES_USER", "postgres"),
        "PASSWORD": os.getenv("POSTGRES_PASSWORD", "postgres"),
        "HOST": os.getenv("POSTGRES_HOST", "127.0.0.1"),
        "PORT": os.getenv("POSTGRES_PORT", "5432"),
        # Reuse connections between requests instead of reconnecting each time.
        "CONN_MAX_AGE": int(os.getenv("DJANGO_CONN_MAX_AGE", "60")),
        "CONN_HEALTH_CHECKS": True,
    }
}

DATABASE_ROUTERS = ("django_tenants.routers.TenantSyncRouter",)


# ── django-tenants ──────────────────────────────────────────────────────────
TENANT_MODEL = "customers.Tenant"
TENANT_DOMAIN_MODEL = "customers.Domain"
# Any host that doesn't match a Domain row is served from the public schema.
# This is what lets the platform answer on a bare IP with no tenant subdomains.
SHOW_PUBLIC_IF_NO_TENANT_FOUND = True


# ── Auth ──────────────────────────────────────────────────────────────────────
AUTH_PASSWORD_VALIDATORS = [
    {"NAME": "django.contrib.auth.password_validation.UserAttributeSimilarityValidator"},
    {"NAME": "django.contrib.auth.password_validation.MinimumLengthValidator"},
    {"NAME": "django.contrib.auth.password_validation.CommonPasswordValidator"},
    {"NAME": "django.contrib.auth.password_validation.NumericPasswordValidator"},
]

AUTH_USER_MODEL = "accounts.User"
LOGIN_URL = "login"
LOGIN_REDIRECT_URL = "dashboard"
LOGOUT_REDIRECT_URL = "login"


# ── i18n ────────────────────────────────────────────────────────────────────
LANGUAGE_CODE = "en-us"
TIME_ZONE = "UTC"
USE_I18N = True
USE_TZ = True


# ── Static files ──────────────────────────────────────────────────────────────
STATIC_URL = "static/"
STATICFILES_DIRS = [BASE_DIR / "static"]
STATIC_ROOT = BASE_DIR / "staticfiles"
STORAGES = {
    "default": {"BACKEND": "django.core.files.storage.FileSystemStorage"},
    "staticfiles": {"BACKEND": "whitenoise.storage.CompressedStaticFilesStorage"},
}

DEFAULT_AUTO_FIELD = "django.db.models.BigAutoField"


# ── Scanner / Docker orchestration ──────────────────────────────────────────
# Custom security tools run inside Docker containers started on demand.
SCANNER_USE_DOCKER = env_bool("SCANNER_USE_DOCKER", True)

# Public address Wazuh agents on client machines connect to (port 1514).
# The Wazuh API is usually reached on 127.0.0.1, which agents cannot use.
WAZUH_AGENT_HOST = os.getenv("WAZUH_AGENT_HOST", "").strip()
WAZUH_AGENT_VERSION = os.getenv("WAZUH_AGENT_VERSION", "4.9.2").strip()
# Wazuh dashboard link shown to platform admins (it shows all tenants' data).
WAZUH_DASHBOARD_URL = os.getenv("WAZUH_DASHBOARD_URL", "").strip()
# OpenCTI web UI link shown to platform admins on the OpenCTI Hub page (deploy/nginx-opencti.conf).
OPENCTI_PUBLIC_URL = os.getenv("OPENCTI_PUBLIC_URL", "").strip()

# WhatsApp support number (international format, digits only) for the floating chat button.
SUPPORT_WHATSAPP = os.getenv("SUPPORT_WHATSAPP", "254718696892").strip()
SUPPORT_WHATSAPP_DISPLAY = os.getenv("SUPPORT_WHATSAPP_DISPLAY", "+254 718 696 892").strip()

# Public URL the agent install command calls back to, and the SHA-256 pin of
# its TLS public key (base64). With a pin, the command refuses any other server.
# Free abuse.ch Auth-Key (https://auth.abuse.ch/) enables the ThreatFox, URLhaus
# and MalwareBazaar feeds on the Threat Intelligence page. Other feeds need no key.
ABUSECH_AUTH_KEY = os.getenv("ABUSECH_AUTH_KEY", "").strip()

ENROLL_PUBLIC_URL = os.getenv("ENROLL_PUBLIC_URL", "http://199.231.191.239:8080").strip()
# Base URL used in links inside notification emails/messages (e.g. https://soc.example.com).
PUBLIC_BASE_URL = os.getenv("PUBLIC_BASE_URL", "").strip()
ENROLL_TLS_PIN = os.getenv("ENROLL_TLS_PIN", "").strip()
# SHA-256 fingerprint (hex) of the same certificate, used by the Windows installer.
ENROLL_TLS_CERT_SHA256 = os.getenv("ENROLL_TLS_CERT_SHA256", "").strip().lower().replace(":", "")
SCANNER_DEFAULT_TARGET = os.getenv("SCANNER_DEFAULT_TARGET", "https://fxedgepro.com")
# How long (seconds) a single scanner container may run before being killed.
SCANNER_TIMEOUT = int(os.getenv("SCANNER_TIMEOUT", "600"))
# Hard cap on concurrent scanner containers.
SCANNER_MAX_CONCURRENT = int(os.getenv("SCANNER_MAX_CONCURRENT", "3"))


# ── Email (alert notifications & scan digests) ───────────────────────────────
# Without EMAIL_HOST, mail is written to the console log instead of being sent.
EMAIL_HOST = os.getenv("EMAIL_HOST", "")
EMAIL_PORT = int(os.getenv("EMAIL_PORT", "587"))
EMAIL_HOST_USER = os.getenv("EMAIL_HOST_USER", "")
EMAIL_HOST_PASSWORD = os.getenv("EMAIL_HOST_PASSWORD", "")
# Port 465 uses implicit SSL; 587 uses STARTTLS. Django allows only one of them.
EMAIL_USE_SSL = env_bool("EMAIL_USE_SSL", EMAIL_PORT == 465)
EMAIL_USE_TLS = False if EMAIL_USE_SSL else env_bool("EMAIL_USE_TLS", True)
EMAIL_TIMEOUT = int(os.getenv("EMAIL_TIMEOUT", "20"))
SERVER_EMAIL = os.getenv("SERVER_EMAIL", "") or os.getenv("DEFAULT_FROM_EMAIL", "") or "root@localhost"
EMAIL_BACKEND = (
    "django.core.mail.backends.smtp.EmailBackend" if EMAIL_HOST
    else "django.core.mail.backends.console.EmailBackend"
)
DEFAULT_FROM_EMAIL = os.getenv("DEFAULT_FROM_EMAIL", "IntelData SOC <soc@localhost>")


# ── Payments (Stripe) ─────────────────────────────────────────────────────────
STRIPE_PUBLIC_KEY = os.getenv("STRIPE_PUBLIC_KEY", "")
STRIPE_SECRET_KEY = os.getenv("STRIPE_SECRET_KEY", "")
STRIPE_WEBHOOK_SECRET = os.getenv("STRIPE_WEBHOOK_SECRET", "")
# When no Stripe keys are present the billing module runs in "demo" mode:
# upgrades are applied immediately without a real charge.
STRIPE_ENABLED = bool(STRIPE_SECRET_KEY)
BILLING_CURRENCY = os.getenv("BILLING_CURRENCY", "usd")


# ── Background tasks (Celery, optional) ─────────────────────────────────────
CELERY_BROKER_URL = os.getenv("CELERY_BROKER_URL", "redis://127.0.0.1:6379/0")
CELERY_RESULT_BACKEND = os.getenv("CELERY_RESULT_BACKEND", CELERY_BROKER_URL)
CELERY_TASK_ALWAYS_EAGER = env_bool("CELERY_TASK_ALWAYS_EAGER", False)


# ── Security (enabled automatically when DEBUG is off) ──────────────────────
SESSION_COOKIE_HTTPONLY = True
CSRF_COOKIE_HTTPONLY = False  # templates read the token via cookie in some flows
X_FRAME_OPTIONS = "DENY"
SECURE_CONTENT_TYPE_NOSNIFF = True

if not DEBUG:
    SECURE_SSL_REDIRECT = env_bool("DJANGO_SECURE_SSL_REDIRECT", False)
    SESSION_COOKIE_SECURE = env_bool("DJANGO_SESSION_COOKIE_SECURE", False)
    CSRF_COOKIE_SECURE = env_bool("DJANGO_CSRF_COOKIE_SECURE", False)
    SECURE_HSTS_SECONDS = int(os.getenv("DJANGO_SECURE_HSTS_SECONDS", "0"))
    SECURE_HSTS_INCLUDE_SUBDOMAINS = True
    SECURE_PROXY_SSL_HEADER = ("HTTP_X_FORWARDED_PROTO", "https")


# ── Logging ─────────────────────────────────────────────────────────────────
LOGGING = {
    "version": 1,
    "disable_existing_loggers": False,
    "formatters": {
        "simple": {"format": "[{asctime}] {levelname} {name}: {message}", "style": "{"},
    },
    "handlers": {
        "console": {"class": "logging.StreamHandler", "formatter": "simple"},
    },
    "root": {"handlers": ["console"], "level": os.getenv("DJANGO_LOG_LEVEL", "INFO")},
}
