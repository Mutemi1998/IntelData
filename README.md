# IntelData — Hybrid SOC Platform

A multi-tenant **Security Operations Center** SaaS: SIEM alerting, incident
management, threat intelligence, brand protection, infrastructure monitoring,
patch & backup tracking, container scanning, and **on-demand vulnerability
scanning** — with subscription billing and per-plan feature gating.

Built with Django 5.1 + PostgreSQL (django-tenants) and runs on a single host
or bare IP. Custom security tools run inside **Docker containers started on
demand** and removed when the scan finishes.

---

## Highlights

- **Row-level multi-tenancy** — all data in the public schema, isolated by a
  `tenant` FK + the signed-in user's membership. Runs on one host/IP, no
  per-tenant DNS required. (django-tenants still manages tenants/domains, and a
  DNS-backed subdomain-per-tenant deployment remains possible later.)
- **On-demand Docker scanners** — Nuclei, Nikto, OWASP ZAP (baseline), SQLMap,
  testssl.sh and Trivy each run in a throwaway, hardened container (dropped
  capabilities, no-new-privileges, read-only rootfs, CPU/memory/pid limits).
  Images are pulled on first use; a local binary is used instead if present.
  Scans run in the background and the UI live-updates (no page reload).
- **Wazuh is optional** — the platform runs fully without a SIEM. An admin can
  connect a Wazuh manager later under *Settings → Integrations*; every Wazuh
  call degrades gracefully until then.
- **Billing** — Stripe Checkout + Billing Portal + webhooks, with a **demo
  mode** (no keys) that applies plan changes instantly. Plans gate premium
  features and enforce seat limits.
- **Integrations** — VirusTotal, Shodan, GreyNoise, AbuseIPDB, OTX, URLScan,
  MISP, OpenCTI, TheHive, Shuffle, Uptime-Kuma, Netdata, Zabbix, Prometheus,
  dnstwist, PhishTank, CertStream and more (configured per platform).

---

## Quick start (native)

Prerequisites: Python 3.12+, Docker, and PostgreSQL (or run PG in Docker).

```bash
# 1. PostgreSQL (Docker)
docker run -d --name inteldata-pg \
  -e POSTGRES_DB=inteldata_platform -e POSTGRES_USER=postgres \
  -e POSTGRES_PASSWORD=postgres -p 5432:5432 postgres:16-alpine

# 2. Python environment
python -m venv env && . env/bin/activate
pip install -r requirements.txt

# 3. Config
cp .env.example .env            # edit as needed

# 4. Database + seed data (public tenant, plans, admin user)
python manage.py migrate_schemas --shared
python manage.py bootstrap_platform

# 5. (optional) pre-pull scanner images so first scans are instant
python manage.py pull_scanner_images

# 6a. Development
python manage.py runserver 0.0.0.0:8000

# 6b. Production (gunicorn + whitenoise, port 80)
python manage.py collectstatic --noinput
gunicorn inteldata.wsgi:application --bind 0.0.0.0:80 \
    --workers 2 --threads 4 --timeout 180
```

Default admin login: **admin / admin12345** (change via `.env` before first
`bootstrap_platform`, or in the Django admin afterwards).

New organisations self-register at `/accounts/register/` and get a 14-day
full-feature trial.

---

## Configuration (`.env`)

| Variable | Purpose |
|---|---|
| `DJANGO_DEBUG` | `False` in production |
| `DJANGO_ALLOWED_HOSTS` | comma-separated hosts/IPs |
| `DJANGO_CSRF_TRUSTED_ORIGINS` | scheme+host origins trusted for POST |
| `POSTGRES_*` | database connection |
| `SCANNER_USE_DOCKER` | run scanners in Docker (default `True`) |
| `SCANNER_DEFAULT_TARGET` | pre-filled scan target |
| `SCANNER_TIMEOUT` / `SCANNER_MAX_CONCURRENT` | scan limits |
| `SCANNER_IMAGE_<TOOL>` | override a scanner image (e.g. `SCANNER_IMAGE_NUCLEI`) |
| `STRIPE_SECRET_KEY` / `STRIPE_PUBLIC_KEY` / `STRIPE_WEBHOOK_SECRET` | enable real billing (blank = demo mode) |

With TLS in front, also set `DJANGO_SECURE_SSL_REDIRECT`,
`DJANGO_SESSION_COOKIE_SECURE`, `DJANGO_CSRF_COOKIE_SECURE`, and
`DJANGO_SECURE_HSTS_SECONDS`.

---

## Vulnerability scanning

The scanner engines and how they run:

| Tool | Image | Notes |
|---|---|---|
| Nuclei | `projectdiscovery/nuclei` | template-based, 9000+ checks |
| Nikto | `alpine/nikto` | web-server misconfiguration scanner |
| OWASP ZAP | `ghcr.io/zaproxy/zaproxy` | passive baseline scan |
| SQLMap | `parrotsec/sqlmap` | SQL-injection (authorised targets only) |
| testssl.sh | `drwetter/testssl.sh` | TLS/SSL audit (read-only) |
| Trivy | `aquasec/trivy` | container image & filesystem CVEs |
| OpenVAS/GVM | — | connect an external instance via Settings |

> **Authorisation:** only scan systems you own or are explicitly authorised to
> test. The UI shows this notice and SQLMap defaults to its least-intrusive
> level/risk.

Scans run in a background thread; `/vuln-scan/` submits over AJAX and polls
`/api/scan-status/`, so the page never reloads.

---

## Management commands

| Command | Purpose |
|---|---|
| `bootstrap_platform` | Create public tenant, services, plans, admin user |
| `configure_builtin_tools` | Mark keyless/Docker tools (Nuclei, Nikto, Trivy, Nmap, ZAP, dnstwist, CertStream, URLhaus, PhishStats, RDAP) active |
| `pull_scanner_images [--only ...]` | Pre-pull scanner Docker images |
| `run_scheduled_scans` | Launch due scheduled scans (cron/Celery beat) |

## Scanner engines

On-demand Docker engines on the vulnerability scanner page: **Nuclei, Nikto,
OWASP ZAP, SQLMap, testssl.sh** plus the ProjectDiscovery recon family
**subfinder, httpx, naabu, katana, dnsx, tlsx** and **Nmap**. Trivy powers the
container-scan page. Each runs in a hardened throwaway container.

## Wazuh (optional SIEM)

The platform runs fully without Wazuh. To connect one, add a **Wazuh** entry in
Settings → Integrations (base URL, port `55000`, API username/password). A quick
local manager for testing:

```bash
docker run -d --name wazuh --restart unless-stopped \
  --ulimit nofile=65536:65536 -p 55000:55000 -p 1514:1514 -p 1515:1515 \
  wazuh/wazuh-manager:4.9.2       # API user/pass: wazuh / wazuh
```

Enroll agents on your real endpoints (not containers) pointing at the manager;
they then appear under Agents, Monitoring and Patch Management.

## Deployment persistence

Run as a service with the provided unit file (`deploy/inteldata.service`) or
via `docker compose` (`docker-compose.yml`). The web process needs access to
the host Docker daemon to launch scanner containers.

---

## Project layout

```
accounts/        custom User + TenantUser membership, auth views
customers/       Tenant, Domain, TenantSettings + bootstrap_platform
subscriptions/   plans, services, Stripe billing, plan-limit enforcement
soc/             the SOC app (dashboard, incidents, scans, reports, …)
intergration/    external integrations: wazuh/, threat_intel/, vulnerability/,
                 monitoring/, brand_protection/, incident_response/
```
