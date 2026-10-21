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

## Scanner tools (editable)

Every scanner, recon, brand-protection and monitoring tool is a row in the
**tool catalogue** (`soc.ScannerTool`), managed in **Settings → Scanner Tools**.
Each tool is a Docker image + a command template and runs in a hardened
throwaway container (`--cap-drop ALL`, read-only rootfs, memory/pid limits).

| Category | Shown on | Built-in tools |
|---|---|---|
| Vulnerability | Vulnerability Scanner | Nuclei, Nikto, OWASP ZAP, SQLMap, testssl.sh, Trivy, OpenVAS (API) |
| Recon | Vulnerability Scanner | subfinder, httpx, naabu, katana, dnsx, tlsx, Nmap |
| Brand Protection | Brand Protection | dnstwist, dnstwist (mail/MX), CT log search (crt.sh) |
| Monitoring | Monitoring | HTTP check, Port check, TLS certificate check, DNS check |

**Editing a command**, e.g. make Nmap a full TCP scan with service detection:

```
-sT -Pn -p- -sV -T4 {host}
```

Placeholders filled per run: `{target}` `{url}` `{host}` `{port}` `{severity}`
`{level}` `{risk}` `{threads}` `{maxtime}` `{out}`. Commands are split like a
shell but never run through one, and targets can't start with `-`, so a target
can't inject options. "Preview command" shows the exact `docker run` line.

* **Tenant admins / SOC managers** edit a copy that applies to their tenant
  only; **Reset to default** returns to the platform version.
* **Platform admins** can also save edits as the platform default for everyone.
* **Adding a tool**: Settings → Scanner Tools → *+ Add tool*. Pick an image, a
  command, a category (decides which page it appears on) and a parser
  (`lines`, `jsonl`, `json`, `nmap`, or a tool-specific one).
* Anyone who can run scans can tweak the command **for a single run** under
  *Command — edit for this run* on the tool pages. Every run stores the exact
  command and raw output (click a row in Run History).
* Brand tools using the `dnstwist` parser add their hits to Brand Protection.

> **Authorisation:** only scan systems you own or are explicitly authorised to
> test.

### What each setting drives

| Setting | Used by |
|---|---|
| Scan Defaults (profile, target, threads, timeout) | every tool run and scheduled scan (`{severity}`, `{threads}`, timeout) |
| Tool on/off switches | which tools appear on each page and can be scheduled |
| Scheduled Scans | `run_scheduled_scans` (any tool, any category) |
| Alert Thresholds | auto-create an incident when a run finds severity ≥ threshold (with a de-dup window) |
| Brand Protection scans | auto-run dnstwist when brand domains are added; PhishTank check of new look-alikes |
| Data Retention | applied on save, and by `apply_retention` / `run_scheduled_scans` |
| Alert Notifications | email / Slack / generic webhook / PagerDuty for new incidents ("Send test notification") |
| Display | auto-refresh of dashboard & alerts, alerts per page, sound on critical alerts, compact sidebar |
| Automated Reports | `send_soc_reports --period weekly|monthly`; scan digest email after each run |
| API token | `Authorization: Token …` on `/api/alerts/`, `/api/scan-status/`, `/api/monitors/`, `/api/risk-score/` |
| Role permissions table | rendered from the same map the views enforce (`soc/permissions.py`) |

Email uses `EMAIL_HOST`, `EMAIL_PORT`, `EMAIL_HOST_USER`, `EMAIL_HOST_PASSWORD`,
`EMAIL_USE_TLS`, `DEFAULT_FROM_EMAIL`; without `EMAIL_HOST` mail is printed to
the log instead.

---

## Management commands

| Command | Purpose |
|---|---|
| `bootstrap_platform` | Create public tenant, services, plans, admin user |
| `configure_builtin_tools` | Mark keyless/Docker tools (Nuclei, Nikto, Trivy, Nmap, ZAP, dnstwist, CertStream, URLhaus, PhishStats, RDAP) active |
| `pull_scanner_images [--only ...]` | Pre-pull scanner Docker images |
| `run_scheduled_scans` | Run due scheduled scans, then apply retention (cron, every 15 min) |
| `apply_retention` | Purge alerts/scans/audit entries past each tenant's retention |
| `send_soc_reports --period weekly\|monthly` | Email the SOC summary to tenants that enabled it |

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
