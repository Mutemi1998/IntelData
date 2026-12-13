# OpenCTI for IntelData

A lean single-node OpenCTI 7 stack (platform, 1 worker, Elasticsearch, Redis,
RabbitMQ, MinIO) plus three free connectors: OpenCTI datasets, MITRE ATT&CK
and CISA Known Exploited Vulnerabilities. Memory is capped per container
(~9 GB worst case) so it fits next to Wazuh.

Installed on the server in `/home/opencti-docker` (this folder is a copy, without secrets).

## Run

    cd /home/opencti-docker
    docker compose up -d
    docker compose ps

OpenCTI listens on 127.0.0.1:4000; nginx publishes it over HTTPS at
**https://199.231.191.239:4443** (`deploy/nginx-opencti.conf`, self-signed
certificate, so the browser shows a warning the first time). `OPENCTI_BASE_URL`
in `/home/opencti-docker/.env` must match that address. Platform admins get an
"Open OpenCTI ↗" button on the OpenCTI Hub page (`OPENCTI_PUBLIC_URL` in the app's .env).

Log in with `OPENCTI_ADMIN_EMAIL` / `OPENCTI_ADMIN_PASSWORD` from
`/home/opencti-docker/.env` (root-only, generated on install).

## Connected to IntelData

Settings → Integrations → OpenCTI: URL `http://127.0.0.1:4000`, token =
`OPENCTI_ADMIN_TOKEN` from the same `.env`. The OpenCTI Hub page and the
Threat Intel lookups use it.

## Notes

- Connectors run with the admin token (`CONNECTOR_AUTO_CREATE_SERVICE_ACCOUNT=false`):
  the auto-created service accounts crash in pycti 7.261210.0 (`KeyError: 'name'`).
- More feeds (AlienVault OTX, AbuseIPDB, …) are extra `connector-*` services; most
  need a free API key.
- Upgrades: bump the `7.261210.0` tags together, then `docker compose pull && docker compose up -d`.
