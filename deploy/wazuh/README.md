# Wazuh (single-node docker) for IntelData

Installed on the server in `/home/wazuh-docker/single-node` (official wazuh-docker 4.9.2).
All passwords live in `/home/wazuh-docker/single-node/.env` (root-only, `chmod 600`);
`docker-compose.yml` only references them (`${...}`). Never commit that file.

## Network exposure

Only the agent ports are public: 1514/tcp (events), 1515/tcp (enrollment), 514/udp (syslog).
The API (55000) and indexer (9200) are published on 127.0.0.1 only in `docker-compose.yml`
(Docker port publishing bypasses ufw, so binding to localhost is what closes them).

## Dashboard

https://199.231.191.239:5443 — nginx (`deploy/nginx-wazuh-dashboard.conf`) proxies to the
dashboard container, which listens on 127.0.0.1:5601 only. Self-signed certificate.
Platform admins see a "Wazuh Dashboard ↗" link in IntelData (`WAZUH_DASHBOARD_URL`).

## Accounts (Wazuh indexer, `config/wazuh_indexer/internal_users.yml`)

| User          | Role                         | Used by                                   |
|---------------|------------------------------|-------------------------------------------|
| `soc-admin`   | all_access                   | people: full dashboard access             |
| `soc-analyst` | readall + kibana_user        | people: read-only dashboard access        |
| `inteldata`   | readall                      | IntelData platform (alerts, vulnerabilities) |
| `admin`       | all_access (reserved)        | Wazuh manager / Filebeat, dashboard boot  |
| `kibanaserver`| kibana_server (reserved)     | dashboard service account                 |

The OpenSearch demo users (kibanaro, logstash, readall, snapshotrestore) are removed.
Wazuh API users `wazuh` and `wazuh-wui` have their own random passwords (`wazuh-wui` is
used by IntelData and the dashboard).

## Change or add a dashboard user's password

    cd /home/wazuh-docker/single-node
    docker exec -e P='NewStrongPass.123' single-node-wazuh.indexer-1 sh -c \
      'JAVA_HOME=/usr/share/wazuh-indexer/jdk bash /usr/share/wazuh-indexer/plugins/opensearch-security/tools/hash.sh -p "$P"'
    # put the hash in config/wazuh_indexer/internal_users.yml, then apply:
    docker exec single-node-wazuh.indexer-1 sh -c 'export JAVA_HOME=/usr/share/wazuh-indexer/jdk; bash /usr/share/wazuh-indexer/plugins/opensearch-security/tools/securityadmin.sh -f /usr/share/wazuh-indexer/opensearch-security/internal_users.yml -t internalusers -icl -nhnv -h localhost -p 9200 -cacert /usr/share/wazuh-indexer/certs/root-ca.pem -cert /usr/share/wazuh-indexer/certs/admin.pem -key /usr/share/wazuh-indexer/certs/admin-key.pem'

If you change `admin`, `kibanaserver` or `wazuh-wui`, also update `.env` and run
`docker compose up -d`; for `inteldata`/`wazuh-wui` also update Settings → Integrations
in IntelData.
