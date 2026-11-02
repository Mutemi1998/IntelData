{% autoescape off %}#!/usr/bin/env bash
# IntelData — Wazuh agent installer for tenant group "{{ group }}".
# Single-use: this command stops working after one enrollment or after 1 hour.
set -euo pipefail

MANAGER="{{ manager }}"
VERSION="{{ version }}"
REGISTER_URL="{{ register_url }}"
CURL_OPTS=({{ curl_opts }})
NAME="${WAZUH_AGENT_NAME:-$(hostname -s)}"

say() { printf '\033[1;32m[IntelData]\033[0m %s\n' "$*"; }
die() { printf '\033[1;31m[IntelData]\033[0m %s\n' "$*" >&2; exit 1; }

[ "$(id -u)" -eq 0 ] || die "Run as root: pipe into 'sudo bash'."
command -v curl >/dev/null || die "curl is required."
command -v systemctl >/dev/null || die "systemd is required."

if [ -s /var/ossec/etc/client.keys ]; then
  say "An existing Wazuh agent key was found; it will be replaced."
  systemctl stop wazuh-agent 2>/dev/null || true
fi

say "Installing Wazuh agent ${VERSION} (manager ${MANAGER})..."
if command -v apt-get >/dev/null; then
  export DEBIAN_FRONTEND=noninteractive
  apt-get install -y -qq gnupg apt-transport-https >/dev/null
  curl -fsSL https://packages.wazuh.com/key/GPG-KEY-WAZUH | gpg --dearmor --yes -o /usr/share/keyrings/wazuh.gpg
  chmod 644 /usr/share/keyrings/wazuh.gpg
  echo "deb [signed-by=/usr/share/keyrings/wazuh.gpg] https://packages.wazuh.com/4.x/apt/ stable main" > /etc/apt/sources.list.d/wazuh.list
  apt-get update -qq
  WAZUH_MANAGER="$MANAGER" apt-get install -y -qq --allow-downgrades "wazuh-agent=${VERSION}-1" >/dev/null
  apt-mark hold wazuh-agent >/dev/null
elif command -v dnf >/dev/null || command -v yum >/dev/null; then
  PM=$(command -v dnf || command -v yum)
  rpm --import https://packages.wazuh.com/key/GPG-KEY-WAZUH
  printf '[wazuh]\nname=Wazuh\nbaseurl=https://packages.wazuh.com/4.x/yum/\ngpgcheck=1\ngpgkey=https://packages.wazuh.com/key/GPG-KEY-WAZUH\nenabled=1\n' > /etc/yum.repos.d/wazuh.repo
  WAZUH_MANAGER="$MANAGER" "$PM" install -y -q "wazuh-agent-${VERSION}-1"
else
  die "Unsupported OS: need apt (Debian/Ubuntu/Kali) or dnf/yum (RHEL family)."
fi

# Point at the manager and turn off self-enrollment: the key comes from IntelData.
sed -i "s|<address>.*</address>|<address>${MANAGER}</address>|" /var/ossec/etc/ossec.conf
sed -i '/<enrollment>/,/<\/enrollment>/ s|<enabled>.*</enabled>|<enabled>no</enabled>|' /var/ossec/etc/ossec.conf

say "Registering '${NAME}' with IntelData..."
KEY=$(curl "${CURL_OPTS[@]}" -fsS -X POST --data-urlencode "name=${NAME}" "$REGISTER_URL") \
  || die "Registration failed. The command may be used or expired; generate a new one."

printf '%s' "$KEY" | base64 -d > /var/ossec/etc/client.keys \
  || die "The platform returned an invalid key."
chown root:wazuh /var/ossec/etc/client.keys && chmod 640 /var/ossec/etc/client.keys

systemctl daemon-reload
systemctl enable --now wazuh-agent >/dev/null
systemctl restart wazuh-agent
say "Done. Agent '$(cut -d' ' -f2 /var/ossec/etc/client.keys)' should show as Active in IntelData within a minute."
{% endautoescape %}
