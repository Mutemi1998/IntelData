{% autoescape off %}#!/usr/bin/env bash
# IntelData — Wazuh agent installer for tenant group "{{ group }}".
# Single-use: this command stops working after one enrollment or after 1 hour.
set -euo pipefail

# Wrapped in main() so bash reads the whole script before running it: a
# command that reads stdin cannot swallow the rest of a piped script.
main() {

MANAGER="{{ manager }}"
VERSION="{{ version }}"
REGISTER_URL="{{ register_url }}"
CURL_OPTS=({{ curl_opts }})
NAME="${WAZUH_AGENT_NAME:-$(hostname -s)}"

say() { printf '\033[1;32m[IntelData]\033[0m %s\n' "$*"; }
die() { printf '\033[1;31m[IntelData]\033[0m %s\n' "$*" >&2; exit 1; }
trap 'printf "\033[1;31m[IntelData]\033[0m Failed at line %s: %s\n" "$LINENO" "$BASH_COMMAND" >&2' ERR

[ "$(id -u)" -eq 0 ] || die "Run as root: pipe into 'sudo bash'."
command -v curl >/dev/null || die "curl is required."
command -v systemctl >/dev/null || die "systemd is required."

if [ -s /var/ossec/etc/client.keys ]; then
  say "An existing Wazuh agent key was found; it will be replaced."
  systemctl stop wazuh-agent 2>/dev/null || true
fi

# A different agent version leaves behind an ossec.conf the new version may
# not understand (e.g. 4.12+ syscollector <users>/<groups> tags break 4.9),
# so remove it completely and install fresh.
if command -v dpkg-query >/dev/null && INSTALLED=$(dpkg-query -W -f='${Version}' wazuh-agent 2>/dev/null) \
   && [ -n "$INSTALLED" ] && [ "$INSTALLED" != "${VERSION}-1" ]; then
  say "Replacing existing Wazuh agent ${INSTALLED} with ${VERSION}..."
  systemctl stop wazuh-agent 2>/dev/null || true
  apt-mark unhold wazuh-agent >/dev/null 2>&1 || true
  DEBIAN_FRONTEND=noninteractive apt-get purge -y -qq wazuh-agent >/dev/null
  rm -rf /var/ossec
elif command -v rpm >/dev/null && INSTALLED=$(rpm -q --qf '%{VERSION}-%{RELEASE}' wazuh-agent 2>/dev/null) \
   && [ "$INSTALLED" != "${VERSION}-1" ]; then
  say "Replacing existing Wazuh agent ${INSTALLED} with ${VERSION}..."
  systemctl stop wazuh-agent 2>/dev/null || true
  rpm -e wazuh-agent >/dev/null
  rm -rf /var/ossec
fi

say "Installing Wazuh agent ${VERSION} (manager ${MANAGER})..."
if command -v apt-get >/dev/null; then
  export DEBIAN_FRONTEND=noninteractive
  apt-get update -qq
  apt-get install -y -qq curl gnupg procps >/dev/null
  curl -fsSL https://packages.wazuh.com/key/GPG-KEY-WAZUH | gpg --dearmor --yes -o /usr/share/keyrings/wazuh.gpg
  chmod 644 /usr/share/keyrings/wazuh.gpg
  echo "deb [signed-by=/usr/share/keyrings/wazuh.gpg] https://packages.wazuh.com/4.x/apt/ stable main" > /etc/apt/sources.list.d/wazuh.list
  apt-get update -qq
  WAZUH_MANAGER="$MANAGER" apt-get install -y -qq --allow-downgrades \
    -o Dpkg::Options::=--force-confnew -o Dpkg::Options::=--force-confmiss "wazuh-agent=${VERSION}-1" >/dev/null
  apt-mark hold wazuh-agent >/dev/null
elif command -v dnf >/dev/null || command -v yum >/dev/null; then
  PM=$(command -v dnf || command -v yum)
  rpm --import https://packages.wazuh.com/key/GPG-KEY-WAZUH
  printf '[wazuh]\nname=Wazuh\nbaseurl=https://packages.wazuh.com/4.x/yum/\ngpgcheck=1\ngpgkey=https://packages.wazuh.com/key/GPG-KEY-WAZUH\nenabled=1\n' > /etc/yum.repos.d/wazuh.repo
  WAZUH_MANAGER="$MANAGER" "$PM" install -y -q procps-ng "wazuh-agent-${VERSION}-1"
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
}
main "$@" </dev/null
{% endautoescape %}
