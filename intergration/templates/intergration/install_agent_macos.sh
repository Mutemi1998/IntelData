{% autoescape off %}#!/usr/bin/env bash
# IntelData — Wazuh agent installer for macOS, tenant group "{{ group }}".
# Single-use: this command stops working after one enrollment or after 1 hour.
set -euo pipefail

MANAGER="{{ manager }}"
VERSION="{{ version }}"
REGISTER_URL="{{ register_url }}"
CURL_OPTS=({{ curl_opts }})
NAME="${WAZUH_AGENT_NAME:-$(hostname -s)}"
OSSEC=/Library/Ossec

say() { printf '\033[1;32m[IntelData]\033[0m %s\n' "$*"; }
die() { printf '\033[1;31m[IntelData]\033[0m %s\n' "$*" >&2; exit 1; }

[ "$(uname -s)" = "Darwin" ] || die "This installer is for macOS."
[ "$(id -u)" -eq 0 ] || die "Run as root: pipe into 'sudo bash'."

case "$(uname -m)" in
  arm64)  ARCH=arm64 ;;
  x86_64) ARCH=intel64 ;;
  *) die "Unsupported CPU: $(uname -m)" ;;
esac

if [ -s "$OSSEC/etc/client.keys" ]; then
  say "An existing Wazuh agent key was found; it will be replaced."
  "$OSSEC/bin/wazuh-control" stop >/dev/null 2>&1 || true
fi

TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
PKG="$TMP/wazuh-agent.pkg"

say "Downloading Wazuh agent ${VERSION} (${ARCH})..."
curl -fsSL -o "$PKG" "https://packages.wazuh.com/4.x/macos/wazuh-agent-${VERSION}-1.${ARCH}.pkg"
pkgutil --check-signature "$PKG" | grep -q "Wazuh" \
  || die "The downloaded package is not signed by Wazuh; aborting."

say "Installing (manager ${MANAGER})..."
echo "WAZUH_MANAGER='${MANAGER}'" > /tmp/wazuh_envs
installer -pkg "$PKG" -target / >/dev/null
rm -f /tmp/wazuh_envs

# Point at the manager and turn off self-enrollment: the key comes from IntelData.
sed -i '' "s|<address>.*</address>|<address>${MANAGER}</address>|" "$OSSEC/etc/ossec.conf"
sed -i '' '/<enrollment>/,/<\/enrollment>/ s|<enabled>.*</enabled>|<enabled>no</enabled>|' "$OSSEC/etc/ossec.conf"

say "Registering '${NAME}' with IntelData..."
KEY=$(curl "${CURL_OPTS[@]}" -fsS -X POST --data-urlencode "name=${NAME}" "$REGISTER_URL") \
  || die "Registration failed. The command may be used or expired; generate a new one."

printf '%s' "$KEY" | base64 -D > "$OSSEC/etc/client.keys" \
  || die "The platform returned an invalid key."
chown root:wazuh "$OSSEC/etc/client.keys" && chmod 640 "$OSSEC/etc/client.keys"

"$OSSEC/bin/wazuh-control" restart >/dev/null
say "Done. Agent '$(cut -d' ' -f2 "$OSSEC/etc/client.keys")' should show as Active in IntelData within a minute."
{% endautoescape %}
