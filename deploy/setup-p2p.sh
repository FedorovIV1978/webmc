#!/usr/bin/env bash
# Setup direct host-to-host rsync (P2P) between mc-web SSH servers.
# Run on the mc-web host as root. Requires root SSH key access to the listed hosts.
# The dedicated P2P key is separate from the main mcweb key and can be revoked independently.
set -euo pipefail

MCWEB_KEY="${MCWEB_KEY:-/root/.ssh/mcweb_id_ed25519}"
P2P_KEY="${P2P_KEY:-/root/.ssh/mcweb-p2p_ed25519}"
# "user@host:port" entries reachable from each other
# Replace with your own hosts before running (example entries below).
P2P_HOSTS=(
  "root@127.0.0.1:22"
  "root@host1.example.com:22"
  "root@host2.example.com:22"
)

ssh_cmd() {
  local target="$1"; shift
  ssh -o BatchMode=yes -o StrictHostKeyChecking=no -o ConnectTimeout=10 \
      -i "$MCWEB_KEY" "$target" "$@"
}

if [ ! -f "$P2P_KEY" ]; then
  ssh-keygen -t ed25519 -N "" -f "$P2P_KEY" -C "mcweb-p2p" >/dev/null
fi
PUB="$(cat "${P2P_KEY}.pub")"
PRIV="$(cat "$P2P_KEY")"

for entry in "${P2P_HOSTS[@]}"; do
  user="${entry%@*}"; rest="${entry#*@}"
  host="${rest%:*}"; port="${rest##*:}"
  echo "--- $user@$host:$port"
  ssh_cmd -p "$port" "${user}@${host}" bash -s -- "$PUB" "$PRIV" <<'EOF'
set -e
PUB="$1"; PRIV="$2"
mkdir -p /root/.ssh && chmod 700 /root/.ssh
grep -qF "$PUB" /root/.ssh/authorized_keys 2>/dev/null || printf '%s\n' "$PUB" >> /root/.ssh/authorized_keys
chmod 600 /root/.ssh/authorized_keys
printf '%s\n' "$PRIV" > /root/.ssh/mcweb-p2p_ed25519
chmod 600 /root/.ssh/mcweb-p2p_ed25519
DEBIAN_FRONTEND=noninteractive apt-get install -y -qq rsync >/dev/null 2>&1 || true
command -v rsync
EOF
done

echo "P2P key installed. P2P_SELF_HOST can be set via env if mc-web host 127.0.0.1 should map to another IP."
