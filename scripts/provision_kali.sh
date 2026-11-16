#!/usr/bin/env bash
# One-time provisioning of the Linux VM (tested on Kali rolling / Debian 12+).
# Installs packages, a pinned Go toolchain, a Python venv, and sysctl settings.
# Does NOT run apt full-upgrade, so the kernel stays the one recorded in
# results/env.txt.
#
# usage: sudo scripts/provision_kali.sh
set -euo pipefail

GO_VERSION=${GO_VERSION:-1.27.3}
REPO_DIR=$(cd "$(dirname "$0")/.." && pwd)
RUN_USER=${SUDO_USER:-$(id -un)}

[[ $EUID -eq 0 ]] || { echo "run with sudo" >&2; exit 1; }

echo "== packages"
export DEBIAN_FRONTEND=noninteractive
echo "wireshark-common wireshark-common/install-setuid boolean true" | debconf-set-selections
apt-get update -q
apt-get install -y -q --no-install-recommends \
  iproute2 iputils-ping ethtool iperf3 tcpdump tshark jq make git curl ca-certificates \
  python3 python3-venv python3-pip kmod

echo "== kernel modules"
modprobe sch_netem
modprobe veth
echo -e "sch_netem\nveth" > /etc/modules-load.d/pqquic.conf

echo "== sysctl (quic-go recommends >= 7.5 MB UDP buffers)"
cat > /etc/sysctl.d/99-pqquic.conf <<'EOF'
net.core.rmem_max = 7500000
net.core.wmem_max = 7500000
EOF
sysctl -q --system

echo "== Go $GO_VERSION"
arch=$(dpkg --print-architecture)   # amd64 / arm64
if [[ ! -x /usr/local/go/bin/go ]] || [[ $(/usr/local/go/bin/go env GOVERSION) != "go$GO_VERSION" ]]; then
  tarball="go${GO_VERSION}.linux-${arch}.tar.gz"
  want=$(curl -fsSL "https://go.dev/dl/?mode=json&include=all" \
    | jq -r --arg f "$tarball" '.[].files[] | select(.filename==$f) | .sha256')
  [[ -n $want ]] || { echo "no checksum for $tarball on go.dev" >&2; exit 1; }
  tmp=$(mktemp -d)
  curl -fsSL -o "$tmp/$tarball" "https://go.dev/dl/$tarball"
  echo "$want  $tmp/$tarball" | sha256sum -c -
  rm -rf /usr/local/go
  tar -C /usr/local -xzf "$tmp/$tarball"
  rm -rf "$tmp"
fi
ln -sf /usr/local/go/bin/go /usr/local/bin/go
ln -sf /usr/local/go/bin/gofmt /usr/local/bin/gofmt
go version

echo "== Python venv"
sudo -u "$RUN_USER" python3 -m venv "$REPO_DIR/.venv"
sudo -u "$RUN_USER" "$REPO_DIR/.venv/bin/pip" install -q --upgrade pip
sudo -u "$RUN_USER" "$REPO_DIR/.venv/bin/pip" install -q -r "$REPO_DIR/requirements.txt"

echo "== let $RUN_USER capture without root"
usermod -aG wireshark "$RUN_USER" || true

echo "== record environment"
mkdir -p "$REPO_DIR/results"
"$REPO_DIR/scripts/record_env.sh" > "$REPO_DIR/results/env.txt"
chown -R "$RUN_USER": "$REPO_DIR/results"
cat "$REPO_DIR/results/env.txt"
echo "provisioning done"
