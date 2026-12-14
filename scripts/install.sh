#!/usr/bin/env bash
set -euo pipefail

PREFIX="${PREFIX:-/usr/local}"
CONFIG_DIR="${CONFIG_DIR:-/etc/opentun}"
SYSTEMD_DIR="${SYSTEMD_DIR:-/etc/systemd/system}"

if [ "$(id -u)" -ne 0 ]; then
  echo "install.sh must be run as root" >&2
  exit 1
fi

echo "Building release binaries..."
# Build as the invoking (non-root) user when possible so target/ is not
# left root-owned. Building the whole workspace also builds opentun-k8s.
if [ -n "${SUDO_USER:-}" ] && [ "${SUDO_USER}" != "root" ]; then
  # Repair ownership left behind by an earlier root-run build so the
  # non-root build can update Cargo artifacts.
  if [ -d target ]; then
    chown -R "${SUDO_USER}" target
  fi
  sudo -u "${SUDO_USER}" cargo build --release -p opentun-control -p opentun-edge -p opentun-origin -p opentun-client -p opentun-k8s --no-default-features --features production
else
  cargo build --release -p opentun-control -p opentun-edge -p opentun-origin -p opentun-client -p opentun-k8s --no-default-features --features production
fi

echo "Creating opentun user..."
if ! id -u opentun >/dev/null 2>&1; then
  useradd --system --home /var/lib/opentun --create-home --shell /usr/sbin/nologin opentun
fi

echo "Installing binaries..."
install -m 0755 target/release/opentun-control "${PREFIX}/bin/opentun-control"
install -m 0755 target/release/opentun-edge    "${PREFIX}/bin/opentun-edge"
install -m 0755 target/release/opentun-origin "${PREFIX}/bin/opentun-origin"
install -m 0755 target/release/opentun-client "${PREFIX}/bin/opentun-client"
if [ -f target/release/opentun-k8s ]; then
  install -m 0755 target/release/opentun-k8s "${PREFIX}/bin/opentun-k8s"
fi

echo "Installing config directory..."
mkdir -p "${CONFIG_DIR}"
if [ ! -f "${CONFIG_DIR}/edge.toml" ]; then
  install -m 0640 examples/edge.toml "${CONFIG_DIR}/edge.toml"
fi
if [ ! -f "${CONFIG_DIR}/origin.toml" ]; then
  install -m 0640 examples/origin.toml "${CONFIG_DIR}/origin.toml"
fi
if [ ! -f "${CONFIG_DIR}/client.toml" ]; then
  install -m 0640 examples/client.toml "${CONFIG_DIR}/client.toml"
fi
chown -R opentun:opentun "${CONFIG_DIR}"

echo "Installing systemd units..."
install -m 0644 systemd/opentun-control.service "${SYSTEMD_DIR}/opentun-control.service"
install -m 0644 systemd/opentun-edge.service    "${SYSTEMD_DIR}/opentun-edge.service"
install -m 0644 systemd/opentun-origin.service   "${SYSTEMD_DIR}/opentun-origin.service"
install -m 0644 systemd/opentun-client.service   "${SYSTEMD_DIR}/opentun-client.service"
if [ -f target/release/opentun-k8s ]; then
  install -m 0644 systemd/opentun-k8s.service "${SYSTEMD_DIR}/opentun-k8s.service"
fi
systemctl daemon-reload

echo "Done. Enable services with:"
echo "  systemctl enable --now opentun-control"
echo "  systemctl enable --now opentun-edge"
echo "  systemctl enable --now opentun-origin"
echo "  systemctl enable --now opentun-client"
if [ -f "${PREFIX}/bin/opentun-k8s" ]; then
  echo "  systemctl enable --now opentun-k8s"
fi
