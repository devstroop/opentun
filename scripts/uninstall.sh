#!/usr/bin/env bash
set -euo pipefail

PREFIX="${PREFIX:-/usr/local}"
CONFIG_DIR="${CONFIG_DIR:-/etc/opentun}"
SYSTEMD_DIR="${SYSTEMD_DIR:-/etc/systemd/system}"

if [ "$(id -u)" -ne 0 ]; then
  echo "uninstall.sh must be run as root" >&2
  exit 1
fi

systemctl disable --now opentun-edge opentun-origin opentun-client 2>/dev/null || true
rm -f "${SYSTEMD_DIR}/opentun-edge.service" "${SYSTEMD_DIR}/opentun-origin.service" "${SYSTEMD_DIR}/opentun-client.service"
systemctl daemon-reload

rm -f "${PREFIX}/bin/opentun-edge" "${PREFIX}/bin/opentun-origin" "${PREFIX}/bin/opentun-client"
echo "Binaries and units removed. Config left in ${CONFIG_DIR}."
