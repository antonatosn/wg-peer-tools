#!/usr/bin/env bash
set -euo pipefail

if [ "$(id -u)" -ne 0 ]; then
  echo "Error: run as root" >&2
  exit 1
fi

SCRIPT_DIR=$(cd "$(dirname "$0")" && pwd)

install -m 750 -o root -g root "$SCRIPT_DIR/wg-peer" /usr/local/sbin/wg-peer
install -m 750 -o root -g root "$SCRIPT_DIR/wg-peer-logger.sh" /usr/local/sbin/wg-peer-logger.sh
install -m 644 -o root -g root "$SCRIPT_DIR/systemd/wg-peer-logger.service" /etc/systemd/system/wg-peer-logger.service
install -m 644 -o root -g root "$SCRIPT_DIR/systemd/wg-peer-logger.timer" /etc/systemd/system/wg-peer-logger.timer

if [ ! -f /etc/wireguard/wg-peer.conf ]; then
  install -m 600 -o root -g root "$SCRIPT_DIR/wg-peer.conf.example" /etc/wireguard/wg-peer.conf
  echo "Created /etc/wireguard/wg-peer.conf — edit ENDPOINT before adding peers."
fi

systemctl daemon-reload
systemctl enable --now wg-peer-logger.timer

echo "Installed wg-peer and enabled wg-peer-logger.timer."
