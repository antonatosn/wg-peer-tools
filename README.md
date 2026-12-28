# wg-peer-tools

[![CI](https://github.com/antonatosn/wg-peer-tools/actions/workflows/ci.yml/badge.svg)](https://github.com/antonatosn/wg-peer-tools/actions/workflows/ci.yml)
[![CodeQL](https://github.com/antonatosn/wg-peer-tools/actions/workflows/codeql.yml/badge.svg)](https://github.com/antonatosn/wg-peer-tools/actions/workflows/codeql.yml)
[![Coverage](https://img.shields.io/badge/coverage-97%25-brightgreen)](https://github.com/antonatosn/wg-peer-tools/actions/workflows/ci.yml)
[![Python](https://img.shields.io/badge/python-3.10%2B-blue)](https://www.python.org/)
[![Dependencies](https://img.shields.io/badge/dependencies-stdlib%20only-brightgreen)](#requirements)
[![License: MIT](https://img.shields.io/github/license/antonatosn/wg-peer-tools)](LICENSE)

Lightweight, zero-dependency Linux CLI and systemd audit logger for managing WireGuard server peers without manually editing `wg0.conf`.

## Features

* **`wg-peer`** (Python 3 stdlib only):
  * Full peer lifecycle: `add`, `disconnect` / `disable`, `enable` / `connect`, `revoke` / `rotate`, `delete` / `remove`, `list`, and `qr`.
  * Automatic IPv4 allocation from the `[Interface]` subnet in `wg0.conf` (never collides with active or temporarily disconnected peers).
  * Unique per-peer `PresharedKey` (`wg genpsk`) for post-quantum defense in depth.
  * Hitless live sync via `wg syncconf <iface> /dev/stdin` (AppArmor-safe, no plaintext key temp files).
  * Atomic `0600` file writes and instant terminal QR export via `qrencode`.
* **`wg-peer-logger.sh`** + **`systemd/`**:
  * Lightweight 1-minute systemd timer that tracks handshakes in tmpfs (`/run`).
  * Logs `CONNECTED`, `IP_CHANGED`, and `DISCONNECTED` (with session RX/TX byte deltas) to syslog (`authpriv.info`, tag `wireguard-audit`), resolving friendly peer names from `# <name>` comments in `wg0.conf`.

## Requirements

* Linux with WireGuard (`wireguard-tools`) configured at `/etc/wireguard/wg0.conf`
* Python 3 (standard library only)
* `qrencode` (optional, for terminal QR codes)

## Installation

```bash
sudo ./install.sh
```

Edit `/etc/wireguard/wg-peer.conf` and set your public WireGuard endpoint:

```ini
IFACE=wg0
ENDPOINT=vpn.example.com:51820
CLIENT_ALLOWED_IPS=0.0.0.0/0
# CLIENT_DNS=1.1.1.1
PERSISTENT_KEEPALIVE=25
```

> The VPN subnet, server IP, listen port, and server public key are automatically read from `[Interface]` in `/etc/wireguard/wg0.conf`.

## Usage

### Manage Peers (`wg-peer`)

```bash
# List peers, live status (online/offline/disabled), IPs, PSK, and endpoint
sudo wg-peer list

# Add a new peer (auto-assigns next free IP, generates keys + PSK, syncs live, prints QR)
sudo wg-peer add laptop
sudo wg-peer add phone --ip 10.200.0.10

# Temporarily disconnect/disable a peer immediately (keeps IP reserved and client .conf intact)
sudo wg-peer disconnect phone

# Re-enable a disconnected peer without re-importing
sudo wg-peer enable phone

# Revoke old keys/PSK immediately and issue fresh credentials on the same IP
sudo wg-peer revoke phone

# Permanently delete a peer, kick active session, free its IP, and remove its client .conf
sudo wg-peer delete phone

# Display a peer's QR code
sudo wg-peer qr laptop
```

Override defaults per invocation via `--iface`, `--endpoint`, `--no-qr`, or environment variables (`WG_IFACE`, `WG_ENDPOINT`, `WG_DIR`, `WG_PEER_CONFIG`).

### View Audit Logs (`wg-peer-logger`)

```bash
journalctl -t wireguard-audit
grep wireguard-audit /var/log/auth.log
```

## Running Tests & Coverage

Run all unit tests (zero external dependencies):

```bash
python3 -m unittest discover -s tests -v
```

Check line coverage (CI enforces `>= 80%`):

```bash
pip install coverage
coverage run --include="*/wg-peer" -m unittest discover -s tests -v
coverage report -m --fail-under=80
```

## Security

See [SECURITY.md](SECURITY.md) for vulnerability reporting and security design details. Once a client config is imported on a device, you may remove `/etc/wireguard/<name>.conf` from the server if you prefer not to retain client private keys (`wg-peer revoke <name>` can always issue fresh credentials later on the same IP).

## License

[MIT](LICENSE)
