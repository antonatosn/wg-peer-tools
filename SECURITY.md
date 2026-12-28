# Security Policy

## Reporting a Vulnerability

If you discover a security vulnerability in `wg-peer-tools` (for example, improper file permissions, command injection, or key exposure), please report it privately using GitHub's **Private Vulnerability Reporting** feature under the repository's **Security** tab.

Please do **not** open a public issue for undisclosed security vulnerabilities.

## Security Design

* All WireGuard config files are written atomically using temporary files created with mode `0600` (`umask 077`).
* Live reloads (`wg syncconf`) pass stripped configurations via `/dev/stdin`, avoiding temporary plaintext key files on disk.
* `wg-peer-logger.sh` stores only non-secret connection metadata in `/run` (tmpfs) and logs to `authpriv.info`.
