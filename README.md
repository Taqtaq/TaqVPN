# TaqVPN — free VPN beta

An open-source, approval-only VPN service prototype. WireGuard provides the encrypted tunnel; Python provides registration and local administration. This is a learning/portfolio project, not an anonymous public relay or production-ready privacy service.

## How it works

1. A visitor generates a private/public key pair in the official WireGuard client and requests access on the registration page with their **public** key only.
2. The page returns a private random status token. The database holds only its SHA-256 digest. The token is not an authentication key for VPN traffic.
3. An administrator reviews the request locally, provisions a unique tunnel IP, and explicitly applies the server config.
4. After activation the visitor gets the public profile settings. They keep their original private key on their own device.
5. Revocation removes the peer from the server. The administrator must sync the running WireGuard interface before marking revocation finished.

There are at most ten outstanding approved/active/revoking beta requests and 50 pending requests. Pending requests expire after 24 hours; public POST requests have a per-IP rate limit of 3/min and a total limit of 60/min. No payment, user password, account data, browsing history, or private client key is requested. There is no public admin endpoint. The HTTPS portal reads only the registration database, not the private WireGuard state.

## Architecture

    Browser --> HTTPS (Caddy) --> local Python portal --> SQLite request DB
                                       ^
                                       | local administrator approval CLI
                                       v
                            private WireGuard config/state
                                       |
    Official WireGuard client --> UDP 51820 --> dedicated Linux VPS --> internet

The source is MIT-licensed. WireGuard is a separate, existing open-source project; this project does not implement cryptography itself.

## Try locally (no VPN changes)

Python 3.10+ is needed. No third-party Python dependencies.

    python3 -B -m unittest discover -s tests -v
    python3 portal.py --db ./demo-db/beta.db serve

Open http://127.0.0.1:8080/ to see the registration page. Stop with Ctrl+C. You can submit a public key from your own WireGuard app; this local demo does not connect a VPN. The server command binds only to loopback. Do not expose its development HTTP port directly to the Internet.

The tests cover file permissions, key/input validation, duplicate keys, peer assignment, request lifecycle, revocation, queue capacity, rate limits, firewall generation and real local HTTP requests. Key generation is mocked in tests; actual WireGuard tunnel, live nftables rules, HTTPS deployment and mobile client connectivity require a dedicated Linux VPS and have not been tested here.

## Deploy

Read [DEPLOY_RU.md](DEPLOY_RU.md). It covers Ubuntu VPS setup, Caddy TLS, WireGuard, the restricted firewall, separate service users and a safe first beta run. Do not deploy to a personal laptop, university network, shared production server or a server whose network/firewall you cannot safely change.

### Limitations before production

- IPv4 internet gateway only. Client settings include IPv6 default routes to prevent intentional IPv6 bypass, but mobile/desktop leak checks and kill-switch settings are required per device. This does not guarantee that the OS or DNS cannot leak.
- Single gateway and one admin, no payment or automated e-mail. Request token is the only way to retrieve status. Keep it private; lost tokens require admin action.
- No bandwidth metering, quotas or automated abuse detection. Approve known users only for beta; monitor resource usage and the VPS provider's abuse policy. Public free VPN capacity can cost money.
- Existing server/provider firewalls may block intended forwarding or broaden public service exposure. Use dedicated infrastructure, restrict SSH to admin IP, open only UDP WireGuard and TCP 80/443 for registration, and verify live rules before approving anyone.
- The app rate limiter is intentionally in-memory and resets on restart. Internet-scale abuse resistance, independent security audit, backups, privacy policy/terms, and provider capacity review are required before broad public launch.
- Request records contain a device label, public key, token digest, status and created time; the portal does not log IP addresses, but the operating system, provider, DNS and reverse proxy may retain metadata. No promises of anonymity or "no logs".

References: [WireGuard Quick Start](https://www.wireguard.com/quickstart/), [Ubuntu default gateway guide](https://ubuntu.com/server/docs/wireguard-vpn-defaultgw/), [Ubuntu WireGuard security tips](https://ubuntu.com/server/docs/how-to/wireguard-vpn/security-tips/).
