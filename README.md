# XraySubProxy

A local Xray-core gateway for sharing an HTTPS subscription across devices. Paste a provider subscription URL into the dashboard; each supported server becomes an **authenticated SOCKS5 endpoint on its own port**. Multiple clients can connect to the **same port and location concurrently**. Xray-core handles traffic directly; the Python dashboard is not on the data path.

## Docker Desktop and isolated Docker hosts

If the gateway starts but the host refuses connections, use Docker port publishing. Add these lines to the project `.env` on macOS or Linux, then run `docker compose up -d --build --force-recreate`. On Windows use a semicolon between the two file names.

```dotenv
COMPOSE_FILE=compose.yaml:compose.bridge.yaml
DASHBOARD_BIND=0.0.0.0
```

Open `http://<server-LAN-IP>:50870/` on a trusted network. This publishes the dashboard on all IPv4 interfaces. Set the bind to a specific host IP to restrict it. The bind variables control host port publishing in this mode. The container listens on all interfaces internally. Keep untrusted containers off its network. SOCKS and sharing default to host loopback. Docker reserves TCP ports 11080–11127 and 50871–50872 even when idle. If changing `BASE_PORT`, set `LAST_PORT` to 47 above it. The bundled host-network Caddy setup below assumes native Linux.

## Run with Docker Compose

Linux host networking keeps each location on its own port without pre-publishing up to 48 ports. Docker Engine with the Compose plugin is required.

1. Run `cp .env.example .env`. Each listener defaults to `127.0.0.1`. Set `GATEWAY_BIND` for SOCKS, `DASHBOARD_BIND` for administration and `SHARE_BIND` for the Caddy backends. Use a local IPv4 address or `0.0.0.0` for all IPv4 interfaces. No subnet setting is required. Restrict access with your firewall before enabling remote connections.
2. Set `HOST_UID` and `HOST_GID` in `.env` to your unprivileged Linux user and group IDs (`id -u` and `id -g`). Compose creates `./data` if needed. Before the gateway starts, a one-time container sets this directory to mode 700 and assigns it to those IDs. Use a dedicated directory. Existing files are left untouched, so keep the same IDs when upgrading.
3. `docker compose up -d --build`. Open `http://127.0.0.1:50870/` **on the server**, or forward it securely over SSH from your computer: `ssh -L 50870:127.0.0.1:50870 user@server`. Then open the same URL locally. Do not publish the dashboard via a reverse proxy.
4. In **Overview**, paste the entire HTTPS subscription link from your Xray client, including its private path and query token. Click **Import locations**. The dashboard opens **Locations** and shows how many entries were imported or skipped. Each location has a dedicated SOCKS5 port beginning at `BASE_PORT` (11080 by default), username `proxy`, and the password displayed in the dashboard. Multiple clients may use one port concurrently. Restrict those ports with a host firewall to your trusted subnet.

The Compose service restarts automatically, stores the subscription and shared password under `data/state.json`, and refreshes it every `REFRESH_MINUTES` (30 by default). The saved URL and server credentials are sensitive: protect and back up `data/` appropriately. A changed subscription restarts Xray and interrupts active sessions; a failed refresh keeps the last working configuration. The image downloads the official Xray-core release for linux/amd64 or linux/arm64 and verifies its pinned SHA-256 during the build. Host networking is Linux-specific. Check logs with `docker compose logs gateway` (provider URL and password are not logged). Stop with `docker compose down` (state remains on disk).

## Dashboard sign-in

The administration page is now separately password-protected even on loopback. On first startup, it creates a high-entropy administrator password in the private state directory as `dashboard-admin-password` (mode 600). On a local Docker host, the owner may read the file directly with `docker compose exec gateway cat /data/dashboard-admin-password`; never paste the password or terminal output into chat, logs, or Git. It is separate from the traffic credential. Sessions expire after four hours, are invalidated on sign-out or server restart, and failed sign-ins are throttled. Login does not change the existing bind address, network rules, or availability of the gateway. Use loopback or an encrypted SSH connection for management; do not expose the HTTP dashboard to untrusted networks. For direct access over a trusted VPN, set `DASHBOARD_BIND` to the gateway VPN address and open `http://<gateway-ip>:50870/` from the other PC. Use the actual IP in the browser. HTTP carries passwords and session cookies in cleartext.

## Run without Docker

Install the [official Xray-core binary](https://github.com/XTLS/Xray-core/releases) and put `xray` on your PATH (or pass `--xray /path/to/xray`). Python 3.10+ is required; no Python packages are needed. Run `python3 app.py`, open the local dashboard URL and import your subscription. For trusted LAN clients, pass `--bind 192.168.1.10`. Use `--dashboard-bind` and `--share-bind` for the dashboard and Caddy backends respectively. Use `--state-dir` for a private directory and `--refresh-minutes` to change the interval (5–1440 minutes). Default state path is `~/.local/share/xraysubproxy/state.json`, with mode 600 in a mode 700 directory.

By default SOCKS listeners bind to loopback and start at port 11080; `--base-port` changes this. The gateway imports up to 48 locations on consecutive ports. The password persists across restarts once a subscription has been imported. Xray's temporary config contains provider credentials, is created with owner-only permissions, and is deleted on shutdown. Never expose SOCKS directly to the public Internet: SOCKS authentication is **not encrypted on the LAN**. Use a trusted network or an encrypted tunnel for remote clients. The program validates the bind address but does not enforce firewall subnet rules.

Supported inputs: plain-text or base64 lists of `vless://`, `vmess://`, `trojan://`, and `ss://` links. Supported transports are TCP (including RAW), WebSocket, basic XHTTP and gRPC; supported TLS modes are TLS and Reality. Unsupported nodes are skipped and counted. Provider-specific JSON, Clash YAML, advanced plugin transports, and arbitrary Xray JSON are not accepted. VMess and Shadowsocks URI formats vary by provider; check that your provider exports compatible links. Insecure VLESS without transport security and `allowInsecure` are rejected. The importer verifies HTTPS certificates, pins the selected IP on each request, limits responses to 256 KiB and follows up to four HTTPS redirects. The status endpoint omits the provider URL and passwords.

For example, paste `https://provider.example:8443/sub/your-token?format=vless` with your provider’s actual hostname and private path. The gateway saves the original link for refreshes. No domain list or Docker restart is needed to change providers. Importing a new subscription replaces the previous one after validation.

Only import trusted links. The gateway tries public DNS answers first. Some VPNs return synthetic addresses in `240.0.0.0/4` that work only through the VPN. The importer accepts these DNS mappings for HTTPS hostnames, including redirects, and verifies the certificate against the hostname. Keep the original hostname and private path in the link. The gateway needs access to the same VPN route.

The original subscription host can also resolve to a LAN, carrier NAT or `198.18.0.0/15` address. Redirects to other hosts cannot use those private ranges. Loopback, link-local, multicast and limited broadcast addresses remain blocked.

To browse a website through an existing location, configure the client with the SOCKS5 address and credentials from **Locations** and enable remote DNS. Websites use the selected proxy by default. Enter a destination hostname in **Routing** only to override a rule.

Run tests: `python3 -m unittest discover -p 'test*.py'` and `python3 tests.py`. The old isolated HTTP fixture is still available as `python3 lab_app.py --seconds 1800`, and its bounded LAN preview is `lan_preview.py`; it never handles subscriptions. The `cloud/` directory is an informational landing page only; no subscription or credentials are sent to it.

## Manage traffic

- **Routing:** Add up to 100 rules, reorder them and apply. Adding the same target again changes its action. The first match wins for all listeners. Proxy preserves the client's selected port; unmatched traffic also uses that proxy. Block drops a connection. Direct uses the gateway's own connection and DNS, revealing its IP. Xray's Direct firewall rejects common private and loopback ranges; also enforce egress restrictions on the host. Use the pinned Xray version for firewall support. Only configure trusted providers and clients.
- **Matching:** `example.org` includes subdomains. Enable remote DNS (SOCKS5h) in clients to send names. IPv4/IPv6 addresses and CIDRs match IP requests, not domain lookups. No URL inspection, DNS interception or system-wide routing. Rules persist across subscription replacements. Applying changed rules restarts Xray and disconnects clients.
- **Requests:** Start capture to see the last 200 Xray connection decisions (not HTTP requests or delivery results). Filter by destination, port or action. Create a rule from a row, add it and apply. Capture is shared by local operators; obtain client consent. Xray stdout is drained privately, not saved. Stop erases the buffer; restarting the service also disables capture. Saved rules, unlike captured events, go to disk.
- **Updates:** The console polls every three seconds. Saving a subscription refresh interval overrides the startup default across restarts. Each startup, completed refresh or interval change schedules the next attempt. This updates the subscription, not the software or container.

## Share one HTTPS subscription with VPN clients

1. Point a dedicated DNS name (for example `vpn.example.org`) at the Caddy server. Allow inbound TCP 443 and, for certificate issuance, TCP 80. Keep the dashboard, feed and WebSocket ports off the public Internet. The included Caddy config issues a certificate automatically; do not use it if another service owns those ports.
2. Set `SHARE_DOMAIN=vpn.example.org` in `.env` and run `docker compose -f compose.yaml -f compose.https.yaml up -d --build`. Without Docker, run the gateway with `--share-domain vpn.example.org` and run Caddy with the same `SHARE_DOMAIN` and supplied configuration. Use the HTTPS link directly; HTTP redirects are disabled to avoid forwarding tokens sent over plaintext.
3. Import the upstream subscription in the local dashboard. In **Locations**, enable sharing, then **Copy HTTPS subscription**. In a client that supports base64 VLESS URI subscriptions (for example, a compatible v2rayN or Happ version), add the link as a subscription and refresh it to see all locations. For changes to the location list, refresh the feed in the client again.

The private link returns one TLS WebSocket profile per location. Each profile authenticates to **your gateway**, not the upstream provider, and uses the same routing policy as the SOCKS listener. Share only with trusted users; the link and downloaded profiles are credentials. Keep the feed path out of proxy/access logs. **Rotate link** replaces the link and credentials for every member; **Revoke access** disables them. A client with already-downloaded profiles must reimport after rotation. This is one shared feed, not a storefront or per-customer billing system.

### Caddy on another machine

Set `SHARE_DOMAIN` on both machines. On the gateway, set `SHARE_BIND=10.0.0.5` (replace with its VPN IP) or `SHARE_BIND=0.0.0.0` and run `docker compose up -d --build`. Allow TCP 50871 and 50872 only from the Caddy machine. TLS terminates at Caddy, so use a trusted private network or encrypted tunnel between machines.

On the Caddy machine, set `GATEWAY_HOST=10.0.0.5` to the reachable gateway IP in `.env` and run `docker compose -f compose.https.yaml up -d`. For standalone Caddy, pass both variables in its environment when loading the supplied Caddyfile.
