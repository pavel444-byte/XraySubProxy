# XraySubProxy

A local Xray-core gateway for sharing HTTPS subscriptions across devices. Paste one or more provider subscription URLs into the dashboard; each supported server becomes an **authenticated SOCKS5 endpoint on its own port**. Multiple clients can connect to the **same port and location concurrently**. Xray-core handles traffic directly; the Python dashboard is not on the data path.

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

## Multiple subscriptions

In **Overview**, paste several full HTTPS URLs at once (one per line) or use **Add another URL**. Importing adds to the saved list by default. URLs stay masked. Device registration and plain VLESS options apply to every link in that batch; add links separately for different options. A batch must fit the 32 KiB request limit and the combined 48-location limit. If any link fails, the gateway keeps the previous list. Provider-side registrations cannot be undone.

**Locations** shows each subscription number. In **Routing**, select the subscription, check its ports, edit the rules and click **Apply rules** before switching. Rules cover only its SOCKS listeners and corresponding shared VLESS users. New subscriptions start with no rules; the primary retains existing rules and shared profile IDs. Identical locations in different subscriptions get separate ports and sharing identities. Sharing still publishes **all** locations.

Refresh uses one schedule. A failed provider fetch keeps that subscription’s last working list while others update. If the combined result exceeds capacity or Xray fails, the entire change is rejected. **Recheck ports after changes**: ports are assigned consecutively and can move between subscriptions when lists change. Remove additional subscriptions in **Routing** before switching to manual profiles. Switching from manual profiles to URLs replaces those profiles.

The authenticated dashboard API accepts `{"urls":["https://one.example/sub","https://two.example/sub"]}` on `POST /api/import`. The original `url` field still replaces the primary only. Use a `subscriptions[].id` from `/api/status` as `subscription` alongside `routes` on `POST /api/settings` (defaults to primary), or on `POST /api/remove` for an additional subscription. Status never returns saved URLs.

## Subscription formats

Paste the full provider HTTPS URL in **Overview**. The importer recognizes both plain and Base64 versions of these formats.

- **Happ / Xray JSON** supports single profiles, arrays and consecutive JSON profiles. The gateway extracts VLESS endpoints from flat settings and older `settings.vnext[].users[]` entries. It preserves location names, TLS server names, WebSocket paths and hosts, and gRPC service names, authority and multi-mode settings. The gateway supplies its own listeners, routing and DNS. Provider routing rules, automatic server selection, scripts and local file references are never installed.
- **Link lists** support `vless://`, `vmess://`, `trojan://` and `ss://`. VMess and Shadowsocks formats vary by provider. Clash YAML and advanced plugin transports are unsupported.

### When Happ shows locations but the gateway receives a placeholder

Some providers return a notice disguised as a VLESS server when a device needs registration or a subscription is unavailable. Enabling unencrypted VLESS won't turn a notice into a working server. If the response has no usable locations, the gateway tries the same URL once with a Happ-compatible User-Agent and remembers the successful format for refreshes. An explicit device refusal stops the request and displays the reason.

1. If your provider supports device registration and your plan has a free slot, open **Overview → Subscription URL**, paste the full link, select **Register this gateway** and import. This may use one device slot. Leave **Allow unencrypted VLESS** off for TLS and REALITY.
2. If the provider reports a full device list, manage your registered devices in the provider account. If the notice continues, check whether the subscription is active and the provider supports your gateway.
3. If your provider allows exports, **Overview → Paste or upload profiles** accepts VLESS links, Base64 lists or Xray JSON as text or a UTF-8 file up to 2 MiB. A successful manual import replaces the saved URL and stops automatic refreshes. Reimport to update those locations. Existing sharing stays enabled if you had it turned on. Failed imports keep the previous configuration.

Registration is optional and follows the [HWID device header convention](https://github.com/remnawave/panel/blob/main/docs/features/hwid-device-limit.md). The gateway sends a stable identifier, OS name and the model name `XraySubProxy` only to the original HTTPS host and port, including on refresh. Each provider origin gets its own identifier. Keep `data/gateway-device-key` with your private state when moving or restoring the gateway. Losing it can cause the provider to count the gateway as a new device. Changing the import or removing local data does not free a device slot at the provider.

### VLESS connections to the provider

**Locations** shows the transport and security mode for each VLESS server. These settings apply between the gateway and provider. The link you share with your VPN app continues to use WebSocket over TLS.

| Mode | Supported profiles |
| --- | --- |
| TLS | TCP/RAW, WebSocket, gRPC, HTTPUpgrade and basic XHTTP/SplitHTTP with certificate verification |
| REALITY | TCP/RAW, gRPC and basic XHTTP, including Vision on TCP. The importer accepts `publicKey` and `password` in Xray JSON and `pbk` in links. |
| VLESS Encryption | Standard single-key Xray `mlkem768x25519plus` profiles, including those with `security=none` |
| Unencrypted | Off by default. To allow plain VLESS on a trusted network, open **Overview → VLESS import options**, check **Allow unencrypted VLESS** and import the link. |

Plain VLESS can expose credentials, destinations and unencrypted application data on the way to the provider. The opt-in persists for refreshes of that subscription and resets for each new import. It never disables certificate verification. Leave it off for TLS or REALITY profiles, even if their VLESS `encryption` field says `none`.

The importer skips unsupported entries, counts duplicates and rejects feeds with more than 48 supported locations. HTTPS responses are limited to 2 MiB to accommodate multi-location JSON. The importer verifies certificates, pins each resolved address and follows up to four HTTPS redirects. The status endpoint omits the provider URL and passwords.

For example, paste `https://provider.example:8443/sub/your-token?format=vless` with your provider’s actual hostname and private path. The gateway saves the original link for refreshes. No domain list or Docker restart is needed to change providers. Use **Replace primary link** to change the original URL while keeping its rules.

Only import trusted links. The gateway tries public DNS answers first. Some VPNs return synthetic addresses in `240.0.0.0/4` that work only through the VPN. The importer accepts these DNS mappings for HTTPS hostnames, including redirects, and verifies the certificate against the hostname. Keep the original hostname and private path in the link. The gateway needs access to the same VPN route.

The original subscription host can also resolve to a LAN, carrier NAT or `198.18.0.0/15` address. Redirects to other hosts cannot use those private ranges. Loopback, link-local, multicast and limited broadcast addresses remain blocked.

To browse a website through an existing location, configure the client with the SOCKS5 address and credentials from **Locations** and enable remote DNS. Websites use the selected proxy by default. Enter a destination hostname in **Routing** only to override a rule.

Run tests: `python3 -m unittest discover -p 'test*.py'` and `python3 tests.py`. The old isolated HTTP fixture is still available as `python3 lab_app.py --seconds 1800`, and its bounded LAN preview is `lan_preview.py`; it never handles subscriptions. The `cloud/` directory is an informational landing page only; no subscription or credentials are sent to it.

## Manage traffic

- **Routing:** Add up to 100 rules per subscription, reorder them and apply. Adding the same target again changes its action. The first match wins for all listeners. Proxy preserves the client's selected port; unmatched traffic also uses that proxy. Block drops a connection. Direct uses the gateway's own connection and DNS, revealing its IP. Xray's Direct firewall rejects common private and loopback ranges; also enforce egress restrictions on the host. Use the pinned Xray version for firewall support. Only configure trusted providers and clients.
- **Matching:** `example.org` includes subdomains. Enable remote DNS (SOCKS5h) in clients to send names. IPv4/IPv6 addresses and CIDRs match IP requests, not domain lookups. No URL inspection, DNS interception or system-wide routing. Rules persist across subscription replacements. Applying changed rules restarts Xray and disconnects clients.
- **Requests:** Start capture to see the last 200 Xray connection decisions (not HTTP requests or delivery results). Filter by destination, port or action. Create a rule from a row, add it and apply. Capture is shared by local operators; obtain client consent. Xray stdout is drained privately, not saved. Stop erases the buffer; restarting the service also disables capture. Saved rules, unlike captured events, go to disk.
- **Updates:** The console polls every three seconds. Saving a subscription refresh interval overrides the startup default across restarts. Each startup, completed refresh or interval change schedules the next attempt. This updates the subscription, not the software or container.

## Share VLESS locations with VPN clients

Set `SHARE_DOMAIN` to a dedicated DNS hostname such as `vpn.example.org`. Point that hostname to the reverse proxy. Use either Nginx Proxy Manager or Caddy for this host. Both public endpoints use HTTPS on port 443. The proxy forwards HTTP over a trusted network or encrypted tunnel to the gateway.

### Nginx Proxy Manager

Run `docker compose up -d --build` with your usual Compose files. If Nginx Proxy Manager runs on another machine or in a separate container, set `SHARE_BIND` to the gateway’s reachable LAN or VPN IP. Restrict access to ports 50871 and 50872 to the reverse proxy. Keep the dashboard private.

Edit the Proxy Host for `SHARE_DOMAIN`. Use the IP of the machine running XraySubProxy for both **Forward Hostname / IP** fields. Enter only the address, without a scheme or path.

| Where in Nginx Proxy Manager | Scheme | Forward port | Purpose |
| --- | --- | --- | --- |
| **Details** (default route, including `/sub/`) | `http` | `50871` | Download the list of locations |
| **Custom Locations → Add Location** with Location `/connect` | `http` | `50872` | Carry VLESS traffic over WebSocket |

Turn on **Websockets Support** and configure a valid certificate in **SSL**. Keep both paths intact. Remove any conflicting custom location and leave caching off. Keep subscription URLs out of logs. For example, add an explicit `/sub/` custom location pointing to the same HTTP backend on 50871 and put `access_log off;` in that location's advanced configuration. Protect error logs as well.

- **HTTP 407 during import** usually means a forward proxy received the request. Check that the proxy host does not point to a SOCKS location port such as 11080.
- **Import succeeds but browsing fails** when `/connect` goes to the feed server. Check the separate 50872 location and WebSocket upgrade setting, save and reconnect the client.
- **Locations → Check HTTPS routes** checks the public hostname from the gateway. It expects HTTP 204 for a separate, non-downloadable feed probe and HTTP 101 for the WebSocket handshake. It sends neither the subscription link nor VLESS credentials. Split DNS, access lists and router loopback support can cause different results from a client device. The check does not test the upstream VPN.

### Bundled Caddy on native Linux

Allow inbound TCP 443 and, for certificate issuance, TCP 80 on the Caddy host. Run `docker compose -f compose.yaml -f compose.https.yaml up -d --build`. Without Docker, run the gateway with `--share-domain vpn.example.org` and run Caddy with the same `SHARE_DOMAIN` and supplied configuration. Use HTTPS directly. HTTP redirects are disabled to avoid forwarding tokens sent over plaintext.

### Import in a client

Import the provider link in **Overview**, then choose **Locations → Enable sharing**. Choose the format your app supports, click **Copy HTTPS subscription**, add it to the app as a remote subscription and refresh it. Existing URLs keep the default Base64 format. Each location uses VLESS over WebSocket with TLS on port 443 and the gateway’s routing rules.

| Format | When to use it |
| --- | --- |
| Happ / Base64 VLESS | Default for Happ and clients that accept a Base64 list of VLESS URIs |
| Plain VLESS links | One URI per line for list importers |
| sing-box JSON | Standalone config with an outbound selector and a local mixed listener at `127.0.0.1:2080` |
| Mihomo / Clash Meta | JSON config with a selection group and local mixed port 7890 |
| **Copy VLESS** on a location | Import a single `vless://` URI from the clipboard without automatic updates |

The standalone configs provide local proxy listeners. System-wide routing depends on the client and OS. Support varies by app and version. Keep links and exported profiles private. **Rotate link** replaces the shared link and credentials for everyone. **Revoke access** disables them. Reimport after rotation.

### Caddy on another machine

Set `SHARE_DOMAIN` on both machines. On the gateway, set `SHARE_BIND=10.0.0.5` (replace with its VPN IP) or `SHARE_BIND=0.0.0.0` and run `docker compose up -d --build`. Allow TCP 50871 and 50872 only from the Caddy machine. TLS terminates at Caddy, so use a trusted private network or encrypted tunnel between machines.

On the Caddy machine, set `GATEWAY_HOST=10.0.0.5` to the reachable gateway IP in `.env` and run `docker compose -f compose.https.yaml up -d`. For standalone Caddy, pass both variables in its environment when loading the supplied Caddyfile.
