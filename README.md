# ladder-vpn 🪜

> 梯子 (*tīzi*, "ladder") — what people in China call a VPN: the thing you use to climb over the wall.

A self-hosted VPN that works from mainland China: **VLESS + Reality (Xray)** managed through the **3x-ui** web panel, running in Docker.

The guide covers two server layouts:

- **Mode A**: nothing else uses TCP 443. Xray takes the port.
- **Mode B**: nginx already serves sites on TCP 443. nginx keeps the port and hands VPN connections to Xray by SNI, so the sites stay up.

```
Mode A   client ──TCP 443──► 3x-ui / Xray (Reality) ──► internet
                                  └─ non-VPN visitors / GFW probes ──► Reality target (a real TLS site)

Mode B   client ──TCP 443──► nginx stream (ssl_preread)
                              ├─ SNI == VPN SNI ──► 3x-ui / Xray :8443 (Reality, PROXY protocol)
                              └─ anything else  ──► your existing https sites (127.0.0.1:8443)
```

Why this stack:
- WireGuard, OpenVPN and plain Shadowsocks are fingerprinted and blocked by the GFW within minutes to days.
- Reality makes the TLS handshake look like a connection to a real website. Probes that are not VPN clients get forwarded to that real site.

## Repository layout

| Path | Purpose |
|---|---|
| `docker-compose.yaml` | 3x-ui container. Ports are driven by `.env` |
| `compose.nginx-network.yaml` | Mode B with nginx in Docker: attaches 3x-ui to nginx's network |
| `.env.example` | Settings for Mode A and Mode B |
| `nginx/stream-sni.conf` | Mode B: `stream {}` block that splits 443 by SNI |
| `nginx/site-listen.conf` | Mode B: new `listen` lines for existing https server blocks |
| `nginx/decoy.conf` | Mode B, optional: decoy site for the "self-steal" Reality target |
| `rules/server-routing.json` | Xray routing rules for the server (paste into the panel) |
| `rules/client-routing.json` | Split-routing rules for clients: China direct, rest via VPN |
| `data/` | Created at runtime: panel DB (users, keys). Gitignored. **Back it up.** |

---

## For AI agents installing this

Follow the steps in order. Rules:

1. **Collect inputs first** (step 0). Ask the user for anything you cannot detect. Never invent IPs or domains.
2. **Leave existing services working.** Before you edit any nginx file, copy it to `<file>.bak-<timestamp>`. Always run `nginx -t` before reloading. If a check fails, restore the backup and reload.
3. **Do not touch unrelated things**: other containers, databases, SSH settings, firewall policies. If you notice a security problem, report it to the user. Do not fix it yourself.
4. **Treat as secrets** the panel credentials, UUIDs, Reality keys and client links. Give them to the user directly and do not commit them.
5. After every step, run its **check** and stop if it fails.

---

## 0. Inputs and prerequisites

| Input | How to get it |
|---|---|
| Server public IPv4 | `curl -4 -s https://ifconfig.me` |
| Mode A or B | step 1 |
| Reality target / SNI | step 2 |
| (Mode B, self-steal only) VPN subdomain + certificate | ask the user. Needs an A record → server IP |

The server needs:
- Linux with Docker Engine and the Compose plugin (`docker compose version`). If they are missing, install from https://docs.docker.com/engine/install/.
- Root or sudo.
- Inbound TCP 443 allowed by the provider firewall.

```bash
git clone <this repo> /opt/ladder-vpn && cd /opt/ladder-vpn
cp .env.example .env
```

## 1. Detect the mode

```bash
ss -ltnp 'sport = :443'
docker ps --format '{{.Names}}\t{{.Image}}\t{{.Ports}}' | grep -E ':443->' || true
```

- **Nothing listens on 443** → **Mode A**. Keep the Mode A block in `.env`.
- **nginx listens on 443**, either on the host or as a container publishing `443` → **Mode B**. In `.env`, comment out Mode A and uncomment Mode B:
  ```
  VPN_BIND=127.0.0.1
  VPN_PORT=8443
  XRAY_PORT=8443
  ```
  If nginx runs **in Docker**, also set:
  ```
  COMPOSE_FILE=docker-compose.yaml:compose.nginx-network.yaml
  NGINX_NETWORK=<network>      # docker inspect <nginx-container> -f '{{range $k,$v := .NetworkSettings.Networks}}{{$k}} {{end}}'
  ```
  Also check that nginx has the stream SNI module. `nginx -V 2>&1 | grep -o stream_ssl_preread` should print a match (inside the container for Docker nginx). On Debian/Ubuntu packages it comes from `libnginx-mod-stream`.
- **Something other than nginx on 443** (Caddy, Traefik, Apache, …) → stop and ask the user. They can either use Mode A on another port or set up an equivalent SNI passthrough.

## 2. Choose the Reality target (what the VPN pretends to be)

**Option 1: third-party site.** This is the default and the simplest. You need no domain and no certificate. Pick a site that:
- supports TLS 1.3 and HTTP/2;
- is not behind a redirect to another host;
- is reachable from China;
- ideally is hosted near your server (same provider or region).

The best way to find one is to scan your server's neighbours with [RealiTLScanner](https://github.com/XTLS/RealiTLScanner). Check a candidate:

```bash
docker run --rm ghcr.io/xtls/xray-core:latest tls ping <candidate-host>
# needs: TLS 1.3, X25519, and a certificate matching the host
```

Then:
- **Target** = `<host>:443`
- **SNI** = `<host>`

In Mode B, `<host>` is also the `__VPN_SNI__` for nginx.

**Option 2: "self-steal" (Mode B with an existing nginx and a domain).** The VPN pretends to be **your own subdomain** with a real certificate, so the SNI matches the server IP. This resists detection better long-term, but needs:
- an A record for the subdomain, e.g. `cdn.example.com` → server IP. Use a boring name, **not** `vpn` or `proxy`;
- a certificate that covers it. Extend the existing certbot certificate with `--expand -d cdn.example.com`, or issue a new one with whatever method the server already uses;
- `nginx/decoy.conf`, installed in step 6.

Then **SNI** = the subdomain, and **Target** is:
- `<nginx-container>:8444` if nginx runs in Docker;
- `host.docker.internal:8444` if nginx runs on the host.

## 3. Start 3x-ui

```bash
cd /opt/ladder-vpn
docker compose up -d
docker compose ps                         # 3x-ui is "running"
docker compose logs --tail 50 xui         # note any printed username/password/webBasePath
```

**Check:** `curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:2053/` returns `200`, or a redirect code if a web base path is set.

## 4. First login and lock down the panel

Open a tunnel from the user's computer:

```bash
ssh -L 2053:127.0.0.1:2053 root@<server-ip>
```

Then browse to `http://localhost:2053/<webBasePath if any>`.

- The default credentials are `admin` / `admin` unless the logs printed others.
- If they are unknown, list the CLI options with `docker exec 3x-ui /app/x-ui setting -h`. Reset with `docker exec 3x-ui /app/x-ui setting -username <u> -password <p>`, then `docker compose restart`.
- **Panel Settings → Authentication**: set a strong username and password.
- **Panel Settings**: set a random **Web Base Path**. Leave Listen IP empty: Docker already publishes the panel only on `127.0.0.1`.

## 5. Create the VLESS + Reality inbound

**Inbounds → Add Inbound**:

| Field | Mode A | Mode B |
|---|---|---|
| Protocol | `vless` | `vless` |
| Listen IP | empty | empty |
| Port | `443` (= `XRAY_PORT`) | `8443` (= `XRAY_PORT`) |
| Transmission | `TCP (RAW)` | `TCP (RAW)` |
| **Proxy Protocol** | **off** | **on** (nginx sends a PROXY header; without it every connection fails) |
| Security | `Reality` | `Reality` |
| uTLS | `chrome` | `chrome` |
| Target / Dest | from step 2 | from step 2 |
| SNI / Server Names | from step 2 | from step 2 |
| Private / Public key | **Get New Cert** | **Get New Cert** |
| Short IDs | auto | auto |
| Client → Flow | `xtls-rprx-vision` | `xtls-rprx-vision` |
| Sniffing | on (http, tls, quic) | on (http, tls, quic) |

**Mode B, client address.** Clients must connect to `<server-ip>:443`, not to 8443.
- In the inbound, enable **External Proxy** and set `<server-ip>` port `443`, so the generated links and QR codes are correct.
- If this 3x-ui version has no External Proxy option, tell the user to change the port to 443 in the client after import.
- Always use the **IP** as the address, not a domain: DNS inside China is poisoned.

Create **one client per device or person** (⋯ → Add Client). That gives per-client traffic stats and lets you disable one client without affecting the rest.

## 6. Mode B only: wire up nginx

Back up every file you touch first.

1. **Move the existing https sites off :443.** In every `server {}` with `listen 443 ssl` (or `[::]:443`), replace those listen lines with the lines from `nginx/site-listen.conf`. Keep `default_server` on exactly one block. Find the blocks with `grep -rn 'listen.*443' /etc/nginx/` (or the mounted config dir for Docker nginx).
2. **Add the SNI router.** Put `nginx/stream-sni.conf` in the **main context** of `nginx.conf`, outside `http {}`. Either paste the block, or add `include /etc/nginx/stream.d/*.conf;` at top level and drop the file there. Fill in:
   - `__VPN_SNI__` = the SNI from step 2;
   - `__XRAY_UPSTREAM__` = `127.0.0.1:8443` (host nginx) or `3x-ui:8443` (Docker nginx);
   - for host nginx, delete the `resolver 127.0.0.11` line;
   - delete `listen [::]:443` if nginx did not listen on IPv6 before.
3. **Self-steal only:** add `nginx/decoy.conf` inside `http {}` and fill in its placeholders.
4. Apply:
   ```bash
   nginx -t && systemctl reload nginx                                                      # host nginx
   docker exec <nginx> nginx -t && docker restart <nginx>                                  # Docker nginx (restart: the 443 socket moves from http to stream)
   ```
   For Docker nginx, if `nginx.conf` is a single-file bind mount, write it **in place** (`cp new nginx.conf` or `cat new > nginx.conf`). Never use `mv`: the container would keep reading the old inode.

**Check:** every site that worked before still works.

```bash
curl -sI --resolve <site>:443:127.0.0.1 https://<site>/
```

If anything broke, restore the backups and reload.

## 7. Server routing rules

**Xray Configs → Advanced → Routing**: replace the `rules` array with the one from `rules/server-routing.json`, then **Save** and **Restart Xray**.

| Rule | Why |
|---|---|
| `geoip:private` → blocked | VPN users can't reach the server's own or Docker networks (databases, panels) |
| `bittorrent` → blocked | torrent traffic gets VPS accounts suspended |
| `geosite:category-ads-all` → blocked | ads and trackers |
| `geosite:cn`, `geoip:cn` → blocked | Chinese services through a foreign exit are slow or broken (WeChat and Alipay check the IP), and this traffic pattern is a detection signal. Clients must send them **direct** (step 9); the block makes a misconfigured client obvious. Drop these two rules if the VPN is not used from China. |

## 8. Host tuning

BBR helps a lot on long, lossy routes such as China ↔ overseas:

```bash
cat > /etc/sysctl.d/99-bbr.conf <<'EOF'
net.core.default_qdisc = fq
net.ipv4.tcp_congestion_control = bbr
EOF
echo tcp_bbr > /etc/modules-load.d/bbr.conf
modprobe tcp_bbr && sysctl --system >/dev/null && sysctl net.ipv4.tcp_congestion_control   # -> bbr
```

Firewall:
- Mode A needs TCP 443 open. Note that Docker-published ports bypass `ufw` and `firewalld` zones anyway.
- The panel port is already localhost-only. Nothing else needs to be opened.

## 9. Verify

On the server:

```bash
# The handshake for the VPN SNI must return the target's real certificate (Reality forwards non-clients to it)
echo | openssl s_client -connect 127.0.0.1:443 -servername <vpn-sni> 2>/dev/null | openssl x509 -noout -subject -issuer
docker compose logs --tail 20 xui     # no errors
```

Reachability from China: https://www.itdog.cn/tcping/ → `<server-ip>:443` should be green across most provinces. If the IP is blocked, change the IP with your provider, because no configuration will help.

Final check: import a client link on a phone, connect, and open https://ifconfig.me. It should show the server IP.

## 10. Clients

Get links or QR codes in the panel: **Inbounds → client → QR / copy link**.

| Platform | Apps |
|---|---|
| iOS / iPadOS | Streisand, V2Box, FoXray, Shadowrocket. They are not in the Chinese App Store: **install before travelling** |
| macOS | FoXray, V2Box, Hiddify |
| Android | v2rayNG, Hiddify, NekoBox |
| Windows | v2rayN, Hiddify |

**Split routing** (`rules/client-routing.json`): local networks and Chinese domains/IPs go **direct**, ads are blocked, everything else goes through the VPN.
- Xray-based apps (Streisand, V2Box, FoXray, v2rayN/NG): Routing → custom rules → import or recreate the JSON. Many also have a ready preset called "Bypass China" or "China direct".
- Hiddify: Settings → Region → **China**.

## Operations

| Task | How |
|---|---|
| Update | `docker compose pull && docker compose up -d` |
| Back up | copy `data/db/x-ui.db`. The panel also has Backup & Restore, with optional Telegram backups |
| Logs | `docker compose logs -f xui`, or Logs in the panel |
| Add or revoke a user | in the panel. Each client has its own UUID, traffic stats, limits and expiry |
| IP blocked in China | new IP from the provider → update External Proxy / client addresses → re-share links |
| Rotate keys | edit the inbound → Get New Cert → re-share links |

## Troubleshooting

| Symptom | Likely cause |
|---|---|
| Mode B: VPN connects, then immediately drops; xray log shows TLS/handshake errors | Proxy Protocol is off in the inbound, or nginx is missing `proxy_protocol on` |
| Mode B: sites return `400` or broken TLS after the change | some `server {}` still has `listen 443`, or is missing `proxy_protocol` on its `listen 127.0.0.1:8443` |
| Mode B: nginx fails to start, `unknown directive "stream"` | stream module missing. Install `libnginx-mod-stream`, or use an nginx image built `--with-stream` (`nginx:alpine` has it) |
| Client connects but nothing loads | client address/port points to 8443 instead of `<ip>:443`, or wrong SNI / public key / short ID |
| Chinese sites don't load through the VPN | expected with the server rules: enable China-direct routing in the client |
| Works abroad, not in China | IP blocked (check itdog), or the Reality target is blocked in China. Pick another target |

## License

[MIT](LICENSE). 3x-ui and Xray are separate projects under their own licenses (GPL-3.0 and MPL-2.0); this repo only references their Docker images.
