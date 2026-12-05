# TrafficMonitorPeplink

A little traffic monitor for those of us that use Peplink: a live traffic and attack-map dashboard for a Peplink Balance One (or any Peplink that can send syslog and NetFlow).

A self-hosted dashboard for everything crossing your Peplink, in real time:

- **Traffic map** (NetFlow/IPFIX): where every device's traffic goes, with countries shaded by volume and live arcs per connection
- **Traffic breakdown**: per-device download/upload (click a device to focus everything on it, ✎ to name it), companies/networks, countries, services, live connections, top remote hosts
- **Attack map** (firewall syslog): animated arcs from each blocked source to home, with countries shaded by attack volume
- **Threat level**: the last hour compared with your own 7-day hourly average
- **Breakdown**: top countries, top targeted ports (with service names) and a live event feed
- **Most active IPs**: location, ASN/owner, ports probed, and one-click AbuseIPDB / Shodan lookups
- **Network** (optional, via the Peplink Router API): WAN status, connected devices, live throughput
- **Router log**: everything else the Peplink sends to syslog (WAN up/down, admin logins, DoS alerts)

Everything stays on your LAN. IP geolocation is offline (DB-IP Lite, downloaded and refreshed monthly).

```
Peplink Balance One ──syslog + NetFlow/IPFIX (UDP 5514)──▶ threatmap container ──▶ http://<host>:8088
        ▲                               (decode → GeoIP/ASN → SQLite → WebSocket)
        └──── Router API (optional, read-only) ◀──┘
```

---

## 1. Run it

On any Docker host on the LAN (a home server, NAS, Raspberry Pi…):

```bash
git clone https://github.com/wwlgray/TrafficMonitorPeplink
cd TrafficMonitorPeplink
cp .env.example .env
# To see it working before touching the router: set DEMO=1 in .env
docker compose up -d --build
docker compose logs -f
```

Open `http://<host>:8088`. The first start downloads the GeoIP databases (~140 MB) into the `threatmap-data` volume (about a minute).

When you switch from demo to real data, set `DEMO=0`, then `docker compose down -v && docker compose up -d` (this wipes the demo history; GeoIP re-downloads).

## 2. Point the Peplink at it

Web admin → **System → Event Log** (older firmware: System → Remote Syslog):

| Setting | Value |
|---|---|
| Remote Syslog | ✔ Enable |
| Remote Syslog Host | IP of the Docker host, e.g. `192.168.50.20` |
| Port | `5514` (or whatever you set for `SYSLOG_HOST_PORT`) |

Click **Save**, then **Apply Changes**. Within a minute the sidebar's **Syslog feed** dot turns green and router events appear in **Router log**.

## 3. Turn on flow export (the traffic view)

Open the hidden support page: `https://<router>/cgi-bin/MANGA/support.cgi` (firmware 8.1+), section **NetFlow**:

| Setting | Value |
|---|---|
| Enable | ✔ |
| Protocol | IPFIX if offered, else NetFlow v9 (v5 works, IPv4 only) |
| Server IP / Port | IP of the Docker host, port `5514` (same as syslog; the collector tells them apart) |
| Active Flow Timeout | **1 minute** (the default 30 delays long streams by half an hour) |
| Inactive Flow Timeout | 15 seconds |

The sidebar's **Flow export** dot turns green within a minute.

## 4. Log the firewall drops

Web admin → **Network → Firewall → Access Rules**.

**Inbound:** add an Inbound Firewall Rule

| Field | Value |
|---|---|
| Name | `Log-Deny-Inbound` |
| Protocol / Source / Destination | Any / Any / Any |
| Action | **Deny** |
| Event Logging | ✔ **Enable** |

Put it **below** any Allow rules for services you really expose, and above the Default rule.

**Outbound (optional):** add Deny rules with Event Logging for anything LAN devices should never reach (for example IoT devices calling out on odd ports). These show up as amber arcs and in the **Outbound denied** tile.

### ⚠ If the map stays empty: Peplink only logs drops that match a port forward

A Peplink staff answer on their forum says that unsolicited packets to closed ports are dropped **before** the firewall rules run, so they're never logged. Only traffic that matched a port forward and was then denied gets logged. If you get router events but no inbound blocks after an hour or so, use this workaround:

1. Pick an IP on your LAN that **nothing uses** and that's outside the DHCP range, e.g. `192.168.50.250`.
2. **Network → Port Forwarding → Add Service**, once per port or range in the list below, Server IP = that unused address:
   - TCP `21-23`, `25`, `80-81`, `110`, `135-139`, `143`, `445`, `1433`, `1723`, `2323`, `3306`, `3389`, `5432`, `5555`, `5900-5901`, `6379`, `7547`, `8000-8090`, `8443`, `9200`, `11211`, `27017`, `37215`
   - UDP `53`, `123`, `161`, `1900`, `5060`
   - **Skip any port you actually forward**, and any port the Peplink itself listens on from the WAN (Web Admin on 443/8443 if WAN admin is enabled, SpeedFusion 32015, and so on).
3. Leave the `Log-Deny-Inbound` rule from above in place. Probes on those ports now match a forward, hit the Deny rule and get logged, and nothing reaches the LAN.

Also check: if the Balance One sits behind an ISP modem that is itself routing (double NAT), scans stop at the modem. Put the modem in **bridge/passthrough** mode so the Balance holds the public IP.

**Starlink and other carrier-grade NAT ISPs:** if the router's WAN address is in `100.64.0.0/10`, the ISP shares one public IP between customers and drops unsolicited inbound traffic itself. No scans ever reach the router, so the attack view stays empty, and that's fine. The traffic view is the useful one, and outbound deny rules with logging still show up. Home is placed on the map from your public IP, which for Starlink is the ground-station city. Set `HOME_LAT`/`HOME_LON` for your real location.

## 5. (Optional) Router API for device names, WAN status and live per-device speed

1. **System → Admin Security**: create a **Read-only** user, e.g. `threatmap`.
2. Make sure the web admin is reachable from the LAN over HTTPS (the default).
3. In `.env`:
   ```
   PEPLINK_URL=https://192.168.50.1
   PEPLINK_USER=threatmap
   PEPLINK_PASS=<the read-only password>
   ```
4. `docker compose up -d`. The sidebar's **Peplink API** dot turns green.

This uses the router's local API (`/api/login`, `status.wan.connection`, `status.client`) and needs firmware 8.0.1 or later. Credentials stay in `.env` on the host.

## 6. Name your devices (and a Wi-Fi repeater gotcha)

Devices show up by IP until they have a name. Names come from, in order: what you set with ✎ in the
**Devices** list, the client name the Router API reports, then reverse DNS.

- The easiest way to get good names everywhere is a **DHCP reservation** per device on the Peplink
  (**Network → LAN → DHCP Reservation**), with a name. The Router API then reports that name.
- **If several devices show the same name or the same MAC address,** they're probably behind a Wi-Fi
  repeater or range extender running in *repeater* (not access point or bridge/WDS) mode. Repeaters
  rewrite every client's MAC to one derived from their own, so the Peplink sees one "device" with many
  IPs, and a reservation or name on that MAC lands on all of them. The dashboard won't use a router
  name that's shared by several IPs; name those devices with ✎ instead. The real fix is to run the
  repeater as an access point on a cable, or to use a wireless bridge that keeps client MACs.

## 7. (Optional) See it from anywhere, without opening ports

The collector can connect **out** to a website you run and show the dashboard there, behind a
login. Nothing on your home network is exposed, and it works behind CGNAT (Starlink and others).
The website side is in [`server-dotnet/`](server-dotnet/README.md): a ready-made ASP.NET Core site
(Docker or Windows/IIS hosting), or a library to add the dashboard to a site you already run.

On the collector it's two settings in `.env`, off while `SITE_URL` is blank:

```
SITE_URL=https://dashboard.example.com
SITE_AGENT_KEY=<key from: dotnet run -- new-agent-key>
```

`GET /api/health` shows the connection under `site`.

<details><summary>Protocol, if you'd rather write your own site</summary>

The collector sends the key in an `X-Threatmap-Key` header and:

- long-polls `GET {SITE_URL}/agent/next` (the site answers `204` when there's nothing to do, or
  `{"id", "method", "path", "body"}` for a viewer's request), answers it from the local API, and
  posts `{"status", "body"}` to `POST {SITE_URL}/agent/reply/{id}`
- posts live events once a second to `POST {SITE_URL}/agent/events` (a JSON array)
- posts snapshots every minute to `POST {SITE_URL}/agent/cache` (`{"path", "json"}`) so the site can
  show the last data while home is offline

Only `/api/stats`, `/api/traffic`, `/api/health`, `/api/ip/<ip>` and `POST /api/name` are ever
answered. The page reads its paths from `window.TM = { base, static, sse: true, csrf, csrfHeader }`
(see the top of `app/static/app.js`).
</details>

## Test without the router

```bash
echo '<161>Denied CONN=wan SRC=218.92.0.5 DST=203.0.113.10 LEN=44 TTL=50 PROTO=TCP SPT=5555 DPT=22 SYN' \
  | nc -u -w1 <docker-host> 5514
```

## Settings (`.env`)

| Variable | Default | Meaning |
|---|---|---|
| `DEMO` | `0` | `1` generates realistic fake traffic (and fake Network data if no API is set) |
| `RETENTION_DAYS` | `30` | How long events are kept. Traffic is per-minute for 48 h, then hourly |
| `HOME_LAT` / `HOME_LON` / `HOME_LABEL` | auto | Home point on the map. Blank = geolocate your WAN IP |
| `PEPLINK_URL` / `_USER` / `_PASS` | blank | Router API (optional) |
| `PEPLINK_VERIFY_TLS` | `0` | The router uses a self-signed cert by default |
| `DASHBOARD_PORT` / `SYSLOG_HOST_PORT` | `8088` / `5514` | Host ports (flows and syslog share 5514) |
| `SITE_URL` / `SITE_AGENT_KEY` | blank | Website relay (see step 7); blank URL = off |

## API

- `GET /api/traffic?window=15m|1h|24h|7d[&lan=<ip>]`: traffic totals, devices, companies, countries, services, map points, top hosts
- `GET /api/stats?window=15m|1h|24h|7d`: attack side (firewall events, threat level, router log)
- `POST /api/name` `{"ip": "192.168.50.13", "name": "Living Room TV"}`: name a device (blank name clears it)
- `GET /api/ip/<ip>`: one IP's last 7 days
- `GET /api/health`: last syslog packet, flow export, GeoIP, Router API and website relay status
- `WS /ws`: live `flow`, `fw`, `event` and `peplink` messages

## Notes

- Live arcs are capped at about 40 per second so a flood doesn't freeze the browser. Counts still include everything.
- Don't expose port 8088 to the internet. The page has no login and is meant for the LAN or Tailscale.
- Credits: IP geolocation by [DB-IP](https://db-ip.com) (CC BY 4.0), flags by [flag-icons](https://github.com/lipis/flag-icons) (MIT), map by [world-atlas](https://github.com/topojson/world-atlas) / Natural Earth, charts by [D3](https://d3js.org).

## License and contributing

Copyright (C) 2026 wwlgray and contributors. Licensed under the
[GNU Affero General Public License v3.0 or later](LICENSE).

In plain words: use it, change it and share it freely. If you give anyone a modified version, **or
let anyone use a modified version over a network** (for example, a dashboard reachable from outside
your home), you must make your modified source available under the same license. The page footer's
**Source** link is how a running copy points its users to the code; keep it pointing at your version.

**Please send improvements back here** as pull requests, so everyone gets them. See
[CONTRIBUTING.md](CONTRIBUTING.md).

Bundled third-party files keep their own licenses: D3, topojson-client and world-atlas (ISC), and
flag-icons (MIT, `app/static/flags/LICENSE`). GeoIP data from DB-IP is downloaded at runtime under
CC BY 4.0.
