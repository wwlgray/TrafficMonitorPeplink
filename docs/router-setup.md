# Router setup: Peplink and UniFi

What to set **on the router** and what to set **on the monitor**, for each supported router.
The same values are shown on the monitor's settings page (`http://<host>:8088/settings`, card
"On the router"), filled in with your host's address.

Throughout, **`<host>`** is the IP address of the machine running the monitor (the Docker host),
and the port is `5514/udp` unless you changed `SYSLOG_HOST_PORT`. Syslog and NetFlow/IPFIX share
that one port; the monitor tells them apart.

## What each router gives you

| | Peplink | UniFi | No router API |
|---|---|---|---|
| Traffic map, devices, countries, services (NetFlow/IPFIX) | ✔ | ✔ | ✔ |
| Blocked connections (firewall syslog) | ✔ | ✔ | ✔ |
| Blocked connections without syslog (router API) | – | ✔ | – |
| Name of the rule that blocked a connection | – | ✔ | – |
| Device names from the router | ✔ | ✔ | – (name them by hand with ✎) |
| WAN status and per-device live speed | ✔ | ✔ | – |
| Destination domains for remote IPs | – | ✔ | – |
| Incoming connections to forwarded ports | – | ✔ | – |
| Byte counts without NetFlow | – | ✔ (from the API, when connections end) | – |
| Block button (creates the firewall rule) | – | ✔ (zone-based firewall) | – |
| Router log (other syslog lines) | ✔ | ✔ | ✔ |
| Live view, country drill-down, missile animation | ✔ | ✔ | ✔ |

The settings page greys out whatever the chosen router can't do.

## Where each setting goes, at a glance

| What | Peplink: where | UniFi: where | Value |
|---|---|---|---|
| Syslog target | System → Event Log → Remote Syslog | Settings → CyberSecure → Traffic Logging → Activity Logging (Syslog) → SIEM Server | `<host>`, port `5514` |
| Flow export | `https://<router>/cgi-bin/MANGA/support.cgi` → NetFlow | Settings → CyberSecure → Traffic Logging → NetFlow | `<host>`, port `5514`, IPFIX |
| Flow timeouts | same page | same page | active 60 s, inactive 15 s |
| Flow sampling | (none) | same page, Sampling Mode | Off |
| Firewall logging | Network → Firewall → Access Rules, a Deny rule with Event Logging | per policy: Syslog Logging on the block policies you want to see live | on |
| Read-only login for the monitor | System → Admin Security, Read-only user | Settings → Admins & Users, local-only admin, Network: View Only | name + password |
| Login for the Block button | not available | a second local admin, Network: Site Admin | name + password |

Menu names move between firmware and Network versions; the setting names stay close to these.
The UniFi paths were read on Network 11.1.

---

## Peplink

Tested by the original project on a Balance One; any Peplink that can send syslog and NetFlow
should work. The Router API needs firmware 8.0.1 or later.

### On the router

**1. Syslog** — web admin → **System → Event Log** (older firmware: System → Remote Syslog)

| Setting | Value |
|---|---|
| Remote Syslog | ✔ Enable |
| Remote Syslog Host | `<host>` |
| Port | `5514` |

Save, then **Apply Changes**.

**2. Flow export** — the support page `https://<router>/cgi-bin/MANGA/support.cgi` (firmware 8.1+), section **NetFlow**

| Setting | Value |
|---|---|
| Enable | ✔ |
| Protocol | IPFIX if offered, else NetFlow v9 (v5 works, IPv4 only) |
| Server IP / Port | `<host>` / `5514` |
| Active Flow Timeout | 1 minute (the default 30 delays long streams by half an hour) |
| Inactive Flow Timeout | 15 seconds |

**3. Firewall logging** — **Network → Firewall → Access Rules**, add an Inbound Firewall Rule

| Field | Value |
|---|---|
| Name | `Log-Deny-Inbound` |
| Protocol / Source / Destination | Any / Any / Any |
| Action | Deny |
| Event Logging | ✔ Enable |

Place it below any Allow rules for services you really expose and above the Default rule.
Outbound Deny rules with Event Logging show up too. A Peplink only logs drops that matched a port
forward; if the attack map stays empty see the README section "If the map stays empty".

**4. Read-only login (optional)** — **System → Admin Security**: add a **Read-only** user, for
example `threatmap`. The web admin must be reachable from the LAN over HTTPS (the default).

### On the monitor

Settings page: **Router type = Peplink**, then the fields below. Or the same in `.env`:

| Settings page | `.env` | Value |
|---|---|---|
| Router type | `ROUTER` | `peplink` |
| Router address | `PEPLINK_URL` | `https://<router address>`, e.g. `https://192.168.50.1` |
| Username | `PEPLINK_USER` | the read-only user |
| Password | `PEPLINK_PASS` | its password |
| Check the router's certificate | `PEPLINK_VERIFY_TLS` | off / `0` unless the router has a trusted certificate |

"Blocked connections from" and "Byte counts from" don't apply: a Peplink always uses syslog and
NetFlow.

### Check

Sidebar dots: **Syslog feed** green within a minute of step 1, **Flows (NetFlow)** green within a
minute of step 2, **Peplink API** green after the login is saved.

---

## UniFi

For UniFi OS gateways and consoles running the Network application: UDM, UDM Pro, UDM SE, UXG
(with a console), UCG. Tested on a UDM Pro with Network 11.1.

### On the console

**1. Read-only login** — **Settings → Admins & Users → Create New Admin**

| Setting | Value |
|---|---|
| Restrict to local access only | ✔ (the monitor can't pass MFA, and a cloud account needs it) |
| Username / Password | for example `trafficmon` and a long password |
| Network role | View Only |
| Other applications | None |

**2. Flow export (optional, recommended)** — **Settings → CyberSecure → Traffic Logging → NetFlow**

| Setting | Value |
|---|---|
| NetFlow | ✔ Enable |
| Version | IPFIX (v10) if offered, else v9 |
| Server address / Port | `<host>` / `5514` |
| Sampling Mode | **Off** (a sampled export undercounts traffic) |
| Active timeout | 60 seconds |
| Inactive timeout | 15 seconds |

Without NetFlow the monitor counts bytes from the Network API, where a connection appears only
after it ends.

**3. Syslog (optional, recommended)** — **Settings → CyberSecure → Traffic Logging → Activity Logging (Syslog)**

| Setting | Value |
|---|---|
| Destination | SIEM Server (not "Internally Stored") |
| Server address / Port | `<host>` / `5514` |
| Categories | at least Firewall / Security; add the rest for the Router log |

This is what makes blocked connections appear within seconds. The Network API reports the same
blocks later (seconds to many minutes, depending on the version); each block is counted once.

**4. Firewall logging** — a block policy only writes a log line if its **Syslog Logging** option
is on (Policy Engine → the policy → Advanced). The monitor switches it on for every rule it
creates. Turn it on for your own block policies if you want them on the map live; without it they
still arrive later through the API.

**5. Login for the Block button (optional)** — a **second** local-only admin, Network role
**Site Admin** (it must be able to edit firewall policies). The gateway has to use the
**zone-based firewall** (Settings → Policy Engine shows zones; older setups have an "Upgrade"
prompt there). Keep this account separate from the read-only one, so day-to-day polling never
holds write access.

### On the monitor

Settings page: **Router type = UniFi**, then the fields below. Or the same in `.env`:

| Settings page | `.env` | Value |
|---|---|---|
| Router type | `ROUTER` | `unifi` |
| Console address | `UNIFI_URL` | `https://<console address>`, e.g. `https://192.168.1.1` (no path) |
| Username | `UNIFI_USER` | the View Only admin |
| Password | `UNIFI_PASS` | its password |
| Site | `UNIFI_SITE` | `default` unless you run several sites (it is the short site id from the URL, not the display name) |
| Check the console's certificate | `UNIFI_VERIFY_TLS` | off / `0` unless the console has a trusted certificate |
| Blocking account username | `UNIFI_ADMIN_USER` | the Site Admin account (only for the Block button) |
| Blocking account password | `UNIFI_ADMIN_PASS` | its password |
| Blocked connections from | `FW_SOURCE` | `both` (syslog plus API); `api` if you don't send syslog; `syslog` to ignore the API |
| Byte counts from | `FLOW_SOURCE` | `auto` (API until NetFlow arrives); or force `netflow` / `api` |
| Rule name prefix | `BLOCK_PREFIX` | `TMonitor - ` |
| (not on the page) | `ADMIN_PIN` | digits; needed to save settings and to block |

### Check

Sidebar dots: **UniFi API** green after the login is saved, **Flows** changes from "router API" to
"NetFlow" within a minute of step 2, **Syslog feed** green after step 3. The settings page's
**Test router connection** button tries both accounts.

---

## No router API

Choose **Router type = None** (or leave every router address blank). Point syslog and
NetFlow/IPFIX from any router at `<host>:5514/udp` and the traffic map, blocked connections and
router log work. Firewall lines are read in the Peplink format
(`Denied CONN=wan SRC=… DST=… PROTO=TCP SPT=… DPT=…`) and the UniFi/iptables format
(`[RULE-D-n] … SRC=… DST=… PROTO=… SPT=… DPT=…`). Name devices by hand with ✎.

## If something stays grey

| Symptom | Look at |
|---|---|
| Syslog feed "waiting" | Router's syslog target is `<host>` and the port is `5514`, UDP; a firewall on the host isn't dropping it |
| Flows "waiting" | Flow export target and port; on UniFi, NetFlow needs a minute after saving |
| Traffic totals far too low (UniFi) | Sampling Mode is not Off |
| Long downloads appear late | Active timeout is 60 s, not the default 30 minutes |
| Router API "error" | Address starts with `https://`, the account is local-only with no MFA, the password is right (Test router connection says which) |
| Blocks show up minutes late (UniFi) | Syslog isn't reaching the monitor, or the policy's Syslog Logging is off |
| Block button missing | Router type is UniFi, `ADMIN_PIN` is set, the blocking account is filled in, and the feature switch is on |
