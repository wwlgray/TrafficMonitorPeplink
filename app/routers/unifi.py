"""UniFi OS consoles (UDM, UDM Pro, UXG, UCG): the Network application's local API.

Clients, WAN status and port forwards; the Traffic Flows API (blocked connections, destination
domains, incoming connections, byte counts when no NetFlow arrives); and, optionally, block rules
on the zone-based firewall. `C` is the collector module, set by routers.init().
"""
import asyncio
import ipaddress
import json
import re
import time
from collections import OrderedDict

import aiohttp

C = None

PROTO_NUM = {"TCP": 6, "UDP": 17, "ICMP": 1, "ICMPV6": 58, "ICMP6": 58}
# The private v2 /traffic-flows endpoint wants every filter array present, even when empty.
FLOW_FILTERS = ("risk", "action", "direction", "protocol", "service", "source_mac", "source_ip",
                "source_host", "source_network_id", "source_port", "destination_domain", "destination_ip",
                "destination_port", "destination_region", "policy", "policy_type", "source_domain",
                "source_zone_id", "source_region", "destination_host", "destination_mac",
                "destination_network_id", "destination_zone_id", "in_network_id", "out_network_id",
                "next_ai_query", "except_for")


class UniFi:
    """Minimal read-only client for a UniFi OS console's Network application."""

    def __init__(self, session, user=None, password=None):
        self.s = session
        self.user, self.password = user or C.UNIFI_USER, password or C.UNIFI_PASS
        self.own = bool(user)                 # own login: never use the shared API key
        self.ssl = None if C.UNIFI_VERIFY_TLS else False
        self.csrf = None
        self.authed = bool(C.UNIFI_API_KEY) and not self.own
        self.lock = asyncio.Lock()
        self.next_login = 0.0
        self.login_delay = 15

    async def login(self):
        async with self.lock:
            if self.authed:
                return
            if time.time() < self.next_login:   # the console rate-limits logins; don't hammer it
                raise RuntimeError("login failed earlier, waiting before the next try")
            async with self.s.post(f"{C.UNIFI_URL}/api/auth/login", ssl=self.ssl,
                                   json={"username": self.user, "password": self.password, "rememberMe": True}) as r:
                if r.status != 200:
                    self.next_login = time.time() + self.login_delay
                    self.login_delay = min(self.login_delay * 2, 600)
                    raise RuntimeError(f"login failed: HTTP {r.status}")
                self.csrf = r.headers.get("X-CSRF-Token") or r.headers.get("X-Updated-CSRF-Token")
            self.authed, self.login_delay = True, 15

    async def call(self, method, path, body=None):
        for attempt in (0, 1):
            if not self.authed:
                await self.login()
            headers = {}
            key = C.UNIFI_API_KEY and not self.own
            if key:
                headers["X-API-KEY"] = C.UNIFI_API_KEY
            elif self.csrf and method != "GET":
                headers["X-CSRF-Token"] = self.csrf
            async with self.s.request(method, f"{C.UNIFI_URL}/proxy/network{path}", json=body,
                                      headers=headers, ssl=self.ssl) as r:
                tok = r.headers.get("X-Updated-CSRF-Token")
                if tok:
                    self.csrf = tok
                if r.status in (401, 403) and not key and attempt == 0:
                    self.authed = False     # session expired: log in again and retry once
                    continue
                if r.status >= 400:
                    detail = ""
                    if method != "GET":     # say why a change was refused
                        try:
                            detail = ": " + re.sub(r"\s+", " ", (await r.text()))[:200]
                        except Exception:  # noqa: BLE001
                            pass
                    raise RuntimeError(f"{path}: HTTP {r.status}{detail}")
                if r.status == 204:
                    return None
                txt = await r.text()
                return json.loads(txt) if txt.strip() else None

    async def stat(self, name):
        j = await self.call("GET", f"/api/s/{C.UNIFI_SITE}/stat/{name}")
        return (j or {}).get("data") or []

    async def flows(self, t_from, t_to, action=None, max_pages=20, page_size=500, direction=None):
        """Completed flows whose time is in [t_from, t_to] (epoch ms)."""
        out = []
        for page in range(max_pages):
            body = {k: [] for k in FLOW_FILTERS}
            if action:
                body["action"] = list(action)
            if direction:
                body["direction"] = list(direction)
            body.update({"timestampFrom": int(t_from), "timestampTo": int(t_to), "pageNumber": page,
                         "pageSize": page_size, "search_text": "", "skip_count": False})
            j = await self.call("POST", f"/v2/api/site/{C.UNIFI_SITE}/traffic-flows", body) or {}
            out.extend(j.get("data") or [])
            if not j.get("has_next"):
                break
        return out


def unifi_status(sta, health, devices):
    """Turn stat/sta, stat/health and stat/device into the router panel's shape."""
    clients, names = [], {}
    for c in sta:
        wired = bool(c.get("is_wired"))
        # *-r counters are bytes per second seen from the network side: tx = towards the client.
        d = float(c.get("wired-tx_bytes-r" if wired else "tx_bytes-r") or 0) * 8 / 1000
        u = float(c.get("wired-rx_bytes-r" if wired else "rx_bytes-r") or 0) * 8 / 1000
        ip = c.get("ip") or c.get("last_ip")
        name = c.get("name") or c.get("hostname")
        if ip and name:
            names[ip] = name
        clients.append({"ip": ip, "name": name, "mac": c.get("mac"),
                        "type": "ethernet" if wired else "wireless", "essid": c.get("essid"),
                        "active": True, "down_kbps": d, "up_kbps": u, "signal": c.get("signal")})
    clients.sort(key=lambda c: -(c["down_kbps"] + c["up_kbps"]))

    hw = next((h for h in health if h.get("subsystem") == "wan"), {})
    isp = hw.get("isp_name") or hw.get("isp_organization")
    throughput = {"down_kbps": float(hw.get("rx_bytes-r") or 0) * 8 / 1000,
                  "up_kbps": float(hw.get("tx_bytes-r") or 0) * 8 / 1000}
    wan = []
    gw = next((d for d in devices or [] if d.get("type") in ("udm", "ugw", "uxg", "ucg")
               or any(re.fullmatch(r"wan\d*", k) for k in d)), None)
    if gw:
        uplink = gw.get("uplink") or {}
        for key in sorted(k for k in gw if re.fullmatch(r"wan\d*", k) and isinstance(gw[k], dict)):
            w = gw[key]
            n = int(key[3:] or 1)
            up = bool(w.get("up") and w.get("ip"))
            active = bool(w.get("is_uplink")) or (up and w.get("ip") == uplink.get("ip"))
            wan.append({"id": n, "name": f"WAN {n}" + (f" · {isp}" if active and isp else ""),
                        "status": "Connected" if up else "Not connected",
                        "led": "green" if up else "off", "ip": w.get("ip"),
                        "type": w.get("media") or w.get("type"),
                        "uptime": uplink.get("uptime") if active else None,
                        "enable": up, "priority": None})
            throughput_w = (w.get("rx_bytes-r"), w.get("tx_bytes-r"))
            if active and not hw and throughput_w[0] is not None:
                throughput = {"down_kbps": float(throughput_w[0]) * 8 / 1000,
                              "up_kbps": float(throughput_w[1] or 0) * 8 / 1000}
    elif hw:
        ok = hw.get("status") == "ok"
        wan.append({"id": 1, "name": "WAN 1" + (f" · {isp}" if isp else ""),
                    "status": "Connected" if ok else (hw.get("status") or "unknown"),
                    "led": "green" if ok else "off", "ip": hw.get("wan_ip"), "type": None,
                    "uptime": None, "enable": ok, "priority": None})
    return clients, names, wan, throughput


def parse_forwards(rows, names):
    """WAN port -> {name, target} from rest/portforward ("80,443" and "8000-8010" both occur)."""
    out = {}
    for r in rows:
        if r.get("enabled") is False:
            continue
        tgt = r.get("fwd") or ""
        info = {"name": r.get("name") or "", "target": names.get(tgt) or tgt, "ip": tgt}
        for part in str(r.get("dst_port") or "").split(","):
            part = part.strip()
            try:
                if "-" in part:
                    a, b = (int(x) for x in part.split("-", 1))
                    for p in range(a, min(b, a + 512) + 1):
                        out[p] = info
                elif part:
                    out[int(part)] = info
            except ValueError:
                continue
    return out


async def unifi_status_loop(u):
    devices, n = None, 0
    while True:
        try:
            sta, health = await u.stat("sta"), await u.stat("health")
            if n % 4 == 0 or devices is None:   # the device list is large and changes slowly
                try:
                    devices = await u.stat("device")
                except Exception as ex:  # noqa: BLE001
                    C.log.debug("UniFi device list failed: %s", ex)
                try:
                    j = await u.call("GET", f"/api/s/{C.UNIFI_SITE}/rest/portforward")
                    C.STATE.forwards = parse_forwards((j or {}).get("data") or [], C.STATE.client_names)
                except Exception as ex:  # noqa: BLE001
                    C.log.debug("UniFi port forwards failed: %s", ex)
            n += 1
            clients, names, wan, throughput = unifi_status(sta, health, devices)
            if names:
                changed = any(C.STATE.client_names.get(k) != v for k, v in names.items())
                C.STATE.client_names.update(names)
                if changed:
                    C.STORE.set_kv("client_names", C.STATE.client_names)
            for w in wan:
                if w["ip"] and C.is_public(w["ip"]) and w["led"] == "green":
                    C.STATE.learn_home(w["ip"], "UniFi WAN")
            C.STATE.router.update({"ok": True, "error": None, "wan": wan, "clients": clients, "lag": C.STATE.api_lag,
                                 "updated": time.time(), "throughput": throughput})
            await C.STATE.broadcast({"type": "router", "p": C.STATE.router})
        except Exception as ex:  # noqa: BLE001
            C.STATE.router.update({"ok": False, "error": str(ex)[:200]})
            C.log.warning("UniFi poll failed: %s", ex)
        await asyncio.sleep(C.UNIFI_POLL)


def fw_from_flow(fl, ts):
    """Map a blocked UniFi traffic flow onto the firewall-event shape. None for LAN-to-LAN blocks."""
    s, d = fl.get("source") or {}, fl.get("destination") or {}
    src, dst = s.get("ip"), d.get("ip")
    if not src or not dst:
        return None
    direction = (fl.get("direction") or "").lower()
    if C.is_public(src) and (direction == "incoming" or not C.is_public(dst)):
        dr, lan_side, far_side = "in", d, s
    elif C.is_public(dst):
        dr, lan_side, far_side = "out", s, d
    else:
        return None
    pols = [p for p in (fl.get("policies") or []) if isinstance(p, dict)]
    policy = next((p.get("name") or p.get("policy_name") for p in pols
                   if p.get("name") or p.get("policy_name")), None)
    if not policy and pols:
        policy = (pols[0].get("type") or "").replace("_", " ").capitalize() or None

    def toint(x):
        try:
            return int(x)
        except (TypeError, ValueError):
            return None
    return {"ts": ts, "action": "Denied", "dir": dr, "conn": None, "src": src, "dst": dst,
            "proto": (fl.get("protocol") or "").upper() or None,
            "spt": toint(s.get("port")), "dpt": toint(d.get("port")),
            "len": (fl.get("traffic_data") or {}).get("bytes_total"), "ttl": None,
            "policy": policy, "domain": next(iter(far_side.get("domains") or []), None),
            "name": lan_side.get("client_name") or lan_side.get("host_name")}


async def unifi_flow_loop(u):
    """Traffic Flows: blocked flows -> attack map, domains -> names for remote IPs, and
    (while no NetFlow is arriving) byte counts for the traffic view."""
    seen = OrderedDict()
    cursor = C.STORE.get_kv("unifi_cursor")
    backfill = cursor is None
    while True:
        started = time.time()
        now_ms = int(started * 1000)
        try:
            # UniFi publishes flows late (about 30 s on Network 10, about 17 minutes on Network 11), so the
            # cursor is the newest flow time seen so far, not the clock. Re-read a short overlap behind it.
            wide_from = max((cursor or 0) - 90_000, now_ms - 3 * 3600_000)
            got = []
            if C.FW_SOURCE in ("api", "both"):
                blocked_from = now_ms - 86400_000 if backfill else max((cursor or 0) - 90_000, now_ms - 86400_000)
                got += await u.flows(blocked_from, now_ms, action=["blocked"])
            got += await u.flows(wide_from if not backfill else now_ms - 600_000, now_ms)
            if backfill or not C.STORE.get_kv("inbound_seeded"):
                got += await u.flows(now_ms - 86400_000, now_ms - 600_000, direction=["incoming"], max_pages=4)
                C.STORE.set_kv("inbound_seeded", True)
            fresh = []
            for fl in got:
                fid = fl.get("id")
                if fid is None or fid in seen:
                    continue
                seen[fid] = 1
                fresh.append(fl)
            while len(seen) > 100000:
                seen.popitem(last=False)
            fresh.sort(key=lambda f: f.get("time") or 0)
            count_bytes = C.STATE.flow_source() == "api"
            live = []
            for fl in fresh:
                ts = (fl.get("time") or fl.get("flow_end_time") or now_ms) / 1000
                s, d = fl.get("source") or {}, fl.get("destination") or {}
                for side in (s, d):
                    ip, doms = side.get("ip"), side.get("domains") or []
                    if ip and doms and C.is_public(ip):
                        C.STATE.learn_domain(ip, doms[0])
                    nm = side.get("client_name") or side.get("host_name")
                    if ip and nm and C.is_local(ip):
                        C.STATE.client_names.setdefault(ip, nm)
                if (fl.get("action") or "").lower() == "blocked":
                    if C.FW_SOURCE in ("api", "both"):
                        e = fw_from_flow(fl, ts)
                        if e and (C.FW_SOURCE == "api" or C.fw_dedupe(e, "api")):
                            await C.ingest_fw(e, live=not backfill and ts > started - 2700)
                    continue
                td = fl.get("traffic_data") or {}
                if (fl.get("direction") or "").lower() == "incoming" and C.is_public(s.get("ip") or ""):
                    # NetFlow can't tell who opened a connection, so inbound always comes from here.
                    await C.ingest_inbound(s.get("ip"), PROTO_NUM.get((fl.get("protocol") or "").upper(), 0),
                                         d.get("port"), td.get("bytes_rx") or 0, td.get("bytes_tx") or 0, ts,
                                         live=not backfill and ts > started - 2700)
                    continue
                if not count_bytes:
                    continue
                f = C.AGG.add({"src": s.get("ip"), "dst": d.get("ip"), "sport": s.get("port") or 0,
                             "dport": d.get("port") or 0,
                             "proto": PROTO_NUM.get((fl.get("protocol") or "").upper(), 0),
                             "octets": td.get("bytes_tx") or 0, "rev_octets": td.get("bytes_rx") or 0,
                             "packets": td.get("packets_total") or 0}, ts)
                if f:
                    C.STATE.flow_rate.append((ts, f["up"] + f["down"]))
                    f["ts"] = ts
                    live.append(f)
            if fresh:
                C.STATE.last_api_flow = started
                if count_bytes:
                    C.STATE.last_flow = {"ts": started, "from": "UniFi API", "source": "api"}
            newest = max((f.get("time") or 0 for f in got), default=0)
            cursor = max(cursor or 0, min(newest, now_ms)) or now_ms - 1800_000
            if newest:
                C.STATE.api_lag = max(0, (now_ms - newest) / 1000)
            backfill = False
            C.STORE.set_kv("unifi_cursor", cursor)
            # Spread the biggest new flows over the poll interval so the map animates.
            live.sort(key=lambda x: -(x["up"] + x["down"]))
            live = [f for f in live[:30] if f["up"] + f["down"] > 0]
            gap = min(0.3, C.UNIFI_FLOW_POLL / (len(live) + 1))
            for f in live:
                g = C.GEO.lookup(f["remote"])
                f.update({"name": C.STATE.name_of(f["lan"]), "lat": g["lat"], "lon": g["lon"], "cc": g["cc"],
                          "country": g["country"], "org": g["org"],
                          "service": C.service_name(f["proto"], f["rport"]),
                          "domain": C.STATE.domains.get(f["remote"])})
                C.STATE.recent_flows.appendleft(f)
                await C.STATE.broadcast({"type": "flow", "f": f})
                await asyncio.sleep(gap)
        except Exception as ex:  # noqa: BLE001
            C.log.warning("UniFi traffic flows failed: %s", ex)
        await asyncio.sleep(max(1.0, C.UNIFI_FLOW_POLL - (time.time() - started)))


async def unifi_poller():
    if not C.UNIFI_URL:
        return
    if not C.UNIFI_API_KEY and not (C.UNIFI_USER and C.UNIFI_PASS):
        C.STATE.router.update({"ok": False, "error": "set the UniFi username and password (or UNIFI_API_KEY)"})
        return
    jar = aiohttp.CookieJar(unsafe=True)   # the console is addressed by IP
    async with aiohttp.ClientSession(cookie_jar=jar, timeout=aiohttp.ClientTimeout(total=20)) as s:
        u = UniFi(s)
        await asyncio.gather(unifi_status_loop(u), unifi_flow_loop(u))


class BlockError(Exception):
    """A refusal the page should show as-is."""


class Blocker:
    """Creates and removes block rules on the UniFi gateway (zone-based firewall).

    Only objects whose name starts with C.BLOCK_PREFIX are ever read back as ours, changed or deleted.
      hosts      address group "<prefix>blocked hosts" + one policy per direction that uses it
      countries  one region policy per direction
      pairs      one policy per (device, remote host)
    """
    DIRS = (("out", "internal", "external"), ("in", "external", "internal"), ("gateway", "external", "gateway"))

    def __init__(self):
        self.lock = asyncio.Lock()
        self.fails, self.locked_until = 0, 0.0
        self.sessions, self.ro, self.rw = [], None, None
        self.demo = {"policies": [], "groups": [], "n": 0} if (C.DEMO and not C.UNIFI_URL) else None
        self.cache, self.cache_t = None, 0.0

    @property
    def GROUP(self):
        return C.BLOCK_PREFIX + "blocked hosts"

    @property
    def enabled(self):
        return self.why_off() is None

    def why_off(self):
        if not C.FEAT["blocking"]:
            return "the Block button is switched off in settings"
        if C.ROUTER != "unifi":
            return "the Block button needs a UniFi router"
        if not C.ADMIN_PIN:
            return "ADMIN_PIN is not set"
        if self.demo is None and not (C.UNIFI_URL and C.UNIFI_ADMIN_USER and C.UNIFI_ADMIN_PASS):
            return "the UniFi blocking account is not set"
        return None

    # -- transport -------------------------------------------------------------------------------
    def _client(self, write):
        if write and self.rw is None:
            s = aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=25), cookie_jar=aiohttp.CookieJar(unsafe=True))
            self.sessions.append(s)
            self.rw = UniFi(s, C.UNIFI_ADMIN_USER, C.UNIFI_ADMIN_PASS)
        if not write and self.ro is None:
            s = aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=25), cookie_jar=aiohttp.CookieJar(unsafe=True))
            self.sessions.append(s)
            self.ro = UniFi(s)
        return self.rw if write else self.ro

    async def close(self):
        for s in self.sessions:
            await s.close()

    async def _policies(self):
        if self.demo is not None:
            return [dict(p) for p in self.demo["policies"]]
        return await self._client(False).call("GET", f"/v2/api/site/{C.UNIFI_SITE}/firewall-policies") or []

    async def _zones(self):
        if self.demo is not None:
            return {"internal": "z-int", "external": "z-ext", "gateway": "z-gw"}
        rows = await self._client(False).call("GET", f"/v2/api/site/{C.UNIFI_SITE}/firewall/zone") or []
        z = {r.get("zone_key"): r["_id"] for r in rows if r.get("zone_key")}
        if not all(k in z for k in ("internal", "external", "gateway")):
            raise BlockError("This gateway does not use the zone-based firewall, so the monitor can't add rules to it.")
        return z

    async def _groups(self):
        if self.demo is not None:
            return [dict(g) for g in self.demo["groups"]]
        j = await self._client(False).call("GET", f"/api/s/{C.UNIFI_SITE}/rest/firewallgroup") or {}
        return j.get("data") or []

    def _demo_id(self):
        self.demo["n"] += 1
        return f"demo{self.demo['n']:04d}"

    async def _put_group(self, g, members):
        body = {"name": self.GROUP, "group_type": "address-group", "group_members": sorted(members)}
        if self.demo is not None:
            if g:
                next(x for x in self.demo["groups"] if x["_id"] == g["_id"])["group_members"] = body["group_members"]
                return g["_id"]
            body["_id"] = self._demo_id()
            self.demo["groups"].append(body)
            return body["_id"]
        u = self._client(True)
        if g:
            await u.call("PUT", f"/api/s/{C.UNIFI_SITE}/rest/firewallgroup/{g['_id']}", {**g, **body})
            return g["_id"]
        j = await u.call("POST", f"/api/s/{C.UNIFI_SITE}/rest/firewallgroup", body) or {}
        return (j.get("data") or [{}])[0].get("_id")

    async def _del_group(self, g):
        self._own(g)
        if self.demo is not None:
            self.demo["groups"] = [x for x in self.demo["groups"] if x["_id"] != g["_id"]]
            return
        await self._client(True).call("DELETE", f"/api/s/{C.UNIFI_SITE}/rest/firewallgroup/{g['_id']}")

    @staticmethod
    def _own(obj):
        if not str(obj.get("name", "")).startswith(C.BLOCK_PREFIX):
            raise BlockError("Refusing to touch a UniFi object the monitor did not create.")

    async def _create_policy(self, name, src, dst, ipv="BOTH"):
        end = {"match_opposite_ports": False, "port_matching_type": "ANY"}
        body = {"name": name, "enabled": True, "action": "BLOCK", "protocol": "all", "ip_version": ipv,
                "connection_state_type": "ALL", "connection_states": [], "create_allow_respond": False,
                "logging": True, "match_ip_sec": False, "match_opposite_protocol": False,
                "icmp_typename": "ANY", "icmp_v6_typename": "ANY", "schedule": {"mode": "ALWAYS"},
                "description": "Created by the traffic monitor",
                "source": {**end, **src}, "destination": {**end, **dst}}
        self._own(body)
        if self.demo is not None:
            body["_id"] = self._demo_id()
            self.demo["policies"].append(body)
            return body
        return await self._client(True).call("POST", f"/v2/api/site/{C.UNIFI_SITE}/firewall-policies", body)

    async def _update_policy(self, p):
        self._own(p)
        if self.demo is not None:
            self.demo["policies"] = [p if x["_id"] == p["_id"] else x for x in self.demo["policies"]]
            return
        await self._client(True).call("PUT", f"/v2/api/site/{C.UNIFI_SITE}/firewall-policies/{p['_id']}", p)

    async def _delete_policy(self, p):
        self._own(p)
        if p.get("predefined"):
            raise BlockError("Refusing to delete a built-in policy.")
        if self.demo is not None:
            self.demo["policies"] = [x for x in self.demo["policies"] if x["_id"] != p["_id"]]
            return
        u = self._client(True)
        try:
            await u.call("DELETE", f"/v2/api/site/{C.UNIFI_SITE}/firewall-policies/{p['_id']}")
        except RuntimeError as ex:
            if "HTTP 40" not in str(ex):
                raise
            await u.call("POST", f"/v2/api/site/{C.UNIFI_SITE}/firewall-policies/batch-delete", [p["_id"]])

    # -- reading what is blocked --------------------------------------------------------------------
    @staticmethod
    def _ours(policies):
        return [p for p in policies if str(p.get("name", "")).startswith(C.BLOCK_PREFIX) and not p.get("predefined")]

    def _named(self, policies, name):
        return next((p for p in self._ours(policies) if p["name"] == name), None)

    @staticmethod
    def _is_pair(p):
        return p.get("source", {}).get("matching_target") == "CLIENT" and p.get("destination", {}).get("matching_target") == "IP"

    @staticmethod
    def _is_devcc(p):
        return p.get("source", {}).get("matching_target") == "CLIENT" and p.get("destination", {}).get("matching_target") == "REGION"

    async def current(self, fresh=False):
        if not fresh and self.cache is not None and time.time() - self.cache_t < 20:
            return self.cache
        policies, groups = await self._policies(), await self._groups()
        g = next((x for x in groups if x.get("name") == self.GROUP), None)
        hosts = []
        for ip in (g or {}).get("group_members") or []:
            geo = C.GEO.lookup(ip) or {}
            hosts.append({"ip": ip, "domain": C.STATE.domains.get(ip), "org": geo.get("org"), "cc": geo.get("cc"),
                          "country": geo.get("country")})
        ccs = set()
        for d, _, _ in self.DIRS:
            p = self._named(policies, f"{C.BLOCK_PREFIX}blocked countries ({d})")
            side = (p or {}).get("destination" if d == "out" else "source") or {}
            ccs.update(side.get("regions") or [])
        macs = {str(c.get("mac") or "").lower(): c for c in C.STATE.router.get("clients") or []}
        pairs = []
        devcc = []
        for p in self._ours(policies):
            if self._is_devcc(p):
                for mac in p["source"].get("client_macs") or []:
                    c = macs.get(mac.lower()) or {}
                    for cc in p["destination"].get("regions") or []:
                        devcc.append({"id": p["_id"], "mac": mac, "lan": c.get("ip"), "cc": cc, "country": C.country_name(cc) or cc,
                                      "name": (C.STATE.name_of(c["ip"]) if c.get("ip") else None) or c.get("name") or mac})
            if not self._is_pair(p):
                continue
            for mac in p["source"].get("client_macs") or []:
                c = macs.get(mac.lower()) or {}
                for ip in p["destination"].get("ips") or []:
                    pairs.append({"id": p["_id"], "mac": mac, "lan": c.get("ip"),
                                  "name": (C.STATE.name_of(c["ip"]) if c.get("ip") else None) or c.get("name") or mac,
                                  "ip": ip, "domain": C.STATE.domains.get(ip), "org": (C.GEO.lookup(ip) or {}).get("org")})
        C.STATE.blocked = {"cc": set(ccs), "ips": {h["ip"] for h in hosts},
                         "pairs": {(p["lan"], p["ip"]) for p in pairs if p["lan"]},
                         "devcc": {(d["lan"], d["cc"]) for d in devcc if d["lan"]}}
        self.cache = {"hosts": hosts, "countries": [{"cc": c, "country": C.country_name(c) or c} for c in sorted(ccs)],
                      "pairs": pairs, "devcountries": devcc}
        self.cache_t = time.time()
        return self.cache

    # -- checks ---------------------------------------------------------------------------------
    @staticmethod
    def _wan_ips():
        ips = {w.get("ip") for w in C.STATE.router.get("wan") or []}
        ips.add((C.STATE.home() or {}).get("ip"))
        return ips - {None}

    def _check_host(self, ip):
        try:
            a = ipaddress.ip_address(str(ip))
        except ValueError:
            raise BlockError("That is not an IP address.") from None
        if a.version != 4:
            raise BlockError("Only IPv4 addresses can be blocked from here for now.")
        if not a.is_global:
            raise BlockError("That is a private or special address, not an internet host.")
        if str(a) in self._wan_ips():
            raise BlockError("That is your own internet address.")
        return str(a)

    def _check_cc(self, cc, everyone=True):
        cc = str(cc or "").upper()
        if not re.fullmatch(r"[A-Z]{2}", cc) or C.country_name(cc) is None:
            raise BlockError("Unknown country code.")
        if not everyone:        # one device may be cut off from any country, including your own
            return cc
        home = {(C.GEO.lookup(ip) or {}).get("cc") for ip in self._wan_ips()} - {None}
        if cc in home or (not home and cc == "US"):
            raise BlockError("That is the country you are in. Blocking it would cut off most of the internet.")
        return cc

    # -- actions --------------------------------------------------------------------------------
    async def _host_policies(self, policies, zones, gid):
        for d, a, b in self.DIRS:
            name = f"{C.BLOCK_PREFIX}blocked hosts ({d})"
            if self._named(policies, name):
                continue
            ipside = {"matching_target": "IP", "matching_target_type": "OBJECT", "ip_group_id": gid,
                      "match_opposite_ips": False}
            src, dst = {"zone_id": zones[a], "matching_target": "ANY"}, {"zone_id": zones[b], "matching_target": "ANY"}
            if d == "out":
                dst.update(ipside)
            else:
                src.update(ipside)
            await self._create_policy(name, src, dst, "IPV4")

    async def block_host(self, ip):
        ip = self._check_host(ip)
        policies, groups, zones = await self._policies(), await self._groups(), await self._zones()
        g = next((x for x in groups if x.get("name") == self.GROUP), None)
        members = set((g or {}).get("group_members") or [])
        already = ip in members
        gid = g["_id"] if already else await self._put_group(g, members | {ip})
        if not gid:
            raise RuntimeError("UniFi did not return the new group's id")
        await self._host_policies(policies, zones, gid)
        return "already blocked" if already else "blocked"

    async def unblock_host(self, ip):
        ip = self._check_host(ip)
        policies, groups = await self._policies(), await self._groups()
        g = next((x for x in groups if x.get("name") == self.GROUP), None)
        members = set((g or {}).get("group_members") or [])
        if ip not in members:
            return "was not blocked"
        members.discard(ip)
        if members:
            await self._put_group(g, members)
        else:                                   # nothing left: remove the policies, then the empty group
            for d, _, _ in self.DIRS:
                p = self._named(policies, f"{C.BLOCK_PREFIX}blocked hosts ({d})")
                if p:
                    await self._delete_policy(p)
            await self._del_group(g)
        return "unblocked"

    async def block_country(self, cc):
        cc = self._check_cc(cc)
        policies, zones = await self._policies(), await self._zones()
        changed = False
        for d, a, b in self.DIRS:
            name = f"{C.BLOCK_PREFIX}blocked countries ({d})"
            side = "destination" if d == "out" else "source"
            p = self._named(policies, name)
            if p:
                regions = list(p[side].get("regions") or [])
                if cc not in regions:
                    p[side]["regions"] = sorted(regions + [cc])
                    await self._update_policy(p)
                    changed = True
                continue
            region = {"matching_target": "REGION", "regions": [cc]}
            src, dst = {"zone_id": zones[a], "matching_target": "ANY"}, {"zone_id": zones[b], "matching_target": "ANY"}
            (dst if d == "out" else src).update(region)
            await self._create_policy(name, src, dst)
            changed = True
        return "blocked" if changed else "already blocked"

    async def unblock_country(self, cc):
        cc = str(cc or "").upper()
        policies = await self._policies()
        changed = False
        for d, _, _ in self.DIRS:
            side = "destination" if d == "out" else "source"
            p = self._named(policies, f"{C.BLOCK_PREFIX}blocked countries ({d})")
            if not p or cc not in (p[side].get("regions") or []):
                continue
            left = [r for r in p[side]["regions"] if r != cc]
            if left:
                p[side]["regions"] = left
                await self._update_policy(p)
            else:
                await self._delete_policy(p)
            changed = True
        return "unblocked" if changed else "was not blocked"

    async def block_pair(self, lan, ip):
        ip = self._check_host(ip)
        c = next((x for x in C.STATE.router.get("clients") or [] if x.get("ip") == lan and x.get("mac")), None)
        if not c:
            raise BlockError("That device is not in UniFi's client list right now, so its MAC address is unknown.")
        mac = c["mac"].lower()
        policies, zones = await self._policies(), await self._zones()
        for p in self._ours(policies):
            if self._is_pair(p) and mac in [m.lower() for m in p["source"].get("client_macs") or []] \
                    and ip in (p["destination"].get("ips") or []):
                return "already blocked"
        dev = re.sub(r"[^A-Za-z0-9 ._-]", "", C.STATE.name_of(lan) or c.get("name") or lan).strip()[:28] or lan
        await self._create_policy(
            f"{C.BLOCK_PREFIX}{dev} to {ip}",
            {"zone_id": zones["internal"], "matching_target": "CLIENT", "client_macs": [mac]},
            {"zone_id": zones["external"], "matching_target": "IP", "matching_target_type": "SPECIFIC",
             "ips": [ip], "match_opposite_ips": False}, "IPV4")
        return "blocked"

    def _device(self, lan):
        c = next((x for x in C.STATE.router.get("clients") or [] if x.get("ip") == lan and x.get("mac")), None)
        if not c:
            raise BlockError("That device is not in UniFi's client list right now, so its MAC address is unknown.")
        dev = re.sub(r"[^A-Za-z0-9 ._-]", "", C.STATE.name_of(lan) or c.get("name") or lan).strip()[:28] or lan
        return c["mac"].lower(), dev

    async def block_devcountry(self, lan, cc):
        cc = self._check_cc(cc, everyone=False)
        mac, dev = self._device(lan)
        policies, zones = await self._policies(), await self._zones()
        for p in self._ours(policies):
            if self._is_devcc(p) and mac in [m.lower() for m in p["source"].get("client_macs") or []] \
                    and cc in (p["destination"].get("regions") or []):
                return "already blocked"
        cname = re.sub(r"[^A-Za-z0-9 ._-]", "", C.country_name(cc) or cc)[:30]
        await self._create_policy(
            f"{C.BLOCK_PREFIX}{dev} to {cname}",
            {"zone_id": zones["internal"], "matching_target": "CLIENT", "client_macs": [mac]},
            {"zone_id": zones["external"], "matching_target": "REGION", "regions": [cc]})
        return "blocked"

    async def unblock_pair(self, pid):
        p = next((x for x in self._ours(await self._policies())
                  if x["_id"] == pid and (self._is_pair(x) or self._is_devcc(x))), None)
        if not p:
            return "was not blocked"
        await self._delete_policy(p)
        return "unblocked"

    async def act(self, action, kind, body):
        async with self.lock:
            if kind == "host":
                r = await (self.block_host if action == "block" else self.unblock_host)(body.get("ip"))
            elif kind == "country":
                r = await (self.block_country if action == "block" else self.unblock_country)(body.get("cc"))
            elif kind == "pair" and action == "block":
                r = await self.block_pair(str(body.get("lan") or ""), body.get("ip"))
            elif kind == "devcountry" and action == "block":
                r = await self.block_devcountry(str(body.get("lan") or ""), body.get("cc"))
            elif kind == "pair":
                r = await self.unblock_pair(str(body.get("id") or ""))
            else:
                raise BlockError("Unknown kind of block.")
            self.cache = None
            try:
                await self.current(fresh=True)      # so the traffic view stops counting it at once
            except Exception:  # noqa: BLE001
                pass
            return r


async def test(cfg):
    """Log in with the given settings and read one thing. Returns a sentence for the settings page."""
    url, site = cfg["unifi_url"], cfg["unifi_site"] or "default"
    if not url:
        raise RuntimeError("Enter the console address first.")
    ssl = None if cfg["unifi_verify_tls"] else False
    out = []
    async with aiohttp.ClientSession(cookie_jar=aiohttp.CookieJar(unsafe=True),
                                     timeout=aiohttp.ClientTimeout(total=15)) as s:
        for label, user, pw in (("Read account", cfg["unifi_user"], cfg["unifi_pass"]),
                                ("Blocking account", cfg["unifi_admin_user"], cfg["unifi_admin_pass"])):
            if not (user and pw):
                if label == "Read account":
                    raise RuntimeError("Enter the username and password first.")
                continue
            s.cookie_jar.clear()
            async with s.post(f"{url}/api/auth/login", ssl=ssl,
                              json={"username": user, "password": pw, "rememberMe": False}) as r:
                if r.status != 200:
                    raise RuntimeError(f"{label}: login refused (HTTP {r.status}).")
            async with s.get(f"{url}/proxy/network/api/s/{site}/stat/health", ssl=ssl) as r:
                if r.status != 200:
                    raise RuntimeError(f"{label}: logged in, but site '{site}' did not answer (HTTP {r.status}).")
            out.append(f"{label}: OK")
    return ". ".join(out) + "."
