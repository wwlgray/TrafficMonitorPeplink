"""
ThreatMap collector.

- Listens for remote syslog and NetFlow/IPFIX (UDP) from the router
- Parses firewall event lines ("Denied CONN=wan SRC=... DST=... PROTO=TCP SPT=.. DPT=..")
- Geolocates source IPs offline with DB-IP Lite (city + ASN) databases
- Stores events in SQLite, serves stats over HTTP and streams live events over WebSocket
- Optionally polls the router's API (routers/: Peplink or UniFi) for WAN status, clients and more
- Settings come from the environment and can be overridden on the settings page (settings.py)
"""
import asyncio
import datetime as dt
import gzip
import hmac
import ipaddress
import json
import logging
import os
import random
import re
import sqlite3
import sys
import threading
import time
import urllib.request
from collections import deque
from pathlib import Path

import aiohttp
from aiohttp import web
import maxminddb

from collections import OrderedDict

from flows import FlowDecoder, TrafficAgg, classify, is_local   # noqa: F401 (is_local: used by routers)
import routers
from routers.unifi import BlockError, Blocker
from settings import Settings

log = logging.getLogger("threatmap")
logging.basicConfig(level=os.environ.get("LOG_LEVEL", "INFO"),
                    format="%(asctime)s %(levelname)s %(message)s")

# --------------------------------------------------------------------------- config
def env(name, default=None):
    v = os.environ.get(name)
    return v if v not in (None, "") else default

SYSLOG_PORT = int(env("SYSLOG_PORT", 5514))
HTTP_PORT = int(env("HTTP_PORT", 8088))
DATA_DIR = Path(env("DATA_DIR", "/data"))
DB_PATH = DATA_DIR / "threatmap.db"
GEO_DIR = DATA_DIR / "geoip"
RETENTION_DAYS = int(env("RETENTION_DAYS", 30))
DEMO = env("DEMO", "0") in ("1", "true", "yes")
HOME_LAT = env("HOME_LAT")
HOME_LON = env("HOME_LON")
HOME_LABEL = env("HOME_LABEL", "Home")
UNIFI_URL = (env("UNIFI_URL") or "").rstrip("/")          # e.g. https://192.168.1.1 (UniFi OS console)
UNIFI_USER = env("UNIFI_USER")
UNIFI_PASS = env("UNIFI_PASS")
UNIFI_API_KEY = env("UNIFI_API_KEY")                       # alternative to user/pass where the console accepts it
UNIFI_SITE = env("UNIFI_SITE", "default")
UNIFI_VERIFY_TLS = env("UNIFI_VERIFY_TLS", "0") in ("1", "true", "yes")
UNIFI_POLL = int(env("UNIFI_POLL", 15))                    # clients / WAN status, seconds
UNIFI_FLOW_POLL = int(env("UNIFI_FLOW_POLL", 10))          # Traffic Flows API, seconds
# Where blocked connections come from: "api" (UniFi Traffic Flows, default) or "syslog" (firewall log lines).
# Blocking (optional, off unless all three are set): a second UniFi account that may edit firewall
# policies, used only for block/unblock, and a PIN the page asks for on every change.
UNIFI_ADMIN_USER = env("UNIFI_ADMIN_USER")
UNIFI_ADMIN_PASS = env("UNIFI_ADMIN_PASS")
# The settings page and the Block button ask for this PIN on every change. BLOCK_PIN is the older name.
ADMIN_PIN = env("ADMIN_PIN") or env("BLOCK_PIN")
# Every object the monitor creates on the router starts with this.
BLOCK_PREFIX = os.environ.get("BLOCK_PREFIX") or "TMonitor - "
PEPLINK_URL = (env("PEPLINK_URL") or "").rstrip("/")       # e.g. https://192.168.50.1
PEPLINK_USER = env("PEPLINK_USER")
PEPLINK_PASS = env("PEPLINK_PASS")
PEPLINK_VERIFY_TLS = env("PEPLINK_VERIFY_TLS", "0") in ("1", "true", "yes")
PEPLINK_POLL = int(env("PEPLINK_POLL", 15))
FW_SOURCE = (env("FW_SOURCE", "both") or "both").lower()   # both | api | syslog
# Where byte counts come from: "netflow", "api", or "auto" (API until NetFlow/IPFIX packets arrive).
FLOW_SOURCE = (env("FLOW_SOURCE", "auto") or "auto").lower()
FLOW_PORT = int(env("FLOW_PORT", 2055))
# Website relay (optional): base URL of a companion site (e.g. https://example.com/network) plus its agent key.
SITE_URL = (env("SITE_URL") or "").rstrip("/")
SITE_AGENT_KEY = env("SITE_AGENT_KEY")
# The footer's Source link. AGPL: a modified copy that others can reach must point at its own source.
SOURCE_URL = env("SOURCE_URL", "https://github.com/wwlgray/TrafficMonitorPeplink")
if DEMO and not UNIFI_URL:
    FW_SOURCE = "syslog"   # the demo generator speaks syslog
# Which router's API to use: none | peplink | unifi. Unset: whichever one has an address.
ROUTER = (env("ROUTER") or ("unifi" if UNIFI_URL else "peplink" if PEPLINK_URL else "unifi" if DEMO else "none")).lower()
if ROUTER not in routers.ROUTERS:
    ROUTER = "none"
# Feature switches (FEAT_<NAME>=0 in .env turns one off; the settings page overrides).
FEAT = {k: env("FEAT_" + k.upper(), "1") in ("1", "true", "yes", "on")
        for k in ("inbound", "country", "live", "shade", "missile", "block_help", "blocking", "router_log", "relay")}
FEAT_NEEDS = {"inbound": "inbound", "shade": "blocking", "blocking": "blocking", "block_help": "block_help"}   # feature -> router capability


def fw_source():
    """Where blocked connections come from. A router without a flows API only has syslog."""
    return FW_SOURCE if routers.caps(ROUTER)["flows_api"] else "syslog"


def feat(name):
    """Is this feature on, and can the chosen router do it?"""
    need = FEAT_NEEDS.get(name)
    return bool(FEAT.get(name)) and (not need or routers.caps(ROUTER)[need])


CGNAT_NET = ipaddress.ip_network("100.64.0.0/10")
STATIC_DIR = Path(__file__).parent / "static"

SERVICES = {
    20: "FTP-data", 21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS", 80: "HTTP",
    81: "HTTP-alt", 110: "POP3", 111: "RPC", 123: "NTP", 135: "MS-RPC", 137: "NetBIOS",
    139: "NetBIOS", 143: "IMAP", 161: "SNMP", 389: "LDAP", 443: "HTTPS", 445: "SMB",
    465: "SMTPS", 500: "IKE", 502: "Modbus", 587: "SMTP", 631: "IPP", 993: "IMAPS",
    995: "POP3S", 1080: "SOCKS", 1194: "OpenVPN", 1433: "MSSQL", 1521: "Oracle",
    1723: "PPTP", 1883: "MQTT", 1900: "SSDP", 2222: "SSH-alt", 2323: "Telnet-alt",
    2375: "Docker", 2376: "Docker", 3128: "Proxy", 3306: "MySQL", 3389: "RDP",
    3478: "STUN", 4444: "Metasploit", 5000: "UPnP", 5060: "SIP", 5061: "SIP-TLS",
    5432: "Postgres", 5555: "ADB", 5900: "VNC", 5985: "WinRM", 6379: "Redis",
    6443: "K8s API", 7547: "TR-069", 8000: "HTTP-alt", 8008: "HTTP-alt", 8080: "HTTP-proxy",
    8081: "HTTP-alt", 8443: "HTTPS-alt", 8888: "HTTP-alt", 9000: "HTTP-alt", 9090: "HTTP-alt",
    9200: "Elastic", 10000: "Webmin", 11211: "Memcached", 27017: "MongoDB", 37215: "Huawei",
    49152: "UPnP", 51820: "WireGuard", 4001: "IPFS / P2P", 853: "DNS-over-TLS", 5228: "Google Push", 5223: "Apple Push",
    1935: "RTMP", 8801: "Zoom", 3479: "STUN", 3480: "STUN", 3481: "STUN", 19302: "Google Meet",
    4500: "IPsec NAT-T", 41641: "Tailscale", 9993: "ZeroTier", 27015: "Steam", 3074: "Xbox Live",
    3659: "PlayStation", 6881: "BitTorrent", 554: "RTSP", 8883: "MQTT-TLS", 5353: "mDNS",
}


def service_name(proto, port):
    if proto == 17 and port == 443:
        return "QUIC"
    if proto == 1:
        return "ICMP"
    return SERVICES.get(port, "")


# --------------------------------------------------------------------------- geoip
class Geo:
    def __init__(self):
        self.city = None
        self.asn = None
        self.cache = {}

    def _download(self, kind, dest):
        today = dt.date.today()
        months = [today, (today.replace(day=1) - dt.timedelta(days=1))]
        for m in months:
            url = f"https://download.db-ip.com/free/dbip-{kind}-lite-{m:%Y-%m}.mmdb.gz"
            try:
                log.info("Downloading %s", url)
                req = urllib.request.Request(url, headers={"User-Agent": "threatmap/1.0 (+self-hosted)"})
                with urllib.request.urlopen(req, timeout=180) as r:
                    data = gzip.decompress(r.read())
                tmp = dest.with_suffix(".tmp")
                tmp.write_bytes(data)
                tmp.replace(dest)
                return True
            except Exception as e:  # noqa: BLE001
                log.warning("GeoIP download failed (%s): %s", url, e)
        return False

    def ensure(self):
        GEO_DIR.mkdir(parents=True, exist_ok=True)
        for kind in ("city", "asn"):
            p = GEO_DIR / f"dbip-{kind}-lite.mmdb"
            stale = not p.exists() or (time.time() - p.stat().st_mtime) > 35 * 86400
            if stale:
                self._download(kind, p)
        self.load()

    def load(self):
        c = GEO_DIR / "dbip-city-lite.mmdb"
        a = GEO_DIR / "dbip-asn-lite.mmdb"
        self.city = maxminddb.open_database(str(c)) if c.exists() else None
        self.asn = maxminddb.open_database(str(a)) if a.exists() else None
        self.cache.clear()
        log.info("GeoIP loaded: city=%s asn=%s", bool(self.city), bool(self.asn))

    def lookup(self, ip):
        if ip in self.cache:
            return self.cache[ip]
        out = {"cc": None, "country": None, "city": None, "region": None,
               "lat": None, "lon": None, "asn": None, "org": None}
        try:
            if self.city:
                r = self.city.get(ip) or {}
                out["cc"] = (r.get("country") or {}).get("iso_code")
                out["country"] = ((r.get("country") or {}).get("names") or {}).get("en")
                out["city"] = ((r.get("city") or {}).get("names") or {}).get("en")
                subs = r.get("subdivisions") or []
                if subs:
                    out["region"] = (subs[0].get("names") or {}).get("en")
                loc = r.get("location") or {}
                out["lat"], out["lon"] = loc.get("latitude"), loc.get("longitude")
            if self.asn:
                r = self.asn.get(ip) or {}
                out["asn"] = r.get("autonomous_system_number")
                out["org"] = r.get("autonomous_system_organization")
        except Exception:  # noqa: BLE001
            pass
        if len(self.cache) > 50000:
            self.cache.clear()
        self.cache[ip] = out
        return out


GEO = Geo()

# --------------------------------------------------------------------------- parsing
KV = re.compile(r"\b([A-Z]{2,6})=(\S*)")
ACTION = re.compile(r"\b(Allowed|Denied|Dropped|Rejected|Blocked|Accepted)\b", re.I)
SYSLOG_PRI = re.compile(r"^<(\d{1,3})>")
UNIFI_RULE = re.compile(r"\[([A-Za-z0-9_ .:-]+?)-([ADR])-(\d+)\]")
UNIFI_DESCR = re.compile(r'DESCR="([^"]{1,120})"')


def is_public(ip):
    try:
        a = ipaddress.ip_address(ip)
        return a.is_global
    except ValueError:
        return False


def parse_line(raw):
    """Return (kind, payload). kind is 'fw' for firewall events, 'event' for anything else."""
    line = raw.strip()
    m = SYSLOG_PRI.match(line)
    severity = None
    if m:
        severity = int(m.group(1)) & 7
        line = line[m.end():]
    kv = dict(KV.findall(line))
    if "SRC" in kv and "DST" in kv:
        am = ACTION.search(line)
        action = (am.group(1).capitalize() if am else "Logged")
        um, dm = UNIFI_RULE.search(line), UNIFI_DESCR.search(line)
        if um:  # UniFi firewall log: the letter is the rule action (Accept / Drop / Reject)
            action = "Allowed" if um.group(2) == "A" else "Denied"
        if action in ("Dropped", "Rejected", "Blocked"):
            action = "Denied"
        if action == "Accepted":
            action = "Allowed"
        src, dst = kv.get("SRC"), kv.get("DST")
        conn = (kv.get("CONN") or "").lower()
        if conn == "wan" or (is_public(src) and not is_public(dst)):
            direction = "in"
        elif is_public(dst) and not is_public(src):
            direction = "out"
        else:
            direction = "in" if is_public(src) else "local"
        def toint(x):
            try:
                return int(x)
            except (TypeError, ValueError):
                return None
        return "fw", {
            "ts": time.time(), "action": action, "dir": direction, "conn": conn or None,
            "src": src, "dst": dst, "proto": (kv.get("PROTO") or "").upper() or None,
            "spt": toint(kv.get("SPT")), "dpt": toint(kv.get("DPT")),
            "len": toint(kv.get("LEN")), "ttl": toint(kv.get("TTL")),
            "policy": ((dm.group(1) if dm else None) or (um.group(1).replace("_", " ") if um else None)),
        }
    # Not a firewall line: keep as a router event (WAN up/down, admin login, etc.)
    msg = re.sub(r"^[A-Z][a-z]{2}\s+\d+\s+[\d:]{8}\s+", "", line)  # strip BSD timestamp
    return "event", {"ts": time.time(), "severity": severity, "msg": msg[:500]}


# --------------------------------------------------------------------------- storage
class Store:
    def __init__(self, path):
        path.parent.mkdir(parents=True, exist_ok=True)
        self.db = sqlite3.connect(str(path), check_same_thread=False)
        self.mu = threading.RLock()   # one connection, read from worker threads: one statement at a time
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("PRAGMA synchronous=NORMAL")
        self.db.executescript("""
        CREATE TABLE IF NOT EXISTS fw (
            ts REAL, action TEXT, dir TEXT, src TEXT, dst TEXT, proto TEXT,
            spt INTEGER, dpt INTEGER, cc TEXT, country TEXT, city TEXT, region TEXT,
            lat REAL, lon REAL, asn INTEGER, org TEXT);
        CREATE INDEX IF NOT EXISTS fw_ts ON fw(ts);
        CREATE INDEX IF NOT EXISTS fw_src ON fw(src, ts);
        CREATE TABLE IF NOT EXISTS events (ts REAL, severity INTEGER, msg TEXT);
        CREATE INDEX IF NOT EXISTS ev_ts ON events(ts);
        CREATE TABLE IF NOT EXISTS kv (k TEXT PRIMARY KEY, v TEXT);
        CREATE TABLE IF NOT EXISTS domains (ip TEXT PRIMARY KEY, domain TEXT, ts REAL);
        CREATE TABLE IF NOT EXISTS inbound (
            t INTEGER, remote TEXT, proto INTEGER, lport INTEGER, up INTEGER, down INTEGER, flows INTEGER,
            cc TEXT, country TEXT, city TEXT, lat REAL, lon REAL, org TEXT,
            PRIMARY KEY (t, remote, proto, lport)) WITHOUT ROWID;
        CREATE INDEX IF NOT EXISTS inbound_cc ON inbound(cc, t);
        CREATE TABLE IF NOT EXISTS block_audit (
            ts REAL, action TEXT, kind TEXT, target TEXT, client TEXT, ok INTEGER, detail TEXT);
        """)
        self.pending_in = []
        have = {r[1] for r in self.db.execute("PRAGMA table_info(fw)")}
        for col in ("policy", "domain", "name"):
            if col not in have:
                self.db.execute(f"ALTER TABLE fw ADD COLUMN {col} TEXT")
        self.pending_dom = {}
        self.pending_fw = []
        self.pending_ev = []

    def add_fw(self, e):
        self.pending_fw.append(e)

    def add_event(self, e):
        self.pending_ev.append(e)

    def flush(self):
        if self.pending_fw:
            rows = [(e["ts"], e["action"], e["dir"], e["src"], e["dst"], e["proto"], e["spt"],
                     e["dpt"], e["cc"], e["country"], e["city"], e["region"], e["lat"], e["lon"],
                     e["asn"], e["org"], e.get("policy"), e.get("domain"), e.get("name"))
                    for e in self.pending_fw]
            self.db.executemany("""INSERT INTO fw (ts, action, dir, src, dst, proto, spt, dpt, cc, country, city,
                                   region, lat, lon, asn, org, policy, domain, name)
                                   VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""", rows)
            self.pending_fw = []
        if self.pending_in:
            self.db.executemany("""INSERT INTO inbound VALUES (?,?,?,?,?,?,1,?,?,?,?,?,?)
                                   ON CONFLICT (t, remote, proto, lport) DO UPDATE SET
                                   up = up + excluded.up, down = down + excluded.down, flows = flows + 1""",
                                self.pending_in)
            self.pending_in = []
        if self.pending_dom:
            now = time.time()
            self.db.executemany("INSERT OR REPLACE INTO domains VALUES (?,?,?)",
                                [(ip, dom, now) for ip, dom in self.pending_dom.items()])
            self.pending_dom = {}
        if self.pending_ev:
            self.db.executemany("INSERT INTO events VALUES (?,?,?)",
                                [(e["ts"], e["severity"], e["msg"]) for e in self.pending_ev])
            self.pending_ev = []
        self.db.commit()

    def prune(self):
        cutoff = time.time() - RETENTION_DAYS * 86400
        self.db.execute("DELETE FROM fw WHERE ts < ?", (cutoff,))
        self.db.execute("DELETE FROM events WHERE ts < ?", (cutoff,))
        self.db.execute("DELETE FROM domains WHERE ts < ?", (cutoff,))
        self.db.execute("DELETE FROM inbound WHERE t < ?", (cutoff,))
        self.db.commit()

    def get_kv(self, k):
        r = self.db.execute("SELECT v FROM kv WHERE k=?", (k,)).fetchone()
        return json.loads(r[0]) if r else None

    def set_kv(self, k, v):
        self.db.execute("INSERT OR REPLACE INTO kv VALUES (?,?)", (k, json.dumps(v)))
        self.db.commit()

    def q(self, sql, args=()):
        with self.mu:
            cur = self.db.execute(sql, args)
            cols = [c[0] for c in cur.description]
            return [dict(zip(cols, r)) for r in cur.fetchall()]

    def stats(self, window):
        now = time.time()
        w = {"live": 300, "15m": 900, "1h": 3600, "6h": 21600, "24h": 86400, "7d": 604800}.get(window, 3600)
        since = now - w
        inb = "dir='in' AND action='Denied'"
        n_win = self.q(f"SELECT COUNT(*) n, COUNT(DISTINCT src) ips FROM fw WHERE ts>=? AND {inb}", (since,))[0]
        n_1h = self.q(f"SELECT COUNT(*) n, COUNT(DISTINCT src) ips FROM fw WHERE ts>=? AND {inb}", (now - 3600,))[0]
        n_24h = self.q(f"SELECT COUNT(*) n FROM fw WHERE ts>=? AND {inb}", (now - 86400,))[0]["n"]
        out_denied = self.q("SELECT COUNT(*) n FROM fw WHERE ts>=? AND dir='out' AND action='Denied'",
                            (now - 86400,))[0]["n"]
        countries = self.q(f"""SELECT cc, country, COUNT(*) n, COUNT(DISTINCT src) ips FROM fw
                               WHERE ts>=? AND {inb} AND cc IS NOT NULL
                               GROUP BY cc ORDER BY n DESC LIMIT 12""", (since,))
        ports = self.q(f"""SELECT dpt, proto, COUNT(*) n, COUNT(DISTINCT src) ips FROM fw
                           WHERE ts>=? AND {inb} AND dpt IS NOT NULL
                           GROUP BY dpt, proto ORDER BY n DESC LIMIT 12""", (since,))
        for p in ports:
            p["service"] = SERVICES.get(p["dpt"], "")
        ips = self.q(f"""SELECT src ip, cc, country, city, region, asn, org, COUNT(*) n,
                         COUNT(DISTINCT dpt) ports, MAX(ts) last, MIN(ts) first,
                         GROUP_CONCAT(DISTINCT dpt) port_list
                         FROM fw WHERE ts>=? AND {inb}
                         GROUP BY src ORDER BY n DESC LIMIT 40""", (since,))
        for i in ips:
            pl = (i.pop("port_list") or "").split(",")
            i["port_list"] = [int(x) for x in pl if x][:8]
        points = self.q(f"""SELECT src ip, cc, city, country, org, lat, lon, COUNT(*) n, MAX(ts) last
                            FROM fw WHERE ts>=? AND {inb} AND lat IS NOT NULL
                            GROUP BY src ORDER BY n DESC LIMIT 400""", (since,))
        bucket = max(60, w // 60)
        timeline = self.q(f"""SELECT CAST(ts/? AS INTEGER)*? t, COUNT(*) n FROM fw
                              WHERE ts>=? AND {inb} GROUP BY t ORDER BY t""", (bucket, bucket, since))
        recent = self.q("""SELECT ts, action, dir, src, dst, proto, spt, dpt, cc, country, city, org,
                           policy, domain, name FROM fw ORDER BY ts DESC LIMIT 60""")
        recent_out = self.q("""SELECT ts, action, dir, src, dst, proto, spt, dpt, cc, country, city, org,
                               policy, domain, name FROM fw WHERE ts>=? AND action!='Allowed'
                               AND (dir='out' OR policy LIKE 'TMonitor%') ORDER BY ts DESC LIMIT 40""", (now - 86400,))
        for r in recent + recent_out:
            r["service"] = SERVICES.get(r["dpt"], "")
        events = self.q("SELECT ts, severity, msg FROM events ORDER BY ts DESC LIMIT 30")
        # threat level: last hour vs hourly average over the last 7 days
        week = self.q(f"SELECT COUNT(*) n, MIN(ts) first FROM fw WHERE ts>=? AND {inb}", (now - 7 * 86400,))[0]
        hours = max(1.0, (now - (week["first"] or now)) / 3600)
        baseline = week["n"] / hours
        ratio = (n_1h["n"] / baseline) if baseline > 0 else 0
        if n_1h["n"] == 0:
            level = "QUIET"
        elif ratio < 1.5:
            level = "LOW"
        elif ratio < 3:
            level = "ELEVATED"
        else:
            level = "HIGH"
        return {
            "now": now, "window": window, "window_s": w,
            "kpi": {"blocked_win": n_win["n"], "ips_win": n_win["ips"],
                    "blocked_1h": n_1h["n"], "ips_1h": n_1h["ips"], "blocked_24h": n_24h,
                    "outbound_denied_24h": out_denied, "baseline_per_hour": round(baseline, 1),
                    "ratio": round(ratio, 2), "level": level},
            "countries": countries, "ports": ports, "ips": ips, "points": points,
            "timeline": timeline, "bucket": bucket, "recent": recent, "recent_blocks": recent_out, "events": events,
            "home": STATE.home(), "last_syslog": STATE.last_syslog, "demo": DEMO,
        }


# --------------------------------------------------------------------------- traffic stats
PROTO = {1: "ICMP", 6: "TCP", 17: "UDP", 58: "ICMPv6"}


def traffic_stats(window, lan=None):
    now = time.time()
    w = {"live": 300, "15m": 900, "1h": 3600, "6h": 21600, "24h": 86400, "7d": 604800}.get(window, 3600)
    since = now - w
    q = STORE.q
    # minute rows (last 48h) + hourly rollups (older)
    src = "(SELECT * FROM traffic WHERE t>=? UNION ALL SELECT * FROM traffic_h WHERE t>=?) x"
    joined = src + " LEFT JOIN remotes r ON r.ip=x.remote"
    args = [since, since] + ([lan] if lan else [])

    def where(*conds):
        c = (["x.lan=?"] if lan else []) + list(conds)
        return (" WHERE " + " AND ".join(c)) if c else ""

    tot = q(f"""SELECT COALESCE(SUM(up),0) up, COALESCE(SUM(down),0) down, COALESCE(SUM(flows),0) flows,
                COUNT(DISTINCT lan) devices, COUNT(DISTINCT remote) remotes FROM {src}{where()}""", args)[0]
    devices = q(f"""SELECT lan, SUM(up) up, SUM(down) down, SUM(flows) flows, COUNT(DISTINCT remote) remotes
                    FROM {src}{where()} GROUP BY lan ORDER BY SUM(up)+SUM(down) DESC LIMIT 40""", args)
    for d in devices:
        d["name"] = STATE.name_of(d["lan"])
    orgs = q(f"""SELECT COALESCE(r.org,'Unknown') org, MAX(r.asn) asn,
                 CASE WHEN COUNT(DISTINCT r.cc)=1 THEN MAX(r.cc) END cc, COUNT(DISTINCT r.cc) ncc, SUM(up) up, SUM(down) down,
                 COUNT(DISTINCT x.remote) remotes, SUM(flows) flows FROM {joined}{where()}
                 GROUP BY COALESCE(r.org,'Unknown') ORDER BY SUM(up)+SUM(down) DESC LIMIT 20""", args)
    countries = q(f"""SELECT r.cc, MAX(r.country) country, SUM(up) up, SUM(down) down,
                      COUNT(DISTINCT x.remote) remotes FROM {joined}{where("r.cc IS NOT NULL")}
                      GROUP BY r.cc ORDER BY SUM(up)+SUM(down) DESC LIMIT 40""", args)
    services = q(f"""SELECT proto, rport, SUM(up) up, SUM(down) down, SUM(flows) flows, COUNT(DISTINCT lan) devices
                     FROM {src}{where()} GROUP BY proto, rport ORDER BY SUM(up)+SUM(down) DESC LIMIT 15""", args)
    for sv in services:
        sv["service"] = service_name(sv["proto"], sv["rport"])
        sv["pname"] = PROTO.get(sv["proto"], str(sv["proto"]))
    points = q(f"""SELECT ROUND(r.lat,1) lat, ROUND(r.lon,1) lon, MAX(r.city) city, MAX(r.country) country,
                   MAX(r.cc) cc, SUM(up) up, SUM(down) down, COUNT(DISTINCT x.remote) remotes,
                   GROUP_CONCAT(DISTINCT r.org) orgs
                   FROM {joined}{where("r.lat IS NOT NULL")}
                   GROUP BY ROUND(r.lat,1), ROUND(r.lon,1) ORDER BY SUM(up)+SUM(down) DESC LIMIT 300""", args)
    for pt in points:
        pt["orgs"] = [o for o in (pt["orgs"] or "").split(",") if o][:4]
    bucket = max(60, w // 60)
    if w > 172800:
        bucket = max(bucket, 3600)
    timeline = q(f"""SELECT (t/{bucket})*{bucket} t, SUM(up) up, SUM(down) down FROM {src}{where()}
                     GROUP BY (t/{bucket})*{bucket} ORDER BY t""", args)
    remotes_top = q(f"""SELECT x.remote ip, MAX(r.org) org, MAX(r.cc) cc, MAX(r.city) city, MAX(r.country) country,
                        SUM(up) up, SUM(down) down, GROUP_CONCAT(DISTINCT x.lan) lans,
                        GROUP_CONCAT(DISTINCT x.rport) ports, MAX(x.t) last
                        FROM {joined}{where()} GROUP BY x.remote ORDER BY SUM(up)+SUM(down) DESC LIMIT 40""", args)
    for r in remotes_top:
        r["lans"] = [{"ip": l, "name": STATE.name_of(l)} for l in (r["lans"] or "").split(",") if l][:4]
        r["ports"] = [int(x) for x in (r["ports"] or "").split(",") if x][:6]
        r["domain"] = STATE.domains.get(r["ip"])
    recent = [x for x in STATE.flow_rate if x[0] > now - 60]
    return {"now": now, "window": window, "window_s": w, "bucket": bucket, "lan": lan,
            "lan_name": STATE.name_of(lan) if lan else None,
            "totals": tot, "devices": devices, "orgs": orgs, "countries": countries, "services": services,
            "points": points, "timeline": timeline, "remotes": remotes_top,
            "live_bps": sum(b for _, b in recent) * 8 / 60, "last_flow": STATE.last_flow,
            "flow_source": STATE.flow_source(),
            "inbound": inbound_stats(since) if not lan else None,
            "recent_flows": [dict(f, name=STATE.name_of(f["lan"]), domain=STATE.domains.get(f["remote"]))
                             for f in STATE.recent_flows
                             if not lan or f["lan"] == lan][:40],
            "decoder": DECODER.stats}

WINDOWS = {"live": 300, "15m": 900, "1h": 3600, "6h": 21600, "24h": 86400, "7d": 604800}
ACTIVE_S = 360   # a device counts as "active now" if seen in the last ~5 minutes (minute buckets)


def forward_of(port):
    f = STATE.forwards.get(port)
    return dict(f) if f else None


def inbound_stats(since, cc=None):
    """Allowed connections from the internet to the WAN address (port forwards)."""
    q = STORE.q
    w, args = "t>=?" + (" AND cc=?" if cc else ""), [since] + ([cc] if cc else [])
    tot = q(f"""SELECT COALESCE(SUM(up),0) up, COALESCE(SUM(down),0) down, COALESCE(SUM(flows),0) flows,
                COUNT(DISTINCT remote) remotes FROM inbound WHERE {w}""", args)[0]
    sources = q(f"""SELECT remote ip, MAX(cc) cc, MAX(country) country, MAX(city) city, MAX(org) org,
                    SUM(up) up, SUM(down) down, SUM(flows) flows, MAX(t) last,
                    GROUP_CONCAT(DISTINCT lport) ports FROM inbound WHERE {w}
                    GROUP BY remote ORDER BY SUM(flows) DESC, SUM(up)+SUM(down) DESC LIMIT 60""", args)
    for r in sources:
        r["ports"] = [int(x) for x in (r["ports"] or "").split(",") if x][:6]
        r["forwards"] = [f["name"] for f in map(forward_of, r["ports"]) if f and f.get("name")][:3]
        r["domain"] = STATE.domains.get(r["ip"])
    ports = q(f"""SELECT lport, proto, SUM(flows) flows, COUNT(DISTINCT remote) remotes, SUM(up) up, SUM(down) down
                  FROM inbound WHERE {w} GROUP BY lport, proto ORDER BY SUM(flows) DESC LIMIT 12""", args)
    for p in ports:
        p["forward"] = forward_of(p["lport"])
        p["service"] = SERVICES.get(p["lport"], "")
        p["pname"] = PROTO.get(p["proto"], str(p["proto"]))
    countries = q(f"""SELECT cc, MAX(country) country, SUM(up) up, SUM(down) down, SUM(flows) flows,
                      COUNT(DISTINCT remote) remotes FROM inbound WHERE {w} AND cc IS NOT NULL
                      GROUP BY cc ORDER BY SUM(flows) DESC LIMIT 40""", args)
    points = q(f"""SELECT remote ip, MAX(cc) cc, MAX(city) city, MAX(country) country, MAX(org) org,
                   MAX(lat) lat, MAX(lon) lon, SUM(flows) flows, SUM(up) up, SUM(down) down
                   FROM inbound WHERE {w} AND lat IS NOT NULL GROUP BY remote
                   ORDER BY SUM(flows) DESC LIMIT 200""", args)
    return {"totals": tot, "sources": sources, "ports": ports, "countries": countries, "points": points,
            "recent": [f for f in STATE.recent_in if not cc or f.get("cc") == cc][:30]}


def country_stats(cc, window, live=False):
    """Everything talking to or from one country: devices, inbound sources, blocked connections."""
    now = time.time()
    w = WINDOWS.get(window, 3600)
    since = now - (ACTIVE_S if live else w)
    q = STORE.q
    src = "(SELECT * FROM traffic WHERE t>=? UNION ALL SELECT * FROM traffic_h WHERE t>=?) x"
    pairs = q(f"""SELECT x.lan, x.remote, MAX(r.org) org, MAX(r.city) city, SUM(up) up, SUM(down) down,
                  SUM(flows) flows, MAX(x.t) last, GROUP_CONCAT(DISTINCT x.rport) ports
                  FROM {src} JOIN remotes r ON r.ip=x.remote WHERE r.cc=?
                  GROUP BY x.lan, x.remote ORDER BY SUM(up)+SUM(down) DESC LIMIT 3000""", (since, since, cc))
    devs = {}
    for p in pairs:
        d = devs.setdefault(p["lan"], {"lan": p["lan"], "name": STATE.name_of(p["lan"]), "up": 0, "down": 0,
                                       "flows": 0, "remotes": 0, "last": 0, "hosts": []})
        d["up"] += p["up"]
        d["down"] += p["down"]
        d["flows"] += p["flows"]
        d["remotes"] += 1
        d["last"] = max(d["last"], p["last"])
        if len(d["hosts"]) < 5:
            d["hosts"].append({"ip": p["remote"], "domain": STATE.domains.get(p["remote"]), "org": p["org"],
                               "city": p["city"], "up": p["up"], "down": p["down"], "last": p["last"],
                               "ports": [int(x) for x in (p["ports"] or "").split(",") if x][:3]})
    devices = sorted(devs.values(), key=lambda d: -(d["up"] + d["down"]))
    for d in devices:
        d["active"] = d["last"] >= now - ACTIVE_S
    name = q("SELECT MAX(country) c FROM remotes WHERE cc=?", (cc,))[0]["c"]
    blocked = q("""SELECT ts, dir, src, dst, proto, dpt, policy, domain, name, org FROM fw
                   WHERE cc=? AND ts>=? AND action='Denied' ORDER BY ts DESC LIMIT 40""", (cc, since))
    nblk = q("""SELECT dir, COUNT(*) n FROM fw WHERE cc=? AND ts>=? AND action='Denied' GROUP BY dir""", (cc, since))
    inb = inbound_stats(since, cc)
    if not name:
        name = next((c["country"] for c in inb["countries"]), None) or \
            q("SELECT MAX(country) c FROM fw WHERE cc=?", (cc,))[0]["c"]
    return {"cc": cc, "country": name or cc, "window": window, "live": live, "now": now,
            "totals": {"up": sum(d["up"] for d in devices), "down": sum(d["down"] for d in devices),
                       "devices": len(devices), "active": sum(1 for d in devices if d["active"]),
                       "remotes": len({p["remote"] for p in pairs})},
            "devices": devices[:80], "inbound": {"totals": inb["totals"], "sources": inb["sources"][:30]},
            "blocked": blocked, "blocked_counts": {r["dir"]: r["n"] for r in nblk}}



# --------------------------------------------------------------------------- state
class State:
    def __init__(self):
        self.sockets = set()
        self.home_guess = None
        self.router = {"enabled": ROUTER != "none", "type": ROUTER, "ok": None, "error": None,
                        "wan": [], "clients": [], "updated": None, "throughput": None}
        self.last_syslog = None
        self.last_flow = None
        self.rate = deque(maxlen=600)
        self.flow_rate = deque(maxlen=5000)
        self.recent_flows = deque(maxlen=60)
        self.uplink = deque(maxlen=2000)
        self.site = {"enabled": bool(SITE_URL and SITE_AGENT_KEY and FEAT["relay"]), "ok": None, "error": None, "last": None, "viewers": 0}
        self.names = {}
        # what the monitor's own Block button has blocked; attempts to these are not drawn as traffic
        self.blocked = {"cc": set(), "ips": set(), "pairs": set(), "devcc": set()}
        self.blocked_skipped = 0
        self.blocked_replies = {}    # (lan, remote) -> last time a blocked remote sent this device data
        self.api_lag = None       # seconds between now and the newest flow the UniFi API has published
        self.client_names = {}    # LAN IP -> name, from the UniFi client list
        self.domains = {}         # remote IP -> domain, from UniFi Traffic Flows
        self.last_netflow = None  # last NetFlow/IPFIX packet
        self.last_api_flow = None
        self.forwards = {}        # WAN port -> {"name", "target"} from the port-forward list
        self.recent_in = deque(maxlen=40)
        self.netflow_recs = deque(maxlen=5000)   # times of usable NetFlow records, last 5 min
        self._src = "api"

    def flow_source(self):
        """Which feed is counting bytes right now: 'netflow' or 'api'."""
        if FLOW_SOURCE in ("netflow", "api"):
            return FLOW_SOURCE
        if not (routers.caps(ROUTER)["flows_api"] and (UNIFI_URL or DEMO)):
            return "netflow"
        # NetFlow takes over only while it is really delivering flows: a gateway that sends
        # templates and a trickle of records must not starve the traffic view.
        now = time.time()
        while self.netflow_recs and self.netflow_recs[0] < now - 300:
            self.netflow_recs.popleft()
        want = 10 if self._src == "netflow" else 40   # hysteresis, so it doesn't flap
        self._src = "netflow" if len(self.netflow_recs) >= want else "api"
        return self._src

    def learn_domain(self, ip, domain):
        if not ip or not domain or self.domains.get(ip) == domain:
            return
        if len(self.domains) > 200000:
            self.domains.clear()
        self.domains[ip] = domain
        STORE.pending_dom[ip] = domain

    def is_blocked(self, lan, remote):
        b = self.blocked
        if not (b["cc"] or b["ips"] or b["pairs"] or b["devcc"]):
            return False
        if remote in b["ips"] or (lan, remote) in b["pairs"]:
            return True
        cc = (GEO.lookup(remote) or {}).get("cc")
        return bool(cc) and (cc in b["cc"] or (lan, cc) in b["devcc"])

    def home(self):
        if HOME_LAT and HOME_LON:
            return {"lat": float(HOME_LAT), "lon": float(HOME_LON), "label": HOME_LABEL, "source": "config"}
        if self.home_guess:
            return self.home_guess
        if DEMO:
            return {"lat": 28.3, "lon": -81.6, "label": "Home (demo)", "source": "demo"}
        return None

    def learn_home(self, public_ip, source):
        if (HOME_LAT and HOME_LON) or DEMO:
            return
        if self.home_guess and self.home_guess.get("ip") == public_ip:
            return
        g = GEO.lookup(public_ip)
        if g["lat"] is None:
            return
        self.home_guess = {"lat": g["lat"], "lon": g["lon"], "ip": public_ip, "source": source,
                           "label": HOME_LABEL if HOME_LABEL != "Home" else (g["city"] or "Home")}
        STORE.set_kv("home", self.home_guess)
        log.info("Home location learned from %s: %s", source, self.home_guess)

    def name_of(self, ip):
        if not ip:
            return None
        if ip in self.names:
            return self.names[ip]
        try:
            if ipaddress.ip_address(ip) in CGNAT_NET:
                return "Router WAN (CGNAT)"
        except ValueError:
            pass
        # UniFi tracks clients by MAC, so its names are reliable per IP.
        return self.client_names.get(ip)

    async def broadcast(self, msg):
        if self.site["enabled"]:
            self.uplink.append(msg)
        if not self.sockets:
            return
        data = json.dumps(msg)
        dead = []
        for ws in self.sockets:
            try:
                await ws.send_str(data)
            except Exception:  # noqa: BLE001
                dead.append(ws)
        for ws in dead:
            self.sockets.discard(ws)


STATE = State()
STORE = Store(DB_PATH)
AGG = TrafficAgg(STORE.db, GEO)
DECODER = FlowDecoder()

# --------------------------------------------------------------------------- syslog
class SyslogProtocol(asyncio.DatagramProtocol):
    def __init__(self, queue):
        self.queue = queue

    def datagram_received(self, data, addr):
        try:
            if FlowDecoder.looks_like_flow(data):
                self.queue.put_nowait((data, addr[0]))
            else:
                self.queue.put_nowait((data.decode("utf-8", "replace"), addr[0]))
        except asyncio.QueueFull:
            pass


flow_live = {"budget": 0, "reset": 0.0}


async def handle_flow_packet(data, sender):
    try:
        recs = DECODER.decode(data, sender)
    except Exception as ex:  # noqa: BLE001
        log.debug("bad flow packet from %s: %s", sender, ex)
        return
    now = time.time()
    STATE.last_netflow = now
    STATE.netflow_recs.extend(now for r in recs if classify(r))
    if STATE.flow_source() != "netflow":
        return
    STATE.last_flow = {"ts": now, "from": sender, "source": "netflow"}
    if now - flow_live["reset"] > 1:
        flow_live["budget"], flow_live["reset"] = 0, now
    merged = {}
    for r in recs:
        c = classify(r)
        if c and STATE.is_blocked(c[0], c[1]):
            # The gateway counts a packet before it drops it, so an outgoing record to something
            # blocked is normally a failed attempt (already shown as a blocked event), not traffic.
            # But a connection opened before the block can live on: if the far end has answered
            # this device in the last 20 minutes, it is real traffic and must stay visible.
            pair = (c[0], c[1])
            if c[4]:
                STATE.blocked_replies[pair] = now
                if len(STATE.blocked_replies) > 5000:
                    STATE.blocked_replies.clear()
            elif c[3] and now - STATE.blocked_replies.get(pair, 0) > 1200:
                STATE.blocked_skipped += 1
                continue
        f = AGG.add(r, now)
        if not f:
            continue
        STATE.flow_rate.append((now, f["up"] + f["down"]))
        k = (f["lan"], f["remote"], f["proto"], f["rport"])
        if k in merged:  # both directions of one connection -> one live item
            merged[k]["up"] += f["up"]
            merged[k]["down"] += f["down"]
        else:
            merged[k] = f
    for f in sorted(merged.values(), key=lambda x: -(x["up"] + x["down"])):
        if flow_live["budget"] < 15 and (f["up"] + f["down"]) > 0:
            flow_live["budget"] += 1
            g = GEO.lookup(f["remote"])
            f.update({"name": STATE.name_of(f["lan"]), "lat": g["lat"], "lon": g["lon"], "cc": g["cc"],
                      "country": g["country"], "org": g["org"], "service": service_name(f["proto"], f["rport"]),
                      "domain": STATE.domains.get(f["remote"]), "ts": now})
            STATE.recent_flows.appendleft(f)
            await STATE.broadcast({"type": "flow", "f": f})


fw_live = {"budget": 0, "reset": 0.0}


FW_SEEN = OrderedDict()     # (src, dst, dpt, proto, 5-minute bucket) -> True, from firewall log lines
FW_LAST = OrderedDict()     # (src, dst, dpt, proto) -> time of the last log line let through


def fw_dedupe(e, source):
    """True if this blocked event should be recorded. The gateway logs every retried packet, and the
    UniFi API later reports the same block again, so: one log line per connection per 30 s, and an
    API event only when no log line covered it."""
    key = (e["src"], e["dst"], e["dpt"], e["proto"])
    b = int(e["ts"] // 300)
    if source == "api":
        return not any(key + (b + i,) in FW_SEEN for i in (-1, 0, 1))
    if e["ts"] - FW_LAST.get(key, 0) < 30:
        return False
    FW_LAST[key] = e["ts"]
    FW_LAST.move_to_end(key)
    FW_SEEN[key + (b,)] = True
    for d in (FW_SEEN, FW_LAST):
        while len(d) > 60000:
            d.popitem(last=False)
    return True


async def ingest_fw(e, live=True):
    """Geo-enrich, store and (rate-limited) broadcast one firewall event."""
    g = GEO.lookup(e["src"]) if is_public(e["src"]) else {}
    for k in ("cc", "country", "city", "region", "lat", "lon", "asn", "org"):
        e[k] = g.get(k)
    if e["dir"] == "in" and is_public(e["dst"]):
        STATE.learn_home(e["dst"], "firewall log")
    if e["dir"] == "out" and is_public(e["dst"]):
        dg = GEO.lookup(e["dst"])
        e["dst_lat"], e["dst_lon"] = dg["lat"], dg["lon"]
        e["cc"], e["country"], e["org"] = dg["cc"], dg["country"], dg["org"]
    e["service"] = SERVICES.get(e["dpt"], "")
    STORE.add_fw(e)
    STATE.rate.append(e["ts"])
    if not live:
        return
    now = time.time()
    if now - fw_live["reset"] > 1:
        fw_live["budget"], fw_live["reset"] = 0, now
    if fw_live["budget"] < 40:  # cap live pushes to ~40/s; stats still count everything
        fw_live["budget"] += 1
        await STATE.broadcast({"type": "fw", "e": e})


async def ingest_inbound(remote, proto, lport, up, down, ts, live=True):
    """One allowed connection from the internet to the WAN address."""
    if not feat("inbound"):
        return
    g = GEO.lookup(remote)
    STORE.pending_in.append((int(ts // 60) * 60, remote, proto, lport or 0, up, down,
                             g["cc"], g["country"], g["city"], g["lat"], g["lon"], g["org"]))
    f = {"dir": "in", "remote": remote, "proto": proto, "lport": lport or 0, "up": up, "down": down, "ts": ts,
         "cc": g["cc"], "country": g["country"], "org": g["org"], "lat": g["lat"], "lon": g["lon"],
         "service": SERVICES.get(lport, ""), "forward": forward_of(lport),
         "domain": STATE.domains.get(remote)}
    STATE.recent_in.appendleft(f)
    if live:
        await STATE.broadcast({"type": "flow", "f": f})


async def process_queue(queue):
    while True:
        raw, sender = await queue.get()
        if isinstance(raw, bytes):
            await handle_flow_packet(raw, sender)
            continue
        STATE.last_syslog = {"ts": time.time(), "from": sender}
        for line in raw.splitlines():
            if not line.strip():
                continue
            kind, e = parse_line(line)
            if kind == "fw":
                src = fw_source()
                if src == "syslog":
                    await ingest_fw(e)
                elif src == "both" and e["action"] == "Denied" and e["dir"] in ("in", "out") \
                        and fw_dedupe(e, "syslog"):
                    # live firewall log line; the UniFi API reports the same block minutes later
                    lan, far = (e["src"], e["dst"]) if e["dir"] == "out" else (e["dst"], e["src"])
                    e["name"], e["domain"] = STATE.name_of(lan), STATE.domains.get(far)
                    await ingest_fw(e)
            elif FEAT["router_log"]:
                STORE.add_event(e)
                await STATE.broadcast({"type": "event", "e": e})


async def flusher():
    n = 0
    while True:
        await asyncio.sleep(1)
        try:
            AGG.flush()
            STORE.flush()
        except Exception as ex:  # noqa: BLE001
            log.error("flush failed: %s", ex)
        n += 1
        if n % 3600 == 0:
            try:
                STORE.prune()
                AGG.rollup()
                AGG.prune(RETENTION_DAYS)
                STORE.db.commit()
            except Exception as ex:  # noqa: BLE001
                log.error("rollup failed: %s", ex)


async def geo_refresher():
    while True:
        await asyncio.sleep(86400)
        await asyncio.to_thread(GEO.ensure)




# --------------------------------------------------------------------------- demo traffic
DEMO_SOURCES = [  # (ip prefix, weight) — public ranges across many countries
    ("167.94.138.", 6), ("162.142.125.", 5), ("45.148.10.", 4), ("80.82.77.", 4), ("89.248.165.", 4),
    ("193.163.125.", 3), ("185.224.128.", 3), ("218.92.0.", 5), ("61.177.172.", 4), ("222.186.30.", 3),
    ("103.145.13.", 3), ("175.178.80.", 2), ("43.153.48.", 3), ("119.28.92.", 2), ("5.188.206.", 3),
    ("91.92.250.", 2), ("185.220.101.", 2), ("194.180.48.", 2), ("117.50.180.", 2), ("200.10.40.", 2),
    ("177.53.150.", 2), ("41.216.188.", 1), ("102.130.112.", 1), ("14.161.20.", 2), ("1.53.210.", 1),
    ("36.137.12.", 2), ("59.13.120.", 2), ("190.181.4.", 1), ("146.70.120.", 1), ("47.91.90.", 2),
    ("64.62.197.", 3), ("71.6.199.", 2), ("198.235.24.", 3), ("205.210.31.", 3), ("147.185.132.", 2),
    ("152.32.140.", 2), ("2.57.122.", 2), ("78.128.113.", 2), ("176.111.174.", 2), ("196.251.70.", 1),
]
DEMO_PORTS = [(23, 10), (22, 9), (3389, 6), (445, 5), (80, 5), (443, 3), (8080, 4), (1433, 3),
              (5060, 3), (2323, 2), (6379, 2), (3306, 2), (5900, 2), (8443, 2), (7547, 2), (37215, 2),
              (9200, 1), (27017, 1), (11211, 1), (5555, 2), (0, 8)]


async def demo_generator():
    await asyncio.sleep(2)
    wan_ip = "73.211.14.88"  # an example US residential address for the "home" end of arcs
    srcs = [p for p, w in DEMO_SOURCES for _ in range(w)]
    ports = [p for p, w in DEMO_PORTS for _ in range(w)]
    pinned = {s: str(random.randint(2, 250)) for s, _ in DEMO_SOURCES}

    # Backfill 24h of history once so tiles, baseline and the timeline aren't empty in demo
    if STORE.q("SELECT COUNT(*) n FROM fw")[0]["n"] < 100:
        now = time.time()
        for _ in range(28000):
            prefix = random.choice(srcs)
            src = prefix + (pinned[prefix] if random.random() < 0.7 else str(random.randint(2, 250)))
            dpt = random.choice(ports) or random.randint(1024, 65535)
            kind, e = parse_line(f"Denied CONN=wan SRC={src} DST={wan_ip} PROTO=TCP SPT=40000 DPT={dpt}")
            e["ts"] = now - random.random() * 86400
            g = GEO.lookup(src)
            for k in ("cc", "country", "city", "region", "lat", "lon", "asn", "org"):
                e[k] = g.get(k)
            STORE.add_fw(e)
        STORE.flush()
    loop = asyncio.get_running_loop()
    transport, _ = await loop.create_datagram_endpoint(asyncio.DatagramProtocol,
                                                       remote_addr=("127.0.0.1", SYSLOG_PORT))
    transport.sendto(b"<166>WAN: WAN 1 connected (73.211.14.88)")
    transport.sendto(b"<165>System: Admin login from 192.168.50.10 (web admin)")
    n = 0
    while True:
        prefix = random.choice(srcs)
        last = pinned[prefix] if random.random() < 0.7 else str(random.randint(2, 250))
        src = prefix + last
        dpt = random.choice(ports) or random.randint(1024, 65535)
        proto = "UDP" if dpt in (5060, 11211, 123, 161, 1900) or random.random() < 0.08 else "TCP"
        line = (f"<161>Denied CONN=wan SRC={src} DST={wan_ip} LEN=44 TOS=0x00 PREC=0x00 TTL="
                f"{random.randint(30, 250)} ID={random.randint(1, 65000)} PROTO={proto} "
                f"SPT={random.randint(1024, 65535)} DPT={dpt}"
                + (" WINDOW=1024 RES=0x00 SYN URGP=0 MARK=0x0" if proto == "TCP" else " LEN=24"))
        transport.sendto(line.encode())
        n += 1
        if n % 97 == 0:
            transport.sendto(b"<165>Denied CONN=lan SRC=192.168.50.37 DST=45.148.10.12 LEN=60 TOS=0x00 "
                             b"PREC=0x00 TTL=63 ID=1 DF PROTO=TCP SPT=51432 DPT=4444 WINDOW=64240 SYN URGP=0")
        if n % 400 == 0:
            transport.sendto(b"<166>WAN: WAN 1 connected (73.211.14.88)")
        await asyncio.sleep(random.expovariate(1 / 3.0))


async def demo_inbound():
    """A few allowed inbound connections to pretend port forwards (demo mode)."""
    STATE.forwards = {443: {"name": "Home Assistant", "target": "Home-Server", "ip": "192.168.50.11"},
                      32400: {"name": "Plex", "target": "NAS", "ip": "192.168.50.12"}}
    while True:
        prefix = random.choice(DEMO_SOURCES)[0]
        ip = prefix + str(random.randint(2, 250))
        port = random.choice([443, 443, 443, 32400])
        await ingest_inbound(ip, 6, port, random.randint(200, 40000), random.randint(100, 9000), time.time())
        await asyncio.sleep(random.expovariate(1 / 6.0))


async def demo_router():
    """Fake Router API data so the Network panel can be previewed in demo mode."""
    clients = [("Desktop-PC", "ethernet", None, 900), ("Home-Server", "ethernet", None, 2500),
               ("NAS", "ethernet", None, 300), ("Living-Room-TV", "wireless", "Home", 6000),
               ("iPhone", "wireless", "Home", 400), ("Pixel", "wireless", "Home", 250),
               ("Ring-Doorbell", "wireless", "Home-IoT", 120), ("Printer", "wireless", "Home-IoT", 5),
               ("Thermostat", "wireless", "Home-IoT", 3), ("Laptop", "wireless", "Home", 800)]
    STATE.router["enabled"] = True
    t = 0
    while True:
        t += 1
        lst, down, up = [], 0.0, 0.0
        for i, (name, ctype, essid, base) in enumerate(clients):
            d = max(0.0, random.gauss(base, base * 0.5)) * (3 if (t // 8 + i) % 7 == 0 else 1)
            u = d * random.uniform(0.05, 0.3)
            down, up = down + d, up + u
            lst.append({"ip": f"192.168.50.{10 + i}", "name": name, "mac": f"AA:BB:CC:00:00:{i:02X}",
                        "type": ctype, "essid": essid, "active": True, "down_kbps": d, "up_kbps": u,
                        "signal": 4 if ctype == "wireless" else None})
        lst.sort(key=lambda c: -(c["down_kbps"] + c["up_kbps"]))
        STATE.client_names = {c["ip"]: c["name"] for c in lst}
        STATE.router.update({"ok": True, "error": None, "updated": time.time(), "clients": lst,
                              "throughput": {"down_kbps": down, "up_kbps": up},
                              "wan": [{"id": 1, "name": "WAN 1 · Cable", "status": "Connected", "led": "green",
                                       "ip": "73.211.14.88", "type": "ethernet", "uptime": 86400 * 3 + t * 5,
                                       "enable": True, "priority": 1},
                                      {"id": 2, "name": "WAN 2 · LTE backup", "status": "Standby", "led": "yellow",
                                       "ip": None, "type": "cellular", "uptime": None, "enable": True,
                                       "priority": 2}]})
        await STATE.broadcast({"type": "router", "p": STATE.router})
        await asyncio.sleep(5)


DEMO_DEVICES = [("192.168.50.13", 9.0), ("192.168.50.11", 3.0), ("192.168.50.10", 2.0), ("192.168.50.19", 1.5),
                ("192.168.50.14", 0.8), ("192.168.50.15", 0.6), ("192.168.50.16", 0.3), ("192.168.50.12", 0.5),
                ("192.168.50.17", 0.05), ("192.168.50.18", 0.02)]
DEMO_DESTS = [  # (ip, port, proto, weight, size multiplier)
    ("45.57.40.1", 443, 6, 6, 40), ("198.38.120.130", 443, 6, 3, 40), ("142.250.80.46", 443, 17, 8, 6),
    ("172.217.12.110", 443, 6, 5, 3), ("104.16.132.229", 443, 6, 6, 1), ("52.94.236.248", 443, 6, 4, 1),
    ("13.107.42.14", 443, 6, 5, 1.5), ("20.190.159.0", 443, 6, 3, 0.4), ("17.253.144.10", 443, 6, 4, 2),
    ("157.240.229.35", 443, 6, 4, 2), ("23.215.0.136", 443, 6, 4, 3), ("140.82.112.3", 443, 6, 2, 0.5),
    ("160.79.104.10", 443, 6, 2, 0.3), ("151.101.1.140", 443, 6, 3, 1), ("149.154.167.51", 443, 6, 2, 0.3),
    ("31.13.71.36", 443, 6, 2, 1), ("185.199.108.153", 443, 6, 1, 0.3), ("155.133.248.34", 27015, 17, 2, 4),
    ("8.8.8.8", 53, 17, 3, 0.01), ("1.1.1.1", 853, 6, 2, 0.01), ("162.159.200.1", 123, 17, 1, 0.001),
    ("54.230.10.12", 443, 6, 3, 2), ("34.120.208.123", 443, 6, 2, 0.5), ("185.60.216.35", 443, 6, 1, 0.5),
    ("194.132.197.147", 443, 6, 1, 1), ("103.10.124.1", 27017, 17, 1, 0.2), ("91.198.174.192", 443, 6, 1, 0.2),
    ("212.82.100.150", 443, 6, 1, 0.1), ("49.51.233.10", 443, 6, 1, 0.1), ("200.147.67.142", 443, 6, 1, 0.05),
]


def _demo_flow_pair(now_factor=1.0):
    from flows import encode_ipfix  # noqa: F401
    devs = [d for d, w in DEMO_DEVICES for _ in range(max(1, int(w * 4)))]
    dests = [d for d in DEMO_DESTS for _ in range(d[3])]
    lan = random.choice(devs)
    ip, port, proto, _, mult = random.choice(dests)
    down = int(random.expovariate(1 / (mult * 400_000)) * now_factor) + 200
    up = int(down * random.uniform(0.02, 0.15)) + 100
    sp = random.randint(30000, 65000)
    return [{"src": lan, "dst": ip, "sport": sp, "dport": port, "proto": proto, "octets": up, "packets": up // 900 + 1},
            {"src": ip, "dst": lan, "sport": port, "dport": sp, "proto": proto, "octets": down, "packets": down // 1200 + 1}]


async def demo_flows():
    from flows import encode_ipfix
    await asyncio.sleep(3)
    if not STATE.names:
        STATE.names = {"192.168.50.13": "Living-Room-TV", "192.168.50.11": "Home-Server", "192.168.50.10": "Desktop-PC",
                       "192.168.50.12": "NAS", "192.168.50.16": "Ring-Doorbell"}
    if STORE.q("SELECT COUNT(*) n FROM traffic")[0]["n"] < 50:
        now = time.time()
        for _ in range(9000):
            ts = now - random.random() * 86400
            for r in _demo_flow_pair():
                AGG.add(r, ts)
        AGG.flush()
        STORE.db.commit()
    loop = asyncio.get_running_loop()
    transport, _ = await loop.create_datagram_endpoint(asyncio.DatagramProtocol, remote_addr=("127.0.0.1", SYSLOG_PORT))
    seq = 0
    while True:
        recs = []
        for _ in range(random.randint(1, 4)):
            recs += _demo_flow_pair()
        transport.sendto(encode_ipfix(recs, seq=seq, with_template=(seq % 20 == 0)))
        seq += 1
        await asyncio.sleep(random.uniform(0.4, 1.6))


# --------------------------------------------------------------------------- website relay agent
# The website can't reach in (the home network may be behind CGNAT), so this agent reaches out: it long-polls the
# site for dashboard requests from signed-in viewers, answers them from this dashboard, and
# pushes live events and recent snapshots. Only the paths below are ever answered.
AGENT_PATH = re.compile(r"^/api/(stats|traffic|health|config|ip/[0-9A-Fa-f.:]{2,45}|country/[A-Za-z]{2}|name)(\?[A-Za-z0-9=&.:%_-]*)?$")


def _site_ok(viewers=None):
    STATE.site.update({"ok": True, "error": None, "last": time.time()})
    if viewers is not None:
        STATE.site["viewers"] = viewers


def _site_err(ex):
    STATE.site.update({"ok": False, "error": str(ex)[:200]})


async def _answer(session, local, req):
    method, path = (req.get("method") or "GET").upper(), req.get("path") or ""
    status, body = 404, '{"error":"not allowed"}'
    if AGENT_PATH.match(path) and method in ("GET", "POST") and (method == "GET" or path == "/api/name"):
        try:
            async with local.request(method, f"http://127.0.0.1:{HTTP_PORT}{path}", data=req.get("body"),
                                     headers={"Content-Type": "application/json"} if method == "POST" else None) as r:
                status, body = r.status, await r.text()
        except Exception as ex:  # noqa: BLE001
            status, body = 502, json.dumps({"error": str(ex)[:200]})
    try:
        async with session.post(f"{SITE_URL}/agent/reply/{req['id']}", json={"status": status, "body": body}) as r:
            await r.read()
    except Exception as ex:  # noqa: BLE001
        log.debug("reply failed: %s", ex)


async def site_poll():
    if not STATE.site["enabled"]:
        return
    headers = {"X-Threatmap-Key": SITE_AGENT_KEY, "User-Agent": "threatmap-agent/1.0"}
    backoff = 2
    async with aiohttp.ClientSession(headers=headers, timeout=aiohttp.ClientTimeout(total=40)) as session, \
            aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=30)) as local:
        log.info("Website relay: polling %s", SITE_URL)
        while True:
            try:
                async with session.get(f"{SITE_URL}/agent/next") as r:
                    if r.status == 204:
                        _site_ok()
                        backoff = 2
                        continue
                    if r.status == 404:
                        raise RuntimeError("site refused the agent key (404) or the relay is not deployed")
                    r.raise_for_status()
                    req = await r.json(content_type=None)
                _site_ok()
                backoff = 2
                asyncio.create_task(_answer(session, local, req))
            except asyncio.CancelledError:
                raise
            except Exception as ex:  # noqa: BLE001
                _site_err(ex)
                log.warning("Website relay poll failed: %s (retry in %ss)", ex, backoff)
                await asyncio.sleep(backoff)
                backoff = min(60, backoff * 2)


async def site_uplink():
    """Pushes live events (flows, firewall, router events, router status) about once a second."""
    if not STATE.site["enabled"]:
        return
    headers = {"X-Threatmap-Key": SITE_AGENT_KEY, "User-Agent": "threatmap-agent/1.0"}
    async with aiohttp.ClientSession(headers=headers, timeout=aiohttp.ClientTimeout(total=20)) as session:
        while True:
            await asyncio.sleep(1)
            if not STATE.uplink:
                continue
            batch = []
            while STATE.uplink and len(batch) < 100:
                batch.append(STATE.uplink.popleft())
            try:
                async with session.post(f"{SITE_URL}/agent/events", json=batch) as r:
                    if r.status == 200:
                        _site_ok((await r.json(content_type=None)).get("viewers"))
                    else:
                        raise RuntimeError(f"events HTTP {r.status}")
            except Exception as ex:  # noqa: BLE001
                _site_err(ex)
                await asyncio.sleep(5)  # events during an outage are dropped; the page re-reads on reconnect


async def site_cache():
    """Keeps recent answers on the site so the page has something to show if home drops."""
    if not STATE.site["enabled"]:
        return
    headers = {"X-Threatmap-Key": SITE_AGENT_KEY, "User-Agent": "threatmap-agent/1.0"}
    paths = ["/api/stats?window=1h", "/api/traffic?window=1h", "/api/stats?window=24h", "/api/traffic?window=24h"]
    async with aiohttp.ClientSession(headers=headers, timeout=aiohttp.ClientTimeout(total=30)) as session, \
            aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=30)) as local:
        await asyncio.sleep(10)
        while True:
            for path in paths:
                try:
                    async with local.get(f"http://127.0.0.1:{HTTP_PORT}{path}") as r:
                        body = await r.text()
                    async with session.post(f"{SITE_URL}/agent/cache", json={"path": path, "json": body}) as r:
                        await r.read()
                except Exception as ex:  # noqa: BLE001
                    log.debug("cache push failed: %s", ex)
            await asyncio.sleep(60)


# --------------------------------------------------------------------------- http
PREFIX_OK = re.compile(r"^(/[A-Za-z0-9_-]{1,40}){1,4}$")


def page(request, name, files):
    """Serve a page. Behind a reverse proxy on a sub-path (X-Forwarded-Prefix: /monitor),
    point the page's static files, API calls and WebSocket at that prefix."""
    prefix = request.headers.get("X-Forwarded-Prefix", "").rstrip("/")
    html = (STATIC_DIR / name).read_text(encoding="utf-8")
    # version the page's own scripts and styles so a browser never runs an old copy after an update
    ver = max(int((STATIC_DIR / f).stat().st_mtime) for f in files + (name,))
    for f in files:
        html = html.replace(f'/static/{f}"', f'/static/{f}?v={ver}"')
    if prefix and PREFIX_OK.match(prefix):
        html = html.replace('"/static/', f'"{prefix}/static/')
        tm = json.dumps({"base": prefix, "static": prefix + "/static"})
        html = html.replace("</head>", f"<script>window.TM = {tm};</script>\n</head>", 1)
    return web.Response(text=html, content_type="text/html", headers={"Cache-Control": "no-store"})


async def h_index(request):
    return page(request, "index.html", ("app.js", "map.js", "style.css"))


async def h_settings_page(request):
    return page(request, "settings.html", ("settings.js", "style.css"))


async def h_stats(request):
    window = request.query.get("window", "1h")
    data = await asyncio.to_thread(STORE.stats, window)
    data["router"] = data["peplink"] = STATE.router      # "peplink": the name older pages read
    data["rate_1m"] = sum(1 for t in STATE.rate if t > time.time() - 60)
    return web.json_response(data)


async def h_ip(request):
    ip = request.match_info["ip"]
    since = time.time() - 7 * 86400
    rows = STORE.q("""SELECT ts, action, dir, proto, spt, dpt FROM fw WHERE src=? AND ts>=?
                      ORDER BY ts DESC LIMIT 200""", (ip, since))
    for r in rows:
        r["service"] = SERVICES.get(r["dpt"], "")
    total = STORE.q("SELECT COUNT(*) n FROM fw WHERE src=? AND ts>=?", (ip, since))[0]["n"]
    return web.json_response({"ip": ip, "geo": GEO.lookup(ip), "events": rows, "total": total})


async def h_traffic(request):
    window = request.query.get("window", "1h")
    lan = request.query.get("lan") or None
    data = await asyncio.to_thread(traffic_stats, window, lan)
    return web.json_response(data)


async def h_country(request):
    if not FEAT["country"]:
        return web.json_response({"ok": False, "error": "Country drill-down is switched off in settings."}, status=403)
    cc = request.match_info["cc"].upper()
    if not re.fullmatch(r"[A-Z]{2}", cc):
        return web.json_response({"ok": False, "error": "bad country code"}, status=400)
    live = request.query.get("live") in ("1", "true")
    data = await asyncio.to_thread(country_stats, cc, request.query.get("window", "1h"), live)
    return web.json_response(data)


async def h_name(request):
    try:
        body = await request.json()
        if not isinstance(body, dict):
            raise ValueError
    except (ValueError, json.JSONDecodeError):
        return web.json_response({"ok": False, "error": "expected JSON {ip, name}"}, status=400)
    ip = str(body.get("ip", ""))[:45]
    name = str(body.get("name", "")).strip()[:60]
    try:
        ipaddress.ip_address(ip)
    except ValueError:
        return web.json_response({"ok": False, "error": "bad ip"}, status=400)
    if name:
        STATE.names[ip] = name
    else:
        STATE.names.pop(ip, None)
    STORE.set_kv("names", STATE.names)
    return web.json_response({"ok": True, "names": STATE.names})


# ---------------------------------------------------------------------------------------------- blocking
def country_name(cc):
    """English name for an ISO code we have seen traffic for; None if the code is not a real one."""
    if not (STATIC_DIR / "flags" / f"{cc.lower()}.svg").exists():
        return None
    r = STORE.db.execute("SELECT country FROM remotes WHERE cc=? AND country IS NOT NULL LIMIT 1", (cc,)).fetchone()
    return r[0] if r else cc


class PinGate:
    """The admin PIN, checked on every change; five wrong tries lock changes for 15 minutes."""

    def __init__(self):
        self.fails, self.locked_until = 0, 0.0

    def check(self, pin):
        now = time.time()
        if not ADMIN_PIN:
            raise BlockError("No admin PIN is set. Add ADMIN_PIN to .env and restart the monitor.")
        if now < self.locked_until:
            raise BlockError(f"Too many wrong PINs. Changes are locked for {int((self.locked_until - now) / 60) + 1} more minute(s).")
        if not hmac.compare_digest(str(pin or "").encode(), str(ADMIN_PIN).encode()):
            self.fails += 1
            if self.fails >= 5:
                self.fails, self.locked_until = 0, now + 900
                raise BlockError("Wrong PIN five times. Changes are locked for 15 minutes.")
            raise BlockError(f"Wrong PIN ({5 - self.fails} tries left).")
        self.fails = 0


routers.init(sys.modules[__name__])
PIN = PinGate()
SETTINGS = Settings(sys.modules[__name__])
SETTINGS.load(STORE.get_kv("settings"))
BLOCKER = Blocker()
RUNTIME = []        # tasks that depend on settings: the router poller and the website relay


def start_runtime():
    """(Re)start everything the settings page can change. Called at startup and after each save."""
    global BLOCKER
    for t in RUNTIME:
        t.cancel()
    RUNTIME.clear()
    old, BLOCKER = BLOCKER, Blocker()
    asyncio.create_task(old.close())
    STATE.router.clear()
    STATE.router.update({"enabled": ROUTER != "none", "type": ROUTER, "label": routers.ROUTERS[ROUTER]["label"],
                         "ok": None, "error": None, "wan": [], "clients": [], "updated": None, "throughput": None})
    STATE.forwards, STATE.api_lag = {}, None
    STATE.blocked = {"cc": set(), "ips": set(), "pairs": set(), "devcc": set()}
    STATE.site.update({"enabled": bool(SITE_URL and SITE_AGENT_KEY and FEAT["relay"]), "ok": None, "error": None})
    poller = routers.ROUTERS[ROUTER]["poller"]
    has_url = {"unifi": UNIFI_URL, "peplink": PEPLINK_URL}.get(ROUTER)
    jobs = [site_poll(), site_uplink(), site_cache()]
    if poller and has_url:
        jobs.append(poller())
    elif poller and DEMO:
        jobs.append(demo_router())
    elif poller:
        STATE.router.update({"ok": False, "error": "No router address is set. Open Settings."})
    RUNTIME.extend(asyncio.create_task(j) for j in jobs)
    log.info("Router: %s. Features on: %s", ROUTER, ", ".join(k for k in FEAT if feat(k)) or "none")


def block_target(kind, body):
    if kind == "country":
        return str(body.get("cc") or "").upper()[:2]
    if kind == "devcountry":
        return f"{str(body.get('lan') or '')[:45]} -> {str(body.get('cc') or '').upper()[:2]}"
    if kind == "pair":
        return f"{str(body.get('lan') or body.get('id') or '')[:45]} -> {str(body.get('ip') or '')[:45]}"
    return str(body.get("ip") or "")[:45]


async def blocked_refresher():
    """Keep STATE.blocked in step with the gateway, including rules removed in UniFi itself."""
    while True:
        if BLOCKER.enabled:
            try:
                await BLOCKER.current(fresh=True)
            except Exception as ex:  # noqa: BLE001
                log.debug("block list refresh failed: %s", ex)
        await asyncio.sleep(30)


async def h_blocks(request):
    out = {"enabled": BLOCKER.enabled, "prefix": BLOCK_PREFIX, "hosts": [], "countries": [], "pairs": [], "devcountries": [], "error": None,
           "why_off": None if BLOCKER.enabled else BLOCKER.why_off(),
           "locked": max(0, int(PIN.locked_until - time.time()))}
    if BLOCKER.enabled:
        try:
            out.update(await BLOCKER.current())
        except Exception as ex:  # noqa: BLE001
            out["error"] = str(ex)[:200]
    out["audit"] = STORE.q("SELECT ts, action, kind, target, client, ok, detail FROM block_audit ORDER BY ts DESC LIMIT 30")
    return web.json_response(out)


async def h_block(request):
    action = "unblock" if request.path.endswith("/unblock") else "block"
    try:
        body = await request.json()
        if not isinstance(body, dict):
            raise ValueError
    except (ValueError, json.JSONDecodeError):
        return web.json_response({"ok": False, "error": "expected JSON"}, status=400)
    if not BLOCKER.enabled:
        return web.json_response({"ok": False, "error": f"Blocking is off: {BLOCKER.why_off()}."}, status=403)
    kind = str(body.get("kind") or "")[:10]
    target, ok, status = block_target(kind, body), False, 200
    try:
        PIN.check(body.get("pin"))
        detail = await BLOCKER.act(action, kind, body)
        ok = True
    except BlockError as ex:
        detail, status = str(ex), 400
    except Exception as ex:  # noqa: BLE001
        log.warning("%s %s %s failed: %s", action, kind, target, ex)
        detail, status = f"The router refused the change: {str(ex)[:220]}", 502
    audit(request, action, kind, target, ok, detail)
    return web.json_response({"ok": ok, "result" if ok else "error": detail}, status=status)



# ---------------------------------------------------------------------------------------------- settings
def config_public():
    """What the page needs to decide which panels to show. No secrets."""
    return {"router": ROUTER, "router_label": routers.ROUTERS[ROUTER]["label"], "caps": routers.caps(ROUTER),
            "features": {k: feat(k) for k in FEAT}, "pin_set": bool(ADMIN_PIN), "prefix": BLOCK_PREFIX,
            "relay_configured": bool(SITE_URL and SITE_AGENT_KEY), "demo": DEMO,
            "syslog_port": int(env("SYSLOG_HOST_PORT", SYSLOG_PORT)),
            "source_url": SOURCE_URL if SOURCE_URL.startswith(("http://", "https://")) else None}


async def h_config(request):
    return web.json_response(config_public())


def settings_view():
    return {"config": config_public(), "items": SETTINGS.describe(),
            "routers": [{"id": k, "label": v["label"], "caps": v["caps"]} for k, v in routers.ROUTERS.items()],
            "locked": max(0, int(PIN.locked_until - time.time()))}


async def h_settings(request):
    return web.json_response(settings_view())


async def _settings_body(request):
    try:
        body = await request.json()
        if not isinstance(body, dict) or not isinstance(body.get("values", {}), dict):
            raise ValueError
    except (ValueError, json.JSONDecodeError):
        raise BlockError("expected JSON {pin, values}") from None
    PIN.check(body.get("pin"))
    return body.get("values") or {}


def audit(request, action, kind, target, ok, detail):
    client = (request.headers.get("X-Forwarded-For") or request.remote or "").split(",")[0].strip()[:45]
    with STORE.mu:
        STORE.db.execute("INSERT INTO block_audit VALUES (?,?,?,?,?,?,?)",
                         (time.time(), action, kind, target, client, int(ok), detail))
        STORE.db.commit()


async def h_settings_save(request):
    try:
        values = await _settings_body(request)
        before = {k: SETTINGS.value(k) for k in values if k in SETTINGS.keys}
        saved = SETTINGS.update(values)
    except (BlockError, ValueError) as ex:
        return web.json_response({"ok": False, "error": str(ex)}, status=400)
    STORE.set_kv("settings", saved)
    changed = sorted(k for k, v in before.items() if SETTINGS.value(k) != v)
    audit(request, "settings", "", ", ".join(changed)[:200] or "(no change)", True, "saved")
    start_runtime()
    return web.json_response({"ok": True, "changed": changed, **settings_view()})


async def h_settings_test(request):
    """Try the router login with the values on the form (a blank password means the stored one)."""
    try:
        values = await _settings_body(request)
        cfg = SETTINGS.preview(values)
    except (BlockError, ValueError) as ex:
        return web.json_response({"ok": False, "error": str(ex)}, status=400)
    kind = cfg["router"]
    if kind == "none":
        return web.json_response({"ok": True, "result": "No router selected: nothing to test."})
    try:
        mod = getattr(routers, kind)
        result = await asyncio.wait_for(mod.test(cfg), 20)
        return web.json_response({"ok": True, "result": result})
    except Exception as ex:  # noqa: BLE001
        return web.json_response({"ok": False, "error": (str(ex) or type(ex).__name__)[:200]})


async def h_ws(request):
    ws = web.WebSocketResponse(heartbeat=30)
    await ws.prepare(request)
    STATE.sockets.add(ws)
    try:
        async for _ in ws:
            pass
    finally:
        STATE.sockets.discard(ws)
    return ws


async def h_health(request):
    return web.json_response({"ok": True, "last_syslog": STATE.last_syslog, "last_flow": STATE.last_flow,
                              "flow_decoder": DECODER.stats, "geo": bool(GEO.city),
                              "router": ROUTER, "router_ok": STATE.router.get("ok"),
                              "unifi": STATE.router.get("ok") if ROUTER == "unifi" else None,
                              "peplink": STATE.router.get("ok") if ROUTER == "peplink" else None, "home": STATE.home(), "site": STATE.site,
                              "blocking": BLOCKER.enabled, "api_lag": STATE.api_lag,
                              "blocked_attempts_hidden": STATE.blocked_skipped})


async def on_startup(app):
    await asyncio.to_thread(GEO.ensure)
    STATE.names = STORE.get_kv("names") or {}
    STATE.client_names = STORE.get_kv("client_names") or {}
    STATE.domains = dict(STORE.db.execute("SELECT ip, domain FROM domains").fetchall())
    saved = STORE.get_kv("home")
    if saved and not (HOME_LAT and HOME_LON):
        STATE.home_guess = saved
    queue = asyncio.Queue(maxsize=20000)
    loop = asyncio.get_running_loop()
    await loop.create_datagram_endpoint(lambda: SyslogProtocol(queue), local_addr=("0.0.0.0", SYSLOG_PORT))
    if FLOW_PORT and FLOW_PORT != SYSLOG_PORT:
        await loop.create_datagram_endpoint(lambda: SyslogProtocol(queue), local_addr=("0.0.0.0", FLOW_PORT))
    log.info("Syslog + flows on udp/%d (flows also udp/%d), dashboard on http/%d",
             SYSLOG_PORT, FLOW_PORT, HTTP_PORT)
    if not STATE.home() and not DEMO:
        asyncio.create_task(home_from_public_ip())
    app["tasks"] = [asyncio.create_task(c) for c in
                    (process_queue(queue), flusher(), geo_refresher(), blocked_refresher())]
    start_runtime()
    if DEMO:
        log.info("DEMO mode: generating synthetic firewall events")
        app["tasks"].append(asyncio.create_task(demo_generator()))
        app["tasks"].append(asyncio.create_task(demo_flows()))
        app["tasks"].append(asyncio.create_task(demo_inbound()))


async def home_from_public_ip():
    """Behind CGNAT the router never sees a public IP, so place 'home' by our public address."""
    try:
        async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=10)) as s:
            async with s.get("https://api.ipify.org") as r:
                ip = (await r.text()).strip()
        if is_public(ip):
            STATE.learn_home(ip, "public IP lookup")
    except Exception as ex:  # noqa: BLE001
        log.warning("public IP lookup failed: %s", ex)


async def on_cleanup(app):
    for t in app["tasks"] + RUNTIME:
        t.cancel()
    await BLOCKER.close()
    STORE.flush()


def main():
    app = web.Application()
    app.router.add_get("/", h_index)
    app.router.add_get("/api/stats", h_stats)
    app.router.add_get("/api/ip/{ip}", h_ip)
    app.router.add_get("/api/traffic", h_traffic)
    app.router.add_get("/api/country/{cc}", h_country)
    app.router.add_post("/api/name", h_name)
    app.router.add_get("/api/health", h_health)
    app.router.add_get("/api/blocks", h_blocks)       # block endpoints are deliberately not in AGENT_PATH
    app.router.add_post("/api/block", h_block)
    app.router.add_post("/api/unblock", h_block)
    # settings and block endpoints are deliberately not in AGENT_PATH: the website relay can't reach them
    app.router.add_get("/settings", h_settings_page)
    app.router.add_get("/api/config", h_config)
    app.router.add_get("/api/settings", h_settings)
    app.router.add_post("/api/settings", h_settings_save)
    app.router.add_post("/api/settings/test", h_settings_test)
    app.router.add_get("/ws", h_ws)
    app.router.add_static("/static", STATIC_DIR)
    app.on_startup.append(on_startup)
    app.on_cleanup.append(on_cleanup)
    web.run_app(app, host="0.0.0.0", port=HTTP_PORT, access_log=None)


if __name__ == "__main__":
    main()
