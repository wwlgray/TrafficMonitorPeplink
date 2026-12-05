"""
Flow export decoding (NetFlow v5, NetFlow v9, IPFIX / v10) and traffic aggregation.

Flows are classified into (lan device, remote host) pairs. Bytes the device sent are "up",
bytes it received are "down". Aggregates are kept per minute for 48 hours and rolled up
per hour for the retention period.
"""
import ipaddress
import socket
import struct
import time

# IPFIX / NetFlow v9 information elements we care about
IE = {
    1: "octets", 2: "packets", 4: "proto", 7: "sport", 8: "src4", 11: "dport", 12: "dst4",
    23: "rev_octets", 24: "rev_packets", 27: "src6", 28: "dst6", 61: "direction",
    85: "octets", 86: "packets", 150: "start_s", 151: "end_s", 152: "start_ms", 153: "end_ms",
    21: "last_sw", 22: "first_sw",
}


def _uint(b):
    return int.from_bytes(b, "big")


def _addr(name, b):
    if name in ("src4", "dst4") and len(b) == 4:
        return socket.inet_ntop(socket.AF_INET, b)
    if name in ("src6", "dst6") and len(b) == 16:
        return socket.inet_ntop(socket.AF_INET6, b)
    return None


class FlowDecoder:
    def __init__(self):
        self.templates = {}   # (exporter, domain, template_id) -> [(ie, length, enterprise)]
        self.stats = {"packets": 0, "records": 0, "no_template": 0, "versions": {}}

    @staticmethod
    def looks_like_flow(data):
        if len(data) < 16 or data[:1] == b"<":
            return False
        return struct.unpack("!H", data[:2])[0] in (5, 9, 10)

    def decode(self, data, exporter):
        ver = struct.unpack("!H", data[:2])[0]
        self.stats["packets"] += 1
        self.stats["versions"][ver] = self.stats["versions"].get(ver, 0) + 1
        if ver == 5:
            return self._v5(data)
        if ver == 9:
            return self._v9(data, exporter)
        if ver == 10:
            return self._ipfix(data, exporter)
        return []

    # ---------------------------------------------------------------- v5
    def _v5(self, data):
        count = struct.unpack("!H", data[2:4])[0]
        out = []
        for i in range(count):
            off = 24 + i * 48
            r = data[off:off + 48]
            if len(r) < 48:
                break
            src, dst = socket.inet_ntoa(r[0:4]), socket.inet_ntoa(r[4:8])
            pkts, octets = struct.unpack("!II", r[16:24])
            sport, dport = struct.unpack("!HH", r[32:36])
            out.append({"src": src, "dst": dst, "sport": sport, "dport": dport, "proto": r[38],
                        "octets": octets, "packets": pkts})
        self.stats["records"] += len(out)
        return out

    # ---------------------------------------------------------------- v9
    def _v9(self, data, exporter):
        domain = struct.unpack("!I", data[16:20])[0]
        off, out = 20, []
        while off + 4 <= len(data):
            set_id, length = struct.unpack("!HH", data[off:off + 4])
            if length < 4:
                break
            body = data[off + 4:off + length]
            if set_id == 0:
                p = 0
                while p + 4 <= len(body):
                    tid, fc = struct.unpack("!HH", body[p:p + 4])
                    p += 4
                    fields = []
                    for _ in range(fc):
                        t, ln = struct.unpack("!HH", body[p:p + 4])
                        p += 4
                        fields.append((t, ln, 0))
                    self.templates[(exporter, domain, tid)] = fields
            elif set_id >= 256:
                out.extend(self._data_set(body, self.templates.get((exporter, domain, set_id))))
            off += length
        self.stats["records"] += len(out)
        return out

    # ---------------------------------------------------------------- IPFIX
    def _ipfix(self, data, exporter):
        total = struct.unpack("!H", data[2:4])[0]
        domain = struct.unpack("!I", data[12:16])[0]
        off, out = 16, []
        end = min(total, len(data))
        while off + 4 <= end:
            set_id, length = struct.unpack("!HH", data[off:off + 4])
            if length < 4:
                break
            body = data[off + 4:off + length]
            if set_id == 2:
                p = 0
                while p + 4 <= len(body):
                    tid, fc = struct.unpack("!HH", body[p:p + 4])
                    p += 4
                    if fc == 0:  # template withdrawal
                        self.templates.pop((exporter, domain, tid), None)
                        continue
                    fields = []
                    for _ in range(fc):
                        t, ln = struct.unpack("!HH", body[p:p + 4])
                        p += 4
                        ent = 0
                        if t & 0x8000:
                            t &= 0x7FFF
                            ent = struct.unpack("!I", body[p:p + 4])[0]
                            p += 4
                        fields.append((t, ln, ent))
                    self.templates[(exporter, domain, tid)] = fields
            elif set_id >= 256:
                out.extend(self._data_set(body, self.templates.get((exporter, domain, set_id))))
            off += length
        self.stats["records"] += len(out)
        return out

    def _data_set(self, body, fields):
        if not fields:
            self.stats["no_template"] += 1
            return []
        out = []
        p = 0
        fixed = all(ln != 0xFFFF for _, ln, _ in fields)
        rec_len = sum(ln for _, ln, _ in fields) if fixed else None
        while p < len(body):
            if fixed and p + rec_len > len(body):
                break  # padding
            rec = {}
            try:
                for t, ln, ent in fields:
                    if ln == 0xFFFF:
                        ln = body[p]
                        p += 1
                        if ln == 255:
                            ln = struct.unpack("!H", body[p:p + 2])[0]
                            p += 2
                    v = body[p:p + ln]
                    p += ln
                    if ent:
                        continue
                    name = IE.get(t)
                    if not name:
                        continue
                    if name.startswith(("src", "dst")) and name[-1] in "46":
                        a = _addr(name, v)
                        if a:
                            rec[name[:3]] = a
                    else:
                        rec[name] = _uint(v)
            except (IndexError, struct.error):
                break
            if "src" in rec and "dst" in rec:
                out.append(rec)
            if not fixed and p >= len(body) - 3:
                break
        return out


# ------------------------------------------------------------------------- classification
def is_local(ip):
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return not a.is_global and not a.is_multicast


def is_global(ip):
    try:
        a = ipaddress.ip_address(ip)
        return a.is_global and not a.is_multicast
    except ValueError:
        return False


def classify(rec):
    """Return (lan, remote, rport, up_bytes, down_bytes, packets) or None."""
    src, dst = rec.get("src"), rec.get("dst")
    octets = rec.get("octets", 0) or 0
    rev = rec.get("rev_octets", 0) or 0
    pk = (rec.get("packets", 0) or 0) + (rec.get("rev_packets", 0) or 0)
    sport, dport = rec.get("sport", 0) or 0, rec.get("dport", 0) or 0
    if is_local(src) and is_global(dst):
        return src, dst, dport, octets, rev, pk
    if is_global(src) and is_local(dst):
        return dst, src, sport, rev, octets, pk
    return None


SCHEMA = """
CREATE TABLE IF NOT EXISTS traffic (
    t INTEGER, lan TEXT, remote TEXT, proto INTEGER, rport INTEGER,
    up INTEGER, down INTEGER, pkts INTEGER, flows INTEGER,
    PRIMARY KEY (t, lan, remote, proto, rport)) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS traffic_t ON traffic(t);
CREATE TABLE IF NOT EXISTS traffic_h (
    t INTEGER, lan TEXT, remote TEXT, proto INTEGER, rport INTEGER,
    up INTEGER, down INTEGER, pkts INTEGER, flows INTEGER,
    PRIMARY KEY (t, lan, remote, proto, rport)) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS traffic_h_t ON traffic_h(t);
CREATE TABLE IF NOT EXISTS remotes (
    ip TEXT PRIMARY KEY, cc TEXT, country TEXT, city TEXT, lat REAL, lon REAL, asn INTEGER, org TEXT);
"""

UPSERT = """INSERT INTO {tbl} (t, lan, remote, proto, rport, up, down, pkts, flows)
            VALUES (?,?,?,?,?,?,?,?,?)
            ON CONFLICT (t, lan, remote, proto, rport) DO UPDATE SET
              up = up + excluded.up, down = down + excluded.down,
              pkts = pkts + excluded.pkts, flows = flows + excluded.flows"""


class TrafficAgg:
    def __init__(self, db, geo):
        self.db = db
        self.geo = geo
        db.executescript(SCHEMA)
        self.pending = {}
        self.known_remotes = set(r[0] for r in db.execute("SELECT ip FROM remotes"))
        self.last_flow = None
        self.live_budget = 0

    def add(self, rec, now=None):
        c = classify(rec)
        if not c:
            return None
        lan, remote, rport, up, down, pk = c
        now = now or time.time()
        minute = int(now // 60) * 60
        proto = rec.get("proto", 0) or 0
        if proto not in (6, 17):
            rport = 0
        key = (minute, lan, remote, proto, rport)
        a = self.pending.get(key)
        if a:
            a[0] += up
            a[1] += down
            a[2] += pk
            a[3] += 1
        else:
            self.pending[key] = [up, down, pk, 1]
        if remote not in self.known_remotes:
            g = self.geo.lookup(remote)
            self.db.execute("INSERT OR REPLACE INTO remotes VALUES (?,?,?,?,?,?,?,?)",
                            (remote, g["cc"], g["country"], g["city"], g["lat"], g["lon"], g["asn"], g["org"]))
            self.known_remotes.add(remote)
        self.last_flow = now
        return {"lan": lan, "remote": remote, "rport": rport, "proto": proto, "up": up, "down": down}

    def flush(self):
        if not self.pending:
            return
        rows = [(k[0], k[1], k[2], k[3], k[4], v[0], v[1], v[2], v[3]) for k, v in self.pending.items()]
        self.pending = {}
        self.db.executemany(UPSERT.format(tbl="traffic"), rows)

    def rollup(self, keep_minutes_hours=48):
        """Fold minute rows older than keep_minutes_hours into hourly rows."""
        cutoff = int((time.time() - keep_minutes_hours * 3600) // 3600) * 3600
        rows = self.db.execute("""SELECT (t/3600)*3600 h, lan, remote, proto, rport,
                                  SUM(up), SUM(down), SUM(pkts), SUM(flows)
                                  FROM traffic WHERE t < ? GROUP BY h, lan, remote, proto, rport""",
                               (cutoff,)).fetchall()
        if rows:
            self.db.executemany(UPSERT.format(tbl="traffic_h"), rows)
            self.db.execute("DELETE FROM traffic WHERE t < ?", (cutoff,))

    def prune(self, retention_days):
        cutoff = time.time() - retention_days * 86400
        self.db.execute("DELETE FROM traffic_h WHERE t < ?", (cutoff,))
        self.db.execute("""DELETE FROM remotes WHERE ip NOT IN (SELECT remote FROM traffic)
                           AND ip NOT IN (SELECT remote FROM traffic_h)""")
        self.known_remotes = set(r[0] for r in self.db.execute("SELECT ip FROM remotes"))


# ------------------------------------------------------------------------- encoder (demo / tests)
_TPL = [(8, 4), (12, 4), (7, 2), (11, 2), (4, 1), (1, 8), (2, 8)]


def encode_ipfix(records, seq=0, domain=1, template_id=256, with_template=True):
    """records: dicts with src, dst, sport, dport, proto, octets, packets."""
    sets = b""
    if with_template:
        fields = b"".join(struct.pack("!HH", t, ln) for t, ln in _TPL)
        tpl = struct.pack("!HH", template_id, len(_TPL)) + fields
        sets += struct.pack("!HH", 2, 4 + len(tpl)) + tpl
    body = b"".join(socket.inet_aton(r["src"]) + socket.inet_aton(r["dst"]) +
                    struct.pack("!HHBQQ", r["sport"], r["dport"], r["proto"], r["octets"], r["packets"])
                    for r in records)
    sets += struct.pack("!HH", template_id, 4 + len(body)) + body
    hdr = struct.pack("!HHIII", 10, 16 + len(sets), int(time.time()), seq, domain)
    return hdr + sets
