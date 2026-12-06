"""Settings: defaults come from the environment (.env); the settings page can override them.

Overrides are stored in the database (kv table, key "settings"), so a setup made with .env alone
keeps working unchanged. Each entry names the collector global it controls.
"""

def _b(v):
    return str(v).strip().lower() in ("1", "true", "yes", "on")


# key, global, type, group, label, help, extra
SCHEMA = [
    ("router", "ROUTER", "choice", "Router", "Router type", "Which system runs your network.",
     {"choices": ["none", "peplink", "unifi"]}),
    ("peplink_url", "PEPLINK_URL", "str", "Peplink", "Router address", "For example https://192.168.50.1", {"router": "peplink"}),
    ("peplink_user", "PEPLINK_USER", "str", "Peplink", "Username", "A read-only admin is enough.", {"router": "peplink"}),
    ("peplink_pass", "PEPLINK_PASS", "secret", "Peplink", "Password", "", {"router": "peplink"}),
    ("peplink_verify_tls", "PEPLINK_VERIFY_TLS", "bool", "Peplink", "Check the router's certificate", "Leave off for the router's self-signed certificate.", {"router": "peplink"}),
    ("unifi_url", "UNIFI_URL", "str", "UniFi", "Console address", "For example https://192.168.1.1", {"router": "unifi"}),
    ("unifi_user", "UNIFI_USER", "str", "UniFi", "Username", "A local, view-only admin.", {"router": "unifi"}),
    ("unifi_pass", "UNIFI_PASS", "secret", "UniFi", "Password", "", {"router": "unifi"}),
    ("unifi_site", "UNIFI_SITE", "str", "UniFi", "Site", "Usually default.", {"router": "unifi"}),
    ("unifi_verify_tls", "UNIFI_VERIFY_TLS", "bool", "UniFi", "Check the console's certificate", "Leave off for the console's self-signed certificate.", {"router": "unifi"}),
    ("unifi_admin_user", "UNIFI_ADMIN_USER", "str", "UniFi", "Blocking account username", "Only for the Block button: a local account that may edit firewall policies.", {"router": "unifi"}),
    ("unifi_admin_pass", "UNIFI_ADMIN_PASS", "secret", "UniFi", "Blocking account password", "", {"router": "unifi"}),
    ("fw_source", "FW_SOURCE", "choice", "Data sources", "Blocked connections from",
     "both: live firewall log lines plus the router API. api: router API only. syslog: firewall log lines only.",
     {"choices": ["both", "api", "syslog"], "cap": "flows_api"}),
    ("flow_source", "FLOW_SOURCE", "choice", "Data sources", "Byte counts from",
     "auto: NetFlow when it arrives, otherwise the router API.", {"choices": ["auto", "netflow", "api"], "cap": "flows_api"}),
    ("block_prefix", "BLOCK_PREFIX", "str", "Blocking", "Rule name prefix", "Every rule the monitor creates on the router starts with this. Rules made under an older prefix are no longer managed.", {"cap": "blocking"}),
    ("feat_inbound", "FEAT:inbound", "bool", "Features", "Incoming connections view", "Out / In / Both switch and the incoming table.", {"cap": "inbound"}),
    ("feat_country", "FEAT:country", "bool", "Features", "Country drill-down", "Click a country to see which devices talk to it.", {}),
    ("feat_live", "FEAT:live", "bool", "Features", "Live view", "A window of the last 5 minutes, refreshed every 5 seconds.", {}),
    ("feat_shade", "FEAT:shade", "bool", "Features", "Shade blocked countries red", "", {"cap": "blocking"}),
    ("feat_missile", "FEAT:missile", "bool", "Features", "Missile on blocked connections", "A blocked outgoing connection is shot down on the map.", {}),
    ("feat_block_help", "FEAT:block_help", "bool", "Features", "Block… helper", "Shows the steps to block something on the router by hand.", {"cap": "block_help"}),
    ("feat_blocking", "FEAT:blocking", "bool", "Features", "Block button", "Creates and removes block rules on the router. Needs the admin PIN and a blocking account.", {"cap": "blocking"}),
    ("feat_router_log", "FEAT:router_log", "bool", "Features", "Router log", "Non-firewall syslog lines from the router.", {}),
    ("feat_relay", "FEAT:relay", "bool", "Features", "Website relay", "Relay the dashboard to a companion website (needs SITE_URL in .env).", {}),
]
KEYS = {e[0]: e for e in SCHEMA}


class Settings:
    keys = KEYS

    def __init__(self, core):
        self.core = core
        self.defaults = {k: self._read(g) for k, g, *_ in SCHEMA}     # what .env gave us
        self.saved = {}

    def _read(self, g):
        return self.core.FEAT[g[5:]] if g.startswith("FEAT:") else getattr(self.core, g)

    def _write(self, g, v):
        if g.startswith("FEAT:"):
            self.core.FEAT[g[5:]] = v
        else:
            setattr(self.core, g, v)

    def load(self, saved):
        self.saved = {k: v for k, v in (saved or {}).items() if k in KEYS}
        self.apply()

    def value(self, key):
        return self.saved.get(key, self.defaults[key])

    def apply(self):
        for k, g, *_ in SCHEMA:
            self._write(g, self.value(k))

    def clean(self, key, v):
        _, _, typ, _, label, _, extra = KEYS[key]
        if typ == "bool":
            return _b(v) if not isinstance(v, bool) else v
        v = "" if v is None else str(v)
        v = v.lstrip() if key == "block_prefix" else v.strip()     # a prefix may end in a space
        if typ == "choice":
            if v not in extra["choices"]:
                raise ValueError(f"{label}: not one of {', '.join(extra['choices'])}")
            return v
        if len(v) > 300:
            raise ValueError(f"{label}: too long")
        if key.endswith("_url"):
            v = v.rstrip("/")
            if v and not v.startswith(("http://", "https://")):
                raise ValueError(f"{label}: must start with http:// or https://")
        if key == "block_prefix" and not (2 <= len(v.strip()) <= 30):
            raise ValueError(f"{label}: 2 to 30 characters")
        return v or None

    def _merge(self, values):
        new = dict(self.saved)
        for k, v in (values or {}).items():
            if k not in KEYS:
                continue
            if KEYS[k][2] == "secret" and (v is None or v == ""):
                continue                                   # blank secret: keep what is stored
            new[k] = self.clean(k, v)
        return new

    def update(self, values):
        """Validate, store and apply new values. Nothing changes if any value is refused."""
        self.saved = self._merge(values)
        self.apply()
        return self.saved

    def preview(self, values):
        """All settings as they would be with these values, without applying them."""
        new = self._merge(values)
        return {k: new.get(k, self.defaults[k]) for k in KEYS}

    def describe(self):
        """The settings page's view: never includes a secret's value."""
        out = []
        for k, g, typ, group, label, help_, extra in SCHEMA:
            v = self.value(k)
            item = {"key": k, "type": typ, "group": group, "label": label, "help": help_,
                    "from_env": k not in self.saved}
            if typ == "secret":
                item["set"] = bool(v)
            else:
                item["value"] = v if v is not None else ""
            if "choices" in extra:
                item["choices"] = extra["choices"]
            if "router" in extra:
                item["router"] = extra["router"]
            if "cap" in extra:
                item["cap"] = extra["cap"]
            out.append(item)
        return out
