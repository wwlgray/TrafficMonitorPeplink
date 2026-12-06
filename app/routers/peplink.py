"""Peplink routers (Balance, MAX, B One ...): the router's local API.

Connected clients with live speed, and WAN status. Peplink has no flow or firewall API, so traffic
comes from NetFlow and blocked connections from syslog. `C` is the collector module, set by
routers.init().
"""
import asyncio
import time

import aiohttp

C = None


async def peplink_poller():
    if not C.PEPLINK_URL:
        return
    ssl = None if C.PEPLINK_VERIFY_TLS else False
    jar = aiohttp.CookieJar(unsafe=True)
    async with aiohttp.ClientSession(cookie_jar=jar, timeout=aiohttp.ClientTimeout(total=10)) as s:
        logged_in = False
        while True:
            try:
                if not logged_in:
                    async with s.post(f"{C.PEPLINK_URL}/api/login",
                                      json={"username": C.PEPLINK_USER, "password": C.PEPLINK_PASS},
                                      ssl=ssl) as r:
                        j = await r.json(content_type=None)
                        if j.get("stat") != "ok":
                            raise RuntimeError(f"login failed: {j.get('message') or j}")
                        logged_in = True
                async with s.get(f"{C.PEPLINK_URL}/api/status.wan.connection", ssl=ssl) as r:
                    wj = await r.json(content_type=None)
                if wj.get("stat") != "ok":
                    logged_in = False
                    raise RuntimeError(f"wan status: {wj.get('message') or wj}")
                async with s.get(f"{C.PEPLINK_URL}/api/status.client",
                                 params={"outputWeight": "full", "activeOnly": "yes"}, ssl=ssl) as r:
                    cj = await r.json(content_type=None)
                wan = []
                resp = wj.get("response") or {}
                for wid in resp.get("order", []):
                    w = resp.get(str(wid)) or {}
                    wan.append({"id": wid, "name": w.get("name"), "status": w.get("message"),
                                "led": w.get("statusLed"), "ip": w.get("ip"), "type": w.get("type"),
                                "uptime": w.get("uptime"), "enable": w.get("enable"),
                                "priority": w.get("priority")})
                    if w.get("ip") and C.is_public(w["ip"]) and w.get("statusLed") == "green":
                        C.STATE.learn_home(w["ip"], "Peplink WAN")
                clients = []
                down = up = 0.0
                for c in (cj.get("response") or {}).get("list", []):
                    sp = c.get("speed") or {}
                    d, u = float(sp.get("download") or 0), float(sp.get("upload") or 0)
                    unit = (sp.get("unit") or "kbps").lower()
                    mult = {"bps": 1 / 1000, "kbps": 1, "mbps": 1000}.get(unit, 1)
                    d, u = d * mult, u * mult
                    down += d
                    up += u
                    clients.append({"ip": c.get("ip"), "name": c.get("name"), "mac": c.get("mac"),
                                    "type": c.get("connectionType"), "essid": c.get("essid"),
                                    "active": c.get("active"), "down_kbps": d, "up_kbps": u,
                                    "signal": (c.get("signal") or {}).get("level")})
                clients.sort(key=lambda c: -(c["down_kbps"] + c["up_kbps"]))
                names = {c["ip"]: c["name"] for c in clients if c.get("ip") and c.get("name")}
                C.STATE.client_names.update(names)
                C.STATE.router.update({"ok": True, "error": None, "wan": wan, "clients": clients,
                                      "updated": time.time(),
                                      "throughput": {"down_kbps": down, "up_kbps": up}})
                await C.STATE.broadcast({"type": "router", "p": C.STATE.router})
            except Exception as ex:  # noqa: BLE001
                C.STATE.router.update({"ok": False, "error": str(ex)[:200]})
                C.log.warning("Peplink poll failed: %s", ex)
            await asyncio.sleep(C.PEPLINK_POLL)


async def test(cfg):
    """Log in with the given settings. Returns a sentence for the settings page."""
    url = cfg["peplink_url"]
    if not url:
        raise RuntimeError("Enter the router address first.")
    ssl = None if cfg["peplink_verify_tls"] else False
    async with aiohttp.ClientSession(cookie_jar=aiohttp.CookieJar(unsafe=True),
                                     timeout=aiohttp.ClientTimeout(total=10)) as s:
        async with s.post(f"{url}/api/login", ssl=ssl,
                          json={"username": cfg["peplink_user"], "password": cfg["peplink_pass"]}) as r:
            j = await r.json(content_type=None)
        if j.get("stat") != "ok":
            raise RuntimeError(f"Login refused: {j.get('message') or 'check the username and password'}")
        async with s.get(f"{url}/api/status.client", params={"activeOnly": "yes"}, ssl=ssl) as r:
            cj = await r.json(content_type=None)
    n = len((cj.get("response") or {}).get("list", []))
    return f"Logged in. {n} active client(s)."
