"""Router backends. Each one fills in what its router can tell us; the collector core does the rest.

To add a router: write a module with an `async def <name>_poller()` that keeps C.STATE.router
up to date (see peplink.py for the smallest example), then list it in ROUTERS below with what
it can do.
"""
from . import peplink, unifi

# What each backend provides. The settings page greys out features the chosen router can't do.
#   names      device names from the router's client list
#   wan        WAN status and per-device live speed
#   flows_api  per-connection records from the router (domains, blocked connections without syslog)
#   inbound    incoming connections to forwarded ports
#   blocking   the monitor can create block rules on the router
#   block_help the page has by-hand blocking steps for this router
ROUTERS = {
    "none": {"label": "None (NetFlow and syslog only)", "poller": None,
             "caps": {"names": False, "wan": False, "flows_api": False, "inbound": False, "blocking": False, "block_help": False}},
    "peplink": {"label": "Peplink", "poller": peplink.peplink_poller,
                "caps": {"names": True, "wan": True, "flows_api": False, "inbound": False, "blocking": False, "block_help": False}},
    "unifi": {"label": "UniFi (UDM, UXG, UCG)", "poller": unifi.unifi_poller,
              "caps": {"names": True, "wan": True, "flows_api": True, "inbound": True, "blocking": True, "block_help": True}},
}


def init(core):
    """Give the backends the collector module (state, store, GeoIP, settings)."""
    peplink.C = unifi.C = core


def caps(router):
    return ROUTERS.get(router, ROUTERS["none"])["caps"]
