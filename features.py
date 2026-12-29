"""Extra features: saved CVE results and the app behind each local port."""
import json
import time

import psutil

import cve_lookup

CACHE_FILE = "cve_cache.json"
WEEK = 7 * 24 * 3600


def cached_lookup(cpe):
    """Reuse a CVE result for a week instead of asking online again."""
    try:
        with open(CACHE_FILE, encoding="utf-8") as f:
            cache = json.load(f)
    except (OSError, ValueError):
        cache = {}
    if cpe in cache and time.time() - cache[cpe]["time"] < WEEK:
        return cache[cpe]["cves"]
    cves = list(cve_lookup.lookup(cpe))
    cache[cpe] = {"time": time.time(), "cves": cves}
    with open(CACHE_FILE, "w", encoding="utf-8") as f:
        json.dump(cache, f)
    return cves


def process_names(ip):
    """Return {port: app name}, only when ip belongs to this computer."""
    own = {a.address for items in psutil.net_if_addrs().values() for a in items}
    if ip != "127.0.0.1" and ip not in own:
        return {}
    names = {}
    try:
        for c in psutil.net_connections(kind="tcp"):
            if c.status == psutil.CONN_LISTEN and c.pid:
                try:
                    names[c.laddr.port] = psutil.Process(c.pid).name()
                except psutil.Error:
                    pass
    except psutil.Error:
        pass
    return names
