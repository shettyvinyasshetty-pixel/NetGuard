"""Flag running apps on THIS computer that deserve a closer look."""
import os

import psutil

REMOTE = ("anydesk", "teamviewer", "rustdesk", "vnc", "ammyy", "ultraviewer")
SYSTEM = ("svchost.exe", "lsass.exe", "csrss.exe", "services.exe", "winlogon.exe")


def review(name, path, exposed):
    name, path = name.lower(), path.lower().replace("\\", "/")
    reasons, level = [], "OK"
    if name in SYSTEM and path and "/windows/system32/" not in path:
        level = "High"
        reasons.append("Uses a Windows system name but runs from an unusual folder.")
    if "/appdata/local/temp/" in path or "/downloads/" in path:
        level = "High" if exposed else level if level == "High" else "Review"
        reasons.append("Runs from a Temp or Downloads folder.")
    if any(r in name for r in REMOTE):
        level = "Review" if level == "OK" else level
        reasons.append("Remote access tool. Remove it if you did not install it.")
    if exposed and level != "OK":
        reasons.append("Accepts connections from the network.")
    return level, " ".join(reasons)


def running():
    ports = {}
    try:
        for c in psutil.net_connections("inet"):
            if c.status == psutil.CONN_LISTEN and c.pid and not c.laddr.ip.startswith(("127.", "::1")):
                ports.setdefault(c.pid, set()).add(c.laddr.port)
    except psutil.AccessDenied:
        pass
    rows = []
    for p in psutil.process_iter(["pid", "name", "exe"]):
        pid, name, path = p.info["pid"], p.info["name"] or "", p.info["exe"] or ""
        open_ports = sorted(ports.get(pid, []))
        level, why = review(name, path, bool(open_ports))
        rows.append({"Level": level, "App": name, "PID": pid,
                     "Listening ports": ", ".join(map(str, open_ports)),
                     "Why": why, "Location": path})
    order = {"High": 0, "Review": 1, "OK": 2}
    return sorted(rows, key=lambda r: (order[r["Level"]], not r["Listening ports"], r["App"].lower()))
