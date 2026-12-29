"""Run Nmap and turn its XML output into Python dictionaries."""
import ipaddress
import os
import shutil
import socket
import subprocess
import xml.etree.ElementTree as ET


def find_nmap():
    paths = [shutil.which("nmap"),
             r"C:\Program Files (x86)\Nmap\nmap.exe",
             r"C:\Program Files\Nmap\nmap.exe"]
    return next((p for p in paths if p and os.path.exists(p)), None)


def detect_network():
    """Return the /24 range around this computer's active private IPv4 address."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("8.8.8.8", 80))  # picks the active adapter; sends no data
            ip = s.getsockname()[0]
        return validate_target(ip + "/24")
    except (OSError, ValueError):
        return None


def validate_target(target):
    """Allow only private IPv4 addresses or ranges of up to 256 addresses."""
    try:
        net = ipaddress.ip_network(target.strip(), strict=False)
    except ValueError:
        raise ValueError("Enter an IP like 192.168.1.5 or a range like 192.168.1.0/24.")
    if net.version != 4 or not net.is_private:
        raise ValueError("Only private IPv4 networks can be scanned.")
    if net.num_addresses > 256:
        raise ValueError("Use a range of /24 or smaller.")
    return str(net)


def parse_xml(xml_text):
    hosts = []
    for host in ET.fromstring(xml_text).findall("host"):
        if host.find("status").get("state") != "up":
            continue
        address = host.find("address[@addrtype='ipv4']")
        name = host.find("hostnames/hostname")
        ports = []
        for port in host.findall("ports/port"):
            if port.find("state").get("state") != "open":
                continue
            svc = port.find("service")
            get = (lambda k: svc.get(k, "")) if svc is not None else (lambda k: "")
            cpes = [c.text for c in svc.findall("cpe")] if svc is not None else []
            ports.append({
                "port": int(port.get("portid")),
                "service": get("name"),
                "product": get("product"),
                "version": get("version"),
                "cpe": next((c for c in cpes if c.startswith("cpe:/a:")), ""),
            })
        hosts.append({"ip": address.get("addr"),
                      "name": name.get("name") if name is not None else "",
                      "ports": ports})
    return hosts


def scan(target, full=False):
    nmap = find_nmap()
    if not nmap:
        raise RuntimeError("Nmap was not found. Install it from nmap.org and restart.")
    command = [nmap, "-sV", "--version-light", "-T4", "-oX", "-", validate_target(target)]
    if full:
        command.insert(1, "-p-")            
    try:
        result = subprocess.run(command, capture_output=True, text=True, timeout=3600)
    except subprocess.TimeoutExpired:
        raise RuntimeError("The scan took over 60 minutes. Try a single IP address.")
    if result.returncode != 0:
        raise RuntimeError(result.stderr.strip() or "Nmap failed.")
    return parse_xml(result.stdout)