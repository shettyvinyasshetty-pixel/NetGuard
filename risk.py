"""Simple, explainable risk rating for one open port."""
RISKY_PORTS = {
    21: ("Medium", "FTP sends passwords unencrypted. Use SFTP."),
    23: ("High", "Telnet is unencrypted. Disable it and use SSH."),
    139: ("Medium", "NetBIOS is exposed. Disable it if unused."),
    445: ("Medium", "File sharing (SMB) is exposed. Restrict it with the firewall."),
    3389: ("High", "Remote Desktop is exposed. Disable it or limit who can connect."),
    5900: ("High", "VNC remote control is exposed. Disable it or limit access."),
}
BLOCK = ("Windows: open Windows Defender Firewall with Advanced Security, choose "
         "Inbound Rules, New Rule, Port, TCP {port}, Block the connection.")
STEPS = {
    21: ["Turn off the FTP server.", "Use SFTP for file transfers."],
    23: ["Turn off Telnet in the device or router settings.", "Use SSH instead."],
    80: ["Change default passwords.", "Turn on HTTPS if the device supports it."],
    139: ["Turn off file and printer sharing if you do not use it."],
    445: ["Turn off file and printer sharing on public networks.", "Install Windows updates."],
    3389: ["Turn off Remote Desktop in Settings, System, Remote Desktop."],
    5900: ["Uninstall or stop the VNC server.", "If needed, set a strong password."],
}


def prevention(port):
    """Steps to close or protect a port."""
    return STEPS.get(port, ["Find which app uses this port and stop it if unneeded.",
                            "Keep the software and device firmware updated."]) + [
        "If this is your Windows PC, you can block the port. " + BLOCK.format(port=port),
        "This can break apps that rely on the port."]


ORDER = {"Low": 0, "Medium": 1, "High": 2}


def assess(port, cves):
    level, advice = RISKY_PORTS.get(port, ("Low", "Close this port if you do not need it."))
    top = max((c["score"] for c in cves), default=0)
    cve_level = "High" if top >= 7 else "Medium" if top >= 4 else "Low"
    if ORDER[cve_level] > ORDER[level]:
        level = cve_level
        advice = "Possible known vulnerabilities. Check the CVEs and update this software."
    return level, advice
