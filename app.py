import pandas as pd
import streamlit as st

import apps
import cve_lookup
import database
import features
import report
import risk
import scanner
import style

st.set_page_config(page_title="NetGuard", page_icon="🛡️", layout="wide")
style.apply()
st.title("🛡️ NetGuard")
st.caption("Find devices, open ports and possible vulnerabilities on your own network.")


def run_scan(target, check_cves, full):
    with st.spinner("Scanning. This can take several minutes."):
        hosts = scanner.scan(target, full)
    failed = False
    with st.spinner("Rating risks"):
        for host in hosts:
            names = features.process_names(host["ip"])
            for p in host["ports"]:
                cves = []
                if check_cves and p["cpe"]:
                    try:
                        cves = features.cached_lookup(p["cpe"])
                    except Exception:
                        failed = True
                p["cves"] = cves
                p["process"] = names.get(p["port"], "")
                p["risk"], p["advice"] = risk.assess(p["port"], cves)
    database.save(target, hosts)
    st.session_state.pop("scan_id", None)  # jump to the newest scan
    if failed:
        st.warning("Some CVE lookups failed, so results may be incomplete.")
    st.success(f"Scan of {target} saved. {len(hosts)} device(s) found.")


with st.sidebar:
    st.header("New scan")
    network = scanner.detect_network()
    auto = st.radio("What to scan", ["My network (automatic)", "Enter manually"])
    if auto == "Enter manually":
        target = st.text_input("IP address or range", "127.0.0.1").strip()
    else:
        target = network or "127.0.0.1"
        st.write(f"Detected: `{target}`" if network else
                 "No network detected, so only this computer will be scanned.")
    check_cves = st.checkbox("Check CVEs online", value=True)
    full = st.radio("Scan type", ["Quick", "Full (all ports)"]) == "Full (all ports)"
    allowed = st.checkbox("I own this network or have permission to scan it")
    if st.button("Start scan", type="primary", disabled=not allowed):
        try:
            run_scan(target, check_cves, full)
        except (ValueError, RuntimeError) as error:
            st.error(f"Scan of {target} failed: {error}. Any results shown are from an older scan.")

scan_tab, app_tab, about_tab = st.tabs(["Network security", "Apps on this computer", "About"])

with app_tab:
    st.write("Checks programs running on this computer only, not other devices.")
    if st.button("Check running apps"):
        st.session_state["apps"] = apps.running()
    if "apps" in st.session_state:
        found = pd.DataFrame(st.session_state["apps"])
        flagged = found[found["Level"] != "OK"]
        x, y = st.columns(2)
        x.metric("Running processes", len(found))
        y.metric("Need a look", len(flagged))
        if len(flagged):
            st.warning("A flag is a reason to check, not proof of malware.")
            st.dataframe(flagged, hide_index=True)
            st.markdown("If you do not recognise an app: run a full scan in Windows Security, "
                        "then uninstall it from Settings, Apps.")
        else:
            st.success("Nothing matched these basic checks. Keep your antivirus on.")
        with st.expander("All processes"):
            st.dataframe(found, hide_index=True)

with about_tab:
    st.markdown("""NetGuard helps you see which devices are on your network, which ports are open,
which software may be vulnerable and what to do about it. It also flags suspicious-looking
apps on this computer. It is a learning and audit tool, not an antivirus or firewall.""")


def network_view():
    scans = sorted(database.history(), key=lambda s: s["id"], reverse=True)  # newest first
    if not scans:
        st.info("No scans yet. Enter a target in the sidebar and start a scan.")
        return

    by_id = {s["id"]: s for s in scans}
    scan_id = st.selectbox("Scan history", list(by_id), key="scan_id",
                           format_func=lambda i: f"#{i}  |  {by_id[i]['time']}  |  {by_id[i]['target']}")
    chosen = by_id[scan_id]
    st.info(f"Showing scan #{scan_id} of {chosen['target']}, taken {chosen['time']}")
    hosts = chosen["data"]
    rows = [{"IP": h["ip"], "Device": h["name"], "Port": p["port"], "Service": p["service"],
                          "App": p.get("process", ""),
             "Software": f"{p['product']} {p['version']}".strip(), "Risk": p["risk"],
             "Advice": p["advice"], "CVEs": ", ".join(c["id"] for c in p["cves"])}
            for h in hosts for p in h["ports"]]

    a, b, c, d = st.columns(4)
    a.metric("Devices", len(hosts))
    b.metric("Open ports", len(rows))
    c.metric("High risk", sum(r["Risk"] == "High" for r in rows))
    d.metric("Medium risk", sum(r["Risk"] == "Medium" for r in rows))

    st.subheader("Devices")
    st.dataframe(pd.DataFrame([{"IP": h["ip"], "Name": h["name"], "Open ports": len(h["ports"])}
                               for h in hosts]), hide_index=True)

    # Compare before the "no ports" check, so closed ports are still reported
    older = next((s for s in scans if s["id"] < chosen["id"] and s["target"] == chosen["target"]), None)
    if older:
        devices, opened, closed = report.changes(hosts, older["data"])
        st.subheader("Changes since the previous scan")
        st.write(f"New devices: {', '.join(devices) or 'none'}")
        st.write("Newly open ports: " + (", ".join(f"{i}:{n}" for i, n in opened) or "none"))
        st.write("No longer seen: " + (", ".join(f"{i}:{n}" for i, n in closed) or "none"))

    if not rows:
        st.info("No open ports found in this scan.")
        return

    table = pd.DataFrame(rows)
    st.subheader("Findings")
    st.dataframe(table, hide_index=True)
    style.risk_chart(table)

    st.subheader("Recommendations")
    urgent = [r for r in rows if r["Risk"] != "Low"]
    if not urgent:
        st.success("No high or medium risks were flagged. This does not prove the network is safe.")
    for r in sorted(urgent, key=lambda r: risk.ORDER[r["Risk"]], reverse=True):
        with st.expander(f"{r['Risk']} risk: {r['IP']} port {r['Port']} ({r['Service']})"):
            st.write(r["Advice"])
            for step in risk.prevention(r["Port"]):
                st.markdown(f"- {step}")
    st.download_button("Download CSV", table.to_csv(index=False),
                       f"netguard_scan_{chosen['id']}.csv", "text/csv")

    st.download_button("Download report", report.html(chosen, rows),
                       f"netguard_report_{chosen['id']}.html", "text/html")

    cves = {c["id"]: c for h in hosts for p in h["ports"] for c in p["cves"]}
    if cves:
        st.subheader("Possible CVEs")
        st.caption("Matched by version number only. Verify before treating as confirmed.")
        for item in cves.values():
            with st.expander(f"{item['id']} (CVSS {item['score']})"):
                st.write(item["summary"])
                st.markdown(f"https://nvd.nist.gov/vuln/detail/{item['id']}")


with scan_tab:
    network_view()
