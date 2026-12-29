"""Build an HTML report and compare two scans."""
from html import escape


def changes(new, old):
    def keys(hosts):
        return {(h["ip"], p["port"]) for h in hosts for p in h["ports"]}
    ips_new, ips_old = {h["ip"] for h in new}, {h["ip"] for h in old}
    return (sorted(ips_new - ips_old), sorted(keys(new) - keys(old)),
            sorted(keys(old) - keys(new)))


def html(scan, rows):
    cols = ["IP", "Port", "Service", "Software", "Risk", "Advice", "CVEs"]
    body = "".join("<tr>" + "".join(f"<td>{escape(str(r[c]))}</td>" for c in cols) + "</tr>"
                   for r in rows)
    head = "".join(f"<th>{c}</th>" for c in cols)
    return ("<meta charset='utf-8'><style>body{font-family:Segoe UI,sans-serif;margin:32px}"
            "table{border-collapse:collapse;width:100%}td,th{border:1px solid #bbb;padding:6px;"
            "text-align:left}th{background:#12324a;color:#fff}</style>"
            f"<h1>NetGuard security report</h1><p>Target {escape(scan['target'])}, "
            f"scanned {scan['time']}. CVE matches are unverified.</p>"
            f"<table><tr>{head}</tr>{body}</table>")
