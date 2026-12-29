"""Look up possible CVEs for a detected product version using the NVD API."""
import time
from functools import lru_cache

import requests

URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"


@lru_cache(maxsize=256)
def lookup(cpe):
    """cpe is Nmap's form, e.g. cpe:/a:apache:http_server:2.4.41"""
    parts = cpe.replace("cpe:/", "").split(":")
    if len(parts) < 4:  # no version detected, so matching would be meaningless
        return ()
    match = "cpe:2.3:" + ":".join(parts[:4])
    time.sleep(6)  # NVD limit without an API key: 5 requests per 30 seconds
    response = requests.get(URL, params={"virtualMatchString": match,
                                         "resultsPerPage": 200}, timeout=30)
    response.raise_for_status()
    found = []
    for item in response.json().get("vulnerabilities", []):
        cve = item["cve"]
        metrics = cve.get("metrics", {})
        score = 0.0
        for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
            if metrics.get(key):
                score = metrics[key][0]["cvssData"]["baseScore"]
                break
        summary = next((d["value"] for d in cve["descriptions"] if d["lang"] == "en"), "")
        found.append({"id": cve["id"], "score": score, "summary": summary[:250]})
    return tuple(sorted(found, key=lambda c: c["score"], reverse=True)[:5])
