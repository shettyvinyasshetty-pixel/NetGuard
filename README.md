# NetGuard
A local network security scanner built with Python, Nmap, Streamlit and SQLite.

## Run on Windows
1. Install Python 3.11+ from python.org (tick "Add Python to PATH").
2. Install Nmap from nmap.org (keep Npcap selected).
3. Extract this zip, then double-click `run.bat`.
4. The dashboard opens at http://localhost:8501

The app detects your network automatically (it assumes a /24 range).

## Files
- app.py: dashboard
- scanner.py: Nmap scanning
- cve_lookup.py: NVD vulnerability lookup
- risk.py: risk rating
- database.py: scan history

## Limits
- CVE matches are based on version numbers and can be wrong or incomplete.
- Only the 5 highest-scoring CVEs per service are shown, from the first 200 returned.
- Nmap scans common ports only (its default 1,000).
- Scan only networks you own or have permission to test.

## Version 2
- Running-app check (this computer only; basic rules, not antivirus)
- Changes since the previous scan
- HTML report
