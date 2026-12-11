# Verified Multi-Engine Phishing Website Detector

A defensive URL-analysis dashboard built with FastAPI. It combines OpenPhish and URLhaus feed matching, optional Google Safe Browsing and VirusTotal lookups, URL/brand heuristics, DNS and WHOIS observations, TLS inspection, bounded HTML forensics, and a local scikit-learn ensemble.

## Important safety and accuracy notes

- The scanner accepts only standard-port HTTP(S) URLs and blocks IP addresses that are private, loopback, link-local, reserved, or otherwise non-public. Redirect destinations are checked before requests. HTML inspection is capped at 1 MB, limited to five redirects, and uses short timeouts.
- Do not use this service to scan sites unless you are authorized to do so. Scans make outbound DNS, TLS, and HTTP requests to the supplied public host. Do not expose this development server to the public internet.
- Google Safe Browsing and VirusTotal are optional. If configured, the submitted URL is sent to those providers. VirusTotal is queried for an existing report only; this application does not submit URLs for analysis.
- A feed/API match is a verified positive match from that source. “NO KNOWN THREAT” means only that the available checks did not identify a threat; it does not prove a site is safe. WHOIS, DNS, HTML, and TLS observations can be missing or ambiguous.
- The RandomForest/GradientBoosting estimator is bootstrapped from deterministic synthetic URL patterns. Its percentage is a heuristic signal, not a calibrated probability or independent verification. Retrain it on properly licensed, representative, labeled data before relying on it for operational decisions.
- OpenPhish is the phishing feed. URLhaus tracks malware-distribution URLs and explicitly does not accept phishing-site reports; the app labels a URLhaus-only match `VERIFIED MALICIOUS`, not `VERIFIED PHISHING`. URLhaus now requires a free abuse.ch Auth-Key, so that feed remains unavailable until `URLHAUS_AUTH_KEY` is configured.
- Feed refresh downloads source data from OpenPhish and URLhaus into `scans.db`; it runs on application startup and is checked hourly, with successful feed data refreshed no more often than every six hours. Manual refresh is also available on the dashboard.
- The dashboard loads Tailwind CSS and Chart.js from public CDNs. For an offline or controlled deployment, vendor and pin those assets locally.
- SQLite stores scan telemetry and cached feed data in `scans.db` beside `app.py`. Keep this file private; it can contain submitted URLs and forensic results. Back it up and apply an appropriate retention policy for your environment.

## Requirements

- Python 3.10 or newer
- Outbound HTTPS and DNS access for feed updates and scans
- Optional API keys (the application works without them)

## Install and run (Windows PowerShell)

Open PowerShell in the project directory and run:

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
Copy-Item .env.example .env
uvicorn app:app --reload
```

If PowerShell blocks activation, use the venv interpreter directly:

```powershell
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m uvicorn app:app --reload
```

Open <http://127.0.0.1:8000>. The OpenAPI documentation is available at <http://127.0.0.1:8000/docs>.

## Optional API keys

Edit `.env` and add keys. Keep `.env` private and never commit it:

```dotenv
GOOGLE_SAFE_BROWSING_KEY=your_google_key
VIRUSTOTAL_API_KEY=your_virustotal_key
URLHAUS_AUTH_KEY=your_abuse_ch_auth_key
```

### Google Safe Browsing

1. Open the [Google Cloud Console](https://console.cloud.google.com/).
2. Create or select a project and enable the **Safe Browsing API** for that project.
3. Configure API access and billing/quotas as required by Google's current terms.
4. Create an API key in **APIs & Services → Credentials** and restrict it to the Safe Browsing API where supported.
5. Add it as `GOOGLE_SAFE_BROWSING_KEY` in `.env`, then restart the server.

Google controls API availability, quotas, eligibility, and current terms. Check the [Safe Browsing API documentation](https://developers.google.com/safe-browsing/v4).

### VirusTotal

1. Create an account at [VirusTotal](https://www.virustotal.com/).
2. Find the API key in the account/profile API section.
3. Add it as `VIRUSTOTAL_API_KEY` in `.env`, then restart the server.

Use the key according to VirusTotal's current [API documentation and terms](https://docs.virustotal.com/reference/overview). Public API quotas apply. Only lookups for existing URL reports are made.

### URLhaus active malware feed

1. Create a free account in the [abuse.ch Authentication Portal](https://auth.abuse.ch/).
2. Obtain an Auth-Key, then set `URLHAUS_AUTH_KEY` in `.env`.
3. Restart the server or use **Refresh feeds**. The app uses the authenticated URLhaus recent-URLs API and caches only entries marked `online` with threat type `malware_download`.

URLhaus's [API documentation](https://urlhaus-api.abuse.ch/) requires this Auth-Key. URLhaus data is malware-distribution intelligence, not a phishing feed. Its current policy and fair-use limits apply.

## API endpoints

- `GET /` — SOC dashboard
- `GET /api/status` — feed counts and optional API-key configuration status
- `POST /api/scan` — scan and persist one URL; JSON body: `{"url":"https://example.com"}`
- `POST /api/bulk-scan` — scan up to ten URLs; JSON body: `{"urls":["https://example.com"]}`
- `POST /api/refresh-feeds` — force a feed refresh
- `GET /api/history?limit=30` — recent persisted results (limit 1–100)
- `GET /api/export/{scan_id}` — JSON report; add `?format=text` for a plain-text report

## Layer behavior

1. **Threat feeds:** exact canonical URL or hostname matches against cached OpenPhish and online URLhaus entries. OpenPhish matches return immediately as `VERIFIED PHISHING`; URLhaus-only matches return `VERIFIED MALICIOUS`.
2. **Reputation APIs:** optional Google Safe Browsing and VirusTotal lookups. A positive provider match is reported as verified; unconfigured providers are skipped.
3. **URL structure:** URL size, entropy, userinfo marker, IP hosts, subdomains, encoding, risky TLDs, and common URL shorteners. Redirects are followed with public-address validation at each hop.
4. **Brand spoofing:** brand-containing hostnames are checked against known official domains.
5. **DNS/WHOIS:** A/MX/NS lookups and domain creation-age observations when available. WHOIS has a bounded wait; unavailable data is reported as such.
6. **TLS:** certificate validation, issuer, common name, subject alternative names, and validity period for HTTPS targets.
7. **DOM and ML:** password/payment inputs, cross-host form actions, hidden iframes, selected obfuscation patterns, favicon host, and local ML feature score.

## Development

The database is created on first startup. Feed refresh failures are reported in `/api/status` and can be retried from the dashboard. Use an isolated environment and review outbound egress policy before deployment. This starter is not a substitute for an audited, production threat-intelligence platform: add authentication, request quotas, retention controls, structured monitoring, and deployment-specific hardening before serving multiple users.

Run the focused unit tests with:

```powershell
python -m unittest discover -s tests -v
```
