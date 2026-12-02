# VulnScan - Network & Website Vulnerability Scanner

![CI](https://github.com/ishantrajput-ai/vulnscan/actions/workflows/ci.yml/badge.svg)
![Python](https://img.shields.io/badge/python-3.9%2B-blue)
![License](https://img.shields.io/badge/license-MIT-green)

Scan **networks** (hosts, ports, services, CVEs) and **websites** (TLS, headers, cookies, exposed files, DNS) from one tool,
watch it live in a **browser dashboard**, and get **Word (.docx) / PDF / HTML / JSON** reports.
Runs on Windows, Linux/Kali and macOS with **no required dependencies**.

> **Legal:** scan only systems you own or have written permission to test. Every scan needs an explicit authorisation
> confirmation (enforced server-side in the dashboard too) and writes an audit log. Public targets require typing `I HAVE PERMISSION`.

## Quick start
**Windows:** double-click `start_ui.bat` (or run `py main.py --ui`) -> your browser opens the dashboard.
**Kali / Linux / macOS:** `./start_ui.sh`

Command line:
```
py main.py 192.168.1.0/24                  # network: discovery, ports, services, CVEs, web checks on found web ports
py main.py https://example.com             # website: TLS, headers, cookies, exposed files, SPF/DMARC, tech CVEs
py main.py 10.0.0.5,https://intranet.local # mix of both
py main.py --doctor                        # check your environment
```
Optional PDF support: `py -m pip install reportlab` (DOCX and HTML need nothing).

## What it checks
| Target | Checks |
|---|---|
| Network / IP | live hosts (ping + TCP), open ports, banners (plain + TLS), service/version, OS guess, known CVEs (NIST NVD + offline DB), risky exposure (Telnet, RDP, SMB, Redis, Docker API...) |
| Website / URL | TLS certificate (trust, expiry, legacy TLS), HTTP->HTTPS redirect, security headers (HSTS, CSP, X-Frame-Options, COOP...), **policy strength** (HSTS max-age/includeSubDomains, CSP `unsafe-inline`/`unsafe-eval`/wildcard script sources), cookie flags (incl. SameSite=None without Secure), CORS wildcard and **origin reflection** (with/without credentials), insecure form actions, third-party scripts without Subresource Integrity, 27 exposure paths with strict signatures (`/.env*`, `/.git/HEAD` + `config`, AWS/npm credentials, SQL dumps, `.htpasswd`, config backups, debug consoles, OpenAPI specs...), version disclosure, technology CVEs (WordPress, PHP, nginx, Apache...), SPF/DMARC |

Checks use **active, non-exploitative probes** (TCP connections, TLS handshakes and fixed-path HTTP GETs): no exploitation, brute force, logins or fuzzing. Secrets found in exposed files are never stored in reports.
Redirects to other hosts are not followed. For deep application testing use OWASP ZAP / Burp on systems you are authorised to test.

## Dashboard
`py main.py --ui` starts a local-only dashboard (`127.0.0.1`): live phase/progress/log, results with severity charts,
per-asset details, history of past scans, and download buttons for every report format.
Security: random per-run token, Host-header check (anti DNS-rebinding), strict CSP, no CORS, one scan at a time.

## Free Vercel hosting (website mode)

The repository includes an explicit WSGI entrypoint at `api/index.py` and `vercel.json` routing.
Keep the Vercel project's **Root Directory** at the repository root. Push to `main` to deploy.
This avoids treating the local CLI (`main.py`) as an HTTP application.

Hosted mode is **public**: no account, access token or environment variable is required.
Existing `SCANNER_ACCESS_TOKEN` variables are no longer read. Operators still must confirm
ownership/written permission and type `I HAVE PERMISSION` before each public scan.

The application limits each client to five scan attempts per ten minutes and two concurrent
workers **per function instance**. Limits expire and reset on cold starts, and do not coordinate
across instances. Configure Vercel Firewall rules for `/api/scan` for platform-wide abuse controls;
application limits alone are not a global bot-defense guarantee. Cross-origin browser requests,
non-JSON bodies and oversized requests are rejected. Free-tier capacity is finite.

Hosted mode checks **one public HTTP(S) website on port 80 or 443** per request. The operator must
confirm ownership/written permission and type `I HAVE PERMISSION`. Each scan has a 90-second worker
timeout; there are no background jobs. Private/loopback/metadata addresses are rejected at every
outbound connection, including after DNS changes and redirects. Responses include Word, PDF
(when reportlab is available), HTML and JSON downloads. Temporary server-side files are removed
after the response is prepared.

The last 20 scans and their reports are saved in **this browser's IndexedDB**, not a cloud database.
History survives reloads on the same browser and origin until cleared or evicted by the browser.
Use **Clear browser history** to remove it; download important reports separately. If browser
storage is unavailable, reports remain available for the current page session only.

Network/port scans, Nmap, live background progress, email DNS checks and live NVD lookups remain
available in **local mode**. Hosted mode uses the built-in offline CVE database. A Vercel server
cannot scan your laptop's private LAN. Free hosting remains subject to Vercel Hobby usage limits;
this mode does not require a paid backend or persistent disk.

The dashboard includes a responsive ivory design on a dotted paper texture, a dependency-free 3D globe
(`webui/hero3d.js`, canvas only, no CDN) that reacts to scan state, reduced-motion support, an activity
visualization (not fabricated scan progress), searchable severity filters and downloadable reports.
The PDF includes an executive assessment, severity distribution, remediation plan, complete findings
and CVE descriptions, technical evidence and explicit scope/methodology. Unavailable checks retain their reasons and are shown separately from scan completion.

All four export formats share `report/insights.py`: plain-language conclusions, complete observations,
why-it-matters explanations, remediation/verification steps and chart datasets. PDF and HTML include
labelled vector charts for severity, topic distribution and website response availability; HTML also
provides the underlying numerical tables. DOCX uses native Word table bars with numeric labels.
JSON preserves its existing raw schema and adds an `assessment` object (version 2) with the same
explanations, actions, glossary and chart data. Response availability is not a count of passed tests.

The standalone eight-page educational project document is generated separately and is not served
by the scanner. Its source is `scripts/build_project_report.py`; generating it requires a recorded
successful test log and a JSON scan result. Example:

```
python scripts/build_project_report.py --scan-json output/verification/live-result.json --test-log output/verification/test-run.txt
```

It writes `output/pdf/VulnScan_Project_Report.pdf`. This print-oriented document explains the
implemented architecture, objectives, technologies, modules, workflow, input/output, dated results
and limitations. Generated PDFs and verification evidence remain outside version control.

## Evidence and verified changes

Website results include a timestamped check ledger: **Issue / note**, **No issue observed**, **Could not verify**, or **Skipped**. An unavailable optional check does not discard other findings; the report retains coverage limits separately from its observed-risk indicator. Exposure bodies and cookie values are not retained in website evidence. Header presence does not establish policy strength.

Findings include stable check IDs and expandable evidence. Service results distinguish port-based guesses, self-reported banner identification and optional Nmap enrichment. CVEs are potential version matches; metadata discloses offline rule coverage, sources and the result cap.

Use **Compare assessments** in the dashboard to review two website snapshots. A vanished finding is verified resolved only if the matching check succeeded; missing/failed checks and disappeared CVE matches remain unverified. Hosted history is compared entirely in the browser.

Try the reproducible dummy-data demonstration:

```sh
python -m demo.lab --verify
# Or serve a live loopback lab for the dashboard:
python -m demo.lab --mode weak --port 8899
# Stop the lab, restart with --mode hardened on the same port, then rescan.
```

The automated demo verifies eight resolved observations while retaining the HTTP transport finding. See [engineering decisions, evidence semantics and lab instructions](docs/ENGINEERING.md).

## Reports
`report_<id>.docx` (opens in Microsoft Word, **WPS Office**, LibreOffice, Google Docs), `.pdf`, `.html`, `.json`, plus `scan_<id>.log`
in `reports/`. Compare two scans (network changes and website observations): `py main.py --compare old.json new.json`. CI gate: `--fail-on high` (exit code 4).

## More options
```
-p 1-1024 | well-known | all | 22,80,443     ports            -Pn  skip ping           --nmap  use Nmap if installed
--offline  built-in CVE DB only               --no-web         skip web analysis       --with-ports  also port-scan a website's IP
--nvd-key KEY (or env NVD_API_KEY)            --format json,html,pdf,docx              -o folder
```
Exit codes: `0` ok, `1` error, `2` bad input, `3` authorisation refused, `4` `--fail-on` gate, `130` interrupted.

## Layout
```
main.py            CLI + authorisation gate          engine.py     scan pipeline
scanner/           discovery, portscan, banner, services, cve, checks, webcheck, nmap_engine
report/            scoring, compare, writer, docx_report, pdf_report, html_report, json_export, webview
webui/             server.py (local dashboard) + index.html / app.js / app.css
tests/             python tests/test_scanner.py
```

## Reliability design
Standard-library only (reportlab/Nmap optional with automatic fallback) - OS-aware concurrency limits - NVD offline/rate-limited
falls back to cache + built-in DB - Ctrl+C / Cancel saves partial results - hostile banners/titles cannot break reports or the UI
(everything is escaped) - Windows-safe event loop, log handling and ping parsing - CI on Windows, Linux and macOS.

## Limitations
CVE matching is version-based (back-ported distro patches can cause false positives; hidden versions can't be matched).
Web analysis is a non-exploitative baseline, not a replacement for a full web-app penetration test.

## License
MIT - see `LICENSE`. Use responsibly.


### Scan completion and coverage

A finished scan produces a report with evaluated, unavailable and skipped checks. Optional check failures do not discard verified findings. The observed-risk score summarizes recorded issues only; unavailable checks remain explicitly documented. An unreachable or blocked target has no overall score. A repository URL scans its web page, not its source code; use the deployed application URL for a website assessment.
