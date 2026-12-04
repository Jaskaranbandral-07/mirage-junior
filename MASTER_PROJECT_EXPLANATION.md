# 🛡️ MIRAGE Shield (MIRAGE Junior v3.1) — Master Project Documentation & Architectural Guide
### *Comprehensive Technical Deep-Dive: Multi-Tenant Deception Architecture, SDKs, Algorithms & Viva Defense Guide*

> **Project Name:** MIRAGE Shield *(MIRAGE Junior v3.1 — Multi-Tenant Cyber Deception & Active WAF Platform)*  
> **Authors:** Jaskaran Bandral (`@Jaskaranbandral-07`, Team Lead — Core & Security) & Relish Sharma (`@2024A7R009`, UI, Alerts & Deployment)  
> **Academic Context:** 3rd Year B.Tech / B.E. Cyber Security & Computer Science  
> **Live Deployment:** [`https://mirage-junior.vercel.app`](https://mirage-junior.vercel.app)  
> **Demo Victim App:** [`https://demotarget.vercel.app`](https://demotarget.vercel.app) *(NovaPay FinTech Sandbox — AI-generated external target excluded from student coding credit)*

---

## 📑 Table of Contents
1. [Executive Summary & Evolution to MIRAGE Shield](#1-executive-summary--evolution-to-mirage-shield)
2. [Dashboard Page-by-Page Deep Dive](#2-dashboard-page-by-page-deep-dive)
   - [2.1 Protected Websites Hub (`/`, `/sites`)](#21-protected-websites-hub--sites)
   - [2.2 Personal Customer Site Dashboard (`/site/<site_id>`)](#22-personal-customer-site-dashboard-sitesite_id)
   - [2.3 MIRAGE Shield Reverse Proxy Panel (`/shield`)](#23-mirage-shield-reverse-proxy-panel-shield)
   - [2.4 Full Attack Telemetry Log & Code Inspector (`/attacks`)](#24-full-attack-telemetry-log--code-inspector-attacks)
   - [2.5 Attacker Dossier & Timeline Replay (`/attacker/<ip>`)](#25-attacker-dossier--timeline-replay-attackerip)
   - [2.6 Quarantine Management (`/quarantine`)](#26-quarantine-management-quarantine)
   - [2.7 Chrome Extension Hub (`/extension`) & System Settings (`/settings`)](#27-chrome-extension-hub-extension--system-settings-settings)
3. [Core Engines & Code Modules Explained](#3-core-engines--code-modules-explained)
   - [3.1 Six-Factor Traffic Analyzer (`mirage_shield/traffic_analyzer.py`)](#31-six-factor-traffic-analyzer-mirage_shieldtraffic_analyzerpy)
   - [3.2 Site Cloner & Portal Prefixing (`mirage_shield/site_cloner.py`)](#32-site-cloner--portal-prefixing-mirage_shieldsite_clonerpy)
   - [3.3 Honeypot Trap Injector & JS Beacons (`mirage_shield/honeypot_injector.py`)](#33-honeypot-trap-injector--js-beacons-mirage_shieldhoneypot_injectorpy)
   - [3.4 Synthetic Fake-Data Engine (`mirage_shield/synthetic_deception.py`)](#34-synthetic-fake-data-engine-mirage_shieldsynthetic_deceptionpy)
   - [3.5 Drop-In Backend SDKs (`python_shield.py` & `node_shield.js`)](#35-drop-in-backend-sdks-python_shieldpy--node_shieldjs)
   - [3.6 Behavioral Scoring, Quarantine & Intelligence (`engine/`)](#36-behavioral-scoring-quarantine--intelligence-engine)
   - [3.7 Multi-Tenant SQLite WAL Database & Serverless Sync (`database/`, `site_sync.js`)](#37-multi-tenant-sqlite-wal-database--serverless-sync-database-site_syncjs)
   - [3.8 Chrome Extension & Standalone NovaPay Demo Target](#38-chrome-extension--standalone-novapay-demo-target)
4. [College Evaluation & Viva Defense Guide](#4-college-viva--evaluator-defense-guide)

---

## 1. Executive Summary & Evolution to MIRAGE Shield

### Why Traditional Honeypots & Firewalls Fall Short
1. **Passive Honeypots:** Standard academic honeypots bind sockets, log IPs, and display tables—taking zero action to defend real applications.
2. **Blunt WAF Drops:** Traditional firewalls drop hostile payloads with a bare `403 Forbidden`, immediately signaling attackers to change tactics or rotate proxies.
3. **Single-Tenant Noise:** Traditional honeypots capture random background internet scans unrelated to a company's actual web application.

### The MIRAGE Shield Paradigm
MIRAGE Shield keeps its own SaaS platform completely clean (zero self-traps on `/` or `/sites`) and deploys deception exclusively on **protected customer websites** via three zero-friction integration options:
- **2-Line Backend SDK Middleware** (`python_shield.py` for Flask/Django/WSGI, `node_shield.js` for Express)
- **Deception Reverse Proxy** (`mirage_shield/shield_proxy.py` on port `:8443`)
- **1-Click Cloned Deception Portals** (`/portal/<domain>`) provisioned from the dashboard or Manifest V3 Chrome Extension

When a malicious probe arrives:
1. **Absorption:** The Shield layer intercepts the request *before* customer application routes or databases run.
2. **Synthetic Deception:** Rather than throwing a bare error on initial probes (`40–79` score), MIRAGE feeds attackers convincing, **100% useless synthetic decoy data** (fake PostgreSQL dumps, `$2b$12$DECOY` hashes, invalid `sk_decoy_invalid_*` tokens, decoy `.env` keys).
3. **Isolation & Containment:** Telemetry streams via `X-MIRAGE-Site-Key` to `POST /api/ingest`, updating only that website's isolated dashboard, tagging MITRE ATT&CK techniques, enriching GeoIP, alerting via Telegram, and quarantining severe/repeat IPs (`≥ 25` behavioral points or `≥ 80` immediate Shield score).

---

## 2. Dashboard Page-by-Page Deep Dive

### 2.1 Protected Websites Hub (`/`, `/sites`)
- **Files:** [dashboard/routes.py](file:///C:/Users/Jaskaran%20Bandral/Desktop/mirage-junior-main/mirage-junior-main/dashboard/routes.py) (`sites_hub()`), [dashboard/templates/sites.html](file:///C:/Users/Jaskaran%20Bandral/Desktop/mirage-junior-main/mirage-junior-main/dashboard/templates/sites.html)
- **What It Does:** Serves as the default home hub of the SaaS platform. Allows onboarding any domain (`POST /api/sites/register`), generates its isolated `site_id`, `ms_live_*` API key, and private `dash_*` share link, and displays live per-website cards (`Absorbed`, `Fake Records`, `Creds Caught`) with 1-click links to the personal dashboard, cloned portal, workspace deletion, and Chrome Extension `.zip` download.
- **Why Designed This Way:** Instead of mixing multiple customers' telemetry into a cluttered global overview, `/` directly highlights multi-tenant isolation.

### 2.2 Personal Customer Site Dashboard (`/site/<site_id>`)
- **Files:** `dashboard/routes.py` (`site_dashboard`, `api_site_stats`, `api_site_test_absorb`), [site_dashboard.html](file:///C:/Users/Jaskaran%20Bandral/Desktop/mirage-junior-main/mirage-junior-main/dashboard/templates/site_dashboard.html)
- **What It Does:**
  - Enforces optional private customer access via `?key=<dashboard_key>` (`403` on mismatch) and hides back-navigation in `customer_mode`.
  - Provides copyable **Python (Flask)**, **Node.js (Express)**, and **Nginx** snippets plus 1-click SDK downloads (`/api/sdk/download/python`, `/api/sdk/download/node`).
  - Includes **5 Live Attack Absorption Testers** (`SQLi Dump Trap`, `API Scrape Bait`, `RCE Shell Trap`, `Traversal Bait`, `Cred Login Trap`) hitting `POST /api/site/<site_id>/test-absorb` so evaluators can watch attacks get absorbed and inspect the fake payload returned.
  - Renders isolated Chart.js graphs (**Site Threat Severity** doughnut + **MITRE ATT&CK Techniques** bar), active per-site IP blocks with inline unblock buttons, captured trap credentials, site-scoped CSV export (`/api/export/csv?site_id=...`), and the **Method & Code Inspector** modal.

### 2.3 MIRAGE Shield Reverse Proxy Panel (`/shield`)
- **Files:** `dashboard/routes.py` (`shield_page`, `api_shield_clone`, `api_shield_stats`), [shield.html](file:///C:/Users/Jaskaran%20Bandral/Desktop/mirage-junior-main/mirage-junior-main/dashboard/templates/shield.html)
- **What It Does:** Controls the `:8443` deception reverse proxy (`ShieldProxy`). Clones any target website URL into cached deception HTML and unlocks **Preview Fake Clone** (`/portal/<domain>`) and **Purge Data** (`/api/clear-data`) once a site is cloned (preventing accidental clicks on uninitialized clones).

### 2.4 Full Attack Telemetry Log & Code Inspector (`/attacks`)
- **Files:** `dashboard/routes.py` (`attacks`, `api_attacks_feed`, `api_export_csv`), [attacks.html](file:///C:/Users/Jaskaran%20Bandral/Desktop/mirage-junior-main/mirage-junior-main/dashboard/templates/attacks.html), [attack_inspector.js](file:///C:/Users/Jaskaran%20Bandral/Desktop/mirage-junior-main/mirage-junior-main/dashboard/static/js/attack_inspector.js)
- **What It Does:** Paginates all absorbed events cleanly at **10 rows per page** (`LIMIT ? OFFSET ?`), supports protocol filter chips (`All`, `SHIELD`, `HONEYTOKEN`, `HTTP`), parameterized search across IP/event/MITRE/country/details, CSV export, and a **View Method & Code** modal displaying the exact detection rule, `SyntheticDeceptionEngine` function, and Python snippet triggered by that event.

### 2.5 Attacker Dossier & Timeline Replay (`/attacker/<ip>`)
- **Files:** `dashboard/routes.py` (`attacker`), [attacker.html](file:///C:/Users/Jaskaran%20Bandral/Desktop/mirage-junior-main/mirage-junior-main/dashboard/templates/attacker.html), [timeline.js](file:///C:/Users/Jaskaran%20Bandral/Desktop/mirage-junior-main/mirage-junior-main/dashboard/static/js/timeline.js)
- **What It Does:** Builds an investigative dossier on a single IP—showing total threat score, classification badge, GeoIP location/ISP, MITRE tags, captured credentials, quarantine log, and a chronological **Attack Timeline Replay** computing cumulative score escalation (`green` → `yellow` → `orange` → `red`).

### 2.6 Quarantine Management (`/quarantine`)
- **Files:** `dashboard/routes.py` (`quarantine`, `api_quarantine_feed`, `api_unblock`), [quarantine.html](file:///C:/Users/Jaskaran%20Bandral/Desktop/mirage-junior-main/mirage-junior-main/dashboard/templates/quarantine.html)
- **What It Does:** Displays active IP quarantines (with target `site_id`, score, reason, timestamp), historical expired/released blocks, and 1-click **Unblock** (`POST /api/unblock/<ip>`) clearing OS firewall rules, Shield memory, and DB state simultaneously.

### 2.7 Chrome Extension Hub (`/extension`) & System Settings (`/settings`)
- **`/extension`** ([extension.html](file:///C:/Users/Jaskaran%20Bandral/Desktop/mirage-junior-main/mirage-junior-main/dashboard/templates/extension.html)): Packages `chrome_extension/` dynamically in memory (`zipfile.ZipFile`) at `/api/extension/download` with a 3-step `chrome://extensions` guide.
- **`/settings`** ([settings.html](file:///C:/Users/Jaskaran%20Bandral/Desktop/mirage-junior-main/mirage-junior-main/dashboard/templates/settings.html)): Runtime tuning of `TELEGRAM_BOT_TOKEN`, `TELEGRAM_CHAT_ID`, `QUARANTINE_THRESHOLD` (default `25`), and persistent CIDR `config/whitelist.json`.
- **Animated Theme Switcher (`base.html` + `theme_switcher.js` + `style.css`):** Smooth circular reveal (`document.startViewTransition`) toggling Cyber Dark and Clean Light modes across all pages and Chart.js canvases.

---

## 3. Core Engines & Code Modules Explained

### 3.1 Six-Factor Traffic Analyzer (`mirage_shield/traffic_analyzer.py`)
`TrafficAnalyzer.analyze()` uses a `threading.Lock()` for safe concurrent scoring across 6 dimensions:

| Dimension | Max Pts | Logic |
| :--- | :---: | :--- |
| User-Agent | `25` | Matches `MALICIOUS_USER_AGENTS` (`sqlmap`, `nikto`, `nmap`, `nuclei`, `curl/`, `python-requests`, etc.) or missing/short UAs |
| Request Rate | `20` | Sliding 60s window (`>8` → +5, `>15` → +12, `>30` → +20) |
| Path Suspicion | `45` | `HIGH_RISK_PATHS` (`+40`), `RECON_PATHS` (`+20`), or `≥3` suspicious paths (`+45`) |
| Payload Inspection | `45` | URL-decoded checks against `SQLI_PATTERNS` (`+45`), `CMD_INJECTION_PATTERNS` (`+45`), `TRAVERSAL_PATTERNS` (`+45`), `XSS_PATTERNS` (`+40`) |
| Header Anomaly | `10` | Missing `Accept`/`Accept-Language`/`Accept-Encoding` + risky HTTP verbs (`DELETE`, `PUT`, `PATCH`, `TRACE`) |
| Behavioral History | `40` | Repeat hostile probes & path breadth; maintains `trapped_ips` sticky honeypot floor (`≥40`) |

- **Routing:** `< 40` → `ALLOW`; `40–79` → `REDIRECT`; `≥ 80` → `BLOCK`.

### 3.2 Site Cloner & Portal Prefixing (`mirage_shield/site_cloner.py`)
- Uses `BeautifulSoup` when available and automatically falls back to `_clone_html_stdlib()` (pure regex/stdlib) if `bs4` isn't installed, or `_create_fallback_clone()` if the target is unreachable.
- Resolves `<link>`, `<script>`, `<img>` (`src` & `srcset`), and inline CSS `url(...)` paths to absolute origin URLs so visual styles stay pixel-accurate, while keeping `<a href>` and `<form action>` relative so navigation stays trapped inside `/portal/<domain>`.
- Strips `<meta http-equiv="Content-Security-Policy">` tags so the deception JS beacon executes cleanly.

### 3.3 Honeypot Trap Injector & JS Beacons (`mirage_shield/honeypot_injector.py`)
- Registers **20 trap endpoints**: `/admin`, `/admin/login`, `/wp-admin`, `/wp-login.php`, `/administrator`, `/phpmyadmin`, `/pma`, `/.env`, `/.git/config`, `/.git`, `/api/config`, `/api/keys`, `/api/tokens`, `/backup.sql`, `/database.sql`, `/dump.sql`, `/debug`, `/phpinfo.php`, `/server-status`, `/robots.txt`.
- Injects hidden off-screen crawler bait links and a `navigator.sendBeacon` fingerprint script reporting screen size, timezone, platform, mouse movements, keystrokes, and clicks to `/mirage-shield/api/beacon`.
- Logs form credential submissions into `credentials` + `events` (`T1110`) and trap hits into `honeytoken_triggers` + `events` (`T1552.001` / `T1083` / `T1078.001`).

### 3.4 Synthetic Fake-Data Engine (`mirage_shield/synthetic_deception.py`)
`SyntheticDeceptionEngine.generate_response(path, attack_types, ip, domain)` seeds a deterministic SHA-256 RNG per `(path, domain, ip)` so repeated probes look consistent to the attacker while containing zero real customer data:
- `directory_traversal` → synthetic `/etc/passwd` or `win.ini`
- `command_injection` → fake `Linux prod-node-02` `uname` & `uid=1001(deploy)` shell response
- `sql_injection` → fake PostgreSQL 15.4 replica row dump with `$2b$12$DECOY...` hashes
- `/.env` / `/.git` / `backup.sql` → decoy DB/AWS/Stripe secrets (`sk_decoy_invalid_0000000000`)
- `/api*` / `graphql` → decoy customer JSON records (`usr_decoy_*`, `sk_decoy_invalid_*`)

### 3.5 Drop-In Backend SDKs (`python_shield.py` & `node_shield.js`)
- **Python WSGI SDK (`mirage_shield/sdk/python_shield.py`):** Wraps any Flask/Django/WSGI `app.wsgi_app` via `protect_flask_app(app, site_key, shield_url, domain, stealth)`. Clean traffic passes directly to `self.wsgi_app`; hostile traffic is intercepted, fed fake data (or `403`), and shipped (synchronously on Vercel/serverless or in a background thread locally) to `POST /api/ingest`.
- **Node.js Express SDK (`mirage_shield/sdk/node_shield.js`):** Zero-dependency Express middleware with safe URI decoding (`safeDecode`), identical threat scoring (`40` redirect / `80` block), synthetic decoy responses, POST credential extraction (`extractPostCredentials`), `stealth` mode, and `fetch` ingestion.

### 3.6 Behavioral Scoring, Quarantine & Intelligence (`engine/`)
- **`ScoringEngine` (`engine/scoring_engine.py`):**
  $$S(A) = \min\left(100,\; \sum_{i=1}^{n} \max\big(W_{\text{rule}}(E_i),\, \text{pts}(E_i)\big) + M_{\text{lateral}}\right)$$
  where $M_{\text{lateral}} = 15$ when distinct ports $> 1$.
  - Classifications: `0–20` `SCANNER`, `21–50` `SUSPICIOUS`, `51–75` `ACTIVE_THREAT`, `76–100` `CRITICAL`.
  - Triggers `QuarantineManager.block_ip()` when `score >= QUARANTINE_THRESHOLD` (default `25`).
- **`QuarantineManager` (`engine/quarantine.py`):** Validates `config/whitelist.json` using Python's `ipaddress.ip_network(entry, strict=False)`, executes OS firewall blocks (`netsh advfirewall` / `iptables`), degrades gracefully if unprivileged, and expires blocks after 1 hour (`check_expired()`).
- **`GeoEnricher` & `MitreTagger` & `AlertManager`:** Caches `ip-api.com` GeoIP data (bypassing RFC1918/loopback IPs), maps behaviors via `config/mitre_mapping.json` resolved from module `BASE_DIR`, and pushes formatted alerts via Telegram Bot API.

### 3.7 Multi-Tenant SQLite WAL Database & Serverless Sync (`database/`, `site_sync.js`)
- `database/db_setup.py` creates **7 tables** (`sites`, `events`, `attackers`, `site_attackers`, `credentials`, `quarantine_log`, `honeytoken_triggers`) and **9 indexes** in SQLite WAL mode (`busy_timeout=5000`).
- Because Vercel serverless containers use ephemeral `/tmp/mirage_shield.db`, `DatabaseManager.export_full_state()` / `restore_full_state()` and `site_sync.js` automatically mirror workspace and telemetry snapshots in browser `localStorage` and idempotently hydrate cold containers without creating duplicate rows.

### 3.8 Chrome Extension & Standalone NovaPay Demo Target
- **`chrome_extension/`:** Manifest V3 extension (`manifest.json`, `popup.html`, `popup.js`) auto-reading the active browser tab, switching between Live Vercel and Local servers, provisioning isolated `/site/<site_id>` workspaces, triggering test probes, and opening `/portal/<domain>`.
- **`demo_target/` (NovaPay):** Standalone Cloud Payroll & Merchant Payments Flask app (`https://demotarget.vercel.app`) with `SilentBackendWAF` demonstrating zero-UI silent absorption. Excluded from student coding credit per `CONTRIBUTORS.md`.

---

## 4. College Viva & Evaluator Defense Guide

1. **"How is MIRAGE Shield different from standard Cowrie/T-Pot student honeypots?"**  
   *Traditional student honeypots run standalone toy servers that collect random internet noise and return flat logs. MIRAGE Shield protects actual customer websites via a reverse proxy (`:8443`), 2-line Python/Node backend SDKs, and a Chrome Extension—absorbing attacks before real databases execute, feeding useless synthetic decoy payloads, isolating telemetry per customer site, and auto-quarantining offenders at `≥ 25` threat points.*

2. **"Why serve synthetic fake data instead of immediately returning HTTP 403?"**  
   *An immediate 403 tells an attacker they were caught, prompting them to switch tools or rotate IPs. By serving convincing yet worthless decoy JSON/SQL/`.env` snapshots for scores `40–79` (`REDIRECT`), we waste attacker time, harvest their subsequent payloads/credentials inside a sticky session, and still drop severe/repeat threats (`≥ 80` or `≥ 25` cumulative engine score) with `403` + quarantine.*

3. **"How do you isolate multiple customer websites inside one platform?"**  
   *Every registered domain receives a deterministic `site_id`, an API key (`ms_live_...`), and a private viewer key (`dash_...`). All `events`, `site_attackers`, `credentials`, and `quarantine_log` rows carry `site_id`, and backend SDKs authenticate via `X-MIRAGE-Site-Key` to `POST /api/ingest`.*

4. **"How do you prevent false-positive self-blocking?"**  
   *First, MIRAGE Shield never mounts traps on its own dashboard root (`/`). Second, `QuarantineManager` validates `config/whitelist.json` with Python's `ipaddress` CIDR matching so `127.0.0.1`, `localhost`, and LAN subnets (`192.168.0.0/16`, `10.0.0.0/8`, `172.16.0.0/12`) are never quarantined at the OS firewall.*

5. **"How does SQLite survive concurrent threads and Vercel serverless cold starts?"**  
   *Locally, SQLite runs in Write-Ahead Logging mode (`PRAGMA journal_mode=WAL`) with a 5000ms busy timeout. On Vercel's stateless `/tmp` filesystem, `_resolve_or_recover_site` and `site_sync.js` (`/api/state/export` & `/api/state/restore`) recover workspaces and deduplicated telemetry automatically across container restarts.*

6. **"What happens if the program runs without Administrator/root rights?"**  
   *`QuarantineManager` catches `subprocess.CalledProcessError` when `netsh`/`iptables` lacks elevation, logs a warning, and persists the quarantine record in SQLite so the SOC workflow remains uninterrupted.*

7. **"How did you divide the work and verify the entire system?"**  
   *Code ownership is enforced in `.github/CODEOWNERS` and `CONTRIBUTORS.md`: Jaskaran Bandral (`@Jaskaranbandral-07`) built the multi-tenant core, `mirage_shield/` proxy/cloner/injector/synthetic engine, Python & Node SDKs, Chrome extension, and core intelligence engines; Relish Sharma (`@2024A7R009`) handled dashboard UI/UX templates, Chart.js, Telegram alerts, scoring unit tests, presentation materials, and Vercel deployment. All 37 automated tests across Python (`pytest`) and Node.js (`test_node_sdk.js`) pass.*
