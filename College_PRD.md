# Product Requirements Document (PRD)
## MIRAGE Shield (MIRAGE Junior v3.1) — Multi-Tenant Cyber Deception & Active WAF Platform
### *Active Website Shielding, Backend SDK Middleware, Synthetic Fake-Data Traps & Isolated Customer SOC Dashboards*

---

## 1. Executive Summary

**Project Name:** MIRAGE Shield *(evolved from MIRAGE Junior — Multi-layered Intelligent Response & Adaptive Gathering Engine)*

**Version:** 3.1 (Final Production Verified)

**Authors & Team:**
- **Jaskaran Bandral** (`@Jaskaranbandral-07`) — Team Leader *(Multi-Tenant Core, Shield Proxy, Backend SDKs, Synthetic Deception, Engine & Chrome Extension)*
- **Relish Sharma** (`@2024A7R009`) — Teammate *(Dashboard UI/UX, Chart.js, Telegram Integration, Testing & Vercel Deployment)*

**Academic Context:** 3rd Year B.Tech / B.E. Cyber Security & Computer Science

**Live Production Platform:** [`https://mirage-junior.vercel.app`](https://mirage-junior.vercel.app)

**Objective:** Evolve traditional passive honeypots into a deployable, multi-tenant **Deception-as-a-Service & Active WAF SaaS** that protects real external websites—absorbing attacks before they reach customer databases, feeding attackers realistic yet 100% useless synthetic decoy data, isolating telemetry into per-site customer dashboards, and auto-quarantining repeat or severe offenders.

### What Makes MIRAGE Shield Different From Traditional Student Honeypots?

| Feature | Typical Student Honeypot | 🛡️ MIRAGE Shield (v3.1) |
| :--- | :--- | :--- |
| **Deployment Model** | Standalone toy server | **Multi-tenant SaaS + Reverse Proxy (`:8443`) + Python/Node SDKs** |
| **Self-Trap Separation** | Traps mixed into dashboard | **Clean SaaS root (`/sites`); traps execute only on customer portals/SDKs** |
| **Attack Absorption** | Backend takes the hit | **Intercepts SQLi/XSS/RCE/Traversal/Recon before customer DB runs** |
| **Synthetic Deception** | Generic 403/404 or empty log | **Circulates convincing, 100% useless synthetic JSON/SQL/`.env` payloads** |
| **Per-Site Isolation** | Single shared event dump | **Isolated `/site/<site_id>`, `ms_live_*` API key, and `?key=dash_*` link** |
| **Threat Scoring & Containment** | Static logging only | **6-factor HTTP analyzer + 0–100 scoring + auto-quarantine at `≥ 25 pts`** |
| **1-Click Onboarding** | Manual config files | **Manifest V3 Chrome Extension + 1-click `.zip` SDK & extension downloads** |

---

## 2. Problem Statement

### The Industry & Startup Gap
Traditional firewalls and signature-based WAFs are purely **reactive**—they drop connections with generic `403` responses, which immediately alerts attackers to switch payloads or rotate proxies. Enterprise deception platforms (e.g., Thinkst Canary, T-Pot clusters) require heavy infrastructure (8–16 GB RAM, Docker/ELK stacks) and complex DevOps integration.

### The Academic Gap
Conventional college honeypot projects only bind sockets, capture credentials, and render raw log tables. They lack:
1. Real-world integration paths (drop-in backend SDKs, browser extension, or reverse proxy protection for real web apps).
2. Active deception that feeds *synthetic useless data* instead of returning static errors.
3. Multi-tenant isolation across protected websites.
4. Automated containment (OS firewall quarantine) coupled with MITRE ATT&CK mapping and behavioral risk scoring.

### Our Solution
MIRAGE Shield solves both gaps with a lightweight Python/Flask + SQLite WAL architecture capable of running on a single laptop (`4 GB RAM`) or serverless on Vercel, providing:
1. **3 Integration Modes:** Drop-in 2-line Python WSGI / Node.js Express SDKs, standalone reverse proxy (`:8443`), and cloned deception portals (`/portal/<domain>`).
2. **6-Factor Real-Time Traffic Analyzer (`0–100`)** driving `ALLOW` / `REDIRECT` / `BLOCK` decisions.
3. **Synthetic Fake-Data Engine** absorbing SQLi, RCE, traversal, `.env`, and API scraping probes.
4. **Cross-Platform Auto-Quarantine (`netsh` / `iptables`)** at `≥ 25` behavioral threat points with CIDR subnet whitelisting and 1-hour expiry.
5. **Isolated Per-Website SOC Dashboards** with Chart.js telemetry, Method & Code Inspector modal, CSV export, and Telegram push alerts.

---

## 3. Core Architecture & Subsystems

```
                   EXTERNAL WEBSITES / STARTUPS
         ┌──────────────────────┼──────────────────────┐
         ▼                      ▼                      ▼
 ┌───────────────┐    ┌──────────────────┐   ┌──────────────────┐
 │ 2-Line Python │    │ Node.js Express  │   │  Reverse Proxy   │
 │  WSGI SDK     │    │  SDK Middleware  │   │  (:8443) /       │
 │ (Flask/Django)│    │ (node_shield.js) │   │ /portal/<domain> │
 └───────┬───────┘    └────────┬─────────┘   └────────┬─────────┘
         │                     │                      │
         └─────────────────────┼──────────────────────┘
                               ▼
         ┌───────────────────────────────────────────────┐
         │       MIRAGE Shield Inspection & Traps        │
         │  • 6-Factor TrafficAnalyzer (ALLOW/REDIR/BLK) │
         │  • SyntheticDeceptionEngine (Fake JSON/SQL)   │
         │  • SiteCloner + HoneypotInjector (20 traps)   │
         └─────────────────────┬─────────────────────────┘
                               │ Clean ──▶ Real Backend
                               │ Hostile ─▶ Absorbed + POST /api/ingest
                               ▼
         ┌───────────────────────────────────────────────┐
         │       Multi-Tenant Intelligence Pipeline      │
         │  • ScoringEngine (0–100, Lateral +15, Cap 100)│
         │  • MitreTagger (T1190, T1083, T1059, T1078..) │
         │  • GeoEnricher (ip-api.com + private bypass)  │
         │  • QuarantineManager (netsh/iptables, ≥25pt)  │
         │  • AlertManager (Telegram Bot push alerts)    │
         └─────────────────────┬─────────────────────────┘
                               ▼
         ┌───────────────────────────────────────────────┐
         │     SQLite WAL Multi-Tenant DB (7 Tables)     │
         │  + LocalStorage State Export/Restore Sync     │
         └─────────────────────┬─────────────────────────┘
                               ▼
         ┌───────────────────────────────────────────────┐
         │     MIRAGE Shield SaaS Dashboard (:5000)      │
         │  /sites • /site/<id> • /shield • /attacks     │
         │  /attacker/<ip> • /quarantine • /extension    │
         └───────────────────────────────────────────────┘
```

---

## 4. Detailed Feature Specifications

### 4.1 Six-Factor Traffic Analyzer (`mirage_shield/traffic_analyzer.py`)
Every request passing through the Reverse Proxy (`:8443`) or `/portal/<domain>` API/query inspection is scored thread-safely across 6 behavioral dimensions (`0–100` capped):
1. **User-Agent Analysis (`0–25 pts`)**: Detects 37+ offensive tool signatures (`sqlmap`, `nikto`, `nmap`, `nuclei`, `curl/`, `python-requests`, etc.) or missing/short UAs.
2. **Request Rate Analysis (`0–20 pts`)**: Sliding 60-second window tracking burst requests per IP (`>8`, `>15`, `>30` req/min).
3. **Path Suspicion Analysis (`0–45 pts`)**: Distinguishes high-risk paths (`/.env`, `/.git`, `/admin`, `/wp-login.php`, `/phpmyadmin`, `/backup.sql`, `/api/config`: `+40`) from recon paths (`/robots.txt`, `/swagger`, `/graphql`: `+20`), escalating to `+45` on ≥ 3 distinct suspicious paths.
4. **URL-Decoded Payload Inspection (`0–45 pts`)**: Matches SQLi, Command Injection, Path Traversal, and XSS signatures against both raw and URL-decoded query strings, paths, and bodies.
5. **Header Anomaly Check (`0–10 pts`)**: Flags missing `Accept`, `Accept-Language`, `Accept-Encoding` headers and non-standard HTTP methods (`DELETE`, `PUT`, `PATCH`, `TRACE`).
6. **Behavioral History & Sticky Sessions (`0–40 pts`)**: Remembers prior hostile hits per IP (`ip_suspicion`, `trapped_ips`) so once an attacker crosses `40`, subsequent `/` visits remain trapped inside the clone until escalating to `80+` (`BLOCK`).

**Decision Thresholds:**
- `0–39`: **ALLOW** (proxied untouched to real customer origin)
- `40–79`: **REDIRECT** (diverted silently to cloned honeypot / synthetic decoy payload)
- `80–100`: **BLOCK** (HTTP `403 Access Denied` + DB & OS firewall quarantine)

---

### 4.2 Website Cloner & Honeypot Injector (`site_cloner.py`, `honeypot_injector.py`)
- **Pixel-Accurate Site Cloning:** Resolves external CSS, responsive `srcset`, inline `url(...)` assets, and strips strict CSP meta tags using BeautifulSoup4 (with an automatic pure-stdlib HTML parser fallback when `bs4` is absent, plus an offline corporate decoy fallback).
- **Portal Prefixing (`/portal/<domain>`):** Rewrites internal `href`/`action` links so attackers browsing a cloned site stay inside that domain's isolated deception sandbox, backed by `Referer`-aware navigation routing in `dashboard/routes.py`.
- **20 Deception Trap Endpoints:** `/admin`, `/admin/login`, `/wp-admin`, `/wp-login.php`, `/administrator`, `/phpmyadmin`, `/pma`, `/.env`, `/.git/config`, `/.git`, `/api/config`, `/api/keys`, `/api/tokens`, `/backup.sql`, `/database.sql`, `/dump.sql`, `/debug`, `/phpinfo.php`, `/server-status`, `/robots.txt`.
- **Crawler Bait & JS Fingerprinting Beacon:** Injects off-screen hidden links (`/.env`, `/admin/login`, `/backup.sql`, `/.git/config`) and a lightweight JS beacon posting mouse/keystroke/screen/timezone telemetry to `/mirage-shield/api/beacon`.

---

### 4.3 Synthetic Fake-Data Engine (`mirage_shield/synthetic_deception.py`)
Absorbs malicious requests at the Shield/SDK boundary so real application handlers and databases never execute:
- **SQL Injection (`_fake_sqli_dump`)**: Returns deterministic fake PostgreSQL read-replica JSON rows with `@corp-sandbox.invalid` emails and invalid `$2b$12$DECOY...` bcrypt hashes.
- **API Scraping (`_fake_api_records`)**: Returns decoy customer records with invalid `sk_decoy_invalid_*` tokens and canary `/.env` sync URLs.
- **Directory Traversal (`_fake_traversal_response`)**: Returns harmless synthetic `/etc/passwd` or `win.ini` file contents.
- **Command Injection / RCE (`_fake_rce_response`)**: Returns sandboxed `uname`/identity output (`uid=1001(deploy)`).
- **Secrets & Config Recon (`_fake_env_response`, `_fake_generic_decoy`)**: Returns realistic decoy AWS/Stripe/DB credentials and canary debug links.

---

### 4.4 Drop-In Customer Backend SDKs (`mirage_shield/sdk/`)
1. **Python WSGI / Flask (`python_shield.py`):**
   ```python
   from mirage_shield.sdk.python_shield import protect_flask_app
   protect_flask_app(app, site_key="ms_live_...", shield_url="https://mirage-junior.vercel.app")
   ```
   - Inspects path, method, UA, query string, and POST body (`≤16 KB`).
   - Clean requests call `wsgi_app` normally; hostile requests are absorbed, served synthetic decoys (or `403` at `≥ 80`), optionally masked in `stealth=True` mode, and shipped with extracted POST credentials to `POST /api/ingest`.
2. **Node.js / Express (`node_shield.js`):**
   - Zero-dependency Express middleware with identical scoring (`inspect`/`analyzeRequest`), safe malformed-URI decoding, `stealth` mode, POST credential extraction, and async `fetch` ingestion to `/api/ingest`.

---

### 4.5 Behavioral Threat Scoring, Quarantine & Alerting (`engine/`)
- **`ScoringEngine` (`engine/scoring_engine.py`):** Aggregates `max(rule_pts, event_pts)` per event from `config/scoring_rules.json` + `+15` cross-service lateral scan bonus, capped at `100`.
  - `0–20`: 🟢 `SCANNER`
  - `21–50`: 🟡 `SUSPICIOUS` (Telegram alert)
  - `51–75`: 🟠 `ACTIVE_THREAT` (Telegram alert)
  - `76–100`: 🔴 `CRITICAL` (Telegram alert + quarantine)
- **Auto-Quarantine (`engine/quarantine.py`):** Triggers when score reaches `QUARANTINE_THRESHOLD` (default `25`). Enforces `netsh advfirewall` (Windows) or `iptables` (Linux), protects CIDR ranges in `config/whitelist.json` (`127.0.0.1`, `localhost`, `192.168.0.0/16`, `10.0.0.0/8`, `172.16.0.0/12`), auto-expires blocks after `3600s`, and degrades gracefully to DB-only tracking if run without Admin/root rights or on serverless.
- **MITRE ATT&CK Mapping (`engine/mitre_tagger.py`, `config/mitre_mapping.json`):** Maps observed behaviors to `T1046`, `T1110`, `T1078`, `T1078.001`, `T1552.001`, `T1190`, `T1083`, `T1059`, `T1033`, `T1087.001`, `T1005`.
- **GeoIP Enrichment (`engine/geo_enricher.py`):** Queries `ip-api.com` (rate-limited at `45 req/min`, 1-hour file cache), bypassing private/loopback IPs via `ipaddress` instantly.
- **Telegram Alerts (`engine/alert_manager.py`):** Sends formatted severity alerts to configured Bot Token & Chat ID.

---

### 4.6 Multi-Tenant SaaS Dashboard & Chrome Extension
**Dashboard Routes (`dashboard/routes.py`):**
| Route | Template | Purpose |
| :--- | :--- | :--- |
| `/` and `/sites` | `sites.html` | Multi-tenant Protected Websites hub, site onboarding, live per-site counters |
| `/site/<site_id>` | `site_dashboard.html` | Isolated customer dashboard, shareable `?key=` link, SDK snippets & downloads, 5 live attack-absorption probe buttons, Chart.js graphs, active blocks, captured creds, CSV export |
| `/shield` | `shield.html` | Reverse proxy (`:8443`) cloner & live stats (Preview/Purge gated until cloned) |
| `/attacks` | `attacks.html` | Paginated (`10/page`) telemetry table with protocol chips, search, CSV export & Method/Code Inspector modal |
| `/attacker/<ip>` | `attacker.html` | Single-IP dossier with GeoIP info, credentials, quarantine history & chronological timeline replay |
| `/quarantine` | `quarantine.html` | Active blocks, expiration history & 1-click async unblock (`POST /api/unblock/<ip>`) |
| `/extension` | `extension.html` | Chrome extension `.zip` download (`/api/extension/download`) & 3-step install guide |
| `/settings` | `settings.html` | Runtime Telegram Bot Token/Chat ID, quarantine threshold & IP/CIDR whitelist editor |

**UI Upgrades:**
- Animated **Dark ↔ Light Theme Switcher** (`theme_switcher.js`) using the browser View Transitions API + `localStorage` persistence.
- **Method & Code Inspector Modal** (`attack_inspector.js`) showing exact detection rules and Python code paths for every absorbed event.
- **Cold-Start Serverless State Persistence** (`site_sync.js` + `/api/state/export` + `/api/state/restore`) preventing telemetry loss across ephemeral Vercel containers.

**Chrome Extension (`chrome_extension/`):**
- Manifest V3 popup (`popup.html`, `popup.js`) that reads the active browser tab URL, connects to Live Vercel or Local (`:5000` / `:8443`), provisions the site's isolated dashboard in 1 click, fires SQLi test probes, and opens `/portal/<domain>`.

---

## 5. Multi-Tenant Database Schema (`database/db_setup.py`)

**Engine:** SQLite 3 with `PRAGMA journal_mode=WAL` and `PRAGMA busy_timeout=5000` (`/tmp/mirage_shield.db` on Vercel/Lambda; `database/mirage_shield.db` locally).

| Table | Purpose | Key Columns |
| :--- | :--- | :--- |
| `sites` | Registered customer websites & keys | `site_id (PK)`, `domain (UNIQUE)`, `target_url`, `owner_name`, `api_key (ms_live_*)`, `dashboard_key (dash_*)`, `total_absorbed`, `fake_records_served` |
| `events` | Site-scoped attack telemetry stream | `id (PK)`, `site_id`, `timestamp`, `ip_address`, `port`, `protocol` (`SSH`/`HTTP`/`FTP`/`HONEYTOKEN`/`SHIELD`/`API`), `event_type`, `details (JSON)`, `threat_pts`, `mitre_id` |
| `attackers` | Global aggregated IP risk & GeoIP index | `ip_address (PK)`, `threat_score`, `classification`, `country`, `city`, `isp`, `latitude`, `longitude`, `is_quarantined` |
| `site_attackers` | Per-website isolated attacker risk profiles | `(site_id, ip_address) (PK)`, `total_events`, `threat_score`, `classification`, `is_quarantined` |
| `credentials` | Trapped login usernames & passwords | `id (PK)`, `site_id`, `ip_address`, `protocol`, `username`, `password`, `success` |
| `quarantine_log` | Active & historical IP blocks | `id (PK)`, `site_id`, `ip_address`, `blocked_at`, `expires_at`, `reason`, `threat_score`, `is_active`, `unblocked_by` |
| `honeytoken_triggers` | Trap endpoint & token hits | `id (PK)`, `site_id`, `token_name`, `token_type`, `ip_address`, `process_name`, `details` |

**Performance Indexes (9):** `idx_events_ip`, `idx_events_timestamp`, `idx_events_site`, `idx_quarantine_active`, `idx_quarantine_site`, `idx_creds_site`, `idx_ht_site`, `idx_events_protocol`, `idx_sites_apikey`.

---

## 6. Standalone Demo Target (`demo_target/`)
- **NovaPay Cloud Payroll & Merchant Payments:** A realistic FinTech web app (`demo_target/app.py`, `novapay.html`) wrapped with `SilentBackendWAF` (`demo_target/waf_middleware.py`) and deployed independently at `https://demotarget.vercel.app` (or locally on `:5050`) with zero visible MIRAGE branding.
- **Credit Transparency:** Explicitly excluded from student coding credit in `CONTRIBUTORS.md` and `.github/CODEOWNERS`; built solely as an external victim target for live demonstrations.

---

## 7. Tech Stack & Testing Matrix

- **Backend & Proxy:** Python 3.10+ (tested on 3.13), Flask 3.x, Gunicorn, BeautifulSoup4 (with stdlib fallback), Requests
- **Customer SDKs:** Python WSGI (`python_shield.py`), Node.js Express (`node_shield.js`)
- **Frontend:** Jinja2 HTML5, Custom Neon Dark/Light CSS3, Vanilla JS, Chart.js, Font Awesome 6
- **Browser Extension:** Chrome Manifest V3
- **Database:** SQLite 3 (WAL mode)
- **Automated Test Suite (`pytest -v` — 37/37 Passing):**
  - `tests/test_scoring.py` (7 tests): Score accumulation, 100-pt cap, classifications, lateral scan bonus, 25-pt auto-quarantine.
  - `tests/test_shield.py` (22 tests): 6-factor analyzer, sticky sessions, cloner asset preservation & fallback, `/portal/<domain>` subpage routing, multi-tenant isolation, Python SDK absorption, extension `.zip`, NovaPay demo target, SDK downloads, cross-container recovery, cold state export/restore, theme switcher.
  - `tests/test_engines.py` (7 tests): CIDR whitelisting & graceful firewall fallback, timestamp expiry, Telegram `AlertManager`, `GeoEnricher` caching & local bypass, `MitreTagger`, `SyntheticDeceptionEngine`, `/attacks`/`/attacker`/`/api/export/csv`/`/settings`.
  - `tests/test_node_sdk.py` + `tests/test_node_sdk.js` (Node.js runtime verification): Normal pass-through, SQLi decoy JSON, scanner+trap `403`, traversal, RCE, malformed URI resilience, credential ingestion, `stealth` mode.

---

## 8. Implementation Status (100% Complete)

- [x] Multi-tenant SQLite WAL database schema & state export/restore persistence
- [x] 6-factor TrafficAnalyzer, SiteCloner (with stdlib fallback), HoneypotInjector (20 traps) & ShieldProxy (`:8443`)
- [x] SyntheticDeceptionEngine (SQLi, API scrape, Traversal, RCE, `.env`, generic)
- [x] Drop-in Python WSGI (`python_shield.py`) & Node.js Express (`node_shield.js`) SDKs + `/api/sdk/download/*`
- [x] Multi-tenant SaaS Dashboard (`/sites`, `/site/<id>`, `/shield`, `/attacks`, `/attacker/<ip>`, `/quarantine`, `/extension`, `/settings`) + Dark/Light Theme Switcher + Code Inspector Modal
- [x] Manifest V3 Chrome Extension + `/api/extension/download` packager
- [x] Threat Scoring Engine, CIDR Quarantine Manager, MITRE Tagger, GeoIP Enricher, Telegram Alert Manager
- [x] Standalone NovaPay Demo Target (`demo_target/`) deployed on Vercel
- [x] Full automated Python + Node.js test suite (`37/37` passing) & Vercel production deployment (`mirage-junior.vercel.app`)
