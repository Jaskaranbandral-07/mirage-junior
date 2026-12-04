"""
MIRAGE Shield — Dashboard & Multi-Tenant Customer Portal Routes
All route handlers for global telemetry, per-website personal dashboards,
backend SDK ingestion, and deception traps.
"""

from flask import Blueprint, render_template, jsonify, request, redirect, url_for, flash, Response
import csv
import io
import sqlite3
import json
import os
import zipfile
import config.settings as settings_cfg
from database import cloud_sync
from database.db_manager import DatabaseManager
from engine.scoring_engine import ScoringEngine


def _hydrate_from_cloud(db_mgr: DatabaseManager = None):
    """If optional Cloud KV persistence is configured, pull remote multi-device state."""
    if not cloud_sync.is_configured():
        return
    remote = cloud_sync.pull_state()
    if remote:
        (db_mgr or DatabaseManager()).restore_full_state(remote)


def _push_cloud_snapshot(db_mgr: DatabaseManager = None):
    """If optional Cloud KV persistence is configured, push latest state for all devices."""
    if not cloud_sync.is_configured():
        return
    snap = (db_mgr or DatabaseManager()).export_full_state()
    cloud_sync.push_state(snap)


def _build_share_url(base_url: str, site: dict) -> str:
    """Build a cross-container, cross-device resilient customer share link."""
    from urllib.parse import quote
    target = quote(site.get('target_url') or '', safe='')
    owner = quote(site.get('owner_name') or 'Customer', safe='')
    return (
        f"{base_url}/site/{site['site_id']}"
        f"?key={site['dashboard_key']}&target={target}&owner={owner}"
    )

dashboard_bp = Blueprint('dashboard', __name__)

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
WHITELIST_PATH = os.path.join(BASE_DIR, 'config', 'whitelist.json')

DASHBOARD_UI_ROUTES = {'/', '/attacks', '/quarantine', '/shield', '/sites', '/settings', '/extension'}


def _is_dashboard_route(norm_path: str) -> bool:
    return (
        norm_path in DASHBOARD_UI_ROUTES
        or norm_path.startswith('/attacker/')
        or norm_path.startswith('/site/')
    )


def get_real_client_ip():
    """Extract the real visitor/attacker IP across Vercel, Nginx, or Cloudflare."""
    for header in ('X-MIRAGE-Client-IP', 'X-Vercel-Forwarded-For', 'CF-Connecting-IP', 'X-Real-IP', 'X-Forwarded-For'):
        val = request.headers.get(header)
        if val:
            ip = val.split(',')[0].strip()
            if ip:
                return ip
    return request.remote_addr or '127.0.0.1'


def get_db():
    """Get a database connection with Row factory."""
    db_path = getattr(settings_cfg, 'DATABASE_PATH', os.path.join(BASE_DIR, 'database', 'mirage_shield.db'))
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    return conn


@dashboard_bp.before_app_request
def portal_relative_navigation():
    """
    Keep relative JS/HTML navigation originating from inside a cloned customer portal
    (/portal/<domain>) routed inside that customer's deception portal.
    The MIRAGE Shield platform itself never traps or inspects its own routes.
    """
    path = request.path or '/'
    if (
        path.startswith('/static/')
        or path.startswith('/api/')
        or path.startswith('/portal/')
        or path.startswith('/mirage-shield/')
        or path == '/favicon.ico'
        or request.method == 'OPTIONS'
    ):
        return None

    norm_path = '/' + path.strip('/').lower() if path.strip('/') else '/'
    if _is_dashboard_route(norm_path):
        return None

    referer = request.headers.get('Referer', '')
    if '/portal/' in referer:
        try:
            from urllib.parse import urlparse
            ref_path = urlparse(referer).path
            parts = [p for p in ref_path.split('/') if p]
            if len(parts) >= 2 and parts[0] == 'portal':
                domain = parts[1]
                return shield_clean_portal(domain, path.lstrip('/'))
        except Exception:
            pass
    return None



# ─── PAGE ROUTES ────────────────────────────────────────────────────────

@dashboard_bp.route('/')
@dashboard_bp.route('/sites')
def sites_hub():
    """Main home & multi-tenant Protected Websites directory."""
    db_mgr = DatabaseManager()
    _hydrate_from_cloud(db_mgr)
    sites = db_mgr.list_sites()
    demo_target_url = getattr(settings_cfg, 'DEMO_TARGET_URL', '')
    return render_template('sites.html', sites=sites, demo_target_url=demo_target_url,
                           is_vercel=bool(os.getenv('VERCEL')),
                           cloud_sync_enabled=cloud_sync.is_configured())


def _no_store_json(payload: dict, status: int = 200):
    """Return JSON response with Cache-Control: no-store to prevent stale polling caches."""
    resp = jsonify(payload)
    resp.status_code = status
    resp.headers['Cache-Control'] = 'no-store, max-age=0'
    return resp


def _query_attacks_feed(page: int = 1, per_page: int = 10, search: str = '', protocol: str = '') -> dict:
    """Shared parameterized query builder for /attacks SSR and /api/attacks/feed."""
    db = get_db()
    safe_page = max(1, int(page or 1))
    offset = (safe_page - 1) * per_page
    clean_search = (search or '').strip()
    clean_proto = (protocol or '').strip().upper()

    query_parts = []
    params = []
    if clean_search:
        query_parts.append("(e.ip_address LIKE ? OR e.event_type LIKE ? OR e.mitre_id LIKE ? OR a.country LIKE ? OR e.details LIKE ?)")
        wildcard = f'%{clean_search}%'
        params.extend([wildcard, wildcard, wildcard, wildcard, wildcard])
    if clean_proto and clean_proto != 'ALL':
        query_parts.append("e.protocol = ?")
        params.append(clean_proto)

    where_clause = f"WHERE {' AND '.join(query_parts)}" if query_parts else ""
    total = db.execute(
        f"SELECT COUNT(*) FROM events e LEFT JOIN attackers a ON e.ip_address = a.ip_address {where_clause}",
        params,
    ).fetchone()[0]

    events = [
        dict(r)
        for r in db.execute(
            f"""SELECT e.*, a.country, a.city, a.classification, a.threat_score FROM events e
                LEFT JOIN attackers a ON e.ip_address = a.ip_address
                {where_clause}
                ORDER BY e.timestamp DESC, e.id DESC LIMIT ? OFFSET ?""",
            params + [per_page, offset],
        ).fetchall()
    ]
    total_pages = max(1, (total + per_page - 1) // per_page)
    counts_raw = db.execute("SELECT protocol, COUNT(*) as c FROM events GROUP BY protocol").fetchall()
    protocol_counts = {r['protocol']: r['c'] for r in counts_raw if r['protocol']}
    total_all = db.execute("SELECT COUNT(*) FROM events").fetchone()[0]
    db.close()

    return {
        'events': events,
        'page': safe_page,
        'per_page': per_page,
        'total_pages': total_pages,
        'search': clean_search,
        'protocol': clean_proto,
        'total': total,
        'total_all': total_all,
        'protocol_counts': protocol_counts,
    }


def _query_quarantine_feed() -> dict:
    """Shared query helper for /quarantine SSR and /api/quarantine/feed."""
    db = get_db()
    active = [dict(r) for r in db.execute(
        "SELECT * FROM quarantine_log WHERE is_active = 1 ORDER BY blocked_at DESC, id DESC"
    ).fetchall()]
    history = [dict(r) for r in db.execute(
        "SELECT * FROM quarantine_log WHERE is_active = 0 ORDER BY blocked_at DESC, id DESC LIMIT 50"
    ).fetchall()]
    total_blocked = db.execute("SELECT COUNT(*) FROM quarantine_log").fetchone()[0]
    currently_active = db.execute("SELECT COUNT(DISTINCT ip_address) FROM quarantine_log WHERE is_active = 1").fetchone()[0]
    db.close()
    return {
        'active': active,
        'history': history,
        'total_blocked': total_blocked,
        'currently_active': currently_active,
    }


@dashboard_bp.route('/attacks')
def attacks():
    """Full attack log page with pagination, search, and protocol filtering."""
    _hydrate_from_cloud()
    feed = _query_attacks_feed(
        page=request.args.get('page', 1, type=int),
        per_page=10,
        search=request.args.get('search', ''),
        protocol=request.args.get('protocol', ''),
    )
    return render_template('attacks.html', **feed)



@dashboard_bp.route('/attacker/<ip>')
def attacker(ip):
    """Single attacker deep-dive page with timeline."""
    _hydrate_from_cloud()
    db = get_db()
    # Attacker profile
    profile = db.execute("SELECT * FROM attackers WHERE ip_address = ?", (ip,)).fetchone()
    profile = dict(profile) if profile else {'ip_address': ip, 'threat_score': 0, 'classification': 'UNKNOWN',
                                              'country': 'Unknown', 'city': '', 'isp': '',
                                              'first_seen': '', 'last_seen': '', 'total_events': 0,
                                              'is_quarantined': 0}

    # Attack timeline events
    events = [dict(r) for r in db.execute(
        "SELECT * FROM events WHERE ip_address = ? ORDER BY timestamp ASC", (ip,)
    ).fetchall()]

    # Credential attempts
    credentials = [dict(r) for r in db.execute(
        "SELECT * FROM credentials WHERE ip_address = ? ORDER BY timestamp DESC", (ip,)
    ).fetchall()]

    # Quarantine history
    quarantine = [dict(r) for r in db.execute(
        "SELECT * FROM quarantine_log WHERE ip_address = ? ORDER BY blocked_at DESC", (ip,)
    ).fetchall()]

    # Calculate running score for timeline
    running_score = 0
    for event in events:
        running_score += event.get('threat_pts', 0)
        running_score = min(running_score, 100)
        event['running_score'] = running_score

    db.close()
    return render_template('attacker.html', ip=ip, profile=profile,
                           events=events, credentials=credentials, quarantine=quarantine)


@dashboard_bp.route('/quarantine')
def quarantine():
    """Quarantine management page."""
    _hydrate_from_cloud()
    return render_template('quarantine.html', **_query_quarantine_feed())


@dashboard_bp.route('/settings', methods=['GET', 'POST'])
def settings():
    """Settings configuration page."""
    if request.method == 'POST':
        telegram_bot_token = request.form.get('telegram_bot_token', '').strip()
        telegram_chat_id = request.form.get('telegram_chat_id', '').strip()
        whitelist_ips = request.form.get('whitelist_ips', '')

        # Updates config/settings.py values in memory
        settings_cfg.TELEGRAM_BOT_TOKEN = telegram_bot_token
        settings_cfg.TELEGRAM_CHAT_ID = telegram_chat_id

        if 'quarantine_threshold' in request.form:
            try:
                settings_cfg.QUARANTINE_THRESHOLD = int(request.form.get('quarantine_threshold'))
            except (ValueError, TypeError):
                pass

        # Updates config/whitelist.json with the new whitelist IPs (split by newline)
        whitelist_list = [line.strip() for line in whitelist_ips.splitlines() if line.strip()]
        try:
            with open(WHITELIST_PATH, 'w') as f:
                json.dump(whitelist_list, f, indent=4)
        except Exception:
            pass

        flash('Settings updated successfully.')
        return redirect(url_for('dashboard.settings'))

    # Load current values from config
    telegram_bot_token = getattr(settings_cfg, 'TELEGRAM_BOT_TOKEN', '')
    telegram_chat_id = getattr(settings_cfg, 'TELEGRAM_CHAT_ID', '')
    quarantine_threshold = getattr(settings_cfg, 'QUARANTINE_THRESHOLD', 25)

    whitelist_ips = ""
    if os.path.exists(WHITELIST_PATH):
        try:
            with open(WHITELIST_PATH, 'r') as f:
                wl = json.load(f)
                if isinstance(wl, list):
                    whitelist_ips = "\n".join(wl)
        except Exception:
            pass

    return render_template('settings.html',
                           telegram_bot_token=telegram_bot_token,
                           telegram_chat_id=telegram_chat_id,
                           whitelist_ips=whitelist_ips,
                           quarantine_threshold=quarantine_threshold)


def _merge_shield_db_stats(stats: dict, db_mgr: DatabaseManager, site_id: str = None) -> dict:
    """Hydrate Shield KPI counters from persistent DB telemetry across serverless containers."""
    _hydrate_from_cloud(db_mgr)
    conn = db_mgr.get_connection()
    try:
        if site_id and site_id != 'global':
            ev_count = conn.execute("SELECT COUNT(*) FROM events WHERE site_id = ?", (site_id,)).fetchone()[0]
            blk_count = conn.execute("SELECT COUNT(DISTINCT ip_address) FROM quarantine_log WHERE is_active = 1 AND site_id = ?", (site_id,)).fetchone()[0]
            cred_count = conn.execute("SELECT COUNT(*) FROM credentials WHERE site_id = ?", (site_id,)).fetchone()[0]
            site_row = conn.execute("SELECT COALESCE(total_absorbed, 0) FROM sites WHERE site_id = ?", (site_id,)).fetchone()
            absorbed_sum = site_row[0] if site_row else 0
        else:
            ev_count = conn.execute("SELECT COUNT(*) FROM events").fetchone()[0]
            blk_count = conn.execute("SELECT COUNT(DISTINCT ip_address) FROM quarantine_log WHERE is_active = 1").fetchone()[0]
            cred_count = conn.execute("SELECT COUNT(*) FROM credentials").fetchone()[0]
            absorbed_sum = conn.execute("SELECT COALESCE(SUM(total_absorbed), 0) FROM sites").fetchone()[0]
    finally:
        conn.close()

    merged = dict(stats or {})
    db_hits = max(int(ev_count or 0), int(absorbed_sum or 0))
    merged['redirected'] = max(int(merged.get('redirected') or 0), db_hits)
    merged['total_requests'] = max(
        int(merged.get('total_requests') or 0),
        int(merged.get('allowed') or 0) + int(merged.get('redirected') or 0),
        db_hits,
    )
    merged['blocked'] = max(int(merged.get('blocked') or 0), int(blk_count or 0))
    merged['credentials_captured'] = max(int(merged.get('credentials_captured') or 0), int(cred_count or 0))
    return merged


@dashboard_bp.route('/shield')
def shield_page():
    """MIRAGE Shield Deception-as-a-Service control panel."""
    from mirage_shield.shield_proxy import get_shield_instance
    shield = get_shield_instance()
    db_mgr = DatabaseManager()
    shield_stats = _merge_shield_db_stats(shield.get_full_stats(), db_mgr)
    sites = db_mgr.list_sites()
    return render_template('shield.html', shield_stats=shield_stats, sites=sites)


@dashboard_bp.route('/extension')
def extension_download_page():
    """Chrome Extension download page + Demo Startup Website launcher for presentations."""
    demo_target_url = getattr(settings_cfg, 'DEMO_TARGET_URL', '')
    return render_template('extension.html', demo_target_url=demo_target_url,
                           is_vercel=bool(os.getenv('VERCEL')))


@dashboard_bp.route('/api/extension/download')
def api_extension_download():
    """Package chrome_extension/ on-the-fly into a clean installable .zip archive."""
    ext_dir = os.path.join(BASE_DIR, 'chrome_extension')
    if not os.path.isdir(ext_dir):
        return jsonify({'error': 'Chrome extension package not found'}), 404

    buf = io.BytesIO()
    skip_names = {'.DS_Store', 'Thumbs.db'}
    with zipfile.ZipFile(buf, 'w', compression=zipfile.ZIP_DEFLATED) as zf:
        for walk_root, _, files in os.walk(ext_dir):
            if '__pycache__' in walk_root:
                continue
            for fname in sorted(files):
                if fname in skip_names or fname.endswith('.pyc'):
                    continue
                full_path = os.path.join(walk_root, fname)
                rel_path = os.path.relpath(full_path, ext_dir).replace('\\', '/')
                zf.write(full_path, arcname=f"mirage-shield-extension/{rel_path}")
    buf.seek(0)
    return Response(
        buf.getvalue(),
        mimetype='application/zip',
        headers={
            'Content-Disposition': 'attachment; filename="mirage-shield-extension.zip"',
            'Cache-Control': 'no-store',
        },
    )


@dashboard_bp.route('/api/sdk/download/<lang>')
def api_sdk_download(lang):
    """Serve downloadable Backend SDK package (Python WSGI zip or Node.js Express module)."""
    clean_lang = (lang or '').strip().lower()
    sdk_dir = os.path.join(BASE_DIR, 'mirage_shield', 'sdk')
    site_id = (request.args.get('site_id') or '').strip()

    site = None
    if site_id:
        try:
            site = DatabaseManager().get_site(site_id)
        except Exception:
            site = None

    base_url = request.host_url.rstrip('/')
    site_key = site['api_key'] if site else 'ms_live_YOUR_KEY'
    domain = site['domain'] if site else 'your-domain.com'

    if clean_lang in ('node', 'nodejs', 'js'):
        node_path = os.path.join(sdk_dir, 'node_shield.js')
        if not os.path.isfile(node_path):
            return jsonify({'error': 'Node SDK not found'}), 404
        with open(node_path, 'r', encoding='utf-8') as f:
            content = f.read()
        return Response(
            content,
            mimetype='application/javascript',
            headers={
                'Content-Disposition': 'attachment; filename="node_shield.js"',
                'Cache-Control': 'no-store',
            },
        )

    if clean_lang in ('python', 'py', 'flask'):
        py_files = [
            ('mirage_shield/__init__.py', os.path.join(BASE_DIR, 'mirage_shield', '__init__.py')),
            ('mirage_shield/synthetic_deception.py', os.path.join(BASE_DIR, 'mirage_shield', 'synthetic_deception.py')),
            ('mirage_shield/sdk/__init__.py', os.path.join(sdk_dir, '__init__.py')),
            ('mirage_shield/sdk/python_shield.py', os.path.join(sdk_dir, 'python_shield.py')),
        ]
        quickstart = (
            f"# MIRAGE Shield — Python Backend SDK Quickstart ({domain})\n\n"
            "1. Unzip the `mirage_shield/` folder into your Flask / Django / WSGI project root.\n"
            "2. Add these 2 lines right after creating your Flask `app`:\n\n"
            "```python\n"
            "from mirage_shield.sdk.python_shield import protect_flask_app\n\n"
            "protect_flask_app(\n"
            "    app,\n"
            f'    site_key="{site_key}",\n'
            f'    shield_url="{base_url}",\n'
            f'    domain="{domain}",\n'
            ")\n"
            "```\n"
        )
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, 'w', compression=zipfile.ZIP_DEFLATED) as zf:
            for arc, disk_path in py_files:
                if os.path.isfile(disk_path):
                    zf.write(disk_path, arcname=arc)
            zf.writestr('QUICKSTART.md', quickstart)
        buf.seek(0)
        return Response(
            buf.getvalue(),
            mimetype='application/zip',
            headers={
                'Content-Disposition': 'attachment; filename="mirage-shield-python-sdk.zip"',
                'Cache-Control': 'no-store',
            },
        )

    return jsonify({'error': 'Supported SDK downloads: python, node'}), 404


def _resolve_or_recover_site(db_mgr: DatabaseManager, site_id: str, payload: dict = None):
    """Fetch a site workspace, or auto-recover it across serverless containers & devices."""
    site = db_mgr.get_site(site_id)
    if site:
        return site

    _hydrate_from_cloud(db_mgr)
    site = db_mgr.get_site(site_id)
    if site:
        return site

    payload = payload or {}
    candidate = (
        payload.get('target_url')
        or payload.get('domain')
        or request.args.get('target')
        or request.args.get('domain')
        or ''
    ).strip()
    if candidate:
        try:
            norm_id, _, norm_url = db_mgr.normalize_site_target(candidate)
            if norm_id == site_id:
                owner_name = (payload.get('owner_name') or request.args.get('owner') or 'Customer').strip()
                pref_api = payload.get('api_key') or request.args.get('api_key')
                pref_dash = payload.get('dashboard_key') or request.args.get('key')
                return db_mgr.register_or_get_site(
                    norm_url,
                    owner_name=owner_name,
                    preferred_api_key=pref_api,
                    preferred_dashboard_key=pref_dash,
                )
        except ValueError:
            pass

    demo_target_url = getattr(settings_cfg, 'DEMO_TARGET_URL', '').strip()
    if demo_target_url:
        try:
            demo_id, _, _ = db_mgr.normalize_site_target(demo_target_url)
            if demo_id == site_id:
                return db_mgr.register_or_get_site(demo_target_url, owner_name="NovaPay Cloud Payroll")
        except ValueError:
            pass
    return None


@dashboard_bp.route('/site/<site_id>')
def site_dashboard(site_id):
    """Dedicated Personal Customer Dashboard strictly isolated to one protected website."""
    db_mgr = DatabaseManager()
    site = _resolve_or_recover_site(db_mgr, site_id)

    if not site:
        return Response("Protected site workspace not found.", status=404)

    # If a customer key query parameter is supplied, enforce tenant access check
    provided_key = request.args.get('key', '').strip()
    if provided_key and provided_key != site['dashboard_key']:
        return Response("403 Forbidden — Invalid customer dashboard key.", status=403)

    site_data = db_mgr.get_site_dashboard_data(site_id)
    base_url = request.host_url.rstrip('/')
    share_url = _build_share_url(base_url, site)
    portal_url = f"{base_url}/portal/{site['domain']}"
    return render_template(
        'site_dashboard.html',
        site=site,
        site_data=site_data,
        share_url=share_url,
        portal_url=portal_url,
        shield_base_url=base_url,
        customer_mode=bool(provided_key),
    )



# ─── API ROUTES (for AJAX auto-refresh) ────────────────────────────────


@dashboard_bp.route('/api/unblock/<ip>', methods=['POST'])
def api_unblock(ip):
    """Manually unblock a quarantined IP across OS firewall, Shield, and DB."""
    from engine.quarantine import QuarantineManager
    from mirage_shield.shield_proxy import get_shield_instance
    site_id = request.args.get('site_id') or (request.get_json(silent=True) or {}).get('site_id')
    try:
        QuarantineManager().unblock_ip(ip, unblocked_by='manual', site_id=site_id)
    except Exception:
        db = get_db()
        db.execute("UPDATE quarantine_log SET is_active = 0, unblocked_by = 'manual' WHERE ip_address = ? AND is_active = 1", (ip,))
        db.execute("UPDATE attackers SET is_quarantined = 0 WHERE ip_address = ?", (ip,))
        db.commit()
        db.close()
    try:
        get_shield_instance().analyzer.unblock_ip(ip)
    except Exception:
        pass
    _push_cloud_snapshot()
    return jsonify({'status': 'success', 'message': f'IP {ip} has been unblocked.'})


@dashboard_bp.route('/api/export/csv')
def api_export_csv():
    """Export events as properly escaped CSV (optionally filtered by site_id)."""
    site_id = (request.args.get('site_id') or '').strip()
    db = get_db()
    if site_id and site_id != 'global':
        events = db.execute(
            "SELECT e.*, sa.country FROM events e LEFT JOIN site_attackers sa ON e.site_id = sa.site_id AND e.ip_address = sa.ip_address WHERE e.site_id = ? ORDER BY e.timestamp DESC",
            (site_id,),
        ).fetchall()
    else:
        events = db.execute(
            "SELECT e.*, a.country FROM events e LEFT JOIN attackers a ON e.ip_address = a.ip_address ORDER BY e.timestamp DESC"
        ).fetchall()
    db.close()

    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(['site_id', 'timestamp', 'ip_address', 'port', 'protocol', 'event_type', 'threat_pts', 'mitre_id', 'country'])
    for e in events:
        writer.writerow([
            e['site_id'] if 'site_id' in e.keys() else 'global',
            e['timestamp'],
            e['ip_address'],
            e['port'],
            e['protocol'],
            e['event_type'],
            e['threat_pts'],
            e['mitre_id'],
            e['country'],
        ])

    fname = f"mirage_shield_{site_id or 'all'}_events.csv"
    return Response(output.getvalue(), mimetype='text/csv',
                    headers={'Content-Disposition': f'attachment; filename={fname}'})


# ─── MULTI-TENANT SITE WORKSPACES & BACKEND SDK INGESTION ───────────────

@dashboard_bp.route('/api/sites')
def api_sites_list():
    """List all registered customer websites with live per-site counters."""
    db_mgr = DatabaseManager()
    _hydrate_from_cloud(db_mgr)
    return _no_store_json({'sites': db_mgr.list_sites(), 'cloud_sync_enabled': cloud_sync.is_configured()})


@dashboard_bp.route('/api/state/export')
def api_state_export():
    """Export full persistent state snapshot so browsers survive restarts & cold lambdas."""
    db_mgr = DatabaseManager()
    _hydrate_from_cloud(db_mgr)
    return _no_store_json({'success': True, 'state': db_mgr.export_full_state()})


@dashboard_bp.route('/api/state/restore', methods=['POST'])
def api_state_restore():
    """Idempotently restore persisted telemetry & workspaces across cold starts or restarts."""
    payload = request.get_json(silent=True) or {}
    state = payload.get('state') if isinstance(payload.get('state'), dict) else payload
    if not isinstance(state, dict):
        return _no_store_json({'success': False, 'error': 'Invalid state payload'}, 400)

    db_mgr = DatabaseManager()
    _hydrate_from_cloud(db_mgr)
    summary = db_mgr.restore_full_state(state)
    _push_cloud_snapshot(db_mgr)
    return _no_store_json({
        'success': True,
        'summary': summary,
        'state': db_mgr.export_full_state(),
        'sites': db_mgr.list_sites(),
    })


@dashboard_bp.route('/api/attacks/feed')
def api_attacks_feed():
    """JSON feed for /attacks client hydration & zero-reload refreshes."""
    _hydrate_from_cloud()
    feed = _query_attacks_feed(
        page=request.args.get('page', 1, type=int),
        per_page=10,
        search=request.args.get('search', ''),
        protocol=request.args.get('protocol', ''),
    )
    return _no_store_json(feed)


@dashboard_bp.route('/api/quarantine/feed')
def api_quarantine_feed():
    """JSON feed for /quarantine client hydration & zero-reload refreshes."""
    _hydrate_from_cloud()
    return _no_store_json(_query_quarantine_feed())


@dashboard_bp.route('/api/sites/restore', methods=['POST'])
def api_sites_restore():
    """Restore customer site workspaces synced from browser storage across serverless containers."""
    payload = request.get_json(silent=True) or {}
    items = payload.get('sites') or []
    if not isinstance(items, list):
        return jsonify({'success': False, 'error': 'sites must be a list'}), 400

    db_mgr = DatabaseManager()
    restored = 0
    for item in items[:50]:
        if not isinstance(item, dict):
            continue
        target = (item.get('target_url') or item.get('domain') or '').strip()
        if not target:
            continue
        try:
            site_id, _, _ = db_mgr.normalize_site_target(target)
            if not db_mgr.get_site(site_id):
                db_mgr.register_or_get_site(
                    target,
                    owner_name=(item.get('owner_name') or 'Customer').strip(),
                    preferred_api_key=item.get('api_key'),
                    preferred_dashboard_key=item.get('dashboard_key'),
                )
                restored += 1
        except Exception:
            continue

    if restored > 0:
        _push_cloud_snapshot(db_mgr)

    return _no_store_json({'success': True, 'restored': restored, 'sites': db_mgr.list_sites()})


@dashboard_bp.route('/api/sites/register', methods=['POST'])
def api_sites_register():
    """Register a customer website and issue its API key + private dashboard URL."""
    payload = request.get_json(silent=True) or {}
    target_url = (payload.get('target_url') or payload.get('domain') or '').strip()
    owner_name = (payload.get('owner_name') or 'Customer').strip()
    if not target_url:
        return jsonify({'success': False, 'error': 'target_url or domain is required'}), 400
    try:
        db_mgr = DatabaseManager()
        site = db_mgr.register_or_get_site(target_url, owner_name=owner_name)
        _push_cloud_snapshot(db_mgr)
        base_url = request.host_url.rstrip('/')
        return _no_store_json({
            'success': True,
            'site': site,
            'site_id': site['site_id'],
            'api_key': site['api_key'],
            'dashboard_url': f"/site/{site['site_id']}",
            'share_url': _build_share_url(base_url, site),
            'portal_url': f"/portal/{site['domain']}",
        })
    except ValueError as e:
        return jsonify({'success': False, 'error': str(e)}), 400


@dashboard_bp.route('/api/site/<site_id>/stats')
def api_site_stats(site_id):
    """Isolated JSON stats & live feeds for a single customer website."""
    from mirage_shield.shield_proxy import get_shield_instance
    db_mgr = DatabaseManager()
    site = _resolve_or_recover_site(db_mgr, site_id)
    if not site:
        return jsonify({'error': 'Site not found'}), 404
    data = db_mgr.get_site_dashboard_data(site_id)
    shield = get_shield_instance()
    data['site'] = site
    data['shield_live'] = shield.analyzer.get_recent_analysis(limit=20, site_id=site_id)
    data['shield_creds'] = shield.injector.get_captured_credentials(site_id=site_id)
    return _no_store_json(data)


@dashboard_bp.route('/api/site/<site_id>/test-absorb', methods=['POST'])
def api_site_test_absorb(site_id):
    """Simulate an absorbed attack on a customer site and return the useless fake payload."""
    from mirage_shield.shield_proxy import get_shield_instance
    payload = request.get_json(silent=True) or {}
    db_mgr = DatabaseManager()
    site = _resolve_or_recover_site(db_mgr, site_id, payload=payload)
    if not site:
        return jsonify({'success': False, 'error': 'Site not found'}), 404

    attack_kind = payload.get('kind', 'sqli')
    shield = get_shield_instance()
    ip = get_real_client_ip()

    kind_map = {
        'sqli': ("/api/users?id=1' OR '1'='1--", ['sql_injection'], 'sql_injection', 'T1190', 65, 'GET', 'SyntheticDeceptionEngine._fake_sqli_dump'),
        'api_scrape': ('/api/v1/customers', ['targeted_recon'], 'targeted_recon', 'T1087', 30, 'GET', 'SyntheticDeceptionEngine._fake_api_records'),
        'rce': ('/cmd?exec=whoami', ['command_injection'], 'shell_command', 'T1059', 85, 'GET', 'SyntheticDeceptionEngine._fake_rce_response'),
        'traversal': ('/download?file=../../../../etc/passwd', ['directory_traversal'], 'directory_traversal', 'T1083', 55, 'GET', 'SyntheticDeceptionEngine._fake_traversal_response'),
        'cred_trap': ('/admin/login', ['targeted_recon', 'sql_injection'], 'credential_harvest', 'T1078', 75, 'POST', 'HoneypotInjector.serve_trap'),
    }
    path, atk_types, ev_type, mitre_id, pts, method, defense_method = kind_map.get(attack_kind, kind_map['sqli'])
    _hydrate_from_cloud(db_mgr)

    body_str, content_type, status_code, fake_count = shield.deception.generate_response(
        path=path, attack_types=atk_types, ip=ip, domain=site['domain']
    )

    if attack_kind == 'cred_trap':
        db_mgr.log_credential(
            ip_address=ip,
            protocol='HTTP',
            username="admin' OR '1'='1--",
            password="TrappedLogin!2026",
            success=False,
            site_id=site_id,
        )

    db_mgr.log_event(
        ip_address=ip,
        port=443,
        protocol='SHIELD',
        event_type=ev_type,
        details={
            'absorbed': True,
            'source': 'site_shield_probe',
            'defense_method': defense_method,
            'decision': 'REDIRECT',
            'method': method,
            'site_domain': site['domain'],
            'path': path,
            'attack_types': atk_types,
            'fake_records_served': fake_count,
            'decoy_preview': body_str[:500],
        },
        threat_pts=pts,
        mitre_id=mitre_id,
        site_id=site_id,
    )
    db_mgr.increment_site_deception(site_id, absorbed_delta=1, fake_records_delta=fake_count)
    ScoringEngine().calculate_threat_score(ip, site_id=site_id)

    shield.stats['total_requests'] += 1
    shield.stats['redirected'] += 1
    shield.stats['fake_records_served'] += fake_count

    dash_data = db_mgr.get_site_dashboard_data(site_id)
    dash_data['site'] = db_mgr.get_site(site_id) or site
    _push_cloud_snapshot(db_mgr)

    return _no_store_json({
        'success': True,
        'site_id': site_id,
        'absorbed_path': path,
        'fake_records_served': fake_count,
        'fake_response_preview': body_str,
        'content_type': content_type,
        'dashboard_data': dash_data,
    })


@dashboard_bp.route('/api/site/<site_id>/clear', methods=['POST'])
def api_site_clear(site_id):
    """Purge telemetry strictly for one customer website."""
    payload = request.get_json(silent=True) or {}
    db_mgr = DatabaseManager()
    if not _resolve_or_recover_site(db_mgr, site_id, payload=payload):
        return jsonify({'status': 'error', 'message': 'Site not found'}), 404
    db_mgr.clear_site_telemetry(site_id)
    _push_cloud_snapshot(db_mgr)
    return jsonify({'status': 'success', 'message': f'Cleared telemetry for {site_id}.'})


@dashboard_bp.route('/api/site/<site_id>/delete', methods=['POST'])
def api_site_delete(site_id):
    """Delete a customer site workspace."""
    db_mgr = DatabaseManager()
    _hydrate_from_cloud(db_mgr)
    if not db_mgr.get_site(site_id):
        return jsonify({'status': 'error', 'message': 'Site not found'}), 404
    db_mgr.delete_site(site_id)
    _push_cloud_snapshot(db_mgr)
    return jsonify({'status': 'success', 'message': f'Deleted workspace {site_id}.'})


@dashboard_bp.route('/api/ingest', methods=['POST'])
def api_ingest_backend_attack():
    """
    Ingestion API for customer backend SDKs (Python WSGI/Flask/FastAPI & Node Express).
    Authenticates X-MIRAGE-Site-Key and stores absorbed attack telemetry strictly
    into that customer's private site workspace.
    """
    payload = request.get_json(silent=True) or {}
    site_key = (request.headers.get('X-MIRAGE-Site-Key') or payload.get('site_key') or '').strip()
    if not site_key:
        return jsonify({'success': False, 'error': 'Missing X-MIRAGE-Site-Key'}), 401

    db_mgr = DatabaseManager()
    site = db_mgr.get_site_by_api_key(site_key)
    if not site:
        _hydrate_from_cloud(db_mgr)
        site = db_mgr.get_site_by_api_key(site_key)
    if not site:
        return jsonify({'success': False, 'error': 'Invalid site API key'}), 403

    site_id = site['site_id']
    ip = (payload.get('ip') or get_real_client_ip()).strip()
    path = (payload.get('path') or '/').strip()
    method = (payload.get('method') or 'GET').strip().upper()
    score = int(payload.get('score') or 45)
    decision = (payload.get('decision') or 'REDIRECT').upper()
    attack_types = payload.get('attack_types') or []
    fake_count = int(payload.get('fake_records_served') or 0)
    source = payload.get('source') or 'backend_sdk'
    user_agent = (payload.get('user_agent') or '')[:160]

    if 'command_injection' in attack_types:
        ev_type, mitre_id, base_pts = 'shell_command', 'T1059', 85
    elif 'sql_injection' in attack_types:
        ev_type, mitre_id, base_pts = 'sql_injection', 'T1190', 65
    elif 'directory_traversal' in attack_types:
        ev_type, mitre_id, base_pts = 'directory_traversal', 'T1083', 55
    elif 'xss_probe' in attack_types:
        ev_type, mitre_id, base_pts = 'targeted_recon', 'T1190', 50
    else:
        ev_type, mitre_id, base_pts = 'targeted_recon', 'T1552.001', 30
    pts = max(base_pts, min(100, score))

    defense_method = (
        'SilentBackendWAF -> SyntheticDeceptionEngine.generate_response'
        if source == 'backend_waf_middleware'
        else 'MirageShieldWSGIMiddleware -> SyntheticDeceptionEngine.generate_response'
    )

    db_mgr.log_event(
        ip_address=ip,
        port=443,
        protocol='SHIELD',
        event_type=ev_type,
        details={
            'absorbed': True,
            'source': source,
            'defense_method': defense_method,
            'decision': decision,
            'shield_score': score,
            'path': path,
            'method': method,
            'attack_types': attack_types,
            'user_agent': user_agent,
            'fake_records_served': fake_count,
        },
        threat_pts=pts,
        mitre_id=mitre_id,
        site_id=site_id,
    )
    if payload.get('username') or payload.get('password'):
        db_mgr.log_credential(
            ip_address=ip,
            protocol='HTTP',
            username=payload.get('username', ''),
            password=payload.get('password', ''),
            success=False,
            site_id=site_id,
        )

    db_mgr.increment_site_deception(site_id, absorbed_delta=1, fake_records_delta=fake_count)
    ScoringEngine().calculate_threat_score(ip, site_id=site_id)
    _push_cloud_snapshot(db_mgr)

    return jsonify({'success': True, 'site_id': site_id, 'absorbed': True})


# ─── MIRAGE SHIELD API ROUTES ──────────────────────────────────────────

@dashboard_bp.route('/api/shield/stats')
def api_shield_stats():
    """Combined JSON telemetry for the integrated MIRAGE Shield view."""
    from mirage_shield.shield_proxy import get_shield_instance
    site_id = (request.args.get('site_id') or '').strip() or None
    shield = get_shield_instance()
    db_mgr = DatabaseManager()
    data = _merge_shield_db_stats(shield.get_full_stats(site_id=site_id), db_mgr, site_id=site_id)
    data['recent'] = shield.analyzer.get_recent_analysis(limit=25, site_id=site_id)
    data['credentials'] = shield.injector.get_captured_credentials(site_id=site_id)
    return _no_store_json(data)


@dashboard_bp.route('/api/shield/clone', methods=['POST'])
def api_shield_clone():
    """Clone a new website URL into MIRAGE Shield's honeypot cache & register its dashboard."""
    from mirage_shield.shield_proxy import get_shield_instance
    payload = request.get_json(silent=True) or {}
    target_url = (payload.get('target_url') or '').strip()
    owner_name = (payload.get('owner_name') or 'Customer').strip()
    shield = get_shield_instance()
    pages_limit = 1 if os.getenv('VERCEL') else 2
    res = shield.switch_and_clone(target_url, max_pages=pages_limit, owner_name=owner_name)
    if res.get('success'):
        res['preview_url'] = f"/portal/{shield.cloner.domain}"
        # Ensure site record exists even if shield had auto_init_backend=False
        if not res.get('site_id'):
            try:
                db_mgr = DatabaseManager()
                site = db_mgr.register_or_get_site(res['target_url'], owner_name=owner_name)
                res['site'] = site
                res['site_id'] = site['site_id']
                res['api_key'] = site['api_key']
                res['dashboard_url'] = f"/site/{site['site_id']}"
            except Exception:
                pass
        _push_cloud_snapshot()
    return _no_store_json(res, 200 if res.get('success') else 400)


@dashboard_bp.route('/api/shield/simulate', methods=['POST'])
def api_shield_simulate():
    """Simulate legitimate vs hostile traffic through MIRAGE Shield."""
    from mirage_shield.shield_proxy import get_shield_instance
    payload = request.get_json(silent=True) or {}
    scenario = payload.get('scenario', 'sqli')
    shield = get_shield_instance()
    return jsonify(shield.run_simulation(scenario))


@dashboard_bp.route('/portal/<domain>', defaults={'subpath': ''}, methods=['GET', 'POST', 'PUT', 'DELETE'])
@dashboard_bp.route('/portal/<domain>/<path:subpath>', methods=['GET', 'POST', 'PUT', 'DELETE'])
def shield_clean_portal(domain, subpath=''):
    """Serve cloned target pages and subpages seamlessly while scoping traps to that domain's site_id."""
    from mirage_shield.shield_proxy import get_shield_instance
    shield = get_shield_instance()
    clean_domain = domain.strip().lower()
    ip = get_real_client_ip()
    rel_subpath = ('/' + subpath.lstrip('/')) if subpath else '/'
    target = f"http://{clean_domain}" if clean_domain.startswith(('127.0.0.1', 'localhost')) else f"https://{clean_domain}"

    site_id = 'global'
    db_mgr = DatabaseManager()
    try:
        site = db_mgr.register_or_get_site(target)
        site_id = site['site_id']
    except Exception:
        pass

    # Absorb SQLi / XSS / Traversal / RCE attacks inside cloned portal using useless fake data
    qs = request.query_string.decode('utf-8', errors='ignore')
    body_text = request.get_data(as_text=True) if request.method in ('POST', 'PUT', 'PATCH') else ''
    if qs or any(k in rel_subpath.lower() for k in ('/api', '/graphql', '/cmd', '/shell', '../')):
        decision, score, breakdown = shield.analyzer.analyze(
            ip=ip,
            path=rel_subpath,
            method=request.method,
            user_agent=request.headers.get('User-Agent', ''),
            headers=dict(request.headers),
            query_string=qs,
            body=body_text,
            site_id=site_id,
        )
        if decision in ('REDIRECT', 'BLOCK') and (breakdown.get('attack_types') or rel_subpath.lower().startswith('/api')):
            shield._sync_detection_to_db(
                ip, f"/portal/{clean_domain}{rel_subpath}", request.method,
                score, decision, breakdown, request.headers.get('User-Agent', ''), site_id=site_id
            )
            if decision == 'BLOCK':
                return shield._serve_block_page(ip, score)
            body_str, ct, sc, fake_cnt = shield.deception.generate_response(
                path=rel_subpath, attack_types=breakdown.get('attack_types'), ip=ip, domain=clean_domain
            )
            shield._record_fake_data_metric(site_id, fake_cnt)
            return Response(body_str, status=sc, content_type=ct)

    # Trap sensitive paths or POST form submissions inside the cloned portal
    if shield.injector.is_trap_endpoint(rel_subpath):
        return _handle_live_trap(rel_subpath, site_id=site_id)

    if request.method == 'POST':
        form_data = request.form.to_dict() or request.get_json(silent=True) or {}
        if form_data:
            shield.stats['credentials_captured'] += 1
            content, content_type, status = shield.injector.capture_form_submission(
                ip, f"/portal/{clean_domain}{rel_subpath}", form_data, site_id=site_id
            )
            db_mgr.increment_site_deception(site_id, absorbed_delta=1, fake_records_delta=0)
            return Response(content, status=status, content_type=content_type)

    cloner = shield.get_cloner_for_target(target)

    # Preserve query string when cloning search/tutorial URLs on-demand
    fetch_path = f"{rel_subpath}?{qs}" if qs and rel_subpath != '/' else rel_subpath
    page_file = cloner.get_or_clone_page(fetch_path)
    if not page_file or not os.path.exists(page_file):
        cloner.clone(max_pages=1)
        page_file = cloner.resolve_page_path(rel_subpath)

    if page_file and os.path.exists(page_file):
        with open(page_file, 'r', encoding='utf-8', errors='ignore') as f:
            html = f.read()
        prefixed = cloner.apply_portal_prefix(html, f"/portal/{clean_domain}")
        deceptive = shield.injector.inject_deception_layer(prefixed, ip)
        return Response(deceptive, status=200, content_type='text/html')
    return Response('Clone preview unavailable', status=404)


@dashboard_bp.route('/mirage-shield/api/beacon', methods=['POST'])
def dashboard_beacon_collect():
    """Collect silent behavioral JS telemetry from cloned decoy pages."""
    from mirage_shield.shield_proxy import get_shield_instance
    shield = get_shield_instance()
    data = request.get_json(silent=True)
    if not data:
        try:
            data = json.loads(request.get_data(as_text=True) or '{}')
        except Exception:
            data = {}
    shield.injector.record_beacon(data, fallback_ip=get_real_client_ip())
    return jsonify({'status': 'recorded'})


@dashboard_bp.route('/api/shield/preview')
def api_shield_preview():
    """Safely preview the cloned deception site HTML."""
    from mirage_shield.shield_proxy import get_shield_instance
    shield = get_shield_instance()
    req_target = (request.args.get('target') or '').strip()
    if req_target and req_target.rstrip('/') != shield.target_url.rstrip('/'):
        shield.switch_and_clone(req_target, max_pages=1)
    index_path = shield.cloner.get_index_path()
    if not os.path.exists(index_path):
        shield.cloner.clone(max_pages=1)
    if os.path.exists(index_path):
        with open(index_path, 'r', encoding='utf-8', errors='ignore') as f:
            html = f.read()
        return Response(shield.injector.inject_deception_layer(html, get_real_client_ip()), status=200, content_type='text/html')
    return Response('Clone preview unavailable', status=404)


@dashboard_bp.route('/api/clear-data', methods=['POST'])
def api_clear_data():
    """Purge all telemetry records from database and reset Shield counters."""
    from mirage_shield.shield_proxy import get_shield_instance
    try:
        db = get_db()
        for table in ('events', 'attackers', 'site_attackers', 'credentials', 'quarantine_log', 'honeytoken_triggers'):
            db.execute(f"DELETE FROM {table}")
        db.execute("UPDATE sites SET total_absorbed = 0, fake_records_served = 0, last_attack_at = NULL")
        db.commit()
        db.close()

        shield = get_shield_instance()
        shield.stats = {k: 0 for k in shield.stats}
        shield.analyzer.request_log.clear()
        shield.analyzer.ip_suspicion.clear()
        shield.analyzer.ip_paths.clear()
        shield.analyzer.trapped_ips.clear()
        shield.analyzer.blocked_ips.clear()
        shield.analyzer.analysis_history.clear()
        shield.injector.injected_credentials.clear()
        shield.injector.beacon_logs.clear()
        _push_cloud_snapshot()

        return jsonify({'status': 'success', 'message': 'All old/fake data cleared. Capturing real traffic only.'})
    except Exception as e:
        return jsonify({'status': 'error', 'message': str(e)}), 500


# ─── CUSTOMER PORTAL DECEPTION TRAP HANDLER ─────────────────────────────
# Note: Only invoked inside /portal/<domain>/... for cloned customer sites,
# never mounted on MIRAGE Shield's own platform root.

def _handle_live_trap(trap_path, site_id='global'):
    """Analyze, log, and serve a deception trap inside a customer portal."""
    from mirage_shield.shield_proxy import get_shield_instance
    shield = get_shield_instance()
    ip = get_real_client_ip()
    user_agent = request.headers.get('User-Agent', '')
    query_string = request.query_string.decode('utf-8', errors='ignore')
    body = request.get_data(as_text=True) if request.method == 'POST' else ''

    decision, score, breakdown = shield.analyzer.analyze(
        ip=ip,
        path=trap_path,
        method=request.method,
        user_agent=user_agent,
        headers=dict(request.headers),
        query_string=query_string,
        body=body,
        site_id=site_id,
    )

    shield.stats['total_requests'] += 1
    if decision == 'BLOCK':
        shield.stats['blocked'] += 1
    else:
        shield.stats['redirected'] += 1
    shield.stats['honeytokens_triggered'] += 1

    post_data = None
    if request.method == 'POST':
        post_data = request.form.to_dict() or request.get_json(silent=True) or None
        if post_data:
            shield.stats['credentials_captured'] += 1

    content, content_type, status = shield.injector.serve_trap(
        trap_path, ip, request.method, post_data, site_id=site_id
    )
    if site_id and site_id != 'global':
        shield._record_fake_data_metric(site_id, 1)
        try:
            DatabaseManager().increment_site_deception(site_id, absorbed_delta=1, fake_records_delta=0)
        except Exception:
            pass
    if decision == 'BLOCK':
        shield._sync_detection_to_db(ip, trap_path, request.method, score, decision, breakdown, user_agent, site_id=site_id)
        return shield._serve_block_page(ip, score)
    if content is None:
        return Response('Not Found', status=404)
    return Response(content, status=status, content_type=content_type)



