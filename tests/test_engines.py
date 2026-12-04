import os
import subprocess
import sys
from datetime import datetime, timedelta
from unittest.mock import MagicMock, patch

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from config import settings
import database.db_manager as db_m
import database.db_setup as db_s
from database.db_setup import init_db
from database.db_manager import DatabaseManager
from engine.alert_manager import AlertManager
from engine.geo_enricher import GeoEnricher
from engine.mitre_tagger import MitreTagger
from engine.quarantine import QuarantineManager
from engine.scoring_engine import ScoringEngine
from mirage_shield.synthetic_deception import SyntheticDeceptionEngine


@pytest.fixture
def isolated_env(tmp_path):
    db_path = str(tmp_path / "test_engines.db")
    orig_settings_db = settings.DATABASE_PATH
    orig_db_m = db_m.DATABASE_PATH
    orig_db_s = db_s.DATABASE_PATH

    settings.DATABASE_PATH = db_path
    db_m.DATABASE_PATH = db_path
    db_s.DATABASE_PATH = db_path

    ScoringEngine._instance = None
    QuarantineManager._instance = None
    GeoEnricher._instance = None

    init_db()
    db = DatabaseManager()
    yield db, tmp_path

    ScoringEngine._instance = None
    QuarantineManager._instance = None
    GeoEnricher._instance = None
    settings.DATABASE_PATH = orig_settings_db
    db_m.DATABASE_PATH = orig_db_m
    db_s.DATABASE_PATH = orig_db_s


def test_quarantine_cidr_whitelist_and_graceful_fallback(isolated_env):
    db, _ = isolated_env
    qm = QuarantineManager()

    # Private / loopback CIDRs from config/whitelist.json must never be blocked
    assert qm.is_whitelisted("127.0.0.1") is True
    assert qm.is_whitelisted("localhost") is True
    assert qm.is_whitelisted("192.168.10.42") is True
    assert qm.is_whitelisted("10.20.30.40") is True
    assert qm.is_whitelisted("172.16.5.9") is True
    assert qm.is_whitelisted("203.0.113.50") is False

    assert qm.block_ip("192.168.10.42", reason="test") is False

    # Even if netsh/iptables raises CalledProcessError (non-admin), DB quarantine persists
    with patch("engine.quarantine.subprocess.run", side_effect=subprocess.CalledProcessError(1, "netsh")):
        ok = qm.block_ip("203.0.113.50", reason="SQLi breach", threat_score=85, site_id="site-a")
    assert ok is True
    active = [r for r in db.get_quarantine_log() if r["ip_address"] == "203.0.113.50" and r["is_active"] == 1]
    assert len(active) == 1

    with patch("engine.quarantine.subprocess.run", return_value=MagicMock()):
        qm.unblock_ip("203.0.113.50", unblocked_by="manual", site_id="site-a")
    after = [r for r in db.get_quarantine_log() if r["ip_address"] == "203.0.113.50" and r["is_active"] == 1]
    assert len(after) == 0


def test_quarantine_auto_expiry_handles_sql_and_iso_timestamps(isolated_env):
    db, _ = isolated_env
    qm = QuarantineManager()
    past_iso = (datetime.now() - timedelta(minutes=10)).isoformat()
    past_sql = (datetime.now() - timedelta(minutes=5)).strftime("%Y-%m-%d %H:%M:%S")

    db.quarantine_ip("198.51.100.11", "expired iso", 70, past_iso)
    db.quarantine_ip("198.51.100.12", "expired sql", 80, past_sql)

    with patch("engine.quarantine.subprocess.run", return_value=MagicMock()):
        qm.check_expired()

    active_ips = {r["ip_address"] for r in db.get_quarantine_log() if r["is_active"] == 1}
    assert "198.51.100.11" not in active_ips
    assert "198.51.100.12" not in active_ips


def test_alert_manager_dispatch_and_missing_config():
    am_empty = AlertManager(bot_token="", chat_id="")
    assert am_empty.send_telegram_alert("203.0.113.9", "CRITICAL", 90, "Test") is False

    am = AlertManager(bot_token="123456:TEST_TOKEN", chat_id="999999")
    mock_resp = MagicMock()
    mock_resp.raise_for_status = MagicMock()

    with patch("engine.alert_manager.requests.post", return_value=mock_resp) as mock_post:
        ok = am.send_telegram_alert("203.0.113.9", "CRITICAL", 95, "SQLi blocked")
    assert ok is True
    assert mock_post.call_count == 1
    _, kwargs = mock_post.call_args
    assert kwargs["json"]["chat_id"] == "999999"
    assert "95/100" in kwargs["json"]["text"]

    with patch("engine.alert_manager.requests.post", side_effect=RuntimeError("network down")):
        assert am.send_telegram_alert("203.0.113.9", "ACTIVE_THREAT", 60, "Probe") is False


def test_geo_enricher_private_bypass_and_caching(isolated_env):
    _, tmp_path = isolated_env
    geo = GeoEnricher()
    geo.cache_file = str(tmp_path / "geo_cache.json")
    geo.cache = {}

    local = geo.lookup("127.0.0.1")
    assert local["country"] == "Local"
    assert geo.lookup("10.0.0.5")["isp"] == "Local Network"

    fake_api = MagicMock()
    fake_api.status_code = 200
    fake_api.json.return_value = {
        "status": "success",
        "country": "Germany",
        "city": "Frankfurt",
        "isp": "Hetzner Online",
        "lat": 50.11,
        "lon": 8.68,
        "as": "AS24940",
    }

    with patch("engine.geo_enricher.requests.get", return_value=fake_api) as mock_get:
        first = geo.lookup("88.198.10.10")
        second = geo.lookup("88.198.10.10")

    assert first["country"] == "Germany"
    assert second["city"] == "Frankfurt"
    assert mock_get.call_count == 1
    assert os.path.exists(geo.cache_file)


def test_mitre_tagger_resolves_shield_and_core_techniques(tmp_path, monkeypatch):
    # Ensure MitreTagger works even if CWD is NOT the repo root
    monkeypatch.chdir(tmp_path)
    tagger = MitreTagger()

    assert tagger.get_technique("sql_injection")["id"] == "T1190"
    assert tagger.get_technique("directory_traversal")["id"] == "T1083"
    assert tagger.get_technique("command_injection")["id"] == "T1059"
    assert tagger.get_technique("credential_harvest")["id"] == "T1078"
    assert tagger.get_technique("brute_force")["id"] == "T1110"
    assert tagger.get_technique("unknown_behavior") is None


def test_synthetic_deception_engine_all_vectors():
    eng = SyntheticDeceptionEngine()

    sqli_body, sqli_ct, sqli_code, sqli_cnt = eng.generate_response("/api/users", ["sql_injection"], "1.2.3.4", "acme.io")
    assert sqli_code == 200 and sqli_ct == "application/json" and sqli_cnt >= 3
    assert "$2b$12$DECOY" in sqli_body

    api_body, api_ct, _, api_cnt = eng.generate_response("/api/v1/customers", ["targeted_recon"], "1.2.3.4", "acme.io")
    assert api_ct == "application/json" and api_cnt >= 5
    assert "sk_decoy_invalid_" in api_body

    trav_lin, trav_ct, _, _ = eng.generate_response("/download?file=../../etc/passwd", ["directory_traversal"])
    assert trav_ct == "text/plain" and "root:x:0:0" in trav_lin

    trav_win, _, _, _ = eng.generate_response("/download?file=../../win.ini", ["directory_traversal"])
    assert "MIRAGE_DECOY_HOST" in trav_win

    rce_body, _, _, _ = eng.generate_response("/cmd", ["command_injection"], domain="acme.io")
    assert "uid=1001(deploy)" in rce_body

    env_body, _, _, _ = eng.generate_response("/.env", ["targeted_recon"], domain="acme.io")
    assert "AKIADECOYSANDBOX" in env_body

    gen_body, gen_ct, _, gen_cnt = eng.generate_response("/random-probe", [], domain="acme.io")
    assert gen_ct == "application/json" and gen_cnt == 1 and "degraded_cache" in gen_body


def test_dashboard_audit_routes_csv_attacker_and_settings(isolated_env):
    db, _ = isolated_env
    from dashboard.app import create_app

    app = create_app()
    client = app.test_client()

    reg = client.post("/api/sites/register", json={"target_url": "https://audit-target.io"}).get_json()
    sid = reg["site_id"]
    client.post(f"/api/site/{sid}/test-absorb", json={"kind": "sqli"}, headers={"X-MIRAGE-Client-IP": "198.51.100.81"})

    # /attacks pagination & search
    atk_page = client.get("/attacks?protocol=SHIELD&search=198.51.100.81")
    assert atk_page.status_code == 200 and b"198.51.100.81" in atk_page.data

    # /attacker/<ip> timeline replay
    prof = client.get("/attacker/198.51.100.81")
    assert prof.status_code == 200 and b"renderTimeline" in prof.data

    # CSV export scoped to site_id
    csv_res = client.get(f"/api/export/csv?site_id={sid}")
    assert csv_res.status_code == 200
    assert "text/csv" in (csv_res.headers.get("Content-Type") or "")
    assert b"198.51.100.81" in csv_res.data

    # /settings GET
    settings_page = client.get("/settings")
    assert settings_page.status_code == 200 and b"Quarantine Score Threshold" in settings_page.data

    # Manual unblock clears active quarantine
    ub = client.post(f"/api/unblock/198.51.100.81?site_id={sid}")
    assert ub.status_code == 200 and ub.get_json()["status"] == "success"


def test_geo_enricher_non_global_bypass_and_nonblocking_rate_limit(isolated_env, monkeypatch):
    import time as _t
    _, tmp_path = isolated_env
    geo = GeoEnricher()
    geo.cache_file = str(tmp_path / "geo_cache_fast.json")
    geo.cache = {}

    with patch("engine.geo_enricher.requests.get") as mock_get:
        res_doc1 = geo.lookup("198.51.100.71")
        res_doc2 = geo.lookup("203.0.113.50")
    assert res_doc1["country"] == "Local"
    assert res_doc2["country"] == "Local"
    assert mock_get.call_count == 0

    # When rate-limited, lookup returns None immediately without sleeping or hitting HTTP
    geo.last_req = _t.time()
    with patch("engine.geo_enricher.requests.get") as mock_get:
        res_rl = geo.lookup("8.8.8.8")
    assert res_rl is None
    assert mock_get.call_count == 0


def test_cloud_sync_kv_rest_roundtrip(monkeypatch):
    import json
    from database import cloud_sync

    for env_key in ("KV_REST_API_URL", "KV_REST_API_TOKEN", "UPSTASH_REDIS_REST_URL",
                    "UPSTASH_REDIS_REST_TOKEN", "MIRAGE_CLOUD_SYNC_URL", "MIRAGE_CLOUD_SYNC_TOKEN"):
        monkeypatch.delenv(env_key, raising=False)

    assert cloud_sync.is_configured() is False
    assert cloud_sync.pull_state() is None
    assert cloud_sync.push_state({"sites": []}) is False

    monkeypatch.setenv("KV_REST_API_URL", "https://example-kv.upstash.io")
    monkeypatch.setenv("KV_REST_API_TOKEN", "secret-token")
    assert cloud_sync.is_configured() is True

    stored = {}

    class FakeResp:
        def __init__(self, body_dict):
            self._data = json.dumps(body_dict).encode("utf-8")

        def read(self):
            return self._data

        def close(self):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

    def fake_urlopen(req, timeout=0):
        raw = req.data.decode("utf-8") if req.data else None
        if req.get_method() == "POST" and raw:
            cmd = json.loads(raw)
            assert cmd[0] == "SET" and cmd[1] == cloud_sync._STATE_KEY
            stored["val"] = cmd[2]
            return FakeResp({"result": "OK"})
        return FakeResp({"result": stored.get("val")})

    with patch("urllib.request.urlopen", side_effect=fake_urlopen):
        assert cloud_sync.push_state({"sites": [{"site_id": "demo"}]}) is True
        pulled = cloud_sync.pull_state()
    assert isinstance(pulled, dict) and pulled["sites"][0]["site_id"] == "demo"
