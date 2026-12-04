"""
Optional zero-dependency Cloud KV state sync for multi-device / serverless persistence.
Automatically activates if Vercel KV / Upstash Redis REST env vars are configured;
otherwise operates as a fast no-op so local SQLite WAL & browser sync remain self-contained.
"""

import json
import os
import threading
import urllib.request

_STATE_KEY = os.getenv("MIRAGE_CLOUD_SYNC_KEY", "mirage_shield:shared_state:v1")


def _get_kv_config() -> tuple:
    url = (
        os.getenv("KV_REST_API_URL")
        or os.getenv("UPSTASH_REDIS_REST_URL")
        or os.getenv("MIRAGE_CLOUD_SYNC_URL")
        or ""
    ).strip().rstrip("/")
    token = (
        os.getenv("KV_REST_API_TOKEN")
        or os.getenv("UPSTASH_REDIS_REST_TOKEN")
        or os.getenv("MIRAGE_CLOUD_SYNC_TOKEN")
        or ""
    ).strip()
    return url, token


def is_configured() -> bool:
    url, token = _get_kv_config()
    return bool(url and token)


def pull_state() -> dict | None:
    """Fetch the latest shared state snapshot from Upstash / Vercel KV REST API."""
    url, token = _get_kv_config()
    if not url or not token:
        return None
    try:
        req = urllib.request.Request(
            f"{url}/get/{_STATE_KEY}",
            headers={"Authorization": f"Bearer {token}"},
            method="GET",
        )
        with urllib.request.urlopen(req, timeout=2.0) as resp:
            data = json.loads(resp.read().decode("utf-8"))
        raw = data.get("result")
        if not raw:
            return None
        parsed = json.loads(raw) if isinstance(raw, str) else raw
        return parsed if isinstance(parsed, dict) else None
    except Exception:
        return None


def push_state(state: dict, async_mode: bool = False) -> bool:
    """Persist the shared state snapshot to Upstash / Vercel KV REST API."""
    url, token = _get_kv_config()
    if not url or not token or not isinstance(state, dict):
        return False

    def _send() -> bool:
        try:
            body = json.dumps(["SET", _STATE_KEY, json.dumps(state)]).encode("utf-8")
            req = urllib.request.Request(
                url,
                data=body,
                headers={
                    "Authorization": f"Bearer {token}",
                    "Content-Type": "application/json",
                },
                method="POST",
            )
            urllib.request.urlopen(req, timeout=2.0).close()
            return True
        except Exception:
            return False

    if async_mode and not os.getenv("VERCEL"):
        threading.Thread(target=_send, daemon=True).start()
        return True
    return _send()
