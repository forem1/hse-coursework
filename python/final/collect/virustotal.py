import json
import logging
from pathlib import Path

import requests

import config

log = logging.getLogger(__name__)
VT_URL = "https://www.virustotal.com/api/v3/ip_addresses/{ip}"


def _cache_path(ip: str, live: bool) -> Path:
    tag = "live" if live else "demo"
    safe = ip.replace(".", "_")
    return config.CACHE_DIR / f"vt_{safe}.{tag}.json"


def _read_cache(path: Path) -> dict | None:
    if not path.exists():
        return None
    try:
        with path.open(encoding="utf-8") as f:
            return json.load(f)
    except (OSError, json.JSONDecodeError) as e:
        log.warning("VT cache unreadable %s: %s", path, e)
        return None


def _write_cache(path: Path, data: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=2)


def _parse(ip: str, payload: dict) -> dict:
    data = payload.get("data") or {}
    attrs = data.get("attributes") or {}
    stats = attrs.get("last_analysis_stats") or {}
    malicious = int(stats.get("malicious") or 0)
    suspicious = int(stats.get("suspicious") or 0)
    return {
        "ip": ip,
        "malicious": malicious,
        "suspicious": suspicious,
        "reputation": attrs.get("reputation"),
        "as_owner": attrs.get("as_owner"),
        "raw_ok": True,
    }


def _fallback(ip: str, demo_path: Path, live_path: Path, error: str, status: int | None = None) -> dict:
    cached = _read_cache(demo_path) or _read_cache(live_path)
    if cached:
        out = _parse(ip, cached) if "data" in cached else cached
        out["from_cache"] = True
        out["error"] = error
        if status is not None:
            out["http_status"] = status
        log.warning("VT %s: %s -> using cache", ip, error)
        return out
    return {
        "ip": ip,
        "malicious": 0,
        "suspicious": 0,
        "reputation": None,
        "as_owner": None,
        "raw_ok": False,
        "error": error,
        "http_status": status,
    }


def check_ip(ip: str, demo: bool = False) -> dict:
    demo_path = _cache_path(ip, live=False)
    live_path = _cache_path(ip, live=True)

    if demo:
        cached = _read_cache(demo_path) or _read_cache(live_path)
        if cached:
            return _parse(ip, cached) if "data" in cached else cached
        return {
            "ip": ip,
            "malicious": 0,
            "suspicious": 0,
            "reputation": None,
            "as_owner": None,
            "raw_ok": False,
            "error": "no cache for demo",
        }

    if not config.VT_API_KEY:
        return {
            "ip": ip,
            "malicious": 0,
            "suspicious": 0,
            "reputation": None,
            "as_owner": None,
            "raw_ok": False,
            "skipped": True,
            "error": "no VT_API_KEY",
        }

    try:
        r = requests.get(
            VT_URL.format(ip=ip),
            headers={"x-apikey": config.VT_API_KEY},
            timeout=30,
        )
        if r.status_code == 429:
            return _fallback(ip, demo_path, live_path, "rate limit 429", 429)
        if r.status_code != 200:
            return _fallback(ip, demo_path, live_path, f"http {r.status_code}", r.status_code)
        payload = r.json()
        _write_cache(live_path, payload)
        if not demo_path.exists():
            _write_cache(demo_path, payload)
        return _parse(ip, payload)
    except requests.Timeout as e:
        return _fallback(ip, demo_path, live_path, f"timeout: {e}")
    except requests.RequestException as e:
        return _fallback(ip, demo_path, live_path, str(e))


def check_ips(ips: list[str], demo: bool = False) -> list[dict]:
    if not demo and not config.VT_API_KEY:
        log.warning("VT skip - no VT_API_KEY")
        print("[VT] skip - no VT_API_KEY")
        return []
    if not ips:
        log.info("VT skip - no IPs")
        print("[VT] skip - no IPs")
        return []
    return [check_ip(ip, demo=demo) for ip in ips]
