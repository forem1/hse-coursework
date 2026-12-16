"""AbuseIPDB IP reputation (check endpoint)."""

from __future__ import annotations

import json
import logging
from pathlib import Path

import requests

import config

log = logging.getLogger(__name__)
CHECK_URL = "https://api.abuseipdb.com/api/v2/check"


def _cache_path(ip: str, live: bool) -> Path:
    tag = "live" if live else "demo"
    safe = ip.replace(".", "_")
    return config.CACHE_DIR / f"abuseipdb_{safe}.{tag}.json"


def _read_cache(path: Path) -> dict | None:
    if not path.exists():
        return None
    try:
        with path.open(encoding="utf-8") as f:
            return json.load(f)
    except (OSError, json.JSONDecodeError) as e:
        log.warning("AbuseIPDB cache unreadable %s: %s", path, e)
        return None


def _write_cache(path: Path, data: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=2)


def _parse(ip: str, payload: dict) -> dict:
    data = payload.get("data") or payload
    conf = int(data.get("abuseConfidenceScore") or data.get("abuse_confidence") or 0)
    return {
        "ip": ip,
        "abuse_confidence": conf,
        "total_reports": int(data.get("totalReports") or data.get("total_reports") or 0),
        "is_whitelisted": bool(data.get("isWhitelisted") or False),
        "country": data.get("countryCode") or data.get("country"),
        "isp": data.get("isp"),
        "raw_ok": True,
    }


def _fallback(ip: str, demo_path: Path, live_path: Path, error: str, status: int | None = None) -> dict:
    cached = _read_cache(demo_path) or _read_cache(live_path)
    if cached:
        out = _parse(ip, cached) if "data" in cached or "abuseConfidenceScore" in cached else cached
        out["from_cache"] = True
        out["error"] = error
        if status is not None:
            out["http_status"] = status
        log.warning("AbuseIPDB %s: %s -> using cache", ip, error)
        return out
    return {
        "ip": ip,
        "abuse_confidence": 0,
        "total_reports": 0,
        "is_whitelisted": False,
        "country": None,
        "isp": None,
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
            return _parse(ip, cached)
        return _fallback(ip, demo_path, live_path, "no cache for demo")

    if not config.ABUSEIPDB_API_KEY:
        return {
            "ip": ip,
            "abuse_confidence": 0,
            "total_reports": 0,
            "raw_ok": False,
            "skipped": True,
            "error": "no ABUSEIPDB_API_KEY",
        }

    try:
        r = requests.get(
            CHECK_URL,
            headers={
                "Key": config.ABUSEIPDB_API_KEY,
                "Accept": "application/json",
            },
            params={"ipAddress": ip, "maxAgeInDays": 90, "verbose": ""},
            timeout=30,
        )
        if r.status_code == 429:
            return _fallback(ip, demo_path, live_path, "rate limit 429", 429)
        if r.status_code >= 400:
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
    if not demo and not config.ABUSEIPDB_API_KEY:
        log.warning("AbuseIPDB skip - no ABUSEIPDB_API_KEY")
        print("[AbuseIPDB] skip - no ABUSEIPDB_API_KEY")
        return []
    if not ips:
        log.info("AbuseIPDB skip - no IPs")
        print("[AbuseIPDB] skip - no IPs")
        return []
    return [check_ip(ip, demo=demo) for ip in ips]
