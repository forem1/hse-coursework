import json
import logging
import re
from pathlib import Path

import requests

import config

log = logging.getLogger(__name__)

CVE_RE = re.compile(r"^CVE-(\d{4})-\d+$", re.I)

# docs: https://docs.vulners.com/docs/api/audit/
HOST_URL = "https://vulners.com/api/v4/audit/host"
SOFTWARE_URL = "https://vulners.com/api/v4/audit/software"

CACHE_HOST_DEMO = config.CACHE_DIR / "vulners_audit_host.demo.json"
CACHE_HOST_LIVE = config.CACHE_DIR / "vulners_audit_host.live.json"
CACHE_SOFT_DEMO = config.CACHE_DIR / "vulners_audit_software.demo.json"
CACHE_SOFT_LIVE = config.CACHE_DIR / "vulners_audit_software.live.json"

FIELDS = ["title", "type", "published", "metrics", "cvelist", "ai_score"]


def _read_cache(path: Path):
    if not path.exists():
        return None
    with path.open(encoding="utf-8") as f:
        return json.load(f)


def _write_cache(path: Path, data) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=2)


def _blocks(payload) -> list:
    if isinstance(payload, list):
        return payload
    if isinstance(payload, dict) and isinstance(payload.get("result"), list):
        return payload["result"]
    return []


def _score(vuln: dict) -> float:
    metrics = vuln.get("metrics") or {}
    cvss = metrics.get("cvss") or metrics.get("cvss3") or {}
    if isinstance(cvss, dict) and cvss.get("score") is not None:
        try:
            return float(cvss["score"])
        except (TypeError, ValueError):
            pass
    ai = vuln.get("ai_score")
    if isinstance(ai, dict) and ai.get("value") is not None:
        try:
            return float(ai["value"])
        except (TypeError, ValueError):
            pass
    return 0.0


def _extract(payload, threshold: float, source: str) -> list[dict]:
    out = []
    seen = set()
    for block in _blocks(payload):
        for v in block.get("vulnerabilities") or []:
            vid = v.get("id") or ""
            cves = v.get("cvelist") or []
            ids = []
            if isinstance(cves, list) and cves:
                ids.extend(str(x) for x in cves)
            if str(vid).startswith("CVE-"):
                ids.append(str(vid))
            if not ids and vid:
                ids.append(str(vid))
            score = _score(v)
            if score < threshold:
                continue
            title = v.get("title") or vid
            for cid in ids:
                m = CVE_RE.match(str(cid))
                if not m:
                    continue
                year = int(m.group(1))
                if year < 2015 or year > 2025:
                    continue
                key = (cid, source)
                if key in seen:
                    continue
                seen.add(key)
                out.append(
                    {
                        "id": cid,
                        "title": title,
                        "cvss": score,
                        "type": v.get("type"),
                        "published": v.get("published"),
                        "source": source,
                    }
                )
    out.sort(key=lambda x: x["cvss"], reverse=True)
    return out


def _merge(items: list[dict]) -> list[dict]:
    best = {}
    for row in items:
        cid = row["id"]
        prev = best.get(cid)
        if prev is None or float(row["cvss"]) > float(prev["cvss"]):
            best[cid] = row
        elif prev is not None:
            src = prev.get("source", "")
            extra = row.get("source", "")
            if extra and extra not in src:
                prev["source"] = f"{src}+{extra}"
    out = list(best.values())
    out.sort(key=lambda x: x["cvss"], reverse=True)
    return out


def _software_body() -> dict:
    return {
        "software": [
            {
                "part": "a",
                "vendor": "openssl",
                "product": "openssl",
                "version": "1.1.1f",
            },
            {
                "part": "a",
                "vendor": "apache",
                "product": "http_server",
                "version": "2.4.49",
            },
        ],
        "fields": FIELDS,
    }


def _host_body() -> dict:
    body = _software_body()
    body["operating_system"] = {
        "part": "o",
        "vendor": "canonical",
        "product": "ubuntu_linux",
        "version": "22.04",
    }
    return body


def _post(url: str, body: dict, headers: dict):
    return requests.post(url, headers=headers, json=body, timeout=60)


def _from_caches() -> list[dict]:
    host = _read_cache(CACHE_HOST_DEMO) or _read_cache(CACHE_HOST_LIVE)
    soft = _read_cache(CACHE_SOFT_DEMO) or _read_cache(CACHE_SOFT_LIVE)
    parts = []
    if host:
        parts.extend(_extract(host, config.CVSS_THRESHOLD, "audit/host"))
    if soft:
        parts.extend(_extract(soft, config.CVSS_THRESHOLD, "audit/software"))
    # старый одиночный кэш
    if not parts:
        legacy = _read_cache(config.CACHE_DIR / "vulners_audit_host.demo.json")
        if legacy:
            parts.extend(_extract(legacy, config.CVSS_THRESHOLD, "audit/host"))
    return _merge(parts)


def _handle_audit(name: str, resp: requests.Response, live_path: Path, demo_path: Path) -> list[dict]:
    if resp.status_code == 429:
        log.warning("vulners %s rate limit 429", name)
        print(f"[vulners] {name} rate limit 429")
        return []
    if resp.status_code != 200:
        log.warning("vulners %s http %s", name, resp.status_code)
        print(f"[vulners] {name} http {resp.status_code}")
        return []
    payload = resp.json()
    _write_cache(live_path, payload)
    if not demo_path.exists():
        _write_cache(demo_path, payload)
    got = _extract(payload, config.CVSS_THRESHOLD, name)
    log.info("vulners %s ok, high CVSS: %s", name, len(got))
    print(f"[vulners] {name} ok, high CVSS: {len(got)}")
    return got


def search_vulns(query: str | None = None, demo: bool = False) -> list[dict]:
    _ = query or config.VULNERS_QUERY

    if demo:
        return _from_caches()

    if not config.VULNERS_API_KEY:
        log.warning("vulners skip - no VULNERS_API_KEY")
        print("[vulners] skip - no VULNERS_API_KEY")
        return []

    headers = {
        "Content-Type": "application/json",
        "Accept": "application/json",
        "X-Api-Key": config.VULNERS_API_KEY,
    }

    # two Audit endpoints: software list + host context, then merge CVEs
    parts: list[dict] = []
    try:
        r_soft = _post(SOFTWARE_URL, _software_body(), headers)
        parts.extend(
            _handle_audit("audit/software", r_soft, CACHE_SOFT_LIVE, CACHE_SOFT_DEMO)
        )
        r_host = _post(HOST_URL, _host_body(), headers)
        parts.extend(
            _handle_audit("audit/host", r_host, CACHE_HOST_LIVE, CACHE_HOST_DEMO)
        )
    except requests.Timeout as e:
        log.error("vulners timeout: %s", e)
        print(f"[vulners] timeout ({e})")
    except requests.RequestException as e:
        log.error("vulners request failed: %s", e)
        print(f"[vulners] request failed ({e})")

    merged = _merge(parts)
    if not merged:
        log.warning("vulners empty live result, using cache")
        print("[vulners] empty live result, using cache")
        return _from_caches()
    log.info("vulners merged unique CVE: %s", len(merged))
    print(f"[vulners] merged unique CVE: {len(merged)}")
    return merged
