import json
import re
from pathlib import Path

import requests

import config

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


def search_vulns(query: str | None = None, demo: bool = False) -> list[dict]:
    _ = query or config.VULNERS_QUERY

    if demo:
        return _from_caches()

    if not config.VULNERS_API_KEY:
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
        if r_soft.status_code == 200:
            payload = r_soft.json()
            _write_cache(CACHE_SOFT_LIVE, payload)
            if not CACHE_SOFT_DEMO.exists():
                _write_cache(CACHE_SOFT_DEMO, payload)
            got = _extract(payload, config.CVSS_THRESHOLD, "audit/software")
            print(f"[vulners] audit/software ok, high CVSS: {len(got)}")
            parts.extend(got)
        else:
            print(f"[vulners] audit/software http {r_soft.status_code}")

        r_host = _post(HOST_URL, _host_body(), headers)
        if r_host.status_code == 200:
            payload = r_host.json()
            _write_cache(CACHE_HOST_LIVE, payload)
            if not CACHE_HOST_DEMO.exists():
                _write_cache(CACHE_HOST_DEMO, payload)
            got = _extract(payload, config.CVSS_THRESHOLD, "audit/host")
            print(f"[vulners] audit/host ok, high CVSS: {len(got)}")
            parts.extend(got)
        else:
            print(f"[vulners] audit/host http {r_host.status_code}")
    except requests.RequestException as e:
        print(f"[vulners] request failed ({e})")

    merged = _merge(parts)
    if not merged:
        print("[vulners] empty live result, using cache")
        return _from_caches()
    print(f"[vulners] merged unique CVE: {len(merged)}")
    return merged
