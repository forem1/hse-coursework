"""Export router-oriented IP blacklist (plain text + JSON)."""

from __future__ import annotations

import json
import logging
from datetime import datetime, timezone
from pathlib import Path

log = logging.getLogger(__name__)


def _block_entries(findings: list[dict]) -> list[dict]:
    """IPs that should land on a router blocklist (network + block/critical/high)."""
    out: list[dict] = []
    seen: set[str] = set()
    for f in findings or []:
        if f.get("kind") != "network":
            continue
        ip = str(f.get("ip") or "").strip()
        if not ip or ip in seen:
            continue
        level = str(f.get("risk_level") or "").lower()
        action = str(f.get("action") or "")
        if action != "block_ip" and level not in ("critical", "high"):
            continue
        seen.add(ip)
        out.append(
            {
                "ip": ip,
                "risk_score": f.get("risk_score"),
                "risk_level": level,
                "action": "block",
                "ttl_sec": 86400,
                "sources": list(f.get("correlated_sources") or []),
                "vt_malicious": f.get("vt_malicious"),
                "abuse_confidence": f.get("abuse_confidence"),
            }
        )
    return out


def save_blacklist(findings: list[dict], output_dir: Path) -> list[Path]:
    """
    Write:
      - blacklist.txt  — one IP per line (easy for MikroTik /tool fetch + parse)
      - blacklist.json — same list with score/reason/ttl for smarter consumers

    Intended use (not implemented here): router periodically downloads these
    files and applies firewall address-list / drop rules.
    """
    output_dir.mkdir(parents=True, exist_ok=True)
    entries = _block_entries(findings)
    paths: list[Path] = []

    txt = output_dir / "blacklist.txt"
    txt.write_text(
        "\n".join(e["ip"] for e in entries) + ("\n" if entries else ""),
        encoding="utf-8",
    )
    paths.append(txt)

    payload = {
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "format": "threat-monitor-blacklist-v1",
        "description": (
            "IP blocklist for routers. Fetch blacklist.txt (one IP per line) or "
            "blacklist.json and add entries to a firewall deny/address-list. "
            "Suggested TTL is ttl_sec per entry (default 86400). "
            "Example MikroTik idea: /tool fetch url=... dst-path=blacklist.txt "
            "then import lines into address-list with timeout."
        ),
        "count": len(entries),
        "entries": entries,
    }
    js = output_dir / "blacklist.json"
    js.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    paths.append(js)

    log.info("wrote blacklist entries=%s -> %s, %s", len(entries), txt, js)
    return paths
