"""Export findings/events as sequolog Project JSON"""

from __future__ import annotations

import json
import logging
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

log = logging.getLogger(__name__)

_TS_RE = re.compile(
    r"(?P<y>\d{4})-(?P<m>\d{2})-(?P<d>\d{2})T"
    r"(?P<H>\d{2}):(?P<M>\d{2}):(?P<S>\d{2})"
    r"(?:\.(?P<ms>\d+))?"
    r"(?P<tz>[Zz]|[+-]\d{2}:?\d{2}|[+-]\d{4})?"
)


def _calendar_from_suricata_ts(ts: str | None) -> dict[str, Any] | None:
    if not ts or not isinstance(ts, str):
        return None
    m = _TS_RE.search(ts.strip())
    if not m:
        return None
    ms_raw = m.group("ms") or "0"
    ms = int((ms_raw + "000")[:3])
    tz = m.group("tz")
    tz_offset = None
    if tz and tz not in ("Z", "z"):
        compact = tz.replace(":", "")
        try:
            sign = 1 if compact[0] == "+" else -1
            hh = int(compact[1:3])
            mm = int(compact[3:5]) if len(compact) >= 5 else 0
            tz_offset = sign * (hh * 60 + mm)
        except ValueError:
            tz_offset = None
    elif tz in ("Z", "z"):
        tz_offset = 0
    return {
        "year": int(m.group("y")),
        "month": int(m.group("m")),
        "day": int(m.group("d")),
        "hour": int(m.group("H")),
        "minute": int(m.group("M")),
        "second": int(m.group("S")),
        "millisecond": ms,
        "tz_offset_minutes": tz_offset,
    }


def _exact_time(calendar: dict[str, Any] | None, sequence: int | None = None) -> dict[str, Any]:
    t: dict[str, Any] = {"type": "exact"}
    if calendar:
        t["calendar"] = calendar
    if sequence is not None:
        t["sequence"] = sequence
    if not calendar and sequence is None:
        t = {"type": "none", "sequence": 0}
    return t


def _none_time(sequence: int) -> dict[str, Any]:
    return {"type": "none", "sequence": sequence}


def _event_desc_suricata(e: dict) -> str:
    et = e.get("event_type") or "event"
    src = e.get("src_ip") or "?"
    dst = e.get("dest_ip") or "?"
    alert = e.get("alert") or {}
    dns = e.get("dns") or {}
    if et == "alert":
        sig = alert.get("signature") or "alert"
        sev = alert.get("severity")
        return f"Suricata alert src={src} dst={dst} sev={sev}: {sig}"
    if et == "dns":
        name = dns.get("rrname") or "?"
        return f"Suricata dns src={src} query={name}"
    return f"Suricata {et} src={src} dst={dst}"


def _event_desc_finding(f: dict) -> str:
    kind = f.get("kind") or "finding"
    level = f.get("risk_level") or "?"
    score = f.get("risk_score")
    action = f.get("action") or ""
    if kind == "network":
        return (
            f"Finding network ip={f.get('ip')} level={level} "
            f"score={score} action={action} "
            f"alerts={f.get('alerts')} dns={f.get('dns_queries')} "
            f"vt_malicious={f.get('vt_malicious')} "
            f"sources={f.get('correlated_sources')}"
        )
    return (
        f"Finding vulnerability id={f.get('id')} level={level} "
        f"score={score} cvss={f.get('cvss')} action={action} "
        f"title={f.get('title')}"
    )


def build_sequolog_project(
    events: list[dict],
    findings: list[dict],
    *,
    project_id: str = "threat-monitor",
    title: str = "Threat monitor run",
    description: str = "",
) -> dict[str, Any]:
    """Build a sequolog-compatible project dict."""
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    desc = description or (
        f"Exported from final-threat-monitor at {now}. "
        "Timelines: raw Suricata eve events + scored findings."
    )

    sources = [
        {
            "source_id": "suricata",
            "description": "Suricata eve.json NDJSON",
            "reference": "file://logs/eve.json",
        },
        {
            "source_id": "virustotal",
            "description": "VirusTotal IP reputation (correlated)",
            "reference": "https://www.virustotal.com/",
        },
        {
            "source_id": "vulners",
            "description": "Vulners audit/software + audit/host",
            "reference": "https://vulners.com/",
        },
        {
            "source_id": "threat_monitor",
            "description": "Aggregated findings with risk_score / risk_level",
            "reference": "local://analyze",
        },
    ]

    suricata_events: list[dict[str, Any]] = []
    for i, e in enumerate(events or []):
        if not isinstance(e, dict):
            continue
        cal = _calendar_from_suricata_ts(e.get("timestamp"))
        suricata_events.append(
            {
                "event_id": f"suricata-{i + 1:04d}",
                "source_id": "suricata",
                "description": _event_desc_suricata(e),
                "time": _exact_time(cal, sequence=i + 1),
            }
        )

    finding_events: list[dict[str, Any]] = []
    for i, f in enumerate(findings or []):
        if not isinstance(f, dict):
            continue
        kind = f.get("kind") or "finding"
        if kind == "network":
            src_id = "threat_monitor"
            eid = f"finding-net-{f.get('ip') or i}"
        else:
            src_id = "threat_monitor"
            raw_id = str(f.get("id") or i).replace("/", "_")
            eid = f"finding-vuln-{raw_id}"
        # keep ids unique if duplicates
        eid = f"{eid}-{i + 1}"
        finding_events.append(
            {
                "event_id": eid,
                "source_id": src_id,
                "description": _event_desc_finding(f),
                "time": _none_time(sequence=i + 1),
            }
        )

    return {
        "project_id": project_id,
        "title": title,
        "description": desc,
        "timelines": [
            {
                "timeline_id": "suricata",
                "description": "Raw Suricata events from eve.json",
                "events": suricata_events,
            },
            {
                "timeline_id": "findings",
                "description": "Scored findings (network + vulnerability)",
                "events": finding_events,
            },
        ],
        "sources": sources,
    }


def save_sequolog_project(
    events: list[dict],
    findings: list[dict],
    output_dir: Path,
    filename: str = "sequolog_project.json",
) -> Path:
    output_dir.mkdir(parents=True, exist_ok=True)
    path = output_dir / filename
    payload = build_sequolog_project(events, findings)
    with path.open("w", encoding="utf-8") as f:
        json.dump(payload, f, ensure_ascii=False, indent=2)
    log.info("wrote sequolog project %s", path)
    return path
