import json
import logging
from pathlib import Path

import pandas as pd

import config
from report.sequolog_export import save_sequolog_project

log = logging.getLogger(__name__)


def save_reports(
    findings: list[dict],
    llm_text: str,
    output_dir: Path,
    fmt: str | None = None,
    events: list[dict] | None = None,
) -> list[Path]:
    output_dir.mkdir(parents=True, exist_ok=True)
    fmt = (fmt or getattr(config, "REPORT_FORMAT", "both") or "both").lower()
    paths: list[Path] = []

    rows = []
    for f in findings:
        rows.append(
            {
                "kind": f.get("kind"),
                "ip": f.get("ip"),
                "id": f.get("id"),
                "title": f.get("title"),
                "cvss": f.get("cvss"),
                "alerts": f.get("alerts"),
                "dns_queries": f.get("dns_queries"),
                "vt_malicious": f.get("vt_malicious"),
                "abuse_confidence": f.get("abuse_confidence"),
                "risk_score": f.get("risk_score"),
                "risk_level": f.get("risk_level"),
                "severity": f.get("severity"),
                "correlated_sources": ",".join(f.get("correlated_sources") or []),
                "action": f.get("action"),
            }
        )
    df = pd.DataFrame(rows)

    if fmt in ("csv", "both"):
        csv_path = output_dir / "report.csv"
        df.to_csv(csv_path, index=False)
        paths.append(csv_path)
        log.info("wrote %s", csv_path)

    if fmt in ("json", "both"):
        json_path = output_dir / "report.json"
        payload = {
            "lang": config.REPORT_LANG,
            "findings": findings,
            "llm_triage": llm_text,
            "finding_count": len(findings),
            "risk_formula": {
                "network": (
                    "min(100, alerts*10 + dns*2 + vt_malicious*8 + vt_suspicious*3 "
                    "+ min(40, abuse_confidence*0.4))"
                ),
                "vulnerability": "min(100, cvss*8 + (10 if seen_in_2+_audits else 0))",
                "levels": {
                    "critical": "score >= 70",
                    "high": "score >= 40",
                    "medium": "score >= 15",
                    "low": "score < 15",
                },
            },
            "router_blacklist": {
                "files": ["blacklist.txt", "blacklist.json"],
                "note": (
                    "Routers may periodically download these files and apply "
                    "firewall deny / address-list rules (see blacklist.json description)."
                ),
            },
        }
        with json_path.open("w", encoding="utf-8") as f:
            json.dump(payload, f, ensure_ascii=False, indent=2)
        paths.append(json_path)
        log.info("wrote %s", json_path)

    # bonus: sequolog Project JSON (https://github.com/forem1/sequolog)
    try:
        seq_path = save_sequolog_project(events or [], findings, output_dir)
        paths.append(seq_path)
    except Exception as e:
        log.exception("sequolog export failed, continue: %s", e)

    return paths
