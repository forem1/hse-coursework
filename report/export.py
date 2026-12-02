import json
from pathlib import Path

import pandas as pd

import config


def save_reports(
    findings: list[dict],
    llm_text: str,
    output_dir: Path,
) -> tuple[Path, Path]:
    output_dir.mkdir(parents=True, exist_ok=True)
    csv_path = output_dir / "report.csv"
    json_path = output_dir / "report.json"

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
                "severity": f.get("severity"),
                "action": f.get("action"),
            }
        )
    pd.DataFrame(rows).to_csv(csv_path, index=False)

    payload = {
        "lang": config.REPORT_LANG,
        "findings": findings,
        "llm_triage": llm_text,
        "finding_count": len(findings),
    }
    with json_path.open("w", encoding="utf-8") as f:
        json.dump(payload, f, ensure_ascii=False, indent=2)

    return csv_path, json_path
