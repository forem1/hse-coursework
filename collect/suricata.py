import json
from pathlib import Path

import pandas as pd


def load_events(path: Path) -> list[dict]:
    events = []
    with path.open(encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            events.append(json.loads(line))
    return events


def events_to_frame(events: list[dict]) -> pd.DataFrame:
    rows = []
    for e in events:
        alert = e.get("alert") or {}
        dns = e.get("dns") or {}
        rows.append(
            {
                "timestamp": e.get("timestamp"),
                "event_type": e.get("event_type"),
                "src_ip": e.get("src_ip"),
                "dest_ip": e.get("dest_ip"),
                "proto": e.get("proto"),
                "signature": alert.get("signature"),
                "severity": alert.get("severity"),
                "category": alert.get("category"),
                "dns_name": dns.get("rrname"),
            }
        )
    return pd.DataFrame(rows)
