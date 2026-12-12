import json
import logging
from pathlib import Path

import pandas as pd

log = logging.getLogger(__name__)


def load_events(path: Path) -> list[dict]:
    """Load Suricata eve NDJSON. Bad lines are skipped; missing file -> []."""
    events: list[dict] = []
    try:
        with path.open(encoding="utf-8") as f:
            for i, line in enumerate(f, 1):
                line = line.strip()
                if not line:
                    continue
                try:
                    events.append(json.loads(line))
                except json.JSONDecodeError as e:
                    log.warning("suricata: skip bad json line %s: %s", i, e)
                    continue
    except FileNotFoundError:
        log.error("suricata: file not found: %s", path)
        return []
    except OSError as e:
        log.error("suricata: cannot read %s: %s", path, e)
        return []
    log.info("suricata: loaded %s events from %s", len(events), path)
    return events


def events_to_frame(events: list[dict]) -> pd.DataFrame:
    rows = []
    for e in events:
        if not isinstance(e, dict):
            continue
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
