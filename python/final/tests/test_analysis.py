import json
from pathlib import Path

import pandas as pd
import pytest

from analyze.risk import (
    action_for_level,
    network_risk_score,
    risk_level,
    vuln_risk_score,
)
from analyze.threats import build_findings, pick_ips_for_vt, suspicious_ips
from collect.suricata import load_events


def test_network_risk_score_uses_multiple_factors():
    low = network_risk_score(alerts=0, dns_queries=1, vt_malicious=0, vt_suspicious=0)
    high = network_risk_score(alerts=3, dns_queries=5, vt_malicious=8, vt_suspicious=2)
    with_abuse = network_risk_score(
        alerts=0, dns_queries=0, vt_malicious=0, abuse_confidence=100
    )
    assert low < high
    assert high == 100 or high > 70
    assert with_abuse == 40


def test_risk_level_thresholds():
    assert risk_level(5) == "low"
    assert risk_level(20) == "medium"
    assert risk_level(50) == "high"
    assert risk_level(80) == "critical"


def test_vuln_risk_score_and_action_matrix():
    score = vuln_risk_score(9.8, source_count=2)
    assert score >= 70
    assert risk_level(score) == "critical"
    assert action_for_level("critical", "network") == "block_ip"
    assert action_for_level("high", "network") == "notify"
    assert action_for_level("low", "network") == "log"
    assert action_for_level("critical", "vulnerability") == "notify"


def test_suspicious_ips_and_vt_pick():
    df = pd.DataFrame(
        [
            {"event_type": "alert", "src_ip": "1.1.1.1"},
            {"event_type": "alert", "src_ip": "1.1.1.1"},
            {"event_type": "dns", "src_ip": "2.2.2.2"},
            {"event_type": "dns", "src_ip": "2.2.2.2"},
            {"event_type": "dns", "src_ip": "2.2.2.2"},
            {"event_type": "dns", "src_ip": "2.2.2.2"},
        ]
    )
    hot = suspicious_ips(df)
    assert not hot.empty
    assert "1.1.1.1" in set(hot["src_ip"])
    ips = pick_ips_for_vt(hot, limit=1)
    assert len(ips) == 1


def test_build_findings_correlation_and_levels():
    hot = pd.DataFrame(
        [
            {
                "src_ip": "185.220.101.45",
                "alerts": 2,
                "dns_queries": 5,
                "score": 11,
            }
        ]
    )
    vt = [
        {
            "ip": "185.220.101.45",
            "malicious": 8,
            "suspicious": 3,
            "as_owner": "demo",
            "raw_ok": True,
        }
    ]
    vulns = [
        {"id": "CVE-2022-2274", "title": "openssl", "cvss": 10.0, "source": "audit/host"},
        {"id": "CVE-2022-2274", "title": "openssl", "cvss": 10.0, "source": "audit/software"},
    ]
    findings = build_findings(hot, vt, vulns)
    net = [f for f in findings if f["kind"] == "network"][0]
    assert "suricata" in net["correlated_sources"]
    assert "virustotal" in net["correlated_sources"]
    assert "risk_score" in net and "risk_level" in net
    assert net["risk_level"] == "critical"
    assert net["action"] == "block_ip"
    vuln = [f for f in findings if f["kind"] == "vulnerability"][0]
    assert vuln["risk_score"] >= 70
    assert vuln["source_count"] == 2


def test_suricata_skips_bad_lines(tmp_path: Path):
    p = tmp_path / "eve.json"
    p.write_text(
        '{"event_type":"alert","src_ip":"9.9.9.9"}\n'
        "NOT-JSON\n"
        '{"event_type":"dns","src_ip":"8.8.8.8","dns":{"rrname":"a.test"}}\n',
        encoding="utf-8",
    )
    events = load_events(p)
    assert len(events) == 2
    assert events[0]["src_ip"] == "9.9.9.9"


def test_blacklist_export_for_routers(tmp_path: Path):
    from report.blacklist import save_blacklist

    findings = [
        {
            "kind": "network",
            "ip": "1.2.3.4",
            "risk_score": 90,
            "risk_level": "critical",
            "action": "block_ip",
            "correlated_sources": ["suricata", "abuseipdb"],
            "abuse_confidence": 88,
        },
        {
            "kind": "network",
            "ip": "10.0.0.8",
            "risk_score": 10,
            "risk_level": "low",
            "action": "log",
        },
        {
            "kind": "vulnerability",
            "id": "CVE-1",
            "risk_level": "critical",
            "action": "notify",
        },
    ]
    paths = save_blacklist(findings, tmp_path)
    txt = (tmp_path / "blacklist.txt").read_text(encoding="utf-8")
    data = json.loads((tmp_path / "blacklist.json").read_text(encoding="utf-8"))
    assert "1.2.3.4" in txt
    assert "10.0.0.8" not in txt
    assert data["count"] == 1
    assert data["entries"][0]["action"] == "block"
    assert "MikroTik" in data["description"] or "router" in data["description"].lower()
    assert len(paths) == 2


def test_sequolog_export_shape(tmp_path: Path):
    from report.sequolog_export import build_sequolog_project, save_sequolog_project


    events = [
        {
            "timestamp": "2026-11-28T10:12:01.000000+0000",
            "event_type": "alert",
            "src_ip": "1.2.3.4",
            "dest_ip": "10.0.0.1",
            "alert": {"signature": "test", "severity": 1},
        }
    ]
    findings = [
        {
            "kind": "network",
            "ip": "1.2.3.4",
            "risk_score": 80,
            "risk_level": "critical",
            "action": "block_ip",
            "alerts": 2,
            "dns_queries": 1,
            "vt_malicious": 5,
            "correlated_sources": ["suricata", "virustotal"],
        }
    ]
    proj = build_sequolog_project(events, findings)
    assert proj["project_id"] == "threat-monitor"
    assert len(proj["sources"]) >= 3
    assert {t["timeline_id"] for t in proj["timelines"]} == {"suricata", "findings"}
    assert proj["timelines"][0]["events"][0]["time"]["type"] == "exact"
    assert proj["timelines"][0]["events"][0]["time"]["calendar"]["year"] == 2026
    assert proj["timelines"][1]["events"][0]["time"]["type"] == "none"
    path = save_sequolog_project(events, findings, tmp_path)
    data = json.loads(path.read_text(encoding="utf-8"))
    assert data["timelines"][0]["events"][0]["source_id"] == "suricata"
