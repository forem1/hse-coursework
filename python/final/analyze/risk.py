"""Risk score"""

from __future__ import annotations


# Network: Suricata noise + VirusTotal + optional AbuseIPDB.
# score = alerts*10 + dns_queries*2 + vt_malicious*8 + vt_suspicious*3
#         + min(40, abuse_confidence*0.4)  (cap 100)
#
# Vulnerability: CVSS + how many audit sources reported it.
# score = cvss*8 + source_bonus  (cap 100); source_bonus = 10 if seen in 2+ audits else 0


def network_risk_score(
    alerts: int,
    dns_queries: int,
    vt_malicious: int,
    vt_suspicious: int = 0,
    abuse_confidence: int = 0,
) -> float:
    abuse = min(40.0, float(abuse_confidence or 0) * 0.4)
    raw = (
        int(alerts) * 10
        + int(dns_queries) * 2
        + int(vt_malicious) * 8
        + int(vt_suspicious) * 3
        + abuse
    )
    return float(min(100, max(0, raw)))


def vuln_risk_score(cvss: float, source_count: int = 1) -> float:
    bonus = 10 if int(source_count) >= 2 else 0
    raw = float(cvss or 0) * 8 + bonus
    return float(min(100, max(0, raw)))


def risk_level(score: float) -> str:
    # four levels required by the assignment
    if score >= 70:
        return "critical"
    if score >= 40:
        return "high"
    if score >= 15:
        return "medium"
    return "low"


def action_for_level(level: str, kind: str) -> str:
    """critical -> block+notify; high/medium -> notify; low -> log only."""
    level = (level or "low").lower()
    if level == "critical":
        return "block_ip" if kind == "network" else "notify"
    if level in ("high", "medium"):
        return "notify"
    return "log"
