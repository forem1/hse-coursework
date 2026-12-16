import pandas as pd

import config
from analyze.risk import (
    action_for_level,
    network_risk_score,
    risk_level,
    vuln_risk_score,
)


def suspicious_ips(df: pd.DataFrame) -> pd.DataFrame:
    if df.empty:
        return pd.DataFrame(columns=["src_ip", "alerts", "dns_queries", "score"])

    alerts = (
        df[df["event_type"] == "alert"]
        .groupby("src_ip")
        .size()
        .rename("alerts")
    )
    dns = (
        df[df["event_type"] == "dns"]
        .groupby("src_ip")
        .size()
        .rename("dns_queries")
    )
    stats = pd.concat([alerts, dns], axis=1).fillna(0).astype(int)
    # alerts weigh more than DNS noise
    stats["score"] = stats["alerts"] * 3 + stats["dns_queries"]
    stats = stats.reset_index()
    hot = stats[
        (stats["alerts"] >= 1)
        | (stats["dns_queries"] >= config.DNS_QUERY_THRESHOLD)
    ]
    return hot.sort_values("score", ascending=False)


def pick_ips_for_vt(hot: pd.DataFrame, limit: int | None = None) -> list[str]:
    # VT quota: only top-N noisy IPs from Suricata (correlation key = IP)
    limit = limit or config.VT_IP_LIMIT
    if hot.empty:
        return []
    return hot["src_ip"].head(limit).tolist()


def _vuln_source_count(v: dict, fallback_counts: dict[str, int]) -> int:
    src = str(v.get("source") or "")
    if "+" in src:
        return max(2, src.count("+") + 1)
    cid = str(v.get("id") or "")
    return max(1, fallback_counts.get(cid, 1))


def build_findings(
    hot: pd.DataFrame,
    vt_results: list[dict],
    vulns: list[dict],
    abuse_results: list[dict] | None = None,
) -> list[dict]:
    """Correlate Suricata <-> VT/AbuseIPDB by IP; Vulners audit hits get CVSS score."""
    findings = []
    vt_map = {r["ip"]: r for r in vt_results}
    abuse_map = {r["ip"]: r for r in (abuse_results or []) if r.get("ip")}
    fallback_counts: dict[str, int] = {}
    for v in vulns:
        cid = str(v.get("id") or "")
        if cid:
            fallback_counts[cid] = fallback_counts.get(cid, 0) + 1

    for _, row in hot.iterrows():
        ip = row["src_ip"]
        vt = vt_map.get(ip, {})
        abuse = abuse_map.get(ip, {})
        mal = int(vt.get("malicious") or 0)
        sus = int(vt.get("suspicious") or 0)
        abuse_conf = int(abuse.get("abuse_confidence") or 0)
        alerts = int(row["alerts"])
        dns_q = int(row["dns_queries"])
        if (
            mal == 0
            and abuse_conf == 0
            and alerts == 0
            and dns_q < config.DNS_QUERY_THRESHOLD
        ):
            continue

        score = network_risk_score(alerts, dns_q, mal, sus, abuse_confidence=abuse_conf)
        level = risk_level(score)
        sources = ["suricata"]
        if vt and not vt.get("skipped") and (vt.get("raw_ok") is not False or mal or sus):
            sources.append("virustotal")
        if abuse and not abuse.get("skipped") and (
            abuse.get("raw_ok") is not False or abuse_conf
        ):
            sources.append("abuseipdb")

        findings.append(
            {
                "kind": "network",
                "ip": ip,
                "alerts": alerts,
                "dns_queries": dns_q,
                "vt_malicious": mal,
                "vt_suspicious": sus,
                "vt_owner": vt.get("as_owner"),
                "abuse_confidence": abuse_conf,
                "abuse_total_reports": abuse.get("total_reports"),
                "risk_score": score,
                "risk_level": level,
                # keep old field for compatibility
                "severity": level,
                "correlated_sources": sources,
                "action": action_for_level(level, "network"),
            }
        )

    seen_cve: set[str] = set()
    for v in vulns:
        cid = str(v.get("id") or "")
        if not cid or cid in seen_cve:
            continue
        seen_cve.add(cid)
        if len(seen_cve) > 12:
            break
        cvss = float(v.get("cvss") or 0)
        scount = _vuln_source_count(v, fallback_counts)
        score = vuln_risk_score(cvss, scount)
        level = risk_level(score)
        findings.append(
            {
                "kind": "vulnerability",
                "id": cid,
                "title": v.get("title"),
                "cvss": cvss,
                "source_count": scount,
                "risk_score": score,
                "risk_level": level,
                "severity": level,
                "correlated_sources": ["vulners"],
                "action": action_for_level(level, "vulnerability"),
            }
        )
    return findings
