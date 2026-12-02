import pandas as pd

import config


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
    # VT quota: only top-N noisy IPs
    limit = limit or config.VT_IP_LIMIT
    if hot.empty:
        return []
    return hot["src_ip"].head(limit).tolist()


def build_findings(
    hot: pd.DataFrame,
    vt_results: list[dict],
    vulns: list[dict],
) -> list[dict]:
    findings = []
    vt_map = {r["ip"]: r for r in vt_results}

    for _, row in hot.iterrows():
        ip = row["src_ip"]
        vt = vt_map.get(ip, {})
        mal = int(vt.get("malicious") or 0)
        sus = int(vt.get("suspicious") or 0)
        severity = "high" if mal >= 3 or row["alerts"] >= 2 else "medium"
        if mal == 0 and row["alerts"] == 0 and row["dns_queries"] < config.DNS_QUERY_THRESHOLD:
            continue
        findings.append(
            {
                "kind": "network",
                "ip": ip,
                "alerts": int(row["alerts"]),
                "dns_queries": int(row["dns_queries"]),
                "vt_malicious": mal,
                "vt_suspicious": sus,
                "vt_owner": vt.get("as_owner"),
                "severity": severity,
                "action": "block_ip",
            }
        )

    for v in vulns[:8]:
        findings.append(
            {
                "kind": "vulnerability",
                "id": v.get("id"),
                "title": v.get("title"),
                "cvss": v.get("cvss"),
                "severity": "high" if float(v.get("cvss") or 0) >= 9 else "medium",
                "action": "notify",
            }
        )
    return findings
