import logging

log = logging.getLogger(__name__)


def react(findings: list[dict]) -> list[str]:
    """React by risk_level: critical=block+notify, high/medium=notify, low=log."""
    messages = []
    for f in findings:
        level = (f.get("risk_level") or f.get("severity") or "low").lower()
        kind = f.get("kind")
        score = f.get("risk_score")

        if level == "low":
            if kind == "network":
                msg = (
                    f"[LOG] {f.get('ip')} level=low score={score} "
                    f"alerts={f.get('alerts')} vt_malicious={f.get('vt_malicious')}"
                )
            else:
                msg = (
                    f"[LOG] {f.get('id')} level=low score={score} "
                    f"cvss={f.get('cvss')} - {f.get('title')}"
                )
            log.info(msg)
            print(msg)
            messages.append(msg)
            continue

        if kind == "network" and level == "critical":
            # block + notify
            ip = f.get("ip")
            msg = (
                f"[BLOCK] {ip} level=critical score={score} - "
                f"alerts={f.get('alerts')}, dns={f.get('dns_queries')}, "
                f"vt_malicious={f.get('vt_malicious')} "
                f"(sources={f.get('correlated_sources')})"
            )
            print(msg)
            log.warning(msg)
            messages.append(msg)
            notify = (
                f"[NOTIFY] critical network threat {ip} score={score} "
                f"- simulated firewall block + alert"
            )
            print(notify)
            log.warning(notify)
            messages.append(notify)
            continue

        # high / medium -> notify only (no block)
        if kind == "network":
            msg = (
                f"[ALERT] {f.get('ip')} level={level} score={score} - "
                f"alerts={f.get('alerts')}, dns={f.get('dns_queries')}, "
                f"vt_malicious={f.get('vt_malicious')} "
                f"(sources={f.get('correlated_sources')})"
            )
        else:
            msg = (
                f"[ALERT] {f.get('id')} level={level} score={score} "
                f"cvss={f.get('cvss')} - {f.get('title')}"
            )
        print(msg)
        log.warning(msg)
        messages.append(msg)

    if not messages:
        msg = "[OK] no actions"
        print(msg)
        log.info(msg)
    return messages
