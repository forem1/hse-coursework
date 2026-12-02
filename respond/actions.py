def react(findings: list[dict]) -> list[str]:
    messages = []
    for f in findings:
        if f.get("kind") == "network" and f.get("action") == "block_ip":
            # simulate block for now; real firewall hook later
            ip = f.get("ip")
            msg = (
                f"[BLOCK] {ip} - alerts={f.get('alerts')}, "
                f"dns={f.get('dns_queries')}, vt_malicious={f.get('vt_malicious')}"
            )
            print(msg)
            messages.append(msg)
        elif f.get("kind") == "vulnerability":
            msg = (
                f"[ALERT] {f.get('id')} cvss={f.get('cvss')} - {f.get('title')}"
            )
            print(msg)
            messages.append(msg)
    if not messages:
        print("[OK] no actions")
    return messages
