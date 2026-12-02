import argparse
import sys
import time

import config
from analyze.threats import build_findings, pick_ips_for_vt, suspicious_ips
from collect.suricata import events_to_frame, load_events
from collect.virustotal import check_ips
from collect.vulners_api import search_vulns
from llm.triage import triage
from report.charts import save_charts
from report.export import save_reports
from respond.actions import react
from respond.telegram_notify import send_with_ack


def run(demo: bool = False, wait_tg: bool = True, lang: str = "ru") -> int:
    lang = (lang or "ru").lower()
    if lang not in ("ru", "en"):
        lang = "ru"
    config.REPORT_LANG = lang

    # --demo uses cache; live skips sources with no key/file
    mode = "demo" if demo else "live"
    print(f"=== threat monitor ({mode}, lang={lang}) ===")

    if not config.LOGS_PATH.exists():
        print(f"[suricata] skip - no file {config.LOGS_PATH}")
        events = []
        df = events_to_frame(events)
    else:
        events = load_events(config.LOGS_PATH)
        df = events_to_frame(events)
    print(f"suricata events: {len(df)}")

    hot = suspicious_ips(df)
    print(f"suspicious ips: {len(hot)}")
    print(hot.to_string(index=False) if not hot.empty else "(none)")

    ips = pick_ips_for_vt(hot)
    print(f"VT check: {ips}")
    vt_results = check_ips(ips, demo=demo)
    for r in vt_results:
        print(
            f"  {r.get('ip')}: malicious={r.get('malicious')} "
            f"suspicious={r.get('suspicious')} owner={r.get('as_owner')}"
        )

    vulns = search_vulns(demo=demo)
    print(f"vulners high CVSS: {len(vulns)}")
    for v in vulns[:5]:
        print(f"  {v.get('id')} cvss={v.get('cvss')} {v.get('title')}")

    findings = build_findings(hot, vt_results, vulns)
    print(f"findings: {len(findings)}")

    llm_text = triage(findings, demo=demo, lang=lang)
    print("--- llm triage ---")
    print(llm_text)

    print("--- respond ---")
    react(findings)

    csv_path, json_path = save_reports(findings, llm_text, config.OUTPUT_DIR)
    chart_paths = save_charts(hot, vulns, config.OUTPUT_DIR, lang=lang)
    print(f"report: {csv_path}")
    print(f"report: {json_path}")
    for p in chart_paths:
        print(f"chart: {p}")

    if demo:
        print("[TG] skip in --demo (use live run for telegram)")
    else:
        if lang == "ru":
            tg_body = (
                "Алерт threat monitor\n"
                f"находок: {len(findings)}\n\n"
                f"{llm_text}\n\n"
                "Нажми кнопку, если прочитал."
            )
        else:
            tg_body = (
                "Threat monitor alert\n"
                f"findings: {len(findings)}\n\n"
                f"{llm_text}\n\n"
                "Press the button if you read this."
            )
        tg = send_with_ack(
            tg_body,
            wait=wait_tg,
            lang=lang,
            charts=chart_paths,
        )
        print(f"telegram: {tg}")

    print("=== done ===")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Threat monitor homework")
    parser.add_argument(
        "--demo",
        action="store_true",
        help="use cached API answers, no live VT/Vulners/LLM calls",
    )
    parser.add_argument(
        "--no-wait",
        action="store_true",
        help="send telegram once, do not wait for ACK",
    )
    parser.add_argument(
        "--lang",
        choices=("ru", "en"),
        default=None,
        help="language for LLM/Telegram text (default: REPORT_LANG or ru)",
    )
    args = parser.parse_args(argv)
    lang = args.lang or config.REPORT_LANG or "ru"
    wait_tg = not args.no_wait
    hours = float(config.LOOP_HOURS or 0)

    if hours <= 0:
        return run(demo=args.demo, wait_tg=wait_tg, lang=lang)

    # keep process alive; do not block on TG ACK between cycles
    print(f"[loop] every {hours} hour(s), Ctrl+C to stop")
    n = 0
    while True:
        n += 1
        print(f"\n=== cycle {n} ===")
        code = run(demo=args.demo, wait_tg=False, lang=lang)
        if code != 0:
            return code
        sleep_s = hours * 3600
        print(f"[loop] sleep {sleep_s:.0f}s until next run")
        time.sleep(sleep_s)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        print("\n[loop] stopped")
        sys.exit(0)
