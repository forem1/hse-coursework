import argparse
import logging
import sys
import time
from pathlib import Path

import config
from analyze.threats import build_findings, pick_ips_for_vt, suspicious_ips
from collect.abuseipdb import check_ips as check_abuse_ips
from collect.suricata import events_to_frame, load_events
from collect.virustotal import check_ips
from collect.vulners_api import search_vulns
from llm.triage import triage
from report.blacklist import save_blacklist
from report.charts import save_charts
from report.export import save_reports
from respond.actions import react
from respond.telegram_notify import send_with_ack

log = logging.getLogger("threat_monitor")


def setup_logging(verbose: bool = False) -> None:
    config.OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
    level = logging.DEBUG if verbose else logging.INFO
    root = logging.getLogger()
    root.handlers.clear()
    root.setLevel(level)
    fmt = logging.Formatter("%(asctime)s [%(levelname)s] %(name)s: %(message)s")
    sh = logging.StreamHandler()
    sh.setFormatter(fmt)
    sh.setLevel(level)
    root.addHandler(sh)
    fh = logging.FileHandler(config.LOG_FILE, encoding="utf-8")
    fh.setFormatter(fmt)
    fh.setLevel(level)
    root.addHandler(fh)


def run(
    demo: bool = False,
    wait_tg: bool = True,
    lang: str = "ru",
    report_format: str | None = None,
) -> int:
    lang = (lang or "ru").lower()
    if lang not in ("ru", "en"):
        lang = "ru"
    config.REPORT_LANG = lang
    fmt = report_format or config.REPORT_FORMAT

    mode = "demo" if demo else "live"
    print(f"=== threat monitor ({mode}, lang={lang}) ===")
    log.info("start mode=%s lang=%s logs=%s cvss>=%s format=%s", mode, lang, config.LOGS_PATH, config.CVSS_THRESHOLD, fmt)

    # --demo uses cache; live skips sources with no key/file
    if not config.LOGS_PATH.exists():
        msg = f"[suricata] skip - no file {config.LOGS_PATH}"
        print(msg)
        log.warning(msg)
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
    try:
        vt_results = check_ips(ips, demo=demo)
    except Exception as e:
        log.exception("VT failed, continue without it: %s", e)
        print(f"[VT] error, continue: {e}")
        vt_results = []
    for r in vt_results:
        print(
            f"  {r.get('ip')}: malicious={r.get('malicious')} "
            f"suspicious={r.get('suspicious')} owner={r.get('as_owner')}"
        )

    print(f"AbuseIPDB check: {ips}")
    try:
        abuse_results = check_abuse_ips(ips, demo=demo)
    except Exception as e:
        log.exception("AbuseIPDB failed, continue without it: %s", e)
        print(f"[AbuseIPDB] error, continue: {e}")
        abuse_results = []
    for r in abuse_results:
        print(
            f"  {r.get('ip')}: abuse_confidence={r.get('abuse_confidence')} "
            f"reports={r.get('total_reports')} isp={r.get('isp')}"
        )

    try:
        vulns = search_vulns(demo=demo)
    except Exception as e:
        log.exception("Vulners failed, continue without it: %s", e)
        print(f"[vulners] error, continue: {e}")
        vulns = []
    print(f"vulners high CVSS: {len(vulns)}")
    for v in vulns[:5]:
        print(f"  {v.get('id')} cvss={v.get('cvss')} {v.get('title')}")

    findings = build_findings(hot, vt_results, vulns, abuse_results=abuse_results)
    print(f"findings: {len(findings)}")
    for f in findings[:5]:
        print(
            f"  {f.get('kind')} level={f.get('risk_level')} "
            f"score={f.get('risk_score')} action={f.get('action')}"
        )

    llm_text = triage(findings, demo=demo, lang=lang)
    print("--- llm triage ---")
    print(llm_text)

    print("--- respond ---")
    react(findings)

    report_paths = save_reports(
        findings, llm_text, config.OUTPUT_DIR, fmt=fmt, events=events
    )
    try:
        bl_paths = save_blacklist(findings, config.OUTPUT_DIR)
        report_paths.extend(bl_paths)
    except Exception as e:
        log.exception("blacklist export failed, continue: %s", e)
        print(f"[blacklist] error, continue: {e}")
    chart_paths = save_charts(
        hot, vulns, config.OUTPUT_DIR, lang=lang, findings=findings
    )
    for p in report_paths:
        print(f"report: {p}")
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
    log.info("done findings=%s", len(findings))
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
    parser.add_argument(
        "--logs",
        type=str,
        default=None,
        help="path to Suricata eve.json (default: logs/eve.json)",
    )
    parser.add_argument(
        "--cvss",
        type=float,
        default=None,
        help="minimum CVSS for Vulners findings (default: 7.0)",
    )
    parser.add_argument(
        "--format",
        dest="report_format",
        choices=("csv", "json", "both"),
        default=None,
        help="report format: csv, json or both (default: both)",
    )
    parser.add_argument(
        "-v",
        "--verbose",
        action="store_true",
        help="debug logging",
    )
    args = parser.parse_args(argv)

    setup_logging(verbose=args.verbose)
    config.apply_cli_overrides(
        logs=args.logs,
        cvss=args.cvss,
        report_format=args.report_format,
    )

    lang = args.lang or config.REPORT_LANG or "ru"
    wait_tg = not args.no_wait
    hours = float(config.LOOP_HOURS or 0)

    if hours <= 0:
        return run(
            demo=args.demo,
            wait_tg=wait_tg,
            lang=lang,
            report_format=args.report_format,
        )

    print(f"[loop] every {hours} hour(s), Ctrl+C to stop")
    n = 0
    while True:
        n += 1
        print(f"\n=== cycle {n} ===")
        code = run(
            demo=args.demo,
            wait_tg=False,
            lang=lang,
            report_format=args.report_format,
        )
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
