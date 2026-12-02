import json

import requests

import config


def _cache_file(lang: str):
    return config.CACHE_DIR / f"llm_triage_{lang}.demo.json"


def _fallback_text(findings: list[dict], lang: str) -> str:
    nets = [f for f in findings if f.get("kind") == "network"]
    vulns = [f for f in findings if f.get("kind") == "vulnerability"]
    parts = []
    if lang == "ru":
        if nets:
            ips = ", ".join(f.get("ip", "?") for f in nets[:5])
            parts.append(
                f"Подозрительный трафик с IP: {ips}. "
                f"Имеет смысл временно заблокировать и проверить DNS."
            )
        if vulns:
            ids = ", ".join(str(f.get("id")) for f in vulns[:5])
            parts.append(
                f"Высокий CVSS: {ids}. Обновить или изолировать затронутые сервисы."
            )
        if not parts:
            parts.append("Критических находок в этом прогоне нет.")
    else:
        if nets:
            ips = ", ".join(f.get("ip", "?") for f in nets[:5])
            parts.append(
                f"Suspicious traffic from: {ips}. "
                f"Prefer temporary block and check DNS volume."
            )
        if vulns:
            ids = ", ".join(str(f.get("id")) for f in vulns[:5])
            parts.append(
                f"High CVSS items: {ids}. Patch or isolate affected services."
            )
        if not parts:
            parts.append("No critical findings in this run.")
    return " ".join(parts)


def _load_demo(lang: str) -> str | None:
    path = _cache_file(lang)
    # старый общий файл — только как запас для en
    legacy = config.CACHE_DIR / "llm_triage.demo.json"
    for p in (path, legacy if lang == "en" else None):
        if p is None or not p.exists():
            continue
        with p.open(encoding="utf-8") as f:
            data = json.load(f)
        if isinstance(data, dict) and data.get("text"):
            return data["text"]
    return None


def _save_demo(text: str, lang: str) -> None:
    path = _cache_file(lang)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as f:
        json.dump({"text": text, "lang": lang}, f, ensure_ascii=False, indent=2)


def _raw_text(findings: list[dict], lang: str) -> str:
    # без LLM - просто список находок как есть
    lines = []
    for f in findings:
        if f.get("kind") == "network":
            lines.append(
                f"IP {f.get('ip')}: alerts={f.get('alerts')}, "
                f"dns={f.get('dns_queries')}, vt_malicious={f.get('vt_malicious')}"
            )
        else:
            lines.append(
                f"{f.get('id')}: cvss={f.get('cvss')} {f.get('title')}"
            )
    if not lines:
        return "нет находок" if lang == "ru" else "no findings"
    return "\n".join(lines)


def triage(findings: list[dict], demo: bool = False, lang: str | None = None) -> str:
    lang = (lang or config.REPORT_LANG or "ru").lower()
    if lang not in ("ru", "en"):
        lang = "ru"

    if demo:
        return _load_demo(lang) or _fallback_text(findings, lang)

    # no LLM key - dump findings as-is
    if not config.LLM_API_KEY or not config.LLM_BASE_URL:
        return _raw_text(findings, lang)

    summary = []
    for f in findings[:12]:
        if f.get("kind") == "network":
            summary.append(
                f"IP {f.get('ip')}: alerts={f.get('alerts')}, dns={f.get('dns_queries')}, "
                f"vt_malicious={f.get('vt_malicious')}"
            )
        else:
            summary.append(f"CVE {f.get('id')}: cvss={f.get('cvss')} ({f.get('title')})")

    if lang == "ru":
        system = (
            "Ты короткий помощник SOC. Отвечай только на русском. "
            "4-6 предложений. Без markdown и без эмодзи."
        )
        user = "Кратко разбери угрозы и что делать дальше:\n" + "\n".join(summary)
    else:
        system = (
            "You are a short SOC assistant. Reply in English. "
            "4-6 sentences max. No markdown, no emoji."
        )
        user = "Summarize threats and what to do next:\n" + "\n".join(summary)

    url = f"{config.LLM_BASE_URL}/chat/completions"
    payload = {
        "model": config.LLM_MODEL,
        "messages": [
            {"role": "system", "content": system},
            {"role": "user", "content": user},
        ],
        "max_tokens": 280,
        "temperature": 0.3,
    }
    headers = {
        "Authorization": f"Bearer {config.LLM_API_KEY}",
        "Content-Type": "application/json",
        "Accept": "application/json",
    }
    try:
        r = requests.post(url, headers=headers, json=payload, timeout=60)
        if r.status_code != 200:
            print(f"[llm] http {r.status_code}, raw text")
            return _raw_text(findings, lang)
        data = r.json()
        text = (
            data.get("choices", [{}])[0]
            .get("message", {})
            .get("content", "")
            .strip()
        )
        if not text:
            return _raw_text(findings, lang)
        if not _cache_file(lang).exists():
            _save_demo(text, lang)
        return text
    except requests.RequestException as e:
        print(f"[llm] fail ({e}), raw text")
        return _raw_text(findings, lang)
