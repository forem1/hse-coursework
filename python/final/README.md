**english version below**

> `Я очень не люблю писать документацию, так что она была сгенерирована при помощи ИИ. Извините :(` 

# Итоговая работа

Тема: Мониторинг угроз

Простой пайплайн на Python: читает логи Suricata, вызывает VirusTotal и Vulners, ищет подозрительные IP и CVE с высоким CVSS, считает risk score / уровень риска, реагирует по уровню, пишет в консоль и шлёт алерт в Telegram с кнопкой подтверждения, сохраняет отчёт и графики.

## Как работает (кратко)

1. Читает `logs/eve.json`, считает шумные src IP (алерты + DNS).
2. Эти IP проверяет в VirusTotal (корреляция Suricata ↔ VT по IP).
3. В Vulners гоняет `audit/software` и `audit/host`, оставляет CVE с CVSS >= порога.
4. Считает `risk_score` и `risk_level` (low/medium/high/critical), собирает findings.
5. При наличии ключа гоняет LLM-разбор, иначе сырой текст.
6. Реагирует по уровню: critical → `[BLOCK]`+notify, high/medium → `[ALERT]`, low → `[LOG]`.
7. Пишет отчёт + `top_ips.png`, `cvss_hist.png`, `risk_levels.png`.

## Что откуда

- Suricata - файл `logs/eve.json` (NDJSON), синтетический лог в формате eve
- VirusTotal - проверка нескольких IP из логов
- Vulners - два метода Audit API: `audit/software` (OpenSSL + Apache) и `audit/host` (то же + Ubuntu), CVSS >= порога (по умолчанию 7)

Дополнительно: краткий разбор через любой OpenAI-compatible LLM (`/chat/completions`). Нужны свой `LLM_BASE_URL`, ключ и имя модели. (Куда же сейчас и без ИИ. Если ключа нет, то вывод сырым текстом)

## Реакция

- в консоли `[BLOCK]` / `[ALERT]` / `[LOG]` в зависимости от `risk_level`
- в Telegram текст + графики + кнопка «Подтвердил»; если не нажали - повтор текста

## Результат в `output/`

- отчёт: `report.csv`, `report.json` (есть `risk_score`, `risk_level`, `correlated_sources`)
- бонус: `sequolog_project.json` — проект в формате [sequolog](https://github.com/forem1/sequolog) (таймлайны Suricata + findings)
- графики png: `top_ips.png`, `cvss_hist.png`, `risk_levels.png`
- журнал работы: `monitor.log`
- скрипт перезаписывает отчёты/графики при каждом запуске

## Запуск

```
pip install -r requirements.txt
```

Скопируй `.env.example` → `.env` и заполни ключи (сам `.env` в git не кладётся). Для проверки без API:

```
python main.py --demo
```

Обычный прогон (живые запросы, Telegram ждёт ACK), текст отчёта на русском:

```
python main.py
python main.py --lang ru
```

На английском:

```
python main.py --lang en
```

Полезные флаги:

```
python main.py --demo --logs logs/eve.json --cvss 7 --format both
python main.py --no-wait
python main.py -v
```

## Пример `.env`

См. `.env.example`. Коротко:

```
VT_API_KEY=
VULNERS_API_KEY=
TELEGRAM_BOT_TOKEN=
TELEGRAM_CHAT_ID=
LLM_API_KEY=
LLM_BASE_URL=https://example.com/v1
LLM_MODEL=
REPORT_LANG=ru
REPORT_FORMAT=both
LOOP_HOURS=0
```

- `LLM_BASE_URL` - свой OpenAI-compatible endpoint, вида `https://.../v1`
- `REPORT_LANG` - `ru` или `en` (можно переопределить флагом `--lang`)
- `REPORT_FORMAT` - `csv` / `json` / `both`
- `LOOP_HOURS` - `0` один прогон; `>0` повторять анализ каждые N часов

В `--demo` ответы VT/Vulners/LLM берутся из `cache/`.

## Docker

```
docker compose build
docker compose up --abort-on-container-exit
```

Demo по умолчанию, отчёт/графики падают в `./output`. Live (нужен `.env`):

```
docker compose run --rm --env-file .env threat-monitor python main.py --lang ru --no-wait
```

Тесты в контейнере:

```
docker compose --profile test run --rm test
```

## Пример результата (ru)

Demo-консоль (risk levels / BLOCK-ALERT-LOG):

![Консоль ru](screenshots/console_ru.png)

Live-прогон `--lang ru` (Telegram ACK):

![Результат ru](screenshots/run_ru.png)

## Задание повышенной сложности

Сделаны **оба блока** (A и B).

### Блок A — корреляция и risk score

- Suricata src IP → проверка в VirusTotal (общий ключ = IP), в finding пишется `correlated_sources`.
- Vulners: CVE из `audit/software` + `audit/host`; если CVE встретился в обоих — бонус к score.
- Формула:
  - network: `min(100, alerts*10 + dns_queries*2 + vt_malicious*8 + vt_suspicious*3)`
  - vulnerability: `min(100, cvss*8 + (10 if CVE in 2+ audits else 0))`
- Уровни: `critical >= 70`, `high >= 40`, `medium >= 15`, иначе `low`.
- Реакция: critical → block+notify; high/medium → notify; low → только лог.
- В отчёте есть `risk_score` / `risk_level`; график `risk_levels.png`.

### Блок B — надёжность

- Ключи/настройки в `.env`, в репо только `.env.example`.
- CLI (`argparse`): `--logs`, `--cvss`, `--format`, плюс `--demo` / `--lang` / `--no-wait` / `-v`.
- Ошибки источников не валят весь прогон (нет файла/битый NDJSON, timeout, http/429 → skip/cache + продолжаем).
- Журнал через `logging` → консоль + `output/monitor.log`.
- Тесты:

```
pytest -q
```

### Бонус — sequolog

После прогона пишется `output/sequolog_project.json` в JSON-модели [sequolog](https://github.com/forem1/sequolog): sources + timelines `suricata` (eve-события с ExactTime) и `findings` (score/level с NoTime+sequence). Зависимость от библиотеки не нужна — файл совместим с `load_project`.

---

# Final homework

Topic: Threat monitoring

Simple Python pipeline: reads Suricata logs, calls VirusTotal and Vulners, looks for suspicious IPs and high-CVSS CVEs, computes risk score / level, reacts by level, prints to console, sends a Telegram alert with a confirm button, saves a report and charts.

## How it works (short)

1. Reads `logs/eve.json`, ranks noisy src IPs (alerts + DNS).
2. Checks those IPs in VirusTotal (Suricata ↔ VT correlation by IP).
3. Calls Vulners `audit/software` and `audit/host`, keeps CVEs with CVSS >= threshold.
4. Builds findings with `risk_score` / `risk_level` (low/medium/high/critical).
5. With an LLM key runs a short triage, otherwise plain text.
6. Reacts by level: critical → `[BLOCK]`+notify, high/medium → `[ALERT]`, low → `[LOG]`.
7. Writes report + `top_ips.png`, `cvss_hist.png`, `risk_levels.png`.

## Sources

- Suricata - `logs/eve.json` (NDJSON), synthetic eve-format log
- VirusTotal - checks a few IPs from the logs
- Vulners - two Audit API calls: `audit/software` (OpenSSL + Apache) and `audit/host` (same + Ubuntu), CVSS >= threshold (default 7)

Extra: short triage via any OpenAI-compatible LLM (`/chat/completions`). You need your own `LLM_BASE_URL`, key and model name.

## Response

- console: `[BLOCK]` / `[ALERT]` / `[LOG]` depending on `risk_level`
- Telegram: text + charts + confirm button; if nobody presses - text is resent

## Output in `output/`

- report: `report.csv`, `report.json` (`risk_score`, `risk_level`, `correlated_sources`)
- bonus: `sequolog_project.json` — [sequolog](https://github.com/forem1/sequolog) Project JSON (Suricata + findings timelines)
- charts: `top_ips.png`, `cvss_hist.png`, `risk_levels.png`
- run log: `monitor.log`
- rewritten on every run

## Run

```
pip install -r requirements.txt
```

Copy `.env.example` → `.env` and fill keys (`.env` is gitignored). Check without live APIs:

```
python main.py --demo
```

Normal run (live calls, Telegram waits for ACK), Russian report text:

```
python main.py
python main.py --lang ru
```

English:

```
python main.py --lang en
```

Useful flags:

```
python main.py --demo --logs logs/eve.json --cvss 7 --format both
python main.py --no-wait
python main.py -v
```

## `.env` example

See `.env.example`. Short version:

```
VT_API_KEY=
VULNERS_API_KEY=
TELEGRAM_BOT_TOKEN=
TELEGRAM_CHAT_ID=
LLM_API_KEY=
LLM_BASE_URL=https://example.com/v1
LLM_MODEL=
REPORT_LANG=en
REPORT_FORMAT=both
LOOP_HOURS=0
```

- `LLM_BASE_URL` - your OpenAI-compatible endpoint, like `https://.../v1`
- `REPORT_LANG` - `ru` or `en` (override with `--lang`)
- `REPORT_FORMAT` - `csv` / `json` / `both`
- `LOOP_HOURS` - `0` single run; `>0` repeat every N hours

In `--demo`, VT/Vulners/LLM answers come from `cache/`.

## Docker

```
docker compose build
docker compose up --abort-on-container-exit
```

Default is demo; reports/charts go to `./output`. Live (needs `.env`):

```
docker compose run --rm --env-file .env threat-monitor python main.py --lang en --no-wait
```

Tests in container:

```
docker compose --profile test run --rm test
```

## Example run (en)

Demo console (risk levels / BLOCK-ALERT-LOG):

![Console en](screenshots/console_en.png)

Live run with `--lang en` (Telegram ACK):

![Run en](screenshots/run_en.png)

## Advanced assignment

Both blocks **A** and **B** are done.

### Block A — correlation + risk score

- Suricata src IP → VirusTotal (`correlated_sources` on findings).
- Vulners CVE from `audit/software` + `audit/host`; bonus if seen in both.
- Formula:
  - network: `min(100, alerts*10 + dns_queries*2 + vt_malicious*8 + vt_suspicious*3)`
  - vulnerability: `min(100, cvss*8 + (10 if CVE in 2+ audits else 0))`
- Levels: `critical >= 70`, `high >= 40`, `medium >= 15`, else `low`.
- Reaction: critical → block+notify; high/medium → notify; low → log only.
- Report has `risk_score` / `risk_level`; chart `risk_levels.png`.

### Block B — reliability

- Secrets in `.env`, repo has `.env.example` only.
- CLI: `--logs`, `--cvss`, `--format`, plus `--demo` / `--lang` / `--no-wait` / `-v`.
- Source errors do not kill the whole run (missing/corrupt logs, timeout, http/429 → skip/cache + continue).
- `logging` → console + `output/monitor.log`.
- Tests:

```
pytest -q
```

### Bonus — sequolog

Each run also writes `output/sequolog_project.json` in the [sequolog](https://github.com/forem1/sequolog) Project JSON shape: sources + `suricata` / `findings` timelines. No library dependency — file loads via `load_project`.
