**english version below**

> `Я очень не люблю писать документацию, так что она частично была сгенерирована при помощи ИИ. Извините :(` 

# Итоговая работа

Тема: Мониторинг угроз

Простой пайплайн на Python: читает логи Suricata, вызывает VirusTotal и Vulners, ищет подозрительные IP и CVE с высоким CVSS, пишет реакцию в консоль и шлёт алерт в Telegram с кнопкой подтверждения, сохраняет отчёт и графики.

## Как работает (кратко)

1. Читает `logs/eve.json`, считает шумные src IP (алерты + DNS).
2. Эти IP проверяет в VirusTotal.
3. В Vulners гоняет `audit/software` и `audit/host`, оставляет CVE с CVSS >= 7.
4. Собирает findings, при наличии ключа гоняет LLM-разбор, иначе сырой текст.
5. Печатает `[BLOCK]` / `[ALERT]`, при live шлёт в Telegram текст + png и ждёт подтверждения через кнопку.
6. Пишет `output/report.csv`, `report.json`, `top_ips.png`, `cvss_hist.png`.

## Что откуда

- Suricata - файл `logs/eve.json` (NDJSON), синтетический лог в формате eve
- VirusTotal - проверка нескольких IP из логов
- Vulners - два метода Audit API: `audit/software` (OpenSSL + Apache) и `audit/host` (то же + Ubuntu), CVSS >= 7

Дополнительно: краткий разбор через любой OpenAI-compatible LLM (`/chat/completions`). Нужны свой `LLM_BASE_URL`, ключ и имя модели. (Куда же сейчас и без ИИ. Если ключа нет, то вывод сырым текстом)

## Реакция

- в консоли `[BLOCK] ...` / `[ALERT] ...`
- в Telegram текст + графики + кнопка «Подтвердил»; если не нажали - повтор текста

## Результат в `output/`

- отчёт: `report.csv`, `report.json`
- графики png: `top_ips.png` (топ IP), `cvss_hist.png` (CVSS)
- скрипт перезаписывает их при каждом запуске

## Запуск

```
pip install -r requirements.txt
```

Создайте `.env` рядом с `main.py` (пример ниже). Для проверки без API:

```
python main.py --demo
```

Обычный прогон, текст отчёта на русском:

```
python main.py
python main.py --lang ru
```

На английском:

```
python main.py --lang en
```

Отправить в TG один раз без ожидания кнопки:

```
python main.py --no-wait
```

## Пример `.env`

```
VT_API_KEY=
VULNERS_API_KEY=
TELEGRAM_BOT_TOKEN=
TELEGRAM_CHAT_ID=
LLM_API_KEY=
LLM_BASE_URL=https://example.com/v1
LLM_MODEL=
REPORT_LANG=ru
LOOP_HOURS=0
```

- `LLM_BASE_URL` - свой OpenAI-compatible endpoint, вида `https://.../v1`
- `REPORT_LANG` - `ru` или `en` (можно переопределить флагом `--lang` при запуске)
- `LOOP_HOURS` - `0` один прогон; `>0` повторять анализ каждые N часов

В `--demo` ответы VT/Vulners/LLM берутся из `cache/`.

## Пример результата (ru)

Live-прогон `--lang ru` (Telegram):

![Результат ru](screenshots/run_ru.png)

---

# Final homework

Topic: Threat monitoring

Simple Python pipeline: reads Suricata logs, calls VirusTotal and Vulners, looks for suspicious IPs and high-CVSS CVEs, prints a reaction in the console, sends a Telegram alert with a confirm button, saves a report and charts.

## How it works (short)

1. Reads `logs/eve.json`, ranks noisy src IPs (alerts + DNS).
2. Checks those IPs in VirusTotal.
3. Calls Vulners `audit/software` and `audit/host`, keeps CVEs with CVSS >= 7.
4. Builds findings; with an LLM key runs a short triage, otherwise plain text.
5. Prints `[BLOCK]` / `[ALERT]`; in live mode sends Telegram text + png and waits for the button.
6. Writes `output/report.csv`, `report.json`, `top_ips.png`, `cvss_hist.png`.

## Sources

- Suricata - `logs/eve.json` (NDJSON), synthetic eve-format log
- VirusTotal - checks a few IPs from the logs
- Vulners - two Audit API calls: `audit/software` (OpenSSL + Apache) and `audit/host` (same + Ubuntu), CVSS >= 7

Extra: short triage via any OpenAI-compatible LLM (`/chat/completions`). You need your own `LLM_BASE_URL`, key and model name.

## Response

- console: `[BLOCK] ...` / `[ALERT] ...`
- Telegram: text + charts + «Confirm» button; if nobody presses - text is resent

## Output in `output/`

- report: `report.csv`, `report.json`
- charts: `top_ips.png` (top IPs), `cvss_hist.png` (CVSS)
- rewritten on every run

## Run

```
pip install -r requirements.txt
```

Create `.env` next to `main.py` (example below). Check without live APIs:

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

Send to TG once, do not wait for the button:

```
python main.py --no-wait
```

## `.env` example

```
VT_API_KEY=
VULNERS_API_KEY=
TELEGRAM_BOT_TOKEN=
TELEGRAM_CHAT_ID=
LLM_API_KEY=
LLM_BASE_URL=https://example.com/v1
LLM_MODEL=
REPORT_LANG=en
LOOP_HOURS=0
```

- `LLM_BASE_URL` - your OpenAI-compatible endpoint, like `https://.../v1`
- `REPORT_LANG` - `ru` or `en` (override with `--lang`)
- `LOOP_HOURS` - `0` single run; `>0` repeat every N hours

In `--demo`, VT/Vulners/LLM answers come from `cache/`.

## Example run (en)

Live run with `--lang en` (Telegram):

![Run en](screenshots/run_en.png)
