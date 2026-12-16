import os
from pathlib import Path

from dotenv import load_dotenv

ROOT = Path(__file__).resolve().parent
load_dotenv(ROOT / ".env")

LOGS_PATH = ROOT / "logs" / "eve.json"
CACHE_DIR = ROOT / "cache"
OUTPUT_DIR = ROOT / "output"
LOG_FILE = ROOT / "output" / "monitor.log"

CVSS_THRESHOLD = 7.0
DNS_QUERY_THRESHOLD = 3
VT_IP_LIMIT = 3
VULNERS_QUERY = "openssl"
TG_RETRY_SECONDS = 45
TG_MAX_RETRIES = 5
# csv | json | both
REPORT_FORMAT = os.getenv("REPORT_FORMAT", "both").strip().lower() or "both"

VT_API_KEY = os.getenv("VT_API_KEY", "").strip()
VULNERS_API_KEY = os.getenv("VULNERS_API_KEY", "").strip()
ABUSEIPDB_API_KEY = os.getenv("ABUSEIPDB_API_KEY", "").strip()
TELEGRAM_BOT_TOKEN = os.getenv("TELEGRAM_BOT_TOKEN", "").strip()
TELEGRAM_CHAT_ID = os.getenv("TELEGRAM_CHAT_ID", "").strip()
LLM_API_KEY = os.getenv("LLM_API_KEY", "").strip()
LLM_BASE_URL = os.getenv("LLM_BASE_URL", "").strip().rstrip("/")
LLM_MODEL = os.getenv("LLM_MODEL", "meta-llama-3.1-8b-instruct").strip()
# ru | en — язык разбора LLM, Telegram и fallback-текста
REPORT_LANG = os.getenv("REPORT_LANG", "ru").strip().lower() or "ru"

# 0 = run once; >0 = repeat analysis every N hours
try:
    LOOP_HOURS = float(os.getenv("LOOP_HOURS", "0") or "0")
except ValueError:
    LOOP_HOURS = 0.0


def apply_cli_overrides(
    logs: str | None = None,
    cvss: float | None = None,
    report_format: str | None = None,
) -> None:
    """Runtime overrides from argparse (block B)."""
    global LOGS_PATH, CVSS_THRESHOLD, REPORT_FORMAT
    if logs:
        LOGS_PATH = Path(logs)
    if cvss is not None:
        CVSS_THRESHOLD = float(cvss)
    if report_format:
        REPORT_FORMAT = report_format.strip().lower()
