import os
from pathlib import Path

from dotenv import load_dotenv

ROOT = Path(__file__).resolve().parent
load_dotenv(ROOT / ".env")

LOGS_PATH = ROOT / "logs" / "eve.json"
CACHE_DIR = ROOT / "cache"
OUTPUT_DIR = ROOT / "output"

CVSS_THRESHOLD = 7.0
DNS_QUERY_THRESHOLD = 3
VT_IP_LIMIT = 3
VULNERS_QUERY = "openssl"
TG_RETRY_SECONDS = 45
TG_MAX_RETRIES = 5

VT_API_KEY = os.getenv("VT_API_KEY", "").strip()
VULNERS_API_KEY = os.getenv("VULNERS_API_KEY", "").strip()
TELEGRAM_BOT_TOKEN = os.getenv("TELEGRAM_BOT_TOKEN", "").strip()
TELEGRAM_CHAT_ID = os.getenv("TELEGRAM_CHAT_ID", "").strip()
LLM_API_KEY = os.getenv("LLM_API_KEY", "").strip()
LLM_BASE_URL = os.getenv("LLM_BASE_URL", "").strip().rstrip("/")
LLM_MODEL = os.getenv("LLM_MODEL", "").strip()
REPORT_LANG = os.getenv("REPORT_LANG", "ru").strip().lower() or "ru"

# 0 = run once; >0 = repeat analysis every N hours
try:
    LOOP_HOURS = float(os.getenv("LOOP_HOURS", "0") or "0")
except ValueError:
    LOOP_HOURS = 0.0

