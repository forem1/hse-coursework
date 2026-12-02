import time
from pathlib import Path

import requests

import config


def _api(method: str, token: str, **params):
    url = f"https://api.telegram.org/bot{token}/{method}"
    r = requests.post(url, json=params, timeout=30)
    r.raise_for_status()
    return r.json()


def _send_photos(token: str, chat_id: str, charts: list[Path], lang: str) -> int:
    sent = 0
    for path in charts:
        if not path or not Path(path).exists():
            continue
        path = Path(path)
        if lang == "ru":
            caption = f"График: {path.name}"
        else:
            caption = f"Chart: {path.name}"
        url = f"https://api.telegram.org/bot{token}/sendPhoto"
        with path.open("rb") as f:
            r = requests.post(
                url,
                data={"chat_id": chat_id, "caption": caption},
                files={"photo": (path.name, f, "image/png")},
                timeout=60,
            )
        if r.status_code == 200:
            sent += 1
        else:
            print(f"[TG] photo {path.name} failed: {r.status_code}")
    return sent


def send_with_ack(
    text: str,
    wait: bool = True,
    retry_seconds: int | None = None,
    max_retries: int | None = None,
    lang: str = "ru",
    charts: list[Path] | None = None,
) -> dict:
    token = config.TELEGRAM_BOT_TOKEN
    chat_id = config.TELEGRAM_CHAT_ID
    retry_seconds = retry_seconds if retry_seconds is not None else config.TG_RETRY_SECONDS
    max_retries = max_retries if max_retries is not None else config.TG_MAX_RETRIES
    lang = (lang or "ru").lower()
    charts = charts or []

    if not token or not chat_id:
        print("[TG] skip - no TELEGRAM_BOT_TOKEN / TELEGRAM_CHAT_ID")
        return {"sent": False, "acked": False, "reason": "missing_env"}

    # bot API has no read receipts, so ACK via callback button
    ack_data = f"ack_{int(time.time())}"
    btn = "Подтвердил" if lang == "ru" else "Confirm"
    keyboard = {
        "inline_keyboard": [[{"text": btn, "callback_data": ack_data}]]
    }

    def send_once(attempt: int) -> int:
        if attempt == 1:
            body = text
        elif lang == "ru":
            body = f"[повтор {attempt}/{max_retries}]\n{text}"
        else:
            body = f"[retry {attempt}/{max_retries}]\n{text}"
        data = _api(
            "sendMessage",
            token,
            chat_id=chat_id,
            text=body[:4000],
            reply_markup=keyboard,
        )
        return data["result"]["message_id"]

    try:
        offset_data = _api("getUpdates", token, timeout=0)
        offset = 0
        for u in offset_data.get("result") or []:
            offset = max(offset, u["update_id"] + 1)

        send_once(1)
        photos = _send_photos(token, chat_id, charts, lang)
        if photos:
            print(f"[TG] charts sent: {photos}")

        print("[TG] sent, waiting for button..." if wait else "[TG] sent")
        if not wait:
            return {"sent": True, "acked": False, "photos": photos, "reason": "no_wait"}

        for attempt in range(1, max_retries + 1):
            deadline = time.time() + retry_seconds
            while time.time() < deadline:
                updates = _api(
                    "getUpdates",
                    token,
                    offset=offset,
                    timeout=10,
                    allowed_updates=["callback_query"],
                )
                for u in updates.get("result") or []:
                    offset = max(offset, u["update_id"] + 1)
                    cq = u.get("callback_query") or {}
                    if cq.get("data") == ack_data:
                        try:
                            _api(
                                "answerCallbackQuery",
                                token,
                                callback_query_id=cq["id"],
                                text="ok",
                            )
                        except requests.RequestException:
                            pass
                        print("[TG] acked")
                        return {
                            "sent": True,
                            "acked": True,
                            "photos": photos,
                            "attempts": attempt,
                        }
                time.sleep(2)

            if attempt < max_retries:
                print(f"[TG] no ack, resend {attempt + 1}/{max_retries}")
                send_once(attempt + 1)

        print("[TG] no ack after retries")
        return {
            "sent": True,
            "acked": False,
            "photos": photos,
            "attempts": max_retries,
        }
    except requests.RequestException as e:
        reason = str(e)
        if token:
            reason = reason.replace(token, "<token>")
        print(f"[TG] error: {reason}")
        return {"sent": False, "acked": False, "reason": reason}
