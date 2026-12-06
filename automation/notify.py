#!/usr/bin/env python3
"""Send an alert to Telegram. Hook for alert_watcher.py --exec.

    python3 automation/alert_watcher.py --min warning \
        --exec "python3 automation/notify.py"

alert_watcher.py gives the alert as JSON on standard input; this script turns
it into a Telegram message. Every alert is also appended to
logs/notifications.log, even when Telegram is not configured or unreachable.

Settings (environment variables win over the file):
    TELEGRAM_BOT_TOKEN, TELEGRAM_CHAT_ID
    or the file config/telegram.json:
        {"bot_token": "123456:ABC...", "chat_id": "123456789"}
    Keep that file private: it is listed in .gitignore.

Other uses:
    python3 automation/notify.py --test      send a test message
    python3 automation/notify.py --dry-run   print the message, send nothing
    python3 automation/notify.py --getid     show the chat id (after you
                                             have sent a message to the bot)

Uses the Python standard library only.
"""
import argparse
import html
import json
import os
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CONFIG_PATH = os.path.join(ROOT, "config", "telegram.json")
LOG_PATH = os.path.join(ROOT, "logs", "notifications.log")
API = "https://api.telegram.org/bot%s/%s"
TIMEOUT_S = 8          # alert_watcher.py gives a hook 15 s at most

ICONS = {"info": "ℹ️", "warning": "⚠️", "critical": "🚨"}


def load_settings():
    """Return (token, chat_id); either may be empty."""
    token = os.environ.get("TELEGRAM_BOT_TOKEN", "").strip()
    chat_id = os.environ.get("TELEGRAM_CHAT_ID", "").strip()
    if not (token and chat_id):
        try:
            with open(CONFIG_PATH, "r", encoding="utf-8") as handle:
                data = json.load(handle)
            token = token or str(data.get("bot_token", "")).strip()
            chat_id = chat_id or str(data.get("chat_id", "")).strip()
        except (OSError, ValueError):
            pass
    return token, chat_id


def format_message(alert):
    """Telegram message (HTML) for one alert."""
    severity = alert.get("severity", "info")
    lines = [
        "%s <b>%s</b>  (%s)" % (ICONS.get(severity, ""),
                                html.escape(str(alert.get("type", "?"))),
                                html.escape(severity)),
        html.escape(str(alert.get("message", ""))),
    ]
    if alert.get("time"):
        lines.append("<i>%s</i>" % html.escape(str(alert["time"])))
    return "\n".join(lines)


def plain(alert):
    return "%s  %-8s %-18s %s" % (alert.get("time", "?"),
                                  alert.get("severity", "info"),
                                  alert.get("type", "?"),
                                  alert.get("message", ""))


def write_log(line):
    try:
        os.makedirs(os.path.dirname(LOG_PATH), exist_ok=True)
        with open(LOG_PATH, "a", encoding="utf-8") as handle:
            handle.write(line + "\n")
    except OSError:
        pass


def telegram(token, method, params=None):
    """Call the Telegram Bot API. Returns the decoded JSON answer."""
    data = urllib.parse.urlencode(params or {}).encode()
    request = urllib.request.Request(API % (token, method), data=data)
    with urllib.request.urlopen(request, timeout=TIMEOUT_S) as answer:
        return json.loads(answer.read().decode("utf-8"))


def send(token, chat_id, text):
    """Send one message. Returns None when sent, else an error text."""
    try:
        answer = telegram(token, "sendMessage", {
            "chat_id": chat_id, "text": text, "parse_mode": "HTML",
            "disable_web_page_preview": "true"})
    except urllib.error.HTTPError as exc:
        try:
            detail = json.loads(exc.read().decode("utf-8")).get(
                "description", "")
        except (OSError, ValueError):
            detail = ""
        return "Telegram refused (HTTP %d): %s" % (exc.code, detail)
    except (urllib.error.URLError, OSError, ValueError) as exc:
        return "cannot reach Telegram: %s" % exc
    return None if answer.get("ok") else "Telegram error: %s" % answer


def get_id(token):
    """Print the chat ids of the messages the bot has received."""
    try:
        answer = telegram(token, "getUpdates")
    except (urllib.error.URLError, OSError, ValueError) as exc:
        print("cannot reach Telegram: %s" % exc)
        return 1
    seen = {}
    for update in answer.get("result", []):
        message = update.get("message") or update.get("channel_post") or {}
        chat = message.get("chat") or {}
        if "id" in chat:
            seen[chat["id"]] = chat.get("first_name") or chat.get(
                "title") or chat.get("username") or "?"
    if not seen:
        print("No message found. Open your bot in Telegram, press Start, "
              "send it any text, then run this again.")
        return 1
    for chat_id, name in seen.items():
        print("chat_id = %s   (%s)" % (chat_id, name))
    return 0


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--test", action="store_true",
                        help="send a test message")
    parser.add_argument("--dry-run", action="store_true",
                        help="print the message instead of sending it")
    parser.add_argument("--getid", action="store_true",
                        help="show the chat id of the people who wrote to "
                             "the bot")
    args = parser.parse_args()
    token, chat_id = load_settings()

    if args.getid:
        if not token:
            print("No bot token: see config/telegram.json or "
                  "TELEGRAM_BOT_TOKEN.")
            return 1
        return get_id(token)

    if args.test:
        alert = {"type": "TEST", "severity": "info",
                 "message": "Telegram notifications work.",
                 "time": time.strftime("%Y-%m-%dT%H:%M:%S")}
    else:
        raw = sys.stdin.read()
        try:
            alert = json.loads(raw)
            if not isinstance(alert, dict):
                raise ValueError("not an object")
        except ValueError:
            print("notify.py: expected one alert as JSON on standard input "
                  "(use --test to try it by hand)", file=sys.stderr)
            return 2

    write_log(plain(alert))
    text = format_message(alert)

    if args.dry_run:
        print(text)
        return 0
    if not (token and chat_id):
        print("notify.py: Telegram is not configured (token or chat id "
              "missing); alert only logged", file=sys.stderr)
        return 1
    error = send(token, chat_id, text)
    if error:
        print("notify.py: %s" % error, file=sys.stderr)
        write_log("  (not sent: %s)" % error)
        return 1
    if args.test:
        print("Test message sent.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
