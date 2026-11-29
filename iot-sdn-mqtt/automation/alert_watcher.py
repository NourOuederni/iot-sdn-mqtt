#!/usr/bin/env python3
"""Follow the controller's alerts live, like 'tail -f' but readable.

    python3 automation/alert_watcher.py                  # follow
    python3 automation/alert_watcher.py --once           # print and exit
    python3 automation/alert_watcher.py --min warning    # hide 'info'
    python3 automation/alert_watcher.py --exec ./notify.sh

--exec runs a command for every alert shown, with the alert as JSON on its
standard input: the hook for a mail, a chat message or a desktop notification.
"""
import argparse
import json
import os
import subprocess
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEFAULT_PATH = os.path.join(ROOT, "logs", "alerts.jsonl")
LEVELS = {"info": 0, "warning": 1, "critical": 2}
COLOURS = {"info": "", "warning": "\033[33m", "critical": "\033[1;31m"}


def show(alert, colour, command):
    severity = alert.get("severity", "info")
    start = COLOURS.get(severity, "") if colour else ""
    end = "\033[0m" if start else ""
    print("%s%s  %-8s %-18s %s%s" % (start, alert.get("time", "?"), severity,
                                     alert.get("type", "?"),
                                     alert.get("message", ""), end),
          flush=True)
    if command:
        try:
            subprocess.run(command, shell=True, input=json.dumps(alert),
                           text=True, timeout=15)
        except (OSError, subprocess.SubprocessError) as exc:
            print("  (hook failed: %s)" % exc, flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--file", default=DEFAULT_PATH)
    parser.add_argument("--min", default="info", choices=list(LEVELS),
                        help="lowest severity to show")
    parser.add_argument("--once", action="store_true",
                        help="print what is already there, then exit")
    parser.add_argument("--exec", dest="command",
                        help="command to run for each alert")
    args = parser.parse_args()
    colour = sys.stdout.isatty()
    position = 0
    pending = ""
    try:
        while True:
            if os.path.exists(args.file):
                if os.path.getsize(args.file) < position:
                    position, pending = 0, ""    # file was recreated
                with open(args.file, "r", encoding="utf-8") as handle:
                    handle.seek(position)
                    pending += handle.read()
                    position = handle.tell()
                *lines, pending = pending.split("\n")
                for line in lines:
                    try:
                        alert = json.loads(line)
                    except ValueError:
                        continue
                    if LEVELS.get(alert.get("severity"), 0) >= LEVELS[args.min]:
                        show(alert, colour, args.command)
            elif args.once:
                print("no alert file yet: %s" % args.file)
            if args.once:
                return 0
            time.sleep(1)
    except KeyboardInterrupt:
        return 0


if __name__ == "__main__":
    sys.exit(main())
