#!/usr/bin/env python3
"""Dashboard side: subscribes to MQTT topics and logs every message.

One JSON line per message goes to --out, with the measured latency.
Runs until it receives SIGTERM or Ctrl-C.
"""
import argparse
import json
import signal
import sys
import threading
import time

from common import (add_tls_arguments, make_client, resolve_port,
                    succeeded)


def main():
    parser = argparse.ArgumentParser(description="MQTT subscriber / logger")
    parser.add_argument("--host", required=True)
    parser.add_argument("--port", type=int,
                        help="default 1883, or 8883 with --tls")
    parser.add_argument("--user")
    parser.add_argument("--password")
    parser.add_argument("--topic", default="iot/#")
    parser.add_argument("--out", required=True,
                        help="file that receives one JSON line per message")
    parser.add_argument("--print", action="store_true", dest="echo",
                        help="also print each message")
    add_tls_arguments(parser)
    args = parser.parse_args()
    port = resolve_port(args)

    stop = threading.Event()
    signal.signal(signal.SIGTERM, lambda *_: stop.set())
    signal.signal(signal.SIGINT, lambda *_: stop.set())
    out = open(args.out, "a", buffering=1)

    def on_connect(client, userdata, flags, reason_code, *extra):
        if succeeded(reason_code):
            client.subscribe(args.topic, qos=0)   # again after a reconnect
            print("subscribed to %s" % args.topic, flush=True)
        else:
            print("connection refused: %s" % reason_code, flush=True)

    def on_message(client, userdata, message):
        received = time.time()
        record = {"recv": round(received, 4), "topic": message.topic}
        try:
            payload = json.loads(message.payload.decode())
            record["sensor"] = payload.get("sensor")
            record["seq"] = payload.get("seq")
            record["value"] = payload.get("value")
            if isinstance(payload.get("ts"), (int, float)):
                record["latency_ms"] = round(
                    (received - payload["ts"]) * 1000, 2)
        except (ValueError, AttributeError):
            record["raw"] = message.payload[:80].decode(errors="replace")
        out.write(json.dumps(record) + "\n")
        if args.echo:
            print(json.dumps(record), flush=True)

    client = make_client("dashboard", args.user, args.password,
                         cafile=args.cafile if args.tls else None)
    client.on_connect = on_connect
    client.on_message = on_message
    client.reconnect_delay_set(min_delay=1, max_delay=5)
    while not stop.is_set():
        try:
            client.connect(args.host, port, keepalive=30)
            break
        except OSError as exc:
            print("broker not reachable yet: %s" % exc, flush=True)
            stop.wait(2)
    client.loop_start()
    stop.wait()
    client.disconnect()
    client.loop_stop()
    out.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
