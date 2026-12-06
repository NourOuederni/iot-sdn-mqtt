#!/usr/bin/env python3
"""Simulated IoT sensor: publishes JSON measurements to an MQTT topic.

Normal sensor :  sensor.py --host 10.0.0.3 --topic iot/room1/temperature
Encrypted:       sensor.py --host 10.0.0.3 --tls --topic ...   (port 8883)
High-rate load:  sensor.py --host 10.0.0.3 --topic ... --rate 1000 --duration 20

Each message carries the sending time, so the subscriber can compute latency.
Exit code: 0 = sent, 2 = could not connect to the broker.
"""
import argparse
import json
import random
import signal
import sys
import threading
import time

from common import (add_tls_arguments, make_client, resolve_port,
                    succeeded)


def main():
    parser = argparse.ArgumentParser(description="Simulated MQTT sensor")
    parser.add_argument("--host", required=True)
    parser.add_argument("--port", type=int,
                        help="default 1883, or 8883 with --tls")
    parser.add_argument("--user")
    parser.add_argument("--password")
    parser.add_argument("--topic", required=True)
    parser.add_argument("--sensor-id", default="sensor")
    parser.add_argument("--interval", type=float, default=1.0,
                        help="seconds between messages (default 1)")
    parser.add_argument("--rate", type=float,
                        help="messages per second; overrides --interval")
    parser.add_argument("--count", type=int, default=0,
                        help="stop after this many messages (0 = no limit)")
    parser.add_argument("--duration", type=float, default=0,
                        help="stop after this many seconds (0 = no limit)")
    parser.add_argument("--qos", type=int, default=0, choices=[0, 1])
    parser.add_argument("--pad", type=int, default=0,
                        help="extra payload bytes, to make messages bigger")
    add_tls_arguments(parser)
    args = parser.parse_args()
    port = resolve_port(args)

    interval = 1.0 / args.rate if args.rate else args.interval
    connected = threading.Event()
    refused = []
    stop = threading.Event()
    signal.signal(signal.SIGTERM, lambda *_: stop.set())
    signal.signal(signal.SIGINT, lambda *_: stop.set())

    def on_connect(client, userdata, flags, reason_code, *extra):
        if succeeded(reason_code):
            connected.set()
        else:
            refused.append(str(reason_code))

    client = make_client("%s-%d" % (args.sensor_id, random.randint(0, 99999)),
                         args.user, args.password,
                         cafile=args.cafile if args.tls else None)
    client.on_connect = on_connect
    try:
        client.connect(args.host, port, keepalive=30)
    except OSError as exc:
        print(json.dumps({"sensor": args.sensor_id, "sent": 0,
                          "error": "connect failed: %s" % exc}), flush=True)
        return 2
    client.loop_start()
    if not connected.wait(8):
        client.loop_stop()
        reason = refused[0] if refused else "no answer from the broker"
        print(json.dumps({"sensor": args.sensor_id, "sent": 0,
                          "error": "connect failed: %s" % reason}), flush=True)
        return 2

    padding = "x" * args.pad
    sent = 0
    started = time.time()
    next_send = started
    last_info = None
    while not stop.is_set():
        now = time.time()
        if args.count and sent >= args.count:
            break
        if args.duration and now - started >= args.duration:
            break
        if now < next_send:
            stop.wait(min(next_send - now, 0.2))
            continue
        payload = {"sensor": args.sensor_id, "seq": sent, "ts": now,
                   "value": round(random.uniform(18.0, 28.0), 2)}
        if padding:
            payload["pad"] = padding
        last_info = client.publish(args.topic, json.dumps(payload),
                                   qos=args.qos)
        sent += 1
        next_send += interval
        if next_send < now - 1:      # never try to catch up a long stall
            next_send = now

    if last_info is not None:
        try:
            last_info.wait_for_publish(timeout=3)
        except (RuntimeError, ValueError, TypeError):
            time.sleep(0.5)
    client.disconnect()
    client.loop_stop()
    print(json.dumps({"sensor": args.sensor_id, "sent": sent,
                      "seconds": round(time.time() - started, 2)}), flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
