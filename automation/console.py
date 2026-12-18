#!/usr/bin/env python3
"""Control console: an animated, full-screen live view of the lab.

    python3 automation/console.py            # then open http://localhost:8090
    python3 automation/console.py --port 9000

Run it in a second terminal while 'sudo make deploy' or 'sudo make test' is
running. It needs no root. Monitoring is read-only; scenario buttons send
named actions to automation/control.py, started by 'sudo make deploy'.
One file, Python standard library only, no internet needed.
"""
import argparse
import csv
import json
import os
import sys
import threading
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TOPOLOGY_PATH = os.path.join(ROOT, "config", "topology.json")
POLICY_PATH = os.path.join(ROOT, "config", "policy.json")
ALERTS_PATH = os.path.join(ROOT, "logs", "alerts.jsonl")
STATS_PATH = os.path.join(ROOT, "logs", "stats.csv")
RECEIVED_PATH = os.path.join(ROOT, "logs", "received.jsonl")

TEST_SENSOR_PREFIXES = ("burst-", "acl-", "after-")
CONTROL_URL = "http://127.0.0.1:8091"


# ----------------------------------------------------------------------
# Reading the files
# ----------------------------------------------------------------------
def read_json(path, default=None):
    try:
        with open(path, "r", encoding="utf-8") as handle:
            return json.load(handle)
    except (OSError, ValueError):
        return default


def tail_lines(path, max_bytes=200000):
    """The last complete lines of a file (the whole file when it is small)."""
    try:
        size = os.path.getsize(path)
        with open(path, "rb") as handle:
            if size > max_bytes:
                handle.seek(size - max_bytes)
                handle.readline()          # drop the line cut in the middle
            text = handle.read().decode("utf-8", errors="replace")
    except OSError:
        return []
    return text.splitlines()


def read_jsonl(path, max_bytes=400000):
    records = []
    for line in tail_lines(path, max_bytes):
        try:
            records.append(json.loads(line))
        except ValueError:
            pass
    return records


def controller_running():
    """True when the lab's controller process exists (Linux /proc)."""
    try:
        pids = [p for p in os.listdir("/proc") if p.isdigit()]
    except OSError:
        return False
    for pid in pids:
        try:
            with open("/proc/%s/cmdline" % pid, "rb") as handle:
                if b"run_controller.py" in handle.read():
                    return True
        except OSError:
            continue
    return False


# ----------------------------------------------------------------------
# Building the picture
# ----------------------------------------------------------------------
def port_names(topology):
    """Map each switch port name to what is plugged into it.

    Mininet numbers the ports of a switch in the order the links are created:
    first the hosts, in the order of topology.json, then the switch links.
    """
    count = {name: 0 for name in topology["switches"]}
    ports = {}
    for name, host in topology["hosts"].items():
        count[host["switch"]] += 1
        ports["%s-eth%d" % (host["switch"], count[host["switch"]])] = name
    for index, link in enumerate(topology.get("switch_links", [])):
        for side in (link["a"], link["b"]):
            count[side] += 1
            ports["%s-eth%d" % (side, count[side])] = "link%d" % index
    return ports


def latest_rates(policy, now):
    """Per source: current MQTT rate and a short history, from stats.csv."""
    rows = []
    for row in csv.reader(tail_lines(STATS_PATH)):
        if len(row) < 11 or row[3] != "mqtt":
            continue
        try:
            rows.append((float(row[0]), row[2], row[4],
                         float(row[9]), float(row[10])))
        except ValueError:
            continue
    if not rows:
        return {}
    reference = min(row[1] for row in rows)   # count traffic on one switch
    fresh = 3 * float(policy.get("poll_interval_s", 2)) + 2
    rates = {}
    for epoch, dpid, src, pps, bps in rows:
        if dpid != reference:
            continue
        entry = rates.setdefault(src, {"pps": 0.0, "bps": 0.0, "spark": []})
        entry["spark"].append(round(pps, 1))
        if now - epoch <= fresh:
            entry["pps"], entry["bps"] = round(pps, 1), round(bps)
        else:
            entry["pps"], entry["bps"] = 0.0, 0.0
    for entry in rates.values():
        entry["spark"] = entry["spark"][-40:]
    return rates


def latest_messages(now):
    """Per sensor id: the last message and how many arrived in 10 s."""
    last, recent = {}, {}
    for record in read_jsonl(RECEIVED_PATH, 120000):
        sensor = record.get("sensor")
        if not sensor:
            continue
        last[sensor] = record
        if now - record.get("recv", 0) <= 10:
            recent[sensor] = recent.get(sensor, 0) + 1
    return last, recent


def build_state():
    now = time.time()
    topology = read_json(TOPOLOGY_PATH)
    policy = read_json(POLICY_PATH)
    if not topology or not policy:
        return {"error": "cannot read config/topology.json or "
                         "config/policy.json", "time": now}

    running = controller_running()
    alerts = read_jsonl(ALERTS_PATH)
    for index in range(len(alerts) - 1, -1, -1):   # this run only
        if alerts[index].get("type") == "CONTROLLER_START":
            alerts = alerts[index:]
            break

    ports = port_names(topology)
    port_down, extra_ports = {}, []
    switch_up, blocked_until, denied_at = {}, {}, {}
    for alert in alerts:
        kind, port = alert.get("type"), alert.get("port")
        if kind == "LINK_DOWN":
            port_down[port] = True
        elif kind == "LINK_UP":
            port_down[port] = False
        elif kind == "PORT_ADDED" and port not in ports:
            if port not in extra_ports:
                extra_ports.append(port)
        elif kind == "PORT_REMOVED":
            port_down[port] = True
            if port in extra_ports:
                extra_ports.remove(port)
                port_down.pop(port, None)
        elif kind == "SWITCH_CONNECTED":
            switch_up[alert.get("dpid")] = True
        elif kind == "SWITCH_DISCONNECTED":
            switch_up[alert.get("dpid")] = False
        elif kind == "RATE_BLOCK":
            blocked_until[alert.get("src")] = alert.get("epoch", 0) + alert.get(
                "block_duration_s", policy.get("block_duration_s", 30))
        elif kind == "UNBLOCK":
            blocked_until.pop(alert.get("src"), None)
        elif kind == "ACL_DENY":
            denied_at[alert.get("src")] = alert.get("epoch", 0)

    down_things = {ports[p] for p, down in port_down.items()
                   if down and p in ports}
    whitelist = list(policy.get("whitelist", []))
    rates = latest_rates(policy, now) if running else {}
    last_msg, recent_msg = latest_messages(now) if running else ({}, {})

    hosts = []
    known_ips = set()
    known_users = set()
    for name, info in topology["hosts"].items():
        known_ips.add(info["ip"])
        if info.get("mqtt_user"):
            known_users.add(info["mqtt_user"])
        hosts.append({"name": name, "ip": info["ip"],
                      "role": info.get("role", "host"),
                      "switch": info["switch"],
                      "user": info.get("mqtt_user"), "dynamic": False})

    # Hosts plugged in while the lab runs (addsensor): a port that is not in
    # topology.json, paired with a whitelisted address that is not either.
    extra_ips = [ip for ip in whitelist if ip not in known_ips]
    extra_users = [s for s in recent_msg if s not in known_users
                   and not s.startswith(TEST_SENSOR_PREFIXES)]
    if running:
        for index, port in enumerate(extra_ports):
            ip = extra_ips[index] if index < len(extra_ips) else "?"
            hosts.append({
                "name": "h" + ip.split(".")[-1] if ip != "?" else port,
                "ip": ip, "role": "sensor", "switch": port.split("-")[0],
                "user": extra_users[index] if index < len(extra_users)
                else None, "dynamic": True, "port": port})

    for host in hosts:
        ip = host["ip"]
        host["authorised"] = ip in whitelist
        host["is_broker"] = host["role"] == "broker"
        remaining = blocked_until.get(ip, 0) - now
        host["blocked_for"] = int(remaining) + 1 if running and remaining > 0 \
            else 0
        host["denied"] = bool(running and now - denied_at.get(ip, 0) < 20)
        if host["dynamic"]:
            host["link"] = "down" if port_down.get(host["port"]) else "up"
        else:
            host["link"] = "down" if host["name"] in down_things else "up"
        rate = rates.get(ip, {})
        host["pps"] = rate.get("pps", 0.0)
        host["bps"] = rate.get("bps", 0.0)
        host["spark"] = rate.get("spark", [])
        message = last_msg.get(host["user"]) if host["user"] else None
        if message and now - message.get("recv", 0) <= 10:
            host["last"] = {"value": message.get("value"),
                            "latency_ms": message.get("latency_ms"),
                            "topic": message.get("topic")}
        if host["role"] == "subscriber":
            host["received_10s"] = sum(recent_msg.values())

    switches = []
    for index, name in enumerate(topology["switches"]):
        digits = "".join(ch for ch in name if ch.isdigit())
        dpid = int(digits) if digits else index + 1
        switches.append({"name": name,
                         "connected": bool(running and switch_up.get(dpid))})

    links = []
    for index, link in enumerate(topology.get("switch_links", [])):
        label = ", ".join(str(v) for v in (
            "%s Mbit/s" % link["bw_mbit"] if link.get("bw_mbit") else None,
            link.get("delay")) if v)
        links.append({"a": link["a"], "b": link["b"], "label": label,
                      "state": "down" if "link%d" % index in down_things
                      else "up"})

    shown = [a for a in alerts if a.get("type") != "CONTROLLER_START"]
    return {
        "time": now,
        "running": running,
        "controller": topology["controller"],
        "switches": switches,
        "hosts": hosts,
        "links": links,
        "policy": {
            "broker_ip": policy.get("broker_ip"),
            "mqtt_ports": policy.get("mqtt_ports", []),
            "whitelist": whitelist,
            "threshold_pps": policy.get("threshold_pps"),
            "threshold_bytes_per_s": policy.get("threshold_bytes_per_s"),
            "block_duration_s": policy.get("block_duration_s"),
        },
        "counts": {
            "warning": sum(1 for a in shown if a.get("severity") == "warning"),
            "critical": sum(1 for a in shown
                            if a.get("severity") == "critical"),
            "blocked": sum(1 for h in hosts if h["blocked_for"]),
        },
        "alerts": shown[-14:][::-1],
    }



# ----------------------------------------------------------------------
# Extra figures for the console
# ----------------------------------------------------------------------
def count_lines(path):
    total = 0
    try:
        with open(path, "rb") as handle:
            while True:
                chunk = handle.read(1 << 20)
                if not chunk:
                    break
                total += chunk.count(b"\n")
    except OSError:
        pass
    return total


def control_call(path, payload=None, timeout=0.6):
    """Talk to the scenario service started by 'sudo make deploy'."""
    data = json.dumps(payload).encode() if payload is not None else None
    request = urllib.request.Request(
        CONTROL_URL + path, data=data,
        headers={"X-Lab-Control": "1", "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(request, timeout=timeout) as reply:
            return json.loads(reply.read().decode())
    except (OSError, ValueError, urllib.error.URLError):
        return None


def extend_state(state):
    """Add what the console shows beyond the topology: totals, tape, flows."""
    if "error" in state:
        return state
    now, running = state["time"], state["running"]
    policy = read_json(POLICY_PATH, {})

    records = read_jsonl(RECEIVED_PATH, 160000) if running else []
    latencies = [r["latency_ms"] for r in records
                 if isinstance(r.get("latency_ms"), (int, float))]
    recent = latencies[-200:]
    stats = {}
    if recent:
        ordered = sorted(recent)
        stats = {"last": recent[-1], "avg": sum(recent) / len(recent),
                 "p95": ordered[int(0.95 * (len(ordered) - 1))],
                 "max": ordered[-1]}
    state["lat"] = [round(v, 2) for v in latencies[-120:]]
    state["latstats"] = stats
    state["total"] = count_lines(RECEIVED_PATH) if running else 0
    state["msg_rate"] = sum(1 for r in records
                            if now - r.get("recv", 0) <= 10) / 10.0
    state["tape"] = [{
        "t": time.strftime("%H:%M:%S", time.localtime(r.get("recv", 0))),
        "topic": r.get("topic"), "sensor": r.get("sensor"),
        "seq": r.get("seq"), "value": r.get("value"),
        "latency_ms": r.get("latency_ms")} for r in records[-14:]][::-1]

    fresh = 3 * float(policy.get("poll_interval_s", 2)) + 2
    latest = {}
    if running:
        for row in csv.reader(tail_lines(STATS_PATH)):
            if len(row) < 11:
                continue
            try:
                epoch = float(row[0])
                entry = {"dpid": row[2], "kind": row[3], "src": row[4],
                         "dst": row[5], "port": row[6],
                         "packets": int(row[7]), "pps": float(row[9])}
            except ValueError:
                continue
            if now - epoch <= fresh:
                latest[(row[2], row[3], row[4], row[5], row[6])] = entry
    order = {"rate_block": 0, "acl_deny": 1, "mqtt": 2, "icmp": 3, "other": 4}
    flows = sorted(latest.values(),
                   key=lambda f: (order.get(f["kind"], 9), -f["pps"]))
    state["flows"] = flows[:12]
    state["drop_rules"] = sum(1 for f in flows
                              if f["kind"] in ("acl_deny", "rate_block"))

    state["control"] = (control_call("/status") if running else None) \
        or {"available": False}

    state["uptime"] = 0
    if running:
        for alert in reversed(read_jsonl(ALERTS_PATH)):
            if alert.get("type") == "CONTROLLER_START":
                state["uptime"] = max(0, now - alert.get("epoch", now))
                break
    return state


# ----------------------------------------------------------------------
# The page
# ----------------------------------------------------------------------
PAGE = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>IoT SDN // control console</title>
<style>
:root {
  --bg: #060a12; --panel: #0a111e; --line: #17253d; --line2: #22365a;
  --ink: #cfdcf0; --dim: #62779a; --faint: #33486b;
  --green: #37e39a; --red: #ff4d6a; --amber: #ffc145; --cyan: #4cc9f0;
  --blue: #5b8cff; --violet: #b08cff;
  --mono: "JetBrains Mono", "DejaVu Sans Mono", "Ubuntu Mono", ui-monospace, Menlo, Consolas, monospace;
}
* { box-sizing: border-box; }
html, body { margin: 0; background: var(--bg); color: var(--ink);
  font: 11px/1.35 var(--mono); letter-spacing: .02em; }
#app { max-width: 1500px; margin: 0 auto; padding: 8px 10px 14px; display: grid; gap: 8px; }
.top { display: flex; align-items: center; gap: 14px; flex-wrap: wrap; padding: 2px 2px 0; }
.brand { font-size: 14px; font-weight: 700; letter-spacing: .12em; color: #fff; }
.brand span { color: var(--cyan); }
.sub { color: var(--dim); text-transform: uppercase; letter-spacing: .14em; font-size: 10px; }
.chips { margin-left: auto; display: flex; gap: 14px; align-items: baseline; flex-wrap: wrap; }
.chip { color: var(--dim); text-transform: uppercase; font-size: 10px; letter-spacing: .1em; }
.chip b { color: #fff; font-size: 12px; margin-left: 5px; font-variant-numeric: tabular-nums; }
.chip b.g { color: var(--green); } .chip b.r { color: var(--red); } .chip b.a { color: var(--amber); }
#clock { color: #fff; font-size: 13px; font-weight: 700; font-variant-numeric: tabular-nums; }
.badge { padding: 1px 7px; border: 1px solid; font-size: 10px; letter-spacing: .14em; font-weight: 700; }
.badge.on { color: var(--green); border-color: var(--green); background: rgba(55,227,154,.08); }
.badge.off { color: var(--dim); border-color: var(--faint); }
.dot { display: inline-block; width: 6px; height: 6px; border-radius: 50%; background: currentColor;
  margin-right: 6px; vertical-align: 1px; }
.ticker { overflow: hidden; white-space: nowrap; border-top: 1px solid var(--line);
  border-bottom: 1px solid var(--line); padding: 3px 0; color: var(--dim);
  text-transform: uppercase; letter-spacing: .14em; font-size: 10px; }
.ticker > div { display: inline-block; padding-left: 100%; }
.ticker b { color: var(--amber); font-weight: 700; } .ticker i { color: var(--red); font-style: normal; font-weight: 700; }
.ticker em { color: var(--green); font-style: normal; }
.scn { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; min-height: 26px; }
.scn #scnB { display: flex; gap: 6px; flex-wrap: wrap; }
.scn button { font: 700 10px var(--mono); letter-spacing: .1em; text-transform: uppercase; color: var(--ink);
  background: var(--panel); border: 1px solid var(--line2); padding: 5px 10px; cursor: pointer; transition: background .15s, box-shadow .15s; }
.scn button.r { border-color: rgba(255,77,106,.7); color: var(--red); }
.scn button.a { border-color: rgba(255,193,69,.7); color: var(--amber); }
.scn button.g { border-color: rgba(55,227,154,.7); color: var(--green); }
.scn button:hover:not(:disabled) { background: #121d33; box-shadow: 0 0 10px rgba(76,201,240,.25); }
.scn button:focus-visible { outline: 2px solid var(--cyan); outline-offset: 2px; }
.scn button:disabled { opacity: .38; cursor: not-allowed; }
.scn button.run { opacity: 1; animation: pulse 0.8s ease-in-out infinite; }
#toast { margin-left: auto; font-weight: 700; letter-spacing: .06em; }
#toast.ok { color: var(--green); } #toast.bad { color: var(--red); }
.row { display: grid; gap: 8px; }
.r1 { grid-template-columns: minmax(230px, 3fr) minmax(280px, 4fr) minmax(380px, 6fr); }
.r3 { grid-template-columns: minmax(0, 1fr) minmax(0, 1fr); }
.col { display: grid; gap: 8px; grid-template-rows: auto 1fr; min-width: 0; }
.p { background: var(--panel); border: 1px solid var(--line); padding: 7px 9px 8px; min-width: 0;
  position: relative; }
.p::before, .p::after { content: ""; position: absolute; width: 7px; height: 7px; border: 1px solid var(--line2); }
.p::before { top: -1px; left: -1px; border-right: 0; border-bottom: 0; }
.p::after { bottom: -1px; right: -1px; border-left: 0; border-top: 0; }
h3 { margin: 0 0 6px; font-size: 10px; font-weight: 700; letter-spacing: .16em; color: #e8f0ff;
  text-transform: uppercase; display: flex; gap: 8px; align-items: baseline; white-space: nowrap; overflow: hidden; }
h3::before { content: "\25C6"; color: var(--cyan); font-size: 8px; }
h3 small { color: var(--dim); font-weight: 400; letter-spacing: .1em; font-size: 9.5px; overflow: hidden; text-overflow: ellipsis; }
h3 .live { margin-left: auto; color: var(--green); font-size: 9px; }
canvas { display: block; width: 100%; }
.lbl { color: var(--dim); text-transform: uppercase; font-size: 9.5px; letter-spacing: .12em; }
.hero .big { font-size: 46px; line-height: 1.05; font-weight: 700; color: var(--green);
  letter-spacing: .02em; font-variant-numeric: tabular-nums; text-shadow: 0 0 18px rgba(55,227,154,.35); margin: 2px 0 2px; }
.hero.off .big { color: var(--faint); text-shadow: none; }
.kv { display: grid; grid-template-columns: repeat(3, 1fr); gap: 8px 10px; margin-top: 8px; }
.kv div b { display: block; color: #fff; font-size: 14px; font-variant-numeric: tabular-nums; }
.kv div b.g { color: var(--green); } .kv div b.r { color: var(--red); } .kv div b.a { color: var(--amber); }
.statebox { margin-top: 9px; border: 1px solid var(--line2); padding: 5px 7px; display: flex; gap: 8px; align-items: center; }
.statebox.alarm { border-color: var(--red); background: rgba(255,77,106,.08); color: var(--red); }
.statebox.warn { border-color: var(--amber); background: rgba(255,193,69,.07); color: var(--amber); }
.statebox.ok { border-color: var(--green); background: rgba(55,227,154,.06); color: var(--green); }
#cRate { height: 176px; } #cLat { height: 92px; } #cDet { height: 168px; }
.bars { display: grid; gap: 4px; margin-top: 7px; }
.bar { display: grid; grid-template-columns: 34px 1fr 64px; gap: 7px; align-items: center; }
.bar .tr { height: 7px; background: #101b2e; position: relative; overflow: hidden; }
.bar .tr i { position: absolute; inset: 0 auto 0 0; background: var(--c); transition: width .6s ease; }
.bar .tr::after { content: ""; position: absolute; top: 0; bottom: 0; right: 0; width: 1px; background: var(--red); }
.bar span:last-child { text-align: right; font-variant-numeric: tabular-nums; color: var(--ink); }
.split { display: grid; grid-template-columns: 1fr 112px; gap: 9px; }
.sb { display: grid; gap: 4px; align-content: start; }
.sb div { border-left: 2px solid var(--line2); padding-left: 6px; }
.sb b { display: block; font-size: 13px; color: var(--cyan); font-variant-numeric: tabular-nums; }
table { width: 100%; border-collapse: collapse; font-size: 10.5px; font-variant-numeric: tabular-nums; }
th { text-align: left; color: var(--dim); font-weight: 400; text-transform: uppercase; font-size: 9px;
  letter-spacing: .12em; padding: 0 6px 3px 0; border-bottom: 1px solid var(--line); white-space: nowrap; }
td { padding: 1.5px 6px 1.5px 0; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; max-width: 190px; }
td.n, th.n { text-align: right; padding-right: 0; }
tr.new td { animation: rowin 1.2s ease-out; }
@keyframes rowin { from { background: rgba(76,201,240,.28); } to { background: transparent; } }
.k-mqtt { color: var(--green); } .k-icmp { color: var(--cyan); } .k-other { color: var(--dim); }
.k-acl_deny { color: var(--amber); } .k-rate_block { color: var(--red); font-weight: 700; }
.core { padding: 7px 0 0; height: 520px; overflow: hidden; }
.core h3 { padding: 0 9px; position: relative; z-index: 2; }
#cCore { position: absolute; inset: 0; height: 100%; }
.left, .right { position: absolute; top: 30px; bottom: 10px; z-index: 2; display: flex; flex-direction: column; }
.left { left: 9px; width: 216px; justify-content: space-around; }
.right { right: 9px; width: 236px; gap: 5px; overflow: hidden; }
.hc { border-top: 1px solid var(--c); padding: 3px 0 0; position: relative; }
.hc .hd { display: flex; gap: 6px; align-items: baseline; }
.hc .hd b { color: var(--c); font-size: 12px; }
.hc .hd span { color: var(--dim); text-transform: uppercase; font-size: 9px; letter-spacing: .1em; }
.hc .hd em { margin-left: auto; font-style: normal; color: #fff; font-variant-numeric: tabular-nums; }
.hc .st { font-size: 9.5px; text-transform: uppercase; letter-spacing: .1em; color: var(--dim); }
.hc .st.g { color: var(--green); } .hc .st.r { color: var(--red); font-weight: 700; } .hc .st.a { color: var(--amber); font-weight: 700; }
.hc canvas { height: 24px; margin-top: 1px; }
.hc.blocked { animation: pulse 1s ease-in-out infinite; }
@keyframes pulse { 50% { background: rgba(255,77,106,.14); } }
.ac { border: 1px solid var(--line2); border-left: 3px solid var(--c); padding: 4px 7px; background: rgba(10,17,30,.82); }
.ac .a1 { display: flex; justify-content: space-between; gap: 6px; }
.ac .a1 b { color: var(--c); letter-spacing: .08em; } .ac .a1 span { color: var(--dim); }
.ac .a2 { color: var(--ink); font-size: 10px; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
.ac.new { animation: cardin .9s ease-out; }
@keyframes cardin { from { transform: translateX(26px); opacity: 0; background: rgba(76,201,240,.25); } to { transform: none; opacity: 1; } }
.acl { margin-top: 9px; display: grid; gap: 2px; }
.acl div { display: grid; grid-template-columns: 30px 1fr auto; gap: 8px; border-bottom: 1px solid var(--line); padding: 1px 0; }
.acl div span:nth-child(2) { color: var(--dim); }
.boxes { display: grid; grid-template-columns: repeat(4, 1fr); gap: 6px; margin-top: 8px; }
.boxes div { border: 1px solid var(--line2); padding: 4px 7px; }
.boxes div.g { border-color: rgba(55,227,154,.55); } .boxes div.a { border-color: rgba(255,193,69,.55); }
.boxes div.r { border-color: rgba(255,77,106,.6); }
.boxes b { display: block; font-size: 14px; color: #fff; font-variant-numeric: tabular-nums; }
.foot { color: var(--faint); text-transform: uppercase; letter-spacing: .16em; font-size: 9.5px; text-align: center; }
#err { color: var(--red); }
@media (max-width: 1050px) { .r1, .r3 { grid-template-columns: 1fr; } .right { display: none; } }
@media (prefers-reduced-motion: reduce) { .ticker > div { animation: none !important; padding-left: 0; }
  .hc.blocked, tr.new td, .ac.new { animation: none; } }
</style>
</head>
<body>
<div id="app">
  <div class="top">
    <span class="brand">IOT<span>-SDN</span> // MQTT CONTROL</span>
    <span id="mode" class="badge off">CONNECTING</span>
    <span class="sub" id="ctl"></span><span id="err"></span>
    <span class="chips">
      <span class="chip">switches<b id="cSw">-</b></span>
      <span class="chip">core link<b id="cLink">-</b></span>
      <span class="chip">whitelist<b id="cWl">-</b></span>
      <span class="chip">blocked<b id="cBl">-</b></span>
      <span id="clock">--:--:--</span>
    </span>
  </div>
  <div class="ticker"><div id="tick">waiting for data</div></div>

  <div class="scn"><span class="lbl">scenarios</span><span id="scnB"></span><span id="scnH" class="lbl"></span><span id="toast"></span></div>

  <div class="row r1">
    <div class="p hero" id="hero">
      <h3>Delivery <small>messages through the broker, this run</small></h3>
      <div class="lbl">messages delivered</div>
      <div class="big" id="total">0</div>
      <div class="lbl" id="heroSub">&nbsp;</div>
      <div class="kv">
        <div><span class="lbl">msg / s</span><b id="kRate">-</b></div>
        <div><span class="lbl">avg latency</span><b id="kLat">-</b></div>
        <div><span class="lbl">uptime</span><b id="kUp">-</b></div>
        <div><span class="lbl">warnings</span><b id="kWarn" class="a">-</b></div>
        <div><span class="lbl">critical</span><b id="kCrit" class="r">-</b></div>
        <div><span class="lbl">drop rules</span><b id="kDrop">-</b></div>
      </div>
      <div class="statebox" id="sbox"><span class="dot"></span><span id="sboxT">-</span></div>
      <div class="acl" id="acl"></div>
    </div>
    <div class="p">
      <h3>MQTT rate <small>packets/s per host, red line = blocking threshold</small></h3>
      <canvas id="cRate"></canvas>
      <div class="bars" id="bars"></div>
    </div>
    <div class="col">
      <div class="p">
        <h3>End-to-end latency <small>sensor to subscriber, ms</small><span class="live"><span class="dot"></span>LIVE</span></h3>
        <div class="split"><canvas id="cLat"></canvas><div class="sb" id="latS"></div></div>
      </div>
      <div class="p">
        <h3>Flow inspector <small>rules active in the switches</small></h3>
        <table id="flows"></table>
      </div>
    </div>
  </div>

  <div class="p core" id="core">
    <h3>Data plane <small id="coreSub">hosts, switches and the broker core</small></h3>
    <canvas id="cCore"></canvas>
    <div class="left" id="hosts"></div>
    <div class="right" id="alerts"></div>
  </div>

  <div class="row r3">
    <div class="p">
      <h3>Message tape <small>last messages seen by the subscriber</small></h3>
      <table id="tape"></table>
    </div>
    <div class="p">
      <h3>Detection <small>load of each host against the threshold (1.0 = block)</small></h3>
      <canvas id="cDet"></canvas>
      <div class="boxes" id="boxes"></div>
    </div>
  </div>
  <div class="foot" id="foot"></div>
</div>

<script>
"use strict";
const $ = id => document.getElementById(id);
const esc = s => String(s == null ? "" : s).replace(/[&<>"]/g, c => ({"&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;"}[c]));
const css = n => getComputedStyle(document.documentElement).getPropertyValue(n).trim();
const C = {green: css("--green"), red: css("--red"), amber: css("--amber"), cyan: css("--cyan"),
  blue: css("--blue"), violet: css("--violet"), dim: css("--dim"), line: css("--line"), faint: css("--faint")};
const PALETTE = [C.cyan, C.amber, C.violet, C.blue, "#ff9f6e", "#7ee8d6"];
const REDUCED = matchMedia("(prefers-reduced-motion: reduce)").matches;
const DPR = Math.min(window.devicePixelRatio || 1, 1.5);

let S = null;                 // latest state from the server
let hostColor = {};           // host name -> colour
let detHist = {};             // host name -> history of load ratio (client side)
let seenAlerts = new Set(), seenTape = new Set(), firstLoad = true;
let shownTotal = 0, targetTotal = 0;
let anchors = {};             // host name -> {x, y} right edge of its card, in core coordinates

function fit(canvas) {
  const r = canvas.getBoundingClientRect();
  const w = Math.max(10, Math.round(r.width)), h = Math.max(10, Math.round(r.height));
  if (canvas.width !== Math.round(w * DPR) || canvas.height !== Math.round(h * DPR)) {
    canvas.width = Math.round(w * DPR); canvas.height = Math.round(h * DPR);
  }
  const ctx = canvas.getContext("2d");
  ctx.setTransform(DPR, 0, 0, DPR, 0, 0);
  return [ctx, w, h];
}

function rgba(hex, a) {
  const n = parseInt(hex.slice(1), 16);
  return `rgba(${n >> 16 & 255},${n >> 8 & 255},${n & 255},${a})`;
}

function ratioOf(h, p) {
  return Math.max(h.pps / (p.threshold_pps || 1), h.bps / (p.threshold_bytes_per_s || 1));
}

function colorFor(h) {
  if (h.role === "attacker") return C.red;
  if (h.role === "subscriber") return C.green;
  return hostColor[h.name] || C.cyan;
}

// ------------------------------------------------------------------ charts
function lineChart(canvas, series, o) {
  const [ctx, w, h] = fit(canvas);
  ctx.clearRect(0, 0, w, h);
  const padL = 30, padB = 12, pw = w - padL - 4, ph = h - padB - 4;
  let max = o.max || 0;
  series.forEach(s => s.data.forEach(v => { if (v > max) max = v; }));
  if (o.thr) max = Math.max(max, o.thr * 1.25);
  max = max || 1;
  ctx.font = "9px " + css("--mono"); ctx.textBaseline = "middle";
  for (let i = 0; i <= 3; i++) {
    const y = 4 + ph * i / 3;
    ctx.strokeStyle = C.line; ctx.lineWidth = 1; ctx.beginPath(); ctx.moveTo(padL, y + .5); ctx.lineTo(w - 4, y + .5); ctx.stroke();
    ctx.fillStyle = C.dim; ctx.textAlign = "right";
    const v = max * (1 - i / 3);
    ctx.fillText(v >= 100 ? Math.round(v) : v.toFixed(max < 10 ? 1 : 0), padL - 5, y);
  }
  if (o.thr) {
    const y = 4 + ph * (1 - o.thr / max);
    ctx.strokeStyle = C.red; ctx.setLineDash([4, 4]); ctx.beginPath(); ctx.moveTo(padL, y); ctx.lineTo(w - 4, y); ctx.stroke(); ctx.setLineDash([]);
    if (o.shade) { ctx.fillStyle = rgba(C.red, .07); ctx.fillRect(padL, 4, pw, y - 4); }
  }
  series.forEach(s => {
    const n = s.data.length; if (n < 2) return;
    const N = o.points || n;
    ctx.beginPath();
    s.data.forEach((v, i) => {
      const x = padL + pw * (N - n + i) / (N - 1), y = 4 + ph * (1 - Math.min(v, max) / max);
      if (i === 0) ctx.moveTo(x, y);
      else if (o.step) { ctx.lineTo(x, ctx._py); ctx.lineTo(x, y); }
      else ctx.lineTo(x, y);
      ctx._py = y; ctx._px = x;
    });
    ctx.strokeStyle = s.color; ctx.lineWidth = s.width || 1.3; ctx.shadowColor = s.color; ctx.shadowBlur = 5; ctx.stroke(); ctx.shadowBlur = 0;
    if (s.fill) { ctx.lineTo(ctx._px, 4 + ph); ctx.lineTo(padL + pw * (N - n) / (N - 1), 4 + ph); ctx.closePath(); ctx.fillStyle = rgba(s.color, .1); ctx.fill(); }
    ctx.fillStyle = "#fff"; ctx.beginPath(); ctx.arc(ctx._px, ctx._py, 2, 0, 7); ctx.fill();
  });
  if (o.empty && !series.some(s => s.data.length > 1)) {
    ctx.fillStyle = C.faint; ctx.textAlign = "center"; ctx.fillText(o.empty, padL + pw / 2, 4 + ph / 2);
  }
}

function spark(canvas, data, color) {
  const [ctx, w, h] = fit(canvas);
  ctx.clearRect(0, 0, w, h);
  ctx.strokeStyle = rgba(color, .25); ctx.beginPath(); ctx.moveTo(0, h - .5); ctx.lineTo(w, h - .5); ctx.stroke();
  if (!data || data.length < 2) return;
  const max = Math.max(...data, 1);
  ctx.beginPath();
  data.forEach((v, i) => { const x = w * i / (data.length - 1), y = h - 2 - (h - 5) * v / max; i ? ctx.lineTo(x, y) : ctx.moveTo(x, y); });
  ctx.strokeStyle = color; ctx.lineWidth = 1.4; ctx.shadowColor = color; ctx.shadowBlur = 4; ctx.stroke(); ctx.shadowBlur = 0;
}

// ------------------------------------------------------------------ panels
function fmtUp(s) {
  if (!s) return "-";
  s = Math.floor(s); const m = Math.floor(s / 60);
  return m >= 60 ? Math.floor(m / 60) + "h" + String(m % 60).padStart(2, "0") : m + "m" + String(s % 60).padStart(2, "0");
}

function renderTop(d) {
  $("mode").textContent = d.running ? "LIVE" : "OFFLINE";
  $("mode").className = "badge " + (d.running ? "on" : "off");
  $("ctl").textContent = "controller " + d.controller.ip + ":" + d.controller.port + " // openflow 1.3";
  const up = d.switches.filter(s => s.connected).length;
  $("cSw").textContent = up + "/" + d.switches.length; $("cSw").className = up === d.switches.length ? "g" : "r";
  const down = d.links.some(l => l.state === "down");
  $("cLink").textContent = d.links.length ? (down ? "DOWN" : "UP") : "-"; $("cLink").className = down ? "r" : "g";
  $("cWl").textContent = d.policy.whitelist.length;
  $("cBl").textContent = d.counts.blocked; $("cBl").className = d.counts.blocked ? "r" : "";
  $("clock").textContent = new Date(d.time * 1000).toLocaleTimeString("en-GB");
  const items = d.alerts.slice(0, 8).map(a => {
    const t = esc(a.type) + " " + esc(a.message);
    return a.severity === "critical" ? "<i>" + t + "</i>" : a.severity === "warning" ? "<b>" + t + "</b>" : t;
  });
  const html = (d.running ? "<em>lab running</em>" : "lab stopped, configured topology shown") + " &nbsp;◆&nbsp; " +
    (items.length ? items.join(" &nbsp;◆&nbsp; ") : "no alert in this run");
  const el = $("tick");
  if (el.dataset.h !== html) {
    el.dataset.h = html; el.innerHTML = html;
    if (!REDUCED) el.animate([{transform: "translateX(0)"}, {transform: "translateX(-100%)"}],
      {duration: Math.max(18000, el.textContent.length * 190), iterations: Infinity});
  }
}

function renderHero(d) {
  $("hero").classList.toggle("off", !d.running);
  targetTotal = d.total || 0;
  $("heroSub").textContent = d.running ? "broker " + d.policy.broker_ip + " // port " + d.policy.mqtt_ports.join(", ") : "start the lab: sudo make deploy";
  $("kRate").textContent = d.running ? (d.msg_rate || 0).toFixed(1) : "-";
  $("kLat").textContent = d.latstats && d.latstats.avg != null ? d.latstats.avg.toFixed(1) + " ms" : "-";
  $("kUp").textContent = d.running ? fmtUp(d.uptime) : "-";
  $("kWarn").textContent = d.counts.warning; $("kCrit").textContent = d.counts.critical;
  $("kDrop").textContent = d.drop_rules || 0; $("kDrop").className = d.drop_rules ? "a" : "";
  const blocked = d.hosts.filter(h => h.blocked_for), down = d.links.some(l => l.state === "down");
  const denied = d.hosts.filter(h => h.denied);
  let cls = "ok", txt = "all clear: traffic within policy";
  if (!d.running) { cls = ""; txt = "lab offline"; }
  else if (blocked.length) { cls = "alarm"; txt = "flood blocked: " + blocked.map(h => h.name + " " + h.blocked_for + " s").join(", "); }
  else if (down) { cls = "alarm"; txt = "link down between the switches"; }
  else if (denied.length) { cls = "warn"; txt = "access denied: " + denied.map(h => h.name).join(", "); }
  $("sbox").className = "statebox " + cls; $("sboxT").textContent = txt.toUpperCase();
  $("acl").innerHTML = d.hosts.map(h => {
    let t = "NOT AUTHORISED", c = C.dim;
    if (h.is_broker) { t = "PROTECTED"; c = "#fff"; }
    else if (h.blocked_for) { t = "BLOCKED " + h.blocked_for + "S"; c = C.red; }
    else if (h.denied) { t = "DENIED"; c = C.amber; }
    else if (h.authorised) { t = "AUTHORISED"; c = C.green; }
    return `<div><b style="color:${h.is_broker ? "#fff" : colorFor(h)}">${esc(h.name)}</b><span>${esc(h.ip)} ${esc(h.role)}</span><span style="color:${c}">${t}</span></div>`;
  }).join("");
}

function renderRate(d) {
  const hs = d.hosts.filter(h => !h.is_broker && h.role !== "subscriber");
  lineChart($("cRate"), hs.map(h => ({color: colorFor(h), data: h.spark || []})),
    {thr: d.policy.threshold_pps, points: 40, empty: "no mqtt traffic measured"});
  $("bars").innerHTML = hs.map(h => {
    const r = ratioOf(h, d.policy), c = h.blocked_for ? C.red : colorFor(h);
    return `<div class="bar" style="--c:${c}"><span style="color:${c}">${esc(h.name)}</span><span class="tr"><i style="width:${Math.min(100, r * 100).toFixed(1)}%"></i></span><span>${h.pps.toFixed(1)} p/s</span></div>`;
  }).join("");
}

function renderLat(d) {
  lineChart($("cLat"), [{color: C.cyan, data: d.lat || [], fill: true}], {step: true, empty: "no message yet"});
  const s = d.latstats || {}, f = v => v == null ? "-" : v.toFixed(1);
  $("latS").innerHTML = [["last", s.last], ["average", s.avg], ["p95", s.p95], ["max", s.max]]
    .map(x => `<div><span class="lbl">${x[0]}</span><b>${f(x[1])}</b></div>`).join("");
}

function renderFlows(d) {
  const rows = (d.flows || []).slice(0, 7);
  $("flows").innerHTML = "<tr><th>sw</th><th>kind</th><th>source</th><th>destination</th><th>port</th><th class=n>packets</th><th class=n>pkt/s</th></tr>" +
    (rows.length ? rows.map(f => `<tr><td>s${esc(f.dpid)}</td><td class="k-${esc(f.kind)}">${esc(f.kind)}</td><td>${esc(f.src)}</td><td>${esc(f.dst)}</td><td>${esc(f.port || "-")}</td><td class=n>${esc(f.packets)}</td><td class=n>${f.pps.toFixed(1)}</td></tr>`).join("")
      : `<tr><td colspan=7 style="color:${C.faint}">no rule reported</td></tr>`);
}

function renderHosts(d) {
  const hs = d.hosts.filter(h => !h.is_broker);
  $("hosts").innerHTML = hs.map(h => {
    const c = h.blocked_for ? C.red : colorFor(h);
    let st = "not authorised", sc = "";
    if (h.link === "down") { st = "link down"; sc = "r"; }
    else if (h.blocked_for) { st = "blocked " + h.blocked_for + " s"; sc = "r"; }
    else if (h.denied) { st = "access denied"; sc = "a"; }
    else if (h.authorised) { st = "authorised"; sc = "g"; }
    let right = h.pps.toFixed(1) + " p/s";
    if (h.role === "subscriber") right = (h.received_10s || 0) + " msg/10s";
    const extra = h.last ? " // " + h.last.value + " @ " + (h.last.latency_ms != null ? h.last.latency_ms.toFixed(1) + "ms" : "") : "";
    return `<div class="hc${h.blocked_for ? " blocked" : ""}" data-h="${esc(h.name)}" style="--c:${c}">
      <div class="hd"><b>${esc(h.name)}</b><span>${esc(h.role)}${h.dynamic ? " +" : ""} ${esc(h.ip)}</span><em>${right}</em></div>
      <div class="st ${sc}">${esc(st)}${esc(extra)}</div><canvas></canvas></div>`;
  }).join("");
  const core = $("core").getBoundingClientRect();
  anchors = {};
  document.querySelectorAll("#hosts .hc").forEach(el => {
    const h = hs.find(x => x.name === el.dataset.h), r = el.getBoundingClientRect();
    anchors[h.name] = {x: r.right - core.left + 4, y: r.top - core.top + r.height / 2};
    spark(el.querySelector("canvas"), h.spark, h.blocked_for ? C.red : colorFor(h));
  });
}

function sevColor(a) { return a.severity === "critical" ? C.red : a.severity === "warning" ? C.amber : C.blue; }

function renderAlerts(d) {
  const list = d.alerts.slice(0, 9);
  $("alerts").innerHTML = list.length ? list.map(a => {
    const key = a.epoch + a.type + (a.port || a.src || ""), isNew = !firstLoad && !seenAlerts.has(key);
    seenAlerts.add(key);
    return `<div class="ac${isNew ? " new" : ""}" style="--c:${sevColor(a)}"><div class="a1"><b>${esc(a.type)}</b><span>${esc((a.time || "").slice(11))}</span></div><div class="a2" title="${esc(a.message)}">${esc(a.message)}</div></div>`;
  }).join("") : `<div class="lbl" style="text-align:right">no alert in this run</div>`;
}

function renderTape(d) {
  const rows = (d.tape || []).slice(0, 11);
  $("tape").innerHTML = "<tr><th>time</th><th>topic</th><th>sensor</th><th class=n>seq</th><th class=n>value</th><th class=n>latency</th></tr>" +
    (rows.length ? rows.map(r => {
      const key = r.sensor + ":" + r.seq + ":" + r.t, isNew = !firstLoad && !seenTape.has(key); seenTape.add(key);
      const lc = r.latency_ms == null ? "" : r.latency_ms > 50 ? C.red : r.latency_ms > 20 ? C.amber : C.green;
      return `<tr class="${isNew ? "new" : ""}"><td style="color:${C.dim}">${esc(r.t)}</td><td>${esc(r.topic)}</td><td>${esc(r.sensor)}</td><td class=n>${esc(r.seq)}</td><td class=n>${esc(r.value)}</td><td class=n style="color:${lc}">${r.latency_ms == null ? "-" : r.latency_ms.toFixed(1) + " ms"}</td></tr>`;
    }).join("") : `<tr><td colspan=6 style="color:${C.faint}">no message received</td></tr>`);
  if (seenTape.size > 600) seenTape = new Set([...seenTape].slice(-200));
}

function renderDetection(d) {
  const hs = d.hosts.filter(h => !h.is_broker && h.role !== "subscriber");
  hs.forEach(h => { (detHist[h.name] = detHist[h.name] || []).push(d.running ? Math.min(ratioOf(h, d.policy), 2.4) : 0); if (detHist[h.name].length > 90) detHist[h.name].shift(); });
  lineChart($("cDet"), hs.map(h => ({color: colorFor(h), data: detHist[h.name] || []})), {thr: 1, shade: true, points: 90, max: 1.5});
  const p = d.policy;
  $("boxes").innerHTML = [["threshold pkt/s", p.threshold_pps, "g"], ["threshold bytes/s", p.threshold_bytes_per_s, "g"],
    ["block duration", p.block_duration_s + " s", "a"], ["blocked now", d.counts.blocked, d.counts.blocked ? "r" : ""]]
    .map(x => `<div class="${x[2]}"><span class="lbl">${x[0]}</span><b>${esc(x[1])}</b></div>`).join("");
  $("foot").textContent = "whitelist " + (p.whitelist.join(" / ") || "empty") + "  ◆  " + d.switches.map(s => s.name + (s.connected ? " up" : " down")).join("  ◆  ") +
    "  ◆  read-only view of config/ and logs/";
}

// ------------------------------------------------------------------ the core animation
const TORUS = [];
(function () {
  const NU = 112, NV = 22;
  for (let i = 0; i < NU; i++) for (let j = 0; j < NV; j++)
    TORUS.push({u: i / NU * Math.PI * 2 + (j % 2) * Math.PI / NU, v: j / NV * Math.PI * 2, s: Math.random()});
})();
const TILT = 0.66, CT = Math.cos(TILT), ST = Math.sin(TILT), R0 = 1, R1 = 0.36;
let rot = 0, lastFrame = 0, packets = [];

function project(u, v, ext, cx, cy, sc) {
  const rr = (R0 + R1 * Math.cos(v)) * (1 + ext), x = rr * Math.cos(u), z = rr * Math.sin(u), y = R1 * Math.sin(v) * (1 + ext);
  const y2 = y * CT - z * ST, z2 = y * ST + z * CT, k = 1 / (1 + z2 * 0.22);
  return [cx + x * sc * k, cy + y2 * sc * k, z2];
}

function bez(p, t) {
  const m = 1 - t;
  return [m * m * m * p[0] + 3 * m * m * t * p[2] + 3 * m * t * t * p[4] + t * t * t * p[6],
          m * m * m * p[1] + 3 * m * m * t * p[3] + 3 * m * t * t * p[5] + t * t * t * p[7]];
}

function drawCore(ts) {
  requestAnimationFrame(drawCore);
  if (ts - lastFrame < 32) return;
  const dt = Math.min(.1, (ts - lastFrame) / 1000); lastFrame = ts;
  // hero number tween
  if (shownTotal !== targetTotal) {
    const diff = targetTotal - shownTotal;
    shownTotal = Math.abs(diff) < 1 || REDUCED ? targetTotal : shownTotal + diff * Math.min(1, dt * 6);
    $("total").textContent = Math.round(shownTotal).toLocaleString("en-US");
  }
  const d = S; if (!d || d.error) return;
  const [ctx, w, h] = fit($("cCore"));
  ctx.clearRect(0, 0, w, h);
  const wide = w > 1000, L = 232, Rr = wide ? 250 : 14;
  const cx = L + (w - L - Rr) / 2 + 26, cy = h / 2 + 22, sc = Math.min((w - L - Rr) * 0.33, h * 0.37);
  const live = d.running;
  if (!REDUCED) rot += dt * (live ? 0.22 : 0.05);

  // faint floor grid
  ctx.strokeStyle = rgba(C.line, .55); ctx.lineWidth = 1;
  for (let x = L + 20; x < w - Rr; x += 46) { ctx.beginPath(); ctx.moveTo(x + .5, 30); ctx.lineTo(x + .5, h - 8); ctx.stroke(); }
  for (let y = 44; y < h - 8; y += 46) { ctx.beginPath(); ctx.moveTo(L + 8, y + .5); ctx.lineTo(w - Rr - 6, y + .5); ctx.stroke(); }

  // sectors: each host owns a slice of the ring, fixed on screen, on the left side
  const hs = d.hosts.filter(x => !x.is_broker), n = hs.length;
  const sectors = hs.map((x, i) => {
    const a = Math.PI * 0.5 + 0.42 + (n > 1 ? i * (Math.PI - 0.84) / (n - 1) : Math.PI / 2 - 0.42);
    let ratio = live ? ratioOf(x, d.policy) : 0;
    if (x.role === "subscriber") ratio = live ? Math.min(.35, (x.received_10s || 0) / 120) : 0;
    return {h: x, a, ratio, color: x.blocked_for ? C.red : colorFor(x)};
  });
  const linkDown = sw => d.links.some(l => l.state === "down" && (l.a === sw || l.b === sw));
  const brokerSw = (d.hosts.find(x => x.is_broker) || {}).switch;

  // curves from the host cards to the ring
  sectors.forEach(s => {
    const A = anchors[s.h.name]; if (!A) return;
    const T = project(s.a, 0.25, 0.02, cx, cy, sc);
    s.path = [A.x, A.y, A.x + (T[0] - A.x) * 0.55, A.y, T[0] - (T[0] - A.x) * 0.30, T[1] + (A.y - T[1]) * 0.12, T[0], T[1]];
    const cut = s.h.link === "down" || (s.h.switch !== brokerSw && linkDown(s.h.switch));
    s.cut = cut; s.stop = s.h.blocked_for || (!s.h.authorised) || cut;
    ctx.beginPath(); ctx.moveTo(s.path[0], s.path[1]); ctx.bezierCurveTo(...s.path.slice(2));
    ctx.strokeStyle = rgba(cut ? C.red : s.color, live ? (s.h.authorised || s.h.blocked_for ? .42 : .2) : .12);
    ctx.lineWidth = 1; ctx.setLineDash(s.stop ? [3, 5] : []); ctx.stroke(); ctx.setLineDash([]);
    // the switch the host is plugged into, as a small diamond on the way
    const P = bez(s.path, 0.34), up = (d.switches.find(q => q.name === s.h.switch) || {}).connected;
    ctx.save(); ctx.translate(P[0], P[1]); ctx.rotate(Math.PI / 4);
    ctx.fillStyle = "#060a12"; ctx.strokeStyle = !live ? C.faint : cut || !up ? C.red : C.green; ctx.lineWidth = 1.2;
    ctx.fillRect(-4, -4, 8, 8); ctx.strokeRect(-4, -4, 8, 8); ctx.restore();
    ctx.fillStyle = C.dim; ctx.font = "9px " + css("--mono"); ctx.textAlign = "left"; ctx.textBaseline = "bottom";
    ctx.fillText(s.h.switch, P[0] + 7, P[1] - 3);
    if (s.stop && live) {       // barrier where the controller drops the traffic
      const B = bez(s.path, 0.62);
      ctx.strokeStyle = s.cut || s.h.blocked_for ? C.red : C.amber; ctx.lineWidth = 1.6;
      ctx.beginPath(); ctx.moveTo(B[0] - 5, B[1] - 5); ctx.lineTo(B[0] + 5, B[1] + 5); ctx.moveTo(B[0] + 5, B[1] - 5); ctx.lineTo(B[0] - 5, B[1] + 5); ctx.stroke();
    }
  });

  // packets travelling on the curves
  if (live && !REDUCED) sectors.forEach(s => {
    if (!s.path) return;
    const sub = s.h.role === "subscriber";
    let rate = sub ? (s.h.received_10s || 0) / 10 : s.h.pps;
    if (s.h.blocked_for) rate = 14; else if (s.h.denied) rate = 5; else if (s.stop) rate = 0;
    rate = Math.min(rate, 26);
    if (Math.random() < rate * dt && packets.length < 260)
      packets.push({s: s.h.name, t: sub ? 1 : 0, dir: sub ? -1 : 1, stop: !sub && s.stop, v: .55 + Math.random() * .3, a: 1});
  });
  packets = packets.filter(p => {
    const s = sectors.find(q => q.h.name === p.s); if (!s || !s.path) return false;
    p.t += p.dir * p.v * dt;
    if (p.stop && p.t > 0.6) { p.t = 0.6; p.a -= dt * 3; }
    if (p.a <= 0 || p.t > 1 || p.t < 0) return false;
    const P = bez(s.path, p.t), col = p.stop ? (s.h.blocked_for || s.cut ? C.red : C.amber) : s.color;
    ctx.fillStyle = rgba(col, p.a); ctx.shadowColor = col; ctx.shadowBlur = 7;
    ctx.beginPath(); ctx.arc(P[0], P[1], 1.9, 0, 7); ctx.fill(); ctx.shadowBlur = 0;
    return true;
  });

  // the ring of dots
  const base = live ? [150, 185, 255] : [70, 92, 130];
  for (let i = 0; i < TORUS.length; i++) {
    const q = TORUS[i]; let u = (q.u + rot) % (Math.PI * 2);
    let sec = null, dist = 9;
    for (let k = 0; k < sectors.length; k++) { const dd = Math.abs(u - sectors[k].a); if (dd < 0.21 && dd < dist) { dist = dd; sec = sectors[k]; } }
    const P = project(u, q.v, 0, cx, cy, sc), depth = Math.max(0, Math.min(1, (P[2] + 0.9) / 1.8));      // 0 far .. 1 near
    let alpha = 0.22 + 0.66 * (1 - depth), size = 1.3 + (1 - depth) * 0.9;
    if (sec && live) {
      const act = Math.min(1.4, sec.ratio), glow = 0.07 + 0.93 * Math.min(1, act * 1.6 + (sec.h.blocked_for ? .8 : 0) + (sec.h.authorised ? 0.10 : 0));
      const edge = 1 - dist / 0.21;
      ctx.fillStyle = rgba(sec.color, Math.min(1, alpha + glow * edge * .7));
      ctx.fillRect(P[0] - size / 2, P[1] - size / 2, size + .5, size + .5);
      // spikes: the more traffic, the longer
      if (Math.cos(q.v) > 0.15 && (act > 0.015 || sec.h.blocked_for)) {
        const wob = REDUCED ? .7 : 0.55 + 0.45 * Math.sin(ts / 260 + q.s * 40);
        const len = (0.03 + 0.34 * Math.min(1.2, act)) * edge * wob * (sec.h.blocked_for ? 0.5 : 1);
        if (len > 0.012) {
          const Q = project(u, q.v, len, cx, cy, sc);
          ctx.strokeStyle = rgba(sec.color, 0.3 + 0.5 * edge); ctx.lineWidth = 1;
          ctx.beginPath(); ctx.moveTo(P[0], P[1]); ctx.lineTo(Q[0], Q[1]); ctx.stroke();
          ctx.fillStyle = rgba(sec.color, .9); ctx.fillRect(Q[0] - 1, Q[1] - 1, 2, 2);
        }
      }
    } else {
      const tw = REDUCED ? 0 : 0.12 * Math.sin(ts / 700 + q.s * 30);
      ctx.fillStyle = `rgba(${base[0]},${base[1]},${base[2]},${Math.max(.05, alpha + tw)})`;
      ctx.fillRect(P[0] - size / 2, P[1] - size / 2, size, size);
    }
  }

  // labels
  const broker = d.hosts.find(x => x.is_broker);
  ctx.textAlign = "center"; ctx.textBaseline = "middle";
  ctx.font = "700 10px " + css("--mono"); ctx.fillStyle = live ? "#e8f0ff" : C.dim;
  ctx.fillText("BROKER CORE" + (broker ? "  " + broker.name + "  " + broker.ip : ""), cx, cy - sc * 1.02);
  ctx.font = "9px " + css("--mono"); ctx.fillStyle = C.dim;
  ctx.fillText(live ? "MOSQUITTO // PORT " + d.policy.mqtt_ports[0] + " // " + (d.msg_rate || 0).toFixed(1) + " MSG/S" : "LAB OFFLINE // CONFIGURED TOPOLOGY", cx, cy - sc * 1.02 + 14);
}

// ------------------------------------------------------------------ scenario buttons
let pendingAction = null, scnSig = "", toastTimer = null;

function scenarioList(d) {
  const c = d.control || {}, down = d.links.some(l => l.state === "down");
  return [
    ["flood", "Flood from " + (c.flood_host || "h2"), "r"],
    ["probe", "Attacker probes broker", "a"],
    down ? ["link_up", "Restore core link", "g"] : ["link_down", "Cut core link", "r"],
    c.extra_host ? ["remove_sensor", "Remove sensor " + c.extra_host, ""] : ["add_sensor", "Add sensor h6", "g"],
    c.revoked ? ["allow", "Re-authorise " + c.revoke_host, "g"] : ["revoke", "Revoke " + (c.revoke_host || "h1"), "a"],
    c.sensors_running === false ? ["sensors_start", "Start sensors", "g"] : ["sensors_stop", "Stop sensors", ""],
    ["reset", "Reset", ""]];
}

function renderScenarios(d) {
  const on = !!(d.control && d.control.available), busy = pendingAction || (d.control && d.control.busy);
  const list = scenarioList(d), sig = JSON.stringify([list, on, busy]);
  if (sig === scnSig) return;
  scnSig = sig;
  $("scnB").innerHTML = list.map(a =>
    `<button class="${a[2]}${busy === a[0] ? " run" : ""}" data-a="${a[0]}"${on && !busy ? "" : " disabled"}>${esc(a[1])}</button>`).join("");
  $("scnH").textContent = on ? "" : d.running ? "buttons are off: lab not started with sudo make deploy" : "start the lab to use the buttons: sudo make deploy";
}

function toast(ok, msg) {
  const el = $("toast"); el.textContent = msg; el.className = ok ? "ok" : "bad";
  clearTimeout(toastTimer); toastTimer = setTimeout(() => { el.textContent = ""; }, 9000);
}

$("scnB").addEventListener("click", async ev => {
  const b = ev.target.closest("button"); if (!b || b.disabled) return;
  pendingAction = b.dataset.a; scnSig = ""; if (S) renderScenarios(S);
  toast(true, "running: " + b.textContent + " ...");
  try {
    const r = await fetch("/api/action", {method: "POST", headers: {"Content-Type": "application/json", "X-Console": "1"}, body: JSON.stringify({name: pendingAction})});
    const j = await r.json(); toast(!!j.ok, j.message || (j.ok ? "done" : "failed"));
  } catch (e) { toast(false, "console server not reachable"); }
  pendingAction = null; scnSig = ""; tick();
});

// ------------------------------------------------------------------ polling
async function tick() {
  try {
    const r = await fetch("/api/state", {cache: "no-store"});
    const d = await r.json();
    if (d.error) { $("err").textContent = d.error; return; }
    $("err").textContent = "";
    let i = 0;
    d.hosts.forEach(h => { if (h.role === "sensor" && !hostColor[h.name]) hostColor[h.name] = PALETTE[Object.keys(hostColor).length % PALETTE.length]; });
    S = d;
    renderTop(d); renderScenarios(d); renderHero(d); renderRate(d); renderLat(d); renderFlows(d);
    renderHosts(d); renderAlerts(d); renderTape(d); renderDetection(d);
    firstLoad = false;
  } catch (e) { $("err").textContent = "console server not reachable"; }
}
tick(); setInterval(tick, 1000);
addEventListener("resize", () => { if (S) { renderRate(S); renderLat(S); renderHosts(S); } });
requestAnimationFrame(drawCore);
</script>
</body>
</html>
"""


# ----------------------------------------------------------------------
# The server
# ----------------------------------------------------------------------
_cache = {"at": 0.0, "body": b"{}"}
_cache_lock = threading.Lock()


def state_bytes():
    with _cache_lock:
        if time.time() - _cache["at"] > 0.5:
            try:
                state = extend_state(build_state())
            except Exception as exc:   # never let one bad line kill the page
                state = {"error": "%s: %s" % (type(exc).__name__, exc),
                         "time": time.time()}
            _cache["body"] = json.dumps(state).encode()
            _cache["at"] = time.time()
        return _cache["body"]


class Handler(BaseHTTPRequestHandler):
    def _send(self, body, content_type):
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?")[0]
        if path == "/":
            self._send(PAGE.encode("utf-8"), "text/html; charset=utf-8")
        elif path == "/api/state":
            self._send(state_bytes(), "application/json")
        else:
            self.send_error(404)

    def do_POST(self):
        # The custom header keeps other web pages from clicking the buttons.
        if self.path != "/api/action" or self.headers.get("X-Console") != "1":
            self.send_error(404)
            return
        try:
            length = min(int(self.headers.get("Content-Length", 0)), 4096)
            name = str(json.loads(self.rfile.read(length) or b"{}").get("name"))
        except (ValueError, AttributeError):
            self.send_error(400)
            return
        reply = control_call("/action", {"name": name}, timeout=40)
        if reply is None:
            reply = {"ok": False, "message":
                     "The buttons need the lab started with 'sudo make "
                     "deploy' (they are off during 'sudo make test')."}
        with _cache_lock:
            _cache["at"] = 0.0
        self._send(json.dumps(reply).encode(), "application/json")

    def log_message(self, *_args):
        pass   # keep the terminal quiet


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--port", type=int, default=8090)
    parser.add_argument("--host", default="127.0.0.1",
                        help="address to listen on (default: this machine "
                             "only)")
    parser.add_argument("--once", action="store_true",
                        help="print the current state as JSON and exit")
    args = parser.parse_args()
    if args.once:
        print(json.dumps(extend_state(build_state()), indent=2))
        return 0
    try:
        server = ThreadingHTTPServer((args.host, args.port), Handler)
    except OSError as exc:
        sys.exit("cannot listen on port %d (%s). Try --port 9000."
                 % (args.port, exc))
    print("Console: http://localhost:%d   (Ctrl-C to stop)" % args.port,
          flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
