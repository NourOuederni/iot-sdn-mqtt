#!/usr/bin/env python3
"""Live web view of the lab: topology, link state, blocked hosts, alerts.

    python3 automation/dashboard.py            # then open http://localhost:8080
    python3 automation/dashboard.py --port 9000

Run it in a second terminal while 'sudo make deploy' or 'sudo make test' is
running. It needs no root and changes nothing: it only reads the configuration
files and the logs the controller and the subscriber write.
Uses the Python standard library only.
"""
import argparse
import csv
import json
import os
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TOPOLOGY_PATH = os.path.join(ROOT, "config", "topology.json")
POLICY_PATH = os.path.join(ROOT, "config", "policy.json")
ALERTS_PATH = os.path.join(ROOT, "logs", "alerts.jsonl")
STATS_PATH = os.path.join(ROOT, "logs", "stats.csv")
RECEIVED_PATH = os.path.join(ROOT, "logs", "received.jsonl")

TEST_SENSOR_PREFIXES = ("burst-", "acl-", "after-")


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
# The page
# ----------------------------------------------------------------------
PAGE = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>IoT SDN lab</title>
<style>
:root {
  --bg: #f6f7f9; --card: #ffffff; --ink: #1c2330; --quiet: #6b7482;
  --line: #c9ced6; --ok: #1f8a4c; --ok-bg: #eaf6ee; --warn: #b26a00;
  --warn-bg: #fdf3e1; --bad: #c0392b; --bad-bg: #fdecea; --accent: #2f5fb3;
}
:root[data-theme="dark"] {
  --bg: #14171c;
  --card: #1d2128;
  --ink: #e6e9ee;
  --quiet: #98a1ae;
  --line: #3a414c;
  --ok: #5cc98a;
  --ok-bg: #18301f;
  --warn: #e8a94a;
  --warn-bg: #33270f;
  --bad: #f0786b;
  --bad-bg: #3a1a17;
  --accent: #7fa7ee;
}
* { box-sizing: border-box; }
body { margin: 0; background: var(--bg); color: var(--ink);
  font: 14px/1.45 system-ui, "Segoe UI", Ubuntu, sans-serif; }
header { display: flex; align-items: center; gap: 14px; flex-wrap: wrap;
  padding: 14px 22px; }
h1 { font-size: 18px; font-weight: 600; margin: 0; }
.pill { padding: 3px 10px; border-radius: 999px; font-size: 12.5px;
  font-weight: 600; border: 1px solid; }
.pill.on { color: var(--ok); background: var(--ok-bg); }
.pill.off { color: var(--quiet); background: transparent; }
#clock { margin-left: auto; color: var(--quiet);
  font-variant-numeric: tabular-nums; }
main { padding: 0 22px 22px; display: grid; gap: 16px;
  grid-template-columns: minmax(0, 1fr); max-width: 1180px; margin: 0 auto; }
.card { background: var(--card); border: 1px solid var(--line);
  border-radius: 10px; padding: 14px 16px; }
.tiles { display: grid; gap: 12px;
  grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); }
.tile .n { font-size: 24px; font-weight: 600;
  font-variant-numeric: tabular-nums; }
.tile .l { color: var(--quiet); font-size: 12.5px; }
.tile.bad .n { color: var(--bad); }
.tile.warn .n { color: var(--warn); }
h2 { font-size: 13px; font-weight: 600; margin: 0 0 8px; color: var(--quiet);
  text-transform: none; }
svg { width: 100%; height: auto; display: block; }
svg text { fill: var(--ink); font-size: 13px; }
svg .q { fill: var(--quiet); font-size: 12px; }
svg .b { font-weight: 600; }
svg .box { fill: var(--card); stroke: var(--line); stroke-width: 1.5; }
svg .wire { stroke: var(--line); stroke-width: 2; fill: none; }
svg .wire.down { stroke: var(--bad); stroke-dasharray: 6 5; }
svg .ctl { stroke: var(--accent); stroke-width: 1.3; stroke-dasharray: 3 5;
  fill: none; }
svg .ctl.off { stroke: var(--line); }
svg .host.ok .box { stroke: var(--ok); }
svg .host.no .box { stroke-dasharray: 5 4; }
svg .host.denied .box { stroke: var(--warn); fill: var(--warn-bg); }
svg .host.blocked .box { stroke: var(--bad); fill: var(--bad-bg);
  stroke-width: 2.5; }
svg .st-ok { fill: var(--ok); } svg .st-bad { fill: var(--bad); }
svg .st-warn { fill: var(--warn); }
svg .bar-bg { fill: var(--line); opacity: .45; }
svg .bar { fill: var(--accent); } svg .bar.over { fill: var(--bad); }
svg .spark { stroke: var(--accent); stroke-width: 1.2; fill: none; }
svg .dim { opacity: .45; }
.cols { display: grid; gap: 16px;
  grid-template-columns: minmax(0, 1.7fr) minmax(0, 1fr); }
@media (max-width: 820px) { .cols { grid-template-columns: 1fr; } }
table { border-collapse: collapse; width: 100%; }
td { padding: 4px 8px 4px 0; vertical-align: top;
  border-top: 1px solid var(--line); }
tr:first-child td { border-top: 0; }
td.t { color: var(--quiet); white-space: nowrap;
  font-variant-numeric: tabular-nums; }
td.k { white-space: nowrap; font-weight: 600; }
tr.warning td.k { color: var(--warn); } tr.critical td.k { color: var(--bad); }
.legend { display: grid; gap: 6px; }
.legend span.s { display: inline-block; width: 22px; height: 12px;
  border: 1.5px solid var(--line); border-radius: 3px; vertical-align: -1px;
  margin-right: 8px; }
.empty { color: var(--quiet); }
#err { color: var(--bad); }
#theme-toggle {
  padding: 8px 14px;
  border: 1px solid var(--line);
  border-radius: 8px;
  background: var(--card);
  color: var(--ink);
  cursor: pointer;
  font-size: 13px;
  font-weight: 600;
  transition: background 0.2s, color 0.2s;
}

#theme-toggle:hover {
  border-color: var(--accent);
  background: var(--bg);
}
/* Smooth theme transitions */
body,
header,
.card,
.tile,
.pill,
h1,
h2,
table,
td {
  transition:
    background-color 0.35s ease,
    color 0.35s ease,
    border-color 0.35s ease;
}

/* Theme switch */
.theme-switch {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  gap: 8px;
  padding: 7px 10px;
  border: 1px solid var(--line);
  border-radius: 30px;
  background: var(--card);
  color: var(--ink);
  cursor: pointer;
  margin-left: auto;
}

.theme-icon {
  font-size: 17px;
  line-height: 1;
}

.sun {
  color: #e5a000;
}

.moon {
  color: #8295d6;
}

.switch-track {
  position: relative;
  width: 42px;
  height: 23px;
  border-radius: 20px;
  background: #cbd2dc;
  transition: background-color 0.3s ease;
}

.switch-thumb {
  position: absolute;
  top: 3px;
  left: 3px;
  width: 17px;
  height: 17px;
  border-radius: 50%;
  background: white;
  box-shadow: 0 1px 4px rgba(0,0,0,.25);
  transition: transform 0.3s ease;
}

/* Dark mode switch state */
:root[data-theme="dark"] .switch-track {
  background: var(--accent);
}

:root[data-theme="dark"] .switch-thumb {
  transform: translateX(19px);
}

.theme-switch:hover {
  border-color: var(--accent);
}

.theme-switch:focus-visible {
  outline: 2px solid var(--accent);
  outline-offset: 3px;
}

/* Respect accessibility preferences */
@media (prefers-reduced-motion: reduce) {
  *,
  *::before,
  *::after {
    transition-duration: 0.01ms !important;
  }
}
</style>
</head>
<body>
<header>
  <h1>IoT network with SDN &amp; MQTT</h1>
  <span id="state" class="pill off">connecting</span>
  <span id="err"></span>

  <button id="theme-toggle"
          class="theme-switch"
          type="button"
          role="switch"
          aria-checked="false"
          aria-label="Toggle dark mode">

    <span class="theme-icon sun">☀</span>
    <span class="switch-track">
      <span class="switch-thumb"></span>
    </span>
    <span class="theme-icon moon">☾</span>

  </button>

  <span id="clock"></span>
</header>
<main>
  <div class="tiles" id="tiles"></div>
  <div class="card"><svg id="topo" viewBox="0 0 1000 440" role="img"
    aria-label="Network topology"></svg></div>
  <div class="cols">
    <div class="card"><h2>Latest alerts</h2><div id="alerts"></div></div>
    <div class="card"><h2>Policy and legend</h2><div id="policy"></div></div>
  </div>
</main>
<script>
// =====================================
// Animated Light / Dark Theme Switch
// =====================================

const themeToggle = document.getElementById("theme-toggle");

function setTheme(theme) {
    const isDark = theme === "dark";

    document.documentElement.dataset.theme = theme;

    themeToggle.setAttribute(
        "aria-checked",
        String(isDark)
    );

    themeToggle.setAttribute(
        "aria-label",
        isDark ? "Switch to light mode" : "Switch to dark mode"
    );

    localStorage.setItem("iot-dashboard-theme", theme);
}

// Restore saved preference
const savedTheme =
    localStorage.getItem("iot-dashboard-theme") || "light";

setTheme(savedTheme);

// Toggle theme on click
themeToggle.addEventListener("click", () => {
    const current =
        document.documentElement.dataset.theme;

    setTheme(current === "dark" ? "light" : "dark");
});
const esc = s => String(s == null ? "" : s).replace(/[&<>"]/g,
  c => ({"&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;"}[c]));
const W = 1000, HOST_Y = 300, HOST_H = 122, SW_Y = 168, SW_H = 50, SW_W = 150;

function hostBlock(h, x, w, policy, dim) {
  let cls = "host", status = "", stCls = "q";
  if (h.is_broker) { cls += " ok"; status = "protected service"; }
  else if (h.blocked_for) { cls += " blocked"; stCls = "st-bad b";
    status = "BLOCKED " + h.blocked_for + " s"; }
  else if (h.denied) { cls += " denied"; stCls = "st-warn b";
    status = "access denied"; }
  else if (h.authorised) { cls += " ok"; stCls = "st-ok";
    status = "authorised"; }
  else { cls += " no"; status = "not authorised"; }
  if (h.link === "down") { status = "link down"; stCls = "st-bad b"; }
  const cx = x + w / 2, pad = 10, bw = w - 2 * pad;
  let s = `<g class="${cls}${dim ? " dim" : ""}">`;
  s += `<rect class="box" x="${x}" y="${HOST_Y}" width="${w}" height="${HOST_H}" rx="8"/>`;
  s += `<text class="b" x="${x + pad}" y="${HOST_Y + 21}">${esc(h.name)}</text>`;
  s += `<text class="q" x="${x + w - pad}" y="${HOST_Y + 21}" text-anchor="end">${esc(h.role)}${h.dynamic ? " (added)" : ""}</text>`;
  s += `<text class="q" x="${x + pad}" y="${HOST_Y + 39}">${esc(h.ip)}</text>`;
  s += `<text class="${stCls}" x="${x + pad}" y="${HOST_Y + 58}" style="font-size:12px">${esc(status)}</text>`;
  if (!h.is_broker) {
    const ratio = Math.max(h.pps / (policy.threshold_pps || 1),
                           h.bps / (policy.threshold_bytes_per_s || 1));
    const fill = Math.max(0, Math.min(1, ratio)) * bw;
    s += `<text class="q" x="${x + pad}" y="${HOST_Y + 77}">${h.pps.toFixed(1)} pkt/s</text>`;
    s += `<rect class="bar-bg" x="${x + pad}" y="${HOST_Y + 84}" width="${bw}" height="5" rx="2.5"/>`;
    if (fill > 0) s += `<rect class="bar${ratio > 1 ? " over" : ""}" x="${x + pad}" y="${HOST_Y + 84}" width="${fill}" height="5" rx="2.5"/>`;
    if (h.spark && h.spark.length > 1) {
      const max = Math.max(...h.spark, 1), n = h.spark.length;
      const pts = h.spark.map((v, i) =>
        (x + w - pad - 46 + 46 * i / (n - 1)).toFixed(1) + "," +
        (HOST_Y + 78 - 12 * v / max).toFixed(1)).join(" ");
      s += `<polyline class="spark" points="${pts}"/>`;
    }
  }
  let foot = "";
  if (h.role === "subscriber" && h.received_10s != null)
    foot = h.received_10s + " msg in 10 s";
  else if (h.last) foot = "value " + h.last.value + "  ·  " +
    (h.last.latency_ms != null ? h.last.latency_ms.toFixed(1) + " ms" : "");
  else if (h.is_broker) foot = "Mosquitto";
  s += `<text class="q" x="${x + pad}" y="${HOST_Y + 109}">${esc(foot)}</text>`;
  return s + "</g>";
}

function draw(d) {
  const dim = !d.running;
  const groups = d.switches.map(sw => d.hosts.filter(h => h.switch === sw.name));
  const n = Math.max(1, d.hosts.length);
  const gap = 34, slots = n, free = W - 40 - gap * (d.switches.length - 1);
  const slot = Math.min(168, free / slots), bw = slot - 14;
  const total = slot * n + gap * (d.switches.length - 1);
  let x = (W - total) / 2, s = "", swX = {};
  const cx0 = W / 2;
  s += `<g class="${dim ? "dim" : ""}"><rect class="box" x="${cx0 - 170}" y="26" width="340" height="56" rx="8"/>`;
  s += `<text class="b" x="${cx0}" y="50" text-anchor="middle">SDN controller</text>`;
  s += `<text class="q" x="${cx0}" y="68" text-anchor="middle">${esc(d.controller.ip)}:${esc(d.controller.port)}  ·  OpenFlow 1.3  ·  ${d.running ? "running" : "stopped"}</text></g>`;
  let hostsSvg = "";
  d.switches.forEach((sw, i) => {
    const g = groups[i], width = Math.max(1, g.length) * slot;
    const c = x + width / 2; swX[sw.name] = c;
    g.forEach((h, j) => {
      const hx = x + j * slot + 7;
      s += `<line class="wire${h.link === "down" ? " down" : ""}${dim ? " dim" : ""}" x1="${c}" y1="${SW_Y + SW_H}" x2="${hx + bw / 2}" y2="${HOST_Y}"/>`;
      hostsSvg += hostBlock(h, hx, bw, d.policy, dim);
    });
    x += width + gap;
  });
  d.links.forEach(l => {
    const a = swX[l.a], b = swX[l.b]; if (a == null || b == null) return;
    const x1 = Math.min(a, b) + SW_W / 2, x2 = Math.max(a, b) - SW_W / 2, y = SW_Y + SW_H / 2;
    s += `<line class="wire${l.state === "down" ? " down" : ""}${dim ? " dim" : ""}" x1="${x1}" y1="${y}" x2="${x2}" y2="${y}"/>`;
    s += `<text class="${l.state === "down" ? "st-bad b" : "q"}" x="${(x1 + x2) / 2}" y="${y - 9}" text-anchor="middle" style="font-size:12px">${l.state === "down" ? "LINK DOWN" : esc(l.label)}</text>`;
  });
  d.switches.forEach(sw => {
    const c = swX[sw.name];
    s += `<path class="ctl${sw.connected ? "" : " off"}" d="M${cx0 + (c - cx0) * 0.25} 82 L${c} ${SW_Y}"/>`;
    s += `<g class="${dim ? "dim" : ""}"><rect class="box" x="${c - SW_W / 2}" y="${SW_Y}" width="${SW_W}" height="${SW_H}" rx="8"/>`;
    s += `<text class="b" x="${c}" y="${SW_Y + 21}" text-anchor="middle">${esc(sw.name)}</text>`;
    s += `<text class="${sw.connected ? "st-ok" : "q"}" x="${c}" y="${SW_Y + 39}" text-anchor="middle" style="font-size:12px">${sw.connected ? "connected" : "not connected"}</text></g>`;
  });
  document.getElementById("topo").innerHTML = s + hostsSvg;
}

function tiles(d) {
  const up = d.switches.filter(s => s.connected).length;
  const t = [
    ["", up + " / " + d.switches.length, "switches connected"],
    ["", d.policy.whitelist.length, "whitelisted addresses"],
    [d.counts.blocked ? "bad" : "", d.counts.blocked, "hosts blocked now"],
    [d.counts.warning ? "warn" : "", d.counts.warning, "warnings this run"],
    [d.counts.critical ? "bad" : "", d.counts.critical, "critical alerts this run"],
  ];
  document.getElementById("tiles").innerHTML = t.map(x =>
    `<div class="card tile ${x[0]}"><div class="n">${esc(x[1])}</div><div class="l">${esc(x[2])}</div></div>`).join("");
}

function alerts(d) {
  const el = document.getElementById("alerts");
  if (!d.alerts.length) { el.innerHTML = '<p class="empty">No alert in this run yet.</p>'; return; }
  el.innerHTML = "<table>" + d.alerts.map(a =>
    `<tr class="${esc(a.severity)}"><td class="t">${esc((a.time || "").slice(11))}</td><td class="k">${esc(a.type)}</td><td>${esc(a.message)}</td></tr>`).join("") + "</table>";
}

function policy(d) {
  const p = d.policy;
  document.getElementById("policy").innerHTML = `<div class="legend">
  <div>Broker <b>${esc(p.broker_ip)}</b>, ports ${esc(p.mqtt_ports.join(", "))}</div>
  <div>Whitelist: ${esc(p.whitelist.join(", ") || "empty")}</div>
  <div>Blocks above ${esc(p.threshold_pps)} pkt/s or ${esc(p.threshold_bytes_per_s)} bytes/s, for ${esc(p.block_duration_s)} s</div>
  <div style="margin-top:6px"><span class="s" style="border-color:var(--ok)"></span>authorised to reach the broker</div>
  <div><span class="s" style="border-style:dashed"></span>not authorised</div>
  <div><span class="s" style="border-color:var(--warn);background:var(--warn-bg)"></span>access just denied</div>
  <div><span class="s" style="border-color:var(--bad);background:var(--bad-bg)"></span>blocked for flooding</div>
  <div class="empty">The bar under each host is its MQTT rate against the blocking threshold.</div></div>`;
}

async function tick() {
  const err = document.getElementById("err");
  try {
    const r = await fetch("/api/state", {cache: "no-store"});
    const d = await r.json();
    if (d.error) { err.textContent = d.error; return; }
    err.textContent = "";
    const st = document.getElementById("state");
    st.textContent = d.running ? "lab running" : "lab stopped: configured topology shown";
    st.className = "pill " + (d.running ? "on" : "off");
    document.getElementById("clock").textContent = new Date(d.time * 1000).toLocaleTimeString();
    tiles(d); draw(d); alerts(d); policy(d);
  } catch (e) { err.textContent = "dashboard server not reachable"; }
}
tick(); setInterval(tick, 1000);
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
                state = build_state()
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

    def log_message(self, *_args):
        pass   # keep the terminal quiet


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--port", type=int, default=8080)
    parser.add_argument("--host", default="127.0.0.1",
                        help="address to listen on (default: this machine "
                             "only)")
    parser.add_argument("--once", action="store_true",
                        help="print the current state as JSON and exit")
    args = parser.parse_args()
    if args.once:
        print(json.dumps(build_state(), indent=2))
        return 0
    try:
        server = ThreadingHTTPServer((args.host, args.port), Handler)
    except OSError as exc:
        sys.exit("cannot listen on port %d (%s). Try --port 9000."
                 % (args.port, exc))
    print("Dashboard: http://localhost:%d   (Ctrl-C to stop)" % args.port,
          flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
