"""Local scenario service used by the dashboard's control buttons."""
import json
import os
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from lab import MQTT_DIR, POLICY_PATH, LabError, read_json, write_json_atomic

CONTROL_PORT = 8091
EXTRA_HOST = {"name": "h6", "ip": "10.0.0.6", "user": "sensor3",
              "topic": "iot/room2/temperature"}


class Scenarios:
    """The scenarios a button can start. One runs at a time."""

    def __init__(self, lab):
        self.lab = lab
        self.lock = threading.Lock()
        self.busy = None
        sensors = lab.hosts_with_role("sensor")
        attackers = lab.hosts_with_role("attacker")
        self.revoke_host = sensors[0] if sensors else None
        self.flood_host = sensors[1] if len(sensors) > 1 else self.revoke_host
        self.attacker = attackers[0] if attackers else None
        links = lab.topology.get("switch_links", [])
        self.link = links[0] if links else None
        self.actions = {
            "flood": self.flood,
            "probe": self.probe,
            "link_down": lambda: self.set_link("down"),
            "link_up": lambda: self.set_link("up"),
            "add_sensor": self.add_sensor,
            "remove_sensor": self.remove_sensor,
            "revoke": lambda: self.set_allowed(False),
            "allow": lambda: self.set_allowed(True),
            "sensors_stop": self.sensors_stop,
            "sensors_start": self.sensors_start,
            "reset": self.reset,
        }

    def status(self):
        lab = self.lab
        whitelist = read_json(POLICY_PATH).get("whitelist", [])
        extra = EXTRA_HOST["name"] if EXTRA_HOST["name"] in lab.dynamic_hosts \
            else None
        regular = lab.hosts_with_role("sensor")
        running = any(n in lab.sensors and lab.sensors[n].poll() is None
                      for n in regular)
        revoked = bool(self.revoke_host) and \
            lab.host_info(self.revoke_host)["ip"] not in whitelist
        return {"available": True, "busy": self.busy,
                "flood_host": self.flood_host, "attacker": self.attacker,
                "revoke_host": self.revoke_host, "revoked": revoked,
                "extra_host": extra, "sensors_running": running,
                "has_link": self.link is not None}

    def run(self, name):
        action = self.actions.get(name)
        if action is None:
            return False, "unknown scenario: %s" % name
        if not self.lock.acquire(blocking=False):
            return False, "another scenario is still running: %s" % self.busy
        self.busy = name
        try:
            return True, action()
        except LabError as exc:
            return False, str(exc)
        except Exception as exc:
            return False, "%s: %s" % (type(exc).__name__, exc)
        finally:
            self.busy = None
            self.lock.release()

    def flood(self):
        if not self.flood_host:
            raise LabError("no sensor host to flood from")
        self.lab.burst(self.flood_host, rate=1000, duration=20)
        return ("%s floods the broker for 20 s; the controller should block "
                "it within a few seconds" % self.flood_host)

    def probe(self):
        if not self.attacker:
            raise LabError("no attacker host in the topology")
        lab = self.lab
        proc = lab.net.get(self.attacker).popen(
            [sys.executable, os.path.join(MQTT_DIR, "tcp_probe.py"),
             lab.broker_ip, str(lab.mqtt_port), "3"],
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        try:
            out, _ = proc.communicate(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()
            out = b""
        text = out.decode() if isinstance(out, bytes) else (out or "")
        result = next((state for state in ("OPEN", "CLOSED", "FILTERED")
                       if state in text), "FILTERED")
        return "%s -> broker port %d: %s" % (
            self.attacker, lab.mqtt_port, result)

    def set_link(self, state):
        if not self.link:
            raise LabError("the topology has no link between switches")
        self.lab.set_link(self.link["a"], self.link["b"], state)
        return "link %s-%s is %s" % (
            self.link["a"], self.link["b"], state)

    def add_sensor(self):
        lab, extra = self.lab, EXTRA_HOST
        if extra["name"] in lab.net.nameToNode:
            raise LabError("%s is already in the network" % extra["name"])
        since = time.time()
        lab.add_sensor(extra["name"], extra["ip"], extra["user"],
                       extra["topic"])
        lab.wait_for_alert("POLICY_RELOADED", since, timeout=10)
        lab.start_sensor(extra["name"])
        return "%s (%s) plugged in, whitelisted and publishing" % (
            extra["name"], extra["ip"])

    def remove_sensor(self):
        name = EXTRA_HOST["name"]
        if name not in self.lab.dynamic_hosts:
            raise LabError("%s is not in the network" % name)
        self.lab.remove_sensor(name)
        return "%s removed from the network and from the whitelist" % name

    def set_allowed(self, allowed):
        if not self.revoke_host:
            raise LabError("no sensor host")
        ip = self.lab.host_info(self.revoke_host)["ip"]
        self.lab.set_whitelisted(ip, allowed)
        return "%s (%s) %s the whitelist" % (
            self.revoke_host, ip, "added back to" if allowed
            else "removed from")

    def sensors_stop(self):
        for name in self.lab.hosts_with_role("sensor"):
            self.lab.stop_sensor(name)
        return "regular sensors stopped"

    def sensors_start(self):
        for name in self.lab.hosts_with_role("sensor"):
            self.lab.start_sensor(name)
        return "regular sensors started"

    def reset(self):
        lab = self.lab
        if self.link:
            lab.set_link(self.link["a"], self.link["b"], "up")
        if EXTRA_HOST["name"] in lab.dynamic_hosts:
            lab.remove_sensor(EXTRA_HOST["name"])
        if read_json(POLICY_PATH) != lab.original_policy:
            write_json_atomic(POLICY_PATH, lab.original_policy)
        for name in lab.hosts_with_role("sensor"):
            proc = lab.sensors.get(name)
            if proc is None or proc.poll() is not None:
                lab.start_sensor(name)
        return "link up, extra sensor removed, whitelist restored, sensors on"


def _make_handler(scenarios):
    class Handler(BaseHTTPRequestHandler):
        def _reply(self, code, payload):
            body = json.dumps(payload).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _trusted(self):
            return self.headers.get("X-Lab-Control") == "1"

        def do_GET(self):
            if self.path == "/status" and self._trusted():
                self._reply(200, scenarios.status())
            else:
                self._reply(404, {"ok": False})

        def do_POST(self):
            if self.path != "/action" or not self._trusted():
                self._reply(404, {"ok": False})
                return
            try:
                length = max(0, min(
                    int(self.headers.get("Content-Length", 0)), 4096))
                name = json.loads(self.rfile.read(length) or b"{}").get("name")
            except (ValueError, AttributeError):
                self._reply(400, {"ok": False, "message": "bad request"})
                return
            ok, message = scenarios.run(str(name))
            self._reply(200, {"ok": ok, "message": message})

        def log_message(self, *_args):
            pass

    return Handler


def start(lab, port=CONTROL_PORT):
    """Start the service in a background thread. Returns the server."""
    server = ThreadingHTTPServer(("127.0.0.1", port),
                                 _make_handler(Scenarios(lab)))
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server
