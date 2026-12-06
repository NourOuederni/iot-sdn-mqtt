"""The whole lab as one Python object.

Lab starts and stops every piece (controller, Mininet network, broker, MQTT
clients) and offers the operations the other scripts automate: adding and
removing a sensor, changing the whitelist, cutting a link, generating load.

Used by automation/deploy.py (interactive) and automation/run_tests.py.
"""
import json
import os
import re
import shlex
import shutil
import socket
import subprocess
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

CONFIG_DIR = os.path.join(ROOT, "config")
POLICY_PATH = os.path.join(CONFIG_DIR, "policy.json")
TOPOLOGY_PATH = os.path.join(CONFIG_DIR, "topology.json")
LOG_DIR = os.path.join(ROOT, "logs")
RUN_DIR = os.path.join(ROOT, "run")
DOCS_DIR = os.path.join(ROOT, "docs")
MQTT_DIR = os.path.join(ROOT, "mqtt")
CERTS_DIR = os.path.join(ROOT, "certs")
TLS_PORT = 8883

ALERTS_PATH = os.path.join(LOG_DIR, "alerts.jsonl")
STATS_PATH = os.path.join(LOG_DIR, "stats.csv")
RECEIVED_PATH = os.path.join(LOG_DIR, "received.jsonl")

REQUIRED_TOOLS = ["mn", "ovs-vsctl", "ovs-ofctl", "mosquitto",
                  "mosquitto_passwd", "iperf", "ping"]


class LabError(RuntimeError):
    pass


def read_json(path):
    with open(path, "r", encoding="utf-8") as handle:
        return json.load(handle)


def write_json_atomic(path, data):
    """Write through a temporary file so readers never see half a file."""
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as handle:
        json.dump(data, handle, indent=2)
        handle.write("\n")
    os.replace(tmp, path)


def read_jsonl(path):
    if not os.path.exists(path):
        return []
    records = []
    with open(path, "r", encoding="utf-8") as handle:
        for line in handle:
            line = line.strip()
            if not line:
                continue
            try:
                records.append(json.loads(line))
            except ValueError:
                pass  # a line still being written
    return records


def controller_python():
    """The Python that has the SDN framework: the project venv if present."""
    venv = os.path.join(ROOT, ".venv", "bin", "python")
    return venv if os.path.exists(venv) else sys.executable


def port_open(host, port, timeout=0.5):
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def give_back_to_user(*paths):
    """Files created under sudo belong to root; hand them back to the user."""
    uid, gid = os.environ.get("SUDO_UID"), os.environ.get("SUDO_GID")
    if not uid or not gid:
        return
    for top in paths:
        if not os.path.exists(top):
            continue
        for folder, _dirs, files in os.walk(top):
            for name in [folder] + [os.path.join(folder, f) for f in files]:
                try:
                    os.chown(name, int(uid), int(gid))
                except OSError:
                    pass


class Lab:
    def __init__(self, verbose=True):
        self.verbose = verbose
        self.topology = read_json(TOPOLOGY_PATH)
        self.original_policy = read_json(POLICY_PATH)
        self.net = None
        self.controller = None
        self.broker = None
        self.subscriber = None
        self.sensors = {}        # host name -> process
        self.extra_procs = []    # load generators and other helpers
        self.dynamic_hosts = {}  # host name -> description (added at run time)

    # ------------------------------------------------------------------
    def say(self, message):
        if self.verbose:
            print("[lab] " + message, flush=True)

    @property
    def broker_ip(self):
        return self.original_policy["broker_ip"]

    @property
    def mqtt_port(self):
        return int(self.topology["mqtt"]["port"])

    def host_info(self, name):
        if name in self.dynamic_hosts:
            return self.dynamic_hosts[name]
        return self.topology["hosts"][name]

    def hosts_with_role(self, role):
        return [name for name, host in self.topology["hosts"].items()
                if host.get("role") == role]

    # ------------------------------------------------------------------
    # Start / stop
    # ------------------------------------------------------------------
    def check_environment(self):
        if os.geteuid() != 0:
            raise LabError("Mininet needs root. Run the command with sudo.")
        missing = [tool for tool in REQUIRED_TOOLS if not shutil.which(tool)]
        if missing:
            raise LabError("missing tools: %s. Run scripts/install.sh first."
                           % ", ".join(missing))
        check = subprocess.run(
            [controller_python(), "-c",
             "import sys; sys.path.insert(0, %r); import compat; "
             "print(compat.FRAMEWORK)" % os.path.join(ROOT, "controller")],
            capture_output=True, text=True)
        if check.returncode != 0:
            raise LabError("no SDN framework (OS-Ken or Ryu) for %s. "
                           "Run scripts/install.sh first." % controller_python())
        return check.stdout.strip()

    def start(self, sensors=True, fresh_logs=True):
        framework = self.check_environment()
        for folder in (LOG_DIR, RUN_DIR, DOCS_DIR):
            os.makedirs(folder, exist_ok=True)
        self.say("cleaning leftovers of a previous run")
        self._mininet_cleanup()
        if fresh_logs:
            for path in (ALERTS_PATH, STATS_PATH, RECEIVED_PATH):
                if os.path.exists(path):
                    os.remove(path)

        self.start_controller(framework)
        self.start_network()
        self.start_broker()
        self.start_subscriber()
        if sensors:
            for name in self.hosts_with_role("sensor"):
                self.start_sensor(name)
        self.say("lab is up")

    def stop(self):
        self.say("stopping the lab")
        procs = list(self.extra_procs) + list(self.sensors.values())
        procs += [self.subscriber, self.broker]
        for proc in procs:
            self._terminate(proc)
        self.sensors.clear()
        self.extra_procs = []
        if self.net is not None:
            try:
                self.net.stop()
            except Exception as exc:  # keep going: we still want the cleanup
                self.say("network stop reported: %s" % exc)
            self.net = None
        self._terminate(self.controller)
        self.controller = None
        self._mininet_cleanup()
        # Leave the policy file as we found it.
        if read_json(POLICY_PATH) != self.original_policy:
            write_json_atomic(POLICY_PATH, self.original_policy)
        give_back_to_user(LOG_DIR, RUN_DIR, DOCS_DIR, POLICY_PATH)

    @staticmethod
    def _mininet_cleanup():
        try:
            subprocess.run(["mn", "-c"], capture_output=True, timeout=60)
        except (OSError, subprocess.SubprocessError):
            pass

    @staticmethod
    def _terminate(proc):
        if proc is None or proc.poll() is not None:
            return
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()

    # ------------------------------------------------------------------
    # Controller, network, broker
    # ------------------------------------------------------------------
    def start_controller(self, framework="os-ken"):
        port = int(self.topology["controller"]["port"])
        if port_open("127.0.0.1", port):
            raise LabError(
                "port %d is already in use. Is 'sudo make deploy' still open "
                "in another terminal? Type 'exit' there. Otherwise run "
                "'sudo make clean'." % port)
        self.say("starting the controller (%s) on port %d" % (framework, port))
        log = open(os.path.join(LOG_DIR, "controller.log"), "w")
        self.controller = subprocess.Popen(
            [controller_python(),
             os.path.join(ROOT, "controller", "run_controller.py"),
             "--port", str(port)],
            stdout=log, stderr=subprocess.STDOUT, cwd=ROOT)
        deadline = time.time() + 20
        while time.time() < deadline:
            if self.controller.poll() is not None:
                raise LabError("the controller stopped at start-up; "
                               "read logs/controller.log")
            if port_open("127.0.0.1", port):
                return
            time.sleep(0.3)
        raise LabError("the controller did not open port %d in time" % port)

    def start_network(self):
        from mininet.log import setLogLevel
        from topology.topo import build_net, quiet_hosts
        # 'output' shows the results of the Mininet prompt (ping, pingall...)
        # while hiding Mininet's start-up chatter.
        setLogLevel("output")
        self.say("deploying the topology from config/topology.json")
        self.net = build_net(self.topology)
        self.net.start()
        quiet_hosts(self.net)
        if not self.net.waitConnected(timeout=15):
            raise LabError("the switches did not connect to the controller")
        self.say("switches connected to the controller")

    def tls_enabled(self):
        """True when the broker certificates exist (see gen_certs.sh)."""
        return all(os.path.exists(os.path.join(CERTS_DIR, name))
                   for name in ("ca.crt", "broker.crt", "broker.key"))

    def _write_broker_files(self):
        users = self.topology["mqtt"]["users"]
        passwd = os.path.join(RUN_DIR, "mosquitto.passwd")
        acl = os.path.join(RUN_DIR, "mosquitto.acl")
        conf = os.path.join(RUN_DIR, "mosquitto.conf")
        if os.path.exists(passwd):
            os.remove(passwd)
        first = True
        for user, entry in users.items():
            command = ["mosquitto_passwd", "-b"] + (["-c"] if first else [])
            result = subprocess.run(command + [passwd, user, entry["password"]],
                                    capture_output=True, text=True)
            if result.returncode != 0:
                raise LabError("mosquitto_passwd failed: %s" % result.stderr)
            first = False
        with open(acl, "w") as handle:
            for user, entry in users.items():
                handle.write("user %s\n" % user)
                for rule in entry["acl"]:
                    handle.write(rule + "\n")
                handle.write("\n")
        with open(conf, "w") as handle:
            handle.write(
                "# Generated by automation/lab.py - do not edit\n"
                "listener %d 0.0.0.0\n"
                "allow_anonymous false\n"
                "password_file %s\n"
                "acl_file %s\n"
                "user root\n"
                "persistence false\n"
                "log_dest file %s\n"
                "log_type error\nlog_type warning\nlog_type notice\n"
                % (self.mqtt_port, passwd, acl,
                   os.path.join(LOG_DIR, "mosquitto.log")))
        # Second listener, encrypted, when scripts/gen_certs.sh has been run.
        # Accounts and ACL above are global, so they apply to it as well.
        if self.tls_enabled():
            with open(conf, "a") as handle:
                handle.write(
                    "\nlistener %d 0.0.0.0\n"
                    "cafile %s\ncertfile %s\nkeyfile %s\n"
                    % (TLS_PORT, os.path.join(CERTS_DIR, "ca.crt"),
                       os.path.join(CERTS_DIR, "broker.crt"),
                       os.path.join(CERTS_DIR, "broker.key")))
        for path in (passwd, acl, conf):
            os.chmod(path, 0o600)
        return conf

    def start_broker(self):
        conf = self._write_broker_files()
        name = self.hosts_with_role("broker")[0]
        host = self.net.get(name)
        self.say("starting the Mosquitto broker on %s" % name)
        self.broker = host.popen(["mosquitto", "-c", conf],
                                 stdout=subprocess.DEVNULL,
                                 stderr=subprocess.DEVNULL)
        deadline = time.time() + 10
        while time.time() < deadline:
            if self.broker.poll() is not None:
                raise LabError("mosquitto stopped at start-up; "
                               "read logs/mosquitto.log")
            if self.probe(name, "127.0.0.1", self.mqtt_port, 1) == "OPEN":
                return
            time.sleep(0.3)
        raise LabError("the broker did not open port %d" % self.mqtt_port)

    def _credentials(self, user):
        return ["--user", user,
                "--password", self.topology["mqtt"]["users"][user]["password"]]

    def start_subscriber(self):
        name = self.hosts_with_role("subscriber")[0]
        info = self.host_info(name)
        self.say("starting the subscriber on %s" % name)
        self.subscriber = self.net.get(name).popen(
            [sys.executable, os.path.join(MQTT_DIR, "subscriber.py"),
             "--host", self.broker_ip, "--port", str(self.mqtt_port),
             "--topic", info["topic"], "--out", RECEIVED_PATH]
            + self._credentials(info["mqtt_user"]),
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        time.sleep(2)

    # ------------------------------------------------------------------
    # MQTT clients
    # ------------------------------------------------------------------
    def _sensor_command(self, name, sensor_id=None, topic=None, **options):
        info = self.host_info(name)
        command = [sys.executable, os.path.join(MQTT_DIR, "sensor.py"),
                   "--host", self.broker_ip, "--port", str(self.mqtt_port),
                   "--topic", topic or info["topic"],
                   "--sensor-id", sensor_id or info["mqtt_user"]]
        command += self._credentials(info["mqtt_user"])
        for key, value in options.items():
            flag = "--" + key.replace("_", "-")
            if value is True:          # a switch without a value: --tls
                command.append(flag)
            else:
                command += [flag, str(value)]
        return command

    def start_sensor(self, name, interval=1.0):
        self.stop_sensor(name)
        self.say("starting the sensor on %s" % name)
        self.sensors[name] = self.net.get(name).popen(
            self._sensor_command(name, interval=interval),
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    def stop_sensor(self, name):
        self._terminate(self.sensors.pop(name, None))

    def publish(self, name, count, sensor_id, topic=None, interval=0.2,
                timeout=30, **options):
        """Publish 'count' messages and wait. Returns the sensor's summary.

        Extra options go to sensor.py, e.g. tls=True or port=8883."""
        proc = self.net.get(name).popen(
            self._sensor_command(name, sensor_id=sensor_id, topic=topic,
                                 count=count, interval=interval, **options),
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        try:
            out, _ = proc.communicate(timeout=timeout)
        except subprocess.TimeoutExpired:
            proc.kill()
            return {"sent": 0, "error": "timeout"}
        text = out.decode() if isinstance(out, bytes) else (out or "")
        try:
            return json.loads(text.strip().splitlines()[-1])
        except (ValueError, IndexError):
            return {"sent": 0, "error": "no summary from the sensor"}

    def burst(self, name, rate=1000, duration=20, pad=100):
        """Start a high-rate publisher on a host (returns immediately)."""
        proc = self.net.get(name).popen(
            self._sensor_command(name, sensor_id="burst-" + name, rate=rate,
                                 duration=duration, pad=pad),
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.extra_procs.append(proc)
        return proc

    def received(self, sensor_id=None, since=0.0):
        return [r for r in read_jsonl(RECEIVED_PATH)
                if r.get("recv", 0) >= since
                and (sensor_id is None or r.get("sensor") == sensor_id)]

    # ------------------------------------------------------------------
    # Observation
    # ------------------------------------------------------------------
    def alerts(self, kind=None, since=0.0, **fields):
        found = []
        for alert in read_jsonl(ALERTS_PATH):
            if alert.get("epoch", 0) < since:
                continue
            if kind is not None and alert.get("type") != kind:
                continue
            if any(alert.get(k) != v for k, v in fields.items()):
                continue
            found.append(alert)
        return found

    def wait_for_alert(self, kind, since, timeout=20, **fields):
        deadline = time.time() + timeout
        while time.time() < deadline:
            found = self.alerts(kind, since, **fields)
            if found:
                return found[0]
            time.sleep(0.5)
        return None

    def ping(self, src, dst_ip, count=2, wait=1):
        """Return how many echo replies came back."""
        out = self.net.get(src).cmd("ping -c %d -W %d %s"
                                    % (count, wait, dst_ip))
        match = re.search(r"(\d+) received", out)
        return int(match.group(1)) if match else 0

    def probe(self, src, dst_ip, port, timeout=3):
        out = self.net.get(src).cmd(
            "%s %s %s %d %s" % (shlex.quote(sys.executable),
                                shlex.quote(os.path.join(MQTT_DIR,
                                                         "tcp_probe.py")),
                                dst_ip, port, timeout))
        for state in ("OPEN", "CLOSED", "FILTERED"):
            if state in out:
                return state
        return "FILTERED"

    def iperf(self, client, server, seconds=5, udp_mbit=None):
        """Generate traffic with iperf. Returns the client's output."""
        server_host = self.net.get(server)
        server_ip = self.host_info(server)["ip"]
        mode = ["-u"] if udp_mbit else []
        srv = server_host.popen(["iperf", "-s", "-p", "5001"] + mode,
                                stdout=subprocess.DEVNULL,
                                stderr=subprocess.DEVNULL)
        time.sleep(1)
        command = "iperf -c %s -p 5001 -t %d -f m" % (server_ip, seconds)
        if udp_mbit:
            command += " -u -b %sM" % udp_mbit
        try:
            return self.net.get(client).cmd(command)
        finally:
            self._terminate(srv)

    def dump_flows(self):
        flows = {}
        for switch in self.net.switches:
            flows[switch.name] = switch.cmd(
                "ovs-ofctl -O OpenFlow13 dump-flows %s" % switch.name).strip()
        return flows

    # ------------------------------------------------------------------
    # Automated operations on the network
    # ------------------------------------------------------------------
    def set_link(self, a, b, status):
        """status is 'up' or 'down'."""
        self.say("link %s-%s %s" % (a, b, status))
        self.net.configLinkStatus(a, b, status)

    def set_whitelisted(self, ip, allowed):
        policy = read_json(POLICY_PATH)
        whitelist = [entry for entry in policy.get("whitelist", [])
                     if entry != ip]
        if allowed:
            whitelist.append(ip)
        policy["whitelist"] = whitelist
        write_json_atomic(POLICY_PATH, policy)
        self.say("%s %s the whitelist" % (ip, "added to" if allowed
                                           else "removed from"))

    def add_sensor(self, name, ip, mqtt_user, topic, switch="s1",
                   whitelist=True):
        """Plug a new sensor host into a running network."""
        if name in self.net.nameToNode:
            raise LabError("%s already exists" % name)
        prefix = self.topology.get("prefix_len", 24)
        mac = "00:00:00:00:00:%02x" % (int(ip.split(".")[-1]) & 0xFF)
        self.say("adding host %s (%s) on %s" % (name, ip, switch))
        host = self.net.addHost(name, ip="%s/%d" % (ip, prefix), mac=mac)
        sw = self.net.get(switch)
        link = self.net.addLink(host, sw)
        sw.attach(link.intf2)
        host.setMAC(mac)
        host.setIP(ip, prefix)
        host.cmd("ifconfig lo up")
        host.cmd("sysctl -q -w net.ipv6.conf.all.disable_ipv6=1")
        self.dynamic_hosts[name] = {"ip": ip, "mac": mac, "switch": switch,
                                    "role": "sensor", "mqtt_user": mqtt_user,
                                    "topic": topic, "link": link}
        if whitelist:
            self.set_whitelisted(ip, True)
        return host

    def remove_sensor(self, name):
        info = self.dynamic_hosts.pop(name, None)
        if info is None:
            raise LabError("%s was not added at run time" % name)
        self.say("removing host %s" % name)
        self.stop_sensor(name)
        self.set_whitelisted(info["ip"], False)
        host = self.net.get(name)
        link = info["link"]
        self.net.get(info["switch"]).detach(link.intf2)
        self.net.delLink(link)
        self.net.delHost(host)
