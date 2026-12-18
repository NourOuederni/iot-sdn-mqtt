#!/usr/bin/env python3
"""Deploy the whole lab with one command and open an interactive prompt.

    sudo python3 automation/deploy.py

Starts the controller, the Mininet network, the Mosquitto broker, the
subscriber and the sensors. The prompt is the Mininet one (pingall, h1 ping h3,
link s1 s2 down, ...) plus the lab commands listed by 'labhelp'.
Leaving the prompt (exit or Ctrl-D) stops and cleans everything.
"""
import argparse
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import gen_doc  # noqa: E402
import monitor_report  # noqa: E402
import control  # noqa: E402
from lab import DOCS_DIR, LOG_DIR, Lab, LabError, give_back_to_user  # noqa: E402

LAB_HELP = """
Lab commands (the usual Mininet commands also work):
  status                    processes, whitelist and blocked hosts at a glance
  alerts [N]                last N alerts (default 10)
  flows                     flow rules installed on every switch
  received [N]              last N messages seen by the subscriber
  sensors start|stop        start or stop the regular sensors
  burst HOST [RATE] [SEC]   high-rate publisher, e.g. burst h2 1000 20
  probe HOST [PORT]         can HOST open a TCP connection to the broker?
  allow IP | deny IP        add or remove an address in the whitelist
  addsensor NAME IP         plug a new sensor (MQTT user sensor3) and allow it
  delsensor NAME            remove a sensor added with addsensor
  gendoc                    regenerate docs/network_documentation.md
  monitor                   regenerate docs/monitoring_report.md
"""


def make_cli(lab):
    from mininet.cli import CLI

    class LabCLI(CLI):
        prompt = "iot-lab> "

        def do_labhelp(self, _line):
            "Show the lab commands"
            print(LAB_HELP)

        def do_status(self, _line):
            "Processes, whitelist and blocked hosts"
            from lab import POLICY_PATH, read_json
            for label, proc in [("controller", lab.controller),
                                ("broker", lab.broker),
                                ("subscriber", lab.subscriber)]:
                alive = proc is not None and proc.poll() is None
                print("%-11s %s" % (label, "running" if alive else "STOPPED"))
            print("sensors     %s" % (", ".join(sorted(lab.sensors)) or "none"))
            print("whitelist   %s"
                  % ", ".join(read_json(POLICY_PATH)["whitelist"]))
            blocks = lab.alerts("RATE_BLOCK")
            unblocks = {a.get("src"): a["epoch"] for a in lab.alerts("UNBLOCK")}
            active = sorted({a["src"] for a in blocks
                             if unblocks.get(a["src"], 0) < a["epoch"]})
            print("blocked     %s" % (", ".join(active) or "none"))

        def do_alerts(self, line):
            "alerts [N]: show the last N alerts"
            count = int(line) if line.strip().isdigit() else 10
            for alert in lab.alerts()[-count:]:
                print("%s  %-8s %-18s %s" % (alert["time"], alert["severity"],
                                             alert["type"], alert["message"]))

        def do_flows(self, _line):
            "Flow rules of every switch"
            for switch, text in lab.dump_flows().items():
                print("--- %s ---\n%s" % (switch, text))

        def do_received(self, line):
            "received [N]: last N messages seen by the subscriber"
            count = int(line) if line.strip().isdigit() else 10
            for record in lab.received()[-count:]:
                print("%-28s %-12s seq=%-6s latency=%s ms"
                      % (record.get("topic"), record.get("sensor"),
                         record.get("seq"), record.get("latency_ms")))

        def do_sensors(self, line):
            "sensors start|stop"
            names = lab.hosts_with_role("sensor")
            if line.strip() == "start":
                for name in names:
                    lab.start_sensor(name)
            elif line.strip() == "stop":
                for name in names:
                    lab.stop_sensor(name)
            else:
                print("usage: sensors start|stop")

        def do_burst(self, line):
            "burst HOST [RATE] [SECONDS]: start a high-rate publisher"
            parts = line.split()
            if not parts or parts[0] not in lab.net.nameToNode:
                print("usage: burst HOST [RATE] [SECONDS]")
                return
            try:
                lab.host_info(parts[0])["mqtt_user"]
            except KeyError:
                print("%s has no MQTT account; use a sensor host" % parts[0])
                return
            rate = float(parts[1]) if len(parts) > 1 else 1000
            seconds = float(parts[2]) if len(parts) > 2 else 20
            lab.burst(parts[0], rate=rate, duration=seconds)
            print("%s publishes %.0f messages/s for %.0f s; watch 'alerts'"
                  % (parts[0], rate, seconds))

        def do_probe(self, line):
            "probe HOST [PORT]: TCP connection test to the broker"
            parts = line.split()
            if not parts or parts[0] not in lab.net.nameToNode:
                print("usage: probe HOST [PORT]")
                return
            port = int(parts[1]) if len(parts) > 1 else lab.mqtt_port
            print("%s -> %s:%d  %s" % (parts[0], lab.broker_ip, port,
                                       lab.probe(parts[0], lab.broker_ip,
                                                 port)))

        def do_allow(self, line):
            "allow IP: add an address to the whitelist"
            if line.strip():
                lab.set_whitelisted(line.strip(), True)

        def do_deny(self, line):
            "deny IP: remove an address from the whitelist"
            if line.strip():
                lab.set_whitelisted(line.strip(), False)

        def do_addsensor(self, line):
            "addsensor NAME IP: plug a new sensor and authorise it"
            parts = line.split()
            if len(parts) != 2:
                print("usage: addsensor NAME IP   (e.g. addsensor h6 10.0.0.6)")
                return
            try:
                since = time.time()
                lab.add_sensor(parts[0], parts[1], "sensor3",
                               "iot/room2/temperature")
                # Start publishing only once the controller knows the new
                # address, otherwise the first connection is refused.
                if lab.wait_for_alert("POLICY_RELOADED", since,
                                      timeout=10) is None:
                    print("warning: the controller has not reloaded the "
                          "policy yet")
                lab.start_sensor(parts[0])
            except LabError as exc:
                print("error: %s" % exc)

        def do_delsensor(self, line):
            "delsensor NAME: remove a sensor added with addsensor"
            try:
                lab.remove_sensor(line.strip())
            except LabError as exc:
                print("error: %s" % exc)

        def do_gendoc(self, _line):
            "Regenerate the network documentation"
            print("written:", gen_doc.generate(flows=lab.dump_flows()))

        def do_monitor(self, _line):
            "Regenerate the monitoring report"
            print("written:", monitor_report.generate())

    return LabCLI


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--no-sensors", action="store_true",
                        help="do not start the regular sensors")
    args = parser.parse_args()

    lab = Lab()
    buttons = None
    try:
        lab.start(sensors=not args.no_sensors)
        try:
            buttons = control.start(lab)
            print("[lab] scenario buttons ready for the console "
                  "(python3 automation/console.py)")
        except OSError as exc:
            print("[lab] scenario buttons unavailable: %s" % exc)
        print("\nLab ready. Type 'labhelp' for the lab commands, "
              "'exit' to stop everything.\n")
        make_cli(lab)(lab.net)
    except LabError as exc:
        print("\nERROR: %s" % exc)
        return 2
    finally:
        if buttons is not None:
            buttons.shutdown()
            buttons.server_close()
        lab.stop()
        give_back_to_user(DOCS_DIR, LOG_DIR)
    return 0


if __name__ == "__main__":
    sys.exit(main())
