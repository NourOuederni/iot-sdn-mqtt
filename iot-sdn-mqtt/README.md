# IoT network with SDN and MQTT

An emulated IoT network (Mininet + Open vSwitch) in which an SDN controller
protects a Mosquitto MQTT broker: access control, traffic monitoring, and
automatic blocking of abnormal publishers. Everything is deployed, tested and
documented by scripts.

The step-by-step guide is `tutorial_iot_sdn_mqtt.pdf`.

## Quick start (Ubuntu 22.04 or 24.04)

```bash
bash scripts/install.sh     # packages + controller framework, once
make check                  # controller tests, no root needed
sudo make test              # deploy, run the 9 scenarios, write the reports
sudo make deploy            # deploy and get the interactive lab prompt
```

## Layout

| Path | Content |
| --- | --- |
| `config/topology.json` | Switches, hosts, links, MQTT accounts: the network is built from this file |
| `config/policy.json` | Whitelist, MQTT ports, detection thresholds: reloaded live by the controller |
| `controller/` | SDN application (`iot_controller.py`), its launcher and its pure-logic modules |
| `topology/topo.py` | Builds the Mininet network from `topology.json` |
| `mqtt/` | Simulated sensor, subscriber, TCP probe |
| `automation/deploy.py` | One-command deployment and lab prompt |
| `automation/run_tests.py` | Nine automated scenarios and the test report |
| `automation/lab.py` | Start/stop, add/remove sensor, link up/down, load generation |
| `automation/alert_watcher.py` | Live alert display, with a hook for notifications |
| `automation/dashboard.py` | Live web view of the topology, link state, blocked hosts and alerts |
| `automation/console.py` | Animated monitoring console: delivery, rates, latency, flow rules, alerts, detection |
| `automation/monitor_report.py` | Monitoring report and chart from the collected counters |
| `automation/gen_doc.py` | Network documentation generated from the configuration |
| `tests/` | Unit tests and a controller test that uses a fake OpenFlow switch |
| `docs/` | Generated reports |
| `logs/` | `alerts.jsonl`, `stats.csv`, `received.jsonl`, process logs |

## Controller framework

The controller runs on OS-Ken, the maintained fork of Ryu, and falls back to
Ryu when only Ryu is installed (`controller/compat.py`). The passwords in
`config/topology.json` are lab values for an emulated network only.
