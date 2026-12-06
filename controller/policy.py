"""Access policy for the MQTT broker (pure Python, no SDN framework needed).

The controller asks this module one question for every new IPv4 flow:
"may this source talk to this destination on this service?"
"""
import ipaddress
import json

ALLOW_MQTT = "allow_mqtt"      # whitelisted host -> broker, MQTT port
ALLOW_ICMP = "allow_icmp"      # whitelisted host -> broker, ping
ALLOW_OTHER = "allow_other"    # traffic that is not going to the broker
DENY_SOURCE = "deny_source"    # host is not on the whitelist
DENY_SERVICE = "deny_service"  # whitelisted host, but not an allowed service

IPPROTO_ICMP = 1
IPPROTO_TCP = 6

DEFAULTS = {
    "mqtt_ports": [1883, 8883],
    "whitelist": [],
    "rate_exempt": [],
    "allow_icmp_to_broker": True,
    "poll_interval_s": 2,
    "threshold_pps": 100,
    "threshold_bytes_per_s": 50000,
    "consecutive_windows": 2,
    "block_duration_s": 30,
    "acl_deny_timeout_s": 30,
    # Anomaly detection (Isolation Forest, see controller/anomaly.py).
    # Off by default: the controller then behaves exactly as before.
    "anomaly_enabled": False,
    "anomaly_model": "config/anomaly_model.json",
    "anomaly_action": "alert",          # "alert" or "block"
    "anomaly_windows": 4,
    "anomaly_alert_interval_s": 30,
}

ANOMALY_ACTIONS = ("alert", "block")


class PolicyError(ValueError):
    pass


class Policy:
    def __init__(self, data):
        if "broker_ip" not in data:
            raise PolicyError("policy needs a 'broker_ip'")
        merged = dict(DEFAULTS)
        merged.update(data)
        try:
            self.broker_ip = str(ipaddress.ip_address(merged["broker_ip"]))
            self.whitelist = {str(ipaddress.ip_address(ip))
                              for ip in merged["whitelist"]}
            self.rate_exempt = {str(ipaddress.ip_address(ip))
                                for ip in merged["rate_exempt"]}
            self.mqtt_ports = {int(p) for p in merged["mqtt_ports"]}
        except (ValueError, TypeError) as exc:
            raise PolicyError("invalid address or port in policy: %s" % exc)
        self.allow_icmp_to_broker = bool(merged["allow_icmp_to_broker"])
        self.poll_interval_s = float(merged["poll_interval_s"])
        self.threshold_pps = float(merged["threshold_pps"])
        self.threshold_bytes_per_s = float(merged["threshold_bytes_per_s"])
        self.consecutive_windows = int(merged["consecutive_windows"])
        self.block_duration_s = int(merged["block_duration_s"])
        self.acl_deny_timeout_s = int(merged["acl_deny_timeout_s"])
        if self.poll_interval_s <= 0 or self.consecutive_windows < 1:
            raise PolicyError("poll_interval_s must be > 0 and "
                              "consecutive_windows >= 1")
        self._read_anomaly_settings(merged)

    def _read_anomaly_settings(self, merged):
        enabled = merged["anomaly_enabled"]
        if not isinstance(enabled, bool):
            raise PolicyError("anomaly_enabled must be true or false")
        model = merged["anomaly_model"]
        if not isinstance(model, str) or not model.strip():
            raise PolicyError("anomaly_model must be a file name")
        action = merged["anomaly_action"]
        if action not in ANOMALY_ACTIONS:
            raise PolicyError("anomaly_action must be one of: %s"
                              % ", ".join(ANOMALY_ACTIONS))
        windows = merged["anomaly_windows"]
        if (not isinstance(windows, int) or isinstance(windows, bool)
                or windows < 1):
            raise PolicyError("anomaly_windows must be an integer >= 1")
        interval = merged["anomaly_alert_interval_s"]
        if (not isinstance(interval, (int, float))
                or isinstance(interval, bool) or interval < 0):
            raise PolicyError("anomaly_alert_interval_s must be a number >= 0")
        self.anomaly_enabled = enabled
        self.anomaly_model = model.strip()
        self.anomaly_action = action
        self.anomaly_windows = windows
        self.anomaly_alert_interval_s = float(interval)

    @classmethod
    def load(cls, path):
        with open(path, "r", encoding="utf-8") as handle:
            try:
                return cls(json.load(handle))
            except json.JSONDecodeError as exc:
                raise PolicyError("policy file is not valid JSON: %s" % exc)

    def decide(self, src_ip, dst_ip, ip_proto, dst_port=None):
        """Return one of the ALLOW_* / DENY_* verdicts for a new flow."""
        if dst_ip != self.broker_ip:
            return ALLOW_OTHER
        if src_ip not in self.whitelist:
            return DENY_SOURCE
        if ip_proto == IPPROTO_TCP and dst_port in self.mqtt_ports:
            return ALLOW_MQTT
        if ip_proto == IPPROTO_ICMP and self.allow_icmp_to_broker:
            return ALLOW_ICMP
        return DENY_SERVICE
