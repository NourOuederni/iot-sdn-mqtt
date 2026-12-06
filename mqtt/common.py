"""Helpers shared by the MQTT clients. Works with paho-mqtt 1.x and 2.x."""
import os
import sys

try:
    import paho.mqtt.client as mqtt
except ImportError:
    sys.exit("paho-mqtt is missing: sudo apt install python3-paho-mqtt")


ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEFAULT_CAFILE = os.path.join(ROOT, "certs", "ca.crt")


def add_tls_arguments(parser):
    """Add --tls and --cafile to a client's command line."""
    parser.add_argument("--tls", action="store_true",
                        help="encrypt the connection (port 8883 unless --port)")
    parser.add_argument("--cafile", default=DEFAULT_CAFILE,
                        help="CA certificate that signed the broker "
                             "(default: certs/ca.crt)")


def resolve_port(args):
    """--port if given, else 8883 with --tls, else 1883."""
    if args.port:
        return args.port
    return 8883 if args.tls else 1883


def make_client(client_id, username=None, password=None, cafile=None):
    try:  # paho-mqtt 2.x
        client = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2,
                             client_id=client_id)
    except AttributeError:  # paho-mqtt 1.x
        client = mqtt.Client(client_id=client_id)
    if username:
        client.username_pw_set(username, password)
    if cafile:  # TLS: check the broker certificate against this CA
        client.tls_set(ca_certs=cafile)
    # Do not wait minutes when the network drops the connection attempt.
    client.connect_timeout = 5
    return client


def succeeded(reason_code):
    """True when a CONNACK reason code means 'accepted' (paho 1.x or 2.x)."""
    if isinstance(reason_code, int):
        return reason_code == 0
    return not getattr(reason_code, "is_failure", True)
