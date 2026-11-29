"""Helpers shared by the MQTT clients. Works with paho-mqtt 1.x and 2.x."""
import sys

try:
    import paho.mqtt.client as mqtt
except ImportError:
    sys.exit("paho-mqtt is missing: sudo apt install python3-paho-mqtt")


def make_client(client_id, username=None, password=None):
    try:  # paho-mqtt 2.x
        client = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2,
                             client_id=client_id)
    except AttributeError:  # paho-mqtt 1.x
        client = mqtt.Client(client_id=client_id)
    if username:
        client.username_pw_set(username, password)
    # Do not wait minutes when the network drops the connection attempt.
    client.connect_timeout = 5
    return client


def succeeded(reason_code):
    """True when a CONNACK reason code means 'accepted' (paho 1.x or 2.x)."""
    if isinstance(reason_code, int):
        return reason_code == 0
    return not getattr(reason_code, "is_failure", True)
