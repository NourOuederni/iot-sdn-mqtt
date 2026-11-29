"""One import point for the SDN framework.

OS-Ken is the maintained fork of Ryu and has the same programming interface.
This module loads OS-Ken when it is installed and falls back to Ryu, so the
controller application runs unchanged on both.
"""
import time

try:
    from os_ken.base import app_manager
    from os_ken.controller import ofp_event
    from os_ken.controller.handler import (CONFIG_DISPATCHER, DEAD_DISPATCHER,
                                           MAIN_DISPATCHER, set_ev_cls)
    from os_ken.lib import hub
    from os_ken.lib.packet import (ether_types, ethernet, ipv4, packet, tcp,
                                   udp)
    from os_ken.ofproto import ofproto_v1_3
    FRAMEWORK = "os-ken"
    BaseApp = app_manager.OSKenApp
except ImportError:  # pragma: no cover - depends on the installed framework
    from ryu.base import app_manager
    from ryu.controller import ofp_event
    from ryu.controller.handler import (CONFIG_DISPATCHER, DEAD_DISPATCHER,
                                        MAIN_DISPATCHER, set_ev_cls)
    from ryu.lib import hub
    from ryu.lib.packet import (ether_types, ethernet, ipv4, packet, tcp,
                                udp)
    from ryu.ofproto import ofproto_v1_3
    FRAMEWORK = "ryu"
    BaseApp = app_manager.RyuApp

# Ryu runs on green threads and needs its own sleep; OS-Ken uses real threads.
sleep = getattr(hub, "sleep", time.sleep)

__all__ = [
    "app_manager", "ofp_event", "CONFIG_DISPATCHER", "DEAD_DISPATCHER",
    "MAIN_DISPATCHER", "set_ev_cls", "hub", "ether_types", "ethernet", "ipv4",
    "packet", "tcp", "udp", "ofproto_v1_3", "FRAMEWORK", "BaseApp", "sleep",
]
