#!/usr/bin/env python3
"""Mininet topology, built from config/topology.json.

Used by the automation scripts. It can also be run on its own to get a bare
network with the Mininet prompt (start the controller first):

    sudo python3 topology/topo.py
"""
import json
import os
import sys

from mininet.cli import CLI
from mininet.link import TCLink
from mininet.log import setLogLevel
from mininet.net import Mininet
from mininet.node import OVSSwitch, RemoteController

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TOPOLOGY_PATH = os.path.join(ROOT, "config", "topology.json")


def load_topology(path=TOPOLOGY_PATH):
    with open(path, "r", encoding="utf-8") as handle:
        return json.load(handle)


def build_net(topology=None):
    """Create (but do not start) the Mininet network."""
    topology = topology or load_topology()
    prefix = topology.get("prefix_len", 24)
    net = Mininet(controller=None, switch=OVSSwitch, link=TCLink,
                  autoSetMacs=False, build=False)

    ctrl = topology["controller"]
    net.addController("c0", controller=RemoteController,
                      ip=ctrl["ip"], port=int(ctrl["port"]))

    for name in topology["switches"]:
        # Without a controller a 'secure' switch forwards nothing.
        net.addSwitch(name, protocols="OpenFlow13", failMode="secure")

    for name, host in topology["hosts"].items():
        node = net.addHost(name, ip="%s/%d" % (host["ip"], prefix),
                           mac=host["mac"])
        net.addLink(node, net.get(host["switch"]))

    for link in topology.get("switch_links", []):
        options = {}
        if link.get("bw_mbit"):
            options["bw"] = link["bw_mbit"]
        if link.get("delay"):
            options["delay"] = link["delay"]
        net.addLink(net.get(link["a"]), net.get(link["b"]), **options)

    return net


def quiet_hosts(net):
    """Stop IPv6 chatter, which would only add noise at the controller."""
    for host in net.hosts:
        host.cmd("sysctl -q -w net.ipv6.conf.all.disable_ipv6=1")
        host.cmd("sysctl -q -w net.ipv6.conf.default.disable_ipv6=1")


if __name__ == "__main__":
    if os.geteuid() != 0:
        sys.exit("Mininet needs root: sudo python3 topology/topo.py")
    setLogLevel("info")
    network = build_net()
    network.start()
    quiet_hosts(network)
    try:
        CLI(network)
    finally:
        network.stop()
