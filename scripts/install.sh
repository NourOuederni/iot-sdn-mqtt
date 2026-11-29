#!/usr/bin/env bash
# Install everything the lab needs on Ubuntu 22.04 or 24.04.
# Run as your normal user, from anywhere:  bash scripts/install.sh
set -euo pipefail
cd "$(dirname "$0")/.."

if [ "$(id -u)" -eq 0 ]; then
  echo "Run this script as your normal user; it calls sudo when needed."
  exit 1
fi

echo "== System packages =="
sudo apt-get update
sudo apt-get install -y \
  mininet openvswitch-switch \
  mosquitto mosquitto-clients \
  python3-paho-mqtt python3-venv python3-pip python3-matplotlib \
  iperf net-tools iputils-ping tcpdump make

echo "== Services =="
# The lab starts its own broker inside a Mininet host: the system-wide
# Mosquitto service is not needed.
sudo systemctl disable --now mosquitto 2>/dev/null || true
sudo systemctl enable --now openvswitch-switch

echo "== Controller framework (virtual environment .venv) =="
python3 -m venv .venv
.venv/bin/pip install --quiet --upgrade pip
if python3 -c 'import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)'; then
  .venv/bin/pip install --quiet -r requirements-controller.txt
else
  echo "Python older than 3.10: installing Ryu instead of OS-Ken."
  echo "(This path was not tested by the author of the project.)"
  .venv/bin/pip install --quiet "setuptools==67.6.1"
  .venv/bin/pip install --quiet "eventlet==0.30.2" ryu
fi

echo "== Checks =="
.venv/bin/python -c "import sys; sys.path.insert(0, 'controller'); import compat; print('controller framework:', compat.FRAMEWORK)"
python3 -c "import paho.mqtt, mininet; print('paho-mqtt and mininet: ok')"
mn --version
ovs-vsctl --version | head -1

echo
echo "Done. Next: make check   (tests the controller, no root needed)"
echo "      then: sudo make deploy   or   sudo make test"
