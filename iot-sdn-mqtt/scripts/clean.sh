#!/usr/bin/env bash
# Stop anything the lab may have left behind after a crash.
#   sudo bash scripts/clean.sh
cd "$(dirname "$0")/.."
pkill -f "controller/run_controller.py" 2>/dev/null
pkill -f "run/mosquitto.conf" 2>/dev/null
pkill -f "mqtt/sensor.py" 2>/dev/null
pkill -f "mqtt/subscriber.py" 2>/dev/null
mn -c >/dev/null 2>&1
rm -rf run
echo "clean"
