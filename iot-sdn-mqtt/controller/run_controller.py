#!/usr/bin/env python3
"""Start the IoT controller.

Recent OS-Ken releases no longer ship a command-line launcher, so this small
script does the job. It also works when only Ryu is installed.

    python3 controller/run_controller.py [--port 6653] [--verbose]
"""
import argparse
import logging
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)


def main():
    parser = argparse.ArgumentParser(description="IoT SDN controller")
    parser.add_argument("--port", type=int, default=6653,
                        help="OpenFlow TCP port to listen on (default 6653)")
    parser.add_argument("--verbose", action="store_true",
                        help="debug logging")
    args = parser.parse_args()

    try:
        from compat import FRAMEWORK, app_manager
    except ImportError:
        sys.exit("Neither OS-Ken nor Ryu is installed in this Python "
                 "environment.\nInstall one of them:  pip install os-ken")

    if FRAMEWORK == "os-ken":
        from os_ken import cfg
        from os_ken.controller import controller  # noqa: F401 (registers options)
    else:
        from ryu.lib import hub
        hub.patch(thread=False)     # what ryu-manager does before anything
        from ryu import cfg
        from ryu.controller import controller  # noqa: F401
        assert controller

    cfg.CONF(args=["--ofp-tcp-listen-port", str(args.port)],
             project="iot-sdn-mqtt", default_config_files=[])
    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(asctime)s %(levelname)-7s %(name)s: %(message)s")

    print("Starting IoT controller (%s) on OpenFlow port %d"
          % (FRAMEWORK, args.port), flush=True)
    try:
        app_manager.AppManager.run_apps(["iot_controller"])
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
