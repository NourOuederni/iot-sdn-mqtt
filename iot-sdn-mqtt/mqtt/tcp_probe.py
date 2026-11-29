#!/usr/bin/env python3
"""Tell whether a TCP port answers: prints OPEN, CLOSED or FILTERED.

FILTERED means no answer at all, which is what a drop rule produces.
"""
import socket
import sys


def probe(host, port, timeout=3.0):
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        sock.connect((host, port))
        return "OPEN"
    except socket.timeout:
        return "FILTERED"
    except ConnectionRefusedError:
        return "CLOSED"
    except OSError:
        return "FILTERED"
    finally:
        sock.close()


if __name__ == "__main__":
    if len(sys.argv) < 3:
        sys.exit("usage: tcp_probe.py HOST PORT [TIMEOUT]")
    wait = float(sys.argv[3]) if len(sys.argv) > 3 else 3.0
    state = probe(sys.argv[1], int(sys.argv[2]), wait)
    print(state)
    sys.exit(0 if state == "OPEN" else 1)
