"""Cold start measurement on a real link.

    python3 -B bench/coldstart_bench.py <state-dir> <peer-ip> <port> [runs]

Measures, per run, the time from restarting the client service until the first
byte actually crosses the overlay: the local process start, the lease/config
fetch, the mesh interface appearing, and the first successful TCP connect to the
peer's benchmark port. Requires root (systemctl) and an already enrolled state
directory.
"""
import json
import re
import socket
import subprocess as sp
import sys
import time
from pathlib import Path

UNIT = 'axis-sc-c.service'


def sh(*args):
    return sp.run(args, capture_output=True, text=True, timeout=60)


def wait(predicate, deadline):
    while time.monotonic() < deadline:
        value = predicate()
        if value:
            return time.monotonic(), value
        time.sleep(0.02)
    return None, None


def one_run(state, peer, port):
    bind = Path(state) / 'binding.json'
    mesh = Path(state) / 'network' / 'mesh.log'
    before = mesh.stat().st_size if mesh.exists() else 0
    t0 = time.monotonic()
    sh('systemctl', 'restart', UNIT)
    started_at, _ = wait(lambda: sp.run(['systemctl', 'is-active', UNIT], capture_output=True, text=True).stdout.strip() == 'active',
                         t0 + 30)
    def has_iface():
        out = sh('ip', '-br', 'addr').stdout
        return re.search(r'axis\d+\s+.*10\.78\.', out)
    iface_at, _ = wait(has_iface, t0 + 30)
    def has_lease():
        if not bind.exists():
            return False
        try:
            cfg = json.loads(bind.read_text()).get('config') or {}
        except ValueError:
            return False
        return cfg.get('expires', 0) > time.time()
    lease_at, _ = wait(has_lease, t0 + 30)
    def connected():
        try:
            s = socket.create_connection((peer, port), timeout=0.5)
            s.close()
            return True
        except OSError:
            return False
    conn_at, _ = wait(connected, t0 + 60)
    log = mesh.read_text()[before:] if mesh.exists() else ''
    return dict(
        service_active_s=round(started_at - t0, 2) if started_at else None,
        interface_s=round(iface_at - t0, 2) if iface_at else None,
        lease_s=round(lease_at - t0, 2) if lease_at else None,
        first_connect_s=round(conn_at - t0, 2) if conn_at else None,
        hub_connected=('Hub connected' in log),
        direct_path=('direct' in log),
    )


def main():
    if len(sys.argv) < 4:
        raise SystemExit(__doc__)
    state, peer, port = sys.argv[1], sys.argv[2], int(sys.argv[3])
    runs = int(sys.argv[4]) if len(sys.argv) > 4 else 3
    results = []
    for _ in range(runs):
        results.append(one_run(state, peer, port))
        print(json.dumps(results[-1]), flush=True)
        time.sleep(2)
    print(json.dumps(results, indent=2))


if __name__ == '__main__':
    main()
