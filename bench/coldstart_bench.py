"""Cold start measurement on a real link.

    python3 -B bench/coldstart_bench.py <state-dir> <peer-ip> <port> [runs]

Measures, per run, the time from restarting the client service until the first
byte actually crosses the overlay: the local process start, the lease/config
fetch, the mesh interface appearing, and the first successful TCP connect to the
peer's HTTP proof port. Requires root (systemctl) and an already enrolled state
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


def one_run(state, peer, port):
    bind = Path(state) / 'binding.json'
    mesh = Path(state) / 'network' / 'mesh.log'
    before = mesh.stat().st_size if mesh.exists() else 0
    version = json.loads(bind.read_text())['version']
    t0 = time.monotonic()
    sh('systemctl', 'restart', UNIT).check_returncode()
    marks = {}
    while time.monotonic() - t0 < 60:
        observed = round(time.monotonic() - t0, 3)
        if sh('systemctl', 'is-active', UNIT).stdout.strip() == 'active':
            marks.setdefault('service_active_s', observed)
        if re.search(r'axis\d+\s+.*10\.78\.', sh('ip','-br','addr').stdout):
            marks.setdefault('interface_s', observed)
        current = json.loads(bind.read_text())
        if current['version'] > version and current['config']['expires'] > time.time():
            marks.setdefault('fresh_config_observed_s', observed)
        if mesh.exists():
            with mesh.open('rb') as stream:
                stream.seek(before)
                log = stream.read().decode(errors='replace')
            if 'Hub connected' in log:
                marks.setdefault('hub_observed_s', observed)
            if re.search(r'^' + re.escape(peer) + r' IPv[46] [0-9.]+ ms direct$', log, re.M):
                marks.setdefault('direct_observed_s', observed)
        if 'first_http_response_s' not in marks and 'interface_s' in marks:
            try:
                with socket.create_connection((peer, port), timeout=.7) as conn:
                    conn.sendall(b'GET / HTTP/1.0\r\n\r\n')
                    with conn.makefile('rb') as response:
                        if re.match(rb'HTTP/1\.[01] 200 ', response.readline(256)):
                            marks['first_http_response_s'] = round(time.monotonic()-t0,3)
            except OSError:
                pass
        if len(marks) == 6:
            return marks
        time.sleep(.05)
    raise RuntimeError(f'incomplete restart measurement: {marks}')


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
