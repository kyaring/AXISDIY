"""Relay fallback lab.

    unshare -Urnm SC_TEST_RELAY=1 python3 -B test_direct_lab.py /path/axis-mesh /new/evidence-dir

Reuses the direct lab topology and inserts a relay check *before* the direct path
is established: the hub is the only reachable hop, so data can only arrive if the
relay works. The check records whether the payload arrived untouched.
"""
import re
import subprocess as sp
from pathlib import Path

from test_sc_network import until

MESSAGE = b'relay-fallback-proof'


def exercise(axis, tmp, launch, run):
    py = [sys.executable, '-B']
    cert, key = tmp / 'cert', tmp / 'key'
    run('openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1', '-subj', '/CN=vps',
        '-addext', 'subjectAltName=IP:192.0.2.1', '-keyout', key, '-out', cert)
    root = tmp / 'db'
    root.mkdir()
    url = 'https://192.0.2.1:8443'
    release = tmp / 'release'
    run(*py, Path(__file__).with_name('sc-release.py'), release)
    run('sh', '-ec', 'cd "$1" && sha256sum -c SHA256SUMS', 'sh', release)
    server = release / 'axis-server'
    launch('vps', 'env', 'AXIS_ADMIN_PASSWORD=' + 'X' * 24, *py, server, '--sc', '--mode', 'direct',
           '--root', root, '--key', key, '--cert', cert, '--bind', '192.0.2.1', '--public-origin', url)
    Path('/run/axis').mkdir(exist_ok=True)
    mount = ['unshare', '-m', '--propagation', 'private', 'sh', '-ec',
             'mount -t tmpfs tmpfs /run/axis && exec "$@"', 'sh']
    launch('vps', *mount, 'env', 'AXIS_RELAY_FALLBACK=1', *py, server, '--sc-agent', '--mode', 'direct', '--root', root,
           '--axis', axis, '--network-state', tmp / 'hub', '--endpoint', '192.0.2.1')

    def web(path, who, *args):
        jar = tmp / (who + '.cookies')
        return run('curl', '--noproxy', '*', '-fsS', '--retry', '3', '--retry-connrefused', '--cacert', cert,
                   '-c', jar, '-b', jar, *args, url + path, ns='home')

    web('/signup', 'alice', '-d', 'user=alice&password=' + 'X' * 24)
    web('/login', 'admin', '-d', 'user=admin&password=' + 'X' * 24)

    def csrf(path, who):
        return re.search('name="csrf" value="([^"]+)', web(path, who))[1]

    admin = csrf('/admin', 'admin')
    import sqlite3
    db = sqlite3.connect(root / 'control.db', isolation_level=None)
    ids, addresses = {}, {}
    client = release / 'axis-client'
    for node in ('home', 'mobile'):
        page = web('/tokens', 'alice', '-d', 'csrf=' + csrf('/devices', 'alice'))
        token = re.search('<code>([^<]+)', page)[1]
        tokenfile = tmp / (node + '.token')
        tokenfile.write_text(token)
        launch(node, *mount, 'sh', '-c', 'exec "$@" < "$0"', tokenfile, *py, client,
               'up', '--mode', 'direct', '--server', url, '--token', '--state', tmp / node,
               '--ca', cert, '--axis', axis, '--interval', '1', '--name', node)
        until(lambda n=node: bool(db.execute('SELECT 1 FROM sc_devices JOIN sc_material ON device=id WHERE name=?', (n,)).fetchone()))
        ids[node], address = db.execute('SELECT id,address FROM sc_devices WHERE name=?', (node,)).fetchone()
        addresses[node] = address.split('/')[0]

    # Both directions so the far side can answer over the relay as well.
    for src, dst in ((ids['mobile'], ids['home']), (ids['home'], ids['mobile'])):
        web('/admin/grant', 'admin',
            '-d', f"csrf={admin}&src={src}&dst={dst}&proto=udp&port=9000")

    echo = f"""import socket
from pathlib import Path
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(('0.0.0.0', 9000))
while True:
    b, a = s.recvfrom(2048)
    Path({str(tmp / 'received')!r}).open('ab').write(b)
    s.sendto(b, a)
"""
    launch('home', *py, '-c', echo)
    code = (f"import socket; s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.settimeout(1);"
            f"s.sendto({MESSAGE!r},({addresses['home']!r},9000)); assert s.recv(2048)=={MESSAGE!r}")
    log = tmp / 'mobile' / 'network' / 'mesh.log'
    until(lambda: log.exists() and 'Started axis' in log.read_text())
    ok = sp.run(['ip', 'netns', 'exec', 'mobile', *py, '-c', code],
                stdout=sp.DEVNULL, stderr=sp.DEVNULL).returncode == 0
    received = (tmp / 'received').read_bytes() if (tmp / 'received').exists() else b''
    (tmp / 'result.txt').write_text(f'probe_ok={ok}\nreceived={received!r}\n')
    assert ok and MESSAGE in received, 'relay fallback did not carry the payload'
    print('RELAY carried the payload before any direct path', flush=True)
    for node in ('home', 'mobile'):
        log = (tmp / node / 'network' / 'mesh.log').read_text()
        print(f'{node} path states:', sorted({line.split()[-1] for line in log.splitlines() if 'direct' in line}), flush=True)


if __name__ == '__main__':
    """Run the relay check inside the direct lab topology."""
    import os
    import sys
    from contextlib import ExitStack
    import test_direct_network
    import test_solo_lab as solo

    if len(sys.argv) != 3:
        raise SystemExit(__doc__)
    axis = Path(sys.argv[1]).resolve()
    out = Path(sys.argv[2])
    if out.exists():
        raise SystemExit('evidence directory must not exist')
    out.mkdir(parents=True, mode=0o700)
    test_direct_network.exercise = exercise
    os.environ['SC_TEST_DIRECT'] = '1'
    os.environ['SC_TEST_RELAY'] = '1'
    with ExitStack() as stack:
        solo.lab(axis, out, stack, sc=True)
    (out / 'completed.txt').write_text('ok\n')
