"""Launch via unshare -Urnm python3 -B test_solo_lab.py /path/to/axis."""
import json
import os
from pathlib import Path
import subprocess as sp
import sys
import tempfile
import time
from contextlib import ExitStack
from http.server import BaseHTTPRequestHandler, HTTPServer
import ssl

from node_adapter import isolated


def mount_owned():
    import fcntl
    with open('/proc/self/ns/mnt', 'rb', buffering=0) as ns:
        owner = fcntl.ioctl(ns.fileno(), 0xb701)
        try:
            return os.fstat(owner).st_ino == os.stat('/proc/self/ns/user').st_ino
        finally:
            os.close(owner)


def serve(host, port, *cert):
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path != '/proof':
                self.send_error(404)
                return
            self.send_response(200)
            body = b'axis-home-proof' if cert else self.client_address[0].encode()
            self.send_header('Content-Length', str(len(body)))
            self.end_headers()
            self.wfile.write(body)
    server = HTTPServer((host, int(port)), Handler)
    if cert:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(*cert)
        server.socket = ctx.wrap_socket(server.socket, server_side=True)
    server.serve_forever()


def run(*args, ns=None, data=None):
    cmd = ['ip', 'netns', 'exec', ns] if ns else []
    return sp.check_output(cmd + list(args), text=True, input=data, timeout=10).strip()


def lab(axis, tmp, stack, enroll=False, sc=False):
    def launch(ns, *args):
        proc = sp.Popen(['ip', 'netns', 'exec', ns, *args])
        def stop():
            proc.terminate()
            proc.wait(timeout=5)
        stack.callback(stop)
        return proc

    run('mount', '--make-rprivate', '/')
    run('mount', '-t', 'tmpfs', 'tmpfs', '/run')
    run('ip', 'link', 'add', 'wan', 'type', 'bridge')
    run('ip', 'link', 'set', 'wan', 'up')
    for name in ('vps', 'home', 'mobile', 'nat1', 'nat2', 'web'):
        run('ip', 'netns', 'add', name)
        run('ip', 'link', 'set', 'lo', 'up', ns=name)
    for i, name in enumerate(('vps', 'nat1', 'nat2', 'web'), 1):
        run('ip', 'link', 'add', name, 'type', 'veth', 'peer', 'name', 'wan0', 'netns', name)
        run('ip', 'link', 'set', name, 'master', 'wan')
        run('ip', 'link', 'set', name, 'up')
        run('ip', 'addr', 'add', f'192.0.2.{i}/24', 'dev', 'wan0', ns=name)
        run('ip', 'link', 'set', 'wan0', 'up', ns=name)
    clients = ('home', 'mobile')
    for i, name in enumerate(clients, 1):
        nat = f'nat{i}'
        run('ip', 'link', 'add', 'lan0', 'netns', nat, 'type', 'veth', 'peer', 'name', 'eth0', 'netns', name)
        for node, dev, last in ((nat, 'lan0', 1), (name, 'eth0', 2)):
            run('ip', 'addr', 'add', f'10.8.{i}.{last}/24', 'dev', dev, ns=node)
            run('ip', 'link', 'set', dev, 'up', ns=node)
        run('ip', 'route', 'add', 'default', 'via', f'10.8.{i}.1', ns=name)
        run('sysctl', '-qw', 'net.ipv4.ip_forward=1', ns=nat)
        run('nft', '-f', '-', ns=nat, data="""table ip edge {
 chain forward { type filter hook forward priority 0; policy drop;
 iifname "lan0" accept
 ct state established,related accept
 }
 chain post { type nat hook postrouting priority srcnat; oifname "wan0" masquerade; }
}
""")
    script = str(Path(__file__).resolve())
    launch('web', sys.executable, '-B', script, 'serve', '192.0.2.4', '8000')

    def curl(ns, *args):
        return run('curl', '--noproxy', '*', '-fsS', '--retry', '4', '--retry-connrefused',
                   '--retry-delay', '1', '--max-time', '2', *args, ns=ns)

    def baseline():
        return [(run('ip', 'route', 'show', 'default', ns=n),
                 curl(n, 'http://192.0.2.4:8000/proof')) for n in clients]

    before = baseline()
    print('before', before, flush=True)
    if sc:
        if os.environ.get('SC_TEST_SUBNET') == '1':
            from test_subnet_network import exercise
        elif os.environ.get('SC_TEST_TCP') == '1':
            from test_tcp_network import exercise
        elif os.environ.get('SC_TEST_DIRECT') == '1':
            from test_direct_network import exercise
        else:
            from test_sc_network import exercise
        exercise(axis,tmp,launch,run)
        assert baseline() == before
        return
    hosts = ('vps', *clients)
    if enroll:
        from concurrent.futures import ThreadPoolExecutor
        cli = str(Path(script).with_name('solo_enroll.py'))
        ca, tlskey = tmp/'control.pem', tmp/'control.key'
        run('openssl','req','-x509','-newkey','rsa:2048','-nodes','-days','1',
            '-subj','/CN=control','-addext','subjectAltName=IP:192.0.2.1','-keyout',tlskey,'-out',ca)
        def args(n, *a):
            return [sys.executable,'-B',cli,'--root',tmp/n,'--axis',axis,'--ca',ca,
                    '--url','https://192.0.2.1:8444',*a]
        def cmd(n,*a,data=None):
            return run(*args(n,*a),ns=n,data=data)
        def rejected(n,*a,data=None):
            try:
                cmd(n,*a,data=data)
            except sp.CalledProcessError:
                return
            raise AssertionError('unexpected success')
        def control():
            proc = launch('vps', *args('vps','serve','192.0.2.1',ca,tlskey))
            curl('home','--cacert',ca,'-X','GET','-o','/dev/null','-w','%{http_code}',
                 '--no-fail','https://192.0.2.1:8444')
            return proc
        cmd('vps','init')
        cmd('vps','create-user','lab-owner')
        server = control()
        expired = cmd('vps','invite','home','1')
        fps = {n:cmd(n,'identity') for n in clients}
        time.sleep(1.1)
        rejected('home','register',data=expired)
        for n in clients:
            token = cmd('vps','invite',n,'120')
            def attempt(_):
                try:
                    cmd(n,'register',data=token)
                    return True
                except sp.CalledProcessError:
                    return False
            with ThreadPoolExecutor(2) as pool:
                assert sum(pool.map(attempt,range(2))) == 1
            rejected(n,'register',data=token)
            rejected('vps','approve',n,'0'*64)
            rejected(n,'pull')
            cmd('vps','approve',n,fps[n])
            rejected(n,'pull')
            cmd('vps','bind-owner',n,'lab-owner',fps[n])
        server.terminate()
        server.wait(5)
        control()
        cmd('vps','vps-apply')
        for n in clients:
            cmd(n,'pull')
            assert (tmp/n/'version').read_text() == '2'
    else:
        profiles = {}
        for i, node in enumerate(hosts, 1):
            directory = tmp / node
            directory.mkdir()
            profile = directory / 'axis0.conf'
            profiles[node] = profile
            run(axis, 'init', profile, ns=node)
            with profile.open('a') as out:
                out.write(f'\nAddress = 10.77.0.{i}/32\nListenPort = 51820\nLanes = 1\n')
        for i, node in enumerate(clients, 2):
            pair = tmp / f'{node}.pair'
            profile = profiles[node]
            vps = profiles['vps']
            run(axis, 'pair', profile, str(vps)+'.pub', pair, ns=node)
            run(axis, 'peer', 'add', vps, str(profile)+'.pub', pair, f'10.77.0.{i}/32', ns='vps')
            remote = 5-i
            run(axis, 'peer', 'add', profile, str(vps)+'.pub', pair,
                f'10.77.0.{remote}/32', '192.0.2.1:51820', ns=node)
            with profile.open('a') as out:
                out.write('\nPersistentKeepalive = 1\n')
    run('sysctl', '-qw', 'net.ipv4.ip_forward=1', ns='vps')
    run('nft', '-f', '-', ns='vps', data="""table ip solo {
 chain forward { type filter hook forward priority 0; policy drop;
 iifname "axis0" oifname "axis0" ip saddr 10.77.0.3 ip daddr 10.77.0.2 tcp dport 8443 counter accept
 iifname "axis0" oifname "axis0" ip saddr 10.77.0.2 ip daddr 10.77.0.3 ct state established counter accept
 iifname "axis0" oifname "axis0" ip saddr 10.77.0.3 ip daddr 10.77.0.2 tcp dport 9443 counter reject with tcp reset
 }
}
""")
    def engine_args(node):
        # Each simulated host owns its AXIS management socket directory.
        return ['unshare','-m','--propagation','private','sh','-ec',
                'mount -t tmpfs tmpfs /run/axis && exec "$@"','sh',*args(node,'run')]
    if enroll:
        Path('/run/axis').mkdir(exist_ok=True)
    for n in hosts:
        if enroll:
            process = launch(n,*engine_args(n))
        else:
            launch(n, axis.with_name('axis-tun'), '-f', profiles[n])
    cert, key = tmp/'cert.pem', tmp/'key.pem'
    run('openssl','req','-x509','-newkey','rsa:2048','-nodes','-days','1','-subj','/CN=home.test',
        '-addext','subjectAltName=DNS:home.test','-keyout',key,'-out',cert)
    for port in ('8443','9443'):
        launch('home', sys.executable, '-B', script, 'serve', '10.77.0.2', port, cert, key)
    def https(n, port):
        return curl(n, '--cacert', cert, '--resolve', f'home.test:{port}:10.77.0.2', f'https://home.test:{port}/proof')
    assert https('home', 9443) == 'axis-home-proof'
    assert https('mobile', 8443) == 'axis-home-proof'
    if enroll:
        process.terminate()
        process.wait(5)
        cmd('mobile','pull')
        launch('mobile',*engine_args('mobile'))
        for _ in range(100):
            if 'axis0' in run('ip','-br','addr',ns='mobile'):
                break
            time.sleep(0.05)
        assert https('mobile',8443) == 'axis-home-proof'
        run('ip','link','set','eth0','down',ns='mobile')
        rejected('mobile','pull')
        run('ip','link','set','eth0','up',ns='mobile')
        run('ip','route','replace','default','via','10.8.2.1',ns='mobile')
        cmd('mobile','pull')
        assert cmd('mobile','identity') == fps['mobile']
        assert https('mobile',8443) == 'axis-home-proof'
    try:
        https('mobile', 9443)
    except sp.CalledProcessError as err:
        assert err.returncode == 7
    else:
        raise RuntimeError('ACL bypass')
    rules = json.loads(run('nft','-j','list','chain','ip','solo','forward',ns='vps'))
    counters = [e['counter'] for obj in rules['nftables'] if 'rule' in obj for e in obj['rule']['expr'] if 'counter' in e]
    after = baseline()
    assert len(counters) == 3 and all(c['packets'] for c in counters)
    assert before == after and [x[1] for x in after] == ['192.0.2.2','192.0.2.3']
    print('home local 9443 OK; mobile verified 8443 axis-home-proof; mobile 9443 rejected')
    print('forward, return, reject', counters, 'after', after)


if __name__ == '__main__':
    if sys.argv[1] == 'serve':
        serve(*sys.argv[2:])
    else:
        if not isolated() or not mount_owned():
            sys.exit('use unshare -Urnm')
        os.umask(0o077)
        with tempfile.TemporaryDirectory() as tmp, ExitStack() as stack:
            lab(Path(sys.argv[1]).resolve(), Path(tmp), stack, sys.argv[2:] == ['--enroll'], sys.argv[2:] == ['--sc'])
