"""Exit payload acceptance with a consumer, a gateway and an independent WAN.

Run as root, or inside unshare -Urnm with a private tmpfs on /run.
"""
import json
import os
from pathlib import Path
import secrets
import socket
import subprocess as sp
import sys
import tempfile
import time
from contextlib import ExitStack

import sc_exit

CONSUMER = '10.78.0.2'
GATEWAY = '10.78.0.1'
UPLINK = '10.99.1.1'
WAN = '10.99.1.2'
SCRIPT = Path(__file__).resolve()
PYTHON = [sys.executable, '-B', str(SCRIPT)]


def receive(proto, address, payload, ready):
    kind = socket.SOCK_STREAM if proto == 'tcp' else socket.SOCK_DGRAM
    with socket.socket(socket.AF_INET, kind) as server:
        server.settimeout(25)
        server.bind((address, 0))
        if proto == 'tcp':
            server.listen(1)
        ready.write_text(str(server.getsockname()[1]))
        if proto == 'tcp':
            conn, peer = server.accept()
            with conn, conn.makefile('rb') as reader:
                conn.settimeout(3)
                seen = reader.read(len(payload))
                if seen != payload:
                    raise AssertionError(f'TCP receiver got {seen!r}')
                conn.sendall(b'reply:' + seen)
        else:
            seen, peer = server.recvfrom(4096)
            if seen != payload:
                raise AssertionError(f'UDP receiver got {seen!r}')
            server.sendto(b'reply:' + seen, peer)
        print(json.dumps({'source': peer[0], 'payload': seen.decode()}))


def send(proto, address, port, payload):
    if proto == 'tcp':
        with socket.create_connection((address, port), timeout=20) as conn:
            conn.sendall(payload)
            with conn.makefile('rb') as reader:
                reply = reader.read()
    else:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as conn:
            conn.settimeout(3)
            conn.connect((address, port))
            conn.send(payload)
            reply = conn.recv(4096)
    if reply != b'reply:' + payload:
        raise AssertionError(f'{proto} client got {reply!r}')


def cmd(*args, ns=None):
    prefix = ['ip', 'netns', 'exec', ns] if ns else []
    return sp.check_output([*prefix, *map(str, args)], text=True, timeout=25).strip()


def stop(proc):
    if proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(3)
        except sp.TimeoutExpired:
            proc.kill()
            proc.wait()


def round_trip(con, wan, address, expected_source, work, proto):
    payload = f'axis-exit-{proto}-{secrets.token_hex(8)}'
    ready = work / (payload + '.port')
    receiver = sp.Popen(['ip', 'netns', 'exec', wan, *PYTHON, 'receive',
                         proto, address, payload, ready], stdout=sp.PIPE, text=True)
    try:
        for _ in range(150):
            if ready.exists() and ready.stat().st_size:
                break
            if receiver.poll() is not None:
                raise RuntimeError('WAN receiver exited before bind')
            time.sleep(.02)
        port = ready.read_text()
        cmd(*PYTHON, 'send', proto, address, port, payload, ns=con)
        out, _ = receiver.communicate(timeout=5)
        if receiver.returncode:
            raise RuntimeError(f'{proto} receiver exited {receiver.returncode}')
        observation = json.loads(out)
        if observation != {'source': expected_source, 'payload': payload}:
            raise AssertionError(f'{proto} receiver got {observation}')
        print(f'{proto.upper()} WAN received {payload} from {expected_source}, client verified reply', flush=True)
        return dict(protocol=proto, **observation, reply='reply:' + payload)
    finally:
        stop(receiver)


def install(state):
    from sc_direct import acl
    cfg = json.loads(Path(state).read_text())
    entries, own, mesh = cfg['entries'], cfg['own'], cfg['mesh']
    sc_exit.install(entries, own, mesh)
    acl([], 60, own=own, mesh=mesh, dedicated=True, exits=entries)


def lab():
    if os.geteuid() != 0:
        raise SystemExit('requires root or a private user/network/mount namespace')
    prefix = f'y{os.getpid()}'
    con, gw, wan = (prefix + suffix for suffix in 'cgw')
    with tempfile.TemporaryDirectory(dir='/run') as directory, ExitStack() as stack:
        work = Path(directory)
        for ns in (con, gw, wan):
            cmd('ip', 'netns', 'add', ns)
            stack.callback(cmd, 'ip', 'netns', 'del', ns)
            cmd('ip', 'link', 'set', 'lo', 'up', ns=ns)
        for left, right, a, b in ((con, gw, 'axis0', 'axis0'), (gw, wan, 'eth0', 'eth0')):
            cmd('ip', 'link', 'add', a, 'netns', left, 'type', 'veth', 'peer', 'name', b, 'netns', right)
        for ns in (con, gw):
            cmd('sysctl', '-qw', 'net.ipv4.conf.default.rp_filter=2', 'net.ipv4.conf.axis0.rp_filter=1',
                'net.ipv4.conf.all.rp_filter=1', ns=ns)
        for ns, dev, address in ((con, 'axis0', CONSUMER + '/32'), (gw, 'axis0', GATEWAY + '/32'),
                                 (gw, 'eth0', UPLINK + '/24'), (wan, 'eth0', WAN + '/24')):
            cmd('ip', 'addr', 'add', address, 'dev', dev, ns=ns)
            cmd('ip', 'link', 'set', dev, 'up', ns=ns)
        cmd('ip', 'route', 'add', 'default', 'via', WAN, ns=gw)
        helpers = []
        try:
            for ns, own, remote in ((con, CONSUMER, GATEWAY), (gw, GATEWAY, CONSUMER)):
                cmd('ip', 'route', 'add', remote + '/32', 'dev', 'axis0', 'src', own, ns=ns)
                entries = sc_exit.normalized([dict(consumer=CONSUMER, gateway=GATEWAY, outer=UPLINK)], own)
                state = work / (ns + '.json')
                state.write_text(json.dumps(dict(entries=entries, own=own, mesh='axis0', deadline=time.monotonic()+60)))
                log = work / (ns + '.log')
                with log.open('w') as out:
                    proc = sp.Popen(['ip', 'netns', 'exec', ns, *PYTHON, 'helper', state], stdout=out, stderr=out)
                helpers.append((ns, proc, log))
                stack.callback(stop, proc)
                for _ in range(150):
                    if proc.poll() is not None:
                        raise RuntimeError(f'{ns} helper exited {proc.returncode}')
                    if entries[0]['interface'] in {row['ifname'] for row in json.loads(cmd('ip', '-j', 'link', ns=ns))}:
                        break
                    time.sleep(.02)
                cmd(*PYTHON, 'install', state, ns=ns)
            for proto in ('tcp', 'udp'):
                round_trip(con, wan, WAN, UPLINK, work, proto)
        except BaseException:
            for ns, proc, log in helpers:
                print(f'{ns} helper status={proc.poll()}\n{log.read_text()}', file=sys.stderr)
                print(cmd('ip', '-s', 'link', ns=ns), cmd('ip', 'rule', ns=ns), file=sys.stderr)
                print(cmd('nft', 'list', 'ruleset', ns=ns), file=sys.stderr)
            raise
    print('EXIT NETWORK PASSED', flush=True)


def mesh_acceptance(work, run, web, csrf, ids, probe, admin_action, grant, client, processes, start_client, agent):
    """Run with the packaged clients enrolled by the subnet integration fixture."""
    from test_subnet_network import until

    destination = '198.51.100.42'
    # The receiver sits directly on the exit uplink, before its simulated ISP's NAT.
    run('ip', 'addr', 'add', destination + '/32', 'dev', 'lo', ns='nat1')
    run('nft', '-f', '-', ns='nat1',
        data=f'add rule ip edge input iifname "lan0" ip daddr {destination} meta l4proto {{ tcp, udp }} accept\n')
    payloads = []
    settings = ('net.ipv4.ip_forward', 'net.ipv4.conf.all.rp_filter')
    baseline = {n: run('sysctl', '-n', *settings, ns=n) for n in ('mobile', 'home')}
    pair = f"csrf={csrf}&device={ids['home']}&consumer={ids['mobile']}"
    def action(path):
        assert web(path, 'admin', '-o', '/dev/null', '-w', '%{http_code}', '-d', pair) == '303'

    def active(node):
        return any(r['ifname'].startswith('axex') for r in json.loads(run('ip', '-j', 'link', ns=node)))

    def approved():
        return all(active(node) for node in ('home', 'mobile')) and 'axis_exit' in run('nft', 'list', 'tables', ns='home')

    def cleaned(node):
        rules = json.loads(run('ip', '-j', '-N', 'rule', ns=node))
        routes = json.loads(run('ip', '-j', '-N', 'route', 'show', 'table', 'all', ns=node))
        exit_routes = any(str(r.get('table')).isdigit() and
                          sc_exit.RULE_START <= int(r['table']) < sc_exit.RULE_END for r in routes)
        return (not active(node) and not exit_routes and 'axis_exit' not in run('nft', 'list', 'tables', ns=node)
                and not any(sc_exit.RULE_START - 2 <= r['priority'] < sc_exit.RULE_END and
                            str(r.get('protocol')) == '186' for r in rules))

    def traffic(lease):
        for proto in ('tcp', 'udp'):
            route = run('ip', 'route', 'get', destination, 'ipproto', proto, ns='mobile')
            assert 'dev axex' in route, route
            try:
                observed = round_trip('mobile', 'nat1', destination, '10.8.1.2', work, proto)
                payloads.append(dict(lease=lease, **observed))
            except Exception:
                for ns in ('home', 'mobile', 'nat1'):
                    (work / f'{ns}-exit.txt').write_text(
                        run('ip', '-s', 'link', ns=ns) + '\n' + run('ip', 'rule', ns=ns) + '\n' +
                        run('ip', 'route', 'show', 'table', 'all', ns=ns) + '\n' + run('nft', 'list', 'ruleset', ns=ns))
                raise

    assert cleaned('home') and cleaned('mobile')
    action('/exit-request')
    assert 'action="/admin/exit-approve"' in web('/admin','admin')
    action('/admin/exit-approve')
    until(approved)
    traffic('exit')
    assert admin_action('approve') == '303' and grant() == '303'
    until(probe)
    traffic('subnet+exit')
    print('Signed mixed lease: subnet HTTPS and exit TCP/UDP verified', flush=True)
    action('/exit-revoke')
    until(lambda: cleaned('home') and cleaned('mobile'))
    until(probe)
    # A foreign rule in the reserved range causes apply to fail. Its owner
    # retains the rule, and the client must remove its own partial state.
    priority = str(sc_exit.RULE_START + 9)
    run('ip', 'rule', 'add', 'priority', priority, 'lookup', 'main', 'protocol', '99', ns='home')
    action('/exit-request')
    action('/admin/exit-approve')
    assert processes['home'].wait(25) != 0
    assert cleaned('home') and run('sysctl', '-n', *settings, ns='home') == baseline['home']
    run('ip', 'rule', 'del', 'priority', priority, 'protocol', '99', ns='home')
    processes['home'] = start_client('home')
    until(approved)
    traffic('reapproved')

    run(sys.executable, '-B', client, 'down', '--state', work/'mobile', ns='mobile')
    assert processes['mobile'].wait(15) == 0 and cleaned('mobile')
    assert run('sysctl', '-n', *settings, ns='mobile') == baseline['mobile']
    agent.terminate()
    agent.wait(10)
    until(lambda: cleaned('home'), timeout=75)
    assert run('sysctl', '-n', *settings, ns='home') == baseline['home']
    for node in ('home', 'web'):
        run(sys.executable, '-B', client, 'down', '--state', work/node, ns=node)
        assert processes[node].wait(15) == 0
    (work / 'acceptance.json').write_text(json.dumps(
        dict(result='passed', payloads=payloads, cleanup=['revoke','apply error','stop','lease expiry']),
        indent=2) + '\n')
    print('Exit withdrawal, failed apply, reapproval, stop and lease expiry verified', flush=True)


if __name__ == '__main__':
    args = sys.argv[1:]
    if not args:
        lab()
    elif args[0] == 'receive':
        receive(args[1], args[2], args[3].encode(), Path(args[4]))
    elif args[0] == 'send':
        send(args[1], args[2], int(args[3]), args[4].encode())
    elif args[0] == 'helper':
        from sc_subnet_runtime import supervise
        supervise(args[1])
    elif args[0] == 'install':
        install(args[1])
    else:
        raise SystemExit('unknown test mode')
