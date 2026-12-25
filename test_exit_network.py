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
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack

import sc_exit

CONSUMER = '10.78.0.2'
GATEWAY = '10.78.0.1'
UPLINK = '10.99.1.1'
WAN = '10.99.1.2'
SCRIPT = Path(__file__).resolve()
PYTHON = [sys.executable, '-B', str(SCRIPT)]


def receive(proto, address, ready, payloads):
    """Reply only after all clients have reached this WAN port."""
    kind = socket.SOCK_STREAM if proto == 'tcp' else socket.SOCK_DGRAM
    sources = {}
    with socket.socket(socket.AF_INET, kind) as server, ExitStack() as connections:
        server.settimeout(25)
        server.bind((address, 0))
        if proto == 'tcp':
            server.listen(len(payloads))
        ready.write_text(str(server.getsockname()[1]))
        replies = []
        for _ in payloads:
            if proto == 'tcp':
                conn, peer = server.accept()
                connections.enter_context(conn)
                conn.settimeout(5)
                with conn.makefile('rb') as reader:
                    seen = reader.read(4096)
            else:
                conn = server
                seen, peer = conn.recvfrom(4096)
            token = seen.decode()
            if token not in payloads or token in sources:
                raise AssertionError(f'{proto} receiver got unexpected payload {token!r}')
            sources[token] = peer[0]
            replies.append((conn, peer, seen))
        for conn, peer, seen in replies:
            if proto == 'tcp':
                conn.sendall(b'reply:' + seen)
            else:
                conn.sendto(b'reply:' + seen, peer)
    print(json.dumps(sources))


def send(proto, address, port, payload):
    if proto == 'tcp':
        with socket.create_connection((address, port), timeout=20) as conn:
            conn.sendall(payload)
            conn.shutdown(socket.SHUT_WR)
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
    print(reply.decode())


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


def round_trips(consumers, wan, address, expected_source, work, proto):
    nonce = secrets.token_hex(8)
    payloads = {node: f'axis-exit-{proto}-{node}-{nonce}' for node in consumers}
    ready = work / f'{nonce}.port'
    receiver = sp.Popen(['ip', 'netns', 'exec', wan, *PYTHON, 'receive', proto, address,
                         ready, *payloads.values()], stdout=sp.PIPE, text=True)
    try:
        for _ in range(150):
            if ready.exists() and ready.stat().st_size:
                break
            if receiver.poll() is not None:
                raise RuntimeError('WAN receiver exited before bind')
            time.sleep(.02)
        port = ready.read_text()
        with ThreadPoolExecutor(max_workers=len(consumers)) as clients:
            sends = {node: clients.submit(cmd, *PYTHON, 'send', proto, address, port, payload, ns=node)
                     for node, payload in payloads.items()}
            replies = {node: result.result() for node, result in sends.items()}
        out, _ = receiver.communicate(timeout=5)
        if receiver.returncode:
            raise RuntimeError(f'{proto} receiver exited {receiver.returncode}')
        sources = json.loads(out)
        if sources != dict.fromkeys(payloads.values(), expected_source):
            raise AssertionError(f'{proto} receiver saw {sources}')
        observations = []
        for node, payload in payloads.items():
            print(f'{proto.upper()} WAN received {payload} from {sources[payload]}, {node} verified reply', flush=True)
            observations.append(dict(protocol=proto, consumer=node, source=sources[payload], wan_port=int(port),
                                     payload=payload, reply=replies[node]))
        return observations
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
        # Use lab-specific names even when the invoking namespace already has axis0 or eth0.
        for left, right, a, b in ((con, gw, 'axmesh0', 'axmesh1'), (gw, wan, 'axwan0', 'axwan1')):
            cmd('ip', 'link', 'add', a, 'type', 'veth', 'peer', 'name', b, 'netns', right, ns=left)
        # Exercise a strict mesh interface and the loose default inherited by new TUNs.
        for ns, dev in ((con, 'axmesh0'), (gw, 'axmesh1')):
            cmd('sysctl', '-qw', 'net.ipv4.conf.default.rp_filter=2',
                f'net.ipv4.conf.{dev}.rp_filter=1', 'net.ipv4.conf.all.rp_filter=1', ns=ns)
        for ns, dev, address in ((con, 'axmesh0', CONSUMER + '/32'), (gw, 'axmesh1', GATEWAY + '/32'),
                                 (gw, 'axwan0', UPLINK + '/24'), (wan, 'axwan1', WAN + '/24')):
            cmd('ip', 'addr', 'add', address, 'dev', dev, ns=ns)
            cmd('ip', 'link', 'set', dev, 'up', ns=ns)
        cmd('ip', 'route', 'add', 'default', 'via', WAN, ns=gw)
        helpers = []
        try:
            for ns, mesh, own, remote in ((con, 'axmesh0', CONSUMER, GATEWAY),
                                          (gw, 'axmesh1', GATEWAY, CONSUMER)):
                cmd('ip', 'route', 'add', remote + '/32', 'dev', mesh, 'src', own, ns=ns)
                entries = sc_exit.normalized([dict(consumer=CONSUMER, gateway=GATEWAY, outer=UPLINK)], own)
                state = work / (ns + '.json')
                state.write_text(json.dumps(dict(entries=entries, own=own,
                                                 mesh=mesh,
                                                 deadline=time.monotonic()+60)))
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
                round_trips((con,), wan, WAN, UPLINK, work, proto)
        except BaseException:
            for ns, proc, log in helpers:
                print(f'{ns} helper status={proc.poll()}\n{log.read_text()}', file=sys.stderr)
                print(cmd('ip', '-s', 'link', ns=ns), cmd('ip', 'rule', ns=ns), file=sys.stderr)
                print(cmd('nft', 'list', 'ruleset', ns=ns), file=sys.stderr)
            raise
    print('EXIT NETWORK PASSED', flush=True)


def mesh_acceptance(work, run, web, csrf, ids, probe, admin_action, grant, client, processes, start_client, agent, db):
    """Run with the packaged clients enrolled by the subnet integration fixture."""
    from test_subnet_network import until

    destination = '198.51.100.42'
    # Each exit has a receiver on its own first hop, before its simulated ISP's NAT.
    uplinks = {'home': ('nat1', '10.8.1.2'), 'mobile': ('nat2', '10.8.2.2')}
    for wan, _ in uplinks.values():
        run('ip', 'addr', 'add', destination + '/32', 'dev', 'lo', ns=wan)
        run('nft', '-f', '-', ns=wan,
            data=f'add rule ip edge input iifname "lan0" ip daddr {destination} meta l4proto {{ tcp, udp }} accept\n')
    payloads = []
    settings = ('net.ipv4.ip_forward', 'net.ipv4.conf.all.rp_filter')
    baseline = {n: run('sysctl', '-n', *settings, ns=n) for n in ('mobile', 'home')}

    def action(path, gateway='home', consumer='mobile'):
        pair = f'csrf={csrf}&device={ids[gateway]}&consumer={ids[consumer]}'
        assert web(path, 'admin', '-o', '/dev/null', '-w', '%{http_code}', '-d', pair) == '303'

    def approve(gateway, consumer):
        action('/exit-request', gateway, consumer)
        assert 'action="/admin/exit-approve"' in web('/admin', 'admin')
        action('/admin/exit-approve', gateway, consumer)

    def policy_applied():
        return db.execute('SELECT desired=applied FROM sc_policy').fetchone()[0]

    def check_subnet():
        until(policy_applied)
        route = run('ip', 'route', 'get', '172.20.10.2', 'ipproto', 'tcp', ns='mobile')
        assert 'dev axsn' in route, route
        until(probe)

    def exit_links(node):
        return {r['ifname'] for r in json.loads(run('ip', '-j', 'link', ns=node)) if r['ifname'].startswith('axex')}

    def exit_defaults(node):
        routes = json.loads(run('ip', '-4', '-j', 'route', 'show', 'table', 'all', ns=node))
        return [r['dev'] for r in routes if r.get('dst') == 'default' and r.get('dev', '').startswith('axex')]

    def cleaned(node):
        rules = json.loads(run('ip', '-j', '-N', 'rule', ns=node))
        routes = json.loads(run('ip', '-j', '-N', 'route', 'show', 'table', 'all', ns=node))
        exit_routes = any(str(r.get('table')).isdigit() and
                          sc_exit.RULE_START <= int(r['table']) < sc_exit.RULE_END for r in routes)
        return (not exit_links(node) and not exit_routes and 'axis_exit' not in run('nft', 'list', 'tables', ns=node)
                and not any(sc_exit.RULE_START - 2 <= r['priority'] < sc_exit.RULE_END and
                            str(r.get('protocol')) == '186' for r in rules))

    def traffic(lease, gateway='home', consumers=('mobile',)):
        wan, source = uplinks[gateway]
        for proto in ('tcp', 'udp'):
            for node in consumers:
                route = run('ip', 'route', 'get', destination, 'ipproto', proto, ns=node)
                assert 'dev axex' in route, route
            try:
                for observation in round_trips(consumers, wan, destination, source, work, proto):
                    payloads.append(dict(lease=lease, gateway=gateway, **observation))
            except Exception:
                for ns in {*consumers, gateway, wan}:
                    (work / f'{ns}-exit.txt').write_text(
                        run('ip', '-s', 'link', ns=ns) + '\n' + run('ip', 'rule', ns=ns) + '\n' +
                        run('ip', 'route', 'show', 'table', 'all', ns=ns) + '\n' + run('nft', 'list', 'ruleset', ns=ns))
                raise

    assert all(cleaned(node) for node in processes)
    approve('home', 'mobile')
    until(policy_applied)
    traffic('exit')
    approve('home', 'web')
    until(policy_applied)
    mobile_tun, = exit_links('mobile')
    web_tun, = exit_links('web')
    assert mobile_tun != web_tun and exit_links('home') == {mobile_tun, web_tun}
    traffic('shared-gateway', 'home', ('mobile', 'web'))

    # web now has two approved exits. Learn each TUN from the endpoints and
    # verify which physical uplink sees the request before and after withdrawal.
    approve('mobile', 'web')
    until(policy_applied)
    second_tun, = exit_links('web') - {web_tun}
    assert second_tun in exit_links('mobile')
    gateways = {web_tun: 'home', second_tun: 'mobile'}
    assert exit_links('web') == set(gateways)
    selected, = exit_defaults('web')
    assert selected == min(gateways), (selected, gateways)
    traffic('two-gateways', gateways[selected], ('web',))
    action('/exit-revoke', gateways[selected], 'web')
    until(policy_applied)
    remaining, = exit_defaults('web')
    assert exit_links('web') == {remaining} == set(gateways) - {selected}
    traffic('remaining-gateway', gateways[remaining], ('web',))
    action('/exit-revoke', gateways[remaining], 'web')
    until(policy_applied)
    assert cleaned('web') and exit_links('home') == exit_links('mobile') == {mobile_tun}
    traffic('remaining-consumer')

    assert admin_action('approve') == '303' and grant() == '303'
    check_subnet()
    traffic('subnet+exit')
    print('Signed mixed lease: subnet HTTPS and exit TCP/UDP verified', flush=True)
    action('/exit-revoke')
    check_subnet()
    assert cleaned('home') and cleaned('mobile')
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
    until(policy_applied)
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
        dict(result='passed', payloads=payloads,
             default_selection=dict(consumer='web', gateways=gateways, selected=selected, after_revoke=remaining),
             cleanup=['revoke','apply error','stop','lease expiry']),
        indent=2) + '\n')
    print('Exit withdrawal, failed apply, reapproval, stop and lease expiry verified', flush=True)


if __name__ == '__main__':
    args = sys.argv[1:]
    if not args:
        lab()
    elif args[0] == 'receive':
        receive(args[1], args[2], Path(args[3]), args[4:])
    elif args[0] == 'send':
        send(args[1], args[2], int(args[3]), args[4].encode())
    elif args[0] == 'helper':
        from sc_subnet_runtime import supervise
        supervise(args[1])
    elif args[0] == 'install':
        install(args[1])
    else:
        raise SystemExit('unknown test mode')
