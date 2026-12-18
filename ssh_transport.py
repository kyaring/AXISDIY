"""Pinned, non-multiplexed OpenSSH transport using administrator-owned inventory."""
import concurrent.futures
import contextlib
import ipaddress
import json
import re
import secrets
import selectors
import subprocess
from pathlib import Path

from node_adapter import label


def argv(config, command):
    host = str(ipaddress.ip_address(config['host']))
    user = config['user']
    port = config['port']
    if not re.fullmatch(r'[a-zA-Z_][a-zA-Z0-9_-]*', user) or type(port) != int or not 1 <= port <= 65535:
        raise ValueError('invalid SSH endpoint')
    known = Path(config['known_hosts']).resolve(strict=True)
    key = Path(config['identity']).resolve(strict=True)
    if any(c.isspace() or c in '%$' for c in str(known)):
        raise ValueError('invalid known_hosts path')
    return ['ssh', '-F', '/dev/null', '-T', '-S', 'none', '-o', 'ControlMaster=no',
            '-o', 'BatchMode=yes', '-o', 'ConnectTimeout=3', '-o', 'ConnectionAttempts=1',
            '-o', 'StrictHostKeyChecking=yes', '-o', 'GlobalKnownHostsFile=/dev/null',
            '-o', f'UserKnownHostsFile={known}', '-o', 'IdentitiesOnly=yes',
            '-o', 'IdentityAgent=none', '-o', 'UpdateHostKeys=no',
            '-i', str(key), '-p', str(port), '-l', user, host, command]


def call(config, command, payload):
    return subprocess.run(argv(config, command), input=json.dumps(payload).encode()+b'\n',
                          stdout=subprocess.PIPE, timeout=10, check=True).stdout


def distribute(inventory, changed):
    def transfer(node, **req):
        return call(inventory[node]['management'], 'axis-material', req).strip().decode()
    links = set()
    for node, state in changed.items():
        for peer in state['peers']:
            name = label(peer['name'])
            transfer(node, op='put-card', peer=name, fingerprint=peer['fingerprint'],
                     data=transfer(name, op='card'))
            links.add(tuple(sorted([node, name])))
    for first, second in sorted(links):
        # Either endpoint may be unchanged, so ensure the signing endpoint has its card.
        transfer(first, op='put-card', peer=second, fingerprint=inventory[second]['fingerprint'],
                 data=transfer(second, op='card'))
        transfer(second, op='put-pair', peer=first, data=transfer(first, op='pair', peer=second))


def exchange(proc, message, expected):
    proc.stdin.write(message+b'\n')
    proc.stdin.flush()
    with selectors.DefaultSelector() as sel:
        sel.register(proc.stdout, selectors.EVENT_READ)
        if not sel.select(15) or proc.stdout.readline(128) != expected+b'\n':
            raise RuntimeError('SSH configuration exchange failed')


def apply_group(inventory, changed):
    distribute(inventory, changed)
    with contextlib.ExitStack() as stack, concurrent.futures.ThreadPoolExecutor() as pool:
        def close(proc):
            with contextlib.suppress(BrokenPipeError):
                proc.stdin.close()
            try:
                proc.wait(timeout=2)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
            proc.stdout.close()
        agents = {}
        for node in changed:
            proc = subprocess.Popen(argv(inventory[node]['management'], 'axis-apply'),
                                    stdin=subprocess.PIPE, stdout=subprocess.PIPE)
            stack.callback(close, proc)
            agents[node] = proc
        def stage(node):
            exchange(agents[node], json.dumps(changed[node]).encode(), b'ready')
        list(pool.map(stage, changed))
        def probe(node):
            if changed[node]['peers']:
                target = inventory[node]['tunnel']
                if ipaddress.ip_address(target['host']) != ipaddress.ip_interface(changed[node]['address']).ip:
                    raise ValueError('invalid tunnel probe address')
                nonce = secrets.token_hex(24)
                source = changed[node]['peers'][0]['name']
                request = dict(node=node, host=target['host'], nonce=nonce)
                if call(inventory[source]['management'], 'axis-verify', request).strip() != nonce.encode():
                    raise ValueError('fresh SSH challenge failed')
        list(pool.map(probe, changed))
        list(pool.map(lambda node: exchange(agents[node], b'confirm', b'ok'), changed))
