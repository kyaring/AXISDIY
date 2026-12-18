"""Run with unshare -Urnm python3 -B test_ssh_lab.py /absolute/path/to/axis."""
import contextlib
import json
from pathlib import Path
import subprocess as sp
import sys
import time

from control import Control
from ssh_transport import argv, call
from test_node_lab import four_nodes


def key(path):
    sp.run(['ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-f', path], check=True)
    return path.with_suffix('.pub').read_text().strip()


def main(axis):
    with four_nodes(axis, remote=True) as (root, peers, agents), contextlib.ExitStack() as stack:
        sp.run(['ip', 'addr', 'add', '192.0.2.254/24', 'dev', 'brlab'], check=True)
        identity = root / 'identity'
        client = key(identity)
        probe_keys = {p['name']: key(root / p['name'] / 'probe-id') for p in peers[:2]}
        known = root / 'known_hosts'
        pins = {}
        for i, peer in enumerate(peers[:2]):
            name = peer['name']
            directory = root / name / 'axis-lab' / name
            hostkey = key(directory / 'host')
            underlay = peer['endpoint'].split(':')[0]
            overlay = peer['address'].split('/')[0]
            base = dict(user='axislab', port=2222, known_hosts=str(known), identity=str(identity))
            pins[name] = dict(fingerprint=peer['fingerprint'], management=dict(base, host=underlay),
                              tunnel=dict(base, host=overlay))
            with known.open('a') as out:
                print(f'[{underlay}]:2222,[{overlay}]:2222 {hostkey}', file=out)
            (directory / 'passwd').write_text(Path('/etc/passwd').read_text() +
                f'axislab:x:12345:12345::{directory}:/bin/sh\n')
            gateway = Path(__file__).resolve().with_name('ssh_material.py')
            forced = f'{sys.executable} -B {gateway} {root/name} {name} {axis}'
            other = next(n for n in probe_keys if n != name)
            (directory / 'authorized').write_text(
                f'restrict,command="{forced}" {client}\n'
                f'restrict,command="{forced} probe-only" {probe_keys[other]}\n')
            conf = directory / 'sshd.conf'
            conf.write_text(f"""Port 2222
LogLevel ERROR
HostKey {directory}/host
PidFile {directory}/sshd.pid
AuthorizedKeysFile {directory}/authorized
PasswordAuthentication no
KbdInteractiveAuthentication no
UsePAM no
StrictModes yes
DisableForwarding yes
PermitTTY no
""")
            prefix = ['nsenter', '-t', str(agents[i].pid), '-n', '-m']
            sp.run([*prefix, 'ip', 'link', 'set', 'lo', 'up'], check=True)
            sp.run([*prefix, 'mount', '--bind', directory/'passwd', '/etc/passwd'], check=True)
            daemon = sp.Popen([*prefix, 'unshare', '--map-user=12345', '--map-group=12345',
                               '/usr/sbin/sshd', '-De', '-f', conf])
            stack.callback(daemon.wait)
            stack.callback(daemon.terminate)
        time.sleep(.3)
        for i, node in enumerate(pins):
            # Make sibling roots inaccessible inside each node's private mount namespace.
            prefix = ['nsenter', '-t', str(agents[i].pid), '-m']
            hidden = root / node / 'empty'
            hidden.mkdir()
            for peer in peers:
                if peer['name'] != node:
                    sp.run([*prefix, 'mount', '--bind', hidden, root/peer['name']], check=True)
            (root/node/'known_hosts').write_text(known.read_text())
            (root/node/'axis-lab'/node/'probe-targets.json').write_text(json.dumps(
                {k:dict(v['tunnel'], identity=str(root/node/'probe-id'), known_hosts=str(root/node/'known_hosts')) for k,v in pins.items() if k != node}))
        (root/'inventory.json').write_text(json.dumps(dict(transport='ssh', nodes=pins)))
        ctrl = Control(root)
        def enroll(index, names):
            return ctrl.enroll(dict(peers[index], peers=names), 'lab')
        assert enroll(0, [])['status']['n1'] == 'confirmed'
        node_pins = root/'n1'/'known_hosts'
        original = node_pins.read_text()
        node_pins.write_text('\n'.join(line.replace(',[10.77.0.2]:2222', '') for line in original.splitlines())+'\n')
        failed = enroll(1, ['n1'])
        assert failed['status'] == dict(n1='rolled_back', n2='rolled_back'), failed['status']
        assert not failed['confirmed']['n1']['peers'] and 'n2' not in failed['confirmed']
        node_pins.write_text(original)
        assert ctrl.retry('n2', 'lab')['status'] == dict(n1='confirmed', n2='confirmed')
        for node in pins:
            assert not (root/node/'axis-lab'/({'n1','n2'}-{node}).pop()).exists()
        # Keep an authenticated master alive, then remove the pin. A new probe
        # must fail even though the deliberately retained session still works.
        source = ['nsenter', '-t', str(agents[0].pid), '-n', '-m']
        target = json.loads((root/'n1/axis-lab/n1/probe-targets.json').read_text())['n2']
        probe = argv(target, 'axis-probe')
        sock = str(root/'n1'/'master')
        master_args = probe[:-1]
        master_args[master_args.index('none')] = sock
        master_args[master_args.index('ControlMaster=no')] = 'ControlMaster=yes'
        master = sp.Popen([*source, *master_args[:1], '-N', *master_args[1:]])
        try:
            for _ in range(100):
                if Path(sock).exists():
                    break
                if master.poll() is not None:
                    raise RuntimeError('master exited')
                time.sleep(.05)
            node_pins.write_text('')
            challenge = json.dumps('a'*48).encode()+b'\n'
            reused = probe.copy()
            reused[reused.index('none')] = sock
            assert sp.check_output([*source, *reused], input=challenge).strip() == b'a'*48
            fresh = sp.run([*source, *probe], input=challenge, capture_output=True, timeout=10)
            assert fresh.returncode and b'Host key verification failed' in fresh.stderr
        finally:
            node_pins.write_text(original)
            master.terminate()
            master.wait()
        # Stage a real withdrawal and withhold confirm until the node rolls back.
        with sp.Popen(argv(pins['n1']['management'], 'axis-apply'), stdin=sp.PIPE,
                      stdout=sp.PIPE) as pending:
            pending.stdin.write(b'{"enabled":false,"address":null,"version":99,"peers":[]}\n')
            pending.stdin.flush()
            assert pending.stdout.readline() == b'ready\n'
            time.sleep(31)
            nonce = 'b'*48
            assert call(pins['n1']['management'], 'axis-verify',
                        dict(node='n2', host=target['host'], nonce=nonce)).strip() == nonce.encode()
            pending.stdin.close()
            assert pending.wait(timeout=10) != 0
        revoked = ctrl.revoke('n2', 'lab')
        assert revoked['status'] == dict(n1='confirmed', n2='confirmed')
        assert not revoked['confirmed']['n2']['enabled']
        print('separate node roots, paired delivery and fresh tunnel SSH passed', flush=True)


if __name__ == '__main__':
    main(sys.argv[1])
