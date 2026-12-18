"""Run under unshare -Urnm with the extracted v13 axis path as argument."""
from contextlib import contextmanager
import json
import socket
from pathlib import Path
import subprocess as sp
import sys
import tempfile
import time

from node_adapter import apply, isolated


@contextmanager
def four_nodes(axis, remote=False):
    if not isolated():
        raise RuntimeError('private user and network namespaces required')
    def run(*args):
        sp.run(args, check=True)
    with tempfile.TemporaryDirectory(prefix='axlab-') as tmp:
        lab = Path(tmp) / 'axis-lab'
        lab.mkdir(mode=0o700)
        run('ip', 'link', 'add', 'brlab', 'type', 'bridge')
        run('ip', 'link', 'set', 'brlab', 'up')
        agents = []
        peers = []
        try:
            for n in range(1, 5):
                name = f'n{n}'
                root = Path(tmp) / name if remote else Path(tmp)
                if remote:
                    (root / 'axis-lab').mkdir(parents=True, mode=0o700)
                agent = sp.Popen(['unshare', '-nm', 'sh', '-ec',
                    'mount --make-rprivate / && mount -t tmpfs tmpfs /run && exec "$@"',
                    'sh', sys.executable, '-B', str(Path(__file__).with_name('node_adapter.py')),
                    root, name, axis, f'10.77.0.{n}/32', '51820', *(['--ssh'] if remote else [])])
                agents.append(agent)
                directory = root / 'axis-lab' / name
                for _ in range(100):
                    if (directory / 'agent.sock').exists():
                        break
                    if agent.poll() is not None:
                        raise RuntimeError('agent startup failed')
                    time.sleep(.05)
                prefix = ['nsenter', '-t', str(agent.pid), '-n']
                run('ip','link','add',name,'type','veth','peer','name','ethlab','netns',str(agent.pid))
                run('ip','link','set',name,'master','brlab')
                run('ip','link','set',name,'up')
                run(*prefix,'ip','addr','add',f'192.0.2.{n}/24','dev','ethlab')
                run(*prefix,'ip','link','set','ethlab','up')
                fp = sp.check_output([axis,'fingerprint',directory/'axlab.conf.pub'],text=True).strip()
                peers.append(dict(name=name,address=f'10.77.0.{n}/32',endpoint=f'192.0.2.{n}:51820',fingerprint=fp))
            def probe(i,j):
                return sp.run(['nsenter','-t',str(agents[i].pid),'-n','ping','-q','-c','3','-W','1',
                               peers[j]['address'].split('/')[0]],stdout=sp.DEVNULL,stderr=sp.DEVNULL).returncode
            if remote:
                yield Path(tmp), peers, agents
            else:
                yield Path(tmp), peers, probe
        finally:
            for p in agents:
                p.terminate()
                p.wait()
            run('ip','link','del','brlab')


def main(axis):
    with four_nodes(axis) as (tmp, peers, probe):
        lab = tmp / 'axis-lab'
        def configure(count, version):
            for idx, peer in enumerate(peers):
                enabled = idx < count
                desired = dict(version=version, enabled=enabled,address=peer['address'] if enabled else None,
                               peers=[p for p in peers[:count] if p != peer] if enabled else [])
                apply(tmp,peer['name'],desired)
        for version,count in enumerate([3,4,3],1):
            configure(count,version)
            for i in range(count):
                for j in range(count):
                    if i != j and probe(i,j):
                        raise RuntimeError(f'unreachable {i+1} to {j+1} phase {version}')
            if version == 3 and probe(0,3) == 0:
                raise RuntimeError('revoked node reachable')
            if version == 2:
                with socket.socket(socket.AF_UNIX) as client:
                    client.settimeout(10)
                    client.connect(str(lab / 'n1' / 'agent.sock'))
                    revoke = dict(version=3, enabled=False, address=None, peers=[])
                    client.sendall(json.dumps(revoke).encode() + b'\n')
                    with client.makefile('rb') as reply:
                        assert reply.readline() == b'ready\n'
                        assert reply.readline() == b'failed\n'
                if probe(0,3):
                    raise RuntimeError('confirmation timeout rollback lost connectivity')
                print('confirmation timeout rollback passed', flush=True)
            print(f'phase {version}: {count} nodes confirmed',flush=True)


if __name__ == '__main__':
    main(sys.argv[1])
