"""AXIS v13 adapter for trusted, owner-only disposable lab directories."""
import contextlib
import fcntl
import ipaddress
import json
import os
from pathlib import Path
import re
import signal
import socket
import subprocess
import sys
import time


def label(value):
    if not re.fullmatch(r'[A-Za-z0-9_-]{1,64}', value):
        raise ValueError('invalid node name')
    return value


def apply(root, node, desired):
    directory = Path(root) / 'axis-lab' / label(node)
    with socket.socket(socket.AF_UNIX) as client:
        client.settimeout(45)
        try:
            client.connect(str(directory / 'agent.sock'))
        except (FileNotFoundError, ConnectionRefusedError) as exc:
            raise ConnectionError('lab node offline') from exc
        client.sendall(json.dumps(desired).encode() + b'\n')
        with client.makefile('rb') as reader:
            if reader.readline(128) != b'ready\n':
                raise RuntimeError('node rejected desired state')
            client.sendall(b'confirm\n')
            reply = reader.readline(128)
        if reply != b'ok\n':
            raise RuntimeError('node did not confirm desired state')


def isolated():
    # NS_GET_USERNS identifies the owner of this network namespace.
    if Path('/proc/self/uid_map').read_text().split()[-1] != '1':
        return False
    fd = os.open('/proc/self/ns/net', os.O_RDONLY)
    try:
        owner = fcntl.ioctl(fd, 0xb701)
        try:
            return os.fstat(owner).st_ino == os.stat('/proc/self/ns/user').st_ino
        finally:
            os.close(owner)
    finally:
        os.close(fd)


def serve(root, node, axis, address, port, remote=False):
    lab = Path(root).resolve() / 'axis-lab'
    directory = lab / label(node)
    if not isolated():
        raise RuntimeError('isolated network namespace required')
    if lab.stat().st_uid != os.getuid() or lab.stat().st_mode & 0o077:
        raise ValueError('private lab directory required')
    os.umask(0o077)
    directory.mkdir()  # fresh identity and profile for each instance
    profile = directory / 'axlab.conf'
    binary = str(Path(axis).resolve(strict=True))

    def cli(*args, capture=False):
        return subprocess.run([binary, *args], cwd=directory, timeout=5, check=True,
                              stdout=subprocess.PIPE if capture else subprocess.DEVNULL,
                              stderr=subprocess.DEVNULL).stdout

    cli('init', profile)
    host = ipaddress.ip_interface(address)
    if host.network.prefixlen != host.max_prefixlen or not 1 <= port <= 65535:
        raise ValueError('invalid interface configuration')
    with profile.open('a') as output:
        output.write(f'\nAddress = {host}\nListenPort = {port}\nLanes = 1\n')
    engine = None
    current = dict(enabled=False, peers=[], address=None, version=0)

    def stop():
        nonlocal engine
        if engine and engine.poll() is None:
            engine.terminate()
            try:
                engine.wait(2)
            except subprocess.TimeoutExpired:
                engine.kill()
                engine.wait()
        engine = None

    def configure(state):
        nonlocal engine
        stop()
        # Read only public key lines from the local profile into the removal list.
        with profile.open() as source:
            keys = [line.partition('=')[2].strip() for line in source
                    if line.partition('=')[0].strip() == 'PublicKey']
        for key in keys:
            cli('peer', 'remove', profile, key)
        for peer in state['peers']:
            other = lab / label(peer['name'])
            if remote:
                cache = directory / 'materials' / other.name
                public = cache / 'peer.pub'
            else:
                public = other / 'axlab.conf.pub'
            if cli('fingerprint', public, capture=True).decode().strip() != peer['fingerprint']:
                raise ValueError('card fingerprint mismatch')
            if remote:
                cli('peer', 'add', profile, public, cache / 'link.pair', peer['address'], peer['endpoint'])
                continue
            pairdir = lab / 'pairs' / min(node, other.name) / max(node, other.name)
            pairdir.mkdir(parents=True, exist_ok=True)
            pair = pairdir / 'link.pair'
            with (pairdir / 'lock').open('a') as lock:
                fcntl.flock(lock, fcntl.LOCK_EX)
                if not pair.exists():
                    candidate = pairdir / 'candidate'
                    candidate.unlink(missing_ok=True)
                    cli('pair', profile, public, candidate)
                    candidate.rename(pair)
            cli('peer', 'add', profile, public, pair, peer['address'], peer['endpoint'])
        # A singleton has no authorized routes. Start v13 with its first peer.
        if state['enabled'] and state['peers']:
            engine = subprocess.Popen([str(Path(binary).with_name('axis-tun')), '-f', str(profile)],
                                      cwd=directory, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            deadline = time.monotonic() + 4
            while engine.poll() is None and time.monotonic() < deadline:
                addresses = subprocess.check_output(['ip', '-j', 'address', 'show'])
                if any(a['local'] == str(host.ip) for link in json.loads(addresses)
                       for a in link.get('addr_info', [])):
                    return
                time.sleep(.05)
            raise TimeoutError('engine address confirmation failed')

    with contextlib.ExitStack() as stack:
        stack.callback(stop)
        signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
        server = stack.enter_context(socket.socket(socket.AF_UNIX))
        server.bind(str(directory / 'agent.sock'))
        server.listen()
        while True:
            conn, _ = server.accept()
            with conn:
                conn.settimeout(30 if remote else 5)
                try:
                    state = json.loads(conn.makefile('rb', buffering=0).readline(65537))
                    if (type(state['enabled']) is not bool or type(state['version']) is not int
                            or state['address'] != (str(host) if state['enabled'] else None)
                            or not isinstance(state['peers'], list)
                            or (not state['enabled'] and state['peers'])):
                        raise ValueError('invalid desired state')
                    for peer in state['peers']:
                        route = ipaddress.ip_interface(peer['address'])
                        if (route.network.prefixlen != route.max_prefixlen or label(peer['name']) == node
                                or not re.fullmatch(r'[A-Za-z0-9.:\[\]-]+:[0-9]{1,5}', peer['endpoint'])):
                            raise ValueError('invalid peer')
                    if state != current or (state['enabled'] and state['peers'] and (engine is None or engine.poll() is not None)):
                        try:
                            configure(state)
                        except Exception:
                            configure(current)
                            raise
                    try:
                        conn.sendall(b'ready\n')
                        if conn.makefile('rb', buffering=0).readline(16) != b'confirm\n':
                            raise ConnectionError('confirmation absent')
                    except OSError:
                        configure(current)
                        raise
                    current = state
                    conn.sendall(b'ok\n')
                except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError):
                    with contextlib.suppress(OSError):
                        conn.sendall(b'failed\n')


if __name__ == '__main__':
    serve(*sys.argv[1:5], int(sys.argv[5]), remote=sys.argv[6:] == ['--ssh'])
