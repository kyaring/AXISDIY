"""Experimental direct-only Mesh adapter; S coordinates, C enforces timed ACL."""
import base64
import ctypes
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import signal
import subprocess as sp
import time

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from sc_identity import message, public_text
from solo_enroll import write

TTL = 60
RENEW = 10


def acl(rules, seconds):
    # Kernel timeouts survive a stalled sync process. No conntrack bypass of lease.
    seconds = max(0, min(TTL, int(seconds)))
    lines = ['add table inet axis_direct', 'flush table inet axis_direct',
             'add set inet axis_direct grants { type ipv4_addr . ipv4_addr . inet_service; flags timeout; }',
             'flush set inet axis_direct grants']
    for chain in ('input', 'output', 'forward'):
        lines.append(f'add chain inet axis_direct {chain} {{ type filter hook {chain} priority -10; policy accept; }}')
    if seconds:
        for src, dst, port in rules:
            src, dst = ipaddress.IPv4Address(src), ipaddress.IPv4Address(dst)
            if type(port) is not int or not 1 <= port <= 65535:
                raise ValueError('invalid direct UDP grant')
            lines.append(f'add element inet axis_direct grants {{ {src} . {dst} . {port} timeout {seconds}s }}')
        for chain, direction in (('input','iifname'), ('output','oifname')):
            prefix = f'add rule inet axis_direct {chain} {direction} "axis*"'
            lines.append(prefix + ' ip saddr . ip daddr . udp dport @grants counter accept')
            lines.append(prefix + ' ct state established ct direction reply ip daddr . ip saddr . udp sport @grants counter accept')
    for chain, direction in (('input','iifname'), ('output','oifname'), ('forward','iifname'), ('forward','oifname')):
        lines.append(f'add rule inet axis_direct {chain} {direction} "axis*" counter drop')
    sp.run(['nft','-f','-'], input='\n'.join(lines)+'\n', text=True, check=True, timeout=5)


class Mesh:
    def __init__(self, root, axis):
        self.root = Path(root).resolve()
        self.root.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.axis = Path(axis).resolve(strict=True)
        identity = sp.check_output([self.axis,'--direct-only-version'],timeout=5).decode().strip()
        if identity != 'axis-sc-direct-v1 5ca205db17a9e54ab84880f65a8f98a51dd68493':
            raise ValueError('requires the pinned direct-only Mesh build')
        if os.environ.get('AXIS_PEER_TCP_PORT') or os.environ.get('AXIS_PEER_TCP_FILE'):
            capability = sp.check_output([self.axis, '--peer-tcp-version'],timeout=5).decode().strip()
            if capability != 'axis-peer-tcp-v1':
                raise ValueError('requires the peer TCP capable direct-only Mesh build')
        self.proc = None
        self.state = None
        self.output = None

    def cli(self, *args):
        return sp.check_output([self.axis, '--home', self.root, *map(str,args)],
                               timeout=15)

    def stop(self):
        self.state = None
        if self.proc and self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(5)
            except sp.TimeoutExpired:
                self.proc.kill()
                self.proc.wait()
        self.proc = None
        if self.output:
            self.output.close()
            self.output = None

    def start(self, role, bundle):
        self.stop()
        parent = os.getpid()
        def lifetime():
            ctypes.CDLL(None).prctl(1, signal.SIGTERM, 0, 0, 0)
            if os.getppid() != parent:
                os._exit(1)
        self.output = (self.root/'mesh.log').open('ab', buffering=0)
        self.proc = sp.Popen([self.axis,'--home',self.root,role,bundle],
                             preexec_fn=lifetime, stdout=self.output, stderr=self.output)


class Client(Mesh):
    def __init__(self, root, axis, address, fingerprint):
        super().__init__(root,axis)
        if any(link['ifname'].startswith('axis') for link in json.loads(sp.check_output(['ip','-j','link']))):
            raise ValueError('direct mode requires an unused dedicated network namespace')
        self.fingerprint = fingerprint
        self.card = base64.b64encode(self.cli('init',str(ipaddress.IPv4Interface(address).ip))).decode()
        self.lease_id = None
        self.deadline = 0
        acl([],0)

    def stop(self):
        try:
            acl([],0)
        finally:
            super().stop()

    def apply(self, config):
        try:
            self._apply(config)
        except BaseException:
            self.stop()
            raise

    def _apply(self, config):
        if not config:
            self.stop()
            return
        cfg = dict(config)
        signature = base64.b64decode(cfg.pop('signature'), validate=True)
        signer = cfg['signer']
        public = base64.b64decode(signer,validate=True)
        Ed25519PublicKey.from_public_bytes(public).verify(signature,message('direct-lease',cfg))
        pinned = self.root/'signer'
        if pinned.exists() and pinned.read_text() != signer:
            raise ValueError('direct lease signer changed')
        if cfg['mode'] != 'direct' or cfg['recipient'] != self.fingerprint:
            raise ValueError('lease recipient mismatch')
        now = time.time()
        remaining = cfg['expires'] - now
        if not 0 < remaining <= TTL or cfg['expires'] - cfg['issued'] != TTL:
            raise ValueError('expired or invalid direct lease')
        lease_id = hashlib.sha256(message('direct-lease',cfg)).hexdigest()
        if lease_id != self.lease_id:
            self.deadline = time.monotonic() + remaining
            self.lease_id = lease_id
        remaining = min(remaining, self.deadline - time.monotonic())
        if remaining < 1:
            self.stop()
            return
        if not pinned.exists():
            write(pinned,signer.encode())
        bundle_hash = hashlib.sha256(cfg['members'].encode()).hexdigest()
        if cfg.get('retired') or not cfg['members']:
            self.stop()
            return
        if self.state != bundle_hash or not self.proc or self.proc.poll() is not None:
            self.stop()
            bundle = self.root/'bundle'
            bundle.mkdir(mode=0o700,exist_ok=True)
            for name in ('members.pq','admin.pub'):
                write(bundle/name,base64.b64decode(cfg['members'] if name=='members.pq' else cfg['admin'],validate=True))
            self.cli('verify',bundle)
            self.start('join',bundle)
            for _ in range(100):
                if self.proc.poll() is not None:
                    raise OSError('direct Mesh failed; see mesh.log')
                links = json.loads(sp.check_output(['ip','-j','addr']))
                if any(x['ifname'].startswith('axis') for x in links):
                    self.state = bundle_hash
                    break
                time.sleep(.05)
            else:
                raise OSError('direct interface unavailable')
        acl(cfg['rules'],min(remaining, cfg['expires']-time.time()))


def worker(root, network_state, axis, endpoint):
    import fcntl
    from sc_web import Accounts
    store = Accounts(root)
    network_state = Path(network_state).resolve()
    engine = Mesh(network_state,axis)
    with (network_state/'agent.lock').open('a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        keypath = network_state/'lease.key'
        if not keypath.exists():
            key = Ed25519PrivateKey.generate()
            write(keypath,key.private_bytes(serialization.Encoding.Raw,serialization.PrivateFormat.Raw,serialization.NoEncryption()))
        key = Ed25519PrivateKey.from_private_bytes(keypath.read_bytes())
        hubcard = network_state/'hub.card'
        write(hubcard,engine.cli('hub-init',endpoint))
        last_members = None
        bundle_data = ('','')
        next_renew = 0
        compiled_policy = None
        confirmation_versions = {}
        try:
            while True:
                with store.transaction() as db:
                    devices = list(db.execute('SELECT d.*,m.card FROM sc_devices d JOIN sc_material m ON m.device=d.id WHERE d.legacy_role IS NULL AND d.revoked=0 AND d.id NOT IN (SELECT device FROM sc_retired) ORDER BY d.id'))
                    material = [(r['id'],r['card']) for r in devices]
                    desired, applied = db.execute('SELECT desired,applied FROM sc_policy').fetchone()
                    if material != last_members:
                        engine.stop()
                        bundle_data = ('','')
                        if len(devices) >= 2:
                            if len(devices) > 17:
                                raise ValueError('upstream WAN Mesh limit is 17 members')
                            cards = []
                            for r in devices:
                                path = network_state/f"card-{r['id']}.json"
                                raw = base64.b64decode(r['card'],validate=True)
                                if json.loads(raw)['address'] != str(ipaddress.IPv4Interface(r['address']).ip):
                                    raise ValueError('Mesh address does not match registered device')
                                write(path,raw)
                                cards.append(path)
                            serialpath = network_state/'serial'
                            serial = int(serialpath.read_text())+1 if serialpath.exists() else 1
                            write(serialpath,str(serial).encode())
                            bundle = network_state/f'bundle-{serial}'
                            engine.cli('sign',bundle,*cards,'--hub',hubcard,'--version',serial)
                            bundle_data = tuple(base64.b64encode((bundle/name).read_bytes()).decode() for name in ('members.pq','admin.pub'))
                            engine.start('hub',bundle)
                        last_members = material
                        next_renew = 0
                    if engine.proc and engine.proc.poll() is not None:
                        raise OSError('Mesh coordinator exited')
                    now = int(time.time())
                    db.execute("UPDATE sc_direct_status SET status='lease_expired' WHERE deadline<=? AND status='pending'",(now,))
                    db.execute("UPDATE sc_direct_status SET status='confirmed' WHERE EXISTS (SELECT 1 FROM sc_material m WHERE m.device=sc_direct_status.device AND m.applied>=sc_direct_status.required)")
                    if confirmation_versions and desired == compiled_policy:
                        confirmed = all(db.execute('SELECT applied FROM sc_material WHERE device=?',(i,)).fetchone()[0] is not None and db.execute('SELECT applied FROM sc_material WHERE device=?',(i,)).fetchone()[0] >= v for i,v in confirmation_versions.items())
                        if confirmed:
                            db.execute('UPDATE sc_policy SET applied=desired')
                            db.execute('UPDATE sc_devices SET revoked=1 WHERE id IN (SELECT device FROM sc_retired)')
                    if now >= next_renew or desired != compiled_policy:
                        rules = []
                        by_id = {r['id']:r for r in devices}
                        for src,dst,proto,port in db.execute('SELECT * FROM sc_grants'):
                            if src in by_id and dst in by_id and proto == 'udp' and by_id[src]['owner']==by_id[dst]['owner']:
                                rules.append((str(ipaddress.IPv4Interface(by_id[src]['address']).ip),str(ipaddress.IPv4Interface(by_id[dst]['address']).ip),port))
                        for r in db.execute('SELECT * FROM sc_devices WHERE legacy_role IS NULL AND revoked=0'):
                            retired = r['id'] not in by_id
                            own = str(ipaddress.IPv4Interface(r['address']).ip)
                            cfg = dict(mode='direct',recipient=r['fingerprint'],issued=now,expires=now+TTL,signer=public_text(key),
                                       members='' if retired else bundle_data[0],admin=bundle_data[1],
                                       rules=[x for x in rules if own in x[:2]],retired=retired)
                            cfg['signature'] = base64.b64encode(key.sign(message('direct-lease',cfg))).decode()
                            db.execute('INSERT INTO sc_configs VALUES(?,1,?) ON CONFLICT(device) DO UPDATE SET config=excluded.config,version=sc_configs.version+1',(r['id'],json.dumps(cfg)))
                        if desired != compiled_policy:
                            confirmation_versions = {r[0]:r[1] for r in db.execute('SELECT c.device,c.version FROM sc_configs c JOIN sc_material m ON m.device=c.device JOIN sc_devices d ON d.id=c.device WHERE d.revoked=0')}
                            for device, version in confirmation_versions.items():
                                db.execute("INSERT INTO sc_direct_status VALUES(?,?,?,'pending') ON CONFLICT(device) DO UPDATE SET required=excluded.required,deadline=excluded.deadline,status='pending'",(device,version,now+TTL))
                        compiled_policy = desired
                        next_renew = now+RENEW
                time.sleep(1)
        finally:
            engine.stop()
