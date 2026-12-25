"""AXIS S/C data plane. Run inside the node's network namespace."""
import base64
import ctypes
import ipaddress
import json
import os
from pathlib import Path
import signal
import subprocess as sp
import sys
import tempfile
import time

from solo_enroll import write


def schema(db):
    db.execute("CREATE TABLE IF NOT EXISTS sc_mode(id INTEGER PRIMARY KEY, mode TEXT)")
    db.execute("INSERT OR IGNORE INTO sc_mode VALUES(1,'legacy')")
    db.execute('CREATE TABLE IF NOT EXISTS sc_direct_status(device INTEGER PRIMARY KEY, required INTEGER, deadline INTEGER, status TEXT)')
    db.execute('CREATE TABLE IF NOT EXISTS sc_material(device INTEGER PRIMARY KEY, card TEXT UNIQUE, pair TEXT, applied INTEGER)')
    db.execute('CREATE TABLE IF NOT EXISTS sc_retired(device INTEGER PRIMARY KEY)')
    db.execute('CREATE TABLE IF NOT EXISTS sc_tcp_candidates(device INTEGER PRIMARY KEY, ip TEXT, port INTEGER, expires INTEGER)')
    db.execute('CREATE TABLE IF NOT EXISTS sc_grants(src INTEGER, dst INTEGER, proto TEXT, port INTEGER, PRIMARY KEY(src,dst,proto,port))')
    db.execute('CREATE TABLE IF NOT EXISTS sc_policy(id INTEGER PRIMARY KEY, desired INTEGER, applied INTEGER)')
    db.execute('INSERT OR IGNORE INTO sc_policy VALUES(1,0,NULL)')


def change(db, fields, grant):
    src, dst, port = (int(fields[k]) for k in ('src','dst','port'))
    proto = fields['proto']
    if proto not in ('tcp','udp') or not 1 <= port <= 65535 or src == dst:
        raise ValueError
    owners = [r[0] for r in db.execute('SELECT owner FROM sc_devices WHERE id IN (?,?) AND legacy_role IS NULL AND revoked=0 AND id NOT IN (SELECT device FROM sc_retired)',(src,dst))]
    if len(owners) != 2 or owners[0] != owners[1]:
        raise PermissionError
    query = ('INSERT OR IGNORE INTO sc_grants VALUES(?,?,?,?)' if grant else
             'DELETE FROM sc_grants WHERE src=? AND dst=? AND proto=? AND port=?')
    if db.execute(query,(src,dst,proto,port)).rowcount:
        db.execute('UPDATE sc_policy SET desired=desired+1')
        # 授权变更同样要落事件，且与写入同一事务
        import sc_api
        sc_api.emit(db, owners[0], 'grant.changed',
                    {'src': src, 'dst': dst, 'proto': proto, 'port': port,
                     'granted': bool(grant)})


def firewall(rules):
    lines = ['add table inet axis_sc','flush table inet axis_sc']
    for chain in ('input','output','forward'):
        lines.append(f'add chain inet axis_sc {chain} {{ type filter hook {chain} priority -5; policy accept; }}')
    prefix = 'add rule inet axis_sc forward iifname "axis0" oifname "axis0"'
    for src,dst,proto,port in rules:
        lines.append(f'{prefix} ip saddr {src} ip daddr {dst} {proto} dport {port} ct direction original accept')
        lines.append(f'{prefix} ip saddr {dst} ip daddr {src} {proto} sport {port} ct state established ct direction reply accept')
    for chain, direction in [('forward','iifname'),('forward','oifname'),('input','iifname'),('output','oifname')]:
        lines.append(f'add rule inet axis_sc {chain} {direction} "axis0" counter drop')
    sp.run(['nft','-f','-'],input='\n'.join(lines)+'\n',text=True,check=True,timeout=5)


class Engine:
    def __init__(self, root, axis):
        self.root = Path(root)
        self.root.mkdir(mode=0o700,exist_ok=True)
        self.axis = Path(axis).resolve(strict=True)
        self.identity = self.root/'identity.conf'
        if not self.identity.exists():
            self.cli('init', self.identity)
        self.card = base64.b64encode(Path(str(self.identity)+'.pub').read_bytes()).decode()
        self.proc = None
        self.state = None

    def cli(self,*args):
        sp.run([self.axis,*args],stdout=sp.DEVNULL,stderr=sp.DEVNULL,timeout=10,check=True)

    def pair(self,card):
        with tempfile.TemporaryDirectory(dir=self.root) as tmp:
            public, pair = Path(tmp)/'peer.pub', Path(tmp)/'link.pair'
            public.write_bytes(base64.b64decode(card,validate=True))
            self.cli('pair',self.identity,public,pair)
            return base64.b64encode(pair.read_bytes()).decode()

    def stop(self):
        self.state = None
        if self.proc and self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(3)
            except sp.TimeoutExpired:
                self.proc.kill()
                self.proc.wait()
        self.proc = None

    def healthy(self, config):
        return self.state == config and (not config.get('peers') or self.proc.poll() is None)

    def apply(self, config):
        if self.healthy(config):
            return
        self.stop()
        if config.get('peers'):
            address = ipaddress.IPv4Interface(config['address'])
            port = int(config['listen'])
            with tempfile.TemporaryDirectory(dir=self.root) as tmp:
                profile = Path(tmp)/'axis0.conf'
                profile.write_bytes(self.identity.read_bytes())
                with profile.open('a') as out:
                    out.write(f'\nAddress = {address}\nListenPort = {port}\nLanes = 1\n')
                for peer in config['peers']:
                    card, pair = Path(tmp)/'peer.pub', Path(tmp)/'link.pair'
                    card.write_bytes(base64.b64decode(peer['card'],validate=True))
                    pair.write_bytes(base64.b64decode(peer['pair'],validate=True))
                    routes = [str(ipaddress.IPv4Network(r)) for r in peer['routes']]
                    endpoint = [peer['endpoint']] if 'endpoint' in peer else []
                    self.cli('peer','add',profile,card,pair,routes[0],*endpoint)
                    if len(routes) > 1:
                        # v13 peer add accepts one CIDR; the profile accepts a list.
                        lines = profile.read_text().splitlines()
                        index = next(i for i in reversed(range(len(lines)))
                                     if lines[i].partition('=')[0].strip() == 'AllowedIPs')
                        lines[index] = 'AllowedIPs = ' + ', '.join(routes)
                        profile.write_text('\n'.join(lines)+'\n')
                    if endpoint:
                        with profile.open('a') as out:
                            out.write('\nPersistentKeepalive = 1\n')
                write(self.root/'axis0.conf',profile.read_bytes())
            parent = os.getpid()
            def bind_lifetime():
                ctypes.CDLL(None).prctl(1,signal.SIGKILL,0,0,0)
                if os.getppid() != parent:
                    os._exit(1)
            self.proc = sp.Popen([self.axis.with_name('axis-tun'),'-f',self.root/'axis0.conf'],
                                 preexec_fn=bind_lifetime,stdout=sp.DEVNULL,stderr=sp.DEVNULL)
            for _ in range(80):
                if self.proc.poll() is not None:
                    break
                output = sp.check_output(['ip','-j','addr','show'])
                if any(link['ifname']=='axis0' and any(a['local']==str(address.ip) for a in link['addr_info']) for link in json.loads(output)):
                    self.state = config
                    return
                time.sleep(.05)
            self.stop()
            raise OSError('AXIS interface unavailable')
        self.state = config


def reconcile(db, engine, endpoint):
    desired, applied = db.execute('SELECT desired,applied FROM sc_policy').fetchone()
    if desired == applied and engine.healthy(engine.state or {}):
        return
    firewall([])
    devices = {r['id']:r for r in db.execute('SELECT d.*,m.card,m.pair FROM sc_devices d LEFT JOIN sc_material m ON m.device=d.id WHERE legacy_role IS NULL AND revoked=0')}
    retired = {r[0] for r in db.execute('SELECT device FROM sc_retired')}
    routes = {i:set() for i in devices}
    rules = []
    for src,dst,proto,port in db.execute('SELECT * FROM sc_grants ORDER BY src,dst,proto,port'):
        if src in retired or dst in retired or src not in devices or dst not in devices:
            continue
        a,b = devices[src],devices[dst]
        if a['owner'] != b['owner'] or not (a['card'] and b['card']):
            continue
        routes[src].add(b['address'])
        routes[dst].add(a['address'])
        rules.append((ipaddress.IPv4Interface(a['address']).ip,ipaddress.IPv4Interface(b['address']).ip,proto,port))
    peers = []
    for i,r in devices.items():
        cfg = {"retired": True} if i in retired else {}
        if routes[i]:
            pair = r['pair'] or engine.pair(r['card'])
            db.execute('UPDATE sc_material SET pair=? WHERE device=?',(pair,i))
            peers.append(dict(card=r['card'],pair=pair,routes=[r['address']]))
            cfg = dict(address=r['address'],listen=51820,peers=[dict(card=engine.card,pair=pair,routes=sorted(routes[i]),endpoint=endpoint)])
        data = json.dumps(cfg)
        db.execute('''INSERT INTO sc_configs VALUES(?,1,?) ON CONFLICT(device) DO UPDATE SET
                      config=excluded.config, version=sc_configs.version+1 WHERE sc_configs.config!=excluded.config''',(i,data))
    engine.apply(dict(address='169.254.254.254/32',listen=int(endpoint.rsplit(':',1)[1]),peers=peers))
    if peers:
        sp.run(['sysctl','-qw','net.ipv4.ip_forward=1'],check=True)
    firewall(rules)
    db.execute('UPDATE sc_devices SET revoked=1 WHERE id IN (SELECT device FROM sc_retired)')
    db.execute('UPDATE sc_policy SET applied=desired')


def worker(root, network_state, axis, endpoint):
    import fcntl
    from sc_web import Accounts
    store = Accounts(root)
    network_state.mkdir(mode=0o700,parents=True,exist_ok=True)
    with (network_state/'lock').open('a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        if any(link['ifname'] == 'axis0' for link in json.loads(sp.check_output(['ip','-j','link','show']))):
            raise RuntimeError('axis0 already belongs to another deployment')
        engine = Engine(network_state,axis)
        while True:
            try:
                with store.transaction() as db:
                    reconcile(db,engine,endpoint)
            except (ValueError,OSError,sp.SubprocessError) as error:
                print("S/C agent apply failed:",type(error).__name__, file=sys.stderr,flush=True)
                engine.stop()
                with store.transaction() as db:
                    db.execute('UPDATE sc_policy SET applied=NULL')
            time.sleep(1)
