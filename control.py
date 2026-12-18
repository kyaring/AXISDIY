"""Directory-scoped AXIS lab controller."""
import fcntl
import hashlib
import ipaddress
import json
import re
import sqlite3
from contextlib import closing, contextmanager
from pathlib import Path
from urllib.parse import urlsplit


class Control:
    def __init__(self, root: Path):
        self.root = Path(root).resolve(strict=True)
        with self._db() as db:
            db.executescript("""
                CREATE TABLE IF NOT EXISTS snapshot(id INTEGER PRIMARY KEY, body TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY, actor TEXT, op TEXT,
                    node TEXT, version INTEGER, result TEXT);
            """)
            initial = dict(version=0, nodes={}, desired={}, confirmed={}, status={}, operations={})
            db.execute("INSERT OR IGNORE INTO snapshot VALUES(1,?)", (json.dumps(initial),))
            db.commit()

    @contextmanager
    def _db(self):
        for name in ('control.lock','control.sqlite','control.sqlite-journal','inventory.json'):
            if (self.root / name).is_symlink():
                raise ValueError('unsafe control path')
        with (self.root / 'control.lock').open('a') as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            with closing(sqlite3.connect(self.root / 'control.sqlite')) as db:
                yield db

    def _load(self, db):
        return json.loads(db.execute('SELECT body FROM snapshot WHERE id=1').fetchone()[0])

    def state(self):
        with self._db() as db:
            return self._load(db)

    def _validate(self, spec, state):
        if not isinstance(spec, dict) or set(spec) != {'name','fingerprint','address','endpoint','peers'}:
            raise ValueError('invalid spec fields')
        inventory = json.loads((self.root / 'inventory.json').read_text())
        name = spec['name']
        if not isinstance(name,str) or not re.fullmatch(r'[A-Za-z0-9_-]{1,64}', name):
            raise ValueError('invalid node')
        pins = inventory['nodes']
        if name not in pins or not spec['fingerprint'] or spec['fingerprint'] != pins[name]['fingerprint']:
            raise ValueError('identity mismatch')
        addr = ipaddress.ip_interface(spec['address'])
        if addr.network.prefixlen != addr.max_prefixlen:
            raise ValueError('host route required')
        for route in inventory.get('reserved_routes', []):
            if addr.ip in ipaddress.ip_network(route):
                raise ValueError('reserved route')
        for key, node in state['nodes'].items():
            if key != name and (node['address']==str(addr) or node['fingerprint']==spec['fingerprint']):
                raise ValueError('duplicate address or identity')
        endpoint = urlsplit('//' + spec['endpoint'])
        if (not endpoint.hostname or not endpoint.port or endpoint.username is not None
                or endpoint.path or endpoint.query or endpoint.fragment or any(c.isspace() for c in spec['endpoint'])):
            raise ValueError('invalid endpoint')
        peers = spec['peers']
        if (not isinstance(peers,list) or any(p not in state['nodes'] or p==name for p in peers)
                or len(set(peers)) != len(peers)):
            raise ValueError('invalid peer list')
        return dict(spec,address=str(addr),peers=sorted(peers))

    def _plan(self, s, name, spec):
        nodes = s['nodes']
        if spec:
            nodes[name] = spec
        else:
            nodes.pop(name,None)
        for key,node in nodes.items():
            if key != name:
                peers = set(node['peers']) - {name}
                if spec and key in spec['peers']:
                    peers.add(name)
                node['peers'] = sorted(peers)
        changed = {}
        for key in sorted(set(nodes) | {name}):
            node = nodes.get(key)
            peers = [{f:nodes[p][f] for f in ('name','address','endpoint','fingerprint')}
                     for p in node['peers']] if node else []
            config = dict(enabled=bool(node),address=node['address'] if node else None,peers=peers)
            old = s['desired'].get(key,{})
            if any(old.get(f)!=v for f,v in config.items()):
                changed[key] = dict(config, version=s['version']+1)
        return changed

    def preview(self, spec:dict)->dict:
        s = self.state()
        return self._plan(s,spec['name'],self._validate(spec,s))

    def _save(self, db,s,actor,op,name,result):
        db.execute('UPDATE snapshot SET body=? WHERE id=1',(json.dumps(s),))
        db.execute('INSERT INTO audit(actor,op,node,version,result) VALUES(?,?,?,?,?)',
                   (hashlib.sha256(actor.encode()).hexdigest(),op,name,s['version'],result))
        db.commit()

    def _sync(self, db,s,name,actor):
        inventory = json.loads((self.root / 'inventory.json').read_text())
        transport = inventory.get('transport', 'local')
        if transport not in ('local', 'ssh'):
            raise ValueError('unknown transport')
        if transport == 'ssh':
            from ssh_transport import apply_group
            keys = [k for k in s['operations'][name] if s['status'][k] != 'confirmed']
            if not keys:
                return s
            try:
                apply_group(inventory['nodes'], {k: s['desired'][k] for k in keys})
            except Exception:
                previous = {k: s['confirmed'].get(k, dict(version=0, enabled=False, address=None, peers=[]))
                            for k in keys}
                try:
                    apply_group(inventory['nodes'], previous)
                    result = 'rolled_back'
                except Exception:
                    result = 'rollback_failed'
            else:
                s['confirmed'].update({k: s['desired'][k] for k in keys})
                result = 'confirmed'
            s['status'].update(dict.fromkeys(keys, result))
            for key in keys:
                self._save(db,s,actor,'apply',key,result)
            return s
        import node_adapter
        for key in s['operations'][name]:
            if s['status'][key]=='confirmed':
                continue
            target = s['desired'][key]
            def apply(config):
                result = node_adapter.apply(self.root,key,config)
                if result is not None and result is not True:
                    raise RuntimeError('unconfirmed')
            try:
                apply(target)
            except (ConnectionError,TimeoutError):
                result = 'offline'
            except Exception:
                previous = s['confirmed'].get(key,dict(version=0,enabled=False,address=None,peers=[]))
                try:
                    apply(previous)
                    result = 'rolled_back'
                except Exception:
                    result = 'rollback_failed'
            else:
                s['confirmed'][key] = target
                result = 'confirmed'
            s['status'][key] = result
            self._save(db,s,actor,'apply',key,result)
        return s

    def _change(self,name,spec,actor,op):
        with self._db() as db:
            s = self._load(db)
            if spec is not None:
                spec = self._validate(spec,s)
            elif name not in s['desired']:
                raise ValueError('unknown node')
            if op!='retry':
                changed = self._plan(s,name,spec)
                if changed:
                    s['version'] += 1
                    s['desired'].update(changed)
                    s['operations'][name] = sorted(set(changed) | {
                        k for k in s['operations'].get(name,[]) if s['status'][k]!='confirmed'})
                    s['status'].update(dict.fromkeys(changed,'pending'))
            self._save(db,s,actor,op,name,'requested')
            return self._sync(db,s,name,actor)

    def enroll(self,spec:dict,actor:str):
        return self._change(spec['name'],spec,actor,'enroll')

    def revoke(self,name:str,actor:str):
        return self._change(name,None,actor,'revoke')

    def retry(self,name:str,actor:str):
        return self._change(name,None,actor,'retry')


class Registry:
    """S identity store. Owner arguments come from trusted server authentication."""

    def __init__(self, root):
        self.path = Path(root) / 'control.db'
        with self.transaction() as db:
            db.execute('CREATE TABLE IF NOT EXISTS sc_users(id TEXT PRIMARY KEY NOT NULL)')
            db.execute('''CREATE TABLE IF NOT EXISTS sc_networks(
                owner TEXT PRIMARY KEY REFERENCES sc_users(id), pool TEXT NOT NULL)''')
            db.execute('''CREATE TABLE IF NOT EXISTS sc_devices(
                id INTEGER PRIMARY KEY, owner TEXT NOT NULL REFERENCES sc_networks(owner),
                name TEXT NOT NULL, fingerprint TEXT NOT NULL UNIQUE, address TEXT NOT NULL UNIQUE,
                revoked INTEGER NOT NULL DEFAULT 0, legacy_role TEXT UNIQUE)''')

    @contextmanager
    def transaction(self):
        with closing(sqlite3.connect(self.path, timeout=15)) as db, db:
            db.row_factory = sqlite3.Row
            db.execute('PRAGMA foreign_keys=ON')
            db.execute('BEGIN IMMEDIATE')
            yield db

    def create_user(self, owner, pool='10.78.0.0/16'):
        network = ipaddress.IPv4Network(pool)
        if not isinstance(owner, str) or not 1 <= len(owner) <= 128:
            raise ValueError('invalid owner')
        if network.overlaps(ipaddress.IPv4Network('10.77.0.0/24')):
            raise ValueError('reserved solo network')
        with self.transaction() as db:
            db.execute('INSERT INTO sc_users VALUES(?)', (owner,))
            db.execute('INSERT INTO sc_networks VALUES(?,?)', (owner, str(network)))

    @staticmethod
    def register(db, owner, name, fingerprint):
        """Caller holds transaction() and has verified the public card and enrollment."""
        if not isinstance(name, str) or not 1 <= len(name) <= 128:
            raise ValueError('invalid device name')
        if not re.fullmatch('[0-9a-f]{64}', fingerprint):
            raise ValueError('invalid fingerprint')
        existing = db.execute('SELECT * FROM sc_devices WHERE fingerprint=?', (fingerprint,)).fetchone()
        if existing:
            if existing['owner'] != owner or existing['revoked']:
                raise PermissionError('device unavailable')
            return dict(existing)
        network = db.execute('SELECT pool FROM sc_networks WHERE owner=?', (owner,)).fetchone()
        if network is None:
            raise PermissionError('unknown owner')
        used = {r[0] for r in db.execute('SELECT address FROM sc_devices')}
        for ip in ipaddress.IPv4Network(network[0]).hosts():
            address = str(ip) + '/32'
            if address not in used:
                cursor = db.execute('''INSERT INTO sc_devices(owner,name,fingerprint,address)
                                    VALUES(?,?,?,?)''', (owner, name, fingerprint, address))
                return Registry.device(db, owner, cursor.lastrowid)
        raise ValueError('address pool exhausted')

    @staticmethod
    def device(db, owner, device_id):
        row = db.execute('SELECT * FROM sc_devices WHERE owner=? AND id=?',
                         (owner, device_id)).fetchone()
        if row is None:
            raise PermissionError('device unavailable')
        return dict(row)

    @staticmethod
    def revoke_device(db, owner, device_id):
        if not db.execute('UPDATE sc_devices SET revoked=1 WHERE owner=? AND id=?',
                          (owner, device_id)).rowcount:
            raise PermissionError('device unavailable')

    @staticmethod
    def devices(db, owner):
        return [dict(row) for row in db.execute(
            'SELECT * FROM sc_devices WHERE owner=? ORDER BY id', (owner,))]
