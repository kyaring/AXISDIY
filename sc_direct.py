"""Experimental direct-only Mesh adapter; S coordinates, C enforces timed ACL."""
import base64
import ctypes
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import signal
import sqlite3
import subprocess as sp
import time

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from sc_identity import message, public_text
from solo_enroll import write

TTL = 60
RENEW = 10


def parse_legacy_material(card):
    """Return (node_hex, auth_bytes) for the v13 standalone public card, else None."""
    try:
        raw = base64.b64decode(card, validate=True)
        text = raw.decode('ascii').strip()
        if len(text) != 2 * (32 + 1312 + 1184 + 2420) or any(c not in '0123456789abcdefABCDEF' for c in text):
            return None
        data = bytes.fromhex(text)
    except (ValueError, UnicodeDecodeError):
        return None
    return data[:32].hex(), data[32:32 + 1312 + 1184]


def parse_mesh_material(card):
    """Return (node_hex, auth_bytes, address) for a signed Mesh member card."""
    try:
        raw = base64.b64decode(card, validate=True)
        obj = json.loads(raw)
        key = obj['key']
        pq = bytes.fromhex(obj['pq'])
        address = obj['address']
        if len(key) != 64 or any(c not in '0123456789abcdef' for c in key):
            return None
        if len(pq) != 1312 + 1184 + 2420:
            return None
        return key, pq[:1312 + 1184], address
    except (ValueError, KeyError, TypeError, UnicodeDecodeError):
        return None


def is_mesh_material(card):
    return parse_mesh_material(card) is not None


def migrated_material_matches(legacy_card, mesh_card, address):
    legacy = parse_legacy_material(legacy_card)
    mesh = parse_mesh_material(mesh_card)
    if not legacy or not mesh:
        return False
    return legacy[0] == mesh[0] and legacy[1] == mesh[1] and mesh[2] == str(ipaddress.IPv4Interface(address).ip)


class LeaseExpired(ValueError):
    """A valid but expired lease requires renewal before acknowledging it."""


def configure_tcp(root, port=None, candidate_file=None, disable=False, automatic=False):
    """Persist explicit operator configuration; never derive TCP from UDP mappings."""
    os.environ.pop('AXIS_PEER_TCP_AUTO_FILE', None)
    path = Path(root)/'peer-tcp.json'
    cfg = json.loads(path.read_text()) if path.exists() else {}
    if disable:
        if port is not None or candidate_file is not None or automatic:
            raise ValueError('disable cannot be combined with peer TCP settings')
        cfg = {}
    else:
        automatic = automatic or cfg.get('automatic') is True
        port = port if port is not None else os.environ.get('AXIS_PEER_TCP_PORT', cfg.get('port'))
        candidate_file = candidate_file if candidate_file is not None else os.environ.get('AXIS_PEER_TCP_FILE', cfg.get('file'))
        cfg = {}
        if port is not None:
            port = int(port)
            if not 1 <= port <= 65535:
                raise ValueError('invalid peer TCP listener port')
            cfg['port'] = port
        if candidate_file is not None:
            candidate_file = Path(candidate_file).resolve(strict=True)
            seen = set()
            for line in candidate_file.read_text().splitlines():
                fields = line.split()
                if len(fields) != 3:
                    raise ValueError('candidate requires overlay IPv4, outer IPv4 and port')
                overlay, outer, target_port = fields
                overlay, outer = ipaddress.IPv4Address(overlay), ipaddress.IPv4Address(outer)
                if overlay in seen or outer.is_unspecified or outer.is_multicast or not 1 <= int(target_port) <= 65535:
                    raise ValueError('invalid or duplicate peer TCP candidate')
                seen.add(overlay)
            cfg['file'] = str(candidate_file)
    if not disable:
        if automatic:
            if not cfg.get('port') or cfg.get('file'):
                raise ValueError('--peer-tcp-auto requires a data port and no explicit candidate file')
            cfg['automatic'] = True
        elif cfg.get('port') and not cfg.get('file'):
            raise ValueError('automatic TCP is experimental; opt in with --peer-tcp-auto or supply --peer-tcp-file')
    os.environ.pop('AXIS_PEER_TCP_AUTO', None)
    if cfg.get('automatic'):
        os.environ['AXIS_PEER_TCP_AUTO'] = '1'
    write(path, json.dumps(cfg).encode())
    for name, field in (('AXIS_PEER_TCP_PORT', 'port'), ('AXIS_PEER_TCP_FILE', 'file')):
        os.environ.pop(name, None)
        if field in cfg:
            os.environ[name] = str(cfg[field])
    return cfg


def client_status(root):
    root = Path(root)
    binding = root/'binding.json'
    result = json.loads(binding.read_text()) if binding.exists() else {}
    cfg = result.get('config') or {}
    tcp = root/'peer-tcp.json'
    tcp = json.loads(tcp.read_text()) if tcp.exists() else {}
    return dict(mode=cfg.get('mode', 'unknown'), stopped=(root/'stopped').exists(),
                configured_transport=('explicit-tcp-with-udp-fallback' if tcp.get('file') else 'automatic-tcp-with-udp-fallback') if tcp else 'udp',
                peer_tcp=tcp, automatic_tcp_hole_punching=tcp.get('automatic') is True,
                live_path='unknown; inspect network/mesh.log and packet capture',
                lease_expires=cfg.get('expires'),
                lease_current=bool(cfg.get('expires', 0) > time.time()),
                version=result.get('version'))


def mesh_interface(own):
    """Find the AXIS interface carrying this device's overlay address."""
    for link in json.loads(sp.check_output(['ip','-j','addr'])):
        if not link['ifname'].startswith('axis'):
            continue
        for addr in link.get('addr_info', []):
            if addr.get('family') == 'inet' and addr.get('local') == own:
                return link['ifname']
    return None


def counters(iface):
    base = Path('/sys/class/net')/iface/'statistics'
    try:
        return int((base/'rx_bytes').read_text()), int((base/'tx_bytes').read_text())
    except (OSError, ValueError):
        return 0, 0


def relay_policy(path, rules, deadline):
    pairs = sorted({tuple(sorted((str(ipaddress.IPv4Address(r[0])),str(ipaddress.IPv4Address(r[1]))))) for r in rules})
    write(path,(str(int(deadline*1000))+'\n'+''.join(f'{a} {b}\n' for a,b in pairs)).encode())


def acl(rules, seconds, subnets=(), own=None, mesh=None, existing=(), dedicated=False):
    # Kernel timeouts survive a stalled sync process. No conntrack bypass of lease.
    seconds = max(0, min(TTL, int(seconds)))
    lines = ['add table inet axis_direct', 'flush table inet axis_direct',
             'add set inet axis_direct grants_v2 { type ipv4_addr . ipv4_addr . inet_proto . inet_service; flags timeout; }',
             'flush set inet axis_direct grants_v2']
    for chain in ('input', 'output', 'forward'):
        lines.append(f'add chain inet axis_direct {chain} {{ type filter hook {chain} priority -10; policy accept; }}')
    iface = mesh or 'axis*'
    if seconds:
        pairs = set()
        for rule in rules:
            # Historical signed leases contain UDP triples.
            src, dst, proto, port = (*rule[:2], 'udp', rule[2]) if len(rule) == 3 else rule
            src, dst = ipaddress.IPv4Address(src), ipaddress.IPv4Address(dst)
            if proto not in ('tcp', 'udp') or type(port) is not int or not 1 <= port <= 65535:
                raise ValueError('invalid direct grant')
            lines.append(f'add element inet axis_direct grants_v2 {{ {src} . {dst} . {proto} . {port} timeout {seconds}s }}')
            pairs.add((str(src), str(dst)))
        for chain, direction in (('input','iifname'), ('output','oifname')):
            prefix = f'add rule inet axis_direct {chain} {direction} "{iface}"'
            for proto in ('tcp', 'udp'):
                lines.append(prefix + f' ct direction original ip saddr . ip daddr . meta l4proto . {proto} dport @grants_v2 counter accept')
                lines.append(prefix + f' ct state established ct direction reply ip daddr . ip saddr . meta l4proto . {proto} sport @grants_v2 counter accept')
        lines.append('add set inet axis_direct echo_pairs { type ipv4_addr . ipv4_addr; flags timeout; }')
        lines.append('flush set inet axis_direct echo_pairs')
        for src, dst in sorted(pairs | {(dst, src) for src, dst in pairs}):
            lines.append(f'add element inet axis_direct echo_pairs {{ {src} . {dst} timeout {seconds}s }}')
        for chain, direction in (('input','iifname'), ('output','oifname')):
            lines.append(f'add rule inet axis_direct {chain} {direction} "{iface}" ip saddr . ip daddr @echo_pairs icmp type {{ echo-request, echo-reply }} counter accept')
    from sc_subnet_runtime import firewall
    if subnets or dedicated:
        lines.extend(firewall(subnets, own, mesh, seconds))
    if own and not mesh:
        import re
        if any(not re.fullmatch(r'axis[0-9]+', name) for name in existing):
            raise ValueError('unexpected AXIS interface name')
        for chain, direction in (('input','iifname'), ('output','oifname'), ('forward','iifname'), ('forward','oifname')):
            exclusions = ''.join(f' {direction} != "{name}"' for name in existing)
            lines.append(f'add rule inet axis_direct {chain} {direction} "axis*"{exclusions} counter drop')
    if mesh or seconds:
        for chain, direction in (('input','iifname'), ('output','oifname'), ('forward','iifname'), ('forward','oifname')):
            lines.append(f'add rule inet axis_direct {chain} {direction} "{iface}" counter drop')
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
            if capability != 'axis-peer-tcp-v3':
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
        if role == 'join':
            acl([],0,own=self.own,existing=self.existing,dedicated=not self.host_network)
        parent = os.getpid()
        def lifetime():
            ctypes.CDLL(None).prctl(1, signal.SIGTERM, 0, 0, 0)
            if os.getppid() != parent:
                os._exit(1)
        self.output = (self.root/'mesh.log').open('ab', buffering=0)
        env = os.environ.copy()
        env.pop('AXIS_SC_RELAY_POLICY',None)
        if role == 'join' or os.environ.get('AXIS_SC_RELAY') == '1':
            env['AXIS_SC_RELAY_POLICY'] = str(self.root/'relay-policy')
        env.pop('AXIS_WAN_PROBE_FILE',None)
        if role == 'join' and self.probe_file:
            env['AXIS_WAN_PROBE_FILE'] = str(self.probe_file)
        self.proc = sp.Popen([self.axis,'--home',self.root,role,bundle],env=env,
                             preexec_fn=lifetime, stdout=self.output, stderr=self.output)


class Client(Mesh):
    def __init__(self, root, axis, address, fingerprint, registered_card=None):
        super().__init__(root,axis)
        from sc_subnet_runtime import cleanup
        try:
            self.host_network = os.path.samefile("/proc/self/ns/net", "/proc/1/ns/net")
        except PermissionError:
            # An unprivileged user namespace can prove ownership of its netns.
            import fcntl
            self.host_network = True
            with open("/proc/self/ns/net", "rb", buffering=0) as net:
                try:
                    owner = fcntl.ioctl(net.fileno(), 0xb701)
                except OSError:
                    pass
                else:
                    try:
                        self.host_network = (os.fstat(owner).st_ino != os.stat("/proc/self/ns/user").st_ino
                                             or Path("/proc/self/uid_map").read_text().split() == ["0","0","4294967295"])
                    finally:
                        os.close(owner)
        if not self.host_network:
            cleanup()
        self.probe_file = None
        self.probe_set = None
        self.cached_roster = None
        self.subnet_state = None
        self.dns = None
        self.dns_state = {}
        self.subnet_proc = None
        self.subnet_sysctls = {}
        if not self.host_network:
            settings = ('net.ipv4.ip_forward','net.ipv4.conf.all.rp_filter')
            snapshot = self.root/'subnet-sysctls.json'
            if not snapshot.exists():
                write(snapshot,json.dumps({k:sp.check_output(['sysctl','-n',k],text=True).strip() for k in settings}).encode())
            self.subnet_sysctls = json.loads(snapshot.read_text())
            if set(self.subnet_sysctls) != set(settings) or any(v not in ('0','1','2') for v in self.subnet_sysctls.values()):
                raise ValueError('invalid saved namespace settings')
        self.protected = []
        self.fingerprint = fingerprint
        own = str(ipaddress.IPv4Interface(address).ip)
        if mesh_interface(own):
            raise ValueError('direct virtual address already in use')
        self.own = own
        self.existing = [x["ifname"] for x in json.loads(sp.check_output(["ip","-j","link"])) if x["ifname"].startswith("axis")]
        cardpath = self.root/'member.card'
        if not cardpath.exists():
            if registered_card:
                raw = base64.b64decode(registered_card, validate=True)
                legacy = self.root/'identity.conf'
                legacy_raw = self.root/'legacy-identity.pq'
                candidate = self.root/'legacy-card.json'
                if not candidate.exists():
                    if not legacy_raw.is_file():
                        if not legacy.is_file():
                            raise ValueError('legacy node identity unavailable for migration')
                        for line in legacy.read_text().splitlines():
                            if line.strip().lower().startswith('pqidentity'):
                                rawhex = line.split('=', 1)[1].strip()
                                if len(rawhex) != 2 * 7520:
                                    raise ValueError('unexpected legacy identity size')
                                write(legacy_raw, bytes.fromhex(rawhex))
                                break
                        else:
                            raise ValueError('legacy PQIdentity missing')
                    write(candidate, self.cli('migrate-card', legacy_raw, own))
                candidate_obj = json.loads(candidate.read_bytes())
                if not is_mesh_material(base64.b64encode(candidate.read_bytes()).decode()):
                    raise ValueError('migrated Mesh card is malformed')
                if raw.strip().startswith(b'{'):
                    if candidate.read_bytes().strip() != raw.strip():
                        raise ValueError('registered Mesh card mismatch')
                elif not migrated_material_matches(base64.b64encode(raw).decode(), base64.b64encode(candidate.read_bytes()).decode(), own):
                    raise ValueError('legacy registered card does not match migration')
                if not (self.root/'node.pq').exists():
                    if not legacy_raw.is_file():
                        raise ValueError('legacy identity unavailable for key migration')
                    self.cli('migrate-key', legacy_raw, self.root/'node.pq')
                if (self.root/'node.pq').stat().st_size != 32 + 2560 + 2400 + 1312 + 1184:
                    raise ValueError('unexpected migrated identity size')
            else:
                raw = self.cli('init', own)
            if json.loads(raw)['address'] != own:
                raise ValueError('member card address mismatch')
            write(cardpath, raw)
        raw = cardpath.read_bytes()
        if json.loads(raw)['address'] != own:
            raise ValueError('member card address mismatch')
        self.card = base64.b64encode(raw).decode()
        # The migrated legacy identity keeps the same public node key; the new
        # Mesh private file is only valid after that exact node-id check above.
        self.lease_id = None
        self.deadline = 0
        acl([],0,own=self.own,existing=self.existing,dedicated=not self.host_network)

    def stop(self):
        try:
            acl([],0,own=self.own,mesh=mesh_interface(self.own),existing=self.existing,dedicated=not self.host_network)
        finally:
            try:
                proc = getattr(self,'subnet_proc',None)
                if proc and proc.poll() is None:
                    proc.terminate()
                    try:
                        proc.wait(5)
                    except sp.TimeoutExpired:
                        proc.kill()
                        proc.wait()
                self.subnet_proc = None
                from sc_subnet_runtime import cleanup
                if not self.host_network:
                    cleanup()
                for k,v in getattr(self,'subnet_sysctls',{}).items():
                    sp.run(['sysctl','-qw',k+'='+v],check=True,timeout=5)
                self.subnet_state = None
                if getattr(self, 'dns', None) is not None:
                    self.dns.stop()
                    self.dns = None
                self.dns_state = {}
            finally:
                super().stop()
                acl([],0)

    def update_dns(self, table):
        """Keep one local resolver per process; only the table changes."""
        import sc_dns
        if getattr(self, 'dns', None) is None:
            if not table:
                return
            self.dns = sc_dns.Resolver(table)
            try:
                self.dns.bind()
            except OSError as error:
                # 保留失败原因，供 status 排查；数据面不受影响
                self.dns = None
                self.dns_state = {'error': str(error)}
                return
            import threading
            threading.Thread(target=self.dns.serve_forever, daemon=True).start()
        else:
            self.dns.table = dict(table)
        self.dns_state = dict(table, listening='%s:%d' % self.dns.address)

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
        if remaining <= 0:
            raise LeaseExpired('direct lease expired; awaiting renewal')
        if remaining > TTL or cfg['expires'] - cfg['issued'] != TTL:
            raise ValueError('invalid direct lease')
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
        if os.environ.get('AXIS_PEER_TCP_AUTO') == '1':
            candidates = self.root/'tcp-auto.candidates'
            rows = []
            for overlay, outer, port, expires in cfg.get('tcp_candidates', []):
                if expires > now:
                    rows.append(f'{ipaddress.IPv4Address(overlay)} {ipaddress.IPv4Address(outer)} {int(port)}')
            write(candidates, ('\n'.join(rows)+'\n').encode() if rows else b'')
            os.environ['AXIS_PEER_TCP_AUTO_FILE'] = str(candidates)
        relay_policy(self.root/'relay-policy',cfg['rules'] if cfg.get('relay') and not cfg.get('retired') else [],self.deadline)
        bundle_hash = cfg.get('roster_digest')
        if bundle_hash:
            if not self.cached_roster or self.cached_roster[0] != bundle_hash:
                raise ValueError('missing authenticated roster')
            cfg['members'] = self.cached_roster[1]
            peers = {addr for rule in cfg['rules'] for addr in rule[:2]}
            for subnet in cfg.get('subnets', []):
                peers.update((subnet['consumer'],subnet['gateway']))
            peers.discard(self.own)
            if self.probe_set != peers:
                self.probe_file = self.root/'probe-peers'
                write(self.probe_file,''.join(str(ipaddress.IPv4Address(addr))+'\n' for addr in sorted(peers)).encode())
                self.probe_set = peers
        else:
            self.probe_set = self.probe_file = None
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
                if mesh_interface(self.own):
                    self.state = bundle_hash
                    break
                time.sleep(.05)
            else:
                raise OSError('direct interface unavailable')
        from sc_subnet_runtime import normalized, install
        entries = normalized(cfg.get('subnets', []), self.own, self.protected)
        if entries and self.host_network:
            raise ValueError("subnet routing requires a dedicated network namespace")
        import sc_exit
        exit_entries = sc_exit.normalized(cfg.get('exit', []), self.own, self.protected)
        if exit_entries and self.host_network:
            raise ValueError("exit node requires a dedicated network namespace")
        # 两类条目共用同一个 helper：都是 TUN + IPIP，差别只在接受判据
        entries = entries + exit_entries
        mesh = mesh_interface(self.own)
        if not mesh:
            raise OSError('direct interface unavailable')
        import sys
        from sc_subnet_runtime import cleanup
        helper_state = self.root/'subnet-lease.json'
        write(helper_state,json.dumps(dict(entries=entries,own=self.own,mesh=mesh,deadline=self.deadline)).encode())
        if self.subnet_state != entries or (entries and (not self.subnet_proc or self.subnet_proc.poll() is not None)):
            acl([],0,own=self.own,mesh=mesh,dedicated=not self.host_network)
            if self.subnet_proc and self.subnet_proc.poll() is None:
                self.subnet_proc.terminate()
                self.subnet_proc.wait(5)
            self.subnet_proc = None
            if not self.host_network:
                cleanup()
            if entries:
                with (self.root/'subnet.log').open('ab',buffering=0) as log:
                    self.subnet_proc = sp.Popen([sys.executable,'-c',
                        'import sys; sys.path.insert(0,sys.argv[1]); from sc_subnet_runtime import supervise; supervise(sys.argv[2])',
                        sys.path[0],str(helper_state)],stdout=log,stderr=log)
                expected = {e['interface'] for e in entries}
                for _ in range(100):
                    if self.subnet_proc.poll() is not None:
                        raise OSError('subnet helper failed; see subnet.log')
                    present = {x['ifname'] for x in json.loads(sp.check_output(['ip','-j','link']))}
                    if expected <= present:
                        break
                    time.sleep(.02)
                else:
                    raise OSError('subnet TUN unavailable')
                from sc_subnet_runtime import install as install_subnets
                install_subnets([e for e in entries if e.get('kind') != 'exit'], self.own, mesh)
                sc_exit.install([e for e in entries if e.get('kind') == 'exit'], self.own, mesh)
            if not entries:
                for k,v in self.subnet_sysctls.items():
                    sp.run(['sysctl','-qw',k+'='+v],check=True,timeout=5)
            self.subnet_state = entries
        self.update_dns(cfg.get('names') or {})
        exit_rows = [e for e in entries if e.get('kind') == 'exit']
        ns = max(0, min(remaining, cfg['expires'] - time.time()))
        if exit_rows:
            from sc_subnet_runtime import firewall as base_firewall
            # 冲刷失败必须抛出：静默忽略会让已撤销的授权继续放行
            base_firewall([], self.own, mesh, ns)
            nft = '\n'.join(sc_exit.firewall(exit_rows, self.own, mesh, ns))
            if nft.strip():
                sp.run(['nft', '-f', '-'], input=nft + '\n', text=True, check=True, timeout=5)
        else:
            # 拆除 NAT 的同时必须清掉路由规则与残留接口，否则下一次 install
            # 会因 "rule range already in use" 永久失败
            sc_exit.teardown_rules()
            if not self.host_network:
                sc_exit.cleanup()
        # ACL 的子网部分只认子网字段；出口条目没有 prefix/proto/port，混在一起会 KeyError
        subnet_only = [e for e in entries if e.get('kind') != 'exit']
        acl(cfg['rules'],min(remaining, cfg['expires']-time.time()), subnet_only, self.own, mesh,
            dedicated=not self.host_network)


def worker(root, network_state, axis, endpoint):
    import fcntl
    from sc_web import Accounts, capacity
    store = Accounts(root)
    network_state = Path(network_state).resolve()
    engine = Mesh(network_state,axis)
    cap = sp.run([engine.axis,'--wan-capacity'],capture_output=True,timeout=5)
    wide = cap.returncode == 0 and cap.stdout.strip() == b'100'
    import socket
    host = endpoint.rsplit(':',1)[0] if endpoint.count(':') == 1 else endpoint.strip('[]')
    with store.transaction() as db:
        db.executemany('INSERT OR IGNORE INTO sc_subnet_protected VALUES(?)',
                       [(r[4][0]+'/32',) for r in socket.getaddrinfo(host,None,socket.AF_UNSPEC) if r[0] == socket.AF_INET])
    with (network_state/'agent.lock').open('a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        keypath = network_state/'lease.key'
        if not keypath.exists():
            key = Ed25519PrivateKey.generate()
            write(keypath,key.private_bytes(serialization.Encoding.Raw,serialization.PrivateFormat.Raw,serialization.NoEncryption()))
        key = Ed25519PrivateKey.from_private_bytes(keypath.read_bytes())
        hubcard = network_state/'hub.card'
        write(hubcard,engine.cli('hub-init',host))
        last_members = None
        roster_digest = None
        bundle_data = ('','')
        next_renew = 0
        compiled_policy = None
        confirmation_versions = {}
        pending_migration = False
        try:
            while True:
                try:
                    with store.transaction() as db:
                        db.execute('UPDATE sc_capacity SET agent_until=? WHERE id=1',
                                   (int(time.time())+30 if wide else 0,))
                        devices = list(db.execute('SELECT d.*,m.card FROM sc_devices d JOIN sc_material m ON m.device=d.id WHERE d.legacy_role IS NULL AND d.revoked=0 AND d.id NOT IN (SELECT device FROM sc_retired) ORDER BY d.id'))
                        material = [(r['id'],r['card']) for r in devices]
                        desired, applied = db.execute('SELECT desired,applied FROM sc_policy').fetchone()
                        if any(not is_mesh_material(r['card']) for r in devices):
                            # During explicit legacy-to-direct migration the S worker
                            # waits until every active C has submitted its migrated Mesh
                            # card. No partial roster is ever started.
                            engine.stop()
                            bundle_data = ('','')
                            last_members = material
                            next_renew = 0
                            continue
                        if material != last_members:
                            engine.stop()
                            bundle_data = ('','')
                            if len(devices) >= 2:
                                if len(devices) > capacity(db) or (len(devices) > 17 and not wide):
                                    raise ValueError('WAN engine or deployment capacity exceeded')
                                cards = []
                                for r in devices:
                                    path = network_state/f"card-{r['id']}.json"
                                    raw = base64.b64decode(r['card'],validate=True)
                                    try:
                                        mesh_card = json.loads(raw)
                                    except (ValueError, UnicodeDecodeError):
                                        # Legacy card during explicit migration: cannot
                                        # synthesize a Mesh card here without device key.
                                        raise ValueError('legacy card requires device migration before direct startup')
                                    if mesh_card['address'] != str(ipaddress.IPv4Interface(r['address']).ip):
                                        raise ValueError('Mesh address does not match registered device')
                                    write(path,raw)
                                    cards.append(path)
                                serialpath = network_state/'serial'
                                serial = int(serialpath.read_text())+1 if serialpath.exists() else 1
                                write(serialpath,str(serial).encode())
                                bundle = network_state/f'bundle-{serial}'
                                engine.cli('sign',bundle,*cards,'--hub',hubcard,'--version',serial)
                                bundle_data = tuple(base64.b64encode((bundle/name).read_bytes()).decode() for name in ('members.pq','admin.pub'))
                                if len(devices) > 17:
                                    roster_digest = hashlib.sha256(bundle_data[0].encode()).hexdigest()
                                    db.execute('INSERT OR REPLACE INTO sc_wan_roster VALUES(1,?,?)',
                                               (roster_digest,bundle_data[0]))
                                relay_policy(network_state/'relay-policy',[],0)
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
                            if desired != compiled_policy:
                                db.execute('DELETE FROM sc_wan_issued')
                            else:
                                db.execute('DELETE FROM sc_wan_issued WHERE expires<=?',(now,))
                            by_id = {r['id']:r for r in devices}
                            import sc_policy
                            effective = [(src,dst,proto,port) for src,dst,proto,port in sc_policy.effective(db, devices)
                                         if src in by_id and dst in by_id and proto in ('tcp', 'udp')]
                            rules = sc_policy.as_tuples(effective, by_id)
                            relay_enabled = os.environ.get('AXIS_SC_RELAY') == '1'
                            if relay_enabled:
                                relay_policy(network_state/'relay-policy',rules,time.monotonic()+TTL)
                            from sc_subnet import compile_entries
                            subnet_entries = compile_entries(db, by_id)
                            import sc_exit
                            exit_entries = sc_exit.compile_entries(db, by_id)
                            import sc_dns
                            name_tables = {owner: sc_dns.compile_names(db, owner)
                                           for owner in {d['owner'] for d in by_id.values()}}
                            for r in db.execute('SELECT * FROM sc_devices WHERE legacy_role IS NULL AND revoked=0'):
                                retired = r['id'] not in by_id
                                own = str(ipaddress.IPv4Interface(r['address']).ip)
                                cfg = dict(mode='direct',recipient=r['fingerprint'],issued=now,expires=now+TTL,signer=public_text(key),
                                           members='' if retired else bundle_data[0],admin=bundle_data[1],
                                           rules=[x for x in rules if own in x[:2]],retired=retired,
                                           tcp_candidates=[(str(ipaddress.IPv4Interface(d['address']).ip), c['ip'], c['port'], c['expires'])
                                                           for d in devices if d['owner']==r['owner'] and d['id']!=r['id']
                                                           for c in db.execute('SELECT * FROM sc_tcp_candidates WHERE device=? AND expires>?',(d['id'],now))])
                                if not retired and len(devices) > 17:
                                    cfg['members'] = ''
                                    cfg['roster_digest'] = roster_digest
                                previous = db.execute('SELECT version FROM sc_configs WHERE device=?',(r['id'],)).fetchone()
                                cfg['config_version'] = previous[0]+1 if previous else 1
                                if not retired and len(devices) > 17:
                                    db.execute('INSERT INTO sc_wan_issued VALUES(?,?,?)',(r['id'],cfg['config_version'],cfg['expires']))
                                if relay_enabled:
                                    cfg['relay'] = True
                                cfg['policy_version'] = desired
                                cfg['subnets'] = [] if retired else [e for e in subnet_entries if own in (e['consumer'], e['gateway'])]
                                cfg['exit'] = [] if retired else [e for e in exit_entries if own in (e['consumer'], e['gateway'])]
                                cfg['names'] = {} if retired else name_tables.get(r['owner'], {})
                                cfg['signature'] = base64.b64encode(key.sign(message('direct-lease',cfg))).decode()
                                db.execute('INSERT INTO sc_configs VALUES(?,1,?) ON CONFLICT(device) DO UPDATE SET config=excluded.config,version=sc_configs.version+1',(r['id'],json.dumps(cfg)))
                            if desired != compiled_policy:
                                confirmation_versions = {r[0]:r[1] for r in db.execute('SELECT c.device,c.version FROM sc_configs c JOIN sc_material m ON m.device=c.device JOIN sc_devices d ON d.id=c.device WHERE d.revoked=0')}
                                for device, version in confirmation_versions.items():
                                    db.execute("INSERT INTO sc_direct_status VALUES(?,?,?,'pending') ON CONFLICT(device) DO UPDATE SET required=excluded.required,deadline=excluded.deadline,status='pending'",(device,version,now+TTL))
                            compiled_policy = desired
                            next_renew = now+RENEW
                except sqlite3.OperationalError as error:
                    if error.sqlite_errorcode not in (sqlite3.SQLITE_BUSY, sqlite3.SQLITE_LOCKED):
                        raise
                    # Existing endpoint leases still expire; never extend on failure.
                    print('Direct lease database busy; retrying', flush=True)
                time.sleep(1)
        finally:
            engine.stop()
