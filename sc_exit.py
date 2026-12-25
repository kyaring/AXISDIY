"""Exit node: route all traffic through one designated device with SNAT.

Unlike subnet forwarding (deliberately NAT-free, private ranges only), an exit
node must rewrite source addresses so replies find their way back. This module
owns that NAT path:

- consumer: default route into a dedicated TUN, plus a host route to the exit
  node over the mesh so the encapsulated packets never loop back into the TUN.
- gateway: nftables SNAT on egress, forwarding enabled, and a reverse route so
  the inner source address resolves back to the consumer.

Rule range 17960-18020 is reserved for exit policy routing; the subnet runtime
owning 17840-17940 must not overlap it.
"""
import hashlib
import ipaddress as ip
import json
import os
from pathlib import Path
import subprocess as sp

MAX_PAIRINGS = 4
RULE_START = 17960
RULE_END = 18020


class PairingLimitError(ValueError):
    pass


def run(*args):
    return sp.check_output(list(map(str, args)), text=True, timeout=5)


def links():
    return json.loads(run('ip', '-j', 'link'))


def rules():
    return json.loads(run('ip', '-j', '-N', 'rule'))


def cleanup():
    for row in rules():
        priority = row.get('priority', 0)
        # Earlier clients installed up to two main-table /32 exceptions below the range.
        legacy = (RULE_START - 2 <= priority < RULE_START and
                  str(row.get('table')) in ('254', 'main') and row.get('dst'))
        if str(row.get('protocol')) != '186':
            continue
        if legacy:
            run('ip', 'rule', 'del', 'priority', priority, 'to', row['dst'], 'lookup', 'main', 'protocol', '186')
        elif RULE_START <= priority < RULE_END:
            run('ip', 'rule', 'del', 'priority', priority, 'protocol', '186')
    for link in links():
        if link['ifname'].startswith('axex'):
            result = sp.run(['ip', 'link', 'del', link['ifname']], capture_output=True, text=True, timeout=5)
            # 删除成功或接口已不存在都算成功；只有删完仍在才报错
            if result.returncode and link['ifname'] in {x['ifname'] for x in links()}:
                raise OSError(result.stderr.strip())


def normalized(entries, own, protected=()):
    """Validate pairings; reject overlaps with overlay and protected ranges."""
    own = str(ip.IPv4Address(own))
    out = []
    seen = set()
    for entry in entries:
        entry = dict(entry)
        entry['consumer'] = str(ip.IPv4Address(entry['consumer']))
        entry['gateway'] = str(ip.IPv4Address(entry['gateway']))
        if own not in (entry['consumer'], entry['gateway']) or entry['consumer'] == entry['gateway']:
            raise ValueError('invalid exit node recipient')
        if any(ip.IPv4Address(a) == ip.IPv4Address(p)
               for a in (entry['consumer'], entry['gateway']) for p in protected):
            raise ValueError('exit node intersects a protected address')
        key = (entry['consumer'], entry['gateway'])
        if key in seen:
            raise ValueError('duplicate exit node pairing')
        seen.add(key)
        entry['interface'] = 'axex' + hashlib.sha256(' '.join(key).encode()).hexdigest()[:10]
        entry['kind'] = 'exit'
        if entry.get('outer'):
            entry['outer'] = str(ip.IPv4Address(entry['outer']))
        out.append(entry)
    if len(out) > MAX_PAIRINGS:
        raise ValueError('too many exit node pairings')
    return out


def _default_routes():
    return [r for r in json.loads(run('ip', '-j', 'route', 'show', 'table', 'main'))
            if r.get('dst') == 'default']


def mesh_udp_ports(pid):
    """The pinned Mesh opens its wildcard UDP transport once, before joining peers."""
    proc = Path('/proc') / str(pid)
    sockets = set()
    for fd in (proc / 'fd').iterdir():
        try:
            sockets.add(os.readlink(fd))
        except FileNotFoundError:
            continue  # The process closed a transient fd during enumeration.
    ports = []
    for line in (proc / 'net/udp').read_text().splitlines()[1:]:
        fields = line.split()
        address, port = fields[1].split(':')
        if address == '00000000' and f'socket:[{fields[9]}]' in sockets:
            ports.append(int(port, 16))
    return sorted(set(ports))


def install(entries, own, mesh, protected=(), udp_ports=()):
    """Keep local TCP/UDP, mesh transport and forwarded replies on distinct paths."""
    if not entries:
        return
    if any(RULE_START <= row.get('priority', 0) < RULE_END for row in rules()):
        raise ValueError('exit policy rule range already in use')
    devices = {link['ifname']: link for link in links()}
    ordered = sorted(entries, key=lambda e: e['interface'])
    consumers = [e for e in ordered if own == e['consumer']]
    if any(own == e['gateway'] for e in ordered):
        uplink = _underlay_device()
        run('sysctl', '-qw', 'net.ipv4.ip_forward=1')
    for i, entry in enumerate(ordered):
        name = entry['interface']
        if name not in devices:
            raise OSError('exit helper interface unavailable')
        run('ip', 'link', 'set', name, 'mtu', max(576, devices[mesh]['mtu'] - 20), 'up')
        run('sysctl', '-qw', f'net.ipv4.conf.{name}.rp_filter=0')
        table = RULE_START + i
        if own == entry['gateway']:
            run('ip', 'route', 'replace', 'table', table, entry['consumer'] + '/32', 'dev', name)
            # Only replies arriving on the uplink need the post-DNAT route. Locally
            # generated IPIP to exactly the same consumer must still use the mesh.
            run('ip', 'rule', 'add', 'priority', RULE_START, 'iif', uplink, 'to', entry['consumer'] + '/32',
                'lookup', table, 'protocol', '186')
        elif entry == consumers[0]:
            # One default per consumer. Preserve a deterministic choice across renewals.
            run('ip', 'route', 'replace', 'table', table, 'default', 'dev', name, 'src', own)
            for proto in (6, 17):
                run('ip', 'rule', 'add', 'priority', RULE_START + 2, 'iif', 'lo', 'ipproto', proto,
                    'lookup', table, 'protocol', '186')
    if consumers:
        # Keep overlay peers, granted LAN prefixes, control and physical peer endpoints
        # reachable while the exit default is active.
        bypass = {str(ip.IPv4Address(addr)) + '/32' for addr in protected}
        for entry in consumers:
            bypass.add(entry['gateway'] + '/32')
            if entry.get('outer'):
                bypass.add(entry['outer'] + '/32')
        for route in json.loads(run('ip', '-j', 'route', 'show', 'table', 'main')):
            dev = route.get('dev', '')
            if (dev == mesh or dev.startswith('axsn')) and route.get('dst') not in (None, 'default'):
                bypass.add(str(ip.IPv4Network(route['dst'])))
        for dst in sorted(bypass):
            run('ip', 'rule', 'add', 'priority', RULE_START + 1, 'to', dst,
                'lookup', 'main', 'protocol', '186')
        for port in udp_ports:
            run('ip', 'rule', 'add', 'priority', RULE_START + 1, 'ipproto', 17, 'sport', port,
                'lookup', 'main', 'protocol', '186')
    run('sysctl', '-qw', 'net.ipv4.conf.all.rp_filter=0')


def _underlay_device():
    for row in _default_routes():
        if row.get('dev'):
            return row['dev']
    raise ValueError('exit node requires an underlay default route')


def filter_rules(entries, own, seconds):
    """Authorize inner TCP/UDP on the leased TUN before the terminal forward drop."""
    lines = []
    uplink = _underlay_device() if any(e['gateway'] == own for e in entries) and seconds else None
    for i, e in enumerate(entries if seconds else ()):
        name, consumer = e['interface'], e['consumer']
        clients = f'ex_client_{i}'
        lines.extend([f'add set inet axis_direct {clients} {{ type ipv4_addr; flags timeout; }}',
                      f'flush set inet axis_direct {clients}',
                      f'add element inet axis_direct {clients} {{ {consumer} timeout {seconds}s }}'])
        if own == consumer:
            original = f'output oifname "{name}"'
            reply = f'input iifname "{name}"'
        else:
            original = f'forward iifname "{name}" oifname "{uplink}"'
            reply = f'forward iifname "{uplink}" oifname "{name}"'
        lines.append(f'add rule inet axis_direct {original} ip saddr @{clients} meta l4proto {{ tcp, udp }} '
                     'ct direction original counter accept')
        lines.append(f'add rule inet axis_direct {reply} ip daddr @{clients} meta l4proto {{ tcp, udp }} '
                     'ct state established ct direction reply counter accept')
    for chain, direction in (('input','iifname'), ('output','oifname'), ('forward','iifname'), ('forward','oifname')):
        lines.append(f'add rule inet axis_direct {chain} {direction} "axex*" counter drop')
    return lines


def firewall(entries, own, mesh, seconds):
    """Install source NAT only for exit pairs served by this gateway."""
    gateways = [e for e in entries if e['gateway'] == own]
    if not gateways or seconds <= 0:
        return []
    uplink = _underlay_device()
    lines = ['add table inet axis_exit', 'flush table inet axis_exit',
             'add chain inet axis_exit postrouting { type nat hook postrouting priority srcnat; policy accept; }']
    for entry in gateways:
        lines.append(f'add rule inet axis_exit postrouting iifname "{entry["interface"]}" oifname "{uplink}" '
                     f'ip saddr {entry["consumer"]} counter masquerade')
    return lines


def teardown_rules():
    """Remove the NAT table; safe to call when it was never created."""
    sp.run(['nft', '-f', '-'], input='add table inet axis_exit\ndelete table inet axis_exit\n',
           text=True, check=True, timeout=5)


def schema(db):
    # 一台出口设备要能服务多台使用方，所以主键是配对而不是出口设备本身。
    db.execute('''CREATE TABLE IF NOT EXISTS sc_exit_nodes(
        device INTEGER NOT NULL, consumer INTEGER NOT NULL,
        approved INTEGER NOT NULL DEFAULT 0, requested INTEGER NOT NULL,
        PRIMARY KEY(device,consumer))''')


def request(db, gateway, consumer, owner=None):
    """A device offers itself as an exit node for one consumer device."""
    if gateway == consumer:
        raise ValueError('cannot exit through itself')
    owners = [r[0] for r in db.execute(
        'SELECT owner FROM sc_devices WHERE id IN (?,?) AND legacy_role IS NULL AND revoked=0 '
        'AND id NOT IN (SELECT device FROM sc_retired)', (gateway, consumer))]
    if len(owners) != 2 or owners[0] != owners[1] or (owner is not None and owners[0] != owner):
        raise PermissionError
    if db.execute('INSERT OR IGNORE INTO sc_exit_nodes(device,consumer,approved,requested) VALUES(?,?,0,?)',
                  (gateway, consumer, int(__import__('time').time()))).rowcount:
        db.execute('UPDATE sc_policy SET desired=desired+1')


def approve(db, gateway, consumer):
    changed = db.execute(
        'UPDATE sc_exit_nodes SET approved=1 WHERE device=? AND consumer=? AND approved=0 '
        'AND (SELECT COUNT(*) FROM sc_exit_nodes WHERE approved=1 AND ? IN (device,consumer)) < ? '
        'AND (SELECT COUNT(*) FROM sc_exit_nodes WHERE approved=1 AND ? IN (device,consumer)) < ?',
        (gateway, consumer, gateway, MAX_PAIRINGS, consumer, MAX_PAIRINGS)).rowcount
    if changed:
        db.execute('UPDATE sc_policy SET desired=desired+1')
    elif db.execute('SELECT 1 FROM sc_exit_nodes WHERE device=? AND consumer=? AND approved=0',
                    (gateway, consumer)).fetchone():
        raise PairingLimitError(f'每台设备最多可批准 {MAX_PAIRINGS} 组出口配对，请先撤销已有配对。')


def revoke(db, gateway, consumer=None, owner=None):
    """Remove a pairing. Without `owner` this is an operator action on any device.

    Callers acting on behalf of a user must pass `owner` so one account cannot
    delete another account's exit pairings.
    """
    args = [gateway] + ([consumer] if consumer is not None else [])
    query = 'DELETE FROM sc_exit_nodes WHERE device=?' + (' AND consumer=?' if consumer is not None else '')
    if owner is not None:
        query += ' AND device IN (SELECT id FROM sc_devices WHERE owner=?)'
        args.append(owner)
    changed = db.execute(query, tuple(args)).rowcount
    if changed:
        db.execute('UPDATE sc_policy SET desired=desired+1')
    elif owner is not None:
        raise PermissionError('exit pairing not found for this account')


def compile_entries(db, devices):
    """Live pairings for this lease, re-validated on every renewal.

    Capped at MAX_PAIRINGS: normalized() rejects more than that, and shipping an
    oversized set would make the whole lease apply fail on the client.
    """
    rows = db.execute('SELECT device,consumer FROM sc_exit_nodes WHERE approved=1 ORDER BY device,consumer').fetchall()
    out = []
    per_device = {}
    for gateway, consumer in rows:
        if gateway not in devices or consumer not in devices:
            continue
        a, b = devices[gateway], devices[consumer]
        if a['owner'] != b['owner'] or gateway == consumer:
            continue
        # 上限是「每台设备参与的配对数」，不是全系统总数：
        # 全局截断会让同一账户里互不相关的其它配对悄悄失效
        if per_device.get(gateway, 0) >= MAX_PAIRINGS or per_device.get(consumer, 0) >= MAX_PAIRINGS:
            continue
        per_device[gateway] = per_device.get(gateway, 0) + 1
        per_device[consumer] = per_device.get(consumer, 0) + 1
        entry = {'gateway': str(ip.IPv4Interface(a['address']).ip),
                 'consumer': str(ip.IPv4Interface(b['address']).ip)}
        # 出口的公网地址用于在消费端做回程例外路由；取设备自己观测到的地址
        observed = db.execute('SELECT ip FROM sc_tcp_candidates WHERE device=? AND expires>?',
                              (gateway, int(__import__('time').time()))).fetchone()
        if observed:
            entry['outer'] = str(ip.IPv4Address(observed[0]))
        out.append(entry)
    return out
