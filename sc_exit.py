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
import subprocess as sp

MAX_PAIRINGS = 4
RULE_START = 17960
RULE_END = 18020


def run(*args):
    return sp.check_output(list(map(str, args)), text=True, timeout=5)


def links():
    return json.loads(run('ip', '-j', 'link'))


def rules():
    return json.loads(run('ip', '-j', '-N', 'rule'))


def cleanup():
    for row in rules():
        if RULE_START <= row.get('priority', 0) < RULE_END and str(row.get('protocol')) == '186':
            run('ip', 'rule', 'del', 'priority', row['priority'])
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


def install(entries, own, mesh):
    """Apply routes and policy rules. Only the consumer gets a default route."""
    if any(RULE_START <= row.get('priority', 0) < RULE_END for row in rules()):
        raise ValueError('exit policy rule range already in use')
    names = {x['ifname'] for x in links()}
    mesh_mtu = next((x['mtu'] for x in links() if x['ifname'] == mesh), 1280)
    for idx, entry in enumerate(sorted(entries, key=lambda e: e['interface'])):
        name = entry['interface']
        if name not in names:
            raise OSError('exit helper interface unavailable')
        remote = entry['gateway'] if own == entry['consumer'] else entry['consumer']
        run('ip', 'link', 'set', name, 'mtu', max(576, mesh_mtu - 20), 'up')
        run('sysctl', '-qw', f'net.ipv4.conf.{name}.rp_filter=0')
        table = RULE_START + idx
        if own == entry['consumer']:
            # 策略路由必须覆盖所有源地址：普通应用从不绑定 overlay 源地址，
            # 用 `from <overlay>/32` 匹配会让流量继续走物理上行接口。
            run('ip', 'route', 'replace', 'table', table, 'default', 'dev', name)
            # 封装包必须走主表，否则会被自己的默认路由吸回 TUN 形成回环。
            # 目标有两个：出口的 overlay 地址（IPIP 封装目的地）和出口的公网地址。
            protect = [x for x in (entry.get('gateway'), entry.get('outer')) if x]
            for offset, protected in enumerate(dict.fromkeys(protect)):
                run('ip', 'rule', 'add', 'priority', table - 1 - offset, 'to', protected + '/32',
                    'lookup', 'main', 'protocol', '186')
            for offset, proto in enumerate((6, 17)):
                run('ip', 'rule', 'add', 'priority', table + offset, 'ipproto', proto,
                    'lookup', table, 'protocol', '186')
        else:
            run('ip', 'route', 'replace', 'table', table, entry['consumer'] + '/32', 'dev', name)
            run('ip', 'rule', 'add', 'priority', table, 'from', '0.0.0.0/0', 'to', entry['consumer'] + '/32',
                'lookup', table, 'protocol', '186')
            run('sysctl', '-qw', 'net.ipv4.ip_forward=1')
            run('sysctl', '-qw', 'net.ipv4.conf.all.rp_filter=0')
    if entries:
        run('sysctl', '-qw', 'net.ipv4.conf.all.rp_filter=0')


def _underlay_device():
    for row in _default_routes():
        if row.get('dev'):
            return row['dev']
    raise ValueError('exit node requires an underlay default route')


def _underlay_gateway():
    for row in _default_routes():
        if row.get('gateway'):
            return row['gateway']
    raise ValueError('exit node requires an underlay default gateway')


def firewall(entries, own, mesh, seconds):
    """NAT plus accept rules, all inside axis_direct so the terminal drop still applies."""
    lines = []
    if not entries or seconds <= 0:
        return lines
    lines += ['add table inet axis_exit', 'flush table inet axis_exit']
    for chain in ('forward', 'postrouting'):
        hooks = 'type nat hook postrouting priority srcnat; policy accept;' if chain == 'postrouting' else \
                'type filter hook forward priority -5; policy accept;'
        lines.append(f'add chain inet axis_exit {chain} {{ {hooks} }}')
    underlay = _underlay_device()
    for entry in entries:
        consumer, gateway, name = entry['consumer'], entry['gateway'], entry['interface']
        if own == gateway:
            lines.append(f'add rule inet axis_exit forward iifname "{name}" oifname "{underlay}" counter accept')
            lines.append(f'add rule inet axis_exit forward iifname "{underlay}" oifname "{name}" '
                         f'ct state established,related counter accept')
            lines.append(f'add rule inet axis_exit postrouting iifname "{name}" oifname "{underlay}" '
                         f'ip saddr {consumer} counter masquerade')
            lines.append(f'add rule inet axis_exit forward iifname "{name}" counter drop')
    return lines


def teardown_rules():
    """Remove the NAT table; safe to call when it was never created."""
    result = sp.run(['nft', 'delete', 'table', 'inet', 'axis_exit'],
                    capture_output=True, text=True, timeout=5)
    if result.returncode and 'No such file' not in result.stderr:
        raise OSError(result.stderr.strip())


def schema(db):
    # 一台出口设备要能服务多台使用方，所以主键是配对而不是出口设备本身。
    db.execute('''CREATE TABLE IF NOT EXISTS sc_exit_nodes(
        device INTEGER NOT NULL, consumer INTEGER NOT NULL,
        approved INTEGER NOT NULL DEFAULT 0, requested INTEGER NOT NULL,
        PRIMARY KEY(device,consumer))''')


def request(db, gateway, consumer):
    """A device offers itself as an exit node for one consumer device."""
    if gateway == consumer:
        raise ValueError('cannot exit through itself')
    owners = [r[0] for r in db.execute(
        'SELECT owner FROM sc_devices WHERE id IN (?,?) AND legacy_role IS NULL AND revoked=0 '
        'AND id NOT IN (SELECT device FROM sc_retired)', (gateway, consumer))]
    if len(owners) != 2 or owners[0] != owners[1]:
        raise PermissionError
    if db.execute('INSERT OR IGNORE INTO sc_exit_nodes(device,consumer,approved,requested) VALUES(?,?,0,?)',
                  (gateway, consumer, int(__import__('time').time()))).rowcount:
        db.execute('UPDATE sc_policy SET desired=desired+1')


def approve(db, gateway, consumer):
    if db.execute('UPDATE sc_exit_nodes SET approved=1 WHERE device=? AND consumer=? AND approved=0',
                  (gateway, consumer)).rowcount:
        db.execute('UPDATE sc_policy SET desired=desired+1')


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
