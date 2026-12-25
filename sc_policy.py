"""Tag and group based policy compiled into per-pair grants.

The data plane only understands (src addr, dst addr, proto, port). This module
expands a small declarative policy into exactly that shape, so a policy change
never needs engine changes.

Policy document (stored as JSON in sc_policy_doc):

    {
      "tags":  {"web": [1, 4], "db": [2]},        # tag name -> device ids
      "rules": [{"src": "tag:web", "dst": "tag:db", "ports": ["tcp:5432"]},
                {"src": "device:3", "dst": "tag:web", "ports": ["udp:53"]}]
    }

Selectors: `tag:<name>`, `device:<id>`, `*`. Ports: `<proto>:<port>` or
`<proto>:<from>-<to>`. A rule expands to one entry per (src device, dst device).
"""
import ipaddress
import json

SELECTOR_KINDS = ('tag', 'device', '*')
MAX_RULES = 512
MAX_PORTS = 64
MAX_EXPANSION = 4096


def schema(db):
    db.execute('''CREATE TABLE IF NOT EXISTS sc_policy_doc(
        owner TEXT PRIMARY KEY, document TEXT NOT NULL, version INTEGER NOT NULL DEFAULT 1)''')


def empty():
    return {'tags': {}, 'rules': []}


def _tag(name):
    if not isinstance(name, str) or not 1 <= len(name) <= 32:
        raise ValueError('invalid tag name')
    if not all(c.isalnum() or c in '-_.' for c in name):
        raise ValueError('invalid tag name')
    return name


def _ports(values):
    if not values or len(values) > MAX_PORTS:
        raise ValueError('ports required')
    parsed = []
    for value in values:
        if not isinstance(value, str) or ':' not in value:
            raise ValueError('port must be proto:port')
        proto, _, spec = value.partition(':')
        if proto not in ('tcp', 'udp'):
            raise ValueError('invalid proto')
        if '-' in spec:
            low, _, high = spec.partition('-')
            low, high = int(low), int(high)
            if not 1 <= low <= high <= 65535:
                raise ValueError('invalid port range')
            if high - low + 1 > 512:
                raise ValueError('port range too wide')
            parsed.extend((proto, port) for port in range(low, high + 1))
        else:
            port = int(spec)
            if not 1 <= port <= 65535:
                raise ValueError('invalid port')
            parsed.append((proto, port))
    return parsed


def _selector(value):
    if value == '*':
        return ('*', None)
    kind, _, name = str(value).partition(':')
    if kind == 'tag':
        return ('tag', _tag(name))
    if kind == 'device':
        return ('device', int(name))
    raise ValueError('invalid selector')


def validate(doc):
    """Normalise a policy document or raise ValueError."""
    if not isinstance(doc, dict):
        raise ValueError('policy must be an object')
    tags = doc.get('tags', {})
    rules = doc.get('rules', [])
    # 显式检查类型：`{"rules": {}}` 若被当成空策略静默接受，用户会以为规则已生效。
    if not isinstance(tags, dict) or not isinstance(rules, list):
        raise ValueError('invalid policy shape')
    if len(rules) > MAX_RULES:
        raise ValueError('too many rules')
    clean_tags = {}
    for name, members in tags.items():
        _tag(name)
        if not isinstance(members, list) or len(members) > 4096:
            raise ValueError('invalid tag members')
        ids = set()
        for member in members:
            if type(member) is not int or member <= 0:
                raise ValueError('invalid device id')
            ids.add(member)
        clean_tags[name] = sorted(ids)
    clean_rules = []
    for rule in rules:
        if not isinstance(rule, dict):
            raise ValueError('invalid rule')
        src = _selector(rule.get('src'))
        dst = _selector(rule.get('dst'))
        ports = _ports(rule.get('ports'))
        if src[0] == 'device' and dst[0] == 'device' and src[1] == dst[1]:
            raise ValueError('rule targets the same device')
        clean_rules.append({'src': str(rule['src']), 'dst': str(rule['dst']),
                            'ports': list(rule['ports'])})
    return {'tags': clean_tags, 'rules': clean_rules}


def load(db, owner):
    row = db.execute('SELECT document FROM sc_policy_doc WHERE owner=?', (owner,)).fetchone()
    return json.loads(row[0]) if row else empty()


def store(db, owner, doc):
    clean = validate(doc)
    # 保存时就按当前设备试算一次展开量：超限必须在保存阶段拒绝，
    # 而不是等后台为所有账户编译租约时才发现。
    live = {r[0] for r in db.execute(
        'SELECT id FROM sc_devices WHERE owner=? AND legacy_role IS NULL AND revoked=0 '
        'AND id NOT IN (SELECT device FROM sc_retired)', (owner,))}
    if clean.get('rules'):
        expand(clean, live)
    text = json.dumps(clean, sort_keys=True)
    row = db.execute('SELECT document FROM sc_policy_doc WHERE owner=?', (owner,)).fetchone()
    if row is None:
        db.execute('INSERT INTO sc_policy_doc(owner,document) VALUES(?,?)', (owner, text))
    elif row[0] != text:
        db.execute('UPDATE sc_policy_doc SET document=?, version=version+1 WHERE owner=?', (text, owner))
    else:
        return False
    db.execute('UPDATE sc_policy SET desired=desired+1')
    return True


def _resolve(selector, tags, owner_devices):
    kind, name = _selector(selector)
    if kind == 'tag':
        return [i for i in tags.get(name, []) if i in owner_devices]
    if kind == 'device':
        return [name] if name in owner_devices else []
    return sorted(owner_devices)


def expand(doc, scope, devices=None):
    """Return {(src,dst,proto,port)} for devices of a single owner.

    `scope` is either the owner's device ids, or (ids, owner) when `devices`
    is supplied. Mixing owners is rejected: a `*` rule must never span accounts.
    Expansion is capped so an oversized policy cannot silently stall a sync.
    """
    owner_devices = set(scope)
    if devices is not None:
        owners = {d['owner'] for d in devices if d['id'] in owner_devices}
        if len(owners) > 1:
            raise ValueError('policy must not span accounts')
    tags = doc.get('tags') or {}
    entries = set()
    for rule in doc.get('rules') or []:
        sources = _resolve(rule['src'], tags, owner_devices)
        targets = _resolve(rule['dst'], tags, owner_devices)
        ports = _ports(rule['ports'])
        for src in sources:
            for dst in targets:
                if src == dst:
                    continue
                for proto, port in ports:
                    entries.add((src, dst, proto, port))
                    if len(entries) > MAX_EXPANSION:
                        raise ValueError('policy expansion too large')
    return entries


def effective(db, devices):
    """Compiled grants for every owner: explicit grants plus policy expansion."""
    explicit = {(r[0], r[1], r[2], r[3]) for r in db.execute('SELECT src,dst,proto,port FROM sc_grants')}
    by_owner = {}
    for device in devices:
        by_owner.setdefault(device['owner'], set()).add(device['id'])
    compiled = set()
    for entry in explicit:
        src, dst = entry[0], entry[1]
        if src in by_owner.get(owner_of(src, by_owner), set()) and owner_of(src, by_owner) == owner_of(dst, by_owner):
            compiled.add(entry)
    for owner, ids in by_owner.items():
        doc = load(db, owner)
        if not doc.get('rules'):
            continue
        try:
            # 只在本账户内展开：`*` 绝不能跨账户
            compiled |= expand(doc, ids, devices)
        except ValueError:
            # 单个账户的策略超限不能拖垮其它账户的续租；该账户本轮按无策略处理，
            # 由修正后的保存恢复。
            continue
    return compiled


def owner_of(device_id, by_owner):
    for owner, ids in by_owner.items():
        if device_id in ids:
            return owner
    return None


def as_tuples(entries, devices):
    """Convert id tuples into (src address, dst address, proto, port) for the data plane."""
    out = []
    for src, dst, proto, port in sorted(entries):
        a, b = devices.get(src), devices.get(dst)
        if not a or not b or a['owner'] != b['owner']:
            continue
        out.append((str(ipaddress.IPv4Interface(a['address']).ip),
                    str(ipaddress.IPv4Interface(b['address']).ip), proto, port))
    return out
