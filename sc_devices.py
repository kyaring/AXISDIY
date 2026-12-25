"""Device state columns, console actions and their shared queries."""
import sqlite3
import time

ONLINE = 45  # seconds since the last authenticated sync


def migrate(db):
    known = {r[1] for r in db.execute('PRAGMA table_info(sc_devices)')}
    for name, kind in (('created_at', 'INTEGER'), ('last_seen', 'INTEGER'),
                       ('rx_bytes', 'INTEGER'), ('tx_bytes', 'INTEGER')):
        if name not in known:
            db.execute(f'ALTER TABLE sc_devices ADD COLUMN {name} {kind}')
    db.execute('UPDATE sc_devices SET created_at=? WHERE created_at IS NULL', (int(time.time()),))


def online(device, now=None):
    return bool(device.get('last_seen')) and (now or time.time()) - device['last_seen'] <= ONLINE


def seen(device, now=None):
    value = device.get('last_seen')
    if not value:
        return '从未连接'
    seconds = max(0, int((now or time.time()) - value))
    if seconds <= ONLINE:
        return '在线'
    if seconds < 3600:
        return f'{seconds // 60} 分钟前'
    if seconds < 86400:
        return f'{seconds // 3600} 小时前'
    return f'{seconds // 86400} 天前'


def usage(value):
    value = value or 0
    for unit in ('B', 'KB', 'MB', 'GB'):
        if value < 1024:
            return f'{value:.0f} {unit}' if unit == 'B' else f'{value:.1f} {unit}'
        value /= 1024
    return f'{value:.1f} TB'


def accumulate(old, reported):
    """Mesh counters restart at zero when the interface is recreated."""
    value = max(0, int(reported or 0))
    return old + value if value < old else value


def touch(db, device, rx=0, tx=0):
    """Every authenticated sync proves the device is alive.

    Counters arrive as cumulative totals, so keep the latest value: a replay
    of the same total must not inflate usage.
    """
    row = db.execute('SELECT rx_bytes,tx_bytes FROM sc_devices WHERE id=?', (device['id'],)).fetchone()
    old_rx, old_tx = (row[0] or 0, row[1] or 0) if row else (0, 0)
    db.execute('UPDATE sc_devices SET last_seen=?,rx_bytes=?,tx_bytes=? WHERE id=?',
               (int(time.time()), accumulate(old_rx, rx), accumulate(old_tx, tx), device['id']))


def grant_summary(db, ids):
    return [(src, dst, proto, port)
            for src, dst, proto, port in db.execute('SELECT src,dst,proto,port FROM sc_grants ORDER BY src,dst,proto,port')
            if src in ids or dst in ids]


def _last_seen(db, device_id):
    row = db.execute('SELECT last_seen FROM sc_devices WHERE id=?', (device_id,)).fetchone()
    return row[0] if row else None


def rename(db, owner, device_id, name):
    name = (name or '').strip()
    if not 1 <= len(name) <= 64 or any(ord(c) < 32 for c in name):
        raise ValueError('invalid device name')
    if db.execute('UPDATE sc_devices SET name=? WHERE id=? AND owner=?', (name, device_id, owner)).rowcount != 1:
        raise PermissionError
    db.execute('UPDATE sc_policy SET desired=desired+1')


def present(db, table):
    return db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (table,)).fetchone() is not None


def retire(db, device_id, owner=None):
    where = 'id=?' if owner is None else 'id=? AND owner=?'
    args = (device_id,) if owner is None else (device_id, owner)
    if db.execute('SELECT 1 FROM sc_devices WHERE ' + where, args).fetchone() is None:
        raise PermissionError
    if db.execute('INSERT OR IGNORE INTO sc_retired VALUES(?)', (device_id,)).rowcount:
        db.execute('DELETE FROM sc_grants WHERE src=? OR dst=?', (device_id, device_id))
        # 设备的衍生关系必须一起清掉，否则表里留下永远不生效的死数据，
        # 管理页还会继续展示它们。表不存在时说明对应模块未启用，跳过即可。
        # 列名逐一核对过：sc_exit_nodes 有 device/consumer，其余只有单列
        for table, column in (('sc_exit_nodes', 'device'), ('sc_exit_nodes', 'consumer'),
                              ('sc_subnet_consumers', 'consumer'),
                              ('sc_subnets', 'device'),
                              ('sc_tcp_candidates', 'device')):
            if not present(db, table):
                continue
            db.execute(f'DELETE FROM {table} WHERE {column}=?', (device_id,))
        db.execute('UPDATE sc_policy SET desired=desired+1')


# The bootstrap administrator cannot be demoted, disabled or reset by a peer
# administrator: losing it would lock every console out of account management.
PROTECTED = 'admin'


def others(db, actor, target):
    if target != actor and target == PROTECTED:
        raise PermissionError('the bootstrap administrator is managed only by itself')
    if not db.execute('SELECT 1 FROM sc_accounts WHERE owner=?', (target,)).fetchone():
        raise ValueError('unknown account')


def set_role(db, owner, role, actor=None):
    if role not in ('user', 'admin'):
        raise ValueError('invalid role')
    if actor is not None:
        others(db, actor, owner)
    if db.execute('UPDATE sc_accounts SET role=? WHERE owner=?', (role, owner)).rowcount != 1:
        raise ValueError('unknown account')


def set_disabled(db, owner, disabled, actor=None):
    if actor is not None:
        others(db, actor, owner)
    db.execute('UPDATE sc_accounts SET disabled=? WHERE owner=?', (1 if disabled else 0, owner))


def reset_password(db, owner, password_hash, salt, actor=None):
    if actor is not None:
        others(db, actor, owner)
    if db.execute('UPDATE sc_accounts SET salt=?, verifier=? WHERE owner=?', (salt, password_hash, owner)).rowcount != 1:
        raise ValueError('unknown account')


AUDIT_KEEP = 2000


def audit(db, actor, action, detail):
    """Administrator actions are kept in a bounded ring so the table cannot grow forever."""
    db.execute('CREATE TABLE IF NOT EXISTS sc_audit(id INTEGER PRIMARY KEY, at INTEGER NOT NULL, '
               'actor TEXT NOT NULL, action TEXT NOT NULL, detail TEXT NOT NULL)')
    db.execute('INSERT INTO sc_audit(at,actor,action,detail) VALUES(?,?,?,?)',
               (int(time.time()), actor, action, detail))
    db.execute('DELETE FROM sc_audit WHERE id <= (SELECT id FROM sc_audit ORDER BY id DESC LIMIT 1 OFFSET ?)',
               (AUDIT_KEEP,))
