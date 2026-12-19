"""Subnet policy state. No routes are installed by this module."""
import ipaddress


def schema(db):
    db.execute('CREATE TABLE IF NOT EXISTS sc_subnet_protected(prefix TEXT PRIMARY KEY)')
    db.execute("""CREATE TABLE IF NOT EXISTS sc_subnets(
        device INTEGER NOT NULL, prefix TEXT NOT NULL UNIQUE,
        approved INTEGER NOT NULL DEFAULT 0,
        PRIMARY KEY(device,prefix))""")
    db.execute("""CREATE TABLE IF NOT EXISTS sc_subnet_consumers(
        consumer INTEGER NOT NULL, prefix TEXT NOT NULL,
        proto TEXT NOT NULL, port INTEGER NOT NULL,
        PRIMARY KEY(consumer,prefix,proto,port))""")


def device(db, ident):
    row = db.execute("""SELECT owner,address FROM sc_devices WHERE id=?
        AND revoked=0 AND legacy_role IS NULL
        AND id NOT IN (SELECT device FROM sc_retired)""", (ident,)).fetchone()
    if row is None:
        raise PermissionError("inactive device")
    return row


def prefix(value):
    net = ipaddress.IPv4Network(value, strict=True)
    if not any(net.subnet_of(ipaddress.IPv4Network(n)) for n in ('10.0.0.0/8','172.16.0.0/12','192.168.0.0/16')):
        raise ValueError("invalid subnet")
    return net


def declare(db, authenticated_device, value, protected=()):
    """Caller supplies the authenticated device, never a request-body identity.

    protected must include control endpoint and underlay networks.
    The caller owns the database transaction.
    """
    device(db, authenticated_device)
    net = prefix(value)
    protected = [ipaddress.IPv4Network(n, strict=False) for n in protected]
    protected += [ipaddress.IPv4Network(r[0]) for r in db.execute('SELECT prefix FROM sc_subnet_protected')]
    protected.extend(ipaddress.IPv4Network(r[0], strict=False)
                     for r in db.execute("SELECT address FROM sc_devices"))
    if any(net.overlaps(n) for n in protected):
        raise ValueError("subnet overlaps protected route")
    for ident, other in db.execute("SELECT device,prefix FROM sc_subnets"):
        if str(net) == other and ident == authenticated_device:
            return
        if net.overlaps(ipaddress.IPv4Network(other)):
            raise ValueError("subnet overlaps existing declaration")
    db.execute("INSERT INTO sc_subnets(device,prefix) VALUES(?,?)",
               (authenticated_device, str(net)))


def approve(db, value, *, administrator):
    if administrator is not True:
        raise PermissionError("administrator required")
    net = str(prefix(value))
    row = db.execute("SELECT device FROM sc_subnets WHERE prefix=?", (net,)).fetchone()
    if row is None:
        raise ValueError("unknown declaration")
    device(db, row[0])
    if any(prefix(net).overlaps(ipaddress.IPv4Network(r[0])) for r in db.execute('SELECT prefix FROM sc_subnet_protected')):
        raise ValueError('subnet overlaps control address')
    if db.execute("UPDATE sc_subnets SET approved=1 WHERE prefix=? AND approved=0", (net,)).rowcount:
        db.execute("UPDATE sc_policy SET desired=desired+1")


def revoke(db, value, *, administrator):
    if administrator is not True:
        raise PermissionError("administrator required")
    net = str(prefix(value))
    changed = db.execute("UPDATE sc_subnets SET approved=0 WHERE prefix=? AND approved=1", (net,)).rowcount
    changed += db.execute("DELETE FROM sc_subnet_consumers WHERE prefix=?", (net,)).rowcount
    if changed:
        db.execute("UPDATE sc_policy SET desired=desired+1")


def grant(db, consumer, value, proto, port, *, owner):
    net = str(prefix(value))
    if proto not in ("tcp", "udp") or type(port) is not int or not 1 <= port <= 65535:
        raise ValueError("invalid service")
    row = db.execute("SELECT device FROM sc_subnets WHERE prefix=? AND approved=1", (net,)).fetchone()
    if row is None:
        raise PermissionError("subnet not approved")
    if consumer == row[0] or device(db, consumer)[0] != owner or device(db, row[0])[0] != owner:
        raise PermissionError("same owner required")
    if db.execute("INSERT OR IGNORE INTO sc_subnet_consumers VALUES(?,?,?,?)",
                  (consumer, net, proto, port)).rowcount:
        db.execute("UPDATE sc_policy SET desired=desired+1")


def compile_entries(db, devices):
    """Recheck live identity and ownership on every lease renewal."""
    result = []
    for row in db.execute("""SELECT s.device,c.consumer,s.prefix,c.proto,c.port
            FROM sc_subnets s JOIN sc_subnet_consumers c ON c.prefix=s.prefix
            WHERE s.approved=1"""):
        gateway, consumer, net, proto, port = row
        if gateway not in devices or consumer not in devices:
            continue
        a, b = devices[gateway], devices[consumer]
        if a['owner'] != b['owner']:
            continue
        if any(prefix(net).overlaps(ipaddress.IPv4Network(r[0])) for r in db.execute('SELECT prefix FROM sc_subnet_protected')):
            continue
        result.append(dict(gateway=str(ipaddress.IPv4Interface(a['address']).ip),
                           consumer=str(ipaddress.IPv4Interface(b['address']).ip),
                           prefix=net,proto=proto,port=port))
    return result


def ungrant(db, consumer, value, proto, port, *, owner):
    if device(db, consumer)[0] != owner:
        raise PermissionError('owner required')
    if db.execute('DELETE FROM sc_subnet_consumers WHERE consumer=? AND prefix=? AND proto=? AND port=?',
                  (consumer,str(prefix(value)),proto,port)).rowcount:
        db.execute('UPDATE sc_policy SET desired=desired+1')
