"""Subnet policy state. No routes are installed by this module."""
import ipaddress


def schema(db):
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
    if net.prefixlen == 0 or net.is_multicast or net.is_loopback or net.is_link_local or net.is_unspecified:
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
