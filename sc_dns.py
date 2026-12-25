"""Mesh DNS: give every device a stable name inside its own network.

Two halves:
- The server compiles `names` (hostname -> overlay address) per device and ships
  it in the signed config, so the table is authenticated by the same signature
  the data plane already trusts.
- The client answers A queries for those names on 127.0.0.53 and forwards
  everything else upstream, so users never edit /etc/hosts.

Names are per owner: `db` for alice and `db` for bob resolve to different
addresses, and a client only ever receives its own owner's table.
"""
import ipaddress
import re
import socket
import struct
import threading
import time

NAME_RE = re.compile(r'^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$')
SUFFIX = 'axis'
TYPE_A = 1
TYPE_CNAME = 5
CLASS_IN = 1


def hostname(name, taken):
    """Derive a DNS-safe label from a device name, disambiguating collisions.

    Device names are free text (Chinese, spaces, emoji), so the label is a
    reduced ASCII form; `taken` holds labels already assigned in this owner.
    """
    base = re.sub(r'[^a-z0-9]+', '-', str(name or '').lower()).strip('-')
    base = base[:63] or ''
    if not base or not NAME_RE.match(base):
        base = 'dev'
    if base not in taken:
        return base
    for index in range(2, 1000):
        candidate = f'{base[:58]}-{index}'
        if candidate not in taken:
            return candidate
    raise ValueError('cannot assign a unique hostname')


def compile_names(db, owner):
    """Return {fqdn: address} for one owner's live devices."""
    rows = db.execute(
        'SELECT id,name,address FROM sc_devices WHERE owner=? AND legacy_role IS NULL '
        'AND revoked=0 AND id NOT IN (SELECT device FROM sc_retired) ORDER BY id', (owner,)).fetchall()
    table = {}
    taken = set()
    for row in rows:
        label = hostname(row['name'], taken)
        taken.add(label)
        address = str(ipaddress.IPv4Interface(row['address']).ip)
        table[f'{label}.{SUFFIX}'] = address
    return table


def build_query(name, qid=0):
    """Minimal A query, used by tests and by the client's own lookups."""
    labels = name.rstrip('.').split('.')
    qname = b''.join(bytes([len(x)]) + x.encode() for x in labels) + b'\x00'
    return struct.pack('!HHHHHH', qid, 0x0100, 1, 0, 0, 0) + qname + struct.pack('!HH', TYPE_A, CLASS_IN)


def parse_question(packet):
    """Return (qid, name, qtype) or None when the packet is not a single question."""
    if len(packet) < 12:
        return None
    qid, _, qdcount = struct.unpack('!HHH', packet[:6])
    if qdcount != 1:
        return None
    offset = 12
    labels = []
    while offset < len(packet):
        length = packet[offset]
        offset += 1
        if length == 0:
            break
        if length > 63 or offset + length > len(packet):
            return None
        try:
            labels.append(packet[offset:offset + length].decode('ascii').lower())
        except UnicodeDecodeError:
            return None
        offset += length
    else:
        return None
    if offset + 4 > len(packet):
        return None
    qtype, _cls = struct.unpack('!HH', packet[offset:offset + 4])
    if not labels:
        return None
    return qid, '.'.join(labels), qtype, packet[12:offset + 4]


def empty_answer(packet):
    """NOERROR with no records: the name exists here but has nothing of this type.

    Returning NXDOMAIN instead would tell glibc the name does not exist at all,
    so `getaddrinfo(name)` stops after the AAAA query and never asks for A.
    """
    parsed = parse_question(packet)
    if parsed is None:
        return None
    qid, _name, _qtype, question = parsed
    return struct.pack('!HHHHHH', qid, 0x8180, 1, 0, 0, 0) + question


def answer(packet, table, ttl=30):
    """Answer an A query for a mesh name; return None to let the caller forward."""
    parsed = parse_question(packet)
    if parsed is None:
        return None
    qid, name, qtype, question = parsed
    address = table.get(name)
    if address is None:
        return None
    if qtype != TYPE_A:
        # 名字在 mesh 内存在，但本类型没有记录：空应答，绝不能让上游判成不存在
        return empty_answer(packet)
    rdata = ipaddress.IPv4Address(address).packed
    header = struct.pack('!HHHHHH', qid, 0x8180, 1, 1, 0, 0)
    # NAME(指针) TYPE CLASS TTL RDLENGTH —— 四个字段都必须写进去
    record = struct.pack('!HHHIH', 0xC00C, TYPE_A, CLASS_IN, ttl, len(rdata)) + rdata
    return header + question + record


def refusal(packet):
    """SERVFAIL-shaped reply for malformed input, so clients fail fast."""
    if len(packet) < 2:
        return None
    qid = struct.unpack('!H', packet[:2])[0]
    return struct.pack('!HHHHHH', qid, 0x8182, 0, 0, 0, 0)


class Resolver:
    """Local DNS server: authoritative for mesh names, forwarding everything else."""

    # 53 常被局域网 DNS（dnsmasq、systemd-resolved、dnsfake 等）占用，
    # 逐个退避，任何一个可用即可，绝不因为冲突而静默放弃整条功能。
    BIND_CANDIDATES = (('127.0.0.53', 53), ('127.0.0.53', 5353), ('127.0.0.1', 5353), ('127.0.0.1', 5399))

    def __init__(self, table, upstream=('1.1.1.1', '8.8.8.8'), port=None, ttl=30, upstream_port=53):
        self.table = dict(table)
        self.upstream = tuple(upstream)
        self.upstream_port = upstream_port
        self.port = port
        self.ttl = ttl
        self.stopped = threading.Event()
        self.sock = None
        self.address = None
        # 每个请求起线程，但必须封顶：否则一次 UDP 洪泛就能耗尽线程
        self.slots = threading.BoundedSemaphore(64)

    def bind(self):
        candidates = [('127.0.0.53', self.port)] if self.port else list(self.BIND_CANDIDATES)
        errors = []
        for address, port in candidates:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            try:
                sock.bind((address, port))
            except OSError as error:
                sock.close()
                errors.append(f'{address}:{port} {error.strerror}')
                continue
            sock.settimeout(0.5)
            self.sock = sock
            self.address = (address, port)
            return sock
        raise OSError('no DNS address available: ' + '; '.join(errors))

    def serve_forever(self):
        sock = self.sock or self.bind()
        while not self.stopped.is_set():
            try:
                packet, peer = sock.recvfrom(4096)
            except socket.timeout:
                continue
            except OSError:
                break
            if not self.slots.acquire(blocking=False):
                continue  # 过载时直接丢弃，DNS 客户端会自行重试
            threading.Thread(target=self._guarded, args=(sock, packet, peer), daemon=True).start()

    def _guarded(self, sock, packet, peer):
        try:
            self.handle(sock, packet, peer)
        finally:
            self.slots.release()

    def handle(self, sock, packet, peer):
        reply = answer(packet, self.table, self.ttl)
        if reply is not None:
            sock.sendto(reply, peer)
            return
        parsed = parse_question(packet)
        if parsed is not None and parsed[1] in self.table:
            # 已知 mesh 名但非 A 查询，已经由 answer() 处理；这里只兜底防泄漏
            sock.sendto(empty_answer(packet), peer)
            return
        upstream = self.forward(packet)
        sock.sendto(upstream if upstream else refusal(packet), peer)

    def forward(self, packet):
        if len(packet) < 2:
            return None
        sent = packet[:2]
        for server in self.upstream:
            try:
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
                    client.settimeout(2)
                    client.sendto(packet, (server, self.upstream_port))
                    while True:
                        reply = client.recvfrom(4096)[0]
                        # 事务 ID 必须匹配，避免本地伪造响应被当作上游答案
                        if reply[:2] == sent:
                            return reply
            except OSError:
                continue
        return None

    def stop(self):
        self.stopped.set()
        if self.sock:
            try:
                self.sock.close()
            except OSError:
                pass
