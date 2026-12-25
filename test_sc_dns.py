"""Mesh DNS: hostname derivation, wire format and live resolution."""
import socket
import struct
import tempfile
import threading
import time
import unittest
from pathlib import Path

import sc_dns


class HostnameTests(unittest.TestCase):
    def test_ascii_names_pass_through(self):
        self.assertEqual(sc_dns.hostname('laptop', set()), 'laptop')

    def test_non_ascii_names_get_a_stable_label(self):
        # 设备名可能是中文；DNS 标签只能 ASCII，所以降级成一个稳定标签
        self.assertEqual(sc_dns.hostname('书房', set()), 'dev')
        self.assertEqual(sc_dns.hostname('', set()), 'dev')

    def test_collisions_are_disambiguated(self):
        taken = set()
        first = sc_dns.hostname('db', taken); taken.add(first)
        second = sc_dns.hostname('db', taken); taken.add(second)
        third = sc_dns.hostname('DB', taken); taken.add(third)
        self.assertEqual(first, 'db')
        self.assertEqual(second, 'db-2')
        self.assertEqual(third, 'db-3')

    def test_sanitises_punctuation(self):
        self.assertEqual(sc_dns.hostname('My Laptop!!', set()), 'my-laptop')

    def test_long_names_are_truncated_safely(self):
        label = sc_dns.hostname('a' * 200, set())
        self.assertLessEqual(len(label), 63)
        self.assertTrue(sc_dns.NAME_RE.match(label))

    def test_leading_trailing_separators_dropped(self):
        self.assertEqual(sc_dns.hostname('--edge--', set()), 'edge')


class WireTests(unittest.TestCase):
    def test_answer_round_trip(self):
        table = {'laptop.axis': '10.78.0.1'}
        query = sc_dns.build_query('laptop.axis', 0x4242)
        reply = sc_dns.answer(query, table)
        self.assertIsNotNone(reply)
        qid, flags, qd, an = struct.unpack('!HHHH', reply[:8])
        self.assertEqual(qid, 0x4242)
        self.assertEqual(flags & 0x8000, 0x8000, '必须是应答位')
        self.assertEqual((qd, an), (1, 1))
        self.assertEqual(reply[-4:], bytes([10, 78, 0, 1]))
        # 逐字段校验资源记录：字段写漏会让 glibc 判成无数据（曾因漏写 CLASS 出错）
        offset = 12
        while reply[offset]:
            offset += reply[offset] + 1
        offset += 5
        name, rtype, rclass, ttl, rdlen = struct.unpack('!HHHIH', reply[offset:offset + 12])
        self.assertEqual(name, 0xC00C, '名字必须压缩指针指回 question')
        self.assertEqual(rtype, 1, 'TYPE 必须是 A')
        self.assertEqual(rclass, 1, 'CLASS 必须是 IN')
        self.assertEqual(rdlen, 4, 'RDLENGTH 必须是 4')
        self.assertEqual(len(reply), offset + 12 + rdlen, '报文长度必须与声明一致')

    def test_unknown_name_is_not_answered_locally(self):
        self.assertIsNone(sc_dns.answer(sc_dns.build_query('example.com'), {'a.axis': '10.78.0.1'}))

    def test_aaaa_for_a_mesh_name_gets_an_empty_answer(self):
        # 必须是 NOERROR 空应答：返回 NXDOMAIN 会让 getaddrinfo 放弃后续的 A 查询
        query = sc_dns.build_query('laptop.axis')
        patched = query[:-4] + struct.pack('!HH', 28, 1)
        reply = sc_dns.answer(patched, {'laptop.axis': '10.78.0.1'})
        self.assertIsNotNone(reply, '已知 mesh 名的 AAAA 必须由本地应答')
        rcode = struct.unpack('!H', reply[2:4])[0] & 0x000f
        self.assertEqual(rcode, 0, '必须是 NOERROR 而不是 NXDOMAIN')
        self.assertEqual(struct.unpack('!H', reply[6:8])[0], 0, '不应带任何记录')

    def test_malformed_packets_do_not_raise(self):
        for packet in (b'', b'\x00', b'\x12\x34' + b'\x00' * 10, b'\xff' * 40):
            self.assertIsNone(sc_dns.answer(packet, {}))
            sc_dns.parse_question(packet)
        self.assertIsNone(sc_dns.parse_question(b'\x00' * 12))

    def test_refusal_keeps_the_query_id(self):
        reply = sc_dns.refusal(sc_dns.build_query('x.axis', 0x0102))
        self.assertEqual(struct.unpack('!H', reply[:2])[0], 0x0102)
        self.assertEqual(struct.unpack('!H', reply[2:4])[0] & 0x000f, 2, 'RCODE 必须是 SERVFAIL')


class CompileTests(unittest.TestCase):
    def test_table_is_per_owner_and_skips_removed_devices(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        root = Path(directory.name); root.chmod(0o700)
        from sc_web import Accounts
        store = Accounts(str(root))
        store.signup('alice', 'a-long-enough-password')
        store.signup('bob', 'another-long-password')
        with store.transaction() as db:
            a1 = store.register(db, 'alice', 'laptop', 'a' * 64)
            a2 = store.register(db, 'alice', 'laptop', 'b' * 64)
            b1 = store.register(db, 'bob', 'server', 'c' * 64)
            import sc_devices
            sc_devices.retire(db, b1['id'], 'bob')
            alice = sc_dns.compile_names(db, 'alice')
            bob = sc_dns.compile_names(db, 'bob')
        self.assertEqual(set(alice), {'laptop.axis', 'laptop-2.axis'})
        self.assertNotIn('server.axis', bob, '已移除的设备不应出现在 DNS 表里')
        self.assertTrue(all(v.startswith('10.78.') for v in alice.values()))

    def test_two_owners_never_share_a_table(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        root = Path(directory.name); root.chmod(0o700)
        from sc_web import Accounts
        store = Accounts(str(root))
        store.signup('alice', 'a-long-enough-password')
        store.signup('bob', 'another-long-password')
        with store.transaction() as db:
            store.register(db, 'alice', 'db', 'd' * 64)
            store.register(db, 'bob', 'db', 'e' * 64)
            alice = sc_dns.compile_names(db, 'alice')
            bob = sc_dns.compile_names(db, 'bob')
        self.assertEqual(set(alice), {'db.axis'})
        self.assertNotEqual(alice['db.axis'], bob['db.axis'], '同名不同账户必须解析到各自地址')


class BindTests(unittest.TestCase):
    def test_falls_back_when_the_preferred_port_is_taken(self):
        # 局域网 DNS 常绑定 *:53，此时 127.0.0.53:53 不可用，必须退避而不是失败
        squatter = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        squatter.bind(('0.0.0.0', 0))
        squatter.settimeout(0.5)
        self.addCleanup(squatter.close)
        taken = squatter.getsockname()[1]
        class Stub(sc_dns.Resolver):
            BIND_CANDIDATES = (('127.0.0.53', taken), ('127.0.0.53', 0))
        resolver = Stub({'a.axis': '10.78.0.1'})
        sock = resolver.bind()
        self.addCleanup(resolver.stop)
        self.assertNotEqual(sock.getsockname()[1], taken, '必须避开被占用的端口')
        self.assertIsNotNone(resolver.address)

    def test_reports_every_failure_when_nothing_binds(self):
        squatter = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        squatter.bind(('0.0.0.0', 0))
        self.addCleanup(squatter.close)
        taken = squatter.getsockname()[1]
        class Stub(sc_dns.Resolver):
            BIND_CANDIDATES = (('127.0.0.53', taken),)
        resolver = Stub({'a.axis': '10.78.0.1'})
        with self.assertRaises(OSError) as caught:
            resolver.bind()
        self.assertIn(str(taken), str(caught.exception))

    def test_explicit_port_is_honoured(self):
        # 用明确空闲的高位端口，避免受机器上其他 DNS 客户端干扰
        probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        probe.bind(('127.0.0.53', 0))
        free = probe.getsockname()[1]
        probe.close()
        resolver = sc_dns.Resolver({'a.axis': '10.78.0.1'}, port=free)
        sock = resolver.bind()
        self.addCleanup(resolver.stop)
        self.assertEqual(resolver.address, ('127.0.0.53', free))


class LiveResolverTests(unittest.TestCase):
    def test_resolves_mesh_names_and_forwards_the_rest(self):
        table = {'laptop.axis': '10.78.0.7'}
        # 本机有本地 DNS 监听 53，用「幽灵上游」构造真正无应答的场景
        probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        probe.bind(('127.0.0.1', 0))
        dead_port = probe.getsockname()[1]
        probe.close()
        resolver = sc_dns.Resolver(table, upstream=('127.0.0.1',), port=0)
        resolver.upstream_port = dead_port
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.bind(('127.0.0.53', 0))
        sock.settimeout(3)
        resolver.sock = sock
        threading.Thread(target=resolver.serve_forever, daemon=True).start()
        self.addCleanup(resolver.stop)
        client = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        client.settimeout(3)
        try:
            client.sendto(sc_dns.build_query('laptop.axis', 7), sock.getsockname())
            data, _ = client.recvfrom(4096)
            self.assertEqual(data[-4:], bytes([10, 78, 0, 7]))
            # 非 mesh 名称转发失败时返回 SERVFAIL，而不是挂起
            client.sendto(sc_dns.build_query('example.com', 8), sock.getsockname())
            data, _ = client.recvfrom(4096)
            self.assertEqual(struct.unpack('!H', data[2:4])[0] & 0x000f, 2)
        finally:
            client.close()


if __name__ == '__main__':
    unittest.main()
