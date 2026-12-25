"""Exit node: validation, route install and SNAT rule generation.

The routing/NAT tests run against a fake `run`/`links`/`rules` so they assert
exactly which commands would execute, without touching the host.
"""
import ipaddress
import json
import unittest

import sc_exit


class Fake:
    def __init__(self, default_gateway='192.168.1.1', default_dev='eth0', mtu=1420):
        self.calls = []
        self.default_gateway = default_gateway
        self.default_dev = default_dev
        self.mtu = mtu

    def run(self, *args):
        self.calls.append(tuple(str(a) for a in args))
        if args[:5] == ('ip', '-j', 'route', 'show', 'table'):
            rows = []
            if self.default_dev:
                rows.append({'dst': 'default', 'dev': self.default_dev})
            if self.default_gateway:
                rows.append({'dst': 'default', 'gateway': self.default_gateway})
            return json.dumps(rows)
        return ''

    def links(self):
        return [{'ifname': 'axis0', 'mtu': self.mtu}]

    def rules(self):
        return []


class Harness(unittest.TestCase):
    def setUp(self):
        self.fake = Fake()
        self._orig = (sc_exit.run, sc_exit.links, sc_exit.rules)
        sc_exit.run = self.fake.run
        sc_exit.links = self.fake.links
        sc_exit.rules = self.fake.rules

    def tearDown(self):
        sc_exit.run, sc_exit.links, sc_exit.rules = self._orig

    def commands(self, prefix):
        return [c for c in self.fake.calls if c[:len(prefix)] == prefix]


class ValidationTests(unittest.TestCase):
    def test_requires_self_in_pair(self):
        with self.assertRaises(ValueError):
            sc_exit.normalized([{'consumer': '10.78.0.2', 'gateway': '10.78.0.3'}], '10.78.0.1')

    def test_rejects_self_pairing(self):
        with self.assertRaises(ValueError):
            sc_exit.normalized([{'consumer': '10.78.0.2', 'gateway': '10.78.0.2'}], '10.78.0.2')

    def test_rejects_duplicates_and_excess(self):
        with self.assertRaises(ValueError):
            sc_exit.normalized([{'consumer': '10.78.0.2', 'gateway': '10.78.0.1'},
                                {'consumer': '10.78.0.2', 'gateway': '10.78.0.1'}], '10.78.0.1')
        many = [{'consumer': f'10.78.0.{i}', 'gateway': '10.78.0.1'} for i in range(2, 10)]
        with self.assertRaises(ValueError):
            sc_exit.normalized(many, '10.78.0.1')

    def test_rejects_protected_address(self):
        with self.assertRaises(ValueError):
            sc_exit.normalized([{'consumer': '10.78.0.2', 'gateway': '10.78.0.1'}], '10.78.0.1',
                               protected=['10.78.0.1'])

    def test_assigns_stable_interface_name(self):
        first = sc_exit.normalized([{'consumer': '10.78.0.2', 'gateway': '10.78.0.1'}], '10.78.0.1')[0]
        second = sc_exit.normalized([{'consumer': '10.78.0.2', 'gateway': '10.78.0.1'}], '10.78.0.1')[0]
        self.assertEqual(first['interface'], second['interface'])
        self.assertTrue(first['interface'].startswith('axex'))


class ConsumerRoutingTests(Harness):
    def entry(self):
        return sc_exit.normalized([{'consumer': '10.78.0.2', 'gateway': '10.78.0.1'}], '10.78.0.2')

    def test_rules_cover_all_sources_not_only_overlay(self):
        # 普通应用从不绑定 overlay 源地址，规则若限定 from <overlay>/32 就永不命中
        entry = self.entry()
        sc_exit.install([dict(entry[0], interface='axis0')], '10.78.0.2', 'axis0')
        rule_calls = [c for c in self.fake.calls if c[:2] == ('ip', 'rule')]
        protos = {c[c.index('ipproto') + 1] for c in rule_calls if 'ipproto' in c}
        self.assertEqual(protos, {'6', '17'})
        for call in rule_calls:
            if 'ipproto' in call:
                self.assertNotIn('from', call, '出口规则不能限定源地址')

    def test_encapsulation_destination_bypasses_the_exit_table(self):
        # 封装包必须走主表：出口 overlay 地址与公网地址都要有例外规则
        entry = self.entry()
        sc_exit.install([dict(entry[0], interface='axis0', outer='10.99.1.1')], '10.78.0.2', 'axis0')
        bypass = [c for c in self.fake.calls if c[:2] == ('ip', 'rule') and '10.78.0.1/32' in c]
        self.assertTrue(bypass, '缺少到出口 overlay 地址的例外规则')
        self.assertTrue(any('main' in c for c in bypass), '例外规则必须查主表')
        outer = [c for c in self.fake.calls if c[:2] == ('ip', 'rule') and '10.99.1.1/32' in c]
        self.assertTrue(outer, '缺少到出口公网地址的例外规则')

    def test_missing_tun_is_reported(self):
        # 接口不存在时必须明确报错，而不是装出一套半成品规则
        entry = self.entry()
        self.fake.links = lambda: []
        sc_exit.links = self.fake.links
        with self.assertRaises(OSError):
            sc_exit.install([dict(entry[0], interface='axis0')], '10.78.0.2', 'axis0')


class CleanupTests(unittest.TestCase):
    def test_sysctls_restored_on_nft_failure(self):
        from unittest.mock import patch
        from sc_direct import Client
        client = object.__new__(Client)
        client.host_network = False
        client.subnet_sysctls = {'net.ipv4.ip_forward': '0', 'net.ipv4.conf.all.rp_filter': '1'}
        with (patch('sc_subnet_runtime.cleanup'), patch('sc_exit.cleanup'),
              patch('sc_exit.teardown_rules', side_effect=OSError('nft failed')),
              patch('sc_direct.sp.run') as run):
            with self.assertRaisesRegex(OSError, 'nft failed'):
                client.clear_routes()
            run.assert_called_once_with(['sysctl', '-qw', 'net.ipv4.ip_forward=0', 'net.ipv4.conf.all.rp_filter=1'],
                                        check=True, timeout=5)


class FirewallTests(unittest.TestCase):
    def setUp(self):
        self._orig = (sc_exit._underlay_device,)
        sc_exit._underlay_device = lambda: 'eth0'

    def tearDown(self):
        sc_exit._underlay_device = self._orig[0]

    def test_masquerade_only_on_the_exit_node(self):
        entries = [{'consumer': '10.78.0.2', 'gateway': '10.78.0.1', 'interface': 'axex1'}]
        lines = sc_exit.firewall(entries, '10.78.0.1', 'axis0', 60)
        joined = '\n'.join(lines)
        self.assertIn('masquerade', joined)
        self.assertIn('ip saddr 10.78.0.2', joined)
        self.assertIn('oifname "eth0"', joined)
        filters = sc_exit.filter_rules(entries, '10.78.0.1', 60)
        self.assertTrue(any('forward' in line and 'drop' in line for line in filters))

    def test_consumer_installs_no_nat(self):
        entries = [{'consumer': '10.78.0.2', 'gateway': '10.78.0.1', 'interface': 'axex1'}]
        lines = sc_exit.firewall(entries, '10.78.0.2', 'axis0', 60)
        self.assertFalse(any('masquerade' in l for l in lines), '消费端不做 NAT')

    def test_expired_lease_emits_nothing(self):
        entries = [{'consumer': '10.78.0.2', 'gateway': '10.78.0.1', 'interface': 'axex1'}]
        self.assertEqual(sc_exit.firewall(entries, '10.78.0.1', 'axis0', 0), [])

    def test_nat_table_is_isolated_from_the_grant_table(self):
        entries = [{'consumer': '10.78.0.2', 'gateway': '10.78.0.1', 'interface': 'axex1'}]
        lines = sc_exit.firewall(entries, '10.78.0.1', 'axis0', 60)
        self.assertTrue(any('table inet axis_exit' in l for l in lines))
        self.assertFalse(any('table inet axis_direct' in l for l in lines), '不得破坏既有授权表')


class PairingTests(unittest.TestCase):
    def setUp(self):
        import tempfile
        from pathlib import Path as P
        self.dir = tempfile.TemporaryDirectory()
        root = P(self.dir.name); root.chmod(0o700)
        from sc_web import Accounts
        self.store = Accounts(str(root))
        self.store.signup('alice', 'a-long-enough-password')
        self.store.signup('bob', 'another-long-password')

    def tearDown(self):
        self.dir.cleanup()

    def dev(self, owner, name, fp):
        with self.store.transaction() as db:
            return self.store.register(db, owner, name, fp)['id']

    def test_request_approve_and_revoke_bump_policy(self):
        a = self.dev('alice', 'exit', 'a'*64)
        b = self.dev('alice', 'user', 'b'*64)
        with self.store.transaction() as db:
            sc_exit.schema(db)
            before = db.execute('SELECT desired FROM sc_policy').fetchone()[0]
            sc_exit.request(db, a, b)
            after_request = db.execute('SELECT desired FROM sc_policy').fetchone()[0]
            self.assertEqual(after_request, before + 1)
            sc_exit.approve(db, a, b)
            self.assertEqual(db.execute('SELECT desired FROM sc_policy').fetchone()[0], before + 2)
            self.assertEqual(db.execute('SELECT approved FROM sc_exit_nodes').fetchone()[0], 1)
            sc_exit.revoke(db, a, b)
            self.assertEqual(db.execute('SELECT COUNT(*) FROM sc_exit_nodes').fetchone()[0], 0)

    def test_cannot_exit_through_another_account(self):
        a = self.dev('alice', 'exit', 'c'*64)
        b = self.dev('bob', 'user', 'd'*64)
        with self.store.transaction() as db:
            sc_exit.schema(db)
            with self.assertRaises(PermissionError):
                sc_exit.request(db, a, b)

    def test_cannot_exit_through_itself(self):
        a = self.dev('alice', 'exit', 'e'*64)
        with self.store.transaction() as db:
            sc_exit.schema(db)
            with self.assertRaises(ValueError):
                sc_exit.request(db, a, a)

    def test_revoke_requires_ownership(self):
        a = self.dev('alice', 'exit', 'a'*64)
        b = self.dev('alice', 'user', 'b'*64)
        with self.store.transaction() as db:
            sc_exit.schema(db)
            sc_exit.request(db, a, b)
            sc_exit.approve(db, a, b)
            # bob 不能用 owner 参数删掉 alice 的配对
            with self.assertRaises(PermissionError):
                sc_exit.revoke(db, a, b, owner='bob')
            self.assertEqual(db.execute('SELECT COUNT(*) FROM sc_exit_nodes').fetchone()[0], 1,
                             '跨账户撤销必须无效')
            # 正常归属可以撤销
            sc_exit.revoke(db, a, b, owner='alice')
            self.assertEqual(db.execute('SELECT COUNT(*) FROM sc_exit_nodes').fetchone()[0], 0)

    def test_caller_cannot_request_a_pair_owned_by_another_account(self):
        a = self.dev('alice', 'exit', 'a'*64)
        b = self.dev('alice', 'user', 'b'*64)
        with self.store.transaction() as db, self.assertRaises(PermissionError):
            sc_exit.request(db, a, b, owner='bob')

    def test_pairing_limit_counts_both_roles_and_preserves_pending_request(self):
        devices = [self.dev('alice', f'node{i}', f'{i:02x}' * 32) for i in range(7)]
        common, *peers = devices
        with self.store.transaction() as db:
            for peer in peers[:4]:
                sc_exit.request(db, common, peer)
                sc_exit.approve(db, common, peer)
            sc_exit.request(db, peers[4], common)
            with self.assertRaises(sc_exit.PairingLimitError):
                sc_exit.approve(db, peers[4], common)
            sc_exit.request(db, peers[4], peers[5])
            sc_exit.approve(db, peers[4], peers[5])
            self.assertEqual(db.execute('SELECT SUM(approved) FROM sc_exit_nodes').fetchone()[0], 5)
            sc_exit.revoke(db, common, peers[0])
            sc_exit.approve(db, peers[4], common)
            self.assertEqual(db.execute('SELECT SUM(approved) FROM sc_exit_nodes').fetchone()[0], 5)

    def test_five_disjoint_pairs_all_reach_the_lease_compiler(self):
        ids = [self.dev('alice', f'node{i}', f'{i:02x}' * 32) for i in range(10)]
        pairs = list(zip(ids[::2], ids[1::2]))
        with self.store.transaction() as db:
            for gateway, consumer in pairs:
                sc_exit.request(db, gateway, consumer, owner='alice')
                sc_exit.approve(db, gateway, consumer)
            devices = {row['id']: dict(row) for row in db.execute('SELECT * FROM sc_devices')}
            entries = sc_exit.compile_entries(db, devices)
            addresses = {ident: str(ipaddress.IPv4Interface(d['address']).ip) for ident, d in devices.items()}
            self.assertCountEqual([(e['gateway'], e['consumer']) for e in entries],
                                  [(addresses[g], addresses[c]) for g, c in pairs])

    def test_compile_entries_caps_pairings(self):
        # 超过上限的配对不能下发给客户端：那会让整个租约应用失败
        gateway = self.dev('alice', 'exit', '9' * 64)
        consumers = [self.dev('alice', f'c{index}', ('%02x' % index) * 32) for index in range(10)]
        with self.store.transaction() as db:
            sc_exit.schema(db)
            for consumer in consumers:
                db.execute('INSERT OR IGNORE INTO sc_exit_nodes(device,consumer,approved,requested) VALUES(?,?,1,0)',
                           (gateway, consumer))
            devices = {r['id']: dict(r) for r in db.execute('SELECT * FROM sc_devices')}
            compiled = sc_exit.compile_entries(db, devices)
            self.assertLessEqual(len(compiled), sc_exit.MAX_PAIRINGS)

    def test_compile_drops_unapproved_and_cross_owner(self):
        a = self.dev('alice', 'exit', 'f'*64)
        b = self.dev('alice', 'user', '1'*64)
        c = self.dev('bob', 'other', '2'*64)
        with self.store.transaction() as db:
            sc_exit.schema(db)
            sc_exit.request(db, a, b)
            db.execute('INSERT INTO sc_exit_nodes(device,consumer,approved,requested) VALUES(?,?,1,0)', (a, c))
            devices = {r['id']: dict(r) for r in db.execute('SELECT * FROM sc_devices')}
            compiled = sc_exit.compile_entries(db, devices)
            self.assertEqual(len(compiled), 0, '未批准与跨账户都必须被丢弃')
            sc_exit.approve(db, a, b)
            compiled = sc_exit.compile_entries(db, devices)
            self.assertEqual(len(compiled), 1)
            self.assertTrue(compiled[0]['consumer'].startswith('10.78.'))


if __name__ == '__main__':
    unittest.main()
