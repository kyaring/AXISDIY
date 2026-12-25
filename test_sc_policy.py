"""Policy language: validation, expansion and its effect on the compiled grants."""
import tempfile
import unittest
from pathlib import Path

import sc_policy


def db_of():
    directory = tempfile.TemporaryDirectory()
    root = Path(directory.name)
    root.chmod(0o700)
    from sc_web import Accounts
    store = Accounts(str(root))
    store.signup('alice', 'a-long-enough-password')
    store.signup('bob', 'another-long-password')
    return directory, store


def add(store, owner, name, fingerprint):
    with store.transaction() as db:
        return store.register(db, owner, name, fingerprint)['id']


class ValidationTests(unittest.TestCase):
    def test_rejects_bad_shapes(self):
        for doc in ([], {'tags': []}, {'rules': {}}, {'tags': {'bad name': [1]}}, {'tags': {'ok': ['1']}}):
            with self.assertRaises(ValueError):
                sc_policy.validate(doc)

    def test_rejects_bad_ports(self):
        for ports in (['443'], ['tcp'], ['tcp:0'], ['tcp:70000'], ['icmp:1'], ['tcp:10-5'], ['tcp:1-99999']):
            with self.assertRaises(ValueError):
                sc_policy.validate({'rules': [{'src': 'tag:a', 'dst': 'tag:b', 'ports': ports}]})

    def test_rejects_unknown_selector(self):
        for sel in ('user:bob', 'tag:', 'device:abc', ''):
            with self.assertRaises(ValueError):
                sc_policy.validate({'rules': [{'src': sel, 'dst': '*', 'ports': ['tcp:1']}]})

    def test_rejects_self_targeting_device_rule(self):
        with self.assertRaises(ValueError):
            sc_policy.validate({'rules': [{'src': 'device:3', 'dst': 'device:3', 'ports': ['tcp:1']}]})

    def test_normalises_and_is_idempotent(self):
        doc = {'tags': {'web': [3, 1, 3]}, 'rules': [{'src': 'tag:web', 'dst': '*', 'ports': ['tcp:443']}]}
        clean = sc_policy.validate(doc)
        self.assertEqual(clean['tags']['web'], [1, 3])
        self.assertEqual(sc_policy.validate(clean), clean)


class ExpansionTests(unittest.TestCase):
    def test_tag_to_tag_expands_per_pair(self):
        doc = {'tags': {'web': [1, 2], 'db': [3]},
               'rules': [{'src': 'tag:web', 'dst': 'tag:db', 'ports': ['tcp:5432', 'udp:53']}]}
        entries = sc_policy.expand(doc, {1, 2, 3, 4})
        self.assertEqual(entries, {(1, 3, 'tcp', 5432), (1, 3, 'udp', 53),
                                   (2, 3, 'tcp', 5432), (2, 3, 'udp', 53)})

    def test_wildcard_excludes_self(self):
        doc = {'tags': {}, 'rules': [{'src': '*', 'dst': '*', 'ports': ['tcp:22']}]}
        entries = sc_policy.expand(doc, {1, 2})
        self.assertIn((1, 2, 'tcp', 22), entries)
        self.assertIn((2, 1, 'tcp', 22), entries)
        self.assertNotIn((1, 1, 'tcp', 22), entries)

    def test_expand_refuses_to_mix_owners(self):
        doc = {'tags': {}, 'rules': [{'src': '*', 'dst': '*', 'ports': ['tcp:22']}]}
        devices = [{'id': 1, 'owner': 'alice'}, {'id': 2, 'owner': 'alice'}, {'id': 9, 'owner': 'bob'}]
        with self.assertRaises(ValueError):
            sc_policy.expand(doc, {1, 2, 9}, devices)

    def test_port_range(self):
        doc = {'tags': {'a': [1]}, 'rules': [{'src': 'tag:a', 'dst': 'device:2', 'ports': ['tcp:80-82']}]}
        entries = sc_policy.expand(doc, {1, 2})
        self.assertEqual(entries, {(1, 2, 'tcp', 80), (1, 2, 'tcp', 81), (1, 2, 'tcp', 82)})

    def test_tag_member_outside_owner_is_ignored(self):
        doc = {'tags': {'a': [1, 99]}, 'rules': [{'src': 'tag:a', 'dst': 'device:2', 'ports': ['tcp:1']}]}
        self.assertEqual(sc_policy.expand(doc, {1, 2}), {(1, 2, 'tcp', 1)})

    def test_unknown_tag_yields_nothing(self):
        doc = {'tags': {}, 'rules': [{'src': 'tag:missing', 'dst': 'device:2', 'ports': ['tcp:1']}]}
        self.assertEqual(sc_policy.expand(doc, {1, 2}), set())

    def test_expansion_cap_refuses_to_explode(self):
        ids = set(range(1, 120))
        doc = {'tags': {f't{n}': sorted(ids) for n in range(40)},
               'rules': [{'src': f'tag:t{n}', 'dst': '*', 'ports': ['tcp:1', 'tcp:2', 'tcp:3']}
                         for n in range(40)]}
        with self.assertRaises(ValueError):
            sc_policy.expand(doc, ids)


class IsolationTests(unittest.TestCase):
    def test_one_owner_over_limit_does_not_break_others(self):
        directory, store = db_of()
        self.addCleanup(directory.cleanup)
        alice = [add(store, 'alice', f'a{i}', ('%02x' % i) * 32) for i in range(6)]
        bob = [add(store, 'bob', f'b{i}', ('%x' % (i + 10)) * 64) for i in range(3)]
        with store.transaction() as db:
            sc_policy.schema(db)
            # alice 的策略远超展开上限，bob 的正常
            ids = set(range(1, 120))
            huge = {'tags': {f't{n}': sorted(ids) for n in range(40)},
                    'rules': [{'src': f'tag:t{n}', 'dst': '*', 'ports': ['tcp:1', 'tcp:2', 'tcp:3']}
                              for n in range(40)]}
            db.execute('INSERT OR REPLACE INTO sc_policy_doc(owner,document) VALUES(?,?)',
                       ('alice', __import__('json').dumps(huge)))
            sc_policy.store(db, 'bob', {'tags': {'x': bob[:1]},
                                        'rules': [{'src': 'tag:x', 'dst': 'device:%d' % bob[1], 'ports': ['tcp:22']}]})
            devices = [dict(r) for r in db.execute('SELECT * FROM sc_devices')]
            compiled = sc_policy.effective(db, devices)
            # bob 的规则必须仍然生效，不受 alice 超限影响
            self.assertIn((bob[0], bob[1], 'tcp', 22), compiled)

    def test_saving_an_oversized_policy_is_rejected_up_front(self):
        directory, store = db_of()
        self.addCleanup(directory.cleanup)
        for i in range(120):
            add(store, 'alice', f'd{i}', ('%02x' % (i % 250)) * 32)
        with store.transaction() as db:
            sc_policy.schema(db)
            ids = list(range(1, 120))
            huge = {'tags': {f't{n}': ids for n in range(40)},
                    'rules': [{'src': f'tag:t{n}', 'dst': '*', 'ports': ['tcp:1', 'tcp:2', 'tcp:3']}
                              for n in range(40)]}
            with self.assertRaises(ValueError):
                sc_policy.store(db, 'alice', huge)


class StoredPolicyTests(unittest.TestCase):
    def test_store_bumps_policy_version_only_on_change(self):
        directory, store = db_of()
        self.addCleanup(directory.cleanup)
        with store.transaction() as db:
            sc_policy.schema(db)
            before = db.execute('SELECT desired FROM sc_policy').fetchone()[0]
            doc = {'tags': {'web': []}, 'rules': []}
            self.assertTrue(sc_policy.store(db, 'alice', doc))
            first = db.execute('SELECT desired FROM sc_policy').fetchone()[0]
            self.assertFalse(sc_policy.store(db, 'alice', doc), '重复保存不应再变更')
            self.assertEqual(db.execute('SELECT desired FROM sc_policy').fetchone()[0], first)
            self.assertEqual(first, before + 1)

    def test_effective_combines_explicit_grants_and_policy(self):
        directory, store = db_of()
        self.addCleanup(directory.cleanup)
        a = add(store, 'alice', 'a', 'a' * 64)
        b = add(store, 'alice', 'b', 'b' * 64)
        c = add(store, 'alice', 'c', 'c' * 64)
        bob = add(store, 'bob', 'z', 'd' * 64)
        with store.transaction() as db:
            sc_policy.schema(db)
            db.execute("INSERT INTO sc_grants VALUES(?,?,?,?)", (a, b, 'tcp', 22))
            sc_policy.store(db, 'alice', {'tags': {'srv': [c]},
                                          'rules': [{'src': 'device:%d' % a, 'dst': 'tag:srv', 'ports': ['tcp:443']}]})
            devices = {r['id']: dict(r) for r in db.execute('SELECT * FROM sc_devices')}
            compiled = sc_policy.effective(db, list(devices.values()))
            self.assertIn((a, b, 'tcp', 22), compiled)
            self.assertIn((a, c, 'tcp', 443), compiled)
            self.assertFalse(any(x == bob for entry in compiled for x in entry[:2]), 'bob 的设备不应出现在 alice 的策略里')

    def test_two_owners_do_not_leak(self):
        directory, store = db_of()
        self.addCleanup(directory.cleanup)
        a1 = add(store, 'alice', 'a1', '1' * 64)
        a2 = add(store, 'alice', 'a2', '2' * 64)
        b1 = add(store, 'bob', 'b1', '3' * 64)
        with store.transaction() as db:
            sc_policy.schema(db)
            sc_policy.store(db, 'alice', {'tags': {'all': []}, 'rules': [{'src': '*', 'dst': '*', 'ports': ['tcp:1']}]})
            devices = [dict(r) for r in db.execute('SELECT * FROM sc_devices')]
            compiled = sc_policy.effective(db, devices)
            pairs = {(s, d) for s, d, _, _ in compiled}
            self.assertEqual(pairs, {(a1, a2), (a2, a1)})
            self.assertNotIn((a1, b1), pairs)


if __name__ == '__main__':
    unittest.main()
