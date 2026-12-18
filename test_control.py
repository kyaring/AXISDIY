from contextlib import closing
import hashlib
import json
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from concurrent.futures import ThreadPoolExecutor
from threading import Barrier

import solo_enroll
from control import Control, Registry


class ControlTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        pins = {n: {'fingerprint': 'pin-' + n} for n in 'abc'}
        (self.root / 'inventory.json').write_text(json.dumps({
            'nodes': pins, 'reserved_routes': ['10.9.0.0/16']}))
        self.control = Control(self.root)
        self.adapter = Mock()
        self.adapter.apply.return_value = None
        patcher = patch.dict(sys.modules, node_adapter=self.adapter)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.a = self.spec('a', 1, [])
        self.b = self.spec('b', 2, ['a'])
        self.control.enroll(self.a, 'operator-secret')

    def spec(self, name, number, peers):
        return dict(name=name,address=f'10.1.0.{number}', endpoint='localhost:29513',
                    fingerprint='pin-'+name,peers=peers)

    def test_lifecycle(self):
        before = self.control.state()
        plan = self.control.preview(self.b)
        self.assertEqual(self.control.state(),before)
        self.assertEqual(plan['a']['peers'][0]['name'],'b')
        self.assertEqual(plan['b']['peers'][0]['name'],'a')
        self.control.enroll(self.b,'admin')
        self.adapter.apply.reset_mock()
        self.assertEqual(self.control.enroll(self.b,'admin')['version'],2)
        self.adapter.apply.assert_not_called()
        s = self.control.revoke('b','admin')
        self.assertFalse(s['desired']['b']['enabled'])
        self.assertEqual(s['confirmed']['a']['peers'],[])
        self.assertEqual(Control(self.root).state(),s)

    def test_conflicts(self):
        for update in [dict(fingerprint='bad'),dict(address=self.a['address']),
                       dict(address='10.9.1.2'),dict(address='10.1.1.1/24'),dict(peers=['x'])]:
            with self.subTest(update=update), self.assertRaises(ValueError):
                self.control.preview(dict(self.b,**update))

    def test_offline_retry_and_rollback(self):
        self.adapter.apply.side_effect = [None, ConnectionError('secret')]
        s = self.control.enroll(self.b,'admin')
        self.assertEqual(s['status'], {'a':'confirmed','b':'offline'})
        self.adapter.apply.side_effect = [RuntimeError('secret'),None]
        s = self.control.retry('b','admin')
        self.assertEqual(s['status']['b'],'rolled_back')
        self.assertFalse(self.adapter.apply.call_args.args[-1]['enabled'])
        self.adapter.apply.side_effect = None
        self.adapter.apply.reset_mock()
        s = self.control.retry('b','admin')
        self.assertEqual(s['status']['b'],'confirmed')
        self.adapter.apply.assert_called_once()
        with closing(sqlite3.connect(self.root/'control.sqlite')) as db:
            rows = str(db.execute('SELECT * FROM audit').fetchall())
        for sensitive in ('secret','pin-b','localhost','10.1.0.'):
            self.assertNotIn(sensitive, rows)


class RegistryTest(unittest.TestCase):
    def test_legacy_binding(self):
        with tempfile.TemporaryDirectory() as root, patch.multiple(
                solo_enroll, root=Path(root), registry=Registry(root), create=True):
            store = solo_enroll.registry
            store.create_user('one')
            store.create_user('two')
            with patch.object(solo_enroll, 'identity'):
                solo_enroll.init()
            with store.transaction() as db:
                for role in ('home', 'mobile'):
                    db.execute('INSERT INTO nodes VALUES(?,?,?,?)',
                               (role, solo_enroll.digest(role), role.encode(), b'pair'))
            with patch.object(solo_enroll, 'axis', side_effect=lambda _, path:
                              hashlib.sha256(Path(path).read_bytes()).hexdigest().encode()):
                for role, owner in [('home', 'one'), ('mobile', 'two')]:
                    with self.assertRaises(ValueError):
                        solo_enroll.desired()
                    solo_enroll.bind_owner(role, owner, hashlib.sha256(role.encode()).hexdigest())
                for auth in (None, 'home', 'mobile'):
                    with self.assertRaises(ValueError):
                        solo_enroll.desired(auth)
                with self.assertRaises(PermissionError):
                    solo_enroll.bind_owner('mobile', 'one', hashlib.sha256(b'mobile').hexdigest())

    def test_concurrent_leases(self):
        with tempfile.TemporaryDirectory() as root:
            store = Registry(root)
            for owner in ('one', 'two'):
                store.create_user(owner, '10.78.0.0/29')
            gate = Barrier(8)

            def enroll(index):
                owner = ('one', 'two')[index % 2]
                fingerprint = hashlib.sha256(str(index).encode()).hexdigest()
                gate.wait()
                with Registry(root).transaction() as db:
                    return Registry.register(db, owner, 'laptop', fingerprint)

            with ThreadPoolExecutor(8) as pool:
                devices = list(pool.map(enroll, [0, 1, 2, 3] * 2))
            self.assertEqual(devices[:4], devices[4:])
            self.assertEqual(len({d['address'] for d in devices}), 4)
            store = Registry(root)
            with store.transaction() as db:
                a = devices[0]
                self.assertEqual(store.register(db, 'one', 'laptop', a['fingerprint']), a)
                for method in (store.device, store.revoke_device):
                    with self.assertRaises(PermissionError):
                        method(db, 'two', a['id'])
                with self.assertRaises(PermissionError):
                    store.register(db, 'two', 'laptop', a['fingerprint'])
                store.revoke_device(db, 'one', a['id'])
                with self.assertRaises(PermissionError):
                    store.register(db, 'one', 'laptop', a['fingerprint'])
            store.create_user('tiny', '10.79.0.1/32')
            with store.transaction() as db:
                store.register(db, 'tiny', 'first', 'a' * 64)
            with self.assertRaisesRegex(ValueError, 'exhausted'), store.transaction() as db:
                store.register(db, 'tiny', 'second', 'b' * 64)
            with store.transaction() as db:
                self.assertEqual(len(store.devices(db, 'tiny')), 1)
                self.assertEqual(len(store.devices(db, 'one')), 2)


if __name__ == '__main__':
    unittest.main()
