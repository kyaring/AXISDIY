import json
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from control import Control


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
        with sqlite3.connect(self.root/'control.sqlite') as db:
            rows = str(db.execute('SELECT * FROM audit').fetchall())
        for sensitive in ('secret','pin-b','localhost','10.1.0.'):
            self.assertNotIn(sensitive, rows)


if __name__ == '__main__':
    unittest.main()
