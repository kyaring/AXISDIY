"""Console device state, user actions and admin controls."""
import os
import tempfile
import time
import unittest
from pathlib import Path

import sc_devices
from sc_web import Accounts, capacity, set_capacity


def store():
    directory = tempfile.TemporaryDirectory()
    root = Path(directory.name)
    root.chmod(0o700)
    database = root/'control.db'
    account = Accounts(str(root))
    account.signup('alice','a-long-enough-password')
    account.signup('bob','another-long-password')
    return directory, account


def add(account, owner, name, fingerprint):
    with account.transaction() as db:
        return account.register(db, owner, name, fingerprint)['id']


class DeviceStateTests(unittest.TestCase):
    def test_status_is_driven_by_authenticated_sync(self):
        directory, account = store()
        self.addCleanup(directory.cleanup)
        device = add(account, 'alice', 'laptop', 'a'*64)
        with account.transaction() as db:
            row = dict(db.execute('SELECT * FROM sc_devices WHERE id=?', (device,)).fetchone())
            self.assertFalse(sc_devices.online(row))
            self.assertEqual(sc_devices.seen(row), '从未连接')
            sc_devices.touch(db, row, 1200, 800)
            row = dict(db.execute('SELECT * FROM sc_devices WHERE id=?', (device,)).fetchone())
            self.assertTrue(sc_devices.online(row))
            self.assertEqual((row['rx_bytes'], row['tx_bytes']), (1200, 800))
            sc_devices.touch(db, row, 1200, 800)
            row = dict(db.execute('SELECT * FROM sc_devices WHERE id=?', (device,)).fetchone())
            self.assertEqual((row['rx_bytes'], row['tx_bytes']), (1200, 800))
            # 接口重建后计数器归零：旧总量必须保留并继续累加，而不是被 0 或小值覆盖
            sc_devices.touch(db, row, 0, 0)
            row = dict(db.execute('SELECT * FROM sc_devices WHERE id=?', (device,)).fetchone())
            self.assertEqual((row['rx_bytes'], row['tx_bytes']), (1200, 800))
            sc_devices.touch(db, row, 300, 100)
            row = dict(db.execute('SELECT * FROM sc_devices WHERE id=?', (device,)).fetchone())
            self.assertEqual((row['rx_bytes'], row['tx_bytes']), (1500, 900))
            # 同进程继续增长则直接取新值
            sc_devices.touch(db, row, 1900, 1300)
            row = dict(db.execute('SELECT * FROM sc_devices WHERE id=?', (device,)).fetchone())
            self.assertEqual((row['rx_bytes'], row['tx_bytes']), (1900, 1300))
            self.assertEqual(sc_devices.seen(dict(row, last_seen=int(time.time()) - 7200)), '2 小时前')
        self.assertEqual(sc_devices.usage(1536), '1.5 KB')

    def test_rename_and_retire_are_scoped_to_the_owner(self):
        directory, account = store()
        self.addCleanup(directory.cleanup)
        mine = add(account, 'alice', 'laptop', 'b'*64)
        theirs = add(account, 'bob', 'server', 'c'*64)
        with account.transaction() as db:
            sc_devices.rename(db, 'alice', mine, '书房')
            with self.assertRaises(PermissionError):
                sc_devices.rename(db, 'bob', mine, 'hijacked')
            with self.assertRaises(ValueError):
                sc_devices.rename(db, 'alice', mine, '')
            self.assertEqual(db.execute('SELECT name FROM sc_devices WHERE id=?', (mine,)).fetchone()[0], '书房')
            db.execute("INSERT INTO sc_grants VALUES(?,?,?,?)", (mine, theirs, 'tcp', 22))
            sc_devices.retire(db, mine, 'alice')
            self.assertEqual(db.execute('SELECT COUNT(*) FROM sc_grants').fetchone()[0], 0)
            with self.assertRaises(PermissionError):
                sc_devices.retire(db, theirs, 'alice')

    def test_existing_database_is_migrated_in_place(self):
        directory, account = store()
        self.addCleanup(directory.cleanup)
        add(account, 'alice', 'laptop', 'd'*64)
        with account.transaction() as db:
            for column in ('created_at', 'last_seen', 'rx_bytes', 'tx_bytes'):
                db.execute(f'ALTER TABLE sc_devices DROP COLUMN {column}')
            db.execute('ALTER TABLE sc_accounts DROP COLUMN disabled')
        reopened = Accounts(str(Path(directory.name)))
        with reopened.transaction() as db:
            columns = {r[1] for r in db.execute('PRAGMA table_info(sc_devices)')}
            self.assertTrue({'created_at', 'last_seen', 'rx_bytes', 'tx_bytes'} <= columns)
            self.assertIn('disabled', {r[1] for r in db.execute('PRAGMA table_info(sc_accounts)')})
            self.assertIsNotNone(db.execute('SELECT created_at FROM sc_devices').fetchone()[0])

    def test_administrator_account_controls(self):
        directory, account = store()
        self.addCleanup(directory.cleanup)
        with account.transaction() as db:
            self.assertEqual(db.execute('SELECT role FROM sc_accounts WHERE owner=?', ('alice',)).fetchone()[0], 'user')
            sc_devices.set_role(db, 'alice', 'admin')
            self.assertEqual(db.execute('SELECT role FROM sc_accounts WHERE owner=?', ('alice',)).fetchone()[0], 'admin')
            sc_devices.set_disabled(db, 'bob', True)
            self.assertEqual(db.execute('SELECT disabled FROM sc_accounts WHERE owner=?', ('bob',)).fetchone()[0], 1)
            sc_devices.reset_password(db, 'bob', b'verifier', b'salt')
            row = db.execute('SELECT salt,verifier FROM sc_accounts WHERE owner=?', ('bob',)).fetchone()
            self.assertEqual((row[0], row[1]), (b'salt', b'verifier'))
            with self.assertRaises(ValueError):
                sc_devices.set_role(db, 'bob', 'root')
            with self.assertRaises(ValueError):
                sc_devices.set_role(db, 'nobody', 'admin')

    def test_bootstrap_administrator_is_protected_from_peers(self):
        directory, account = store()
        self.addCleanup(directory.cleanup)
        account.signup('admin', 'bootstrap-password-1234', 'admin')
        with account.transaction() as db:
            for victim in (sc_devices.set_role, sc_devices.set_disabled, sc_devices.reset_password):
                args = (db, 'admin', 'user') if victim is sc_devices.set_role else (db, 'admin', True)
                if victim is sc_devices.reset_password:
                    args = (db, 'admin', b'hash', b'salt')
                with self.assertRaises(PermissionError):
                    victim(*args, actor='alice')
            # 管理员管理自己不受限制
            sc_devices.set_role(db, 'admin', 'admin', actor='admin')
            self.assertEqual(db.execute("SELECT role FROM sc_accounts WHERE owner='admin'").fetchone()[0], 'admin')
            sc_devices.set_disabled(db, 'admin', False, actor='admin')
            # 普通账户之间仍可被管理员管理
            sc_devices.set_disabled(db, 'alice', True, actor='admin')
            self.assertEqual(db.execute('SELECT disabled FROM sc_accounts WHERE owner=?', ('alice',)).fetchone()[0], 1)

    def test_capacity_cannot_drop_below_usage(self):
        directory, account = store()
        self.addCleanup(directory.cleanup)
        for index in range(21):
            add(account, 'alice' if index % 2 else 'bob', f'n{index}', format(index, '064x'))
        with account.transaction() as db:
            db.execute("UPDATE sc_mode SET mode='direct'")
            set_capacity(db, 50)
            self.assertEqual(capacity(db), 50)
            with self.assertRaises(ValueError):
                set_capacity(db, 20)

    def test_audit_table_stays_bounded(self):
        directory, account = store()
        self.addCleanup(directory.cleanup)
        with account.transaction() as db:
            for index in range(sc_devices.AUDIT_KEEP + 25):
                sc_devices.audit(db, 'admin', 'noop', str(index))
            total = db.execute('SELECT COUNT(*) FROM sc_audit').fetchone()[0]
            self.assertLessEqual(total, sc_devices.AUDIT_KEEP)
            latest = db.execute('SELECT detail FROM sc_audit ORDER BY id DESC LIMIT 1').fetchone()[0]
            self.assertEqual(latest, str(sc_devices.AUDIT_KEEP + 24))

    def test_audit_records_administrator_actions(self):
        directory, account = store()
        self.addCleanup(directory.cleanup)
        with account.transaction() as db:
            sc_devices.audit(db, 'admin', 'capacity', '50')
            row = db.execute('SELECT actor,action,detail FROM sc_audit').fetchone()
            self.assertEqual(tuple(row), ('admin', 'capacity', '50'))


class WalReclaimTests(unittest.TestCase):
    def test_console_leaves_no_idle_connection_holding_the_wal(self):
        import sqlite3
        directory, account = store()
        self.addCleanup(directory.cleanup)
        with account.transaction() as db:
            db.execute("INSERT INTO sc_capacity(id,tier,agent_until) VALUES(1,20,0) ON CONFLICT(id) DO UPDATE SET tier=20")
        # 没有常驻连接时，TRUNCATE checkpoint 必须能把 WAL 收缩回零
        db = sqlite3.connect(account.path, timeout=15)
        try:
            busy, log, checkpointed = db.execute('PRAGMA wal_checkpoint(TRUNCATE)').fetchone()
            self.assertEqual(busy, 0)
        finally:
            db.close()
        wal = account.path.with_name(account.path.name + '-wal')
        self.assertLessEqual(wal.stat().st_size if wal.exists() else 0, 4096)


class ReleaseBundleTests(unittest.TestCase):
    def test_every_server_module_ships_in_the_zipapp(self):
        import subprocess, sys, zipfile
        with tempfile.TemporaryDirectory() as out:
            subprocess.run([sys.executable,'-B','sc-release.py',out],check=True,capture_output=True)
            for role in ('server','client'):
                names = zipfile.ZipFile(Path(out)/('axis-'+role)).namelist()
                self.assertIn('sc_devices.py', names, role)
                self.assertIn('sc_api.py', names, role)
                self.assertIn('sc_api_routes.py', names, role)
                self.assertIn('sc_policy.py', names, role)
                self.assertIn('sc_exit.py', names, role)
                self.assertIn('sc_dns.py', names, role)
                self.assertIn('sc_identity.py', names, role)


if __name__ == '__main__':
    unittest.main()
