import sqlite3
import unittest
import sc_subnet as s


class Policy(unittest.TestCase):
    def setUp(self):
        self.db = sqlite3.connect(":memory:")
        self.addCleanup(self.db.close)
        self.db.executescript("""
        CREATE TABLE sc_devices(id INTEGER,owner TEXT,address TEXT,revoked INTEGER,legacy_role TEXT);
        INSERT INTO sc_devices VALUES(1,'a','100.64.0.1/32',0,NULL),(2,'a','100.64.0.2/32',0,NULL),(3,'b','100.64.0.3/32',0,NULL);
        CREATE TABLE sc_retired(device INTEGER);
        CREATE TABLE sc_policy(desired INTEGER); INSERT INTO sc_policy VALUES(0);
        """)
        s.schema(self.db)

    def test_lifecycle(self):
        s.declare(self.db, 1, "192.168.10.0/24")
        s.declare(self.db, 1, "192.168.10.0/24")
        with self.assertRaises(PermissionError):
            s.grant(self.db, 2, "192.168.10.0/24", "tcp", 443, owner="a")
        s.approve(self.db, "192.168.10.0/24", administrator=True)
        s.grant(self.db, 2, "192.168.10.0/24", "tcp", 443, owner="a")
        with self.assertRaises(PermissionError):
            s.grant(self.db, 3, "192.168.10.0/24", "tcp", 443, owner="b")
        s.revoke(self.db, "192.168.10.0/24", administrator=True)
        self.assertEqual(self.db.execute("SELECT count(*) FROM sc_subnet_consumers").fetchone()[0], 0)
        self.assertEqual(self.db.execute("SELECT desired FROM sc_policy").fetchone()[0], 3)

    def test_reject(self):
        for net in ("0.0.0.0/0", "100.64.0.0/24", "192.168.1.1/24"):
            with self.assertRaises(ValueError):
                s.declare(self.db, 1, net)
        with self.assertRaises(ValueError):
            s.declare(self.db, 1, "192.168.1.0/24", protected=["192.168.1.4/32"])
        with self.assertRaises(PermissionError):
            s.declare(self.db, 99, "192.168.1.0/24")
        s.declare(self.db, 1, "192.168.1.0/24")
        with self.assertRaises(ValueError):
            s.declare(self.db, 2, "192.168.1.0/25")
        with self.assertRaises(PermissionError):
            s.approve(self.db, "192.168.1.0/24", administrator=False)


class RuntimePolicy(unittest.TestCase):
    def test_prefix_and_outer_acl(self):
        from sc_subnet_runtime import normalized,firewall
        entry=dict(consumer='10.78.0.2',gateway='10.78.0.1',prefix='172.20.10.0/24',proto='tcp',port=443)
        entries=normalized([entry],entry['consumer'])
        rules='\n'.join(firewall(entries,entry['consumer'],'axis0',10))
        self.assertIn('ip protocol 4',rules)
        self.assertNotIn('ip protocol ipip',rules)
        self.assertIn('timeout 10s',rules)
        self.assertIn('ct state established ct direction reply',rules)
        self.assertNotIn('accept','\n'.join(firewall(entries,entry['consumer'],'axis0',0)))
        with self.assertRaises(ValueError):
            normalized([entry],entry['consumer'],['172.20.10.1'])
        with self.assertRaises(ValueError):
            normalized([dict(entry,prefix='0.0.0.0/0')],entry['consumer'])

    def test_control_prefix_rechecked_at_approval(self):
        db=sqlite3.connect(':memory:')
        self.addCleanup(db.close)
        db.executescript("CREATE TABLE sc_devices(id,owner,address,revoked,legacy_role); INSERT INTO sc_devices VALUES(1,'a','10.78.0.1/32',0,NULL); CREATE TABLE sc_retired(device); CREATE TABLE sc_policy(desired); INSERT INTO sc_policy VALUES(0);")
        s.schema(db)
        s.declare(db,1,'172.20.10.0/24')
        db.execute("INSERT INTO sc_subnet_protected VALUES('172.20.10.2/32')")
        with self.assertRaises(ValueError):
            s.approve(db,'172.20.10.0/24',administrator=True)


class DeviceDeclaration(unittest.TestCase):
    def test_existing_device_proof_declares_and_retirement_blocks(self):
        import base64
        import hashlib
        import tempfile
        from pathlib import Path
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from sc_identity import signed,public_text
        from sc_web import Accounts
        with tempfile.TemporaryDirectory() as root:
            store=Accounts(Path(root))
            store.signup('alice','test-password-123456')
            key=Ed25519PrivateKey.generate()
            fingerprint=hashlib.sha256(base64.b64decode(public_text(key))).hexdigest()
            with store.transaction() as db:
                db.execute("UPDATE sc_mode SET mode='direct'")
                device=store.register(db,'alice','gateway',fingerprint)
            def proof(net):
                return signed(key,'subnet',device=device['id'],prefix=net,challenge=store.challenge())
            self.assertEqual(store.prove('subnet',proof('172.20.10.0/255.255.255.0')),
                             dict(declared=True,approved=False))
            with store.transaction() as db:
                self.assertEqual(db.execute('SELECT prefix FROM sc_subnets').fetchone()[0],'172.20.10.0/24')
                db.execute('INSERT INTO sc_retired VALUES(?)',(device['id'],))
            with self.assertRaises(PermissionError):
                store.prove('subnet',proof('172.20.11.0/24'))


class Cleanup(unittest.TestCase):
    def test_tun_already_removed_by_expiry_is_idempotent(self):
        from unittest.mock import patch,Mock
        from sc_subnet_runtime import cleanup
        with patch('sc_subnet_runtime.run',return_value='[]'), \
             patch('sc_subnet_runtime.links',side_effect=[[{'ifname':'axsnexpired'}],[]]), \
             patch('sc_subnet_runtime.sp.run',return_value=Mock(returncode=1,stderr='device absent')):
            cleanup()

    def test_real_cleanup_failure_is_reported(self):
        from unittest.mock import patch,Mock
        from sc_subnet_runtime import cleanup
        with patch('sc_subnet_runtime.run',return_value='[]'), \
             patch('sc_subnet_runtime.links',return_value=[{'ifname':'axsnactive'}]), \
             patch('sc_subnet_runtime.sp.run',return_value=Mock(returncode=1,stderr='permission denied')):
            with self.assertRaises(OSError):
                cleanup()


if __name__ == '__main__':
    unittest.main()
