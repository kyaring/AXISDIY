import sqlite3
import unittest
import sc_subnet as s


class Policy(unittest.TestCase):
    def setUp(self):
        self.db = sqlite3.connect(":memory:")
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


if __name__ == "__main__":
    unittest.main()
