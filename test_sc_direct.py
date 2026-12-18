"""Lease verification tests; real packet enforcement lives in test_direct_lab."""
import base64
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import Mock
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from sc_direct import Client
from sc_identity import message, public_text


class LeaseTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.key = Ed25519PrivateKey.generate()
        self.client = object.__new__(Client)
        self.client.root = Path(self.tmp.name)
        self.client.fingerprint = 'recipient'
        self.client.lease_id = None
        self.client.deadline = 0
        self.client.stop = Mock()

    def lease(self, **overrides):
        now = int(time.time())
        cfg = dict(mode='direct',recipient='recipient',issued=now,expires=now+60,
                   signer=public_text(self.key),members='',admin='',rules=[],retired=True)
        cfg.update(overrides)
        cfg['signature'] = base64.b64encode(self.key.sign(message('direct-lease',cfg))).decode()
        return cfg

    def test_valid_signed_retirement_stops(self):
        self.client.apply(self.lease())
        self.client.stop.assert_called_once()

    def test_wrong_recipient_expiry_and_excess_duration_close(self):
        for overrides in ({'recipient':'other'}, {'expires':0}, {'expires':time.time()+600}):
            with self.subTest(overrides=overrides), self.assertRaises(ValueError):
                self.client.apply(self.lease(**overrides))
        self.assertEqual(self.client.stop.call_count,3)

    def test_tamper_closes(self):
        cfg = self.lease()
        cfg['rules'] = [['10.0.0.1','10.0.0.2',9000]]
        with self.assertRaises(Exception):
            self.client.apply(cfg)
        self.client.stop.assert_called_once()

    def test_repeated_signed_lease_does_not_extend_monotonic_deadline(self):
        cfg = self.lease()
        self.client.apply(cfg)
        deadline = self.client.deadline
        self.client.apply(cfg)
        self.assertEqual(deadline,self.client.deadline)

    def test_pinned_signer_cannot_change(self):
        (self.client.root/'signer').write_text('different-key')
        with self.assertRaises(ValueError):
            self.client.apply(self.lease())
        self.client.stop.assert_called_once()


if __name__ == '__main__':
    unittest.main()
