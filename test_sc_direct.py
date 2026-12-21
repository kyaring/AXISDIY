"""Lease verification tests; real packet enforcement lives in test_direct_lab."""
import base64
import json
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import Mock, patch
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


class AdmissionTests(unittest.TestCase):
    def test_direct_capacity_is_global_and_failed_enrollment_keeps_token(self):
        from sc_web import Accounts, digest
        with tempfile.TemporaryDirectory() as root:
            store = Accounts(root)
            store.signup('test', 'test-password-for-admission')
            with store.transaction() as db:
                db.execute("UPDATE sc_mode SET mode='direct'")
                db.execute('UPDATE sc_capacity SET tier=17')
            for index in range(18):
                with store.transaction() as db:
                    db.execute('INSERT INTO sc_tokens(owner,hash,expires) VALUES(?,?,?)',
                               ('test',digest(str(index)),int(time.time())+300))
                if index < 17:
                    with store.transaction() as db:
                        store._redeem(db,str(index),'node'+str(index),format(index,'064x'))
            with self.assertRaisesRegex(ValueError, '17 active devices'), store.transaction() as db:
                store._redeem(db,'17','extra',format(17,'064x'))
            with store.transaction() as db:
                self.assertEqual(db.execute('SELECT COUNT(*) FROM sc_devices').fetchone()[0],17)
                self.assertIsNone(db.execute('SELECT consumed FROM sc_tokens WHERE hash=?',
                                             (digest('17'),)).fetchone()[0])


    def test_all_wan_tiers_and_concurrent_last_slot(self):
        from concurrent.futures import ThreadPoolExecutor
        from sc_web import Accounts, active_count, capacity, digest, set_capacity
        for tier in (20,50,100):
            with self.subTest(tier=tier), tempfile.TemporaryDirectory() as root:
                store = Accounts(root)
                store.signup('test','test-password-for-admission')
                with store.transaction() as db:
                    self.assertEqual(capacity(db),20)
                    set_capacity(db,tier)
                    db.execute("UPDATE sc_mode SET mode='direct'")
                    db.execute('UPDATE sc_capacity SET agent_until=?',(int(time.time())+60,))
                    for i in range(tier+1):
                        db.execute('INSERT INTO sc_tokens(owner,hash,expires) VALUES(?,?,?)',
                                   ('test',digest(str(i)),int(time.time())+300))
                    for i in range(tier-1):
                        store._redeem(db,str(i),'node'+str(i),format(i,'064x'),True)
                    db.execute('UPDATE sc_wan_clients SET wide=0 WHERE device=1')
                    with self.assertRaisesRegex(ValueError,'upgrade'):
                        store._redeem(db,str(tier),'extra',format(tier,'064x'),True)
                    db.execute('UPDATE sc_wan_clients SET wide=1 WHERE device=1')
                def claim(index):
                    try:
                        with store.transaction() as db:
                            store._redeem(db,str(index),'node'+str(index),format(index,'064x'),True)
                        return True
                    except ValueError as error:
                        self.assertIn('active devices',str(error))
                        return False
                with ThreadPoolExecutor(2) as pool:
                    winners = list(pool.map(claim,(tier-1,tier)))
                self.assertEqual(sum(winners),1)
                with store.transaction() as db:
                    self.assertEqual(active_count(db),tier)
                    if tier > 20:
                        with self.assertRaises(ValueError):
                            set_capacity(db,20)
                    db.execute('INSERT INTO sc_retired VALUES(1)')
                self.assertTrue(claim(tier-1+winners.index(False)))
                with Accounts(root).transaction() as db:
                    self.assertEqual(capacity(db),tier)
                    self.assertEqual(active_count(db),tier)


    def test_delayed_ack_requires_live_issued_version_for_current_policy(self):
        import hashlib
        from sc_web import Accounts
        from sc_identity import signed
        key = Ed25519PrivateKey.generate()
        fingerprint = hashlib.sha256(base64.b64decode(public_text(key))).hexdigest()
        with tempfile.TemporaryDirectory() as root:
            store = Accounts(root)
            store.signup('test','test-password-for-admission')
            with store.transaction() as db:
                device = store.register(db,'test','sample',fingerprint)['id']
                db.execute('INSERT INTO sc_configs VALUES(?,5,?)',(device,'{}'))
                db.execute('INSERT INTO sc_direct_status VALUES(?,2,?,?)',(device,int(time.time())+60,'pending'))
                db.execute('INSERT INTO sc_material(device,card) VALUES(?,?)',(device,'test'))
                now = int(time.time())
                db.executemany('INSERT INTO sc_wan_issued VALUES(?,?,?)',
                               [(device,1,now+60),(device,2,now-1),(device,3,now+60)])
            def ack(version):
                fields = signed(key,'ack',device=device,version=version,challenge=store.challenge())
                return store.prove('ack',fields)['confirmed']
            for version in (1,2,4,6):
                self.assertFalse(ack(version))
            self.assertTrue(ack(5))
            self.assertTrue(ack(3))
            with store.transaction() as db:
                self.assertEqual(db.execute('SELECT applied FROM sc_material').fetchone()[0],5)


class InterfaceTests(unittest.TestCase):
    def test_selects_interface_by_own_address(self):
        from sc_direct import mesh_interface
        links = [{'ifname':'axis0','addr_info':[{'family':'inet','local':'10.252.95.1'}]},
                 {'ifname':'axis1','addr_info':[{'family':'inet','local':'10.78.0.1'}]}]
        with patch('sc_direct.sp.check_output', return_value=json.dumps(links)):
            self.assertEqual(mesh_interface('10.78.0.1'), 'axis1')
            self.assertIsNone(mesh_interface('10.78.0.9'))


class ACLTests(unittest.TestCase):
    def test_protocol_separation_and_no_established_bypass(self):
        from sc_direct import acl
        with patch('sc_direct.sp.run') as run:
            acl([('10.78.0.1','10.78.0.2','tcp',443),
                 ('10.78.0.1','10.78.0.2',9000)], 120, mesh='axis1')
        rules = run.call_args.kwargs['input']
        self.assertIn('10.78.0.1 . 10.78.0.2 . tcp . 443 timeout 60s', rules)
        self.assertIn('10.78.0.1 . 10.78.0.2 . udp . 9000 timeout 60s', rules)
        self.assertIn('iifname "axis1"', rules)
        self.assertNotIn('"axis*"', rules)
        self.assertIn('@echo_pairs icmp type { echo-request, echo-reply } counter accept', rules)
        for line in rules.splitlines():
            if 'counter accept' in line and 'icmp' not in line:
                self.assertIn('@grants_v2', line)
        with patch('sc_direct.sp.run') as run:
            acl([], 0)
        self.assertNotIn('counter accept', run.call_args.kwargs['input'])
        self.assertNotIn('"axis*"', run.call_args.kwargs['input'])

    def test_invalid_protocol_never_installs(self):
        from sc_direct import acl
        with patch('sc_direct.sp.run') as run:
            with self.assertRaises(ValueError):
                acl([('10.78.0.1','10.78.0.2','icmp',443)], 60)
        run.assert_not_called()

    def test_old_engine_rejected_before_start(self):
        import os
        from sc_direct import Mesh
        with tempfile.TemporaryDirectory() as directory, patch.dict(os.environ, {'AXIS_PEER_TCP_PORT':'42422'}, clear=True):
            engine = Path(directory)/'engine'
            engine.touch()
            with patch('sc_direct.sp.check_output', side_effect=[b'axis-sc-direct-v1 5ca205db17a9e54ab84880f65a8f98a51dd68493', b'axis-peer-tcp-v2']):
                with self.assertRaisesRegex(ValueError, 'peer TCP capable'):
                    Mesh(Path(directory)/'state', engine)

    def test_legacy_identity_extraction_is_exact(self):
        import tempfile
        from pathlib import Path
        with tempfile.TemporaryDirectory() as directory:
            profile=Path(directory)/'identity.conf'
            raw=bytes(range(256))*29 + bytes(range(96))
            self.assertEqual(len(raw),7520)
            profile.write_text('[Interface]\nPQIdentity = '+raw.hex()+'\n')
            found=None
            for line in profile.read_text().splitlines():
                if line.strip().lower().startswith('pqidentity'):
                    found=line.split('=',1)[1].strip();break
            self.assertEqual(len(found),15040)
            self.assertEqual(bytes.fromhex(found),raw)

    def test_legacy_material_matches_migrated_mesh_card(self):
        import base64, json, subprocess, tempfile
        from pathlib import Path
        from sc_direct import migrated_material_matches
        root=Path('/opt/dev/axis-evidence/switch-check/migrate-test')
        if not (root/'raw.pq').exists():
            self.skipTest('local migration fixture unavailable')
        engine='/opt/dev/axis-evidence/switch-check/engine6/axis-mesh'
        if not Path(engine).exists():
            self.skipTest('local migration engine unavailable')
        with tempfile.TemporaryDirectory() as d:
            t=Path(d);(t/'raw').write_bytes((root/'raw.pq').read_bytes());(t/'raw').chmod(0o600)
            card=subprocess.check_output([engine,'--home',str(t),'migrate-card',str(t/'raw'),'10.78.0.1'])
            legacy=base64.b64encode((root/'legacy.conf.pub').read_bytes()).decode()
            self.assertTrue(migrated_material_matches(legacy,base64.b64encode(card).decode(),'10.78.0.1'))
            self.assertFalse(migrated_material_matches(legacy,base64.b64encode(card).decode(),'10.78.0.2'))

    def test_automatic_requires_explicit_consent(self):
        import os
        from sc_direct import configure_tcp
        with tempfile.TemporaryDirectory() as directory, patch.dict(os.environ, {}, clear=True):
            root = Path(directory)
            with self.assertRaisesRegex(ValueError, 'experimental'):
                configure_tcp(root, 42422)
            self.assertFalse((root/'peer-tcp.json').exists())
            cfg = configure_tcp(root, 42422, automatic=True)
            self.assertTrue(cfg['automatic'])
            self.assertEqual(configure_tcp(root), cfg)
            self.assertEqual(os.environ['AXIS_PEER_TCP_AUTO'], '1')
            configure_tcp(root, disable=True)
            self.assertNotIn('AXIS_PEER_TCP_AUTO', os.environ)
            (root/'peer-tcp.json').write_text('{"port":42422}')
            with self.assertRaisesRegex(ValueError, 'experimental'):
                configure_tcp(root)

    def test_explicit_candidate_persistence_disable_and_validation(self):
        import os
        from sc_direct import configure_tcp
        with tempfile.TemporaryDirectory() as directory, patch.dict(os.environ, {}, clear=True):
            root = Path(directory)
            candidates = root/'candidates'
            candidates.write_text('10.78.0.1 192.0.2.2 42422\n')
            configured = configure_tcp(root,42422,candidates)
            self.assertEqual(configure_tcp(root), configured)
            self.assertEqual(os.environ['AXIS_PEER_TCP_PORT'],'42422')
            self.assertEqual(configure_tcp(root,disable=True), {})
            self.assertNotIn('AXIS_PEER_TCP_PORT',os.environ)
            candidates.write_text('10.78.0.1 192.0.2.2 42422\n'*2)
            with self.assertRaises(ValueError):
                configure_tcp(root,42422,candidates)


if __name__ == '__main__':
    unittest.main()
