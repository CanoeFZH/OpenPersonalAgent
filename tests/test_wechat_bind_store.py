"""PA-128 ledger boundaries across snapshot, credential, lease and admission changes."""
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from tests import test_alipay_payment as payment_tests
from server import billing_gateway as billing
from server import payment_store as payment
from server.pay_http import PayPortalApp


class TestWechatBindLedger(unittest.TestCase):
    def setUp(self):
        temporary = TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        fixture = payment_tests.TestSelfServeWeChatQrBinding()
        self.bdir, self.billing, self.store, self.clock = fixture._setup_store(Path(temporary.name))
        self.token = 'synthetic-tenant-credential-' + 'a' * 32
        self.tid = 'synthetic'
        self.iid = 'a' * 32
        fixture._seed_managed_tenant(self.billing, self.store, self.tid, iid=self.iid,
                                     mcp_token=self.token, host_sync_seq=5)

    def sync(self, seq, token=None, *, present=True, full=False):
        return self.store.sync_tenant_auth_hashes(host_sync_seq=seq, full_snapshot=full, tenants=[{
            'tenant_id': self.tid, 'instance_id': self.iid, 'applied': True,
            'mcp_token_hash': billing.sha256_text(token or self.token), 'managed_billing': True,
        }] if present else [])

    def create(self, token=None):
        return self.store.create_wechat_bind_session(auth_mode='tenant', tenant_id=self.tid,
                                                      tenant_token=token or self.token)

    def capacity(self, ram, disk=8192):
        now = billing.utc_now_iso(self.clock())
        payment.save_capacity_snapshot(self.bdir, max_active_tenants=4, current_tenant_ids=[self.tid],
                                       ram_available_mib=ram, disk_free_mib=disk,
                                       provisioner_heartbeat_at=now, wechat_worker_heartbeat_at=now,
                                       clock=self.clock)

    def test_removed_snapshot_and_rotation_cannot_restore_credentials(self):
        self.sync(10, present=False, full=True)
        self.sync(9)
        with self.assertRaises(payment.PaymentError):
            self.create()
        self.sync(10)
        with self.assertRaises(payment.PaymentError):
            self.create()
        self.sync(11)
        self.store.revoke_tenant_wechat_bind(self.tid, reason='mcp_token_rotated')
        with self.assertRaises(payment.PaymentError):
            self.create()
        self.sync(12)
        with self.assertRaises(payment.PaymentError):
            self.create()
        new_token = 'synthetic-replacement-credential-' + 'b' * 32
        self.sync(13, new_token)
        self.sync(13)  # conflicting payload with identical sequence
        session, secret = self.create(new_token)
        self.store.cancel_wechat_bind_session(session['session_id'], bind_secret=secret)
        with self.assertRaises(payment.PaymentError):
            self.create()
        self.store.revoke_tenant_wechat_bind(self.tid, clear_auth=True, reason='tenant_suspended')
        self.sync(13, new_token)
        with self.assertRaises(payment.PaymentError):
            self.create(new_token)
        self.sync(14, new_token)
        session, secret = self.create(new_token)
        self.store.cancel_wechat_bind_session(session['session_id'], bind_secret=secret)
        # Independent capacity heartbeats cannot keep a disconnected auth mirror fresh.
        self.clock.advance(self.store.max_capacity_age_seconds + 1)
        self.capacity(1200)
        with self.assertRaises(payment.PaymentError):
            self.create(new_token)

    def _provision_order(self, *, with_bind=False):
        order, secret = self.store.create_order(order_type='new_tenant', plan_id='starter-30d', client_ip='127.0.0.1')
        oid = order['order_id']
        self.store.approve_manual_order(oid, receipt_ref='SYNTH-DEADLINE', amount_cents=1490)
        worker = 'test-provision'
        lease = self.store.claim_provision_lease(worker)['lease_gen']
        iid = 'b' * 32
        self.store.save_provision_progress(oid, worker_id=worker, lease_gen=lease, stage='verified',
                                            target_tenant_id='ordered', target_instance_id=iid)
        self.billing.upsert_account('ordered', virtual_key='synthetic-' + 'b' * 32,
                                    instance_id=iid, grant_order_id=oid, initial_microcredits=5_000_000)
        order_token = 'synthetic-ordered-credential-' + 'c' * 32
        result = self.store.complete_provision(oid, worker_id=worker, lease_gen=lease, tenant_id='ordered',
                                               instance_id=iid, mcp_url='https://example.test/t/ordered/api/v1/mcp',
                                               mcp_token=order_token, wechat_bind_token='z' * 40 if with_bind else '')
        return oid, secret, iid, order_token, result

    def test_unclaimed_reconnect_token_still_requires_original_seal_key(self):
        oid, secret, _, _, _ = self._provision_order(with_bind=True)
        self.store.claim_activation(oid, order_secret=secret)
        portal = PayPortalApp(self.store)
        self.assertTrue(portal.readiness_check()[0])
        path = self.bdir / 'claim_seal.key'
        saved = path.rename(self.bdir / 'saved')
        self.assertFalse(portal.readiness_check()[0])
        with self.assertRaises(payment.PaymentError):
            payment.ensure_claim_seal_key(self.bdir)
        self.assertFalse(path.exists())
        saved.rename(path)
        claim = self.store.claim_wechat_bind_token(oid, order_secret=secret)
        self.assertEqual(claim['wechat_bind_token'], 'z' * 40)

    def test_rotation_discards_only_the_matching_unclaimed_credential(self):
        oid, secret, iid, token, _ = self._provision_order(with_bind=True)
        self.store.revoke_tenant_wechat_bind('ordered', reason='wechat_bind_token_rotated')
        order = self.store.get_order_for_client(oid, order_secret=secret)
        self.assertFalse(order['wechat_bind_token_claimable'])
        self.assertTrue(order['claimable'])
        with self.assertRaises(payment.PaymentError):
            self.store.claim_wechat_bind_token(oid, order_secret=secret)
        self.store.sync_tenant_auth_hashes(host_sync_seq=6, tenants=[{
            'tenant_id': 'ordered', 'instance_id': iid, 'applied': True, 'managed_billing': True,
            'mcp_token_hash': billing.sha256_text(token + '1'), 'wechat_bind_token_hash': billing.sha256_text('w' * 40),
        }])
        with self.assertRaises(payment.PaymentError):
            self.store.claim_activation(oid, order_secret=secret)

    def test_grant_deadline_caps_outstanding_session(self):
        oid, secret, iid, order_token, result = self._provision_order()
        deadline = result['order']['activation_expires_at']
        self.clock.advance(self.store.claim_ttl_seconds - 1)
        self.capacity(1200)
        self.store.sync_tenant_auth_hashes(host_sync_seq=6, tenants=[{
            'tenant_id': 'ordered', 'instance_id': iid, 'applied': True,
            'mcp_token_hash': billing.sha256_text(order_token), 'managed_billing': True,
        }])
        session, bind_secret = self.store.create_wechat_bind_session(auth_mode='order', order_id=oid,
                                                                      order_secret=secret)
        self.assertEqual(session['expires_at'], deadline)
        claim = self.store.claim_wechat_bind_session_lease('worker')['session']
        self.clock.advance(2)
        with self.assertRaises(payment.PaymentError):
            self.store.begin_wechat_bind_commit(session['session_id'], worker_id='worker', lease_gen=claim['lease_gen'])
        self.assertEqual(self.store.get_wechat_bind_session(session['session_id'], bind_secret=bind_secret)['status'],
                         'expired')

    def test_lease_reclaim_discards_old_challenge_and_fences_completion(self):
        session, secret = self.create()
        sid = session['session_id']
        gen = self.store.claim_wechat_bind_session_lease('first', lease_seconds=20)['session']['lease_gen']
        self.store.update_wechat_bind_session(sid, worker_id='first', lease_gen=gen,
                                              status='need_pin', challenge_id='challenge1', lease_seconds=20)
        self.store.submit_wechat_bind_pin(sid, bind_secret=secret, pin='1234')
        with self.assertRaises(payment.PaymentConflictError):
            self.store.finish_wechat_bind_session(sid, worker_id='first', lease_gen=gen, outcome='completed')
        self.clock.advance(21)
        with self.assertRaises(payment.PaymentConflictError):
            self.store.finish_wechat_bind_session(sid, worker_id='first', lease_gen=gen, outcome='failed')
        new = self.store.claim_wechat_bind_session_lease('second')['session']
        self.assertEqual((new['status'], new['challenge_id'], new['expires_at']), ('requested', '', session['expires_at']))
        self.assertFalse(self.store.take_wechat_bind_pin(sid, worker_id='second', lease_gen=new['lease_gen'])['has_pin'])
        self.assertEqual(self.store.get_wechat_bind_session(sid, bind_secret=secret)['pin_attempts_remaining'], 2)
        with self.assertRaises(payment.PaymentConflictError):
            self.store.finish_wechat_bind_session(sid, worker_id='first', lease_gen=gen, outcome='failed', force_recover=True)
        self.store.begin_wechat_bind_commit(sid, worker_id='second', lease_gen=new['lease_gen'])
        self.clock.advance(121)
        self.store.finish_wechat_bind_session(sid, worker_id='second', lease_gen=new['lease_gen'],
                                             outcome='completed', force_recover=True)
        self.assertEqual(self.store.get_wechat_bind_session(sid, bind_secret=secret)['status'], 'completed')

    def test_pa195_restart_rejects_old_worker_update_pin_and_commit(self):
        session, secret = self.create()
        sid = session['session_id']
        lease = self.store.claim_wechat_bind_session_lease('first')['session']
        worker = dict(worker_id='first', lease_gen=lease['lease_gen'])
        self.store.update_wechat_bind_session(sid, **worker, status='need_pin', challenge_id='challenge1')
        self.store.submit_wechat_bind_pin(sid, bind_secret=secret, pin='1234')
        new, _ = self.store.create_wechat_bind_session(auth_mode='tenant', tenant_id=self.tid,
                                                       tenant_token=self.token, restart=True)
        self.assertNotEqual(new['session_id'], sid)
        for action, kwargs in ((self.store.update_wechat_bind_session, {'status': 'scanned'}),
                               (self.store.take_wechat_bind_pin, {}), (self.store.begin_wechat_bind_commit, {})):
            with self.subTest(action=action.__name__), self.assertRaises(payment.PaymentConflictError) as exc:
                action(sid, **worker, **kwargs)
            self.assertEqual(exc.exception.code, 'session_closed')
        self.assertEqual(self.store.get_wechat_bind_session(sid, bind_secret=secret)['status'], 'cancelled')
        claimed = self.store.claim_wechat_bind_session_lease('second')['session']
        self.assertEqual(claimed['session_id'], new['session_id'])
        self.assertFalse(self.store.take_wechat_bind_pin(new['session_id'], worker_id='second',
                                                         lease_gen=claimed['lease_gen'])['has_pin'])

    def test_pa197_disable_legacy_mcp_fences_inflight_lease_only(self):
        bind_token = 'synthetic-reconnect-' + 'z' * 32
        def sync_policy(seq, allowed):
            self.store.sync_tenant_auth_hashes(host_sync_seq=seq, tenants=[{
                'tenant_id': self.tid, 'instance_id': self.iid, 'applied': True,
                'mcp_token_hash': billing.sha256_text(self.token), 'managed_billing': True,
                'wechat_bind_token_hash': billing.sha256_text(bind_token),
                'legacy_mcp_bind_allowed': allowed,
            }])

        sync_policy(6, True)
        session, secret = self.create()
        sid = session['session_id']
        gen = self.store.claim_wechat_bind_session_lease('first')['session']['lease_gen']
        sync_policy(7, False)
        with self.assertRaises(payment.PaymentConflictError):
            self.store.begin_wechat_bind_commit(sid, worker_id='first', lease_gen=gen)
        self.assertEqual(self.store.get_wechat_bind_session(sid, bind_secret=secret)['status'], 'cancelled')
        with self.assertRaises(payment.PaymentError):
            self.create()
        dedicated, key = self.create(bind_token)
        sync_policy(8, True)
        sync_policy(9, False)
        self.assertEqual(self.store.get_wechat_bind_session(dedicated['session_id'], bind_secret=key)['status'],
                         'requested')
        with self.assertRaises(payment.PaymentError):
            sync_policy(10, 'false')

    def test_pending_purchase_and_bind_cannot_reserve_same_ram(self):
        # 704 MiB (< 512 owner + 384 backend = 896 MiB) must reject new_tenant purchases (R6 oversell fix),
        # while still permitting a 192 MiB WeChat bind (512 + 192 = 704 MiB).
        self.capacity(704)
        with self.assertRaises(payment.CapacityFullError):
            self.store.create_order(order_type='new_tenant', plan_id='starter-30d')
        # 960 MiB (>= 896 MiB for 1 new backend, < 1088 MiB for 1 backend + 1 bind): purchase & bind compete for RAM.
        self.capacity(960)
        order, _ = self.store.create_order(order_type='new_tenant', plan_id='starter-30d')
        with self.assertRaises(payment.CapacityFullError):
            self.create()
        self.store.cancel_order(order['order_id'])
        session, secret = self.create()
        with self.assertRaises(payment.CapacityFullError):
            self.store.create_order(order_type='new_tenant', plan_id='starter-30d')
        self.store.cancel_wechat_bind_session(session['session_id'], bind_secret=secret)
        self.capacity(1200, disk=None)
        with self.assertRaises(payment.CapacityFullError):
            self.create()
