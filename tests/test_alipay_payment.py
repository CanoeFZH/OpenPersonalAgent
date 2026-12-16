#!/usr/bin/env python3
"""Offline security, protocol, concurrency, crash-recovery & isolation tests for Alipay self-service payments (PA-124..PA-127)."""
from __future__ import annotations

import ast
import base64
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from datetime import datetime, timedelta, timezone
from functools import partial
from html.parser import HTMLParser
import http.client
import io
import json
import os
import re
import secrets
import shlex
import shutil
from pathlib import Path
import sqlite3
import subprocess
import tempfile
import threading
import unittest
from unittest import mock
from urllib.parse import parse_qs, urlencode

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

import ops.cloud_backup as backup
import ops.feature_guard as feature_guard
import ops.qr_render as qr_render
import ops.tenants as tenants
import server.alipay_client as alipay
import server.billing_gateway as bg
import server.pay_http as pay_http
import server.payment_store as pstore_mod
from tests.test_billing_gateway import _BillingApplyDocker
from tests.test_multi_tenant import _make_fake_linux_iptables

REPO_ROOT = Path(__file__).resolve().parents[1]


def _node_runtime():
    return shutil.which('node') or str(
        Path.home() / '.cache/codex-runtimes/codex-primary-runtime/dependencies/node/bin/node')


def _raw_pay_request(app, line, headers='', body=b''):
    wire = (line + '\r\nHost: paytest.openagent.org\r\n' + headers
            + f'Content-Length: {len(body)}\r\n\r\n').encode() + body
    peer = mock.Mock()
    peer.makefile.return_value = io.BytesIO(wire)
    output = io.BytesIO()
    peer.sendall.side_effect = output.write
    pay_http._PayPortalHandler(peer, ('127.0.0.1', 12345), mock.Mock(app=app))
    return output.getvalue()


class _StrictCspParser(HTMLParser):
    """Inspect the explicitly closed checkout template, including its raw style and script blocks."""

    void_tags = {'area', 'base', 'br', 'col', 'embed', 'hr', 'img', 'input', 'link', 'meta', 'source', 'track', 'wbr'}
    external_url = re.compile(r'^(?:https?:)?//', re.I)
    css_resource = re.compile(r'''@import\b|\burl\(\s*["']?\s*(?:https?:)?//''', re.I)

    def __init__(self):
        super().__init__()
        self.stack = []
        self.ids = set()
        self.hidden_ids = set()
        self.nonces = {'style': [], 'script': []}
        self.blocks = {'style': '', 'script': ''}
        self.doctypes = []

    def handle_decl(self, decl):
        self.doctypes.append(decl.lower())

    def handle_starttag(self, tag, attrs):
        values = dict(attrs)
        if len(values) != len(attrs):
            raise ValueError(f'duplicate attribute on <{tag}>')
        for name, value in attrs:
            if name == 'style' or name.startswith('on'):
                raise ValueError(f'inline attribute {name} on <{tag}>')
            if name in ('src', 'href') and self.external_url.match((value or '').strip()):
                raise ValueError(f'external {name} on <{tag}>')
        if 'id' in values:
            if values['id'] in self.ids:
                raise ValueError(f'duplicate id {values["id"]}')
            self.ids.add(values['id'])
            if 'hidden' in values.get('class', '').split():
                self.hidden_ids.add(values['id'])
        if tag in self.nonces:
            self.nonces[tag].append(values.get('nonce'))
        if tag == 'script' and 'src' in values:
            raise ValueError('checkout script must be embedded')
        if tag == 'img' and not (values.get('src') or values.get('srcset')):
            raise ValueError('image missing its source')
        if tag not in self.void_tags:
            self.stack.append(tag)

    def handle_data(self, data):
        if self.stack and self.stack[-1] in self.blocks:
            self.blocks[self.stack[-1]] += data

    def handle_startendtag(self, tag, attrs):
        if tag not in self.void_tags:
            raise ValueError(f'self-closing <{tag}>')
        self.handle_starttag(tag, attrs)

    def handle_endtag(self, tag):
        if not self.stack or self.stack.pop() != tag:
            raise ValueError(f'unexpected closing </{tag}>')

    def close(self):
        super().close()
        if self.stack:
            raise ValueError(f'unclosed <{self.stack[-1]}>')
        css = re.sub(r'/\*.*?\*/', '', self.blocks['style'], flags=re.S)
        if self.css_resource.search(css):
            raise ValueError('stylesheet import or external CSS URL')


def _gen_rsa_pair() -> tuple[str, str]:
    priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    priv_pem = priv.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ).decode('ascii')
    pub_pem = priv.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode('ascii')
    return priv_pem, pub_pem


class _MutableClock:
    def __init__(self, start: datetime | None = None):
        self.now = start or datetime.now(timezone.utc)
        self.mono = 1000.0

    def __call__(self) -> datetime:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now = self.now + timedelta(seconds=seconds)
        self.mono += seconds

    def monotonic(self) -> float:
        return self.mono


def _sign_alipay_sync_response(node_key: str, node_obj: dict, alipay_priv_pem: str, *, escape_slash: bool = False) -> bytes:
    raw_node = json.dumps(node_obj, ensure_ascii=False, separators=(',', ':'))
    sign = alipay.rsa2_sign(raw_node, alipay_priv_pem)
    wire_node = raw_node.replace('/', '\\/') if escape_slash else raw_node
    return ('{"' + node_key + '":' + wire_node + ',"sign":' + json.dumps(sign) + '}').encode('utf-8')


def _sign_alipay_notify(params: dict[str, str], alipay_priv_pem: str) -> bytes:
    signed = dict(params)
    signed['sign_type'] = 'RSA2'
    signed['sign'] = alipay.rsa2_sign(alipay.build_sign_content(signed, exclude_sign_type=True), alipay_priv_pem)
    return urlencode(signed, encoding='utf-8').encode('utf-8')


def _http_raw(host: str, port: int, method: str, path: str, *, body: bytes | None = None, headers: dict[str, str] | None = None) -> tuple[int, dict[str, str], bytes]:
    conn = http.client.HTTPConnection(host, port, timeout=5)
    try:
        conn.request(method, path, body=body, headers=headers or {})
        resp = conn.getresponse()
        return resp.status, {k.lower(): v for k, v in resp.getheaders()}, resp.read()
    finally:
        conn.close()


class TestAlipayProtocolAndConcurrentConfirmation(unittest.TestCase):
    """PA-124: Dual-mode payment (RSA2 + manual_qr), concurrent confirmation idempotency, v1->v2 migration & instant topup."""

    def test_rsa2_signing_raw_node_verify_notify_query_concurrency_and_instant_topup_recovery(self):
        app_priv, app_pub = _gen_rsa_pair()
        ali_priv, ali_pub = _gen_rsa_pair()
        wrong_priv, _ = _gen_rsa_pair()
        clock = _MutableClock()

        # 1. Decimal money parser rejects floats/negative/overflow/3-decimals.
        self.assertEqual(alipay.parse_cny_to_cents('19.90'), 1990)
        self.assertEqual(alipay.parse_cny_to_cents('0.01'), 1)
        self.assertEqual(alipay.parse_cny_to_cents(20), 2000)
        for bad in (19.9, -1, '19.999', '1e2', '-5.00', 'abc', True):
            with self.assertRaises(alipay.AlipayProtocolError):
                alipay.parse_cny_to_cents(bad)

        with tempfile.TemporaryDirectory() as td:
            bdir = Path(td) / 'billing'
            bdir.mkdir(mode=0o700)
            # 2. Seed a genuine schema v1 billing.sqlite3 with an active account + active reservation!
            db_path = bdir / 'billing.sqlite3'
            vkey = 'pa-vk-' + 'a' * 40
            vkey_hash = bg.sha256_text(vkey)
            now_s = bg.utc_now_iso(clock())
            exp_res = bg.utc_now_iso(clock() + timedelta(seconds=60))
            with closing(sqlite3.connect(str(db_path))) as conn:
                conn.execute('''CREATE TABLE billing_accounts(
                    tenant_id TEXT PRIMARY KEY, virtual_key_hash TEXT NOT NULL UNIQUE,
                    status TEXT NOT NULL DEFAULT 'active', currency TEXT NOT NULL DEFAULT 'CNY',
                    balance_microcredits INTEGER NOT NULL DEFAULT 0, token_quota_remaining INTEGER,
                    daily_token_limit INTEGER, rpm_limit INTEGER NOT NULL DEFAULT 20, expires_at TEXT,
                    input_price_per_1m_micro INTEGER NOT NULL DEFAULT 2000000,
                    output_price_per_1m_micro INTEGER NOT NULL DEFAULT 3000000,
                    spent_microcredits_total INTEGER NOT NULL DEFAULT 0,
                    input_tokens_total INTEGER NOT NULL DEFAULT 0, output_tokens_total INTEGER NOT NULL DEFAULT 0,
                    request_count INTEGER NOT NULL DEFAULT 0, created_at TEXT NOT NULL, updated_at TEXT NOT NULL
                )''')
                conn.execute('''CREATE TABLE billing_reservations(
                    id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL REFERENCES billing_accounts(tenant_id) ON DELETE CASCADE,
                    reserved_microcredits INTEGER NOT NULL, reserved_tokens INTEGER NOT NULL DEFAULT 0,
                    created_at TEXT NOT NULL, expires_at TEXT NOT NULL
                )''')
                conn.execute('''CREATE TABLE topup_ledger(
                    id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL REFERENCES billing_accounts(tenant_id) ON DELETE CASCADE,
                    delta_microcredits INTEGER NOT NULL, delta_tokens INTEGER NOT NULL DEFAULT 0,
                    note TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL
                )''')
                conn.execute('''CREATE TABLE usage_events(
                    id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL REFERENCES billing_accounts(tenant_id) ON DELETE CASCADE,
                    model TEXT NOT NULL, prompt_tokens INTEGER NOT NULL, completion_tokens INTEGER NOT NULL,
                    total_tokens INTEGER NOT NULL, cost_microcredits INTEGER NOT NULL,
                    status_code INTEGER NOT NULL, created_at TEXT NOT NULL
                )''')
                conn.execute(
                    "INSERT INTO billing_accounts(tenant_id, virtual_key_hash, status, balance_microcredits, created_at, updated_at) "
                    "VALUES ('friend', ?, 'active', 0, ?, ?)",
                    (vkey_hash, now_s, now_s),
                )
                conn.execute(
                    "INSERT INTO billing_reservations(id, tenant_id, reserved_microcredits, reserved_tokens, created_at, expires_at) "
                    "VALUES ('res-v1', 'friend', 500, 10, ?, ?)",
                    (now_s, exp_res),
                )
                conn.execute('PRAGMA user_version=1')
                conn.commit()
            os.chmod(db_path, 0o600)

            bg.save_upstream_config(
                bdir,
                base_url='http://127.0.0.1:18080/v1',
                model='test-model',
                api_key='sk-synthetic-master-000000000000000000000000',
                allow_loopback_http=True,
            )
            store = bg.BillingStore(bdir, clock=clock)
            # Verify v1->v2 migration kept existing account & active reservation intact!
            with closing(store._connect()) as conn:
                self.assertEqual(int(conn.execute('PRAGMA user_version').fetchone()[0]), 2)
                self.assertEqual(conn.execute("SELECT COUNT(*) FROM billing_reservations WHERE id='res-v1'").fetchone()[0], 1)

            # Unmapped legacy account cannot accept self-service topup until instance_id is backfilled.
            alipay.save_alipay_config(
                bdir,
                mode='alipay_prod',
                public_domain='paytest.openagent.org',
                app_id='2021000123456789',
                seller_id='2088102146225135',
                app_private_key_pem=app_priv,
                alipay_public_key_pem=ali_pub,
            )
            pstore_mod.ensure_default_plans(bdir, clock=clock)
            pstore_mod.ensure_claim_seal_key(bdir, clock=clock)
            pstore = pstore_mod.PaymentStore(store)
            with self.assertRaises(pstore_mod.PaymentError) as ctx:
                pstore.create_order(order_type='topup', plan_id='topup-20', target_tenant_id='friend')
            self.assertEqual(ctx.exception.code, 'instance_unmapped')

            # Backfill legacy instance_id once; second backfill with different ID must NOT overwrite!
            iid_friend = 'a1b2c3d4e5f60718'
            bf1 = store.backfill_instance_ids({'friend': iid_friend})
            self.assertEqual(bf1['updated'], ['friend'])
            bf2 = store.backfill_instance_ids({'friend': 'ffffffffffffffff'})
            self.assertEqual(bf2['skipped_mismatch'], ['friend'])

            # Currently zero balance -> /v1/account/check denies with HTTP 402!
            with self.assertRaises(bg.QuotaDeniedError) as qerr:
                store.check_account_access(vkey, require_active=True)
            self.assertEqual(qerr.exception.status, 402)

            # 3. Mock Alipay transport verifying outbound request RSA2 signature & returning signed raw responses.
            paid_orders: dict[str, tuple[str, str]] = {}

            def fake_transport(url: str, body: bytes, headers: dict[str, str], timeout: float) -> tuple[int, bytes]:
                self.assertEqual(url, 'https://openapi.alipay.com/gateway.do')
                parsed = {k: v[0] for k, v in parse_qs(body.decode('utf-8'), keep_blank_values=True).items()}
                # Verify our client's RSA2 request signature against app_pub!
                self.assertTrue(alipay.rsa2_verify(alipay.build_sign_content(parsed, exclude_sign_type=False), parsed['sign'], app_pub))
                method = parsed['method']
                biz = json.loads(parsed['biz_content'])
                if method == 'alipay.trade.precreate':
                    self.assertEqual(parsed['notify_url'], 'https://paytest.openagent.org/pay/alipay/notify')
                    node = {
                        'code': '10000',
                        'msg': 'Success',
                        'out_trade_no': biz['out_trade_no'],
                        'qr_code': f'https://qr.alipay.com/bax{biz["out_trade_no"][-10:]}',
                    }
                    # Exercise Alipay `\/` escaping nuance on sync response signature verification!
                    return 200, _sign_alipay_sync_response('alipay_trade_precreate_response', node, ali_priv, escape_slash=True)
                if method == 'alipay.trade.query':
                    oid = biz['out_trade_no']
                    if oid in paid_orders:
                        tno, amt = paid_orders[oid]
                        node = {
                            'code': '10000',
                            'msg': 'Success',
                            'out_trade_no': oid,
                            'trade_no': tno,
                            'trade_status': 'TRADE_SUCCESS',
                            'total_amount': amt,
                        }
                    else:
                        node = {'code': '40004', 'msg': 'Business Failed', 'sub_code': 'ACQ.TRADE_NOT_EXIST'}
                    return 200, _sign_alipay_sync_response('alipay_trade_query_response', node, ali_priv)
                raise AssertionError(f'unexpected method {method}')

            cfg = alipay.load_alipay_config(bdir)
            ali_client = alipay.AlipayClient(cfg, transport=fake_transport, clock=clock)

            # Verify tampered sync response & duplicate JSON keys are REJECTED before trusting qr_code!
            bad_sig_body = _sign_alipay_sync_response(
                'alipay_trade_precreate_response',
                {'code': '10000', 'out_trade_no': 'PA00000001', 'qr_code': 'https://qr.alipay.com/evil'},
                wrong_priv,
            )
            with self.assertRaises(alipay.AlipaySignatureError):
                alipay.verify_sync_response(bad_sig_body, 'alipay_trade_precreate_response', ali_pub)
            dup_body = b'{"alipay_trade_precreate_response":{"code":"10000","code":"99999"},"sign":"AAAA"}'
            with self.assertRaises(alipay.AlipayProtocolError):
                alipay.verify_sync_response(dup_body, 'alipay_trade_precreate_response', ali_pub)

            # Create topup order for friend (¥20.00 -> +20 CNY balance; friend has NULL expiry/tokens which MUST stay NULL!).
            order, secret = pstore.create_order(
                order_type='topup', plan_id='topup-20', target_tenant_id='friend',
                client_ip='203.0.113.10', alipay_client=ali_client,
            )
            oid = order['order_id']
            self.assertTrue(order['qr_payload'].startswith('https://qr.alipay.com/'))

            # 4. Negative notify checks (bad sig, duplicate field, wrong app_id/seller_id, WAIT_BUYER_PAY).
            papp = pay_http.PayPortalApp(pstore, alipay_transport=fake_transport, clock_mono=clock.monotonic)
            base_notify = {
                'app_id': '2021000123456789',
                'seller_id': '2088102146225135',
                'out_trade_no': oid,
                'trade_no': '2026112922001499999999999999',
                'trade_status': 'TRADE_SUCCESS',
                'total_amount': '20.00',
            }
            # Wrong signature
            st, body = papp.handle_alipay_notify('110.75.1.1', _sign_alipay_notify(base_notify, wrong_priv))
            self.assertEqual((st, body), (400, b'failure'))
            # Duplicate field in form body
            valid_notify = _sign_alipay_notify(base_notify, ali_priv)
            st, body = papp.handle_alipay_notify('110.75.1.1', valid_notify + b'&total_amount=0.01')
            self.assertEqual((st, body), (400, b'failure'))
            # Wrong seller_id
            st, body = papp.handle_alipay_notify('110.75.1.1', _sign_alipay_notify({**base_notify, 'seller_id': '2088999999999999'}, ali_priv))
            self.assertEqual((st, body), (400, b'failure'))
            # WAIT_BUYER_PAY -> acknowledged 200 success, ZERO credit!
            st, body = papp.handle_alipay_notify('110.75.1.1', _sign_alipay_notify({**base_notify, 'trade_status': 'WAIT_BUYER_PAY'}, ali_priv))
            self.assertEqual((st, body), (200, b'success'))
            with self.assertRaises(bg.QuotaDeniedError):
                store.check_account_access(vkey, require_active=True)

            # Cross-env (sandbox) confirmation of a prod order MUST fail!
            with self.assertRaises(pstore_mod.PaymentConflictError):
                pstore.confirm_payment(
                    oid, provider_mode='alipay_sandbox', provider_env='sandbox',
                    provider_trade_no='SANDBOX-1234', amount_cents=2000, source='alipay_notify',
                )

            # 5. Race concurrent `notify` + `query` + duplicate deliveries across 8 threads!
            paid_orders[oid] = (base_notify['trade_no'], '20.00')
            barrier = threading.Barrier(8)

            def worker(idx: int):
                barrier.wait()
                if idx % 2 == 0:
                    return papp.handle_alipay_notify('110.75.1.1', valid_notify)
                qres = ali_client.query(oid)
                c = pstore.confirm_payment(
                    oid, provider_mode=qres['mode'], provider_env=qres['provider_env'],
                    provider_trade_no=qres['trade_no'], amount_cents=qres['amount_cents'], source='alipay_query',
                )
                return (200 if c['ok'] else 500, b'success')

            with ThreadPoolExecutor(max_workers=8) as ex:
                results = list(ex.map(worker, range(8)))
            self.assertTrue(all(st == 200 and b == b'success' for st, b in results))

            # Verify EXACTLY ONE receipt, ONE entitlement_grant, and EXACT +20 CNY balance!
            with closing(store._connect()) as conn:
                self.assertEqual(conn.execute('SELECT COUNT(*) FROM payment_receipts').fetchone()[0], 1)
                self.assertEqual(conn.execute('SELECT COUNT(*) FROM entitlement_grants').fetchone()[0], 1)
            # Instant 0-second recovery from HTTP 402 using the EXACT SAME virtual key!
            info = store.check_account_access(vkey, require_active=True)
            self.assertTrue(info['allowed'])
            self.assertEqual(info['balance'], 20.0)
            self.assertIsNone(info['token_quota_remaining'])
            self.assertIsNone(info['expires_at'])

            # 6. Wrong amount -> needs_review (receipt kept, ZERO credit!).
            o_bad, _ = pstore.create_order(
                order_type='topup', plan_id='topup-20', target_tenant_id='friend',
                client_ip='203.0.113.11', alipay_client=ali_client,
            )
            bad_amt_notify = _sign_alipay_notify({
                'app_id': '2021000123456789', 'seller_id': '2088102146225135',
                'out_trade_no': o_bad['order_id'], 'trade_no': '2026112922001488888888888888',
                'trade_status': 'TRADE_SUCCESS', 'total_amount': '1.00',
            }, ali_priv)
            st, body = papp.handle_alipay_notify('110.75.1.1', bad_amt_notify)
            self.assertEqual((st, body), (200, b'success'))
            self.assertEqual(store.check_account_access(vkey, require_active=True)['balance'], 20.0)
            with closing(store._connect()) as conn:
                st_bad = conn.execute('SELECT status FROM payment_orders WHERE order_id=?', (o_bad['order_id'],)).fetchone()[0]
            self.assertEqual(st_bad, 'needs_review')

            # 7. Instance change / frozen / purge protection: old order MUST NOT credit recreated same-name tenant!
            o_gen, _ = pstore.create_order(
                order_type='topup', plan_id='starter-30d', target_tenant_id='friend',
                client_ip='203.0.113.12', alipay_client=ali_client,
            )
            # Freeze friend -> confirming o_gen moves to needs_review without unfreezing or crediting!
            store.set_status('friend', 'frozen')
            res_frozen = pstore.confirm_payment(
                o_gen['order_id'], provider_mode='alipay_prod', provider_env='prod',
                provider_trade_no='2026112922001477777777777777', amount_cents=1490, source='alipay_notify',
            )
            self.assertTrue(res_frozen['needs_review'])
            self.assertEqual(store.usage_report('friend')['accounts'][0]['status'], 'frozen')
            self.assertEqual(store.usage_report('friend')['accounts'][0]['balance'], 20.0)

            # Purge friend & recreate with NEW instance_id -> payment records survive purge & old order cannot credit!
            store.set_status('friend', 'active')
            o_recreate, _ = pstore.create_order(
                order_type='topup', plan_id='topup-20', target_tenant_id='friend',
                client_ip='203.0.113.13', alipay_client=ali_client,
            )
            with closing(store._connect()) as conn:
                conn.execute("DELETE FROM billing_accounts WHERE tenant_id='friend'")
            # Verify payment_orders / receipts / entitlement_grants SURVIVED purge!
            with closing(store._connect()) as conn:
                self.assertGreaterEqual(conn.execute('SELECT COUNT(*) FROM payment_orders').fetchone()[0], 4)
                self.assertGreaterEqual(conn.execute('SELECT COUNT(*) FROM payment_receipts').fetchone()[0], 3)
                self.assertEqual(conn.execute('SELECT COUNT(*) FROM entitlement_grants').fetchone()[0], 1)
            new_vkey = 'pa-vk-' + 'b' * 40
            store.upsert_account('friend', virtual_key=new_vkey, instance_id='9999888877776666')
            res_mismatch = pstore.confirm_payment(
                o_recreate['order_id'], provider_mode='alipay_prod', provider_env='prod',
                provider_trade_no='2026112922001466666666666666', amount_cents=2000, source='alipay_notify',
            )
            self.assertTrue(res_mismatch['needs_review'])
            self.assertEqual(store.usage_report('friend')['accounts'][0]['balance'], 0.0)

            # 8. Manual QR mode: approve with unique receipt_ref, idempotent replay, reject reused receipt_ref!
            alipay.save_alipay_config(
                bdir,
                mode='manual_qr',
                public_domain='paytest.openagent.org',
                manual_qr_payload='https://qr.alipay.com/fkx1234567890abcdef',
                manual_payee_name='测试收款',
            )
            m1, _ = pstore.create_order(order_type='topup', plan_id='topup-20', target_tenant_id='friend', client_ip='203.0.113.20')
            m2, _ = pstore.create_order(order_type='topup', plan_id='topup-20', target_tenant_id='friend', client_ip='203.0.113.21')
            r1 = pstore.approve_manual_order(m1['order_id'], receipt_ref='ALI-MANUAL-001', amount_cents=2000, operator_note='核实到账')
            self.assertTrue(r1['ok'])
            self.assertFalse(r1['already_confirmed'])
            # Replay same receipt on same order -> idempotent!
            r1_dup = pstore.approve_manual_order(m1['order_id'], receipt_ref='ALI-MANUAL-001', amount_cents=2000)
            self.assertTrue(r1_dup['ok'])
            self.assertTrue(r1_dup['already_confirmed'])
            self.assertEqual(store.usage_report('friend')['accounts'][0]['balance'], 20.0)
            # Reusing same receipt_ref on a DIFFERENT order MUST be rejected!
            with self.assertRaises(pstore_mod.PaymentConflictError):
                pstore.approve_manual_order(m2['order_id'], receipt_ref='ALI-MANUAL-001', amount_cents=2000)
            # Official order cannot be manually approved!
            with self.assertRaises(pstore_mod.PaymentConflictError):
                pstore.approve_manual_order(o_bad['order_id'], receipt_ref='ALI-MANUAL-999', amount_cents=2000)


class TestSelfServeProvisioningCapacityAndOneTimeClaim(unittest.TestCase):
    """PA-125: Atomic capacity slots, stale snapshot/expiry/late pay, crash-safe dual-worker provisioner & atomic one-time AEAD claim."""

    def test_capacity_slots_crash_recovery_lease_expiry_and_atomic_onetime_claim(self):
        clock = _MutableClock()
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / 'tenants-root'
            owner_dir = Path(td) / 'owner-state'
            (owner_dir / 'runtime').mkdir(parents=True, mode=0o700)
            https_env = owner_dir / 'https.env'
            https_env.write_text(f'PA_PUBLIC_DOMAIN=shop.openagent.org\nPA_DATA_DIR={owner_dir}\n', encoding='utf-8')
            os.chmod(https_env, 0o600)

            tenants.billing_init(
                root,
                base_url='https://api.deepseek.com/v1',
                model='deepseek-chat',
                api_key='sk-synthetic-master-000000000000000000000000',
                offline=True,
            )
            tenants.pay_init(
                root,
                mode='manual_qr',
                public_domain='shop.openagent.org',
                manual_qr_payload='https://qr.alipay.com/fkx9876543210',
                max_active_tenants=1,
                offline=True,
            )
            bdir = root / 'billing'
            store = bg.BillingStore(bdir, clock=clock)
            pstore = pstore_mod.PaymentStore(store, order_ttl_seconds=900, claim_ttl_seconds=1800)
            # Refresh capacity snapshot aligned with test clock!
            pstore.sync_capacity(max_active_tenants=1, current_tenant_ids=[], headroom_ok=True, provisioner_enabled=True)

            # 1. Last slot contention: 5 concurrent new_tenant checkouts + 1 manual reserve -> AT MOST 1 wins!
            barrier = threading.Barrier(6)

            def race_slot(idx: int):
                barrier.wait()
                try:
                    if idx == 0:
                        pstore.reserve_manual_slot('manual-race-slot')
                        return ('manual', 'ok')
                    o, sec = pstore.create_order(order_type='new_tenant', plan_id='starter-30d', client_ip=f'198.51.100.{idx}')
                    return ('order', o['order_id'], sec)
                except pstore_mod.CapacityFullError:
                    return ('full',)

            with ThreadPoolExecutor(max_workers=6) as ex:
                outcomes = list(ex.map(race_slot, range(6)))
            winners = [x for x in outcomes if x[0] != 'full']
            self.assertEqual(len(winners), 1)
            if winners[0][0] == 'manual':
                pstore.release_manual_slot('manual-race-slot')
            else:
                pstore.cancel_order(winners[0][1])

            # 2. Stale capacity snapshot blocks new_tenant (503) while existing tenant topup STILL works!
            pstore.sync_capacity(max_active_tenants=1, current_tenant_ids=[], headroom_ok=True, provisioner_enabled=True)
            store.upsert_account('alice', virtual_key='pa-vk-' + 'c' * 40, instance_id='1111222233334444')
            clock.advance(200)  # > 180s max_capacity_age_seconds
            with self.assertRaises(pstore_mod.CapacityFullError):
                pstore.create_order(order_type='new_tenant', plan_id='starter-30d', client_ip='198.51.100.50')
            topup_ok, _ = pstore.create_order(order_type='topup', plan_id='topup-20', target_tenant_id='alice', client_ip='198.51.100.50')
            self.assertEqual(topup_ok['status'], 'pending_payment')
            pstore.cancel_order(topup_ok['order_id'])

            # 3. 15-min expiry releases slot, and late payment becomes `paid_late_review` without overselling!
            pstore.sync_capacity(max_active_tenants=1, current_tenant_ids=[], headroom_ok=True, provisioner_enabled=True)
            o_exp, _ = pstore.create_order(order_type='new_tenant', plan_id='starter-30d', client_ip='198.51.100.51')
            clock.advance(905)
            pstore.sync_capacity(max_active_tenants=1, current_tenant_ids=[], headroom_ok=True, provisioner_enabled=True)
            # Slot released -> new buyer succeeds!
            o_buy, sec_buy = pstore.create_order(order_type='new_tenant', plan_id='starter-30d', client_ip='198.51.100.52')
            # Late payment on expired order -> recorded as paid_late_review!
            late_res = pstore.approve_manual_order(o_exp['order_id'], receipt_ref='LATE-REF-001', amount_cents=1490)
            self.assertTrue(late_res['late_payment'])
            self.assertEqual(late_res['order']['status'], 'paid_late_review')

            # 4. Approve o_buy -> test crash recovery at EVERY provisioning stage + expired worker lease rejection!
            app_res = pstore.approve_manual_order(o_buy['order_id'], receipt_ref='BUY-REF-001', amount_cents=1490)
            self.assertEqual(app_res['order']['status'], 'paid_pending_provision')

            # Also verify a sandbox order CANNOT be claimed in manual/prod mode!
            with closing(store._connect()) as conn:
                conn.execute(
                    '''INSERT INTO payment_orders(
                        order_id, order_type, provider_mode, provider_env, status, plan_id, plan_snapshot_json,
                        currency, price_cents, order_secret_hash, created_at, expires_at, updated_at
                    ) VALUES ('PASANDBOX0001', 'new_tenant', 'alipay_sandbox', 'sandbox', 'paid_pending_provision',
                              'starter-30d', '{}', 'CNY', 1990, '00', '2026-01-01T00:00:00+00:00',
                              '2026-01-01T01:00:00+00:00', '2026-01-01T00:00:00+00:00')'''
                )

            # Test lease expiry & stale worker rejection directly on PaymentStore first.
            l1 = pstore.claim_provision_lease('worker-stale', lease_seconds=30)
            self.assertTrue(l1['claimed'])
            self.assertEqual(l1['order']['order_id'], o_buy['order_id'])
            # Second concurrent worker gets nothing while lease is active!
            l_busy = pstore.claim_provision_lease('worker-2', lease_seconds=30)
            self.assertFalse(l_busy['claimed'])
            # Expire worker-stale's lease -> worker-2 claims gen 2, worker-stale is REJECTED!
            clock.advance(45)
            l2 = pstore.claim_provision_lease('worker-2', lease_seconds=180)
            self.assertTrue(l2['claimed'])
            self.assertEqual(l2['lease_gen'], 2)
            with self.assertRaises(pstore_mod.PaymentConflictError):
                pstore.save_provision_progress(
                    o_buy['order_id'], worker_id='worker-stale', lease_gen=1, stage='id_allocated',
                )
            pstore.fail_provision(o_buy['order_id'], worker_id='worker-2', lease_gen=2, error_message='reset_for_crash_test')

            # Now simulate crashes after id_allocated, tenant_created, billing_enabled, applied using real host provisioner!
            saved_billing_key = ''
            docker = _BillingApplyDocker(self, root, owner_dir)
            docker.domain = 'shop.openagent.org'

            # Crash 1: right after tenant_created (verify 'provisioning' tenant is NOT included in render_all!)
            def crash_after_create(stage, oid, tid, iid):
                if stage == 'tenant_created':
                    rend = tenants.render_all(root)
                    self.assertNotIn(tid, rend['active_tenants'])
                    raise tenants.TenantError('simulated crash after tenant_created')

            with mock.patch.object(tenants, '_run_cmd', side_effect=docker):
                with self.assertRaises(tenants.TenantError):
                    tenants.provision_one_pending_order(
                        root, https_env_file=https_env, owner_state_dir=owner_dir,
                        offline=True, post_stage_hook=crash_after_create,
                        verify_mcp_fn=lambda tid, rdir: None,
                    )

            # Crash 2: right after billing_enabled (capture billing.key so we verify retry does NOT rotate it!)
            def crash_after_billing(stage, oid, tid, iid):
                nonlocal saved_billing_key
                if stage == 'billing_enabled':
                    saved_billing_key = (root / 'tenants' / tid / 'config' / 'billing.key').read_text().strip()
                    raise tenants.TenantError('simulated crash after billing_enabled')

            with mock.patch.object(tenants, '_run_cmd', side_effect=docker):
                with self.assertRaises(tenants.TenantError):
                    tenants.provision_one_pending_order(
                        root, https_env_file=https_env, owner_state_dir=owner_dir,
                        offline=True, post_stage_hook=crash_after_billing,
                        verify_mcp_fn=lambda tid, rdir: None,
                    )
            self.assertTrue(saved_billing_key.startswith('pa-vk-'))

            # Final recovery run succeeds cleanly!
            with mock.patch.object(tenants, '_run_cmd', side_effect=docker):
                prov = tenants.provision_one_pending_order(
                    root, https_env_file=https_env, owner_state_dir=owner_dir,
                    offline=True, skip_firewall_check=True, skip_admission_check=True, verify_mcp_fn=lambda tid, rdir: None,
                )
            self.assertTrue(prov['provisioned'])
            tid = prov['tenant_id']
            iid = prov['instance_id']
            self.assertEqual(prov['mcp_url'], f'https://shop.openagent.org/t/{tid}/api/v1/mcp')
            # Verify billing.key was NOT rotated across crash retry and credit was granted EXACTLY ONCE (¥10.00)!
            self.assertEqual((root / 'tenants' / tid / 'config' / 'billing.key').read_text().strip(), saved_billing_key)
            acct = store.usage_report(tid)['accounts'][0]
            self.assertEqual(acct['balance'], 10.0)
            self.assertEqual(acct['instance_id'], iid)
            with closing(store._connect()) as conn:
                self.assertEqual(conn.execute('SELECT COUNT(*) FROM entitlement_grants WHERE order_id=?', (o_buy['order_id'],)).fetchone()[0], 1)

            # 5. Concurrent one-time claim: 8 threads race -> AT MOST 1 gets mcp.token; ciphertext wiped; secret never leaks!
            real_mcp_tok = (root / 'tenants' / tid / 'config' / 'mcp.token').read_text().strip()
            # Wrong secret rejected with 403
            with self.assertRaises(pstore_mod.PaymentError) as wctx:
                pstore.claim_activation(o_buy['order_id'], order_secret='wrong-' + 'x' * 32)
            self.assertEqual(wctx.exception.status, 403)
            # Topup order cannot be claimed
            with self.assertRaises(pstore_mod.PaymentError):
                pstore.claim_activation(topup_ok['order_id'], order_secret='any-' + 'x' * 32)

            claim_barrier = threading.Barrier(8)

            def race_claim(_):
                claim_barrier.wait()
                try:
                    return ('ok', pstore.claim_activation(o_buy['order_id'], order_secret=sec_buy))
                except pstore_mod.PaymentError as exc:
                    return ('err', exc.status, exc.code)

            with ThreadPoolExecutor(max_workers=8) as ex:
                c_results = list(ex.map(race_claim, range(8)))
            c_ok = [r for r in c_results if r[0] == 'ok']
            c_err = [r for r in c_results if r[0] == 'err']
            self.assertEqual(len(c_ok), 1)
            self.assertEqual(len(c_err), 7)
            self.assertTrue(all(r[1] == 410 and r[2] == 'already_claimed' for r in c_err))
            self.assertEqual(c_ok[0][1]['mcp_token'], real_mcp_tok)
            self.assertEqual(c_ok[0][1]['mcp_url'], f'https://shop.openagent.org/t/{tid}/api/v1/mcp')

            # Ciphertext & nonce MUST be wiped to '' in SQLite!
            with closing(store._connect()) as conn:
                crow = conn.execute(
                    'SELECT activation_ciphertext_b64, activation_nonce_b64, activation_claimed_at FROM payment_orders WHERE order_id=?',
                    (o_buy['order_id'],),
                ).fetchone()
            self.assertEqual(crow['activation_ciphertext_b64'], '')
            self.assertEqual(crow['activation_nonce_b64'], '')
            self.assertTrue(bool(crow['activation_claimed_at']))

            # Re-running complete_provision CANNOT resurrect an already claimed order!
            with self.assertRaises(pstore_mod.PaymentConflictError) as rctx:
                pstore.complete_provision(
                    o_buy['order_id'], worker_id='worker-x', lease_gen=99,
                    tenant_id=tid, instance_id=iid, mcp_url=prov['mcp_url'], mcp_token=real_mcp_tok,
                )
            self.assertEqual(rctx.exception.code, 'already_claimed')

            # Canary leak check: neither mcp_token nor order_secret appear in registry/orders/rendered configs!
            rend = tenants.render_all(root)
            for inspect_path in (
                root / 'registry.json',
                Path(rend['caddyfile']),
                Path(rend['tenants_compose']),
                Path(rend['https_override']),
            ):
                blob = inspect_path.read_text(encoding='utf-8')
                self.assertNotIn(real_mcp_tok, blob)
                self.assertNotIn(sec_buy, blob)
            orders_json = json.dumps(pstore.list_orders())
            self.assertNotIn(real_mcp_tok, orders_json)
            self.assertNotIn(sec_buy, orders_json)

            # 6. Activation TTL expiry (30 min): expired ciphertext is WIPED and cannot be claimed or resurrected!
            pstore.sync_capacity(max_active_tenants=3, current_tenant_ids=[tid], headroom_ok=True, provisioner_enabled=True)
            o_ttl, sec_ttl = pstore.create_order(order_type='new_tenant', plan_id='starter-30d', client_ip='198.51.100.60')
            pstore.approve_manual_order(o_ttl['order_id'], receipt_ref='BUY-REF-TTL', amount_cents=1490)
            with mock.patch.object(tenants, '_run_cmd', side_effect=docker):
                prov2 = tenants.provision_one_pending_order(
                    root, https_env_file=https_env, owner_state_dir=owner_dir,
                    offline=True, skip_firewall_check=True, skip_admission_check=True, verify_mcp_fn=lambda t, r: None,
                )
            self.assertTrue(prov2['provisioned'])
            # Advance 35 minutes past 30-min claim TTL -> claim MUST fail 410 & wipe ciphertext!
            clock.advance(2100)
            with self.assertRaises(pstore_mod.PaymentError) as exp_ctx:
                pstore.claim_activation(o_ttl['order_id'], order_secret=sec_ttl)
            self.assertEqual((exp_ctx.exception.status, exp_ctx.exception.code), (410, 'activation_expired'))
            with closing(store._connect()) as conn:
                erow = conn.execute(
                    'SELECT activation_ciphertext_b64, activation_nonce_b64 FROM payment_orders WHERE order_id=?',
                    (o_ttl['order_id'],),
                ).fetchone()
            self.assertEqual((erow['activation_ciphertext_b64'], erow['activation_nonce_b64']), ('', ''))

            # 7. Unowned existing directory collision during provisioning MUST stop & flag needs_review!
            pstore.sync_capacity(max_active_tenants=4, current_tenant_ids=[tid, prov2['tenant_id']], headroom_ok=True, provisioner_enabled=True)
            o_col, _ = pstore.create_order(order_type='new_tenant', plan_id='starter-30d', client_ip='198.51.100.61')
            pstore.approve_manual_order(o_col['order_id'], receipt_ref='BUY-REF-COL', amount_cents=1490)
            # Pre-seed a rogue unowned directory matching the order's target_tenant_id.
            rogue_tid = 'u-deadbeef'
            (root / 'tenants' / rogue_tid).mkdir(parents=True, mode=0o700)
            with closing(store._connect()) as conn:
                conn.execute(
                    "UPDATE payment_orders SET target_tenant_id=?, target_instance_id=? WHERE order_id=?",
                    (rogue_tid, 'abababababababab', o_col['order_id']),
                )
            with self.assertRaises(tenants.TenantError):
                tenants.provision_one_pending_order(
                    root, https_env_file=https_env, owner_state_dir=owner_dir,
                    offline=True, skip_firewall_check=True, skip_admission_check=True, verify_mcp_fn=lambda t, r: None,
                )
            with closing(store._connect()) as conn:
                c_status = conn.execute('SELECT status FROM payment_orders WHERE order_id=?', (o_col['order_id'],)).fetchone()[0]
            self.assertEqual(c_status, 'needs_review')


class TestPaymentNetworkIsolationBackupAndPackaging(unittest.TestCase):
    """PA-126: 8790/8791 port isolation, spoofed headers, query coalescing, zero-tenant cold start, backup exclusion & QR packaging."""

    def test_dual_port_isolation_caddy_headers_zero_tenant_coldstart_backup_and_qr_packaging(self):
        app_priv, _ = _gen_rsa_pair()
        ali_priv, ali_pub = _gen_rsa_pair()
        clock = _MutableClock()

        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / 'tenants-root'
            owner_dir = Path(td) / 'owner-state'
            (owner_dir / 'runtime').mkdir(parents=True, mode=0o700)
            https_env = owner_dir / 'https.env'
            https_env.write_text(f'PA_PUBLIC_DOMAIN=shop.openagent.org\nPA_DATA_DIR={owner_dir}\n', encoding='utf-8')
            os.chmod(https_env, 0o600)

            # 1. Start BOTH servers (8790 internal billing & 8791 public pay portal) and verify strict route/method matrix!
            bdir = root / 'billing'
            bdir.mkdir(parents=True, mode=0o700)
            bg.save_upstream_config(
                bdir, base_url='http://127.0.0.1:18080/v1', model='test-model',
                api_key='sk-synthetic-master-000000000000000000000000', allow_loopback_http=True,
            )
            alipay.save_alipay_config(
                bdir, mode='alipay_sandbox', public_domain='shop.openagent.org',
                app_id='2021000123456789', app_private_key_pem=app_priv, alipay_public_key_pem=ali_pub,
            )
            pstore_mod.ensure_default_plans(bdir, clock=clock)
            pstore_mod.ensure_claim_seal_key(bdir, clock=clock)

            bapp = bg.BillingGatewayApp(bdir, allow_loopback_upstream=True, clock=clock)
            pstore = pstore_mod.PaymentStore(bapp.store)
            pstore.sync_capacity(max_active_tenants=5, current_tenant_ids=[], headroom_ok=True, provisioner_enabled=True)

            query_calls = 0

            def fake_ali(url: str, body: bytes, headers: dict[str, str], timeout: float) -> tuple[int, bytes]:
                nonlocal query_calls
                self.assertEqual(url, 'https://openapi-sandbox.dl.gateway.alipaydev.com/gateway.do')
                parsed = {k: v[0] for k, v in parse_qs(body.decode('utf-8'), keep_blank_values=True).items()}
                biz = json.loads(parsed['biz_content'])
                if parsed['method'] == 'alipay.trade.precreate':
                    return 200, _sign_alipay_sync_response(
                        'alipay_trade_precreate_response',
                        {'code': '10000', 'out_trade_no': biz['out_trade_no'], 'qr_code': 'https://qr.alipay.com/sandbox123'},
                        ali_priv,
                    )
                query_calls += 1
                return 200, _sign_alipay_sync_response(
                    'alipay_trade_query_response',
                    {'code': '40004', 'sub_code': 'ACQ.TRADE_NOT_EXIST'},
                    ali_priv,
                )

            papp = pay_http.PayPortalApp(
                pstore,
                trusted_proxy_cidrs=('172.29.250.0/24',),
                enforce_trusted_peer=True,
                query_min_interval_s=5.0,
                alipay_transport=fake_ali,
                clock_mono=clock.monotonic,
            )
            bsrv = bg.BillingGatewayServer(('127.0.0.1', 0), bapp)
            psrv = pay_http.PayPortalServer(('127.0.0.1', 0), papp)
            t1 = threading.Thread(target=bsrv.serve_forever, daemon=True)
            t2 = threading.Thread(target=psrv.serve_forever, daemon=True)
            t1.start()
            t2.start()
            try:
                bport = bsrv.server_address[1]
                pport = psrv.server_address[1]

                # Port 8790 MUST reject /pay*, Transfer-Encoding & unknown methods pre-body!
                self.assertEqual(_http_raw('127.0.0.1', bport, 'GET', '/health')[0], 200)
                self.assertEqual(_http_raw('127.0.0.1', bport, 'GET', '/pay')[0], 404)
                self.assertEqual(_http_raw('127.0.0.1', bport, 'POST', '/pay/alipay/notify', body=b'x=1')[0], 404)
                self.assertEqual(_http_raw('127.0.0.1', bport, 'DELETE', '/v1/models')[0], 405)
                self.assertEqual(
                    _http_raw('127.0.0.1', bport, 'POST', '/v1/chat/completions', body=b'{}', headers={'Transfer-Encoding': 'chunked'})[0],
                    400,
                )

                # Port 8791 MUST reject /v1/*, Transfer-Encoding & unknown methods pre-body!
                self.assertEqual(_http_raw('127.0.0.1', pport, 'GET', '/health')[0], 200)
                self.assertEqual(_http_raw('127.0.0.1', pport, 'GET', '/v1/models')[0], 404)
                self.assertEqual(_http_raw('127.0.0.1', pport, 'POST', '/v1/chat/completions', body=b'{}')[0], 404)
                self.assertEqual(_http_raw('127.0.0.1', pport, 'PUT', '/pay/api/orders', body=b'{}')[0], 405)
                self.assertEqual(
                    _http_raw('127.0.0.1', pport, 'POST', '/pay/api/orders', body=b'{}', headers={'Transfer-Encoding': 'chunked'})[0],
                    400,
                )

                # GET /pay sets strict no-store, no-referrer, X-Frame-Options: DENY & CSP nonce!
                st, hdrs, html_bytes = _http_raw('127.0.0.1', pport, 'GET', '/pay')
                self.assertEqual(st, 200)
                self.assertEqual(hdrs.get('cache-control'), 'no-store')
                self.assertEqual(hdrs.get('referrer-policy'), 'no-referrer')
                self.assertEqual(hdrs.get('x-frame-options'), 'DENY')
                self.assertIn("script-src 'nonce-", hdrs.get('content-security-policy', ''))
                self.assertIn(b'Authorization', html_bytes)

                # Spoofed X-Forwarded-For is ignored; duplicate X-PA-Client-IP is rejected; untrusted peer cannot spoof!
                self.assertEqual(papp.resolve_client_ip('198.51.100.9', {'X-PA-Client-IP': '1.2.3.4', 'X-Forwarded-For': '5.6.7.8'}), '198.51.100.9')
                self.assertEqual(papp.resolve_client_ip('172.29.250.2', {'X-PA-Client-IP': '203.0.113.77', 'X-Forwarded-For': '5.6.7.8'}), '203.0.113.77')

                # Create order & rapid-poll 5 times within 1s -> upstream alipay.trade.query called ONLY ONCE (coalesced/backoff)!
                st, _, raw = _http_raw(
                    '127.0.0.1', pport, 'POST', '/pay/api/orders',
                    body=json.dumps({'order_type': 'new_tenant', 'plan_id': 'starter-30d'}).encode('utf-8'),
                    headers={'Content-Type': 'application/json', 'X-PA-Client-IP': '203.0.113.88'},
                )
                self.assertEqual(st, 201)
                created = json.loads(raw.decode('utf-8'))
                # Verify rendered QR PNG bytes are valid PNG!
                qr_png = base64.b64decode(created['qr_png_base64'])
                self.assertTrue(qr_png.startswith(b'\x89PNG\r\n\x1a\n'))
                oid = created['order']['order_id']
                osec = created['order_secret']
                for _ in range(5):
                    pst, _, _ = _http_raw(
                        '127.0.0.1', pport, 'GET', f'/pay/api/orders/{oid}',
                        headers={'X-Order-Secret': osec, 'X-PA-Client-IP': '203.0.113.88'},
                    )
                    self.assertEqual(pst, 200)
                self.assertEqual(query_calls, 1)
                clock.advance(6.0)
                pst, _, _ = _http_raw(
                    '127.0.0.1', pport, 'GET', f'/pay/api/orders/{oid}',
                    headers={'X-Order-Secret': osec, 'X-PA-Client-IP': '203.0.113.88'},
                )
                self.assertEqual(pst, 200)
                self.assertEqual(query_calls, 2)
            finally:
                bsrv.shutdown()
                bsrv.server_close()
                psrv.shutdown()
                psrv.server_close()

    def test_payment_packaging_backup_and_rendered_contracts(self):
        with tempfile.TemporaryDirectory() as td:
            # Render and validate the same zero-tenant deployment model shipped in the release.
            troot2 = Path(td) / 'tenants-zero'
            tenants.billing_init(
                troot2, base_url='https://api.deepseek.com/v1', model='deepseek-chat',
                api_key='sk-synthetic-master-000000000000000000000000', offline=True,
            )
            tenants.pay_init(
                troot2, mode='manual_qr', public_domain='shop.openagent.org',
                manual_qr_payload='https://qr.alipay.com/fkx0000000001', max_active_tenants=4, offline=True,
            )
            reg2 = tenants.load_registry(troot2)
            bcfg2 = reg2['billing']
            caddy_txt = tenants.render_caddyfile([], pay_enabled=True)
            self.assertLess(caddy_txt.index('@bad_uri'), caddy_txt.index('@pay_portal'))
            self.assertLess(caddy_txt.index('@pay_portal'), caddy_txt.index('@unknown_tenant'))
            self.assertIn('reverse_proxy pa-billing-pay:8791', caddy_txt)
            self.assertIn('header_up -X-Forwarded-For', caddy_txt)
            self.assertIn('header_up X-PA-Client-IP {remote_host}', caddy_txt)

            tcomp_raw = tenants.render_tenants_compose(troot2, [], billing_cfg=bcfg2)
            tcomp = tenants._validate_tenants_compose_model(tcomp_raw, tenants_root=troot2, active_tenants=[], billing_cfg=bcfg2)
            self.assertEqual(set(tcomp['services']), {tenants.BILLING_SERVICE_NAME, tenants.PAY_PORTAL_SERVICE_NAME})
            self.assertEqual(set(tcomp['networks']), {'billing_egress', 'billing_ingress'})
            self.assertNotIn('billing_ingress', tcomp['services'][tenants.BILLING_SERVICE_NAME]['networks'])
            self.assertEqual(tcomp['services'][tenants.PAY_PORTAL_SERVICE_NAME]['networks']['billing_ingress']['ipv4_address'], '172.29.250.11')

            https_ov = json.loads(tenants.render_https_override_compose(troot2 / 'generated', [], pay_enabled=True))
            self.assertIn('billing_ingress', https_ov['services']['https-gateway']['networks'])
            self.assertNotIn('billing_egress', https_ov['services']['https-gateway']['networks'])

            # Firewall rules permit bridged 8765 & 8790 ONLY (8791 MUST NOT be allowed for tenants!).
            fw = tenants.render_firewall_rules()
            self.assertIn('--dport 8790 -j RETURN', fw)
            self.assertNotIn('8791', fw)

            # Disabling pay removes billing_ingress cleanly while keeping managed /v1 intact!
            tenants.pay_disable(troot2)
            reg2_off = tenants.load_registry(troot2)
            tcomp_off = json.loads(tenants.render_tenants_compose(troot2, [], billing_cfg=reg2_off['billing']))
            self.assertEqual(tcomp_off['services'], {})

            # 3. Backup negative tests: payment/billing files rejected from owner/tenant archives & non-standard roots!
            for forbidden_member in (
                'runtime/alipay.json', 'runtime/plans.json', 'runtime/claim_seal.key',
                'runtime/capacity.json', 'runtime/upstream.json', 'runtime/billing.key',
                'runtime/billing.sqlite3', 'runtime/billing.sqlite3-wal', 'runtime/billing.sqlite3-shm',
            ):
                self.assertFalse(backup.is_allowed_archive_member(forbidden_member, tenant=False), forbidden_member)
                self.assertFalse(backup.is_allowed_archive_member(forbidden_member, tenant=True), forbidden_member)

            nonstd_pay = Path(td) / 'custom-payment-vault'
            nonstd_pay.mkdir(mode=0o700)
            (nonstd_pay / 'alipay.json').write_text('{}\n', encoding='utf-8')
            with self.assertRaises(backup.BackupError):
                backup._check_backup_markers(nonstd_pay / 'subrestore', None)
            with self.assertRaises(backup.BackupError):
                backup._check_backup_markers(nonstd_pay, 'alice')

            # 4. Feature guard, zero server/ imports in ops/tenants.py & ops/qr_render.py, packaging & deploy gate!
            for mod_path in (REPO_ROOT / 'ops' / 'tenants.py', REPO_ROOT / 'ops' / 'qr_render.py'):
                tree = ast.parse(mod_path.read_text(encoding='utf-8'))
                for node in ast.walk(tree):
                    if isinstance(node, ast.Import):
                        for alias in node.names:
                            self.assertFalse(alias.name.startswith(('server', 'bridge')), f'{mod_path}: {alias.name}')
                    elif isinstance(node, ast.ImportFrom) and node.module:
                        self.assertFalse(node.module.startswith(('server', 'bridge')), f'{mod_path}: {node.module}')

            for protected in (
                'server/net_security.py',
                'server/alipay_client.py',
                'server/payment_store.py',
                'server/pay_http.py',
                'ops/pa-tenant-provisioner.service',
                'tests/test_alipay_payment.py',
            ):
                self.assertIn(protected, feature_guard.FORBIDDEN_EXACT_FILES)
                ok, _ = feature_guard.is_path_allowed(protected)
                self.assertFalse(ok)

            self.assertIn('ops/qr_render.py', (REPO_ROOT / 'Dockerfile').read_text(encoding='utf-8'))
            self.assertIn('!ops/qr_render.py', (REPO_ROOT / '.dockerignore').read_text(encoding='utf-8'))
            self.assertTrue(qr_render.render_png_bytes('https://qr.alipay.com/pkgcheck', scale=4).startswith(b'\x89PNG\r\n\x1a\n'))
            unit = (REPO_ROOT / 'ops/pa-tenant-provisioner.service').read_text()
            command, = [line.removeprefix('ExecStart=') for line in unit.splitlines() if line.startswith('ExecStart=')]
            executable, isolated, script, *args = shlex.split(command)
            self.assertEqual((Path(executable).name, isolated, Path(script).name), ('python3', '-I', 'tenants.py'))
            self.assertTrue((REPO_ROOT / 'ops' / Path(script).name).is_file())
            # Parse the shipped service argv with the real host CLI; substitute only the filesystem roots.
            args[args.index('--tenants-dir') + 1] = str(troot2)
            args[args.index('--owner-state-dir') + 1] = str(Path(td) / 'owner')
            with mock.patch.object(tenants, 'provision_loop', return_value={'ok': True}) as loop, mock.patch('builtins.print'):
                self.assertEqual(tenants.main(args), 0)
                self.assertEqual(loop.call_args.kwargs['interval_seconds'], 2)
                self.assertFalse(loop.call_args.kwargs['skip_firewall_check'])


class TestPaymentInputBoundaries(unittest.TestCase):
    def test_checkout_palette_contrast(self):
        parser = _StrictCspParser()
        parser.feed(pay_http._render_pay_html('fixture').decode())
        parser.close()
        colors = dict(re.findall(r'--([\w-]+):\s*#([0-9a-fA-F]{6})\b', parser.blocks['style']))

        def luminance(name):
            rgb = [channel / 255 for channel in bytes.fromhex(colors[name])]
            linear = [v / 12.92 if v <= 0.04045 else ((v + 0.055) / 1.055) ** 2.4 for v in rgb]
            return sum(v * weight for v, weight in zip(linear, (0.2126, 0.7152, 0.0722)))

        for fg, bg, minimum in (
            ('muted', 'surface-soft', 4.5), ('muted', 'sky-bg', 4.5), ('text-2', 'surface-soft', 4.5),
            ('surface', 'brand', 4.5), ('surface', 'cyan-deep', 4.5),
            ('surface', 'mint-btn', 4.5), ('surface', 'mint-text', 4.5),
            ('cyan-deep', 'sky-bg', 4.5), ('mint-text', 'mint-bg', 4.5),
            ('warn-text', 'warn-bg', 4.5), ('err-text', 'err-bg', 4.5),
            ('control-border', 'surface-soft', 3), ('cyan-deep', 'surface-soft', 3),
        ):
            with self.subTest(foreground=fg, background=bg):
                low, high = sorted((luminance(fg), luminance(bg)))
                self.assertGreaterEqual((high + 0.05) / (low + 0.05), minimum)

    def test_checkout_parser_rejects_resource_and_markup_regressions(self):
        for css in ('background:url(http://example.invalid/a)', "src: URL( 'HTTPS://example.invalid/font' )",
                    'background:url( "//example.invalid/image" )', '@import "theme.css";',
                    '@IMPORT url(https://example.invalid/style);'):
            with self.subTest(css=css), self.assertRaisesRegex(ValueError, 'external CSS URL'):
                parser = _StrictCspParser()
                parser.feed('<style>' + css + '</style>')
                parser.close()
        for html in ('<div STYLE=""></div>', '<button OnClick="handler()"></button>',
                     '<link href=" //example.invalid/style">', '<script src="other.js"></script>',
                     '<style nonce="first" nonce="second"></style>', '<div id="a"><span id="a"></span></div>',
                     '<div><span></div>', '<div>', '<img alt="QR">'):
            with self.subTest(html=html), self.assertRaises(ValueError):
                parser = _StrictCspParser()
                parser.feed(html)
                parser.close()
        parser = _StrictCspParser()
        parser.feed('<style>/* @import was removed */ .icon {filter:url(#local)}</style>')
        parser.feed('<script>const docs = "url(https://example.invalid/)";</script>')
        parser.close()

    def test_checkout_plan_activation_qr_modes_and_repeat_copy(self):
        parser = _StrictCspParser()
        parser.feed(pay_http._render_pay_html('fixture').decode())
        parser.close()
        # Run the shipped listeners with the same offline Node runtime as the frontend gate.
        harness = r"""
const assert = require('node:assert/strict');
const page = JSON.parse(require('node:fs').readFileSync(0, 'utf8'));

class Element {
  constructor(tag) {
    this.tag = tag;
    this.children = [];
    this.attrs = {};
    this.classList = new Set();
    this.classList.remove = this.classList.delete;
    this.classList.toggle = (name, enabled) => enabled ? this.classList.add(name) : this.classList.delete(name);
    this.textContent = '';
  }
  append(...nodes) { this.children.push(...nodes); }
  appendChild(node) { this.append(node); }
  replaceChildren(...nodes) { this.children = nodes; }
  prepend(node) { this.children.unshift(node); node.parentElement = this; }
  remove() { this.parentElement.children = this.parentElement.children.filter(node => node !== this); }
  querySelector(tag) { return this.children.find(node => node.tag === tag); }
  setAttribute(key, value) { this.attrs[key] = value; }
  set className(names) {
    this.classList.clear();
    for (const name of names.split(/\s+/).filter(Boolean)) this.classList.add(name);
  }
  get className() { return [...this.classList].join(' '); }
  addEventListener(type, fn) { this[type] = fn; }
  focus() { document.activeElement = this; }
}
const elements = Object.fromEntries(page.ids.map(id => [id, new Element()]));
const document = {getElementById: id => elements[id], createElement: tag => new Element(tag)};
const plans = [
  {id:'rich', name:'套餐一', credit_amount:10, extend_days:7, description:'说明'},
  {id:'bare', name:'套餐二', description:'  '},
].map(p => ({...p, order_types:['new_tenant'], price_cny:'10.00'}));
const orders = [];
let providerMode = 'alipay_sandbox';
let order;
let nextPoll;
let nextNotify;
const notices = [];
function response(body) { return {ok:true, json:async () => body}; }
function deferred() {
  let resolve;
  const promise = new Promise(r => { resolve = r; });
  return {promise, resolve};
}
async function fetch(url, options) {
  if (url === '/pay/api/catalog') {
    return {ok:true, json:async () => ({ok:true, plans, new_tenant_available:true})};
  }
  if (url === '/pay/api/orders') {
    orders.push(JSON.parse(options.body));
    order = {order_id:'synthetic-' + orders.length, status:'pending_payment', provider_mode:providerMode};
    return response({ok:true, order:{...order}, order_secret:order.order_id + '-secret', qr_png_base64:'synthetic-png'});
  }
  assert.equal(options.headers['X-Order-Secret'], order.order_id + '-secret');
  if (url.endsWith('/notify-paid')) {
    assert.equal(url, '/pay/api/orders/' + order.order_id + '/notify-paid');
    assert.equal(options.method, 'POST');
    notices.push(JSON.parse(options.body));
    order = {...order, manual_review_requested:true, manual_review_status:'pending'};
    return nextNotify ? nextNotify.promise : response({ok:true, order:{...order}});
  }
  assert.equal(url, '/pay/api/orders/' + order.order_id);
  return nextPoll ? nextPoll.promise : response({ok:true, order:{...order}, qr_png_base64:'synthetic-png'});
}
const copies = [];
const timers = new Map();
let poll;
function setTimeout(fn, ms) { timers.set(fn, ms); return fn; }
elements.copyUrlBtn.textContent = '复制 URL';
elements.copyAuthBtn.textContent = '复制 Bearer';
require('node:vm').runInNewContext(page.script, {
  document, fetch, navigator:{clipboard:{writeText:async text => copies.push(text)}},
  setTimeout, clearTimeout:timer => timers.delete(timer),
  setInterval(fn, ms) { assert.equal(ms, 3000); poll = fn; return fn; },
  clearInterval() { poll = null; },
});
async function check() {
  await new Promise(resolve => setImmediate(resolve)); // allow the catalog and its JSON to resolve
  const grid = elements.plansGrid;
  const [rich, bare] = grid.children;
  function checkSpans(el) {
    for (const child of el.children) {
      assert.equal(child.tag, 'span');
      checkSpans(child);
    }
  }
  for (const btn of [rich, bare]) {
    assert.equal(btn.tag, 'button');
    assert.equal(btn.type, 'button');
    checkSpans(btn);
  }
  assert.deepEqual(rich.children.map(el => el.className), ['plan-top','plan-price','plan-tags','plan-desc']);
  assert.deepEqual(bare.children.map(el => el.className), ['plan-top','plan-price']);
  assert.equal(rich.attrs['aria-pressed'], 'true');
  bare.focus();
  bare.click(); // native button activation dispatches click for pointer, Enter and Space
  const selected = grid.children.filter(el => el.attrs['aria-pressed'] === 'true');
  assert.deepEqual(selected, [document.activeElement]);
  assert.equal(rich.attrs['aria-pressed'], 'false');
  await elements.submitBtn.click();
  assert.deepEqual(orders, [{order_type:'new_tenant', plan_id:'bare'}]);
  const generated = elements.qrWrap.querySelector('img');
  assert.ok(generated.classList.has('generated-qr'));
  assert.ok(generated.alt && generated.src.startsWith('data:image/png;base64,'));
  elements.backBtn.click();
  assert.ok(!elements.qrWrap.querySelector('img'));
  await new Promise(resolve => setImmediate(resolve));
  providerMode = 'manual_qr';
  await elements.submitBtn.click();
  const manual = elements.qrWrap.querySelector('img');
  assert.ok(manual && !manual.classList.has('generated-qr'));
  const {payerNoteInput, notifyPaidBtn, notifyPaidStatus, qrWrap, manualPaidBox} = elements;
  assert.ok(!manualPaidBox.classList.has('hidden'));
  payerNoteInput.value = '  转账尾号 1234  ';
  await poll();
  assert.equal(payerNoteInput.value, '  转账尾号 1234  ');
  assert.equal(notifyPaidBtn.disabled, false);
  const beforeNotify = {...order};
  nextPoll = deferred();
  const slowPoll = poll();
  await notifyPaidBtn.click();
  assert.deepEqual(notices, [{buyer_note:'转账尾号 1234'}]);
  assert.equal(qrWrap.querySelector('img'), manual, 'notification must leave the same QR on screen');
  assert.ok(!qrWrap.classList.has('hidden'));
  assert.ok(notifyPaidBtn.disabled && payerNoteInput.disabled);
  assert.match(notifyPaidStatus.textContent, /已提交核款申请/);
  nextPoll.resolve(response({ok:true, order:beforeNotify, qr_png_base64:'synthetic-png'}));
  await slowPoll;
  nextPoll = null;
  assert.ok(notifyPaidBtn.disabled, 'late pre-submit poll must not undo the accepted review');
  order.manual_review_status = 'queued';
  await poll();
  assert.match(notifyPaidStatus.textContent, /已将核款提醒加入/);
  assert.equal(qrWrap.querySelector('img'), manual);

  elements.backBtn.click();
  await elements.submitBtn.click();
  assert.equal(payerNoteInput.value, '');
  await notifyPaidBtn.click();
  order.manual_review_status = 'failed';
  await poll();
  assert.match(notifyPaidStatus.textContent, /推送暂时失败.*联系管理员/);
  assert.ok(notifyPaidBtn.disabled && payerNoteInput.disabled);
  order.status = 'completed';
  await poll();
  assert.ok(qrWrap.classList.has('hidden') && manualPaidBox.classList.has('hidden'));

  // A slow notification for an abandoned order must not reopen it or disable a new order.
  elements.backBtn.click();
  await elements.submitBtn.click();
  nextNotify = deferred();
  const abandoned = notifyPaidBtn.click();
  const oldOrder = {...order};
  elements.backBtn.click();
  await elements.submitBtn.click();
  nextNotify.resolve(response({ok:true, order:oldOrder}));
  await abandoned;
  assert.equal(notifyPaidBtn.disabled, false);
  assert.ok(notifyPaidStatus.classList.has('hidden'));

  elements.resUrl.textContent = 'synthetic-url';
  elements.resAuth.textContent = 'synthetic-bearer';
  const {copyUrlBtn, copyAuthBtn} = elements;
  await copyUrlBtn.click();
  await copyAuthBtn.click();
  await copyUrlBtn.click();
  assert.deepEqual(copies, ['synthetic-url', 'synthetic-bearer', 'synthetic-url']);
  assert.equal(timers.size, 2, 'one active reset per button after repeat click');
  for (const btn of [copyUrlBtn, copyAuthBtn]) {
    assert.equal(btn.textContent, '已复制');
    assert.ok(btn.classList.has('copied'));
  }
  for (const [reset, ms] of timers) { assert.equal(ms, 1500); reset(); }
  assert.equal(copyUrlBtn.textContent, '复制 URL');
  assert.equal(copyAuthBtn.textContent, '复制 Bearer');
  assert.ok(!copyUrlBtn.classList.has('copied') && !copyAuthBtn.classList.has('copied'));
}
check().catch(error => { console.error(error); process.exitCode = 1; });
"""
        page = {'ids': sorted(parser.ids), 'script': parser.blocks['script']}
        result = subprocess.run([_node_runtime(), '-e', harness], input=json.dumps(page),
                                text=True, capture_output=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_signed_envelope_and_payment_query_fields(self):
        priv, pub = _gen_rsa_pair()
        node_key = 'alipay_trade_query_response'
        oid = 'PA1234567890'
        cfg = {'version': 1, 'mode': 'alipay_prod', 'public_domain': 'agent.example.org',
               'app_id': '2021000123456789', 'seller_id': '2088102146225135',
               'app_private_key_pem': priv, 'alipay_public_key_pem': pub}
        node = {'code': '10000', 'out_trade_no': oid, 'trade_status': 'TRADE_SUCCESS',
                'trade_no': '1234567890', 'total_amount': '19.90'}
        def envelope(raw):
            return ('{"' + node_key + '":' + raw + ',"sign":' + json.dumps(alipay.rsa2_sign(raw, priv)) + '}').encode()
        raw = r'{"note":"书\u672c\"/","empty":{},"value":1.2e+2}'
        signed = envelope(raw)
        self.assertEqual(alipay.verify_sync_response(signed, node_key, pub), json.loads(raw))
        with self.assertRaises(alipay.AlipaySignatureError):
            alipay.verify_sync_response(signed.replace(b'1.2e+2', b'120'), node_key, pub)
        # A literal backslash followed by slash is different from an escaped slash.
        slash = chr(92)
        signed_slash = envelope('{"note":"' + slash + '/"}')
        different_value = signed_slash.replace((slash + '/').encode(), (slash * 2 + '/').encode(), 1)
        with self.assertRaises(alipay.AlipaySignatureError):
            alipay.verify_sync_response(different_value, node_key, pub)
        for malformed in (signed[:-1] + b',', signed[:-1] + b',"extra":oops}', envelope('{}')):
            with self.subTest(malformed=len(malformed)), self.assertRaises(alipay.AlipayProtocolError):
                alipay.verify_sync_response(malformed, node_key, pub)

        for field, value in (('seller_id', '2088102146229999'), ('total_amount', None),
                             ('total_amount', ''), ('total_amount', '1e2'), ('total_amount', 19.9),
                             ('total_amount', '0.00'), ('out_trade_no', '无效订单')):
            with self.subTest(field=field, value=value):
                response = envelope(json.dumps({**node, field: value}))
                client = alipay.AlipayClient(cfg, transport=lambda *_: (200, response))
                with self.assertRaises(alipay.AlipayProtocolError):
                    client.query(oid)
        for optional in ({}, {'seller_id': cfg['seller_id']}):
            response = envelope(json.dumps({**node, **optional}))
            client = alipay.AlipayClient(cfg, transport=lambda *_: (200, response))
            self.assertEqual(client.query(oid)['amount_cents'], 1990)

    def test_notify_http_boundary_and_errors_without_a_listener(self):
        app = mock.Mock(enforce_trusted_peer=False)
        app.handle_alipay_notify.return_value = (200, b'success')
        app.resolve_client_ip.return_value = '127.0.0.1'
        request = partial(_raw_pay_request, app)
        line = 'POST /pay/alipay/notify HTTP/1.1'
        form = 'Content-Type: application/x-www-form-urlencoded; charset=UTF-8\r\n'
        for hdr, body in (('', b'a=1'), ('Content-Type: text/plain\r\n', b'a=1'),
                          (form + form, b'a=1'), (form, b'')):
            with self.subTest(headers=hdr, body=body):
                result = request(line, hdr, body)
                self.assertIn(result.split()[1], (b'400', b'415'))
                self.assertTrue(result.endswith(b'failure'))
        app.handle_alipay_notify.assert_not_called()
        self.assertTrue(request(line, form, b'a=1').endswith(b'success'))
        self.assertIn(b' 405 ', request('UNSUPPORTED /pay HTTP/1.1'))
        self.assertIn(b' 414 ', request('GET /pay?' + 'a' * 4096 + ' HTTP/1.1'))
        nonces = []
        for _ in range(2):
            page = request('GET /pay HTTP/1.1')
            head, html = page.split(b'\r\n\r\n', 1)
            status, raw_headers = head.split(b'\r\n', 1)
            self.assertEqual(status.split()[1], b'200')
            headers = http.client.parse_headers(io.BytesIO(raw_headers))
            self.assertEqual(headers['Cache-Control'], 'no-store')
            parser = _StrictCspParser()
            parser.feed(html.decode('utf-8'))
            parser.close()
            self.assertEqual(parser.doctypes, ['doctype html'])
            self.assertEqual(len(parser.nonces['script']), 1)
            nonce, = parser.nonces['script']
            self.assertRegex(nonce or '', r'^[A-Za-z0-9_-]+$')
            self.assertEqual(parser.nonces['style'], [nonce])
            csp, = headers.get_all('Content-Security-Policy')
            self.assertCountEqual([part.strip() for part in csp.split(';')], [
                "default-src 'none'", f"script-src 'nonce-{nonce}'", f"style-src 'nonce-{nonce}'",
                "img-src data:", "connect-src 'self'", "frame-ancestors 'none'",
                "base-uri 'none'", "form-action 'none'",
            ])
            css = parser.blocks['style']
            qr_style = re.search(r'\.qr-box img\s*\{([^}]+)\}', css).group(1)
            for rule in ('object-fit:contain', 'width:auto', 'height:auto', 'max-width:min(100%,'):
                self.assertIn(rule, qr_style)
            self.assertNotIn('pixelated', qr_style)
            self.assertRegex(css, r'\.generated-qr\s*\{\s*image-rendering:pixelated')
            self.assertIn('@media (max-width:520px)', css)
            self.assertIn('@media (prefers-reduced-motion: reduce)', css)
            nonces.append(nonce)
        self.assertNotEqual(*nonces)
        marker = 'synthetic-private-header'
        invalid = request('GET /pay HTTP/' + marker)
        self.assertNotIn(marker.encode(), invalid)
        repeated = 'X-Order-Secret: ' + marker + '\r\n'
        duplicate = request('GET /pay/api/orders/PA1234567890 HTTP/1.1', repeated * 2)
        self.assertIn(b' 400 ', duplicate)
        self.assertNotIn(marker.encode(), duplicate)

    def test_busy_query_slot_does_not_strand_pending_order(self):
        portal = pay_http.PayPortalApp(mock.Mock(max_global_pending=5))
        order = {'order_id': 'retry-order', 'status': 'pending_payment', 'provider_mode': 'alipay_prod'}
        portal._alipay_sem = threading.BoundedSemaphore(1)
        with mock.patch.object(pay_http, 'load_alipay_config', return_value={'mode': 'alipay_prod'}), \
                mock.patch.object(portal, '_build_alipay_client') as client:
            client.return_value.query.return_value = {'is_paid': False}
            with portal._alipay_sem:
                portal._maybe_coalesced_alipay_query(order)
                client.assert_not_called()
            portal._maybe_coalesced_alipay_query(order)
            portal._maybe_coalesced_alipay_query(order)
            client.return_value.query.assert_called_once_with(order['order_id'])
            self.assertFalse(portal._query_inflight)

    def test_poll_backoff_is_bounded_and_rate_buckets_independent(self):
        clock = _MutableClock()
        store = mock.Mock(max_global_pending=10)
        portal = pay_http.PayPortalApp(store, clock_mono=clock.monotonic)
        ip = '192.0.2.1'
        for _ in range(12):
            self.assertEqual(portal.handle_claim_order(ip, 'fixture', 'fixture')[0], 200)
        self.assertEqual(portal.handle_claim_order(ip, 'fixture', 'fixture')[0], 429)
        self.assertEqual(portal.handle_catalog(ip)[0], 200)
        self.assertEqual(portal.handle_claim_order('192.0.2.2', 'fixture', 'fixture')[0], 200)
        with mock.patch.object(pay_http, 'load_alipay_config', return_value={'mode': 'manual_qr'}):
            for i in range(12):
                clock.advance(portal.query_min_interval_s)
                portal._maybe_coalesced_alipay_query({'order_id': str(i), 'status': 'pending_payment',
                                                     'provider_mode': 'alipay_prod'})
        self.assertLessEqual(len(portal._query_last_mono), 1)

    def test_backup_sources_and_stage_reject_payment_roots_before_writes(self):
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            vault = base / 'custom-store'
            (vault / 'runtime').mkdir(parents=True)
            (vault / 'wechat').mkdir()
            (vault / 'claim_seal.key').write_text('fixture')
            clean = base / 'clean'
            clean.mkdir()
            for tid in (None, 'friend'):
                wechat = None if tid else vault / 'wechat'
                with self.subTest(scope=tid):
                    with self.assertRaisesRegex(backup.BackupError, '计费|支付'):
                        backup.capture_hot_consistent_stage(vault / 'runtime', wechat, base / 'stage',
                                                            tenant_id=tid, update_lock_path=None)
                    self.assertFalse((base / 'stage').exists())
                    with self.assertRaisesRegex(backup.BackupError, '计费|支付'):
                        backup.capture_hot_consistent_stage(clean, None if tid else clean, vault / 'stage',
                                                            tenant_id=tid, update_lock_path=None)
                    with self.assertRaisesRegex(backup.BackupError, '计费|支付'):
                        backup.run_backup(state_dir=vault, tenant_id=tid, backup_dir=base / 'archive',
                                          meta_dir=base / 'meta', key_file=clean / 'test.key', update_lock_path=None)
                    self.assertFalse((base / 'archive').exists())
                    with self.assertRaisesRegex(backup.BackupError, '计费|支付'):
                        backup.restore_archive(clean / 'fixture', vault / 'new', [], expected_tenant_id=tid)
                    self.assertFalse((vault / 'new').exists())


class TestPaymentLifecycle(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve() / 'tenants-root'
        self.owner = Path(temp.name).resolve() / 'owner'
        (self.owner / 'runtime').mkdir(parents=True)
        self.env = self.owner / 'https.env'
        self.env.write_text(f'PA_PUBLIC_DOMAIN=agent.example.org\nPA_DATA_DIR={self.owner}\n')
        tenants.billing_init(self.root, base_url='https://model.example.org/v1', model='fixture',
                             api_key='fixture-key', offline=True)
        self.enable_pay()
        self.store = pstore_mod.PaymentStore(bg.BillingStore(self.root / 'billing'))

    def enable_pay(self):
        tenants.pay_init(self.root, mode='manual_qr', public_domain='agent.example.org',
                         manual_qr_payload='synthetic-qr', max_active_tenants=4, offline=True)

    def order(self):
        order, secret = self.store.create_order(order_type='new_tenant', plan_id='starter-30d')
        oid = order['order_id']
        self.store.approve_manual_order(oid, receipt_ref='REF-' + oid, amount_cents=1490)
        return oid, secret

    def provision(self, **kwargs):
        return tenants.provision_one_pending_order(self.root, https_env_file=self.env, owner_state_dir=self.owner,
                                                   skip_admission_check=True, skip_firewall_check=True,
                                                   offline=True, **kwargs)

    def apply(self):
        return tenants.apply_tenants(self.root, https_env_file=self.env, owner_state_dir=self.owner,
                                    skip_admission_check=True, skip_firewall_check=True)

    def test_rotated_bind_token_requires_live_verification_before_republication(self):
        docker = _BillingApplyDocker(self, self.root, self.owner)
        billing_cli = tenants._run_billing_cli

        def offline_cli(*args, **kwargs):
            return billing_cli(*args, **{**kwargs, 'offline': True})

        def bind(token):
            return self.store.create_wechat_bind_session(
                auth_mode='tenant', tenant_id=tid, tenant_token=token, client_ip='192.0.2.12',
            )

        with mock.patch.object(tenants, '_run_cmd', side_effect=docker), \
             mock.patch.object(tenants, '_run_billing_cli', side_effect=offline_cli), \
             mock.patch.object(tenants, '_available_host_ram_mib', return_value=2048):
            oid, secret = self.order()
            tid = self.provision(wechat_worker_enabled=True)['tenant_id']
            # Enable legacy_mcp_bind_allowed for this test so MCP token rotation -> live verification path is exercised
            # alongside dedicated wechat_bind.token isolation (tested separately in test_pay_portal_split.py).
            tenants.set_tenant_legacy_mcp_bind(self.root, tid, allowed=True, offline=True)
            tenants.sync_tenant_auth_to_billing(self.root)
            old_token = self.store.claim_activation(oid, order_secret=secret)['mcp_token']
            token_path = tenants.tenant_config_dir(self.root, tid) / 'mcp.token'
            session, bind_secret = bind(old_token)
            tenants.rotate_tenant_mcp_token(self.root, tid, owner_state_dir=self.owner, restart_if_running=False)
            new_token = tenants.read_strict_token_file(token_path, 'synthetic mcp.token')
            self.assertEqual(self.store.get_wechat_bind_session(session['session_id'], bind_secret=bind_secret)['status'], 'cancelled')
            self.assertFalse(self.store.get_order_for_client(oid, order_secret=secret)['wechat_bind_eligible'])
            with mock.patch.object(tenants, '_verify_live_mcp_rotation', side_effect=tenants.TenantError('probe failed')):
                self.assertTrue(tenants.sync_tenant_auth_to_billing(self.root)['read_errors'])
                for token in (old_token, new_token):
                    with self.assertRaises(pstore_mod.PaymentError):
                        bind(token)
            with mock.patch.object(tenants, '_verify_live_mcp_rotation') as verify:
                self.assertFalse(tenants.sync_tenant_auth_to_billing(self.root)['read_errors'])
                self.assertEqual(verify.call_args.kwargs['new_token'], new_token)
                bound, bsec = bind(new_token)
                self.store.cancel_wechat_bind_session(bound['session_id'], bind_secret=bsec)
                # Restoring a stale token file cannot republish that revoked credential.
                tenants.atomic_write_private(token_path, old_token + '\n', mode=0o600)
                self.assertTrue(tenants.sync_tenant_auth_to_billing(self.root)['read_errors'])
                with self.assertRaises(pstore_mod.PaymentError):
                    bind(old_token)

    def test_unclaimed_activation_revoked_by_each_lifecycle_action(self):
        docker = _BillingApplyDocker(self, self.root, self.owner)
        billing_cli = tenants._run_billing_cli
        def offline_cli(*args, **kwargs):
            return billing_cli(*args, **{**kwargs, 'offline': True})
        with mock.patch.object(tenants, '_run_cmd', side_effect=docker), mock.patch.object(
                tenants, '_run_billing_cli', side_effect=offline_cli):
            for action in ('rotate', 'suspend', 'delete', 'purge-account'):
                with self.subTest(action=action):
                    oid, secret = self.order()
                    tid = self.provision()['tenant_id']
                    self.assertTrue(self.store.get_order_for_client(oid, order_secret=secret)['claimable'])
                    if action == 'rotate':
                        tenants.rotate_tenant_mcp_token(self.root, tid, owner_state_dir=self.owner, restart_if_running=False)
                    elif action == 'suspend':
                        tenants.set_tenant_status(self.root, tid, 'suspended')
                        tenants.set_tenant_status(self.root, tid, 'active')
                    elif action == 'delete':
                        tenants.delete_tenant(self.root, tid, offline=True)
                    else:
                        tenants._billing_lifecycle(self.root, tenants.load_registry(self.root), tid, action,
                                                   offline=True, docker_bin='docker')
                    with closing(self.store.billing._connect()) as conn:
                        row = conn.execute('SELECT activation_ciphertext_b64, activation_nonce_b64 FROM payment_orders '
                                           'WHERE order_id=?', (oid,)).fetchone()
                        self.assertTrue(tuple(row) == ('', ''), 'unclaimed envelope still present')
                        self.assertEqual(conn.execute('SELECT COUNT(*) FROM payment_receipts WHERE order_id=?',
                                                      (oid,)).fetchone()[0], 1)
                    with self.assertRaises(pstore_mod.PaymentError) as denied:
                        self.store.claim_activation(oid, order_secret=secret)
                    self.assertEqual(denied.exception.status, 410)

    def test_failed_apply_and_mcp_probe_preserve_applied_boundary(self):
        self.order()
        with mock.patch.object(tenants, 'apply_tenants', side_effect=tenants.TenantError('apply failed')):
            with self.assertRaisesRegex(tenants.TenantError, 'apply failed'):
                self.provision()
        entry, = tenants.load_registry(self.root)['tenants'].values()
        self.assertEqual(entry['status'], 'provisioning')
        self.assertNotIn(entry['id'], tenants.render_all(self.root)['active_tenants'])
        docker = _BillingApplyDocker(self, self.root, self.owner)
        with mock.patch.object(tenants, '_run_cmd', side_effect=docker):
            with mock.patch.object(tenants, '_reload_gateway', side_effect=tenants.TenantError('reload failed')):
                with self.assertRaisesRegex(tenants.TenantError, 'reload failed'):
                    self.provision()
            self.assertEqual(tenants.load_registry(self.root)['tenants'][entry['id']]['status'], 'provisioning')
            with self.assertRaises(tenants.TenantError):
                tenants.set_tenant_status(self.root, entry['id'], 'active')
            with self.assertRaisesRegex(tenants.TenantError, 'probe failed'):
                self.provision(verify_mcp_fn=mock.Mock(side_effect=tenants.TenantError('probe failed')))
            self.assertIn(entry['id'], tenants.load_applied(self.root)['active_tenants'])
            self.assertEqual(tenants.load_registry(self.root)['tenants'][entry['id']]['status'], 'active')
            self.assertTrue(self.provision()['provisioned'])

    def test_parallel_first_seal_key_initialization(self):
        bdir = self.root / 'billing'
        path = bdir / 'claim_seal.key'
        path.unlink()
        barrier = threading.Barrier(2)
        thread = threading.local()
        exists = Path.exists
        def first_read(candidate):
            present = exists(candidate)
            if candidate == path and not getattr(thread, 'checked', False):
                thread.checked = True
                barrier.wait(timeout=3)
            return present
        with mock.patch.object(Path, 'exists', first_read), ThreadPoolExecutor(max_workers=2) as pool:
            keys = list(pool.map(pstore_mod.ensure_claim_seal_key, [bdir, bdir]))
        self.assertTrue(keys[0] == keys[1] == pstore_mod.load_claim_seal_key(bdir),
                        'concurrent initialization returned different keys')

    def test_duplicate_complete_and_claim_waiting_across_expiry(self):
        oid, secret = self.order()
        with mock.patch.object(tenants, '_run_cmd', side_effect=_BillingApplyDocker(self, self.root, self.owner)):
            result = self.provision()
        record = result['order']
        tid = result['tenant_id']
        def envelope():
            with closing(self.store.billing._connect()) as conn:
                return tuple(conn.execute('SELECT activation_nonce_b64, activation_ciphertext_b64 FROM payment_orders '
                                          'WHERE order_id=?', (oid,)).fetchone())
        before = envelope()
        with self.assertRaises(pstore_mod.PaymentConflictError):
            self.store.complete_provision(oid, worker_id=record['provision_worker_id'], lease_gen=record['provision_lease_gen'],
                                          tenant_id=tid, instance_id=result['instance_id'], mcp_url=result['mcp_url'],
                                          mcp_token='synthetic-replacement-token-for-test')
        self.assertTrue(envelope() == before, 'duplicate completion replaced the envelope')

        # A writer holds SQLite until the claim has actually reached BEGIN IMMEDIATE.
        deadline = bg.parse_utc_iso(record['activation_expires_at'])
        clock = _MutableClock(deadline - timedelta(seconds=1))
        self.store.clock = clock
        entered = threading.Event()
        connect = self.store.billing._connect
        def traced_connect():
            conn = connect()
            conn.set_trace_callback(lambda sql: entered.set() if sql == 'BEGIN IMMEDIATE' else None)
            return conn
        with closing(connect()) as writer, ThreadPoolExecutor(max_workers=1) as executor:
            writer.execute('BEGIN IMMEDIATE')
            try:
                with mock.patch.object(self.store.billing, '_connect', side_effect=traced_connect):
                    claim = executor.submit(self.store.claim_activation, oid, order_secret=secret)
                    self.assertTrue(entered.wait(3))
                    clock.advance(2)
            finally:
                writer.commit()
            with self.assertRaises(pstore_mod.PaymentError) as expired:
                claim.result(timeout=5)
            self.assertEqual(expired.exception.status, 410)
        self.assertTrue(envelope() == ('', ''))

    def test_resuming_suspended_tenant_respects_reserved_last_slot(self):
        tid = 'friend'
        tenants.create_tenant(self.root, tid, grants=['chat'], offline_bootstrap=True, owner_state_dir=self.owner)
        tenants.set_tenant_status(self.root, tid, 'suspended')
        tenants.pay_sync_capacity(self.root, max_active_tenants=1, offline=True)
        self.order()
        cli = tenants._run_billing_cli
        def local(*args, **options):
            return cli(*args, **{**options, 'offline': True})
        with mock.patch.object(tenants, '_run_billing_cli', side_effect=local), self.assertRaises(tenants.TenantError):
            tenants.set_tenant_status(self.root, tid, 'active')
        self.assertEqual(tenants.load_registry(self.root)['tenants'][tid]['status'], 'suspended')

    def test_manual_reservations_reject_unknown_expired_and_wrong_owner(self):
        clock = _MutableClock()
        self.store.clock = clock
        iid = 'abc12345' * 2
        self.store.reserve_manual_slot('manual-slot', tenant_id='friend', ttl_seconds=30)
        order, _ = self.store.create_order(order_type='new_tenant', plan_id='starter-30d')
        for key, tid in (('missing', 'friend'), ('manual-slot', 'other'), (order['order_id'], 'friend')):
            with self.subTest(key=key), self.assertRaises(pstore_mod.PaymentConflictError):
                self.store.commit_manual_slot(key, tenant_id=tid, instance_id=iid)
        clock.advance(31)
        with self.assertRaises(pstore_mod.PaymentConflictError):
            self.store.commit_manual_slot('manual-slot', tenant_id='friend', instance_id=iid)
        self.store.release_manual_slot(order['order_id'])
        with closing(self.store.billing._connect()) as conn:
            self.assertEqual(conn.execute('SELECT status FROM capacity_reservations WHERE slot_key=?',
                                          (order['order_id'],)).fetchone()[0], 'reserved')

    def test_accepted_notification_before_precreate_timeout_preserves_slot_and_secret(self):
        priv, pub = _gen_rsa_pair()
        alipay.save_alipay_config(self.root / 'billing', mode='alipay_sandbox', public_domain='agent.example.org',
                                  app_id='2021000123456789', app_private_key_pem=priv, alipay_public_key_pem=pub)
        def notify_then_timeout(**kwargs):
            self.store.confirm_payment(kwargs['out_trade_no'], provider_mode='alipay_sandbox', provider_env='sandbox',
                                       provider_trade_no='RECEIPT-TEST-001', amount_cents=kwargs['amount_cents'],
                                       source='alipay_notify')
            raise alipay.AlipayError('precreate timeout')
        client = mock.Mock()
        client.precreate.side_effect = notify_then_timeout
        order, secret = self.store.create_order(order_type='new_tenant', plan_id='starter-30d', alipay_client=client)
        self.assertEqual(self.store.get_order_for_client(order['order_id'], order_secret=secret)['status'],
                         'paid_pending_provision')
        with closing(self.store.billing._connect()) as conn:
            self.assertEqual(conn.execute('SELECT status FROM capacity_reservations WHERE slot_key=?',
                                          (order['order_id'],)).fetchone()[0], 'reserved')

    def test_initial_grant_retry_preserves_operator_changes(self):
        oid, _ = self.order()
        with mock.patch.object(tenants, '_run_cmd', side_effect=_BillingApplyDocker(self, self.root, self.owner)):
            with self.assertRaisesRegex(tenants.TenantError, 'probe failed'):
                self.provision(verify_mcp_fn=mock.Mock(side_effect=tenants.TenantError('probe failed')))
            tid, = tenants.load_registry(self.root)['tenants']
            self.store.billing.set_status(tid, 'frozen')
            self.store.billing.set_plan(tid, daily_token_limit=123)
            with self.assertRaises(tenants.TenantError):
                self.provision()
        acct = self.store.billing.usage_report(tid)['accounts'][0]
        self.assertEqual((acct['status'], acct['daily_token_limit']), ('frozen', 123))
        self.assertEqual(self.store.list_orders()['orders'][0]['order_id'], oid)

    def test_manual_create_delete_before_capacity_snapshot(self):
        self.store.sync_capacity(max_active_tenants=1, current_tenant_ids=[])
        tenants.create_tenant(self.root, 'friend', grants=['chat'], offline_bootstrap=True, owner_state_dir=self.owner)
        with self.assertRaises(pstore_mod.CapacityFullError):
            self.store.create_order(order_type='new_tenant', plan_id='starter-30d')
        tenants.delete_tenant(self.root, 'friend', offline=True)
        synced = tenants.pay_sync_capacity(self.root, max_active_tenants=1, offline=True)
        self.assertEqual(synced['capacity']['available_slots'], 1)
        self.assertEqual(self.store.create_order(order_type='new_tenant', plan_id='starter-30d')[0]['status'],
                         'pending_payment')

    def test_host_create_races_checkout_for_single_slot(self):
        self.store.sync_capacity(max_active_tenants=1, current_tenant_ids=[])
        barrier = threading.Barrier(2)
        def create():
            barrier.wait()
            try:
                tenants.create_tenant(self.root, 'manual', grants=['chat'], owner_state_dir=self.owner, offline_bootstrap=True)
                return True
            except tenants.TenantError as exc:
                self.assertIn('名额', str(exc))
                return False
        with ThreadPoolExecutor(max_workers=1) as executor:
            host = executor.submit(create)
            barrier.wait()
            try:
                self.store.create_order(order_type='new_tenant', plan_id='starter-30d')
                checkout = True
            except pstore_mod.CapacityFullError:
                checkout = False
            self.assertNotEqual(checkout, host.result(timeout=10))
        self.assertEqual('manual' in tenants.load_registry(self.root)['tenants'], not checkout)
        self.assertEqual(self.store.get_public_catalog()['available_slots'], 0)

    def test_zero_tenant_apply_failure_retry_and_managed_tenant_lifecycle(self):
        docker = _BillingApplyDocker(self, self.root, self.owner)
        gateway = tenants.BILLING_CONTAINER_NAME
        ingress = tenants.BILLING_INGRESS_NETWORK_NAME
        with mock.patch.object(tenants, '_run_cmd', side_effect=docker):
            self.assertEqual(self.apply()['active_tenants'], [])
            self.assertIn(ingress, docker.gateway['NetworkSettings']['Networks'])
            tenants.pay_disable(self.root)
            with mock.patch.object(tenants, '_reload_gateway', side_effect=tenants.TenantError('reload failed')):
                with self.assertRaisesRegex(tenants.TenantError, 'reload failed'):
                    self.apply()
            self.assertIn(gateway, docker.containers)
            self.assertIn(ingress, docker.gateway['NetworkSettings']['Networks'])
            docker.events.clear()
            self.apply()
            self.assertLess(docker.events.index('reload'), docker.events.index('rm ' + gateway))
            self.assertNotIn(ingress, docker.networks)
            self.enable_pay()
            self.apply()
            self.order()
            tid = self.provision()['tenant_id']
            self.assertIn(tid, tenants.load_applied(self.root)['managed_billing_tenants'])
            tenants.pay_disable(self.root)
            self.assertEqual(self.apply()['managed_billing_tenants'], [tid])
            self.assertIn(gateway, docker.containers)
            self.assertNotIn(ingress, docker.networks)
            tenants.delete_tenant(self.root, tid, offline=True)
            self.assertEqual(self.apply()['active_tenants'], [])
            self.assertFalse(docker.containers)
            self.assertFalse(docker.networks)

            # An active BYOK backend that never shared a bridge with billing needs no early retirement.
            self.enable_pay()
            tenants.create_tenant(self.root, 'independent', grants=['chat'], offline_bootstrap=True,
                                  owner_state_dir=self.owner)
            self.apply()
            tenants.pay_disable(self.root)
            with mock.patch.object(tenants, '_reload_gateway', side_effect=tenants.TenantError('reload failed')):
                with self.assertRaisesRegex(tenants.TenantError, 'reload failed'):
                    self.apply()
            self.assertIn(gateway, docker.containers)
            self.assertIn(ingress, docker.gateway['NetworkSettings']['Networks'])
            self.apply()
            self.assertNotIn(gateway, docker.containers)

    def test_pay_firewall_and_reconcile_network(self):
        # Exercise the actual apply preflight before Docker mutations.
        docker = _BillingApplyDocker(self, self.root, self.owner)
        def fake_host(cmd, **kwargs):
            if cmd[0] == 'docker':
                return docker(cmd, **kwargs)
            return _make_fake_linux_iptables(missing_chain='FORWARD')(cmd, **kwargs)
        with mock.patch.object(tenants.sys, 'platform', 'linux'), mock.patch.object(tenants, '_run_cmd', side_effect=fake_host):
            with self.assertRaisesRegex(tenants.TenantError, 'FORWARD'):
                tenants.apply_tenants(self.root, https_env_file=self.env, owner_state_dir=self.owner,
                                      skip_admission_check=True)
            self.assertFalse(docker.events)
        for invalid in ('127.0.0.0/24', '169.254.0.0/24', '::/64'):
            with self.subTest(invalid=invalid), self.assertRaises(tenants.TenantError):
                tenants._validate_pay_ingress_subnet(invalid)

        priv, pub = _gen_rsa_pair()
        tenants.pay_init(self.root, mode='alipay_sandbox', public_domain='agent.example.org',
                         app_id='2021000123456789', app_private_key_pem=priv, alipay_public_key_pem=pub, offline=True)
        reply = mock.Mock(returncode=0, stdout='{"ok":true}')
        with mock.patch.object(tenants, '_run_cmd', return_value=reply) as run:
            tenants.pay_reconcile(self.root)
            args = run.call_args.args[0]
            self.assertIn('--network=' + tenants.BILLING_EGRESS_NETWORK_NAME, args)
            self.assertNotIn(tenants.BILLING_INGRESS_NETWORK_NAME, args)
            tenants.pay_orders(self.root)
            self.assertIn('--network=none', run.call_args.args[0])

    def test_ingress_inspection_rejects_ipv6_and_unexpected_members(self):
        docker = _BillingApplyDocker(self, self.root, self.owner)
        ingress = tenants.BILLING_INGRESS_NETWORK_NAME
        with mock.patch.object(tenants, '_run_cmd', side_effect=docker):
            self.apply()
            for changes in ({'EnableIPv6': True}, {'Driver': 'overlay'}, {'Labels': {}},
                            {'Containers': {'other': {'Name': 'other'}}}, {'IPAM': {'Config': []}}):
                with self.subTest(field=next(iter(changes))), mock.patch.dict(docker.networks[ingress], changes):
                    with self.assertRaises(tenants.TenantError):
                        self.apply()


class TestManualWeChatReviewAndOneTapApproval(unittest.TestCase):
    """Comprehensive tests for buyer-triggered WeChat manual review and one-tap approval (PA-127)."""

    def _setup_manual_store(self, td: Path, *, clock=None):
        bdir = td / 'billing'
        bdir.mkdir(parents=True, exist_ok=True)
        clk = clock or _MutableClock()
        bg.save_upstream_config(
            bdir,
            base_url='https://api.deepseek.com',
            model='deepseek-chat',
            api_key='sk-review-test',
            currency='CNY',
            default_input_price_micro=2_000_000,
            default_output_price_micro=3_000_000,
        )
        alipay.save_alipay_config(
            bdir,
            mode='manual_qr',
            public_domain='paytest.openagent.org',
            manual_qr_payload='https://qr.alipay.com/fkx1234567890abcdef',
            manual_payee_name='个人助手',
            manual_notice='付款后请点击通知核款',
        )
        pstore_mod.ensure_claim_seal_key(bdir, clock=clk)
        pstore_mod.ensure_default_plans(bdir, clock=clk)
        pstore_mod.save_capacity_snapshot(
            bdir,
            max_active_tenants=4,
            current_tenant_ids=['alice'],
            headroom_ok=True,
            provisioner_enabled=True,
            provisioner_heartbeat_at=bg.utc_now_iso(clk()),
            clock=clk,
        )
        bstore = bg.BillingStore(bdir, clock=clk)
        bstore.upsert_account(
            'alice',
            virtual_key='pa_vk_alice_review_test_0001_0123456789',
            instance_id='a' * 32,
            initial_microcredits=5_000_000,
            note='seed',
        )
        pstore = pstore_mod.PaymentStore(bstore)
        return bdir, bstore, pstore, clk

    def test_review_key_is_initialized_only_for_an_eligible_request(self):
        with tempfile.TemporaryDirectory() as td:
            bdir, billing, store, clock = self._setup_manual_store(Path(td))
            key = bdir / 'claim_seal.key'
            key.unlink()
            order, secret = store.create_order(order_type='new_tenant', plan_id='starter-30d')
            oid = order['order_id']
            expiring, expiring_secret = store.create_order(order_type='new_tenant', plan_id='starter-30d')
            with closing(billing._connect()) as conn:
                conn.execute('UPDATE payment_orders SET expires_at=? WHERE order_id=?',
                             (bg.utc_now_iso(clock()), expiring['order_id']))
            def reject(order_id, supplied, code):
                with self.assertRaises(pstore_mod.PaymentError) as caught:
                    store.request_manual_review(order_id, order_secret=supplied)
                self.assertEqual(caught.exception.code, code)
                self.assertFalse(key.exists())
                with closing(billing._connect()) as conn:
                    self.assertEqual(conn.execute('SELECT count(*) FROM payment_review_requests').fetchone()[0], 0)
                    status = conn.execute('SELECT status FROM payment_orders WHERE order_id=?',
                                          (expiring['order_id'],)).fetchone()[0]
                    self.assertEqual(status, 'pending_payment')

            with self.assertRaises(pstore_mod.PaymentError) as poll_error:
                store.get_order_for_client(oid, order_secret='incorrect-order-secret')
            self.assertEqual(poll_error.exception.code, 'forbidden')
            reject(oid, '', 'forbidden')
            reject(oid, 'incorrect-order-secret', 'forbidden')
            reject('PA20261130080000AABBCCDD1122', secret, 'forbidden')
            reject(expiring['order_id'], expiring_secret, 'order_not_pending')
            with closing(billing._connect()) as conn:
                conn.execute("UPDATE payment_orders SET provider_mode='alipay_prod', provider_env='prod' WHERE order_id=?", (oid,))
            reject(oid, secret, 'not_manual_order')
            with closing(billing._connect()) as conn:
                conn.execute("UPDATE payment_orders SET provider_mode='manual_qr', provider_env='manual' WHERE order_id=?", (oid,))

            # The CLI and two independent stores may publish the first key simultaneously.
            stores = [pstore_mod.PaymentStore(bg.BillingStore(bdir, clock=clock)) for _ in range(2)]
            barrier = threading.Barrier(3)
            def request(instance):
                barrier.wait(timeout=5)
                return instance.request_manual_review(oid, order_secret=secret)
            def initialize():
                barrier.wait(timeout=5)
                return pstore_mod.ensure_claim_seal_key(bdir, clock=clock)
            with ThreadPoolExecutor(max_workers=3) as pool:
                requests = [pool.submit(request, instance) for instance in stores]
                initialized = pool.submit(initialize)
                self.assertEqual(sorted(f.result()['already_requested'] for f in requests), [False, True])
                self.assertEqual(initialized.result(), pstore_mod.load_claim_seal_key(bdir))
            claim = store.claim_review_notification_lease('init-worker')
            self.assertTrue(claim['claimed'])
            self.assertTrue(store.inspect_review_by_token(claim['notification']['review_token'])['review']['actionable'])
            key.unlink()
            self.assertTrue(store.request_manual_review(oid, order_secret=secret)['already_requested'])
            self.assertFalse(key.exists())

    def test_review_dispatch_empty_queue_and_abandoned_final_lease(self):
        with tempfile.TemporaryDirectory() as td:
            bdir, billing, store, clock = self._setup_manual_store(Path(td))
            key = bdir / 'claim_seal.key'
            key.unlink()
            self.assertEqual(store.claim_review_notification_lease('idle-worker'), {'ok': True, 'claimed': False})
            self.assertFalse(key.exists())
            order, secret = store.create_order(order_type='new_tenant', plan_id='starter-30d')
            oid = order['order_id']
            store.request_manual_review(oid, order_secret=secret)
            for attempt in range(1, pstore_mod.MAX_REVIEW_NOTIFY_ATTEMPTS + 1):
                claim = store.claim_review_notification_lease('crash-worker', lease_seconds=15)
                self.assertTrue(claim['claimed'])
                self.assertEqual(claim['notification']['attempts'], attempt)
                self.assertFalse(store.claim_review_notification_lease('waiting-worker')['claimed'])
                clock.advance(16)
            expired = store.claim_review_notification_lease('recovery-worker')
            self.assertFalse(expired['claimed'])
            self.assertEqual((expired['error'], expired['order_id']), ('lease_expired', oid))
            self.assertEqual(store.get_order_for_client(oid, order_secret=secret)['manual_review_status'], 'failed')
            self.assertEqual(store.claim_review_notification_lease('recovery-worker'), {'ok': True, 'claimed': False})
            with self.assertRaises(pstore_mod.PaymentConflictError) as caught:
                store.ack_review_notification_lease(oid, worker_id='crash-worker',
                                                    lease_gen=claim['notification']['lease_gen'], outcome='queued')
            self.assertEqual(caught.exception.code, 'lease_lost')

    def test_review_errors_redact_tokens_adjacent_to_other_text(self):
        from ops import feature_diag

        token = 'rv' + 'c' * 48
        detail = 'owner_error_' + token + '。处理失败'
        self.assertNotIn(token, feature_diag.redact_text(detail))
        with tempfile.TemporaryDirectory() as td:
            _, billing, store, _ = self._setup_manual_store(Path(td))
            order, secret = store.create_order(order_type='new_tenant', plan_id='starter-30d')
            oid = order['order_id']
            store.request_manual_review(oid, order_secret=secret)
            claim = store.claim_review_notification_lease('error-worker')
            store.ack_review_notification_lease(oid, worker_id='error-worker',
                                                lease_gen=claim['notification']['lease_gen'],
                                                outcome='failed', error_message=detail)
            with closing(billing._connect()) as conn:
                error = conn.execute('SELECT notify_last_error FROM payment_review_requests WHERE order_id=?',
                                     (oid,)).fetchone()[0]
            self.assertIn('[REDACTED_REVIEW_TOKEN]', error)
            self.assertNotIn(token, error)

    def test_inspect_uses_one_snapshot_and_checks_expiry_after_lock(self):
        with tempfile.TemporaryDirectory() as td:
            bdir, billing, store, clock = self._setup_manual_store(Path(td))
            order, secret = store.create_order(order_type='new_tenant', plan_id='starter-30d')
            oid = order['order_id']
            store.request_manual_review(oid, order_secret=secret)
            token = store.claim_review_notification_lease('inspect-worker')['notification']['review_token']
            writer = pstore_mod.PaymentStore(bg.BillingStore(bdir, clock=clock))

            # A separate process can cancel after inspect reads the review, before it reads the order.
            with closing(billing._connect()) as reader:
                def cancel_between_reads(query):
                    if query.startswith('SELECT * FROM payment_orders'):
                        writer.cancel_order(oid)
                reader.set_trace_callback(cancel_between_reads)
                with mock.patch.object(billing, '_connect', return_value=reader):
                    view = store.inspect_review_by_token(token)['review']
            self.assertEqual((view['status'], view['review_decision'], view['actionable']),
                             ('pending_payment', '', True))
            current = store.inspect_review_by_token(token)['review']
            self.assertEqual((current['status'], current['review_decision']), ('cancelled', 'cancelled'))

            # Review link stays inspectable across the 24h manual review window (beyond 30m payment TTL) and expires after review TTL!
            connect = billing._connect
            def connect_after_expiry():
                clock.advance(pstore_mod.DEFAULT_REVIEW_GRACE_SECONDS + 1)
                return connect()
            with mock.patch.object(billing, '_connect', side_effect=connect_after_expiry):
                with self.assertRaises(pstore_mod.PaymentError) as caught:
                    store.inspect_review_by_token(token)
            self.assertEqual(caught.exception.status, 410)

    def test_v2_upgrade_seal_key_guard_and_buyer_notify_paid_boundaries(self):
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            bdir, bstore, pstore, clk = self._setup_manual_store(base)

            # Simulate an existing live v2 billing.sqlite3 created before payment_review_requests existed.
            order_before, secret_before = pstore.create_order(
                order_type='new_tenant', plan_id='starter-30d', client_ip='203.0.113.10',
            )
            with closing(bstore._connect()) as conn, conn:
                conn.execute('DROP TABLE payment_review_requests')
                uv = int(conn.execute('PRAGMA user_version').fetchone()[0])
                self.assertEqual(uv, bg.BILLING_SCHEMA_VERSION)
            # Re-initializing BillingStore on v2 DB must idempotently create payment_review_requests & indexes.
            bstore2 = bg.BillingStore(bdir, clock=clk)
            pstore = pstore_mod.PaymentStore(bstore2)
            with closing(bstore2._connect()) as conn:
                tbl = conn.execute(
                    "SELECT name FROM sqlite_master WHERE type='table' AND name='payment_review_requests'"
                ).fetchone()
                self.assertIsNotNone(tbl)
                self.assertEqual(int(conn.execute('PRAGMA user_version').fetchone()[0]), bg.BILLING_SCHEMA_VERSION)
                # Existing balance & in-flight order survived upgrade untouched.
                acct = conn.execute("SELECT balance_microcredits FROM billing_accounts WHERE tenant_id='alice'").fetchone()
                self.assertEqual(int(acct['balance_microcredits']), 5_000_000)
                cnt = conn.execute('SELECT COUNT(*) FROM payment_review_requests').fetchone()[0]
                self.assertEqual(cnt, 0)

            # QR creation & status polling NEVER create review requests.
            polled = pstore.get_order_for_client(order_before['order_id'], order_secret=secret_before)
            self.assertFalse(polled['manual_review_requested'])
            self.assertEqual(polled['manual_review_status'], '')

            # Official alipay_prod order rejects manual review trigger.
            priv, pub = _gen_rsa_pair()
            prod_dir = base / 'prod-billing'
            prod_dir.mkdir()
            bg.save_upstream_config(
                prod_dir, base_url='https://api.deepseek.com', model='deepseek-chat', api_key='sk-prod',
            )
            alipay.save_alipay_config(
                prod_dir, mode='alipay_prod', public_domain='paytest.openagent.org',
                app_id='2021000123456789', seller_id='2088102146225135',
                app_private_key_pem=priv, alipay_public_key_pem=pub,
            )
            pstore_mod.ensure_claim_seal_key(prod_dir, clock=clk)
            pstore_mod.ensure_default_plans(prod_dir, clock=clk)
            pstore_mod.save_capacity_snapshot(
                prod_dir, max_active_tenants=4, current_tenant_ids=[], headroom_ok=True,
                provisioner_enabled=True, provisioner_heartbeat_at=bg.utc_now_iso(clk()), clock=clk,
            )
            prod_store = pstore_mod.PaymentStore(bg.BillingStore(prod_dir, clock=clk))
            fake_cli = mock.Mock()
            fake_cli.precreate.return_value = {'qr_code': 'https://qr.alipay.com/bax_prod_fixture'}
            prod_ord, prod_sec = prod_store.create_order(
                order_type='new_tenant', plan_id='starter-30d', client_ip='203.0.113.11', alipay_client=fake_cli,
            )
            with self.assertRaises(pstore_mod.PaymentConflictError) as ctx:
                prod_store.request_manual_review(prod_ord['order_id'], order_secret=prod_sec, buyer_note='hi')
            self.assertEqual(ctx.exception.code, 'not_manual_order')

            # Input boundary checks on /pay/api/orders/<id>/notify-paid.
            portal = pay_http.PayPortalApp(pstore, clock_mono=clk.monotonic)
            oid = order_before['order_id']
            # Wrong secret rejected.
            with self.assertRaises(pstore_mod.PaymentError) as ctx_s:
                portal.handle_notify_paid('203.0.113.10', oid, 'wrong-secret-0123456789', {'buyer_note': 'x'})
            self.assertEqual(ctx_s.exception.status, 403)
            # Unsupported fields, overlong note, and control characters rejected without creating rows.
            self.assertEqual(portal.handle_notify_paid('203.0.113.10', oid, secret_before, {'extra': 1})[0], 400)
            with self.assertRaises(pstore_mod.PaymentError):
                portal.handle_notify_paid('203.0.113.10', oid, secret_before, {'buyer_note': 'a' * 81})
            with self.assertRaises(pstore_mod.PaymentError):
                portal.handle_notify_paid('203.0.113.10', oid, secret_before, {'buyer_note': 'line1\nline2'})
            with closing(bstore2._connect()) as conn:
                self.assertEqual(conn.execute('SELECT COUNT(*) FROM payment_review_requests').fetchone()[0], 0)

            # Concurrent buyer clicks with different notes freeze the FIRST accepted note & yield ONE row/token.
            def _click(note):
                return pstore.request_manual_review(oid, order_secret=secret_before, buyer_note=note)

            first = _click('原始备注 8899')
            self.assertFalse(first['already_requested'])
            self.assertTrue(first['order']['manual_review_requested'])
            self.assertEqual(first['order']['manual_review_status'], 'pending')
            with ThreadPoolExecutor(max_workers=4) as pool:
                reps = list(pool.map(_click, ['改写1', '改写2', '改写3', '改写4']))
            self.assertTrue(all(r['already_requested'] for r in reps))
            with closing(bstore2._connect()) as conn:
                rows = conn.execute('SELECT * FROM payment_review_requests WHERE order_id=?', (oid,)).fetchall()
                self.assertEqual(len(rows), 1)
                self.assertEqual(rows[0]['buyer_note'], '原始备注 8899')
                stored_hash = rows[0]['review_token_hash']

            # Pending review yields identical token across restart; missing or replaced key fails closed!
            claim1 = pstore.claim_review_notification_lease('worker-1', lease_seconds=30)
            self.assertTrue(claim1['claimed'])
            tok1 = claim1['notification']['review_token']
            self.assertRegex(tok1, r'^rv[0-9a-f]{48}$')
            self.assertEqual(bg.sha256_text(tok1), stored_hash)
            # Fail lease and retry after fresh PaymentStore restart -> identical token!
            pstore.ack_review_notification_lease(
                oid, worker_id='worker-1', lease_gen=claim1['notification']['lease_gen'],
                outcome='failed', error_message='transient', retry_delay_seconds=10,
            )
            clk.advance(15)
            pstore_restarted = pstore_mod.PaymentStore(bg.BillingStore(bdir, clock=clk))
            claim2 = pstore_restarted.claim_review_notification_lease('worker-2', lease_seconds=30)
            self.assertTrue(claim2['claimed'])
            self.assertEqual(claim2['notification']['review_token'], tok1)
            pstore_restarted.ack_review_notification_lease(
                oid, worker_id='worker-2', lease_gen=claim2['notification']['lease_gen'],
                outcome='failed', error_message='transient2', retry_delay_seconds=10,
            )
            clk.advance(15)

            # Missing claim_seal.key cannot silently regenerate while an unconsumed review exists.
            orig_key_bytes = (bdir / 'claim_seal.key').read_bytes()
            (bdir / 'claim_seal.key').unlink()
            with self.assertRaisesRegex(pstore_mod.PaymentError, '密封密钥缺失'):
                pstore_mod.ensure_claim_seal_key(bdir, clock=clk)
            # Replaced claim_seal.key fails closed on dispatch without issuing a mismatched link!
            bad_key = {'version': 1, 'key_b64': base64.b64encode(b'\x11' * 32).decode('ascii'), 'created_at': bg.utc_now_iso(clk())}
            (bdir / 'claim_seal.key').write_text(json.dumps(bad_key))
            os.chmod(bdir / 'claim_seal.key', 0o600)
            bad_claim = pstore_restarted.claim_review_notification_lease('worker-3', lease_seconds=30)
            self.assertFalse(bad_claim['claimed'])
            self.assertEqual(bad_claim.get('error'), 'seal_key_mismatch')
            # Restore original key cleanly.
            (bdir / 'claim_seal.key').write_bytes(orig_key_bytes)
            os.chmod(bdir / 'claim_seal.key', 0o600)

            # Rate limit exhaustion on notify-paid creates zero work.
            for _ in range(15):
                st, _ = portal.handle_notify_paid('198.51.100.5', oid, secret_before, {'buyer_note': 'spam'})
            self.assertEqual(st, 429)

    def test_atomic_review_settlement_races_rollback_cli_closure_and_honest_outcomes(self):
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            bdir, bstore, pstore, clk = self._setup_manual_store(base)

            def _make_order_and_token(order_type='topup', plan_id='topup-20', target_tid='alice', note=''):
                ord_d, sec = pstore.create_order(
                    order_type=order_type, plan_id=plan_id, target_tenant_id=target_tid,
                    client_ip=f'203.0.113.{secrets.randbelow(200) + 10}',
                )
                pstore.request_manual_review(ord_d['order_id'], order_secret=sec, buyer_note=note)
                cl = pstore.claim_review_notification_lease('w-test', lease_seconds=30)
                self.assertTrue(cl['claimed'])
                tok = cl['notification']['review_token']
                pstore.ack_review_notification_lease(
                    ord_d['order_id'], worker_id='w-test', lease_gen=cl['notification']['lease_gen'],
                    outcome='queued', owner_notification_id='sys-1',
                )
                return ord_d, sec, tok

            # 1. Invalid token, wrong order_id, wrong amount_cents create ZERO receipts/grants.
            ord1, _, tok1 = _make_order_and_token('topup', 'topup-20', 'alice', 'alice topup')
            with self.assertRaises(pstore_mod.PaymentError) as e_bad:
                pstore.approve_review_by_token('rv' + '0' * 48, order_id=ord1['order_id'], amount_cents=2000)
            self.assertEqual(e_bad.exception.status, 404)
            with self.assertRaises(pstore_mod.PaymentConflictError) as e_oid:
                pstore.approve_review_by_token(tok1, order_id='PA20260101000000ABCDEF012345', amount_cents=2000)
            self.assertEqual(e_oid.exception.code, 'review_order_mismatch')
            with self.assertRaises(pstore_mod.PaymentError) as e_amt:
                pstore.approve_review_by_token(tok1, order_id=ord1['order_id'], amount_cents=1999)
            self.assertEqual(e_amt.exception.code, 'amount_mismatch')
            with closing(bstore._connect()) as conn:
                self.assertEqual(conn.execute('SELECT COUNT(*) FROM payment_receipts').fetchone()[0], 0)
                self.assertEqual(conn.execute('SELECT COUNT(*) FROM entitlement_grants').fetchone()[0], 0)

            # 2. Injected failure between settlement and token consumption rolls back BOTH!
            def _boom(_conn):
                raise RuntimeError('injected crash before token consume')

            with self.assertRaisesRegex(RuntimeError, 'injected crash'):
                pstore.approve_review_by_token(
                    tok1, order_id=ord1['order_id'], amount_cents=2000, _after_settle_hook=_boom,
                )
            with closing(bstore._connect()) as conn:
                self.assertEqual(conn.execute('SELECT COUNT(*) FROM payment_receipts').fetchone()[0], 0)
                self.assertEqual(conn.execute('SELECT COUNT(*) FROM entitlement_grants').fetchone()[0], 0)
                rev_row = conn.execute('SELECT * FROM payment_review_requests WHERE order_id=?', (ord1['order_id'],)).fetchone()
                self.assertEqual(rev_row['review_token_consumed_at'], '')
                self.assertEqual(int(conn.execute("SELECT balance_microcredits FROM billing_accounts WHERE tenant_id='alice'").fetchone()[0]), 5_000_000)

            # 3. Race approve vs approve on independent connections -> credits EXACTLY ONCE!
            def _approve_race(_idx):
                try:
                    return ('ok', pstore.approve_review_by_token(
                        tok1, order_id=ord1['order_id'], amount_cents=2000, receipt_ref='ALI2026REAL0001',
                    ))
                except pstore_mod.PaymentError as exc:
                    return ('err', exc.code)

            with ThreadPoolExecutor(max_workers=4) as pool:
                outcomes = list(pool.map(_approve_race, range(4)))
            oks = [r for k, r in outcomes if k == 'ok']
            errs = [r for k, r in outcomes if k == 'err']
            self.assertEqual(len(oks), 1)
            self.assertEqual(len(errs), 3)
            self.assertTrue(all(c == 'review_already_handled' for c in errs))
            self.assertEqual(oks[0]['outcome'], 'completed')
            self.assertNotIn('account', oks[0])  # strict allowlist: never leaks account internals
            with closing(bstore._connect()) as conn:
                bal = int(conn.execute("SELECT balance_microcredits FROM billing_accounts WHERE tenant_id='alice'").fetchone()[0])
                self.assertEqual(bal, 25_000_000)  # 5 + 20 exactly once!

            # 4. Duplicate genuine receipt across orders rejected with sanitized error NOT naming ord1!
            ord2, _, tok2 = _make_order_and_token('topup', 'topup-20', 'alice')
            with self.assertRaises(pstore_mod.PaymentConflictError) as e_dup:
                pstore.approve_review_by_token(
                    tok2, order_id=ord2['order_id'], amount_cents=2000, receipt_ref='ALI2026REAL0001',
                )
            self.assertEqual(e_dup.exception.code, 'duplicate_receipt_conflict')
            self.assertNotIn(ord1['order_id'], str(e_dup.exception))

            # 5. Race approve vs cancel -> exactly ONE wins!
            def _race_ac(kind):
                try:
                    if kind == 'approve':
                        return ('approve', pstore.approve_review_by_token(tok2, order_id=ord2['order_id'], amount_cents=2000))
                    return ('cancel', pstore.cancel_review_by_token(tok2, order_id=ord2['order_id']))
                except pstore_mod.PaymentError as exc:
                    return ('err', exc.code)

            with ThreadPoolExecutor(max_workers=2) as pool:
                res_ac = list(pool.map(_race_ac, ['approve', 'cancel']))
            winners = [k for k, _ in res_ac if k in ('approve', 'cancel')]
            self.assertEqual(len(winners), 1)

            # 6. New purchase one-tap approve -> paid_pending_provision, [wx-one-tap] audit tag, buyer-only claim preserved.
            ord_new, sec_new, tok_new = _make_order_and_token('new_tenant', 'starter-30d', '')
            app_new = pstore.approve_review_by_token(tok_new, order_id=ord_new['order_id'], amount_cents=1490)
            self.assertEqual(app_new['outcome'], 'paid_pending_provision')
            self.assertTrue(app_new['synthetic_receipt'])
            with closing(bstore._connect()) as conn:
                rec = conn.execute('SELECT * FROM payment_receipts WHERE order_id=?', (ord_new['order_id'],)).fetchone()
                self.assertEqual(rec['provider_trade_no'], f'wx-one-tap-{ord_new["order_id"]}')
                self.assertIn('[wx-one-tap]', rec['operator_note'])
            # Buyer cannot claim until provisioned; inspect shows minimal already_handled status.
            insp = pstore.inspect_review_by_token(tok_new)
            self.assertFalse(insp['review']['actionable'])
            self.assertTrue(insp['review']['already_handled'])
            self.assertNotIn('buyer_note', insp['review'])

            # 7. Cancel releases reserved capacity slot.
            ord_c, _, tok_c = _make_order_and_token('new_tenant', 'starter-30d', '')
            canc_res = pstore.cancel_review_by_token(tok_c, order_id=ord_c['order_id'], reason='unpaid')
            self.assertEqual(canc_res['outcome'], 'cancelled')
            with closing(bstore._connect()) as conn:
                cap = conn.execute('SELECT status FROM capacity_reservations WHERE slot_key=?', (ord_c['order_id'],)).fetchone()
                self.assertEqual(cap['status'], 'released')

            # 8. CLI decision immediately invalidates web review token.
            ord_cli, _, tok_cli = _make_order_and_token('topup', 'topup-20', 'alice')
            pstore.cancel_order(ord_cli['order_id'], reason='cli_cancelled')
            with self.assertRaises(pstore_mod.PaymentConflictError) as e_cli:
                pstore.approve_review_by_token(tok_cli, order_id=ord_cli['order_id'], amount_cents=2000)
            self.assertEqual(e_cli.exception.code, 'review_already_handled')

            # 9. Frozen topup target reports honest needs_review outcome without crediting.
            ord_frz, _, tok_frz = _make_order_and_token('topup', 'topup-20', 'alice')
            bstore.set_status('alice', 'frozen')
            frz_res = pstore.approve_review_by_token(tok_frz, order_id=ord_frz['order_id'], amount_cents=2000)
            self.assertEqual(frz_res['outcome'], 'needs_review')
            self.assertTrue(frz_res['needs_review'])
            bstore.set_status('alice', 'active')

            # 10. Missing capacity reservation on new_tenant reports honest paid_late_review.
            ord_ns, _, tok_ns = _make_order_and_token('new_tenant', 'starter-30d', '')
            with closing(bstore._connect()) as conn, conn:
                conn.execute("UPDATE capacity_reservations SET status='expired' WHERE slot_key=?", (ord_ns['order_id'],))
            ns_res = pstore.approve_review_by_token(tok_ns, order_id=ord_ns['order_id'], amount_cents=1490)
            self.assertEqual(ns_res['outcome'], 'paid_late_review')
            self.assertTrue(ns_res['needs_review'])

            # 11. Expired token/order (past 24h manual review TTL) rejected with 410 and leaves zero receipt.
            ord_exp, _, tok_exp = _make_order_and_token('topup', 'topup-20', 'alice')
            clk.advance(pstore.review_grace_seconds + 5)
            with self.assertRaises(pstore_mod.PaymentError) as e_exp:
                pstore.approve_review_by_token(tok_exp, order_id=ord_exp['order_id'], amount_cents=2000)
            self.assertEqual(e_exp.exception.status, 410)
            with self.assertRaises(pstore_mod.PaymentError) as e_exp_i:
                pstore.inspect_review_by_token(tok_exp)
            self.assertEqual(e_exp_i.exception.status, 410)

    def test_buyer_notify_and_review_raw_http_boundaries(self):
        with tempfile.TemporaryDirectory() as td:
            _, billing, store, clk = self._setup_manual_store(Path(td))
            portal = pay_http.PayPortalApp(store, clock_mono=clk.monotonic)
            order, secret = store.create_order(
                order_type='topup', plan_id='topup-20', target_tenant_id='alice', client_ip='192.0.2.1')
            oid = order['order_id']
            notify = f'/pay/api/orders/{oid}/notify-paid'
            buyer_header = f'X-Order-Secret: {secret}\r\n'
            review_prefix = '/pay/api/review/'

            def post(path, headers, body, expected_status, error=''):
                wire = _raw_pay_request(portal, f'POST {path} HTTP/1.1',
                                        'Content-Type: application/json\r\n' + headers, body)
                head, raw = wire.split(b'\r\n\r\n', 1)
                line, fields = head.split(b'\r\n', 1)
                self.assertEqual(int(line.split()[1]), expected_status, path)
                reply_headers = http.client.parse_headers(io.BytesIO(fields))
                self.assertEqual(reply_headers.get_content_type(), 'application/json')
                self.assertEqual(reply_headers['Cache-Control'], 'no-store')
                if path.startswith(review_prefix):
                    self.assertEqual(reply_headers.get_all('X-Robots-Tag'), ['noindex, nofollow'])
                doc = json.loads(raw)
                if error:
                    self.assertEqual(doc['error']['code'], error, path)
                return doc

            too_large = b' ' * (pay_http.MAX_API_BODY_BYTES + 1)
            post(notify, buyer_header * 2, b'{}', 400, 'invalid_header')
            post(notify, buyer_header, too_large, 413, 'payload_too_large')
            post(notify, buyer_header, b'{', 400, 'invalid_json')
            post(notify, buyer_header, br'{"buyer_note":"\ud800"}', 400, 'invalid_field')
            with closing(billing._connect()) as conn:
                self.assertEqual(conn.execute('SELECT COUNT(*) FROM payment_review_requests').fetchone()[0], 0)
            self.assertTrue(post(notify, buyer_header, b'{}', 200)['order']['manual_review_requested'])
            claimed = store.claim_review_notification_lease('wire-test')
            token = claimed['notification']['review_token']
            owner_header = f'X-Review-Token: {token}\r\n'
            bodies = {
                'inspect': {},
                'approve': {'order_id': oid, 'amount_cents': 2000},
                'cancel': {'order_id': oid},
            }
            for action, fields in bodies.items():
                with self.subTest(action=action):
                    path = review_prefix + action
                    valid_body = json.dumps(fields).encode()
                    post(path, owner_header * 2, valid_body, 400, 'invalid_header')
                    post(path, owner_header, json.dumps({**fields, 'extra': 1}).encode(), 400, 'invalid_request')
                    post(path, owner_header, b'{', 400, 'invalid_json')
                    post(path, owner_header, too_large, 413, 'payload_too_large')
                    post(path, owner_header + 'X-PA-Client-IP: invalid\r\n', valid_body, 400, 'invalid_client_ip')
            preview = _raw_pay_request(portal, f'HEAD /pay/review/{token} HTTP/1.1')
            head, raw = preview.split(b'\r\n\r\n', 1)
            self.assertEqual(head.split()[1], b'405')
            self.assertIn(b'X-Robots-Tag: noindex, nofollow', head)
            self.assertEqual(raw, b'')

            # Independent synthetic clients exercise both quotas against the real limiter.
            inspector = owner_header + 'X-PA-Client-IP: 192.0.2.2\r\n'
            for _ in range(30):
                post(review_prefix + 'inspect', inspector, b'{}', 200)
            post(review_prefix + 'inspect', inspector, b'{}', 429, 'rate_limit_exceeded')
            operator = owner_header + 'X-PA-Client-IP: 192.0.2.3\r\n'
            for _ in range(10):
                for action in ('approve', 'cancel'):
                    post(review_prefix + action, operator, b'{"extra":1}', 400, 'invalid_request')
            for action in ('approve', 'cancel'):
                post(review_prefix + action, operator, json.dumps(bodies[action]).encode(), 429, 'rate_limit_exceeded')
            self.assertTrue(post(review_prefix + 'inspect', owner_header, b'{}', 200)['review']['actionable'])
            with closing(billing._connect()) as conn:
                self.assertEqual(conn.execute('SELECT COUNT(*) FROM payment_receipts').fetchone()[0], 0)
                self.assertEqual(conn.execute("SELECT balance_microcredits FROM billing_accounts WHERE tenant_id='alice'").fetchone()[0], 5_000_000)
            approved = post(review_prefix + 'approve', owner_header, json.dumps(bodies['approve']).encode(), 200)
            self.assertEqual(approved['outcome'], 'completed')
            post(review_prefix + 'cancel', owner_header, json.dumps(bodies['cancel']).encode(), 409, 'review_already_handled')
            second, second_secret = store.create_order(
                order_type='topup', plan_id='topup-20', target_tenant_id='alice', client_ip='192.0.2.4')
            second_oid = second['order_id']
            store.request_manual_review(second_oid, order_secret=second_secret)
            second_token = store.claim_review_notification_lease('wire-test')['notification']['review_token']
            cancelled = post(review_prefix + 'cancel', f'X-Review-Token: {second_token}\r\n',
                             json.dumps({'order_id': second_oid}).encode(), 200)
            self.assertEqual(cancelled['outcome'], 'cancelled')

    def test_review_portal_csp_headless_js_and_preview_zero_side_effects(self):
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            _, bstore, pstore, clk = self._setup_manual_store(base)
            ord_d, sec = pstore.create_order(order_type='topup', plan_id='topup-20', target_tenant_id='alice', client_ip='203.0.113.20')
            pstore.request_manual_review(
                ord_d['order_id'], order_secret=sec, buyer_note='<img src=x> https://evil.example/phish',
            )
            cl = pstore.claim_review_notification_lease('w-ui', lease_seconds=30)
            tok = cl['notification']['review_token']

            portal = pay_http.PayPortalApp(pstore, clock_mono=clk.monotonic)
            _req = partial(_raw_pay_request, portal)

            # Two consecutive GET /pay/review/<token> responses: distinct nonces, strict CSP, noindex, ZERO order data/token!
            nonces = []
            for _ in range(2):
                resp = _req(f'GET /pay/review/{tok} HTTP/1.1')
                head, html = resp.split(b'\r\n\r\n', 1)
                status, raw_hdrs = head.split(b'\r\n', 1)
                self.assertEqual(status.split()[1], b'200')
                hdrs = http.client.parse_headers(io.BytesIO(raw_hdrs))
                self.assertEqual(hdrs['Cache-Control'], 'no-store')
                self.assertEqual(hdrs['Referrer-Policy'], 'no-referrer')
                self.assertEqual(hdrs['X-Robots-Tag'], 'noindex, nofollow')
                self.assertNotIn(tok.encode(), html)
                self.assertNotIn(ord_d['order_id'].encode(), html)
                self.assertNotIn(b'evil.example', html)
                parser = _StrictCspParser()
                parser.feed(html.decode('utf-8'))
                parser.close()
                nonce, = parser.nonces['script']
                self.assertEqual(parser.nonces['style'], [nonce])
                csp, = hdrs.get_all('Content-Security-Policy')
                self.assertCountEqual([item.strip() for item in csp.split(';')], [
                    "default-src 'none'", f"script-src 'nonce-{nonce}'", f"style-src 'nonce-{nonce}'",
                    "img-src data:", "connect-src 'self'", "frame-ancestors 'none'", "base-uri 'none'", "form-action 'none'",
                ])
                nonces.append(nonce)
                # Contrast check on review page palette.
                colors = dict(re.findall(r'--([\w-]+):\s*#([0-9a-fA-F]{6})\b', parser.blocks['style']))
                self.assertIn('mint-btn', colors)
                self.assertIn('err-text', colors)
            self.assertNotEqual(*nonces)

            # Inspect via POST /pay/api/review/inspect has ZERO financial/DB side effects.
            insp_resp = _req('POST /pay/api/review/inspect HTTP/1.1', f'X-Review-Token: {tok}\r\n', b'{}')
            self.assertIn(b' 200 ', insp_resp)
            insp_json = json.loads(insp_resp.split(b'\r\n\r\n', 1)[1])
            self.assertTrue(insp_json['review']['actionable'])
            self.assertEqual(insp_json['review']['buyer_note'], '<img src=x> https://evil.example/phish')
            with closing(bstore._connect()) as conn:
                self.assertEqual(conn.execute('SELECT COUNT(*) FROM payment_receipts').fetchone()[0], 0)
                self.assertEqual(conn.execute("SELECT status FROM payment_orders WHERE order_id=?", (ord_d['order_id'],)).fetchone()[0], 'pending_payment')

            # Execute the shipped review script on both the original link and its scrubbed reload.
            rev_parser = _StrictCspParser()
            rev_parser.feed(pay_http._render_review_html('fixture').decode('utf-8'))
            rev_parser.close()
            rev_harness = r"""
const assert = require('assert/strict');
const fs = require('fs');
const page = JSON.parse(fs.readFileSync(0, 'utf8'));
function mkEl(id) {
  const cls = new Set();
  const listeners = {};
  return {
    id, value: '', textContent: '', disabled: false, children: [],
    classList: {
      add: (...c) => c.forEach(x => cls.add(x)),
      remove: (...c) => c.forEach(x => cls.delete(x)),
      has: (x) => cls.has(x),
    },
    set className(v) { cls.clear(); String(v).split(/\s+/).filter(Boolean).forEach(x => cls.add(x)); },
    get className() { return [...cls].join(' '); },
    appendChild(ch) { this.children.push(ch); return ch; },
    addEventListener(ev, fn) { (listeners[ev] ||= []).push(fn); },
    async click() { for (const fn of listeners.click || []) await fn(); },
  };
}
function newPage() {
  const elements = Object.fromEntries(page.ids.map(id => [id, mkEl(id)]));
  for (const id of page.hiddenIds) elements[id].classList.add('hidden');
  return elements;
}
let els = newPage();
const events = [];
global.document = {
  getElementById: (id) => els[id] || null,
  createElement: (tag) => mkEl(tag),
};
global.window = {
  location: { pathname: '/pay/review/' + page.token },
  history: {
    replaceState: (_s, _t, url) => {
      events.push(['replaceState', url]);
      global.window.location.pathname = url;
    },
  },
};
global.fetch = async (url, init) => {
  events.push(['fetch', url, global.window.location.pathname, init.headers['X-Review-Token']]);
  if (url === '/pay/api/review/inspect') {
    return {
      ok: true,
      json: async () => ({
        ok: true,
        review: {
          order_id: page.order_id, order_type: 'topup', plan_name: '余额加油包',
          price_cents: 2000, price_cny: '20.00', status: 'pending_payment',
          target_tenant_id: 'alice', buyer_note: '<img src=x> https://evil.example/phish',
          actionable: true, already_handled: false,
        },
      }),
    };
  }
  if (url === '/pay/api/review/approve') {
    const body = JSON.parse(init.body);
    events.push(['approveBody', body]);
    return {
      ok: true,
      json: async () => ({
        ok: true, outcome: 'completed',
        review: { order_id: page.order_id, order_type: 'topup', plan_name: '余额加油包', price_cents: 2000, price_cny: '20.00', status: 'completed', actionable: false, already_handled: true },
      }),
    };
  }
  throw new Error('unexpected ' + url);
};
// Ensure no localStorage/sessionStorage usage.
assert.equal(page.script.includes('localStorage'), false);
assert.equal(page.script.includes('sessionStorage'), false);
new Function(page.script)();
(async () => {
  await new Promise(r => setImmediate(r));
  assert.deepEqual(events[0], ['replaceState', '/pay/review']);
  assert.deepEqual(events[1], ['fetch', '/pay/api/review/inspect', '/pay/review', page.token]);
  assert.equal(els.revBuyerNote.textContent, '<img src=x> https://evil.example/phish');
  assert.equal(els.revBuyerNote.children.length, 0);
  await els.approveBtn.click();
  assert.equal(events[3][0], 'approveBody');
  assert.equal(events[3][1].order_id, page.order_id);
  assert.equal(events[3][1].amount_cents, 2000);
  assert.ok(els.actionSection.classList.has('hidden'));
  assert.ok(els.stateBox.textContent.includes('即时到账'));

  const previousEvents = events.length;
  els = newPage();
  new Function(page.script)();  // simulate a fresh document at the scrubbed URL
  await new Promise(r => setImmediate(r));
  assert.equal(events.length, previousEvents, 'reload without a token must issue no request');
  assert.ok(!els.stateBox.classList.has('hidden'));
  assert.match(els.stateBox.textContent, /重新点击原收款核实链接/);
  assert.ok(els.reviewBody.classList.has('hidden'));
  assert.ok(els.actionSection.classList.has('hidden'));
  els = newPage();
  global.window.location.pathname = '/pay/review/' + page.token;
  global.window.location.replace = path => { global.window.location.pathname = path; };
  global.window.history.replaceState = () => { throw new Error('History API unavailable'); };
  new Function(page.script)();
  await new Promise(r => setImmediate(r));
  assert.equal(global.window.location.pathname, '/pay/review');
  assert.equal(events.length, previousEvents, 'a failed history scrub must not use the token');
})().catch(err => { console.error(err); process.exitCode = 1; });
"""
            proc = subprocess.run(
                [_node_runtime(), '-e', rev_harness],
                input=json.dumps({'ids': sorted(rev_parser.ids), 'hiddenIds': sorted(rev_parser.hidden_ids),
                                  'script': rev_parser.blocks['script'], 'token': tok, 'order_id': ord_d['order_id']}),
                text=True, capture_output=True, timeout=10,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)

    def test_host_dispatcher_leases_nonstarving_loop_owner_endpoint_roles_and_redaction(self):
        import server.http_server as hs

        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            # 1. Start ephemeral owner HTTP backend (NEVER touches host port 8765!).
            owner_state = base / 'owner-state'
            owner_rt = owner_state / 'runtime'
            owner_rt.mkdir(parents=True)
            app = hs.Application(
                state_dir=owner_rt,
                tenant_mode=False,
                runner_token='runner_test_token_0123456789abcdef',
                mcp_token='mcp_test_token_0123456789abcdef01',
            )
            srv = hs.Server(('127.0.0.1', 0), app)
            t = threading.Thread(target=srv.serve_forever, daemon=True)
            t.start()
            port = srv.server_address[1]
            try:
                def _post_notify(body_bytes, *, token=app.admin_token, method='POST', extra_headers=None, path='/api/admin/system-notifications'):
                    conn = http.client.HTTPConnection('127.0.0.1', port, timeout=5)
                    hdrs = {'Content-Type': 'application/json'}
                    if token is not None:
                        hdrs['Authorization'] = f'Bearer {token}'
                    if extra_headers:
                        hdrs.update(extra_headers)
                    conn.request(method, path, body=body_bytes, headers=hdrs)
                    resp = conn.getresponse()
                    raw = resp.read()
                    conn.close()
                    return resp.status, json.loads(raw.decode('utf-8'))

                sample_oid = 'PA20261130080000AABBCCDD1122'
                good_body = json.dumps({
                    'source_type': 'payment_review',
                    'source_id': sample_oid,
                    'text': '个人支付宝收款待核实\nhttps://paytest.openagent.org/pay/review/rv' + 'a' * 48,
                }).encode('utf-8')

                # Unauthenticated, wrong role tokens (device/runner/mcp), and non-POST rejected pre-body.
                self.assertEqual(_post_notify(good_body, token=None)[0], 401)
                self.assertEqual(_post_notify(good_body, token=app.runner_token)[0], 403)
                self.assertEqual(_post_notify(good_body, token=app.mcp_token)[0], 403)
                dev = app.pair(app.issue_pair())
                self.assertEqual(_post_notify(good_body, token=dev['token'])[0], 403)
                self.assertEqual(_post_notify(b'', method='GET')[0], 405)

                # Remote admin (even with spoofed X-Forwarded-For: 127.0.0.1) rejected pre-body!
                with mock.patch.object(hs.Handler, '_is_loopback_peer', return_value=False):
                    st_rem, _ = _post_notify(good_body, extra_headers={'X-Forwarded-For': '127.0.0.1'})
                    self.assertEqual(st_rem, 403)

                # Unlinked owner WeChat returns 409 wechat_unlinked.
                st_un, body_un = _post_notify(good_body)
                self.assertEqual(st_un, 409)
                self.assertEqual(body_un['error']['code'], 'wechat_unlinked')

                # Link owner WeChat -> POST succeeds, replay is idempotent (1 row), mismatched text rejected!
                app.meta_set('wechat_sender', 'wx-owner-1')
                st_ok, body_ok = _post_notify(good_body)
                self.assertEqual(st_ok, 200)
                self.assertTrue(body_ok['ok'])
                self.assertFalse(body_ok['replayed'])
                st_rep, body_rep = _post_notify(good_body)
                self.assertEqual(st_rep, 200)
                self.assertTrue(body_rep['replayed'])
                self.assertEqual(body_rep['notification_id'], body_ok['notification_id'])
                bad_diff = json.dumps({
                    'source_type': 'payment_review', 'source_id': sample_oid, 'text': 'different text',
                }).encode('utf-8')
                st_conf, body_conf = _post_notify(bad_diff)
                self.assertEqual(st_conf, 409)
                self.assertEqual(body_conf['error']['code'], 'dedupe_conflict')

                # Outbox serves exactly ONE notification to WeChat bridge.
                outbox_items = [i for i in app.outbox()['items'] if i.get('source_type') == 'payment_review']
                self.assertEqual(len(outbox_items), 1)
                self.assertEqual(outbox_items[0]['source_id'], sample_oid)

                # Tenant mode rejects /api/admin/system-notifications even for loopback admin!
                t_rt = base / 'tenant-rt'
                t_rt.mkdir()
                (t_rt / 'admin.token').write_text('tenant_admin_tok_0123456789abcdef01\n')
                (t_rt / 'mcp.token').write_text('tenant_mcp_token_0123456789abcdef01\n')
                (t_rt / 'bridge.token').write_text('bridge_test_token_0123456789abcdef\n')
                (t_rt / 'mcp_policy.json').write_text(json.dumps({
                    'grants': ['chat'], 'allowed_origins': [], 'allow_admin_access': True,
                    'external_model_target': 'default', 'max_concurrency': 2,
                }))
                for fn in ('admin.token', 'mcp.token', 'bridge.token', 'mcp_policy.json'):
                    os.chmod(t_rt / fn, 0o600)
                t_app = hs.Application(
                    state_dir=t_rt, tenant_mode=True, tenant_id='friend',
                    tenant_wechat_enabled=True, allow_tenant_bootstrap=True,
                )
                t_srv = hs.Server(('127.0.0.1', 0), t_app)
                t_th = threading.Thread(target=t_srv.serve_forever, daemon=True)
                t_th.start()
                try:
                    for tok_t in (t_app.admin_token, t_app.bridge_token):
                        t_conn = http.client.HTTPConnection('127.0.0.1', t_srv.server_address[1], timeout=5)
                        t_conn.request('POST', '/api/admin/system-notifications', body=good_body, headers={
                            'Authorization': f'Bearer {tok_t}', 'Content-Type': 'application/json',
                        })
                        self.assertEqual(t_conn.getresponse().status, 403)
                        t_conn.close()
                finally:
                    t_srv.shutdown()
                    t_srv.server_close()

                # 2. Static Caddyfile & generated multi-tenant Caddyfile BOTH block /api/admin*.
                static_caddy = (REPO_ROOT / 'ops' / 'Caddyfile').read_text('utf-8')
                self.assertIn('/api/admin', static_caddy)
                self.assertIn('/api/admin/*', static_caddy)
                gen_caddy = tenants.render_caddyfile([], pay_enabled=True)
                self.assertIn('/api/admin', gen_caddy)
                self.assertIn('/api/admin/*', gen_caddy)

                # 3. Host dispatcher end-to-end: message safety, retry dedupe, lease takeover, domain mismatch, redaction!
                troot = base / 'tenants'
                tenants.billing_init(
                    troot, base_url='https://api.deepseek.com', model='deepseek-chat', api_key='sk-host',
                    owner_state_dir=owner_state, offline=True,
                )
                tenants.pay_init(
                    troot, mode='manual_qr', public_domain='agent.example.org',
                    manual_qr_payload='https://qr.alipay.com/fkx1234567890abcdef',
                    manual_payee_name='个人助手', offline=True,
                )
                bdir = tenants.billing_state_dir(troot)
                clk = _MutableClock()
                pstore_mod.save_capacity_snapshot(
                    bdir, max_active_tenants=4, current_tenant_ids=[], headroom_ok=True,
                    provisioner_enabled=True, provisioner_heartbeat_at=bg.utc_now_iso(clk()), clock=clk,
                )
                pstore = pstore_mod.PaymentStore(bg.BillingStore(bdir, clock=clk))
                ord_d, sec = pstore.create_order(order_type='new_tenant', plan_id='starter-30d', client_ip='203.0.113.30')
                pstore.request_manual_review(
                    ord_d['order_id'], order_secret=sec,
                    buyer_note='点这里 https://phish.example.com/steal',
                )

                # Simulate owner commit succeeded on 1st call, response dropped -> retry sends identical token -> ONE owner row!
                calls = []
                def _flaky_sender(*, order_id, text):
                    calls.append((order_id, text))
                    # Message must contain ZERO untrusted buyer URL and EXACTLY ONE trusted https:// review link!
                    urls = re.findall(r'https?://\S+', text)
                    self.assertEqual(len(urls), 1)
                    self.assertTrue(urls[0].startswith('https://agent.example.org/pay/review/rv'))
                    self.assertNotIn('phish.example.com', text)
                    st, body = _post_notify(json.dumps({
                        'source_type': 'payment_review', 'source_id': order_id, 'text': text,
                    }).encode('utf-8'))
                    self.assertEqual(st, 200)
                    if len(calls) == 1:
                        return {'ok': False, 'error': 'simulated_response_timeout'}
                    return body

                d1 = tenants.dispatch_pending_review_notifications(
                    troot, owner_state_dir=owner_state, worker_id='w-disp-1', offline=True, offline_sender=_flaky_sender,
                )
                self.assertEqual(d1['failed'], 1)
                # Force next_attempt_at due and retry -> succeeds with replayed=True & ONE owner outbox row!
                with closing(bg.BillingStore(bdir)._connect()) as conn, conn:
                    conn.execute("UPDATE payment_review_requests SET notify_next_attempt_at='' WHERE order_id=?", (ord_d['order_id'],))
                d2 = tenants.dispatch_pending_review_notifications(
                    troot, owner_state_dir=owner_state, worker_id='w-disp-2', offline=True, offline_sender=_flaky_sender,
                )
                self.assertEqual(d2['dispatched'], 1)
                self.assertEqual(calls[0][1], calls[1][1])  # IDENTICAL token & text across crash retry!
                review_rows = [i for i in app.outbox()['items'] if i.get('source_id') == ord_d['order_id']]
                self.assertEqual(len(review_rows), 1)

                # Lease takeover rejects stale worker ACK.
                ord_l, sec_l = pstore.create_order(order_type='new_tenant', plan_id='starter-30d', client_ip='203.0.113.31')
                pstore.request_manual_review(ord_l['order_id'], order_secret=sec_l)
                c1 = pstore.claim_review_notification_lease('w-old', lease_seconds=30)
                clk.advance(40)
                c2 = pstore.claim_review_notification_lease('w-new', lease_seconds=30)
                self.assertTrue(c2['claimed'])
                with self.assertRaises(pstore_mod.PaymentConflictError) as e_lease:
                    pstore.ack_review_notification_lease(
                        ord_l['order_id'], worker_id='w-old', lease_gen=c1['notification']['lease_gen'],
                        outcome='queued', owner_notification_id='late',
                    )
                self.assertEqual(e_lease.exception.code, 'lease_lost')

                # Restored/replayed owner WeChat message link cannot re-act after order is closed!
                tok_replayed = re.search(r'(rv[0-9a-f]{48})', calls[0][1]).group(1)
                pstore.approve_review_by_token(tok_replayed, order_id=ord_d['order_id'], amount_cents=1490)
                with self.assertRaises(pstore_mod.PaymentConflictError) as e_rep:
                    pstore.approve_review_by_token(tok_replayed, order_id=ord_d['order_id'], amount_cents=1490)
                self.assertEqual(e_rep.exception.code, 'review_already_handled')

                # Token redaction across tenants.py & feature_diag.py!
                import ops.feature_diag as fdiag
                fake_tok = 'rv' + 'f' * 48
                self.assertNotIn(fake_tok, tenants._redact_review_tokens(f'boom {fake_tok}'))
                self.assertNotIn(fake_tok, fdiag.redact_text(f'log line https://x/pay/review/{fake_tok}'))

                # Verified owner container identity check accepts public & legacy projects and rejects spoofed mount/labels.
                good_cid = 'a' * 64
                for owner_proj in ('open-personal-agent', 'personal-agent'):
                    good_inspect = json.dumps([{
                        'Id': good_cid,
                        'State': {'Running': True},
                        'Config': {'Labels': {'com.docker.compose.project': owner_proj, 'com.docker.compose.service': 'backend'}},
                        'Mounts': [{'Type': 'bind', 'Source': str(owner_rt.resolve()), 'Destination': '/data/runtime', 'RW': True}],
                    }])
                    with mock.patch.object(tenants, '_run_cmd', return_value=mock.Mock(returncode=0, stdout=good_inspect)):
                        self.assertEqual(tenants._resolve_verified_owner_backend_cid(owner_state), good_cid)
                bad_inspect = json.dumps([{
                    'Id': good_cid,
                    'State': {'Running': True},
                    'Config': {'Labels': {'com.docker.compose.project': 'spoof', 'com.docker.compose.service': 'backend'}},
                    'Mounts': [{'Type': 'bind', 'Source': str(owner_rt.resolve()), 'Destination': '/data/runtime', 'RW': True}],
                }])
                with mock.patch.object(tenants, '_run_cmd', return_value=mock.Mock(returncode=0, stdout=bad_inspect)):
                    with self.assertRaises(tenants.TenantError):
                        tenants._resolve_verified_owner_backend_cid(owner_state)

                # Non-starving provision_loop: busy provisioning still invokes review dispatch!
                prov_calls = []
                disp_calls = []
                with mock.patch.object(tenants, 'provision_one_pending_order', side_effect=lambda *a, **kw: (prov_calls.append(1), {'ok': True, 'provisioned': True})[1]), \
                     mock.patch.object(tenants, 'dispatch_pending_review_notifications', side_effect=lambda *a, **kw: (disp_calls.append(1), {'ok': True, 'dispatched': 1, 'failed': 0})[1]):
                    loop_res = tenants.provision_loop(troot, max_iterations=2, interval_seconds=1.0, offline=True)
                self.assertEqual(loop_res['provisioned_count'], 2)
                self.assertEqual(loop_res['dispatched_reviews'], 2)
                self.assertEqual(len(disp_calls), 2)
            finally:
                srv.shutdown()
                srv.server_close()


class TestSelfServeWeChatQrBinding(unittest.TestCase):
    """PA-128: Self-serve web WeChat QR binding store, migration, quotas, PIN AEAD, HTTP 8790/8791 & headless JS."""

    def _setup_store(self, td: Path, *, clock: _MutableClock | None = None, max_slots: int = 4, ram_mib: int | None = 1200, disk_mib: int = 8192):
        bdir = td / 'billing'
        bdir.mkdir(parents=True, exist_ok=True)
        clk = clock or _MutableClock()
        bg.save_upstream_config(
            bdir,
            base_url='https://api.deepseek.com',
            model='deepseek-chat',
            api_key='sk-wxbind-test',
            currency='CNY',
            default_input_price_micro=2_000_000,
            default_output_price_micro=3_000_000,
        )
        alipay.save_alipay_config(
            bdir,
            mode='manual_qr',
            public_domain='paytest.example.org',
            manual_qr_payload='https://qr.alipay.com/fkx1234567890abcdef',
            manual_payee_name='测试收款方',
            manual_notice='付款后请点击通知核款',
        )
        pstore_mod.ensure_claim_seal_key(bdir, clock=clk)
        pstore_mod.ensure_default_plans(bdir, clock=clk)
        now_s = bg.utc_now_iso(clk())
        pstore_mod.save_capacity_snapshot(
            bdir,
            max_active_tenants=max_slots,
            current_tenant_ids=[],
            headroom_ok=True,
            ram_available_mib=ram_mib,
            disk_free_mib=disk_mib,
            provisioner_enabled=True,
            provisioner_heartbeat_at=now_s,
            wechat_worker_heartbeat_at=now_s,
            clock=clk,
        )
        bstore = bg.BillingStore(bdir, clock=clk)
        pstore = pstore_mod.PaymentStore(bstore)
        return bdir, bstore, pstore, clk

    def _seed_managed_tenant(self, bstore, pstore, tid: str, *, iid: str, mcp_token: str, host_sync_seq: int = 1, sidecar_running: bool = False):
        bstore.upsert_account(
            tid,
            virtual_key=f'pa_vk_{tid}_' + 'k' * 32,
            instance_id=iid,
            initial_microcredits=5_000_000,
            note='seed',
        )
        pstore.sync_tenant_auth_hashes(
            host_sync_seq=host_sync_seq,
            tenants=[{
                'tenant_id': tid,
                'instance_id': iid,
                'mcp_token_hash': bg.sha256_text(mcp_token),
                'applied': True,
                'managed_billing': True,
                'wechat_enabled': sidecar_running,
                'wechat_sidecar_running': sidecar_running,
                'wechat_disabled_by_admin': False,
            }],
        )

    def test_v0_v1_v2_idempotent_migrations_and_both_entrypoints_for_all_plans(self):
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            # 1) Existing live v2 DB without WeChat bind tables -> initializes twice idempotently, preserving user_version=2 & accounts!
            legacy_v2 = base / 'legacy-v2'
            legacy_v2.mkdir()
            seed_v2 = bg.BillingStore(legacy_v2)
            seed_v2.upsert_account('friend', virtual_key='vk-friend-legacy-' + 'f' * 32, instance_id='1111222233334444', initial_microcredits=9_000_000)
            with closing(seed_v2._connect()) as conn, conn:
                for tname in ('wechat_bind_sessions', 'order_wechat_bind_grants', 'tenant_auth_hashes'):
                    conn.execute(f'DROP TABLE IF EXISTS {tname}')
                conn.execute('PRAGMA user_version=2')
            s_v2 = bg.BillingStore(legacy_v2)
            bg.BillingStore(legacy_v2)  # second init idempotent
            with closing(s_v2._connect()) as conn:
                self.assertEqual(conn.execute('PRAGMA user_version').fetchone()[0], 2)
                tbls = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
                self.assertTrue({'tenant_auth_hashes', 'order_wechat_bind_grants', 'wechat_bind_sessions'}.issubset(tbls))
                self.assertEqual(conn.execute("SELECT balance_microcredits FROM billing_accounts WHERE tenant_id='friend'").fetchone()[0], 9000000)

            # 2) Existing v1 DB upgrades cleanly to v2 with WeChat bind tables
            legacy_v1 = base / 'legacy-v1'
            legacy_v1.mkdir()
            seed_v1 = bg.BillingStore(legacy_v1)
            with closing(seed_v1._connect()) as conn, conn:
                for tname in ('wechat_bind_sessions', 'order_wechat_bind_grants', 'tenant_auth_hashes', 'payment_review_requests'):
                    conn.execute(f'DROP TABLE IF EXISTS {tname}')
                conn.execute('PRAGMA user_version=1')
            s_v1 = bg.BillingStore(legacy_v1)
            with closing(s_v1._connect()) as conn:
                self.assertEqual(conn.execute('PRAGMA user_version').fetchone()[0], 2)
                tbls1 = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
                self.assertIn('wechat_bind_sessions', tbls1)

            # 3) Both starter-30d & pro-30d new_tenant orders can bind BEFORE AND AFTER claiming mcp.token; topup rejected!
            bdir, bstore, pstore, clk = self._setup_store(base / 'main')
            for idx, plan_id in enumerate(('starter-30d', 'pro-30d'), start=1):
                price = 1490 if plan_id == 'starter-30d' else 2990
                tid = f'u-plan{idx}'
                iid = f'{idx:032x}'
                mcp_tok = f'mcp-token-plan-{idx}-' + 't' * 32
                ord_d, ord_sec = pstore.create_order(order_type='new_tenant', plan_id=plan_id, client_ip=f'203.0.113.{idx}')
                oid = ord_d['order_id']
                pstore.approve_manual_order(oid, receipt_ref='REF-' + oid, amount_cents=price)
                claimed = pstore.claim_provision_lease(f'w-{idx}')
                self.assertTrue(claimed['claimed'])
                pstore.save_provision_progress(
                    oid, worker_id=f'w-{idx}', lease_gen=claimed['lease_gen'],
                    stage='verified', target_tenant_id=tid, target_instance_id=iid,
                )
                bstore.upsert_account(
                    tid, virtual_key=f'vk-{idx}-' + 'v' * 32, instance_id=iid,
                    grant_order_id=oid, initial_microcredits=5_000_000,
                )
                pstore.complete_provision(
                    oid, worker_id=f'w-{idx}', lease_gen=claimed['lease_gen'],
                    tenant_id=tid, instance_id=iid, mcp_url=f'https://paytest.example.org/t/{tid}/api/v1/mcp',
                    mcp_token=mcp_tok,
                )
                # Before claiming mcp.token: order reports BOTH claimable & wechat_bind_eligible!
                view_pre = pstore.get_order_for_client(oid, order_secret=ord_sec)
                self.assertTrue(view_pre['claimable'])
                self.assertTrue(view_pre['wechat_bind_eligible'])

                # Bind BEFORE claim (does NOT consume claim or change balance!)
                sess1, bsec1 = pstore.create_wechat_bind_session(
                    auth_mode='order', order_id=oid, order_secret=ord_sec, client_ip=f'203.0.113.{idx}',
                )
                self.assertEqual(sess1['tenant_id'], tid)
                pstore.cancel_wechat_bind_session(sess1['session_id'], bind_secret=bsec1)
                self.assertEqual(bstore.usage_report(tid)['accounts'][0]['balance_microcredits'], 5_000_000)

                # Claim mcp.token -> STILL eligible to bind via order_secret until immutable grant deadline!
                clk.advance(60)
                act = pstore.claim_activation(oid, order_secret=ord_sec)
                self.assertEqual(act['mcp_token'], mcp_tok)
                view_post = pstore.get_order_for_client(oid, order_secret=ord_sec)
                self.assertFalse(view_post['claimable'])
                self.assertTrue(view_post['wechat_bind_eligible'])

                # Claiming MUST NOT extend grant deadline!
                with closing(bstore._connect()) as conn:
                    grant_exp = conn.execute('SELECT expires_at FROM order_wechat_bind_grants WHERE order_id=?', (oid,)).fetchone()[0]
                self.assertEqual(grant_exp, view_post['activation_expires_at'])

                sess2, bsec2 = pstore.create_wechat_bind_session(
                    auth_mode='order', order_id=oid, order_secret=ord_sec, client_ip=f'203.0.113.{idx}',
                )
                pstore.cancel_wechat_bind_session(sess2['session_id'], bind_secret=bsec2)

            # Topup order secret CANNOT bind WeChat!
            top_ord, top_sec = pstore.create_order(
                order_type='topup', plan_id='topup-20', target_tenant_id='u-plan1', client_ip='203.0.113.50',
            )
            pstore.approve_manual_order(top_ord['order_id'], receipt_ref='REF-TOP-1', amount_cents=2000)
            self.assertFalse(pstore.get_order_for_client(top_ord['order_id'], order_secret=top_sec)['wechat_bind_eligible'])
            with self.assertRaises(pstore_mod.PaymentConflictError) as e_top:
                pstore.create_wechat_bind_session(
                    auth_mode='order', order_id=top_ord['order_id'], order_secret=top_sec, client_ip='203.0.113.50',
                )
            self.assertEqual(e_top.exception.code, 'not_new_tenant_order')

            # 4) Existing managed tenant with NO historical order authenticates via tenant tab EVEN WHEN new-tenant slots == 0!
            friend_tok = 'mcp-friend-existing-' + 'f' * 32
            self._seed_managed_tenant(bstore, pstore, 'friend', iid='a' * 32, mcp_token=friend_tok, host_sync_seq=5)
            now_s = bg.utc_now_iso(clk())
            pstore_mod.save_capacity_snapshot(
                bdir, max_active_tenants=1, current_tenant_ids=['friend'], headroom_ok=True,
                ram_available_mib=1100, disk_free_mib=8192,
                provisioner_enabled=True, provisioner_heartbeat_at=now_s, wechat_worker_heartbeat_at=now_s, clock=clk,
            )
            cat = pstore.get_public_catalog()
            self.assertEqual(cat['available_slots'], 0)
            self.assertFalse(cat['new_tenant_available'])
            self.assertTrue(cat['wechat_bind_available'])
            fsess, fsec = pstore.create_wechat_bind_session(
                auth_mode='tenant', tenant_id='friend', tenant_token=friend_tok, client_ip='203.0.113.60',
            )
            self.assertEqual(fsess['tenant_id'], 'friend')
            pstore.cancel_wechat_bind_session(fsess['session_id'], bind_secret=fsec)

            # Wrong role token (e.g. admin.token) fails auth!
            with self.assertRaises(pstore_mod.PaymentError) as e_role:
                pstore.create_wechat_bind_session(
                    auth_mode='tenant', tenant_id='friend', tenant_token='wrong-admin-token-' + 'x' * 32, client_ip='203.0.113.60',
                )
            self.assertEqual(e_role.exception.status, 403)

    def test_revocations_stale_sync_seq_concurrency_quotas_ram_headroom_and_pin_aead(self):
        with tempfile.TemporaryDirectory() as td:
            bdir, bstore, pstore, clk = self._setup_store(Path(td), max_slots=10, ram_mib=1400, disk_mib=8192)

            # Seed 4 tenants (t1..t4)
            toks = {}
            for i in range(1, 5):
                tid = f'ten-{i}'
                tok = f'mcp-ten-{i}-' + str(i) * 32
                toks[tid] = tok
                self._seed_managed_tenant(bstore, pstore, tid, iid=f'{i:032x}', mcp_token=tok, host_sync_seq=10)

            # Stale host_sync_seq (< 10) MUST be ignored (cannot resurrect old hash!)
            stale = pstore.sync_tenant_auth_hashes(
                host_sync_seq=9,
                tenants=[{
                    'tenant_id': 'ten-1', 'instance_id': f'{1:032x}',
                    'mcp_token_hash': bg.sha256_text('stale-old-token-' + '0' * 32),
                    'applied': True, 'managed_billing': True,
                }],
            )
            self.assertEqual(stale['skipped_stale'], 1)
            with self.assertRaises(pstore_mod.PaymentError):
                pstore.create_wechat_bind_session(
                    auth_mode='tenant', tenant_id='ten-1', tenant_token='stale-old-token-' + '0' * 32, client_ip='203.0.113.1',
                )

            # Frozen / expired billing accounts cannot bind WeChat (even with valid token!)
            bstore.set_status('ten-1', 'frozen')
            with self.assertRaises(pstore_mod.PaymentError) as e_frz:
                pstore.create_wechat_bind_session(auth_mode='tenant', tenant_id='ten-1', tenant_token=toks['ten-1'], client_ip='203.0.113.1')
            self.assertEqual(e_frz.exception.code, 'account_ineligible')
            bstore.set_status('ten-1', 'active')
            bstore.set_plan('ten-1', expires_at=bg.utc_now_iso(clk() - timedelta(seconds=10)))
            with self.assertRaises(pstore_mod.PaymentError) as e_exp:
                pstore.create_wechat_bind_session(auth_mode='tenant', tenant_id='ten-1', tenant_token=toks['ten-1'], client_ip='203.0.113.1')
            self.assertEqual(e_exp.exception.code, 'account_ineligible')
            bstore.set_plan('ten-1', clear_expires=True)

            # Admin disable blocks self-serve bind
            pstore.revoke_tenant_wechat_bind('ten-1', disable_by_admin=True, reason='wechat_disabled')
            with self.assertRaises(pstore_mod.PaymentError) as e_adm:
                pstore.create_wechat_bind_session(auth_mode='tenant', tenant_id='ten-1', tenant_token=toks['ten-1'], client_ip='203.0.113.1')
            self.assertEqual(e_adm.exception.code, 'wechat_disabled_by_admin')
            # Re-enable via newer host_sync_seq
            self._seed_managed_tenant(bstore, pstore, 'ten-1', iid=f'{1:032x}', mcp_token=toks['ten-1'], host_sync_seq=20)

            # Two independent PaymentStore instances racing for same tenant -> exactly 1 succeeds, 2nd gets 409!
            s_a = pstore_mod.PaymentStore(bg.BillingStore(bdir, clock=clk))
            s_b = pstore_mod.PaymentStore(bg.BillingStore(bdir, clock=clk))
            barrier = threading.Barrier(2)
            def _race(inst):
                barrier.wait(timeout=5)
                try:
                    return ('ok', inst.create_wechat_bind_session(
                        auth_mode='tenant', tenant_id='ten-1', tenant_token=toks['ten-1'], client_ip='203.0.113.11',
                    ))
                except pstore_mod.PaymentConflictError as exc:
                    return ('conflict', exc.code, str(exc))
            with ThreadPoolExecutor(max_workers=2) as pool:
                r1, r2 = [f.result() for f in (pool.submit(_race, s_a), pool.submit(_race, s_b))]
            outcomes = sorted([r1[0], r2[0]])
            self.assertEqual(outcomes, ['conflict', 'ok'])
            winner = r1[1] if r1[0] == 'ok' else r2[1]
            loser = r2 if r1[0] == 'ok' else r1
            self.assertEqual(loser[1], 'bind_already_active')
            self.assertIn('秒', loser[2])

            # Global active session cap = 3 -> 4th distinct tenant rejected!
            s2, sec2 = pstore.create_wechat_bind_session(auth_mode='tenant', tenant_id='ten-2', tenant_token=toks['ten-2'], client_ip='203.0.113.12')
            s3, sec3 = pstore.create_wechat_bind_session(auth_mode='tenant', tenant_id='ten-3', tenant_token=toks['ten-3'], client_ip='203.0.113.13')
            with self.assertRaises(pstore_mod.CapacityFullError):
                pstore.create_wechat_bind_session(auth_mode='tenant', tenant_id='ten-4', tenant_token=toks['ten-4'], client_ip='203.0.113.14')
            pstore.cancel_wechat_bind_session(winner[0]['session_id'], bind_secret=winner[1])
            pstore.cancel_wechat_bind_session(s2['session_id'], bind_secret=sec2)
            pstore.cancel_wechat_bind_session(s3['session_id'], bind_secret=sec3)

            # RAM headroom checks: exact 512 + 192 = 704 MiB fits; 703 MiB rejects; None rejects; missing worker heartbeat rejects; inflight new order adds 384 MiB!
            now_s = bg.utc_now_iso(clk())
            inflight_oid = ''
            for ram_val, whb, inflight_new, expect_ok in (
                (704, now_s, False, True),
                (703, now_s, False, False),
                (None, now_s, False, False),
                (1400, '', False, False),
                (1087, now_s, True, False),   # 512 + 384 + 192 = 1088 MiB!
                (1088, now_s, True, True),
            ):
                with self.subTest(ram_val=ram_val, whb=bool(whb), inflight_new=inflight_new):
                    if inflight_new and not inflight_oid:
                        pstore_mod.save_capacity_snapshot(
                            bdir, max_active_tenants=10, current_tenant_ids=[], headroom_ok=True,
                            ram_available_mib=2000, disk_free_mib=4096,
                            provisioner_enabled=True, provisioner_heartbeat_at=now_s, wechat_worker_heartbeat_at=now_s, clock=clk,
                        )
                        inf_ord, _ = pstore.create_order(order_type='new_tenant', plan_id='starter-30d', client_ip='203.0.113.71')
                        inflight_oid = inf_ord['order_id']
                        pstore.approve_manual_order(inflight_oid, receipt_ref='REF-INF-1', amount_cents=1490)
                    pstore_mod.save_capacity_snapshot(
                        bdir, max_active_tenants=10, current_tenant_ids=[], headroom_ok=True,
                        ram_available_mib=ram_val, disk_free_mib=4096,
                        provisioner_enabled=True, provisioner_heartbeat_at=now_s, wechat_worker_heartbeat_at=whb, clock=clk,
                    )
                    if expect_ok:
                        ts, tsec = pstore.create_wechat_bind_session(
                            auth_mode='tenant', tenant_id='ten-4', tenant_token=toks['ten-4'], client_ip=f'203.0.113.{72 + int(inflight_new)}',
                        )
                        pstore.cancel_wechat_bind_session(ts['session_id'], bind_secret=tsec)
                    else:
                        with self.assertRaises(pstore_mod.CapacityFullError):
                            pstore.create_wechat_bind_session(
                                auth_mode='tenant', tenant_id='ten-4', tenant_token=toks['ten-4'], client_ip='203.0.113.79',
                            )
            if inflight_oid:
                with closing(bstore._connect()) as conn, conn:
                    conn.execute("UPDATE payment_orders SET status='cancelled' WHERE order_id=?", (inflight_oid,))
                    conn.execute("UPDATE capacity_reservations SET status='released' WHERE slot_key=?", (inflight_oid,))
            pstore_mod.save_capacity_snapshot(
                bdir, max_active_tenants=10, current_tenant_ids=[], headroom_ok=True,
                ram_available_mib=1400, disk_free_mib=4096,
                provisioner_enabled=True, provisioner_heartbeat_at=now_s, wechat_worker_heartbeat_at=now_s, clock=clk,
            )

            # Persistent SQLite 6/10m per-IP limit survives process restart (fresh PaymentStore instance)!
            burst_ip = '198.51.100.88'
            for i in range(6):
                fresh_store = pstore_mod.PaymentStore(bg.BillingStore(bdir, clock=clk))
                bs, bsec = fresh_store.create_wechat_bind_session(
                    auth_mode='tenant', tenant_id='ten-2', tenant_token=toks['ten-2'], client_ip=burst_ip,
                )
                fresh_store.cancel_wechat_bind_session(bs['session_id'], bind_secret=bsec)
            restarted_store = pstore_mod.PaymentStore(bg.BillingStore(bdir, clock=clk))
            with self.assertRaises(pstore_mod.RateLimitError):
                restarted_store.create_wechat_bind_session(
                    auth_mode='tenant', tenant_id='ten-2', tenant_token=toks['ten-2'], client_ip=burst_ip,
                )

            # Sealed PIN AEAD domain separation, single delivery, max 3 attempts, missing key guard, QR lifecycle & committing non-cancellable!
            ps, psec = pstore.create_wechat_bind_session(auth_mode='tenant', tenant_id='ten-3', tenant_token=toks['ten-3'], client_ip='203.0.113.90')
            sid = ps['session_id']
            claim = pstore.claim_wechat_bind_session_lease('w-pin', lease_seconds=90)
            self.assertTrue(claim['claimed'])
            lgen = claim['session']['lease_gen']
            # Reject invalid non-PNG base64
            with self.assertRaises(pstore_mod.PaymentError):
                pstore.update_wechat_bind_session(
                    sid, worker_id='w-pin', lease_gen=lgen, status='qr_ready', challenge_id='ch1',
                    qr_png_b64=base64.b64encode(b'not-a-png').decode('ascii'),
                )
            valid_png_b64 = base64.b64encode(b'\x89PNG\r\n\x1a\n' + b'\x00' * 32).decode('ascii')
            pstore.update_wechat_bind_session(
                sid, worker_id='w-pin', lease_gen=lgen, status='qr_ready', challenge_id='ch1', qr_png_b64=valid_png_b64,
            )
            self.assertEqual(pstore.get_wechat_bind_session(sid, bind_secret=psec)['qr_png_base64'], valid_png_b64)
            # Transition to need_pin clears QR immediately
            pstore.update_wechat_bind_session(sid, worker_id='w-pin', lease_gen=lgen, status='need_pin')
            self.assertEqual(pstore.get_wechat_bind_session(sid, bind_secret=psec)['qr_png_base64'], '')

            # Submit PIN 1 -> verify AAD tamper fails decrypt & missing claim_seal.key is guarded!
            pstore.submit_wechat_bind_pin(sid, bind_secret=psec, pin='112233')
            key_path = bdir / 'claim_seal.key'
            saved_key = key_path.read_bytes()
            key_path.unlink()
            with self.assertRaises(pstore_mod.PaymentError) as e_key:
                pstore_mod.ensure_claim_seal_key(bdir, clock=clk)
            self.assertIn('密封密钥缺失', str(e_key.exception))
            key_path.write_bytes(saved_key)
            os.chmod(key_path, 0o600)

            with closing(bstore._connect()) as conn, conn:
                conn.execute("UPDATE wechat_bind_sessions SET challenge_id='tampered' WHERE session_id=?", (sid,))
            with self.assertRaises(pstore_mod.PaymentError) as e_aad:
                pstore.take_wechat_bind_pin(sid, worker_id='w-pin', lease_gen=lgen)
            self.assertEqual(e_aad.exception.code, 'pin_decrypt_failed')
            with closing(bstore._connect()) as conn, conn:
                conn.execute("UPDATE wechat_bind_sessions SET challenge_id='ch1' WHERE session_id=?", (sid,))

            taken = pstore.take_wechat_bind_pin(sid, worker_id='w-pin', lease_gen=lgen)
            self.assertTrue(taken['has_pin'])
            self.assertEqual(taken['pin'], '112233')
            # Second take sees wiped ciphertext!
            self.assertFalse(pstore.take_wechat_bind_pin(sid, worker_id='w-pin', lease_gen=lgen)['has_pin'])

            # Attempts 2 & 3 succeed; 4th attempt rejected!
            for attempt_pin in ('223344', '334455'):
                pstore.update_wechat_bind_session(sid, worker_id='w-pin', lease_gen=lgen, status='need_pin')
                pstore.submit_wechat_bind_pin(sid, bind_secret=psec, pin=attempt_pin)
                self.assertEqual(pstore.take_wechat_bind_pin(sid, worker_id='w-pin', lease_gen=lgen)['pin'], attempt_pin)
            pstore.update_wechat_bind_session(sid, worker_id='w-pin', lease_gen=lgen, status='need_pin')
            with self.assertRaises(pstore_mod.PaymentConflictError) as e_lim:
                pstore.submit_wechat_bind_pin(sid, bind_secret=psec, pin='445566')
            self.assertEqual(e_lim.exception.code, 'pin_attempts_exceeded')

            # Entering committing blocks /cancel with 409!
            pstore.begin_wechat_bind_commit(sid, worker_id='w-pin', lease_gen=lgen)
            with self.assertRaises(pstore_mod.PaymentConflictError) as e_com:
                pstore.cancel_wechat_bind_session(sid, bind_secret=psec)
            self.assertEqual(e_com.exception.code, 'bind_committing')
            pstore.finish_wechat_bind_session(sid, worker_id='w-pin', lease_gen=lgen, outcome='completed')
            final_view = pstore.get_wechat_bind_session(sid, bind_secret=psec)
            self.assertEqual(final_view['status'], 'completed')
            self.assertEqual(final_view['qr_png_base64'], '')

    def test_http_8790_vs_8791_boundaries_and_headless_js_both_entrypoints(self):
        with tempfile.TemporaryDirectory() as td:
            bdir, bstore, pstore, clk = self._setup_store(Path(td), max_slots=4, ram_mib=1400, disk_mib=8192)
            mcp_tok = 'mcp-http-boundary-' + 'h' * 32
            self._seed_managed_tenant(bstore, pstore, 'friend', iid='b' * 32, mcp_token=mcp_tok, host_sync_seq=1)

            # 1) Port 8790 billing gateway rejects ALL new /pay/api/wechat-bind/* routes!
            b_app = bg.BillingGatewayApp(bdir)
            b_srv = bg.BillingGatewayServer(('127.0.0.1', 0), b_app)
            b_port = b_srv.server_address[1]
            threading.Thread(target=b_srv.serve_forever, daemon=True).start()
            # 2) Port 8791 pay portal serves ONLY exact allowed routes/headers/methods!
            p_app = pay_http.PayPortalApp(pstore, trusted_proxy_cidrs=('127.0.0.0/8',))
            p_srv = pay_http.PayPortalServer(('127.0.0.1', 0), p_app)
            p_port = p_srv.server_address[1]
            threading.Thread(target=p_srv.serve_forever, daemon=True).start()
            try:
                for method, path in (
                    ('POST', '/pay/api/wechat-bind/sessions'),
                    ('GET', '/pay/api/wechat-bind/sessions/wb' + 'a' * 24),
                    ('POST', '/pay/api/wechat-bind/sessions/wb' + 'a' * 24 + '/pin'),
                    ('POST', '/pay/api/wechat-bind/sessions/wb' + 'a' * 24 + '/cancel'),
                ):
                    st8790, _, _ = _http_raw('127.0.0.1', b_port, method, path, body=b'{}', headers={'Content-Type': 'application/json'})
                    self.assertEqual(st8790, 404, f'8790 must reject {method} {path}')

                # Reject query string credentials on 8791
                st_q, _, _ = _http_raw(
                    '127.0.0.1', p_port, 'POST', '/pay/api/wechat-bind/sessions?token=secret',
                    body=json.dumps({'auth_mode': 'tenant', 'tenant_id': 'friend'}).encode(),
                    headers={'Content-Type': 'application/json', 'X-Tenant-Token': mcp_tok, 'X-PA-Client-IP': '198.51.100.1'},
                )
                self.assertEqual(st_q, 400)

                # Reject mixed X-Order-Secret + X-Tenant-Token
                st_mix, _, _ = _http_raw(
                    '127.0.0.1', p_port, 'POST', '/pay/api/wechat-bind/sessions',
                    body=json.dumps({'auth_mode': 'tenant', 'tenant_id': 'friend'}).encode(),
                    headers={
                        'Content-Type': 'application/json',
                        'X-Tenant-Token': mcp_tok,
                        'X-Order-Secret': 'sec-' + 's' * 24,
                        'X-PA-Client-IP': '198.51.100.2',
                    },
                )
                self.assertEqual(st_mix, 400)

                # Valid create -> 201 + X-Robots-Tag: noindex, nofollow + no-store
                st_ok, hdr_ok, raw_ok = _http_raw(
                    '127.0.0.1', p_port, 'POST', '/pay/api/wechat-bind/sessions',
                    body=json.dumps({'auth_mode': 'tenant', 'tenant_id': 'friend'}).encode(),
                    headers={'Content-Type': 'application/json', 'X-Tenant-Token': mcp_tok, 'X-PA-Client-IP': '198.51.100.3'},
                )
                self.assertEqual(st_ok, 201, raw_ok)
                self.assertEqual(hdr_ok.get('x-robots-tag'), 'noindex, nofollow')
                self.assertEqual(hdr_ok.get('cache-control'), 'no-store')
                created = json.loads(raw_ok)
                sid = created['session']['session_id']
                bsec = created['session_secret']

                # Cross-session wrong X-Bind-Secret -> 403
                st_bad, _, _ = _http_raw(
                    '127.0.0.1', p_port, 'GET', f'/pay/api/wechat-bind/sessions/{sid}',
                    headers={'X-Bind-Secret': 'wrong-secret-' + 'x' * 24, 'X-PA-Client-IP': '198.51.100.3'},
                )
                self.assertEqual(st_bad, 403)

                # Invalid PIN NEVER echoed in 400 error body
                secret_bad_pin = '9988abc77'
                st_pin, _, raw_pin = _http_raw(
                    '127.0.0.1', p_port, 'POST', f'/pay/api/wechat-bind/sessions/{sid}/pin',
                    body=json.dumps({'pin': secret_bad_pin}).encode(),
                    headers={'Content-Type': 'application/json', 'X-Bind-Secret': bsec, 'X-PA-Client-IP': '198.51.100.3'},
                )
                self.assertEqual(st_pin, 400)
                self.assertNotIn(secret_bad_pin.encode(), raw_pin)

                # Cancel via HTTP -> 200 cancelled
                st_can, _, raw_can = _http_raw(
                    '127.0.0.1', p_port, 'POST', f'/pay/api/wechat-bind/sessions/{sid}/cancel',
                    body=b'{}',
                    headers={'Content-Type': 'application/json', 'X-Bind-Secret': bsec, 'X-PA-Client-IP': '198.51.100.3'},
                )
                self.assertEqual(st_can, 200, raw_can)
                self.assertEqual(json.loads(raw_can)['session']['status'], 'cancelled')

                st_html, hdr_html, _ = _http_raw('127.0.0.1', p_port, 'GET', '/pay')
                self.assertEqual(st_html, 200)
                self.assertIn("img-src data:", hdr_html['content-security-policy'])
            finally:
                b_srv.shutdown()
                b_srv.server_close()
                p_srv.shutdown()
                p_srv.server_close()

    def test_mixed_and_duplicate_bind_headers_are_rejected_before_dispatch(self):
        app = mock.Mock(enforce_trusted_peer=False)
        app.resolve_client_ip.return_value = '127.0.0.1'
        for extra in ('X-Order-Secret: \r\n', 'X-Tenant-Token: repeated\r\n', 'X-Review-Token: \r\n'):
            with self.subTest(extra=extra):
                response = _raw_pay_request(
                    app, 'POST /pay/api/wechat-bind/sessions HTTP/1.1',
                    'X-Tenant-Token: synthetic-token\r\n' + extra,
                    b'{"auth_mode":"tenant","tenant_id":"friend"}',
                )
                self.assertIn(b' 400 ', response.partition(b'\r\n')[0])
                self.assertIn(b'invalid_header', response)
        app.handle_wechat_bind_create.assert_not_called()
        session = '/pay/api/wechat-bind/sessions/wb' + 'a' * 24
        for method, suffix in (('GET', ''), ('POST', '/pin'), ('POST', '/cancel')):
            wire = _raw_pay_request(app, f'{method} {session}{suffix} HTTP/1.1',
                                    'X-Bind-Secret: synthetic-secret\r\nX-Review-Token: synthetic-review\r\n')
            self.assertIn(b' 400 ', wire.partition(b'\r\n')[0])
            self.assertIn(b'invalid_header', wire)

    def test_bind_sessions_are_isolated_across_raw_http_requests(self):
        with tempfile.TemporaryDirectory() as td:
            _, billing, store, _ = self._setup_store(Path(td), ram_mib=1600)
            app = pay_http.PayPortalApp(store)

            def request(method, path, header, value, payload=None):
                body = json.dumps(payload).encode() if payload is not None else b''
                wire = _raw_pay_request(app, f'{method} {path} HTTP/1.1', f'{header}: {value}\r\n', body)
                head, _, raw = wire.partition(b'\r\n\r\n')
                self.assertIn(b'X-Robots-Tag: noindex, nofollow', head)
                self.assertIn(b'Cache-Control: no-store', head)
                return int(head.split()[1]), json.loads(raw)

            base = '/pay/api/wechat-bind/sessions'
            sessions = []
            for tid, digit in (('alice', '1'), ('bob', '2')):
                token = 'fixture-mcp-' + digit * 32
                self._seed_managed_tenant(billing, store, tid, iid=digit * 32, mcp_token=token)
                status, result = request('POST', base, 'X-Tenant-Token', token, {'auth_mode': 'tenant', 'tenant_id': tid})
                self.assertEqual(status, 201)
                sessions.append((f"{base}/{result['session']['session_id']}", result['session_secret']))
            path, secret = sessions[0]
            other_secret = sessions[1][1]
            for method, suffix, payload in (('GET', '', None), ('POST', '/pin', {'pin': '9876'}), ('POST', '/cancel', {})):
                status, result = request(method, path + suffix, 'X-Bind-Secret', other_secret, payload)
                self.assertEqual(status, 403)
                self.assertEqual(result['error']['code'], 'forbidden')
            status, result = request('GET', path, 'X-Bind-Secret', secret)
            self.assertEqual((status, result['session']['status']), (200, 'requested'))
            self.assertNotIn('session_secret', result)
            status, result = request('POST', path + '/cancel', 'X-Bind-Secret', secret, {})
            self.assertEqual((status, result['session']['status']), (200, 'cancelled'))

    def test_bind_browser_both_entrypoints_and_out_of_order_responses(self):
        html_text = pay_http._render_pay_html('synthetic-nonce').decode('utf-8')
        parser = _StrictCspParser()
        parser.feed(html_text)
        parser.close()
        script_no_comments = re.sub(r'//.*', '', parser.blocks['script'])
        self.assertNotIn('localStorage', script_no_comments)
        self.assertNotIn('indexedDB', script_no_comments)
        self.assertNotIn('document.cookie', script_no_comments)
        # sessionStorage on /pay MUST ONLY be touched inside saveOrderSession/loadOrderSession/clearOrderSession for ORDER_STORAGE_KEY ({order_id, order_secret}).
        ss_lines = [ln.strip() for ln in script_no_comments.splitlines() if 'sessionStorage' in ln]
        self.assertTrue(ss_lines)
        for ln in ss_lines:
            self.assertIn('ORDER_STORAGE_KEY', ln)
            for forbidden_secret in ('mcp_token', 'wechat_bind_token', 'bind_secret', 'activeBindSecret', 'pin', 'qr_png'):
                self.assertNotIn(forbidden_secret, ln)
        self.assertIn('id="tabWechat"', html_text)
        self.assertIn('id="orderWechatCard"', html_text)
        self.assertIn('id="wxSessionView"', html_text)
        script_src = parser.blocks['script']
        node_bin = _node_runtime()
        self.assertTrue(Path(node_bin).is_file(), f'node runtime missing: {node_bin}')
        real_ids = re.findall(r'\bid="([^"]+)"', html_text)
        hidden_ids = re.findall(r'\bid="([^"]+)"[^>]*\bclass="[^"]*\bhidden\b', html_text)
        harness = r'''
const assert = require('assert');
const vm = require('vm');
const scriptText = process.env.PA_SCRIPT;
const realIds = JSON.parse(process.env.PA_IDS);
const hiddenIds = new Set(JSON.parse(process.env.PA_HIDDEN_IDS));
let focusedId = '';

class El {
  constructor(tag, id = '') {
    this.tag = tag; this.id = id; this.className = ''; this.textContent = ''; this.value = '';
    this.disabled = false; this.type = ''; this.alt = ''; this.src = ''; this.children = [];
    this.attrs = {}; this.listeners = {};
    this._cls = new Set();
    const self = this;
    this.classList = {
      add(c) { self._cls.add(c); self.className = [...self._cls].join(' '); },
      remove(c) { self._cls.delete(c); self.className = [...self._cls].join(' '); },
      toggle(c, f) { if (f === undefined ? !self._cls.has(c) : f) self._cls.add(c); else self._cls.delete(c); self.className = [...self._cls].join(' '); },
      contains(c) { return self._cls.has(c); },
    };
  }
  setAttribute(k, v) { this.attrs[k] = String(v); }
  getAttribute(k) { return this.attrs[k] || null; }
  focus() { focusedId = this.id; }
  addEventListener(ev, fn) { (this.listeners[ev] = this.listeners[ev] || []).push(fn); }
  async click() { for (const fn of (this.listeners.click || [])) await fn({ currentTarget: this, target: this }); }
  appendChild(c) { this.children.push(c); return c; }
  append(...nodes) { this.children.push(...nodes); }
  replaceChildren(...nodes) { this.children = [...nodes]; }
  prepend(c) { this.children.unshift(c); return c; }
  insertBefore(c, ref) { c.parent = this; const i = this.children.indexOf(ref); if (i >= 0) this.children.splice(i, 0, c); else this.children.push(c); return c; }
  remove() { if (this.parent) this.parent.children = this.parent.children.filter(el => el !== this); }
  querySelector(sel) { return this.children.find(c => c.tag === sel) || null; }
}

const els = {};
for (const id of realIds) {
  els[id] = new El('div', id);
  if (hiddenIds.has(id)) els[id].classList.add('hidden');
}

let bindPollFn = null;
let bindStatusSeq = [];
let bindCreateCalls = [];
let bindPinCalls = [];
let bindCancelCalls = [];
let catalogSlots = 0;
let slowPollResolve = null;
let slowCreateResolve = null;
let releaseOrder;
let claimCalls = 0;
let failCreate = false;
let pollCalls = 0;
let pollError = 0;

function mkRes(ok, status, data) { return { ok, status, json: async () => data }; }
const fetchMock = async (url, opts = {}) => {
  if (url === '/pay/api/catalog') {
    return mkRes(true, 200, {
      ok: true, mode: 'manual_qr',
      plans: [{ id: 'starter-30d', name: '入门版', description: 'desc', order_types: ['new_tenant'], price_cny: '19.90', extend_days: 30, rpm_limit: 20, grants_preset: 'assistant' }],
      new_tenant_available: catalogSlots > 0, available_slots: catalogSlots, capacity_reason: catalogSlots > 0 ? '' : '名额已满',
      wechat_bind_available: true, wechat_bind_reason: '',
    });
  }
  if (url === '/pay/api/orders' && opts.method === 'POST') {
    await new Promise(resolve => { releaseOrder = resolve; });
    return mkRes(true, 201, {
      ok: true, order_secret: 'ord-sec-1234567890123456', qr_png_base64: '',
      order: { order_id: 'PA20261201000000AABBCCDD11', order_type: 'new_tenant', plan_name: '入门版', price_cny: '19.90', status: 'completed', claimable: true, wechat_bind_eligible: true, expires_at: '2026-12-01T01:00:00+00:00', target_tenant_id: 'u-abc12345' },
    });
  }
  if (url === '/pay/api/wechat-bind/sessions' && opts.method === 'POST') {
    bindCreateCalls.push({ headers: opts.headers, body: JSON.parse(opts.body) });
    if (slowCreateResolve === 'ARMED') {
      return new Promise(resolve => { slowCreateResolve = resolve; });
    }
    if (failCreate) {
      return mkRes(false, 409, { error: { code: 'bind_already_active', message: '请等待约 120 秒原会话超时后再重新生成二维码' } });
    }
    return mkRes(true, 201, {
      ok: true, session_secret: 'bind-sec-1234567890123456',
      session: { session_id: 'wb' + '1'.repeat(24), tenant_id: 'friend', status: 'requested', expires_at: '2026-12-01T01:04:00+00:00', qr_png_base64: '' },
    });
  }
  if (url.endsWith('/claim') && opts.method === 'POST') {
    claimCalls += 1;
    return mkRes(true, 200, { ok: true, tenant_id: 'u-abc12345', mcp_url: '/mcp', mcp_token: 'synthetic-claim' });
  }
  if (url.endsWith('/pin') && opts.method === 'POST') {
    bindPinCalls.push(JSON.parse(opts.body));
    return mkRes(true, 200, { ok: true, session: { session_id: 'wb' + '1'.repeat(24), tenant_id: 'friend', status: 'pin_submitted', expires_at: '2026-12-01T01:04:00+00:00', qr_png_base64: '' } });
  }
  if (url.endsWith('/cancel') && opts.method === 'POST') {
    bindCancelCalls.push(1);
    return mkRes(true, 200, { ok: true, session: { session_id: 'wb' + '1'.repeat(24), tenant_id: 'friend', status: 'cancelled', expires_at: '2026-12-01T01:04:00+00:00', qr_png_base64: '' } });
  }
  if (url.startsWith('/pay/api/wechat-bind/sessions/')) {
    pollCalls += 1;
    if (pollError) return mkRes(false, pollError, {error: {code: 'unavailable'}});
    if (slowPollResolve === 'ARMED') {
      return new Promise(resolve => { slowPollResolve = resolve; });
    }
    const next = bindStatusSeq.shift() || { status: 'completed', qr_png_base64: '' };
    return mkRes(true, 200, { ok: true, session: { session_id: 'wb' + '1'.repeat(24), tenant_id: 'friend', expires_at: '2026-12-01T01:04:00+00:00', ...next } });
  }
  throw new Error('Unexpected fetch ' + url);
};

const ctx = {
  document: { getElementById: (id) => els[id], createElement: (tag) => new El(tag) },
  fetch: fetchMock,
  navigator: { clipboard: { writeText: async () => {} } },
  setInterval: (fn) => { bindPollFn = fn; return 1; },
  clearInterval: () => { bindPollFn = null; },
  setTimeout: (fn) => 1,
  clearTimeout: () => {},
  encodeURIComponent,
};
vm.runInNewContext(scriptText, ctx);

(async () => {
  await new Promise(r => setImmediate(r));
  // 1) Even with available_slots == 0, 3rd tab #tabWechat works independently of sold-out plans!
  await els.tabWechat.click();
  assert.ok(!els.wechatTabPanel.classList.contains('hidden'));
  assert.ok(els.orderSelectPanel.classList.contains('hidden'));
  assert.equal(els.wxStartBtn.disabled, false);

  els.wxTenantInput.value = 'friend';
  els.wxTokenInput.value = 'Bearer mcp-secret-token-value';
  await els.wxStartBtn.click();
  assert.equal(bindCreateCalls[0].headers['X-Tenant-Token'], 'mcp-secret-token-value');
  assert.equal(els.wxTokenInput.value, '', 'token input must clear on submit');
  assert.ok(!els.wxSessionView.classList.contains('hidden'));
  assert.equal(focusedId, 'wxSessionTitle');

  // Poll progression: qr_ready -> need_pin -> pin_submitted -> committing (Cancel hidden!) -> completed
  bindStatusSeq = [
    { status: 'qr_ready', qr_png_base64: 'iVBORw0KGgo=' },
    { status: 'need_pin', qr_png_base64: '' },
    { status: 'committing', qr_png_base64: '' },
    { status: 'completed', qr_png_base64: '' },
  ];
  await bindPollFn();
  assert.ok(!els.wxQrWrap.classList.contains('hidden'));
  assert.ok(els.wxQrWrap.querySelector('img').src.startsWith('data:image/png;base64,'));
  await bindPollFn();
  assert.ok(els.wxQrWrap.classList.contains('hidden'), 'QR must hide on need_pin');
  assert.equal(els.wxQrWrap.querySelector('img'), null, 'discard QR bytes when leaving the display state');
  assert.ok(!els.wxPinBox.classList.contains('hidden'));
  assert.equal(focusedId, 'wxPinInput');
  els.wxPinInput.value = '654321';
  await els.wxPinSubmitBtn.click();
  assert.deepEqual(bindPinCalls, [{ pin: '654321' }]);
  assert.equal(els.wxPinInput.value, '', 'PIN input must clear on submit');
  await bindPollFn();
  assert.ok(els.wxCancelBtn.classList.contains('hidden'), 'Cancel must hide once committing');
  await bindPollFn();
  assert.ok(!els.wxBackBtn.classList.contains('hidden'));
  assert.match(els.wxSessionMsg.textContent, /微信边车已就绪/);

  // 2) Return to order screen and test new-order entry point BEFORE claiming MCP token!
  await els.wxBackBtn.click();
  assert.equal(focusedId, 'wxStartBtn');
  // Abandoning create by switching tabs must release the newly allocated session when its reply arrives.
  slowCreateResolve = 'ARMED';
  els.wxTenantInput.value = 'friend';
  els.wxTokenInput.value = 'synthetic-token';
  const pendingCreate = els.wxStartBtn.click();
  await els.tabTopup.click();
  slowCreateResolve(mkRes(true, 201, {ok: true, session: {session_id: 'wb' + '2'.repeat(24)}, session_secret: 'synthetic-abandoned'}));
  await pendingCreate;
  assert.ok(els.wxSessionView.classList.contains('hidden'));
  assert.equal(els.tabTopup.getAttribute('aria-pressed'), 'true');
  assert.equal(bindCancelCalls.length, 1);
  catalogSlots = 2;
  await els.tabNew.click();
  await new Promise(r => setImmediate(r));
  const pendingOrder = els.submitBtn.click();
  assert.ok(els.tabWechat.disabled);
  await els.tabWechat.click();
  assert.equal(els.tabNew.getAttribute('aria-pressed'), 'true');
  releaseOrder();
  await pendingOrder;
  assert.ok(!els.tabWechat.disabled);
  assert.ok(!els.orderWechatCard.classList.contains('hidden'), 'new completed order must show WeChat bind card BEFORE claim');
  await els.orderWechatStartBtn.click();
  assert.equal(bindCreateCalls[2].body.auth_mode, 'order');
  assert.equal(bindCreateCalls[2].headers['X-Order-Secret'], 'ord-sec-1234567890123456');

  // Cancellation is immediately final even when the user stays on the result screen.
  slowPollResolve = 'ARMED';
  const inflightPoll = bindPollFn();
  const issuedPolls = pollCalls;
  await bindPollFn();
  assert.equal(pollCalls, issuedPolls, 'a slow poll must not overlap another poll');
  await els.wxCancelBtn.click();
  assert.equal(bindCancelCalls.length, 2);
  slowPollResolve(mkRes(true, 200, { ok: true, session: { session_id: 'wb' + '1'.repeat(24), tenant_id: 'friend', status: 'qr_ready', qr_png_base64: 'iVBORw0KGgo=', expires_at: '2026-12-01T01:04:00+00:00' } }));
  await inflightPoll;
  assert.match(els.wxSessionPill.textContent, /已取消/);
  assert.equal(els.wxQrWrap.querySelector('img'), null, 'stale poll must not redisplay a cancelled QR');
  assert.ok(!els.wxBackBtn.classList.contains('hidden'));
  await els.wxBackBtn.click();
  assert.equal(focusedId, 'orderWechatStartBtn');
  assert.ok(els.wxSessionView.classList.contains('hidden'));

  // The same completed order can bind after claiming, without consuming another claim.
  await els.claimBtn.click();
  assert.ok(!els.claimedBox.classList.contains('hidden'));
  await els.orderWechatStartBtn.click();
  assert.equal(bindCreateCalls[3].body.auth_mode, 'order');
  assert.equal(claimCalls, 1);
  bindStatusSeq = [{ status: 'qr_ready', qr_png_base64: 'iVBORw0KGgo=' }];
  await bindPollFn();
  pollError = 503;
  await bindPollFn();
  assert.equal(els.wxQrWrap.querySelector('img'), null);
  assert.match(els.wxSessionMsg.textContent, /重试/);
  pollError = 403;
  await bindPollFn();
  assert.equal(els.wxSessionPill.textContent, '无法查询会话');
  assert.ok(!els.wxBackBtn.classList.contains('hidden'));
  await els.wxBackBtn.click();

  // 3) Reload/409 retry guidance displays finite wait hint
  failCreate = true;
  await els.orderWechatStartBtn.click();
  assert.match(els.orderWechatErr.textContent, /120 秒/);
  console.log('HEADLESS_WECHAT_BIND_JS_OK');
})().catch(e => { console.error(e); process.exit(1); });
'''
        proc = subprocess.run(
            [node_bin, '-e', harness],
            env={
                **os.environ,
                'PA_SCRIPT': script_src,
                'PA_IDS': json.dumps(real_ids),
                'PA_HIDDEN_IDS': json.dumps(hidden_ids),
            },
            capture_output=True, text=True, timeout=15,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
        self.assertIn('HEADLESS_WECHAT_BIND_JS_OK', proc.stdout)



class TestPayPricingAndEditorialUI(unittest.TestCase):
    """PA-145: Option A DEFAULT_PLANS (no hosting-fee inversion) and Warm Paper Editorial /pay & /pay/review UI."""

    def test_default_plans_option_a_schema_and_no_hosting_inversion(self):
        with tempfile.TemporaryDirectory() as td:
            bdir = Path(td)
            bstore = bg.BillingStore(bdir)
            plans = pstore_mod.ensure_default_plans(bdir)
            self.assertEqual([p['id'] for p in plans], ['trial-7d', 'starter-30d', 'pro-30d', 'topup-20'])
            by_id = {p['id']: pstore_mod.validate_plan_item(p) for p in plans}

            expected = {
                'trial-7d': (['new_tenant'], 490, 3_000_000, 7, 150_000, 20, 'assistant', 5),
                'starter-30d': (['new_tenant', 'topup'], 1490, 10_000_000, 30, 300_000, 20, 'assistant', 10),
                'pro-30d': (['new_tenant', 'topup'], 2990, 26_000_000, 30, 800_000, 30, 'full', 20),
                'topup-20': (['topup'], 2000, 20_000_000, 0, None, 20, 'assistant', 30),
            }
            for pid, spec in expected.items():
                p = by_id[pid]
                self.assertEqual(
                    (p['order_types'], p['price_cents'], p['credit_microcredits'], p['extend_days'],
                     p['daily_token_limit'], p['rpm_limit'], p['grants_preset'], p['sort_order']),
                    spec,
                    msg=f'unexpected spec for {pid}',
                )

            def hosting_cents(pid: str) -> int:
                p = by_id[pid]
                self.assertEqual(p['credit_microcredits'] % 10_000, 0)
                return p['price_cents'] - (p['credit_microcredits'] // 10_000)

            self.assertEqual(hosting_cents('trial-7d'), 190)
            self.assertEqual(hosting_cents('starter-30d'), 490)
            self.assertEqual(hosting_cents('pro-30d'), 390)
            self.assertEqual(hosting_cents('topup-20'), 0)
            self.assertLessEqual(hosting_cents('pro-30d'), hosting_cents('starter-30d'))
            self.assertIn('175 轮', by_id['trial-7d']['description'])
            self.assertIn('240 轮', by_id['trial-7d']['description'])

            # Ensure existing-tenant topup cannot select new_tenant-only trial-7d, and new_tenant cannot select topup-20.
            alipay.save_alipay_config(
                bdir,
                mode='manual_qr',
                public_domain='agent.example.org',
                manual_qr_payload='https://qr.alipay.com/fkx000000',
                manual_payee_name='个人助手',
            )
            pstore = pstore_mod.PaymentStore(bstore)
            with self.assertRaises(pstore_mod.PaymentError) as ctx_topup:
                pstore.create_order(
                    order_type='topup', plan_id='trial-7d', target_tenant_id='alice',
                    client_ip='192.0.2.42',
                )
            self.assertEqual(ctx_topup.exception.code, 'plan_unavailable')
            with self.assertRaises(pstore_mod.PaymentError) as ctx_new:
                pstore.create_order(
                    order_type='new_tenant', plan_id='topup-20',
                    client_ip='192.0.2.42',
                )
            self.assertEqual(ctx_new.exception.code, 'plan_unavailable')

    def test_editorial_html_copy_csp_hidden_order_and_zero_storage_tokens(self):
        pay_html = pay_http._render_pay_html('nonce-pay-145').decode('utf-8')
        rev_html = pay_http._render_review_html('nonce-rev-145').decode('utf-8')

        for label, html, expected_nonce in (
            ('pay', pay_html, 'nonce-pay-145'),
            ('review', rev_html, 'nonce-rev-145'),
        ):
            with self.subTest(page=label):
                parser = _StrictCspParser()
                parser.feed(html)
                parser.close()
                self.assertEqual(parser.doctypes, ['doctype html'])
                self.assertEqual(parser.nonces['style'], [expected_nonce])
                self.assertEqual(parser.nonces['script'], [expected_nonce])
                self.assertNotIn('localStorage', parser.blocks['script'])
                self.assertNotIn('indexedDB', parser.blocks['script'])
                self.assertNotIn('document.cookie', parser.blocks['script'])
                if label == 'review':
                    self.assertNotIn('sessionStorage', parser.blocks['script'])
                else:
                    # /pay allows strictly-scoped same-tab sessionStorage ONLY for ORDER_STORAGE_KEY ({order_id, order_secret}).
                    ss_lines = [ln.strip() for ln in re.sub(r'//.*', '', parser.blocks['script']).splitlines() if 'sessionStorage' in ln]
                    self.assertTrue(ss_lines)
                    for ln in ss_lines:
                        self.assertIn('ORDER_STORAGE_KEY', ln)
                self.assertNotIn('专属昵称', html)
                self.assertIn('个人助手', html)
                self.assertNotRegex(html, r'https?://')
                # Every initially hidden element with an id must put id="..." before class="... hidden ...".
                regex_hidden = set(re.findall(r'\bid="([^"]+)"[^>]*\bclass="[^"]*\bhidden\b', html))
                self.assertEqual(regex_hidden, parser.hidden_ids)

        for phrase in (
            '个人助手 · 专属微信空间',
            '在微信里，拥有一位只属于你的私人助手',
            '随手记事与提醒',
            '读链接与长文档',
            '独立私密记忆',
            '发送网页链接、文档或 PDF',
            '开通前 3 秒微信资格自检',
            '无需命令行，3 步直接开聊',
            '8.0.70+',
            '微信ClawBot',
            '海外手机号注册的 WeChat 暂不支持',
            '开通时分配的助手编号（租户 ID，如 u-xxxxxxxx 或 friend）',
            'id="wxBindNotice"',
            'id="renewalCaveat"',
            '含有效期的续期套餐',
            'id="orderClaimWarn"',
            '当前标签页会话会自动尝试恢复本订单进度',
            '不消耗对话额度',
            'Authorization',
            '<details id="advancedMcpBox" class="mcp-details hidden">',
        ):
            self.assertIn(phrase, pay_html)
        self.assertEqual(pay_html.count('开通时分配的助手编号（租户 ID，如 u-xxxxxxxx 或 friend）'), 2)
        self.assertNotIn('转发网页', pay_html)
        caveat_match = re.search(r'id="renewalCaveat"[^>]*>(.*?)</div>', pay_html, flags=re.S)
        self.assertIsNotNone(caveat_match)
        self.assertNotIn('30 天', caveat_match.group(1))
        # Honest tenant capabilities (disable_media=True): never advertise screenshot/photo understanding.
        stories_match = re.search(r'<div class="stories".*?<div class="tabs"', pay_html, flags=re.S)
        self.assertIsNotNone(stories_match)
        for forbidden in ('截图', '照片', '识图', '看图'):
            self.assertNotIn(forbidden, stories_match.group(0))

        # Review page palette WCAG AA contrast check.
        rev_parser = _StrictCspParser()
        rev_parser.feed(rev_html)
        rev_parser.close()
        colors = dict(re.findall(r'--([\w-]+):\s*#([0-9a-fA-F]{6})\b', rev_parser.blocks['style']))

        def lum(name: str) -> float:
            rgb = [c / 255 for c in bytes.fromhex(colors[name])]
            lin = [v / 12.92 if v <= 0.04045 else ((v + 0.055) / 1.055) ** 2.4 for v in rgb]
            return sum(v * w for v, w in zip(lin, (0.2126, 0.7152, 0.0722)))

        for fg, bg_tok, minimum in (
            ('muted', 'surface-soft', 4.5), ('text-2', 'surface-soft', 4.5),
            ('surface', 'mint-btn', 4.5), ('surface', 'brand', 4.5),
            ('err-text', 'err-bg', 4.5), ('warn-text', 'warn-bg', 4.5),
            ('control-border', 'surface-soft', 3.0),
        ):
            lo, hi = sorted((lum(fg), lum(bg_tok)))
            self.assertGreaterEqual((hi + 0.05) / (lo + 0.05), minimum)

    def test_plan_card_split_chip_math_daily_quota_and_recommended_badge(self):
        html = pay_http._render_pay_html('fixture-145').decode('utf-8')
        parser = _StrictCspParser()
        parser.feed(html)
        parser.close()
        default_views = [pstore_mod._public_plan_view(dict(p)) for p in pstore_mod.DEFAULT_PLANS]

        harness = r"""
const assert = require('node:assert/strict');
const vm = require('node:vm');
const payload = JSON.parse(require('node:fs').readFileSync(0, 'utf8'));

class El {
  constructor(tag = 'div', id = '') {
    this.tag = tag; this.id = id; this.children = []; this.attrs = {};
    this.textContent = ''; this.value = ''; this.disabled = false; this.type = '';
    this._cls = new Set();
    const self = this;
    this.classList = {
      add(c) { self._cls.add(c); },
      remove(c) { self._cls.delete(c); },
      toggle(c, f) { if (f === undefined ? !self._cls.has(c) : f) self._cls.add(c); else self._cls.delete(c); },
      contains(c) { return self._cls.has(c); },
    };
  }
  set className(v) { this._cls.clear(); for (const c of String(v).split(/\s+/).filter(Boolean)) this._cls.add(c); }
  get className() { return [...this._cls].join(' '); }
  append(...nodes) { this.children.push(...nodes); }
  appendChild(n) { this.children.push(n); return n; }
  replaceChildren(...nodes) { this.children = [...nodes]; }
  prepend(n) { this.children.unshift(n); }
  insertBefore(n, ref) { const i = this.children.indexOf(ref); if (i >= 0) this.children.splice(i, 0, n); else this.children.push(n); }
  remove() {}
  querySelector(tag) { return this.children.find(c => c.tag === tag) || null; }
  setAttribute(k, v) { this.attrs[k] = String(v); }
  addEventListener(ev, fn) { this['on_' + ev] = fn; }
  async click() { if (this.on_click) await this.on_click(); }
  focus() {}
}

function collectText(el) {
  return [el.textContent, ...el.children.map(collectText)].filter(Boolean).join(' ');
}
function assertAllSpans(el) {
  for (const ch of el.children) {
    assert.equal(ch.tag, 'span', 'expected <span>, got ' + ch.tag);
    assertAllSpans(ch);
  }
}

function runWithCatalog(catalogPatch, orderHandler) {
  const els = Object.fromEntries(payload.ids.map(id => [id, new El('div', id)]));
  for (const id of payload.hiddenIds) els[id].classList.add('hidden');
  els.copyUrlBtn.textContent = '复制 URL';
  els.copyAuthBtn.textContent = '复制 Bearer';
  let pollFn = null;
  let nextTimerId = 1;
  const intervals = new Map();
  const ctx = {
    document: { getElementById: id => els[id], createElement: tag => new El(tag) },
    fetch: async (url, opts) => {
      if (url === '/pay/api/catalog') {
        return { ok: true, json: async () => ({ ok: true, payment_mode: 'alipay_prod', new_tenant_available: true, ...catalogPatch }) };
      }
      if (orderHandler) return orderHandler(url, opts);
      throw new Error('unexpected fetch: ' + url);
    },
    navigator: { clipboard: { writeText: async () => {} } },
    setInterval: (fn, ms) => { const id = nextTimerId++; intervals.set(id, { fn, ms }); if (ms === 3000) pollFn = fn; return id; },
    clearInterval: (id) => { const rec = intervals.get(id); intervals.delete(id); if (rec && rec.fn === pollFn) pollFn = null; },
    setTimeout: () => 1, clearTimeout: () => {},
    encodeURIComponent,
  };
  vm.runInNewContext(payload.script, ctx);
  return { els, getPoll: () => pollFn };
}

(async () => {
  // 1) Default Option A plans across new_tenant and topup tabs.
  const { els } = runWithCatalog({ plans: payload.defaultPlans });
  await new Promise(r => setImmediate(r));
  const newCards = els.plansGrid.children;
  assert.equal(newCards.length, 3);
  assert.ok(els.plansGrid.classList.contains('plans-cols-3'));
  assert.ok(els.renewalCaveat.classList.contains('hidden'));
  assert.ok(els.wxBindNotice.classList.contains('hidden'));
  assert.ok(!els.claimNotice.classList.contains('hidden'));

  for (const c of newCards) {
    assert.equal(c.tag, 'button');
    assertAllSpans(c);
    assert.deepEqual(c.children.map(ch => ch.className), ['plan-top', 'plan-price', 'plan-tags', 'plan-desc']);
  }
  const [trial, starter, pro] = newCards;
  assert.equal(trial.attrs['aria-pressed'], 'false');
  assert.equal(starter.attrs['aria-pressed'], 'true', 'starter-30d should be default selected on new_tenant');
  assert.equal(pro.attrs['aria-pressed'], 'false');
  assert.match(collectText(starter.children[0]), /推荐/);
  assert.doesNotMatch(collectText(trial.children[0]), /推荐/);
  assert.match(els.submitBtn.textContent, /¥14\.90/);

  const tagsOf = card => card.children[2].children.map(t => t.textContent);
  assert.deepEqual(tagsOf(trial), ['含 ¥3 额度', '¥1.9 云端托管', '日限 15万 · 约 25 轮/天']);
  assert.deepEqual(tagsOf(starter), ['含 ¥10 额度', '¥4.9 云端托管', '日限 30万 · 约 50 轮/天']);
  assert.deepEqual(tagsOf(pro), ['含 ¥26 额度', '¥3.9 云端托管', '日限 80万 · 约 133 轮/天']);

  await pro.click();
  assert.equal(pro.attrs['aria-pressed'], 'true');
  assert.match(els.submitBtn.textContent, /¥29\.90/);

  // Renewal tab must NOT present daily_token_limit or 完整远程权限 as granted benefits.
  await els.tabTopup.click();
  const topupCards = els.plansGrid.children;
  assert.equal(topupCards.length, 3);
  assert.ok(els.plansGrid.classList.contains('plans-cols-3'));
  assert.ok(!els.renewalCaveat.classList.contains('hidden'));
  assert.ok(els.claimNotice.classList.contains('hidden'));
  for (const c of topupCards) {
    assertAllSpans(c);
    assert.deepEqual(c.children.map(ch => ch.className), ['plan-top', 'plan-price', 'plan-tags', 'plan-desc']);
  }
  const [topupStarter, topupPro, topup20] = topupCards;
  assert.deepEqual(tagsOf(topupStarter), ['含 ¥10 额度', '¥4.9 云端托管', '续期 30 天', '高档自动升限额']);
  assert.deepEqual(tagsOf(topupPro), ['含 ¥26 额度', '¥3.9 云端托管', '续期 30 天', '高档自动升限额']);
  assert.equal(topupPro.children[3].textContent, '续期 30 天并增加 ¥26 对话余额（高档套餐自动上调日限额/RPM，不降级）');
  for (const c of [topupStarter, topupPro]) {
    const txt = collectText(c);
    assert.doesNotMatch(txt, /轮\/天|日限 \d|完整远程权限/);
  }
  assert.match(collectText(topup20.children[1]), /余额不清零/);
  assert.deepEqual(tagsOf(topup20), ['1:1 全额到账', '仅补余额']);

  // 2) Microcredit precision (9.999999 vs ¥10.00), grant_tokens, float-drift & bare plan contract.
  const edgePlans = [
    { id: 'edge', name: '浮点测试', order_types: ['new_tenant'], price_cents: 1999, price_cny: '19.99', credit_amount: 15.09, extend_days: 30, daily_token_limit: 5000, description: '浮点校验' },
    { id: 'micro', name: '微积分精度', order_types: ['new_tenant', 'topup'], price_cents: 1000, price_cny: '10.00', credit_amount: 9.999999, extend_days: 0, description: '精度校验' },
    { id: 'tok0', name: '双权益零天', order_types: ['new_tenant', 'topup'], price_cents: 1000, price_cny: '10.00', credit_amount: 10, grant_tokens: 500000, extend_days: 0, description: '含Token包' },
    { id: 'tok30', name: '双权益续期', order_types: ['new_tenant', 'topup'], price_cents: 2000, price_cny: '20.00', credit_amount: 10, grant_tokens: 500000, extend_days: 30, description: '含Token与续期' },
    { id: 'bare', name: '极简测试', order_types: ['new_tenant', 'topup'], price_cny: '9.90', description: '  ' },
  ];
  const { els: els2 } = runWithCatalog({ plans: edgePlans });
  await new Promise(r => setImmediate(r));
  const [edgeCard, microCard, tok0Card, tok30Card, bareCard] = els2.plansGrid.children;
  assert.equal(edgeCard.attrs['aria-pressed'], 'true');
  assertAllSpans(edgeCard);
  assertAllSpans(bareCard);
  assert.deepEqual(edgeCard.children.map(ch => ch.className), ['plan-top', 'plan-price', 'plan-tags', 'plan-desc']);
  assert.deepEqual(bareCard.children.map(ch => ch.className), ['plan-top', 'plan-price']);
  assert.deepEqual(tagsOf(edgeCard), ['含 ¥15.09 额度', '¥4.9 云端托管', '日限 5,000 · 约 1 轮/天']);
  assert.doesNotMatch(collectText(edgeCard), /4\.899|00000/);

  // 9.999999 on ¥10.00 MUST NOT show 1:1 全额到账!
  assert.deepEqual(tagsOf(microCard), ['含 ¥9.999999 额度', '¥0.000001 云端托管']);
  assert.doesNotMatch(collectText(microCard), /1:1 全额到账/);

  // grant_tokens > 0 MUST NOT say 仅补余额 or attribute full price-credit gap purely to 云端托管!
  assert.deepEqual(tagsOf(tok0Card), ['1:1 全额到账', '含 50万 Tokens']);
  assert.doesNotMatch(collectText(tok0Card), /仅补余额/);
  assert.match(collectText(tok0Card.children[1]), /余额与 Token 包/);
  assert.deepEqual(tagsOf(tok30Card), ['含 ¥10 额度', '含 50万 Tokens', '30 天有效']);
  assert.doesNotMatch(collectText(tok30Card), /云端托管/);

  await els2.tabTopup.click();
  const topupTok30 = els2.plansGrid.children[2];
  const topupBare = els2.plansGrid.children[3];
  assert.equal(topupTok30.children[3].textContent, '续期 30 天并增加 ¥10 对话余额 + 50万 Tokens（高档套餐自动上调日限额/RPM，不降级）');
  assert.deepEqual(topupBare.children.map(ch => ch.className), ['plan-top', 'plan-price']);

  // 3) Pre-checkout WeChat bind unavailability notice + order progress step states + #orderClaimWarn lifecycle.
  let curStatus = 'pending_payment';
  let curClaimable = false;
  let curOrderType = 'new_tenant';
  let curExtendDays = 30;
  const { els: els3, getPoll } = runWithCatalog(
    {
      plans: payload.defaultPlans,
      new_tenant_available: true,
      wechat_bind_available: false,
      wechat_bind_reason: '微信扫码 worker 心跳超时，暂仅支持远程 MCP',
    },
    async (url) => {
      if (url === '/pay/api/orders') {
        return {
          ok: true,
          json: async () => ({
            ok: true,
            order_secret: 'sec-145',
            qr_png_base64: 'png',
            order: {
              order_id: 'PA145',
              order_type: curOrderType,
              plan_name: '标准版（30 天）',
              price_cny: '14.90',
              status: curStatus,
              claimable: curClaimable,
              ...(curExtendDays !== undefined ? { extend_days: curExtendDays } : {}),
              expires_at: '2026-12-05T17:00:00+00:00',
            },
          }),
        };
      }
      if (url === '/pay/api/orders/PA145/claim') {
        return { ok: true, json: async () => ({ ok: true, tenant_id: 'u-145', mcp_url: '/mcp', mcp_token: 'tok-145' }) };
      }
      return {
        ok: true,
        json: async () => ({
          ok: true,
          qr_png_base64: '',
          order: {
            order_id: 'PA145',
            order_type: curOrderType,
            plan_name: '标准版（30 天）',
            price_cny: '14.90',
            status: curStatus,
            claimable: curClaimable,
            ...(curExtendDays !== undefined ? { extend_days: curExtendDays } : {}),
            expires_at: '2026-12-05T17:00:00+00:00',
          },
        }),
      };
    },
  );
  await new Promise(r => setImmediate(r));
  assert.ok(!els3.wxBindNotice.classList.contains('hidden'));
  assert.match(els3.wxBindNotice.textContent, /微信扫码 worker 心跳超时/);
  assert.equal(els3.submitBtn.disabled, false, 'MCP-only checkout must remain enabled');

  // Switch to topup hides #wxBindNotice & #wxPrecheck, back to new_tenant shows them again.
  assert.ok(!els3.wxPrecheck.classList.contains('hidden'));
  await els3.tabTopup.click();
  assert.ok(els3.wxBindNotice.classList.contains('hidden'));
  assert.ok(els3.wxPrecheck.classList.contains('hidden'));
  await els3.tabNew.click();
  assert.ok(!els3.wxBindNotice.classList.contains('hidden'));
  assert.ok(!els3.wxPrecheck.classList.contains('hidden'));

  // Place new_tenant order and check progress step transitions & #orderClaimWarn.
  await els3.submitBtn.click();
  assert.ok(!els3.orderClaimWarn.classList.contains('hidden'), 'claim warn must show before claim on new_tenant');
  assert.ok(els3.stepPay.classList.contains('active'));
  assert.equal(els3.stepPrepLabel.textContent, '准备空间');

  curStatus = 'provisioning';
  await getPoll()();
  assert.ok(els3.stepPay.classList.contains('done'));
  assert.ok(els3.stepPrep.classList.contains('active'));
  assert.equal(els3.stepPrepLabel.textContent, '准备空间');
  assert.ok(!els3.orderClaimWarn.classList.contains('hidden'));

  curStatus = 'needs_review';
  await getPoll()();
  assert.ok(els3.stepPay.classList.contains('done'));
  assert.ok(els3.stepPrep.classList.contains('warn'));
  assert.ok(!els3.stepPrep.classList.contains('active'));
  assert.equal(els3.stepPrepLabel.textContent, '待人工核实');
  assert.ok(!els3.orderClaimWarn.classList.contains('hidden'));

  // Fresh order for paid_late_review & failed & expired + label reset.
  await els3.backBtn.click();
  curStatus = 'paid_late_review';
  await els3.submitBtn.click();
  assert.ok(els3.stepPay.classList.contains('done'));
  assert.ok(els3.stepPrep.classList.contains('warn'));
  assert.equal(els3.stepPrepLabel.textContent, '待人工核实');

  await els3.backBtn.click();
  curStatus = 'failed';
  await els3.submitBtn.click();
  assert.ok(els3.stepPay.classList.contains('done'));
  assert.ok(els3.stepPrep.classList.contains('err'));
  assert.equal(els3.stepPrepLabel.textContent, '开通失败');
  assert.ok(els3.orderClaimWarn.classList.contains('hidden'));

  await els3.backBtn.click();
  curStatus = 'expired';
  await els3.submitBtn.click();
  assert.ok(els3.stepPay.classList.contains('err'));
  assert.equal(els3.stepPrepLabel.textContent, '准备空间');
  assert.ok(els3.orderClaimWarn.classList.contains('hidden'));

  // Completed new_tenant order keeps #orderClaimWarn visible until claimed, then hides it.
  await els3.backBtn.click();
  curStatus = 'completed';
  curClaimable = true;
  await els3.submitBtn.click();
  assert.equal(els3.stepPrepLabel.textContent, '准备空间');
  assert.ok(els3.stepPay.classList.contains('done'));
  assert.ok(els3.stepPrep.classList.contains('done'));
  assert.ok(els3.stepReady.classList.contains('active'));
  assert.ok(!els3.orderClaimWarn.classList.contains('hidden'));
  await els3.claimBtn.click();
  assert.ok(els3.orderClaimWarn.classList.contains('hidden'), 'claim warn must hide once key is claimed');

  // Topup order never shows #orderClaimWarn; completion receipt distinguishes balance-only vs renewal.
  await els3.backBtn.click();
  await els3.tabTopup.click();
  els3.tenantInput.value = 'alice';
  curOrderType = 'topup';
  curStatus = 'pending_payment';
  curClaimable = false;
  curExtendDays = 0;
  await els3.submitBtn.click();
  assert.ok(els3.orderClaimWarn.classList.contains('hidden'));
  assert.equal(els3.stepPrepLabel.textContent, '核验入账');

  curStatus = 'completed';
  curExtendDays = 0;
  await getPoll()();
  assert.match(els3.orderMsg.textContent, /余额已即时到账/);
  assert.match(els3.orderMsg.textContent, /不延长有效期/);
  assert.match(els3.orderMsg.textContent, /如账号已到期请另购含有效期的续期套餐/);
  assert.ok(!/下一条消息即可继续使用|立即生效/.test(els3.orderMsg.textContent));

  await els3.backBtn.click();
  curStatus = 'completed';
  curExtendDays = 30;
  await els3.submitBtn.click();
  assert.match(els3.orderMsg.textContent, /已延长 30 天有效期/);
  assert.match(els3.orderMsg.textContent, /下一条消息即可继续使用/);

  await els3.backBtn.click();
  curStatus = 'completed';
  curExtendDays = undefined;
  await els3.submitBtn.click();
  assert.match(els3.orderMsg.textContent, /入账已完成/);
  assert.match(els3.orderMsg.textContent, /不含续期天数/);
  console.log('PLAN_EDITORIAL_JS_OK');
})().catch(err => { console.error(err); process.exitCode = 1; });
"""
        proc = subprocess.run(
            [_node_runtime(), '-e', harness],
            input=json.dumps({
                'ids': sorted(parser.ids),
                'hiddenIds': sorted(parser.hidden_ids),
                'script': parser.blocks['script'],
                'defaultPlans': default_views,
            }),
            text=True, capture_output=True, timeout=15,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
        self.assertIn('PLAN_EDITORIAL_JS_OK', proc.stdout)


if __name__ == '__main__':
    unittest.main()
