"""Comprehensive regression suite for Billing Hardening, Payment UX & Mobile Flows (PA-157, PA-162..PA-177, PA-186..PA-187)."""
from __future__ import annotations

import base64
from contextlib import closing
from datetime import datetime, timedelta, timezone
import http.client
import json
import os
from pathlib import Path
import re
import socket
import sqlite3
import subprocess
import tempfile
import threading
import time
import unittest
from unittest import mock

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from ops import cloud_backup, tenants
from server import alipay_client as alipay
from server import billing_gateway as bg
from server import bounded_http, http_server, managed_billing, pay_http
from server import payment_store as pstore_mod
from server.http_server import Application, Server
from server.tenant_boundary import resolve_tenant_billing_env


class _FakeClock:
    def __init__(self, start: datetime | None = None):
        self.now = start or datetime(2026, 12, 16, 1, 0, 0, tzinfo=timezone.utc)
        self.mono = 1000.0

    def __call__(self) -> datetime:
        return self.now

    def monotonic(self) -> float:
        return self.mono

    def advance(self, seconds: float) -> None:
        self.now += timedelta(seconds=seconds)
        self.mono += seconds


def _write_private(path: Path, text: str, mode: int = 0o600) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding='utf-8')
    os.chmod(path, mode)
    return path


def _gen_rsa_pair() -> tuple[str, str]:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    priv = key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode('ascii')
    pub = key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode('ascii')
    return priv, pub


def _http_raw(
    port: int,
    method: str,
    path: str,
    *,
    headers: dict[str, str] | None = None,
    body: dict | bytes | None = None,
    timeout: float = 5.0,
) -> tuple[int, dict[str, str], bytes]:
    conn = http.client.HTTPConnection('127.0.0.1', port, timeout=timeout)
    try:
        hdrs = dict(headers or {})
        raw: bytes | None = None
        if isinstance(body, dict):
            raw = json.dumps(body).encode('utf-8')
            hdrs.setdefault('Content-Type', 'application/json')
        elif isinstance(body, (bytes, bytearray)):
            raw = bytes(body)
        conn.request(method, path, body=raw, headers=hdrs)
        resp = conn.getresponse()
        data = resp.read()
        rhdrs = {k.lower(): v for k, v in resp.getheaders()}
        return resp.status, rhdrs, data
    finally:
        conn.close()


def _http_json(
    port: int,
    method: str,
    path: str,
    *,
    headers: dict[str, str] | None = None,
    body: dict | bytes | None = None,
    timeout: float = 5.0,
) -> tuple[int, dict]:
    st, _, data = _http_raw(port, method, path, headers=headers, body=body, timeout=timeout)
    try:
        parsed = json.loads(data.decode('utf-8')) if data else {}
    except ValueError:
        parsed = {'_raw': data.decode('utf-8', errors='replace')}
    return st, parsed


def _node_runtime() -> str:
    from tests.test_alipay_payment import _node_runtime as _shared_node_runtime
    return _shared_node_runtime()


def _bootstrap_v2_tenant(troot: Path, tid: str, *, grants: list[str] | None = None) -> dict:
    return tenants.create_tenant(
        troot,
        tid,
        grants=grants or ['chat', 'memory:read', 'items:read'],
        image='open-personal-agent:local',
        offline_bootstrap=True,
    )


class TestBillingHardeningAndIsolation(unittest.TestCase):
    """PA-157, PA-162..PA-169: Bounded concurrency, unified paywall, receipts, restore quarantine, shared quota, security."""

    def test_pa157_bounded_http_concurrency_and_per_tenant_inflight_cap(self):
        from http.server import BaseHTTPRequestHandler

        entered = threading.Event()
        release = threading.Event()
        fail_next = [False]

        class _SlowHandler(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_GET(self):
                if fail_next[0]:
                    fail_next[0] = False
                    raise RuntimeError('injected handler crash')
                entered.set()
                release.wait(timeout=5.0)
                body = b'{"ok":true}'
                self.send_response(200)
                self.send_header('Content-Type', 'application/json')
                self.send_header('Content-Length', str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        srv = bounded_http.BoundedThreadingHTTPServer(('127.0.0.1', 0), _SlowHandler, max_connections=1)
        port = srv.server_address[1]
        th = threading.Thread(target=srv.serve_forever, daemon=True)
        th.start()
        try:
            holder_out: list[tuple[int, bytes]] = []

            def hold():
                st, _, data = _http_raw(port, 'GET', '/slow')
                holder_out.append((st, data))

            t1 = threading.Thread(target=hold, daemon=True)
            t1.start()
            self.assertTrue(entered.wait(timeout=3.0))

            # 2nd concurrent connection is fast-rejected with 503 BEFORE spawning a thread!
            st_503, hdrs_503, raw_503 = _http_raw(port, 'GET', '/overflow')
            self.assertEqual(st_503, 503)
            self.assertEqual(hdrs_503.get('retry-after'), '1')
            self.assertEqual(json.loads(raw_503)['error']['code'], 'service_overloaded')
            self.assertGreaterEqual(srv.rejected_connections, 1)

            release.set()
            t1.join(timeout=3.0)
            self.assertEqual(holder_out[0][0], 200)

            # Exception inside handler still releases connection slot cleanly!
            fail_next[0] = True
            try:
                _http_raw(port, 'GET', '/boom')
            except Exception:
                pass
            time.sleep(0.05)
            st_ok, _, _ = _http_raw(port, 'GET', '/after-crash')
            self.assertEqual(st_ok, 200)
        finally:
            srv.shutdown()
            srv.server_close()

        # Per-tenant inflight cap in BillingGatewayApp: tenant A capped at 2 while tenant B still passes!
        with tempfile.TemporaryDirectory() as tmp:
            bdir = Path(tmp) / 'billing'
            bg.save_upstream_config(
                bdir,
                base_url='https://model.example/v1',
                model='deepseek-chat',
                api_key='fixture-master-key-pa157',
                default_input_price_micro=1000,
                default_output_price_micro=2000,
            )
            a_started = threading.Barrier(3)
            a_release = threading.Event()

            def transport(url, body, headers, timeout, deadline=None):
                doc = json.loads(body.decode('utf-8'))
                if 'hold-a' in doc['messages'][0]['content']:
                    a_started.wait(timeout=5.0)
                    a_release.wait(timeout=5.0)
                return 200, json.dumps({
                    'choices': [{'message': {'content': 'ok'}}],
                    'usage': {'prompt_tokens': 10, 'completion_tokens': 5},
                }).encode('utf-8')

            gw = bg.BillingGatewayApp(bdir, upstream_transport=transport, max_inflight_per_tenant=2)
            key_a = 'pa-vk-' + 'a' * 40
            key_b = 'pa-vk-' + 'b' * 40
            gw.store.upsert_account('alice', virtual_key=key_a, initial_microcredits=5_000_000, rpm_limit=60)
            gw.store.upsert_account('bob', virtual_key=key_b, initial_microcredits=5_000_000, rpm_limit=60)

            res_a: list[int] = []
            def run_a():
                st, _ = gw.handle_chat_completions(key_a, {'messages': [{'role': 'user', 'content': 'hold-a'}]})
                res_a.append(st)

            ta1 = threading.Thread(target=run_a, daemon=True)
            ta2 = threading.Thread(target=run_a, daemon=True)
            ta1.start()
            ta2.start()
            a_started.wait(timeout=5.0)
            try:
                # 3rd concurrent request for alice rejected with 429 tenant_concurrency_limit
                st_429, body_429 = gw.handle_chat_completions(key_a, {'messages': [{'role': 'user', 'content': 'overflow-a'}]})
                self.assertEqual(st_429, 429)
                self.assertEqual(body_429['error']['code'], 'tenant_concurrency_limit')
                # Peer bob is completely unaffected!
                st_b, _ = gw.handle_chat_completions(key_b, {'messages': [{'role': 'user', 'content': 'fast-b'}]})
                self.assertEqual(st_b, 200)
            finally:
                a_release.set()
                ta1.join(timeout=5.0)
                ta2.join(timeout=5.0)
            self.assertEqual(res_a, [200, 200])
            self.assertEqual(gw._tenant_limiter.active_count(), 0)

    def test_pa162_unified_managed_billing_enforcement_across_all_surfaces(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            bdir = base / 'billing'
            bg.save_upstream_config(
                bdir,
                base_url='https://model.example/v1',
                model='deepseek-chat',
                api_key='fixture-master-key-pa162',
                default_input_price_micro=1000,
                default_output_price_micro=2000,
            )
            gw_app = bg.BillingGatewayApp(
                bdir,
                upstream_transport=lambda *a, **kw: (200, json.dumps({
                    'choices': [{'message': {'content': json.dumps({'reply': 'ok', 'actions': []})}}],
                    'usage': {'prompt_tokens': 10, 'completion_tokens': 5},
                }).encode('utf-8')),
            )
            vkey = 'pa-vk-' + 'c' * 40
            gw_app.store.upsert_account('alice', virtual_key=vkey, initial_microcredits=5_000_000, rpm_limit=60)
            gw_srv = bg.BillingGatewayServer(('127.0.0.1', 0), gw_app)
            gw_port = gw_srv.server_address[1]
            threading.Thread(target=gw_srv.serve_forever, daemon=True).start()

            troot = base / 'tenants'
            created = _bootstrap_v2_tenant(troot, 'alice', grants=['chat', 'items:read', 'items:write', 'memory:read'])
            rt = Path(created['runtime_dir'])
            cfg = Path(created['config_dir'])
            admin_tok = (cfg / 'admin.token').read_text().strip()
            mcp_tok = (cfg / 'mcp.token').read_text().strip()
            bridge_tok = 'br-' + 'd' * 40
            _write_private(cfg / 'bridge.token', bridge_tok + '\n')
            bkey_path = _write_private(cfg / 'billing.key', vkey + '\n')
            resolved = resolve_tenant_billing_env(
                {
                    'PA_TENANT_BILLING_URL': f'http://127.0.0.1:{gw_port}/v1',
                    'PA_TENANT_BILLING_MODEL': 'deepseek-chat',
                    'PA_TENANT_BILLING_KEY_FILE': str(bkey_path),
                },
                tenant_mode=True,
                allow_loopback=True,
            )
            app = Application(
                rt,
                config_dir=cfg,
                demo=False,
                tenant_id='alice',
                tenant_mode=True,
                tenant_wechat_enabled=True,
                tenant_billing=resolved,
                public_pay_url='https://agent.example.org/pay',
            )
            app_srv = Server(('127.0.0.1', 0), app)
            app_port = app_srv.server_address[1]
            threading.Thread(target=app_srv.serve_forever, daemon=True).start()
            try:
                # Bind WeChat owner first while active
                st0, _ = _http_json(
                    app_port, 'POST', '/api/messages',
                    headers={'Authorization': f'Bearer {bridge_tok}'},
                    body={'channel': 'wechat', 'sender_id': 'wx-alice', 'message_id': 'm-bind', 'text': '你好', 'standalone_text': True},
                )
                self.assertEqual(st0, 200)
                items_before = len(app.store.list_items())
                mems_before = len(app.store.list_memories())

                # Freeze account -> ALL write/model/MCP/GrokBot routes denied, background engines suppressed, /余额 & /help readable!
                gw_app.store.set_status('alice', 'frozen')
                for method, path, body in (
                    ('POST', '/api/chat', {'text': 'hello'}),
                    ('POST', '/api/items', {'title': 'buy milk', 'type': 'task'}),
                    ('POST', '/api/memories', {'category': 'preference', 'content': 'likes tea'}),
                    ('POST', '/api/routines', {'title': 'morning', 'schedule': 'daily 09:00'}),
                    ('POST', '/api/inbox', {'request_id': 'r1', 'source': 'manual', 'text': 'note'}),
                    ('POST', '/api/watch/topics', {'topic': 'AI'}),
                    ('POST', '/api/settings/model/test', {'base_url': 'https://model.example/v1', 'model': 'm', 'api_key': 'k'}),
                    ('POST', '/api/proactive/run', {}),
                ):
                    with self.subTest(route=(method, path)):
                        st, doc = _http_json(
                            app_port, method, path,
                            headers={'Authorization': f'Bearer {admin_tok}'},
                            body=body,
                        )
                        self.assertEqual(st, 402, doc)
                self.assertEqual(len(app.store.list_items()), items_before)
                self.assertEqual(len(app.store.list_memories()), mems_before)

                # GrokBot denied with 402
                st_gb, _ = _http_json(
                    app_port, 'POST', '/api/v1/grokbot/chat/completions',
                    headers={'Authorization': f'Bearer {mcp_tok}'},
                    body={'model': 'open-personal-agent', 'messages': [{'role': 'user', 'content': 'hi'}]},
                )
                self.assertEqual(st_gb, 402)

                # Outbox returns empty items while frozen (still 200 so bridge health probe survives)
                st_ob, ob_doc = _http_json(app_port, 'GET', '/api/outbox', headers={'Authorization': f'Bearer {bridge_tok}'})
                self.assertEqual((st_ob, ob_doc['items']), (200, []))

                # Background proactive & watch skip work when billing check raises 402
                self.assertEqual(app.proactive.run_cycle(force_ignore_interval=True).get('reason'), 'billing_blocked')
                self.assertEqual(app.watch.run_cycle().get('reason'), 'billing_blocked')

                # Read-only /余额 and /help STILL succeed when frozen, with ZERO DB writes!
                msgs_before = app.store.db.execute('SELECT count(*) FROM messages').fetchone()[0]
                st_bal, bal_doc = _http_json(
                    app_port, 'POST', '/api/messages',
                    headers={'Authorization': f'Bearer {bridge_tok}'},
                    body={'channel': 'wechat', 'sender_id': 'wx-alice', 'message_id': 'm-bal', 'text': '/余额', 'standalone_text': True},
                )
                self.assertEqual(st_bal, 200)
                self.assertIn('已暂停', bal_doc['reply'])
                self.assertIn('alice', bal_doc['reply'])
                self.assertNotIn('?tab=topup', bal_doc['reply'])  # frozen must NOT invite paying to unfreeze!
                self.assertEqual(app.store.db.execute('SELECT count(*) FROM messages').fetchone()[0], msgs_before)
            finally:
                app_srv.shutdown()
                app_srv.server_close()
                app.close()
                gw_srv.shutdown()
                gw_srv.server_close()

    def test_pa163_inflight_token_reservation_consistency_on_account_check(self):
        with tempfile.TemporaryDirectory() as tmp:
            bdir = Path(tmp) / 'billing'
            store = bg.BillingStore(bdir)
            vkey = 'pa-vk-' + 'e' * 40
            store.upsert_account(
                'alice',
                virtual_key=vkey,
                initial_microcredits=10_000_000,
                daily_token_limit=1000,
                initial_tokens=1000,
            )
            # Reserve 1000 tokens in-flight -> daily_used(0) + reserved(1000) saturates limit!
            rid, res = store.reserve_for_request(vkey, estimated_prompt_tokens=900, reserve_output_tokens=100)
            self.assertEqual(res['reserved_tokens'], 1000)
            # Read-only status reports reserved_tokens and allowed=False because in-flight reservations exhausted limit!
            status_ro = store.check_account_access(vkey, require_active=False)
            self.assertEqual(status_ro['reserved_tokens'], 1000)
            self.assertFalse(status_ro['allowed'])
            self.assertIn(status_ro['deny_code'], ('daily_limit_reached', 'insufficient_quota'))
            # Active check MUST raise 402!
            with self.assertRaises(bg.QuotaDeniedError) as qctx:
                store.check_account_access(vkey, require_active=True)
            self.assertEqual(qctx.exception.status, 402)
            # Releasing reservation restores active check immediately!
            store.release_reservation(rid)
            status_after = store.check_account_access(vkey, require_active=True)
            self.assertTrue(status_after['allowed'])
            self.assertEqual(status_after['reserved_tokens'], 0)

    def test_pa164_upstream_absolute_deadline_expired_reservation_settlement_and_receipts(self):
        clk = _FakeClock()
        with tempfile.TemporaryDirectory() as tmp:
            bdir = Path(tmp) / 'billing'
            store = bg.BillingStore(bdir, clock=clk)
            vkey = 'pa-vk-' + 'f' * 40
            store.upsert_account(
                'alice',
                virtual_key=vkey,
                initial_microcredits=5_000,
                input_price_per_1m_micro=1_000_000,   # 1 micro per token
                output_price_per_1m_micro=2_000_000,  # 2 micro per token
            )
            # Reserve, then advance past 120s reservation TTL so reaper marks it expired BEFORE settlement arrives!
            rid, _ = store.reserve_for_request(vkey, estimated_prompt_tokens=100, reserve_output_tokens=50)
            clk.advance(bg.DEFAULT_RESERVE_TTL_SECONDS + 30)
            # Force ACTUAL reservation reap via another reservation (check_account_access is read-only!)
            rid_trigger, _ = store.reserve_for_request(vkey, estimated_prompt_tokens=1, reserve_output_tokens=1)
            store.release_reservation(rid_trigger)
            with closing(store._connect()) as conn:
                self.assertIsNone(
                    conn.execute("SELECT 1 FROM billing_reservations WHERE id=?", (rid,)).fetchone(),
                    "expired reservation must be physically reaped before late settlement",
                )
            # Now upstream returns LATE with actual usage costing 6,000 microcredits (> 5,000 balance)!
            # Settlement MUST still deduct all 5,000 available AND record 1,000 deficit + billing_request_receipts (NEVER zero-charge!).
            settled = store.settle_reservation(
                rid,
                prompt_tokens=2000,
                completion_tokens=2000,
                model='deepseek-chat',
                status_code=200,
            )
            self.assertTrue(settled.get('settled'))
            self.assertEqual(settled['cost_microcredits'], 6_000)
            self.assertEqual(settled['deficit_added_microcredits'], 1_000)
            acct = store.usage_report('alice')['accounts'][0]
            self.assertEqual(acct['balance_microcredits'], 0)
            self.assertEqual(acct['unsettled_deficit_microcredits'], 1_000)
            # Duplicate settle with same reservation_id is idempotent (zero double-charge!)
            settled_again = store.settle_reservation(
                rid,
                prompt_tokens=2000,
                completion_tokens=2000,
                model='deepseek-chat',
                status_code=200,
            )
            self.assertTrue(settled_again.get('already_settled'))
            acct2 = store.usage_report('alice')['accounts'][0]
            self.assertEqual(acct2['balance_microcredits'], 0)
            self.assertEqual(acct2['unsettled_deficit_microcredits'], 1_000)

            # Topup automatically offsets unsettled_deficit first!
            tp = store.topup('alice', delta_microcredits=3_000, note='offset test')
            self.assertEqual(tp['unsettled_deficit_microcredits'], 0)
            self.assertEqual(tp['balance_microcredits'], 2_000)

            # Instance recreation fences late settlement from previous generation!
            rid_old, _ = store.reserve_for_request(vkey, estimated_prompt_tokens=10, reserve_output_tokens=10)
            with closing(store._connect()) as conn, conn:
                conn.execute("DELETE FROM billing_accounts WHERE tenant_id='alice'")
            vkey_new = 'pa-vk-' + '9' * 40
            store.upsert_account('alice', virtual_key=vkey_new, instance_id='b' * 32, initial_microcredits=9_000)
            late = store.settle_reservation(
                rid_old,
                prompt_tokens=500,
                completion_tokens=500,
                model='deepseek-chat',
                status_code=200,
            )
            self.assertFalse(late.get('settled', True))
            self.assertEqual(store.usage_report('alice')['accounts'][0]['balance_microcredits'], 9_000)

            duplicate = store.settle_reservation(rid, prompt_tokens=1, completion_tokens=1, model='fixture', status_code=200)
            self.assertFalse(duplicate['settled'])
            self.assertNotIn('balance_microcredits', duplicate)

            # Absolute upstream wall-clock deadline (< 120s reservation TTL) is configured on BillingGatewayApp!
            self.assertLess(bg.DEFAULT_UPSTREAM_TOTAL_DEADLINE, bg.DEFAULT_RESERVE_TTL_SECONDS)
            bg.save_upstream_config(bdir, base_url='https://model.example/v1', model='deepseek-chat', api_key='fixture-key')
            def slow_transport(*a, **kw):
                raise TimeoutError('upstream deadline exceeded')
            gw_timeout = bg.BillingGatewayApp(bdir, upstream_transport=slow_transport, upstream_total_deadline=0.05)
            st_to, _ = gw_timeout.handle_chat_completions(vkey_new, {'messages': [{'role': 'user', 'content': 'hi'}]})
            self.assertEqual(st_to, 502)
            self.assertEqual(store.usage_report('alice')['accounts'][0]['balance_microcredits'], 9_000)
            self.assertEqual(gw_timeout._tenant_limiter.active_count(), 0)

            # Controlled slow-stream deadline test against real HTTPServer socket: enforces wall-clock bound & releases reservation + limiter!
            from http.server import BaseHTTPRequestHandler, HTTPServer
            release_slow_srv = threading.Event()

            class _DripHandler(BaseHTTPRequestHandler):
                def log_message(self, *a):
                    pass
                def do_POST(self):
                    n = int(self.headers.get('Content-Length', '0'))
                    self.rfile.read(n)
                    self.send_response(200)
                    self.send_header('Content-Type', 'application/json')
                    self.send_header('Content-Length', '1000')
                    self.end_headers()
                    try:
                        for _ in range(120):
                            if release_slow_srv.is_set():
                                break
                            self.wfile.write(b' ')
                            self.wfile.flush()
                            time.sleep(0.025)
                    except OSError:
                        pass

            drip_srv = HTTPServer(('127.0.0.1', 0), _DripHandler)
            drip_port = drip_srv.server_address[1]
            threading.Thread(target=drip_srv.serve_forever, daemon=True).start()
            try:
                bg.save_upstream_config(bdir, base_url=f'http://127.0.0.1:{drip_port}/v1', model='deepseek-chat', api_key='fixture-key', allow_loopback_http=True)
                gw_drip = bg.BillingGatewayApp(bdir, allow_loopback_upstream=True, upstream_total_deadline=1.0)
                t_start = time.monotonic()
                st_drip, _ = gw_drip.handle_chat_completions(vkey_new, {'messages': [{'role': 'user', 'content': 'slow'}]})
                elapsed = time.monotonic() - t_start
                self.assertEqual(st_drip, 502)
                self.assertLess(elapsed, 1.5)
                self.assertEqual(gw_drip._tenant_limiter.active_count(), 0)
                with closing(store._connect()) as conn:
                    self.assertEqual(conn.execute("SELECT count(*) FROM billing_reservations").fetchone()[0], 0)
            finally:
                release_slow_srv.set()
                drip_srv.shutdown()
                drip_srv.server_close()

    def test_pinned_deadline_includes_headers_chunk_sizes_and_trailers(self):
        target = ('http', 'localhost', 80, '127.0.0.1', 'localhost', '/')
        headers = b'HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n'

        def request(prefix, *, drip=False, deadline=True):
            client, peer = socket.socketpair()
            stop = threading.Event()

            def serve():
                with peer:
                    peer.recv(4096)
                    peer.sendall(prefix)
                    if drip:
                        try:
                            for _ in range(40):
                                if stop.wait(0.02):
                                    return
                                peer.sendall(b'x')
                        except OSError:
                            pass

            worker = threading.Thread(target=serve)
            worker.start()
            try:
                with mock.patch.object(http.client.HTTPConnection, 'connect', lambda conn: setattr(conn, 'sock', client)):
                    limit = time.monotonic() + 0.2 if deadline else None
                    return bg.pinned_request(target, 'GET', total_deadline=limit, max_response_bytes=3)
            finally:
                stop.set()
                worker.join()

        self.assertEqual(request(headers + b'\r\n1;ext=y\r\na\r\n2\r\nbc\r\n0\r\nX-End: ok\r\n\r\n')[2], b'abc')
        with self.assertRaises(OverflowError):
            request(headers + b'\r\n4\r\nabcd\r\n0\r\n\r\n')
        for deadline in (True, False):
            with self.subTest(deadline=deadline):
                with self.assertRaises(http.client.IncompleteRead) as error:
                    request(headers + b'\r\n-1\r\n' + b'x' * 100, deadline=deadline)
                self.assertEqual(error.exception.partial, b'')
        with self.subTest(framing='short'), self.assertRaises(http.client.IncompleteRead):
            request(b'HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\na')
        for prefix in (b'X-Header: ', b'\r\n1;', b'\r\n1\r\na\r\n0\r\nX-Trailer: '):
            with self.subTest(framing=prefix):
                started = time.monotonic()
                with self.assertRaises(TimeoutError):
                    request(headers + prefix, drip=True)
                self.assertLess(time.monotonic() - started, 0.65)

    def test_gateway_releases_holds_on_invalid_upstream_framing(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bg.save_upstream_config(root, base_url='https://model.example/v1', model='fixture', api_key='fixture')
            key = 'a' * 40
            gateway = bg.BillingGatewayApp(root)
            gateway.store.upsert_account('alice', virtual_key=key, initial_microcredits=100_000)
            for error in (http.client.IncompleteRead(b''), OverflowError('oversize')):
                with self.subTest(error=error), mock.patch.object(gateway, '_call_upstream', side_effect=error):
                    status, _ = gateway.handle_chat_completions(key, {'messages': [{'role': 'user', 'content': 'ok'}]})
                    self.assertEqual(status, 502)
                    self.assertEqual(gateway.store.check_account_access(key)['reserved_tokens'], 0)
                    self.assertEqual(gateway._tenant_limiter.active_count(), 0)
            for name, body in (
                ('missing completion', b'{"choices":[]}'),
                ('invalid unicode', br'{"choices":[{"message":{"content":"\ud800"}}]}'),
                ('excessive nesting', b'{"choices":' + b'[' * 10000 + b']' * 10000 + b'}'),
                ('usage overflow', json.dumps({
                    'choices': [{'message': {'content': 'ok'}}],
                    'usage': {'prompt_tokens': 10**20, 'completion_tokens': 5},
                }).encode()),
            ):
                with self.subTest(response=name), mock.patch.object(gateway, '_call_upstream', return_value=(200, body)):
                    status, _ = gateway.handle_chat_completions(key, {'messages': [{'role': 'user', 'content': 'ok'}]})
                    self.assertEqual(status, 502)
                    account = gateway.store.check_account_access(key)
                    self.assertEqual(account['reserved_tokens'], 0)
                    self.assertEqual(account['balance'], 0.1)
                    self.assertEqual(gateway._tenant_limiter.active_count(), 0)

    def test_existing_account_credit_offsets_deficit_and_preserves_grant_idempotency(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = bg.BillingStore(Path(tmp))
            key = 'b' * 40
            args = dict(tenant_id='alice', instance_id='c' * 32, virtual_key=key)
            store.upsert_account(**args, initial_microcredits=1_000)
            rid, _ = store.reserve_for_request(key, estimated_prompt_tokens=1, reserve_output_tokens=1)
            store.settle_reservation(rid, prompt_tokens=1_000, completion_tokens=0, model='fixture', status_code=200)
            for amount, debt, balance in ((400, 600, 0), (600, 0, 0), (2_000, 0, 2_000)):
                for _ in range(2):
                    acct = store.upsert_account(**args, initial_microcredits=amount, grant_order_id=str(amount))
                    self.assertEqual((acct['unsettled_deficit_microcredits'], acct['balance_microcredits']), (debt, balance))
            self.assertTrue(store.check_account_access(key)['allowed'])

    def test_account_admission_uses_one_snapshot_during_concurrent_settlement(self):
        with tempfile.TemporaryDirectory() as tmp:
            reader, writer = bg.BillingStore(Path(tmp)), bg.BillingStore(Path(tmp))
            key = 'd' * 40
            reader.upsert_account('alice', virtual_key=key, initial_microcredits=1_000)
            rid, _ = writer.reserve_for_request(key, estimated_prompt_tokens=1, reserve_output_tokens=1)
            settlements = []

            def settle_between_reads(sql):
                if 'FROM billing_reservations' in sql and not settlements:
                    settlements.append(writer.settle_reservation(
                        rid, prompt_tokens=500, completion_tokens=0, model='fixture', status_code=200,
                    ))

            conn = reader._connect()
            conn.set_trace_callback(settle_between_reads)
            with mock.patch.object(reader, '_connect', return_value=conn):
                during = reader.check_account_access(key, require_active=False)
            self.assertTrue(settlements[0]['settled'])
            self.assertFalse(during['allowed'])
            self.assertFalse(reader.check_account_access(key, require_active=False)['allowed'])

    def test_pa192_receipt_retention_preserves_recent_dedup_and_usage(self):
        clk = _FakeClock()
        with tempfile.TemporaryDirectory() as tmp:
            store = bg.BillingStore(Path(tmp) / 'billing', clock=clk)
            key = 'pa-vk-' + '8' * 40
            store.upsert_account('alice', virtual_key=key, initial_microcredits=500_000)
            def reserve():
                return store.reserve_for_request(key, estimated_prompt_tokens=10, reserve_output_tokens=10)[0]

            def settle(rid):
                return store.settle_reservation(rid, model='fixture', prompt_tokens=8, completion_tokens=2, status_code=200)

            def receipts():
                with closing(store._connect()) as conn:
                    return {row[0] for row in conn.execute('SELECT reservation_id FROM billing_request_receipts')}

            paid, released, orphan, late = (reserve() for _ in range(4))
            settle(paid)
            store.release_reservation(released)
            clk.advance(7 * 86400)
            newer = reserve()
            self.assertEqual(receipts(), {paid, released, orphan, late, newer})
            self.assertTrue(settle(paid)['already_settled'])
            self.assertEqual(settle(released)['reason'], 'reservation_already_released')
            self.assertTrue(settle(late)['settled'])
            clk.advance(bg.DEFAULT_RESERVE_TTL_SECONDS + 1)
            current = reserve()
            self.assertEqual(receipts(), {late, newer, current})
            self.assertTrue(settle(late)['already_settled'])
            self.assertFalse(settle(paid)['settled'])
            self.assertTrue(settle(newer)['settled'])
            with closing(store._connect()) as conn:
                self.assertEqual(conn.execute('PRAGMA user_version').fetchone()[0], 2)
                self.assertEqual({r[0] for r in conn.execute('SELECT reservation_id FROM usage_events')},
                                 {paid, late, newer})

    def test_pa201_device_tokens_exclude_billing_and_wechat_bind_roles(self):
        with tempfile.TemporaryDirectory() as tmp:
            created = _bootstrap_v2_tenant(Path(tmp) / 'tenants', 'alice')
            rt, cfg = Path(created['runtime_dir']), Path(created['config_dir'])
            key = 'pa-vk-' + 'f' * 40
            bind = (cfg / 'wechat_bind.token').read_text().strip()
            key_path = _write_private(cfg / 'billing.key', key + '\n')
            opts = dict(config_dir=cfg, tenant_id='alice', tenant_mode=True,
                        tenant_billing={'url': 'http://pa-billing-gateway:8790/v1', 'model': 'fixture',
                                        'key_file': str(key_path)})
            with closing(Application(rt, **opts)) as app:
                code = app.issue_pair()
                device = 'synthetic-device-' + 'z' * 32
                with mock.patch.object(http_server.secrets, 'token_urlsafe', side_effect=[key, bind, device]):
                    self.assertEqual(app.pair(code)['token'], device)
            _write_private(key_path, device + '\n')
            with self.assertRaisesRegex(ValueError, 'billing.key.*已配对设备'):
                with closing(Application(rt, **opts)):
                    pass

    def test_pa165_download_jobs_quarantine_on_restore_and_wechat_disabled_guard(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            troot = base / 'tenants'
            created = _bootstrap_v2_tenant(troot, 'alice')
            rt = Path(created['runtime_dir'])
            cfg = Path(created['config_dir'])
            with closing(Application(rt, config_dir=cfg, demo=True, tenant_id='alice', tenant_mode=True, tenant_wechat_enabled=False)) as app:
                now_s = '2026-12-16T01:00:00+00:00'
                with app.store.transaction():
                    app.store.db.execute(
                        '''INSERT INTO download_jobs(
                            id, seq, request_key, channel, url, url_hash, status, max_bytes,
                            deadline_at, next_retry_at, created_at, updated_at
                        ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)''',
                        ('dl-active', 1, 'rk-1', 'wechat:wx-1', 'https://example.org/a.pdf', 'hash-a',
                         'downloading', 16777216, now_s, now_s, now_s, now_s),
                    )
                    app.store.db.execute(
                        '''INSERT INTO download_jobs(
                            id, seq, request_key, channel, url, url_hash, status, max_bytes,
                            deadline_at, next_retry_at, created_at, updated_at
                        ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)''',
                        ('dl-done', 2, 'rk-2', 'wechat:wx-1', 'https://example.org/b.pdf', 'hash-b',
                         'completed', 16777216, now_s, now_s, now_s, now_s),
                    )
                # When tenant_wechat_enabled=False, download manager must NOT enqueue WeChat notifications!
                app.meta_set('wechat_sender', 'wx-1')
                with app.store.transaction():
                    app.downloads._maybe_enqueue_wechat_notification_in_tx('dl-done', 'wechat:wx-1', '完成', dedupe_key='dl:test:1')
                self.assertEqual(app.store.db.execute('SELECT count(*) FROM system_notifications').fetchone()[0], 0)

            key = base / 'bk-key' / 'backup.key'
            key.parent.mkdir(mode=0o700)
            cloud_backup.generate_key_file(key)
            bk = cloud_backup.run_backup(
                runtime_dir=rt, tenant_id='alice', backup_dir=base / 'arch',
                meta_dir=base / 'meta', key_file=key, update_lock_path=None,
            )
            ring = cloud_backup.load_key_ring(key)
            dest = base / 'restored'
            res = cloud_backup.restore_archive(
                Path(bk['archive_path']), dest, ring, active_state_dir=rt,
                expected_tenant_id='alice', revoked_token_hashes=[],
            )
            self.assertEqual(res['quarantined_deliveries'].get('download_jobs'), 1)
            with closing(sqlite3.connect(dest / 'runtime' / 'state.sqlite3')) as conn:
                st_active = conn.execute("SELECT status FROM download_jobs WHERE id='dl-active'").fetchone()[0]
                st_done = conn.execute("SELECT status FROM download_jobs WHERE id='dl-done'").fetchone()[0]
            self.assertEqual(st_active, 'cancelled')
            self.assertEqual(st_done, 'completed')

    def test_pa166_shared_64mib_inbox_and_async_download_quota(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            troot = base / 'tenants'
            created = _bootstrap_v2_tenant(troot, 'alice')
            rt = Path(created['runtime_dir'])
            cfg = Path(created['config_dir'])
            with closing(Application(rt, config_dir=cfg, demo=True, tenant_id='alice', tenant_mode=True)) as app:
                from server import inbox as inbox_mod
                # Simulate 100-byte shared budget: 60 bytes in async-downloads + 50 byte inbox upload MUST exceed 100!
                tmp_dl = rt / 'async-downloads'
                tmp_dl.mkdir(parents=True, exist_ok=True)
                orphan_part = tmp_dl / 'inprogress.part'
                orphan_part.write_bytes(b'x' * 60)
                with mock.patch.object(inbox_mod, 'TENANT_MAX_INBOX_BYTES', 100):
                    with self.assertRaises(OverflowError):
                        app.inbox.upload({
                            'request_id': 'q-over', 'source': 'manual', 'title': 'big.txt',
                            'file': {'name': 'big.txt', 'content_type': 'text/plain',
                                     'data_base64': base64.b64encode(b'y' * 50).decode()},
                        })
                    # Removing failed temp download restores shared quota cleanly!
                    orphan_part.unlink()
                    ok = app.inbox.upload({
                        'request_id': 'q-ok', 'source': 'manual', 'title': 'small.txt',
                        'file': {'name': 'small.txt', 'content_type': 'text/plain',
                                 'data_base64': base64.b64encode(b'y' * 50).decode()},
                    })
                    self.assertTrue(ok['entry']['id'])

    def test_upload_cannot_spend_an_inflight_download_reservation(self):
        from server import inbox, web_access

        with tempfile.TemporaryDirectory() as tmp:
            created = _bootstrap_v2_tenant(Path(tmp) / 'tenants', 'alice')
            with closing(Application(Path(created['runtime_dir']), config_dir=Path(created['config_dir']),
                                     demo=True, tenant_id='alice', tenant_mode=True)) as app, \
                    mock.patch.object(inbox, 'TENANT_MAX_INBOX_BYTES', 100 * 1024):
                job, _ = app.downloads.enqueue(request_key='inflight', url='https://example.org/inflight.pdf',
                                               channel='debug', declared_bytes=60 * 1024, max_bytes=72 * 1024)

                def upload(kib):
                    return app.inbox.upload({
                        'request_id': f'upload-{kib}', 'source': 'manual', 'title': 'note.txt',
                        'file': {'name': 'note.txt', 'content_type': 'text/plain',
                                 'data_base64': base64.b64encode(b'a' * (kib * 1024)).decode()},
                    })

                rejected = []

                def interrupted_stream(url, part, **kwargs):
                    try:
                        upload(60)
                    except OverflowError:
                        rejected.append(True)
                    part.write_bytes(b'x' * (60 * 1024))
                    raise web_access.WebError('interrupted', code='remote_connection_drop', retryable=True)

                web = mock.Mock()
                web.stream_download_to_file.side_effect = interrupted_stream
                with mock.patch.object(app.downloads, '_web_factory', return_value=web):
                    result = app.downloads.process_one(job['id'])
                self.assertEqual(result['status'], 'queued')
                self.assertEqual(rejected, [True])
                self.assertTrue(upload(40)['entry']['id'])

    def test_pa167_caddy_downloads_block_host_schema_contamination_and_copy_cleanup(self):
        # 1) Caddy blocks /api/downloads and /api/downloads/* externally on tenant paths
        caddy = tenants.render_caddyfile([{'id': 'alice', 'wechat_enabled': False}])
        self.assertIn('/api/downloads', caddy)
        self.assertIn('/api/downloads/*', caddy)

        # 2) Contaminated host-only RSI table or marker in tenant DB fails preflight closed (including WAL!)
        with tempfile.TemporaryDirectory() as tmp:
            troot = Path(tmp) / 'tenants'
            created = _bootstrap_v2_tenant(troot, 'alice')
            rt = Path(created['runtime_dir'])
            cfg = Path(created['config_dir'])
            with closing(sqlite3.connect(rt / 'state.sqlite3')) as conn:
                conn.execute('PRAGMA journal_mode=WAL')
                conn.execute('CREATE TABLE rsi_revisions(id TEXT PRIMARY KEY)')
                conn.commit()
            with self.assertRaisesRegex((ValueError, RuntimeError), 'RSI'):
                Application(rt, config_dir=cfg, demo=True, tenant_id='alice', tenant_mode=True)

        # 3) Bridge tenant fallback copy omits host-only /harness instructions (while host keeps /harness!)
        from bridge import wechat_bridge
        with tempfile.TemporaryDirectory() as btmp:
            b_base = Path(btmp)
            sent_replies: list[tuple[bool, str]] = []
            for is_tenant in (False, True):
                st_dir = b_base / ('tenant' if is_tenant else 'host')
                st_store = wechat_bridge.StateStore(st_dir)
                st_doc = st_store.load()
                st_doc['account'] = {'owner_id': 'wx-u', 'bot_id': 'b1', 'bot_token': 't1', 'baseurl': 'https://ilinkai.weixin.qq.com'}
                st_doc['contexts'] = {'wx-u': {'token': 'ctx-1', 'received_at': time.time()}}
                st_store.save(st_doc)
                fake_api = mock.Mock()
                fake_backend = mock.Mock()
                fake_backend.send_message.side_effect = wechat_bridge.RequestError('boom', code=502)
                br = wechat_bridge.Bridge(st_store, api=fake_api, backend=fake_backend, disable_media_analysis=is_tenant)
                rec = {
                    'id': 'm1', 'sender_id': 'wx-u', 'text': 'hi',
                    'status': 'pending', 'backend_attempts': wechat_bridge.MAX_BACKEND_ATTEMPTS - 1,
                    'standalone_text': True, 'received_at': time.time(), 'next_retry_at': 0,
                }
                br.state['inbox']['m1'] = rec
                br._apply_backend_message_outcome(rec, False, wechat_bridge.RequestError('boom', code=502))
                sent_replies.append((is_tenant, rec.get('text_reply') or ''))
            host_reply = dict(sent_replies)[False]
            tenant_reply = dict(sent_replies)[True]
            self.assertIn('/harness', host_reply)
            self.assertNotIn('/harness', tenant_reply)
            self.assertNotIn('/feature', tenant_reply)

    def test_pa168_pair_trusted_proxy_rate_limit_and_minimal_public_health(self):
        with tempfile.TemporaryDirectory() as tmp:
            troot = Path(tmp) / 'tenants'
            created = _bootstrap_v2_tenant(troot, 'alice')
            rt = Path(created['runtime_dir'])
            cfg = Path(created['config_dir'])
            app = Application(
                rt, config_dir=cfg, demo=True, tenant_id='alice', tenant_mode=True,
                trusted_proxy_cidrs=('127.0.0.1/32',),
            )
            srv = Server(('127.0.0.1', 0), app)
            port = srv.server_address[1]
            threading.Thread(target=srv.serve_forever, daemon=True).start()
            try:
                # 1) External proxied /health (trusted proxy with X-PA-Client-IP) returns minimal {'ok': True} only!
                st_ext, ext_h = _http_json(port, 'GET', '/health', headers={'X-PA-Client-IP': '198.51.100.1'})
                self.assertEqual((st_ext, ext_h), (200, {'ok': True}))
                # Direct loopback /health preserves internal readiness diagnostics
                st_loc, loc_h = _http_json(port, 'GET', '/health')
                self.assertEqual(st_loc, 200)
                self.assertTrue(loc_h.get('tenant_mode'))

                # 2) /api/pair rate-limits per X-PA-Client-IP when peer is trusted proxy (tenant non-loopback limit = 3)!
                for _ in range(3):
                    st, _ = _http_json(
                        port, 'POST', '/api/pair',
                        headers={'X-PA-Client-IP': '198.51.100.77'},
                        body={'code': 'WRONG1'},
                    )
                    self.assertEqual(st, 401)
                st_429, hdrs_429, _ = _http_raw(
                    port, 'POST', '/api/pair',
                    headers={'X-PA-Client-IP': '198.51.100.77'},
                    body={'code': 'WRONG2'},
                )
                self.assertEqual(st_429, 429)
                self.assertTrue(hdrs_429.get('retry-after'))
                # Different client IP is not rate-limited by attacker IP
                st_other, _ = _http_json(
                    port, 'POST', '/api/pair',
                    headers={'X-PA-Client-IP': '198.51.100.88'},
                    body={'code': 'WRONG3'},
                )
                self.assertEqual(st_other, 401)

                # Untrusted peer CANNOT spoof X-PA-Client-IP to bypass rate limit (falls back to loopback bucket limit 20)
                app._trusted_proxy_nets = ()
                app._pair_rl_max = 3
                app._pair_rl_buckets.clear()
                for idx in range(3):
                    st, _ = _http_json(
                        port, 'POST', '/api/pair',
                        headers={'X-PA-Client-IP': f'203.0.113.{idx + 1}'},
                        body={'code': 'SPOOF'},
                    )
                    self.assertEqual(st, 401)
                st_spoof_429, _ = _http_json(
                    port, 'POST', '/api/pair',
                    headers={'X-PA-Client-IP': '203.0.113.250'},
                    body={'code': 'SPOOF'},
                )
                self.assertEqual(st_spoof_429, 429)
            finally:
                srv.shutdown()
                srv.server_close()
                app.close()

    def test_pa169_memory_capacity_consistency_and_r6_counterexample(self):
        clk = _FakeClock()
        with tempfile.TemporaryDirectory() as tmp:
            bdir = Path(tmp) / 'billing'
            alipay.save_alipay_config(
                bdir, mode='manual_qr', public_domain='agent.example.org',
                manual_qr_payload='https://qr.alipay.com/fkx-pa169',
            )
            pstore_mod.ensure_default_plans(bdir)
            bstore = bg.BillingStore(bdir, clock=clk)
            pstore = pstore_mod.PaymentStore(bstore)
            # R6 counterexample: 640 MiB (and 704 MiB) < 512 owner reserve + 384 tenant = 896 MiB -> MUST deny new_tenant!
            for ram_mib in (640, 704, 895):
                pstore.sync_capacity(
                    current_tenant_ids=[], max_active_tenants=5, ram_available_mib=ram_mib,
                    provisioner_enabled=True, wechat_worker_heartbeat_at=clk().isoformat(),
                )
                cat = pstore.get_public_catalog()
                self.assertFalse(cat['new_tenant_available'], f'{ram_mib} MiB must not allow new_tenant')
                with self.assertRaises(pstore_mod.CapacityFullError):
                    pstore.create_order(order_type='new_tenant', plan_id='starter-30d', client_ip='192.0.2.10')
            # 900 MiB allows exactly 1 new_tenant (512 + 384 = 896 <= 900), 2nd fails (512 + 768 = 1280 > 900)!
            pstore.sync_capacity(
                current_tenant_ids=[], max_active_tenants=5, ram_available_mib=900,
                provisioner_enabled=True, wechat_worker_heartbeat_at=clk().isoformat(),
            )
            o1, _ = pstore.create_order(order_type='new_tenant', plan_id='starter-30d', client_ip='192.0.2.11')
            self.assertTrue(o1['order_id'])
            with self.assertRaises(pstore_mod.CapacityFullError):
                pstore.create_order(order_type='new_tenant', plan_id='starter-30d', client_ip='192.0.2.12')
            self.assertEqual(tenants.DEFAULT_MEM_MB, 384)
            self.assertEqual(tenants.PAY_PORTAL_MEM_MB, 128)


class TestPaymentUXAndMobileFlows(unittest.TestCase):
    """PA-170..PA-177, PA-186..PA-187: /余额, actionable 402, sessionStorage, monotonic upgrade, 24h review, fulfill-late, WAP."""

    def test_pa170_pa171_wechat_balance_command_and_actionable_402_replies(self):
        # 1) All 4 aliases + case-insensitivity + invalid syntax rejection
        for cmd in ('/余额', '/balance', '/BALANCE', '/account', '/额度', '  /余额  '):
            self.assertEqual(managed_billing.parse_account_command(cmd), 'status', cmd)
        for bad in ('/余额 extra', '/balance\nnow', '/余额 ' + 'a' * 40):
            self.assertEqual(managed_billing.parse_account_command(bad), 'invalid_syntax', bad)
        for normal in ('帮我查一下余额', '/balances', '你好'):
            self.assertIsNone(managed_billing.parse_account_command(normal), normal)

        # 2) Actionable 402 differentiation
        pay_url = 'https://agent.example.org/pay'
        r_frozen = managed_billing.format_actionable_402_reply(code='account_frozen', detail='当前账号已暂停', tenant_id='friend', public_pay_url=pay_url)
        self.assertIn('暂停', r_frozen)
        self.assertIn('不会自动解冻', r_frozen)
        self.assertNotIn('?tab=topup', r_frozen)

        r_exp = managed_billing.format_actionable_402_reply(code='subscription_expired', detail='套餐已到期', tenant_id='friend', public_pay_url=pay_url)
        self.assertIn('到期', r_exp)
        self.assertIn('纯余额加油包不能恢复已到期账号', r_exp)
        self.assertIn('https://agent.example.org/pay?tab=topup&tenant=friend', r_exp)

        r_daily = managed_billing.format_actionable_402_reply(code='daily_limit_reached', detail='今日可用额度已达上限', tenant_id='friend', public_pay_url=pay_url)
        self.assertIn('北京时间 08:00', r_daily)
        self.assertIn('?tab=topup&tenant=friend', r_daily)

        r_low = managed_billing.format_actionable_402_reply(code='insufficient_quota', detail='当前模型余额不足', tenant_id='friend', public_pay_url=pay_url)
        self.assertIn('余额不足', r_low)
        self.assertIn('?tab=topup&tenant=friend', r_low)

        # 3) Status formatting uses Beijing time + UTC 00:00 reset + deficit display
        st_txt = managed_billing.format_account_status_reply(
            {
                'status': 'active', 'currency': 'CNY', 'balance': 8.5, 'available_balance': 8.2,
                'unsettled_deficit': 0.15, 'expires_at': '2027-01-15T00:00:00+00:00',
                'today_tokens': 12345, 'reserved_tokens': 500, 'daily_token_limit': 300000,
            },
            tenant_id='friend',
            public_pay_url=pay_url,
        )
        self.assertIn('2027 年 1 月 15 日 08:00（北京时间）', st_txt)
        self.assertIn('¥8.50', st_txt)
        self.assertIn('待结算欠费：¥0.15', st_txt)
        self.assertIn('12,345 / 300,000 Token', st_txt)
        self.assertIn('https://agent.example.org/pay?tab=topup&tenant=friend', st_txt)

    def test_pa172_pa173_mobile_session_recovery_prefill_copy_and_beijing_countdown(self):
        from tests.test_alipay_payment import _StrictCspParser

        html = pay_http._render_pay_html('nonce-pa172').decode('utf-8')
        parser = _StrictCspParser()
        parser.feed(html)
        parser.close()

        harness = r"""
const assert = require('node:assert/strict');
const vm = require('node:vm');
const page = JSON.parse(require('node:fs').readFileSync(0, 'utf8'));

class El {
  constructor(tag = 'div', id = '') {
    this.tag = tag; this.id = id; this.children = []; this.attrs = {};
    this.textContent = ''; this.value = ''; this.disabled = false; this.type = '';
    this.href = '';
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
  addEventListener(ev, fn) { (this._ev = this._ev || {})[ev] = fn; }
  async click() { if (this._ev && this._ev.click) await this._ev.click(); }
  focus() {}
}

function boot(search, initialStorage, fetchImpl) {
  const els = Object.fromEntries(page.ids.map(id => [id, new El('div', id)]));
  for (const id of page.hiddenIds) els[id].classList.add('hidden');
  const store = new Map(Object.entries(initialStorage || {}));
  const copies = [];
  const doc = {
    hidden: false,
    getElementById: id => els[id] || null,
    createElement: tag => new El(tag),
    addEventListener: () => {},
  };
  const win = {
    location: { search: search || '', assign: () => {} },
    sessionStorage: {
      getItem: k => (store.has(k) ? store.get(k) : null),
      setItem: (k, v) => { store.set(k, String(v)); },
      removeItem: k => { store.delete(k); },
    },
    addEventListener: () => {},
  };
  vm.runInNewContext(page.script, {
    document: doc, window: win, URLSearchParams, Date,
    fetch: fetchImpl,
    navigator: { clipboard: { writeText: async t => copies.push(t) } },
    setTimeout: () => 1, clearTimeout: () => {},
    setInterval: () => 1, clearInterval: () => {},
    encodeURIComponent,
  });
  return { els, store, copies, win };
}

(async () => {
  const catalogResp = {
    ok: true,
    json: async () => ({
      ok: true, payment_mode: 'alipay_prod', new_tenant_available: true,
      plans: [
        { id: 'starter-30d', name: '标准版', order_types: ['new_tenant', 'topup'], price_cny: '14.90', credit_amount: 10, extend_days: 30, daily_token_limit: 300000 },
      ],
    }),
  };

  // 1) ?tab=topup&tenant=friend prefills topup tab & tenantInput cleanly; invalid/duplicate ignored!
  const b1 = boot('?tab=topup&tenant=friend', {}, async (u) => {
    assert.equal(u, '/pay/api/catalog');
    return catalogResp;
  });
  await new Promise(r => setImmediate(r));
  assert.equal(b1.els.tabTopup.attrs['aria-pressed'], 'true');
  assert.equal(b1.els.tenantInput.value, 'friend');
  assert.equal(b1.els.wxTenantInput.value, 'friend');

  const bBad = boot('?tab=topup&tenant=bad--id&tenant=other', {}, async () => catalogResp);
  await new Promise(r => setImmediate(r));
  assert.equal(bBad.els.tenantInput.value, '');

  // 2) Creating order saves ONLY {order_id, order_secret} in sessionStorage; tab refresh restores it!
  const activeOrder = {
    order_id: 'PA202612160000000000000001',
    order_type: 'new_tenant',
    plan_name: '标准版',
    price_cny: '14.90',
    status: 'pending_payment',
    provider_mode: 'alipay_prod',
    official_alipay_qr: true,
    qr_payload: 'https://qr.alipay.com/bax000000001',
    expires_at: '2026-12-16T02:00:00+00:00',
  };
  const secret = 'sec-' + 'a'.repeat(32);
  const b2 = boot('', {}, async (u, opts) => {
    if (u === '/pay/api/catalog') return catalogResp;
    if (u === '/pay/api/orders') {
      return { ok: true, json: async () => ({ ok: true, order: activeOrder, order_secret: secret, qr_png_base64: 'cG5n' }) };
    }
    throw new Error('unexpected ' + u);
  });
  await new Promise(r => setImmediate(r));
  await b2.els.submitBtn.click();
  const savedRaw = b2.store.get('pa_pay_active_order_v1');
  assert.ok(savedRaw);
  assert.deepEqual(JSON.parse(savedRaw), { order_id: activeOrder.order_id, order_secret: secret });
  // Official Alipay deep-link is visible ONLY for verified qr.alipay.com!
  assert.ok(!b2.els.openAlipayBtn.classList.contains('hidden'));
  assert.ok(b2.els.openAlipayBtn.href.startsWith('alipays://platformapi/startapp?saId=10000007&qrcode='));
  // Copy button for 26-char order_id works!
  const orderRow = b2.els.orderMeta.children[0];
  const copyBtn = orderRow.children.find(c => c.tag === 'button');
  await copyBtn.click();
  assert.equal(b2.copies[0], activeOrder.order_id);

  // 3) Simulate refresh: restores order from sessionStorage and clears it on terminal state!
  let restoredCalls = 0;
  const b3 = boot('', { pa_pay_active_order_v1: savedRaw }, async (u, opts) => {
    if (u === '/pay/api/catalog') return catalogResp;
    if (u === '/pay/api/orders/' + activeOrder.order_id) {
      restoredCalls++;
      assert.equal(opts.headers['X-Order-Secret'], secret);
      return { ok: true, json: async () => ({ ok: true, order: { ...activeOrder, status: 'expired' }, qr_png_base64: '' }) };
    }
    throw new Error('unexpected ' + u);
  });
  await new Promise(r => setImmediate(r));
  await new Promise(r => setImmediate(r));
  assert.equal(restoredCalls, 1);
  assert.equal(b3.store.has('pa_pay_active_order_v1'), false, 'expired order must wipe sessionStorage');

  let resolveClaim;
  let expired = true;
  const manual = boot('', { pa_pay_active_order_v1: savedRaw }, async u => {
    if (u === '/pay/api/catalog') return catalogResp;
    if (u.endsWith('/claim-wechat-token')) return new Promise(resolve => { resolveClaim = resolve; });
    return {ok: true, json: async () => ({ok: true, order: {...activeOrder, provider_mode: 'manual_qr',
      status: expired ? 'expired' : 'completed', wechat_bind_token_claimable: !expired}})};
  });
  await new Promise(r => setImmediate(r));
  assert.ok(!manual.els.recheckOrderBtn.classList.contains('hidden'));
  assert.equal(manual.store.has('pa_pay_active_order_v1'), false);
  expired = false;
  await manual.els.recheckOrderBtn.click();
  assert.ok(!manual.els.claimWxTokBtn.classList.contains('hidden'));
  const claim = manual.els.claimWxTokBtn.click();
  assert.ok(manual.els.backBtn.disabled && manual.els.claimBtn.disabled);
  resolveClaim({ok: true, json: async () => ({ok: true, tenant_id: 'alice', wechat_bind_token: 'fixture'})});
  await claim;
  assert.equal(manual.els.resWxTok.textContent, 'fixture');
  assert.ok(!manual.els.backBtn.disabled);

  // 4) Corrupted/extra-key sessionStorage is wiped without making any order request!
  const bCorrupt = boot('', { pa_pay_active_order_v1: JSON.stringify({ order_id: activeOrder.order_id, order_secret: secret, mcp_token: 'leak' }) }, async (u) => {
    assert.equal(u, '/pay/api/catalog');
    return catalogResp;
  });
  await new Promise(r => setImmediate(r));
  await new Promise(r => setImmediate(r));
  assert.equal(bCorrupt.store.has('pa_pay_active_order_v1'), false);
  const key = 'pa_pay_active_order_v1';
  for (const status of [429, 503, 403, 404]) {
    const retry = boot('', { [key]: savedRaw }, async u => u === '/pay/api/catalog' ? catalogResp :
      { ok: false, status, json: async () => ({ok: false}) });
    await new Promise(r => setImmediate(r));
    assert.equal(retry.store.get(key), [429, 503].includes(status) ? savedRaw : undefined);
  }
  for (const bad of ['x'.repeat(513), '{malformed']) {
    const invalid = boot('', { [key]: bad }, async () => catalogResp);
    await new Promise(r => setImmediate(r));
    assert.equal(invalid.store.has(key), false);
  }
  // A failed storage write must never launch the previous WAP order.
  const wap = boot('', {}, async u => u === '/pay/api/catalog' ? catalogResp : {
    ok: true, json: async () => ({ok: true, order: {...activeOrder, payment_channel: 'wap'}, order_secret: secret})
  });
  await new Promise(r => setImmediate(r));
  const redirects = [];
  wap.win.location.assign = u => redirects.push(u);
  wap.store.set(key, JSON.stringify({order_id: 'another-order', order_secret: secret}));
  wap.win.sessionStorage.setItem = () => { throw new Error('storage blocked'); };
  await wap.els.submitWapBtn.click();
  assert.deepEqual(redirects, []);
  assert.equal(wap.store.has(key), false);
  assert.match(wap.els.formErr.textContent, /存储/);
  wap.win.sessionStorage.setItem = (k, v) => wap.store.set(k, v);
  await wap.els.submitWapBtn.click();
  assert.deepEqual(redirects, ['/pay/wap']);
  assert.equal(wap.store.get(key), savedRaw);
  console.log('MOBILE_SESSION_JS_OK');
})().catch(e => { console.error(e); process.exitCode = 1; });
"""
        proc = subprocess.run(
            [_node_runtime(), '-e', harness],
            input=json.dumps({'ids': sorted(parser.ids), 'hiddenIds': sorted(parser.hidden_ids), 'script': parser.blocks['script']}),
            text=True, capture_output=True, timeout=15,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
        self.assertIn('MOBILE_SESSION_JS_OK', proc.stdout)

    def test_pa174_pa175_monotonic_tier_upgrade_and_expired_topup20_guard(self):
        clk = _FakeClock()
        with tempfile.TemporaryDirectory() as tmp:
            bdir = Path(tmp) / 'billing'
            alipay.save_alipay_config(
                bdir, mode='manual_qr', public_domain='agent.example.org',
                manual_qr_payload='https://qr.alipay.com/fkx-pa174',
            )
            pstore_mod.ensure_default_plans(bdir)
            bstore = bg.BillingStore(bdir, clock=clk)
            pstore = pstore_mod.PaymentStore(bstore)
            pstore.sync_capacity(current_tenant_ids=['alice'], max_active_tenants=5, ram_available_mib=2048, provisioner_enabled=True)

            # 1) Trial -> Starter -> Pro monotonically raises daily_token_limit & rpm_limit!
            bstore.upsert_account(
                'alice', virtual_key='pa-vk-' + '1' * 40, instance_id='1' * 32,
                initial_microcredits=3_000_000, daily_token_limit=150_000, rpm_limit=15,
                expires_at=(clk() + timedelta(days=7)).isoformat(),
            )
            o_st, _ = pstore.create_order(order_type='topup', plan_id='starter-30d', target_tenant_id='alice', client_ip='192.0.2.1')
            pstore.approve_manual_order(o_st['order_id'], receipt_ref='REF-UP-1', amount_cents=1490)
            a1 = bstore.usage_report('alice')['accounts'][0]
            self.assertEqual((a1['daily_token_limit'], a1['rpm_limit']), (300_000, 20))

            o_pro, _ = pstore.create_order(order_type='topup', plan_id='pro-30d', target_tenant_id='alice', client_ip='192.0.2.2')
            pstore.approve_manual_order(o_pro['order_id'], receipt_ref='REF-UP-2', amount_cents=2990)
            a2 = bstore.usage_report('alice')['accounts'][0]
            self.assertEqual((a2['daily_token_limit'], a2['rpm_limit']), (800_000, 30))

            # Downgrading to starter-30d NEVER lowers daily_token_limit or rpm_limit!
            o_dn, _ = pstore.create_order(order_type='topup', plan_id='starter-30d', target_tenant_id='alice', client_ip='192.0.2.3')
            pstore.approve_manual_order(o_dn['order_id'], receipt_ref='REF-UP-3', amount_cents=1490)
            a3 = bstore.usage_report('alice')['accounts'][0]
            self.assertEqual((a3['daily_token_limit'], a3['rpm_limit']), (800_000, 30))

            # Unlimited account preserves None (unlimited) daily_token_limit & permanent expires_at=None!
            bstore.upsert_account(
                'vip', virtual_key='pa-vk-' + '2' * 40, instance_id='2' * 32,
                initial_microcredits=1_000_000, daily_token_limit=None, rpm_limit=20, expires_at=None,
            )
            o_vip, _ = pstore.create_order(order_type='topup', plan_id='pro-30d', target_tenant_id='vip', client_ip='192.0.2.4')
            pstore.approve_manual_order(o_vip['order_id'], receipt_ref='REF-VIP-1', amount_cents=2990)
            av = bstore.usage_report('vip')['accounts'][0]
            self.assertIsNone(av['daily_token_limit'])
            self.assertIsNone(av['expires_at'])
            self.assertEqual(av['rpm_limit'], 30)

            # 2) Expired account CANNOT create a new topup-20 (0 extend_days) order!
            bstore.upsert_account(
                'expired-u', virtual_key='pa-vk-' + '3' * 40, instance_id='3' * 32,
                initial_microcredits=1_000_000, daily_token_limit=150_000, rpm_limit=15,
                expires_at=(clk() - timedelta(days=1)).isoformat(),
            )
            with self.assertRaises(pstore_mod.PaymentError) as ectx:
                pstore.create_order(order_type='topup', plan_id='topup-20', target_tenant_id='expired-u', client_ip='192.0.2.5')
            self.assertEqual(ectx.exception.code, 'renewal_required')

            # Historical topup-20 created BEFORE expiry still settles honestly (credits balance without falsely extending expiry)!
            bstore.upsert_account(
                'soon-exp', virtual_key='pa-vk-' + '4' * 40, instance_id='4' * 32,
                initial_microcredits=1_000_000, expires_at=(clk() + timedelta(minutes=5)).isoformat(),
            )
            o_hist, _ = pstore.create_order(order_type='topup', plan_id='topup-20', target_tenant_id='soon-exp', client_ip='192.0.2.6')
            orig_exp = bstore.usage_report('soon-exp')['accounts'][0]['expires_at']
            clk.advance(600)  # now expired!
            pstore.approve_manual_order(o_hist['order_id'], receipt_ref='REF-HIST-1', amount_cents=2000)
            ah = bstore.usage_report('soon-exp')['accounts'][0]
            self.assertEqual(ah['balance_microcredits'], 21_000_000)
            self.assertEqual(ah['expires_at'], orig_exp)

    def test_pa176_pa177_manual_review_24h_window_and_late_order_fulfillment(self):
        clk = _FakeClock()
        with tempfile.TemporaryDirectory() as tmp:
            bdir = Path(tmp) / 'billing'
            alipay.save_alipay_config(
                bdir, mode='manual_qr', public_domain='agent.example.org',
                manual_qr_payload='https://qr.alipay.com/fkx-pa176',
            )
            pstore_mod.ensure_default_plans(bdir)
            bstore = bg.BillingStore(bdir, clock=clk)
            pstore = pstore_mod.PaymentStore(bstore)
            pstore.sync_capacity(current_tenant_ids=[], max_active_tenants=2, ram_available_mib=2048, provisioner_enabled=True)

            # 1) Manual review requested at T=899s gets independent 24h review window; still approvable after payment TTL!
            o1, s1 = pstore.create_order(order_type='new_tenant', plan_id='starter-30d', client_ip='192.0.2.20')
            clk.advance(899)
            rev1 = pstore.request_manual_review(o1['order_id'], order_secret=s1, buyer_note='尾号 8888')
            rev_exp_1 = rev1['order']['review_expires_at']
            self.assertTrue(rev1['order']['awaiting_review'])
            # Repeated notify-paid does NOT extend review_expires_at!
            clk.advance(100)
            rev2 = pstore.request_manual_review(o1['order_id'], order_secret=s1, buyer_note='第二次点')
            self.assertEqual(rev2['order']['review_expires_at'], rev_exp_1)
            # Advance past 30m payment TTL (to T=3600s) -> still pending & approvable via review link!
            clk.advance(3600)
            tok1 = pstore.claim_review_notification_lease('w-1')['notification']['review_token']
            insp = pstore.inspect_review_by_token(tok1)['review']
            self.assertTrue(insp['actionable'])
            app_res = pstore.approve_review_by_token(tok1, order_id=o1['order_id'], amount_cents=1490)
            self.assertEqual(app_res['outcome'], 'paid_pending_provision')

            # 2) Expired manual_qr order fulfilled via explicit fulfill_late_order (pay fulfill-late) with capacity re-check!
            pstore.sync_capacity(current_tenant_ids=[], max_active_tenants=2, ram_available_mib=2048, provisioner_enabled=True)
            o_late, _ = pstore.create_order(order_type='new_tenant', plan_id='starter-30d', client_ip='192.0.2.21')
            clk.advance(pstore.order_ttl_seconds + 60)
            # When capacity is full (max=1 and o1 holds 1 slot), fulfill_late_order MUST refuse!
            pstore.sync_capacity(current_tenant_ids=['ten-one'], max_active_tenants=1, ram_available_mib=2048, provisioner_enabled=True)
            with self.assertRaises(pstore_mod.CapacityFullError):
                pstore.fulfill_late_order(o_late['order_id'], receipt_ref='LATE-REF-1', amount_cents=1490, operator_note='补开')
            # Wrong amount rejected!
            pstore.sync_capacity(current_tenant_ids=['ten-one'], max_active_tenants=3, ram_available_mib=2048, provisioner_enabled=True)
            with self.assertRaises(pstore_mod.PaymentError) as e_amt:
                pstore.fulfill_late_order(o_late['order_id'], receipt_ref='LATE-REF-1', amount_cents=1000)
            self.assertEqual(e_amt.exception.code, 'amount_mismatch')
            # Exact amount & available capacity succeeds ONCE and transitions to paid_pending_provision!
            lf = pstore.fulfill_late_order(o_late['order_id'], receipt_ref='LATE-REF-1', amount_cents=1490, operator_note='核实银行流水补开')
            self.assertEqual(lf['order']['status'], 'paid_pending_provision')
            # Duplicate fulfill_late_order rejected!
            with self.assertRaises(pstore_mod.PaymentConflictError):
                pstore.fulfill_late_order(o_late['order_id'], receipt_ref='LATE-REF-1', amount_cents=1490)

    def test_pa194_late_topup_frozen_and_recreated_account_rollback(self):
        clk = _FakeClock()
        with tempfile.TemporaryDirectory() as tmp:
            bdir = Path(tmp) / 'billing'
            alipay.save_alipay_config(bdir, mode='manual_qr', public_domain='agent.example.org',
                                      manual_qr_payload='https://qr.alipay.com/fkx-pa194')
            pstore_mod.ensure_default_plans(bdir)
            billing = bg.BillingStore(bdir, clock=clk)
            pay = pstore_mod.PaymentStore(billing)
            billing.upsert_account('alice', virtual_key='a' * 40, instance_id='a' * 32, initial_microcredits=10_000)
            order, _ = pay.create_order(order_type='topup', plan_id='starter-30d', target_tenant_id='alice')
            clk.advance(pay.order_ttl_seconds + 1)

            def snapshot():
                with closing(billing._connect()) as conn:
                    return {table: [tuple(row) for row in conn.execute('SELECT * FROM ' + table)]
                            for table in ('billing_accounts', 'payment_orders', 'payment_receipts',
                                          'payment_audit_events', 'entitlement_grants', 'topup_ledger')}

            billing.set_status('alice', 'frozen')
            for reason in ('非活跃', '实例代次'):
                if reason == '实例代次':
                    with closing(billing._connect()) as conn:
                        conn.execute("DELETE FROM billing_accounts WHERE tenant_id='alice'")
                    billing.upsert_account('alice', virtual_key='b' * 40, instance_id='b' * 32, initial_microcredits=20_000)
                before = snapshot()
                with self.assertRaisesRegex(bg.BillingError, reason):
                    pay.fulfill_late_order(order['order_id'], receipt_ref='LATE-PA194', amount_cents=1490)
                self.assertEqual(snapshot(), before)

    def test_pa186_pa187_official_alipay_deeplink_and_wap_signing_fulfillment(self):
        priv, pub = _gen_rsa_pair()
        clk = _FakeClock()
        # 1) Official Alipay QR URL validation (strict https://qr.alipay.com/...)
        self.assertTrue(alipay.is_official_alipay_qr_url('https://qr.alipay.com/bax0123456789'))
        for bad in (
            'http://qr.alipay.com/bax0123',
            'https://evil.qr.alipay.com/bax0123',
            'https://qr.alipay.com:8443/bax0123',
            'https://qr.alipay.com:bad/bax0123',
            'https://qr.alipay.com:65536/bax0123',
            'https://qr.alipay.com:/bax0123',
            'https://qr.alipay.com./bax0123',
            'https://user@qr.alipay.com/bax0123',
            'https://example.com/qr',
            'alipays://platformapi/startapp',
        ):
            self.assertFalse(alipay.is_official_alipay_qr_url(bad), bad)

        with tempfile.TemporaryDirectory() as tmp:
            bdir = Path(tmp) / 'billing'
            alipay.save_alipay_config(
                bdir,
                mode='alipay_sandbox',
                public_domain='agent.example.org',
                app_id='2021000123456789',
                seller_id='2088102146225135',
                app_private_key_pem=priv,
                alipay_public_key_pem=pub,
                wap_enabled=True,
            )
            cfg = alipay.load_alipay_config(bdir)
            client = alipay.AlipayClient(cfg, clock=clk)
            wap = client.build_wap_pay_params(
                out_trade_no='PA20261216WAP0000000000001',
                amount_cents=1490,
                subject='个人助手标准版',
                expires_at=clk() + timedelta(minutes=15),
            )
            self.assertEqual(wap['gateway_url'], alipay.ALIPAY_GATEWAY_ENDPOINTS['alipay_sandbox'])
            self.assertEqual(wap['params']['method'], 'alipay.trade.wap.pay')
            self.assertEqual(wap['params']['return_url'], 'https://agent.example.org/pay')
            # Verify RSA2 signature matches!
            params_no_sign = {k: v for k, v in wap['params'].items() if k != 'sign'}
            content = alipay.build_sign_content(params_no_sign, exclude_sign_type=False)
            self.assertTrue(alipay.rsa2_verify(content, wap['params']['sign'], pub))

            # 2) Isolated /pay/wap HTTP route serves strict CSP form-action pinned ONLY to official gateway origin!
            pstore_mod.ensure_default_plans(bdir)
            bstore = bg.BillingStore(bdir, clock=clk)
            pstore = pstore_mod.PaymentStore(bstore)
            pstore.sync_capacity(current_tenant_ids=[], max_active_tenants=4, ram_available_mib=2048, provisioner_enabled=True)
            portal = pay_http.PayPortalApp(pstore, clock_mono=clk.monotonic)
            srv = pay_http.PayPortalServer(('127.0.0.1', 0), portal)
            port = srv.server_address[1]
            threading.Thread(target=srv.serve_forever, daemon=True).start()
            try:
                st_wap, hdrs_wap, raw_wap = _http_raw(
                    port, 'GET', '/pay/wap',
                    headers={'X-PA-Client-IP': '198.51.100.5'},
                )
                self.assertEqual(st_wap, 200)
                csp = hdrs_wap.get('content-security-policy', '')
                self.assertIn('form-action https://openapi-sandbox.dl.gateway.alipaydev.com', csp)
                self.assertIn('https://openapi-sandbox.dl.gateway.alipaydev.com/gateway.do', raw_wap.decode('utf-8'))

                # Create a WAP order -> return_url (/pay) NEVER settles without signed notify!
                st_co, co_doc = _http_json(
                    port, 'POST', '/pay/api/orders',
                    headers={'X-PA-Client-IP': '198.51.100.5'},
                    body={'order_type': 'new_tenant', 'plan_id': 'starter-30d', 'payment_channel': 'wap'},
                )
                self.assertEqual(st_co, 201, co_doc)
                oid = co_doc['order']['order_id']
                osec = co_doc['order_secret']
                self.assertEqual(co_doc['order']['payment_channel'], 'wap')
                self.assertEqual(co_doc['order']['status'], 'pending_payment')
                # Requesting /pay/api/orders/<id>/wap-launch returns signed gateway_url + params!
                st_wf, wf_doc = _http_json(
                    port, 'POST', f'/pay/api/orders/{oid}/wap-launch',
                    headers={'X-PA-Client-IP': '198.51.100.5', 'X-Order-Secret': osec},
                    body={},
                )
                self.assertEqual(st_wf, 200, wf_doc)
                self.assertEqual(wf_doc['gateway_url'], alipay.ALIPAY_GATEWAY_ENDPOINTS['alipay_sandbox'])
                self.assertEqual(json.loads(wf_doc['params']['biz_content'])['out_trade_no'], oid)

                # Visiting /pay?out_trade_no=<oid> (simulated browser return) MUST NOT mark paid!
                st_ret, _, _ = _http_raw(
                    port, 'GET', f'/pay?out_trade_no={oid}&trade_no=FAKE999',
                    headers={'X-PA-Client-IP': '198.51.100.5'},
                )
                self.assertEqual(st_ret, 200)
                self.assertEqual(pstore.get_order_for_client(oid, order_secret=osec)['status'], 'pending_payment')

                # Real signed Alipay notify settles ONCE and duplicate notify is idempotent!
                from urllib.parse import urlencode
                notify_params = {
                    'app_id': '2021000123456789',
                    'seller_id': '2088102146225135',
                    'out_trade_no': oid,
                    'trade_no': '2026121622001499990001',
                    'trade_status': 'TRADE_SUCCESS',
                    'total_amount': '14.90',
                    'sign_type': 'RSA2',
                }
                notify_params['sign'] = alipay.rsa2_sign(
                    alipay.build_sign_content(notify_params, exclude_sign_type=True), priv,
                )
                form_bytes = urlencode(notify_params).encode('utf-8')
                for _ in range(2):
                    st_n, _, raw_n = _http_raw(
                        port, 'POST', '/pay/alipay/notify',
                        headers={'X-PA-Client-IP': '198.51.100.9', 'Content-Type': 'application/x-www-form-urlencoded'},
                        body=form_bytes,
                    )
                    self.assertEqual((st_n, raw_n), (200, b'success'))
                self.assertEqual(pstore.get_order_for_client(oid, order_secret=osec)['status'], 'paid_pending_provision')
            finally:
                srv.shutdown()
                srv.server_close()


if __name__ == '__main__':
    unittest.main()
