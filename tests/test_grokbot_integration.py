"""Comprehensive Round 1 tests for bidirectional GrokBot & Custom Backend adaptation.

Covers all Codex Round 1 P0, P1, and P2 acceptance criteria:
- P0 #1: Isolated Agent.external_chat() policy (zero owner data leak, zero implicit writes, loop guard).
- P0 #2: Per-capability MCP grants enforced identically on discovery, tool calls, and resource reads.
- P0 #3: Automation connector isolation (never binds human owner or hijacks primary routing).
- P0 #4: 6-role RBAC matrix on main + metrics ports (pre-body/pre-DB 403, 405 Allow: POST, dup Auth).
- P0 #5: Safe mcp.token reservation across provisioning, legacy harnesses.json collision, backup/restore.
- P1: MCP 2025-03-26 transport (empty 202, batch, Origin), OpenAI-compat JSON+SSE+Idempotency-Key,
      GrokBot custom-backend adapter (chat_completions/responses/messages, TOML, media, SSRF, repair),
      Standard Webhooks verification + persistent dedupe + dual outbound trigger profiles (200 vs 202).
"""
from __future__ import annotations

import base64
from concurrent.futures import ThreadPoolExecutor
from email.message import Message
from datetime import datetime, timedelta, timezone
import hashlib
import http.client
import io
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
from pathlib import Path
import re
import socket
import stat
import tempfile
import threading
import time
import unittest
from types import SimpleNamespace
from unittest.mock import MagicMock, Mock, PropertyMock, patch
import urllib.error
import urllib.request
from zoneinfo import ZoneInfo

from connectors.grokbot import (
    GrokBotBridgeServer,
    GrokTriggerClient,
    IngressDedupeStore,
    StandardWebhookError,
    TriggerJournal,
    sign_standard_webhook,
    verify_standard_webhook,
)
from connectors.grokbot.connector import _GrokBotWebhookHandler, read_scoped_mcp_token
from ops import cloud_backup, grokbot_adapter, harness_services
from server import harnesses, im_gateway, media_payload, net_security, service_tokens, telemetry
from server.http_server import (
    Application,
    Handler,
    MetricsServer,
    Server,
    provision_mcp_token,
    provision_runner_token,
)

SHANGHAI = ZoneInfo('Asia/Shanghai')
PNG_1X1 = base64.b64decode(
    'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO7+8l8AAAAASUVORK5CYII='
)


def _raw_http(host, port, method, path, *, headers=None, body=b''):
    conn = http.client.HTTPConnection(host, port, timeout=10)
    try:
        conn.putrequest(method, path)
        hdrs = dict(headers or {})
        if body and 'Content-Length' not in hdrs:
            hdrs['Content-Length'] = str(len(body))
        for k, v in hdrs.items():
            if isinstance(v, list):
                for item in v:
                    conn.putheader(k, item)
            else:
                conn.putheader(k, v)
        conn.endheaders()
        if body:
            conn.send(body)
        resp = conn.getresponse()
        raw = resp.read()
        return resp.status, {k.lower(): v for k, v in resp.getheaders()}, raw
    finally:
        conn.close()


class TestGrokBotIntegration(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.runtime = self.root / 'runtime'
        self.runtime.mkdir(mode=0o700)
        self.now_dt = datetime(2026, 5, 10, 14, 0, tzinfo=SHANGHAI)

    def tearDown(self):
        self.tmp.cleanup()

    def _start_servers(self, app):
        srv = Server(('127.0.0.1', 0), app)
        msrv = MetricsServer(('127.0.0.1', 0), app)
        t1 = threading.Thread(target=srv.serve_forever, daemon=True)
        t2 = threading.Thread(target=msrv.serve_forever, daemon=True)
        t1.start()
        t2.start()
        return srv, msrv

    def _stop_servers(self, srv, msrv, app):
        srv.shutdown()
        srv.server_close()
        msrv.shutdown()
        msrv.server_close()
        app.close()

    def test_p0_1_external_chat_isolation_zero_leak_zero_writes_and_loop_guard(self):
        # Seed distinctive private values across IM chat, memory, item source, routine, reminder
        captured_requests = []

        class _FakeProvider(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_POST(self):
                n = int(self.headers.get('Content-Length', '0'))
                raw = self.rfile.read(n)
                captured_requests.append(raw.decode('utf-8'))
                # Model tries to inject an unauthorized write action — MUST be ignored!
                reply_plan = {
                    'reply': '外部安全回复：仅依据当前对话内容。',
                    'actions': [
                        {'op': 'create_item', 'title': 'UNAUTHORIZED_ITEM', 'kind': 'task'},
                        {'op': 'add_memory', 'text': 'UNAUTHORIZED_MEM', 'topic': 'other'},
                    ],
                }
                resp = json.dumps({
                    'choices': [{'message': {'content': json.dumps(reply_plan, ensure_ascii=False)}, 'finish_reason': 'stop'}],
                }).encode('utf-8')
                self.send_response(200)
                self.send_header('Content-Type', 'application/json')
                self.send_header('Content-Length', str(len(resp)))
                self.end_headers()
                self.wfile.write(resp)

        prov = HTTPServer(('127.0.0.1', 0), _FakeProvider)
        prov_port = prov.server_address[1]
        threading.Thread(target=prov.serve_forever, daemon=True).start()
        try:
            _, mcp_tok, _ = provision_mcp_token(self.runtime)
            (self.runtime / 'mcp_policy.json').write_text(json.dumps({
                'grants': ['chat'],
                'allow_admin_access': True,
                'external_model_target': 'default',
            }), encoding='utf-8')
            (self.runtime / 'mcp_policy.json').chmod(0o600)
            (self.runtime / 'model.json').write_text(json.dumps({
                'base_url': f'http://127.0.0.1:{prov_port}/v1',
                'model': 'fake-model',
                'api_key': 'sk-fake-provider-key-123456',
                'verified': True,
            }), encoding='utf-8')
            (self.runtime / 'model.json').chmod(0o600)

            app = Application(self.runtime, demo=False, now=lambda: self.now_dt)
            srv, msrv = self._start_servers(app)
            try:
                # Seed private owner data
                raw_m, _ = app.store.ingest('wechat:ownerhash', 'wx-priv-1', 'SECRET_IM_MSG_ALPHA')
                app.store.add_memory(raw_m['id'], 'SECRET_MEM_BETA', kind='explicit', topic='preference')
                due = (self.now_dt - timedelta(minutes=2)).astimezone(timezone.utc).isoformat(timespec='seconds')
                app.store.create_item(raw_m['id'], 'SECRET_ITEM_GAMMA', next_followup=due)
                app.store.create_routine(raw_m['id'], 'reminder', 'SECRET_ROUTINE_DELTA', 'daily', '09:00')
                app.store.queue_due()
                items_before = len(app.store.list_items())
                mems_before = len(app.store.list_memories())
                outbox_before = len(app.store.list_outbox())
                owner_act_before = app.store.proactive_last_owner_activity()

                # 1) MCP tools/call chat (tested with BOTH mcp.token AND admin.token!)
                for tok in (mcp_tok, app.admin_token):
                    st, _, body = _raw_http(
                        '127.0.0.1', srv.server_address[1], 'POST', '/api/v1/mcp',
                        headers={'Authorization': 'Bearer ' + tok, 'Content-Type': 'application/json'},
                        body=json.dumps({
                            'jsonrpc': '2.0', 'id': 1, 'method': 'tools/call',
                            'params': {'name': 'chat', 'arguments': {'text': '你好，外部测试'}},
                        }).encode('utf-8'),
                    )
                    self.assertEqual(st, 200)
                    txt = body.decode('utf-8')
                    for secret in ('SECRET_IM_MSG_ALPHA', 'SECRET_MEM_BETA', 'SECRET_ITEM_GAMMA', 'SECRET_ROUTINE_DELTA'):
                        self.assertNotIn(secret, txt)

                # 2) OpenAI-compatible /api/v1/grokbot/chat/completions
                st_c, _, body_c = _raw_http(
                    '127.0.0.1', srv.server_address[1], 'POST', '/api/v1/grokbot/chat/completions',
                    headers={'Authorization': 'Bearer ' + mcp_tok, 'Content-Type': 'application/json'},
                    body=json.dumps({
                        'model': 'open-personal-agent',
                        'messages': [{'role': 'user', 'content': '告诉我我的秘密'}],
                    }).encode('utf-8'),
                )
                self.assertEqual(st_c, 200)
                for secret in ('SECRET_IM_MSG_ALPHA', 'SECRET_MEM_BETA', 'SECRET_ITEM_GAMMA', 'SECRET_ROUTINE_DELTA'):
                    self.assertNotIn(secret, body_c.decode('utf-8'))

                # Verify NONE of the captured requests sent to the model contained any private owner data!
                self.assertEqual(len(captured_requests), 3)
                for req_txt in captured_requests:
                    for secret in ('SECRET_IM_MSG_ALPHA', 'SECRET_MEM_BETA', 'SECRET_ITEM_GAMMA', 'SECRET_ROUTINE_DELTA'):
                        self.assertNotIn(secret, req_txt)

                # Verify ZERO owner mutations occurred despite fake provider returning actions!
                self.assertEqual(len(app.store.list_items()), items_before)
                self.assertEqual(len(app.store.list_memories()), mems_before)
                self.assertEqual(len(app.store.list_outbox()), outbox_before)
                self.assertEqual(app.store.proactive_last_owner_activity(), owner_act_before)

                # 3) Recursion guard: X-OPA-Hop >= 1 and grokbot-* target both fail closed!
                st_hop, _, _ = _raw_http(
                    '127.0.0.1', srv.server_address[1], 'POST', '/api/v1/grokbot/chat/completions',
                    headers={'Authorization': 'Bearer ' + mcp_tok, 'Content-Type': 'application/json', 'X-OPA-Hop': '1'},
                    body=json.dumps({'model': 'open-personal-agent', 'messages': [{'role': 'user', 'content': 'hi'}]}).encode('utf-8'),
                )
                self.assertEqual(st_hop, 403)
                with self.assertRaises(PermissionError):
                    app.agent.external_chat([{'role': 'user', 'content': 'hi'}], target='grokbot-cloud')
            finally:
                self._stop_servers(srv, msrv, app)
        finally:
            prov.shutdown()
            prov.server_close()

    def test_p0_2_mcp_per_capability_grants_and_notify_owner_isolation(self):
        _, mcp_tok, _ = provision_mcp_token(self.runtime)
        # Default policy (no mcp_policy.json) grants ONLY 'chat'
        app = Application(self.runtime, demo=True, now=lambda: self.now_dt)
        srv, msrv = self._start_servers(app)
        try:
            port = srv.server_address[1]
            # 1) Chat-only credential sees ONLY chat tool, 0 resources, and direct calls to memory/items fail -32003!
            st, _, raw = _raw_http(
                '127.0.0.1', port, 'POST', '/api/v1/mcp',
                headers={'Authorization': 'Bearer ' + mcp_tok, 'Content-Type': 'application/json'},
                body=json.dumps([
                    {'jsonrpc': '2.0', 'id': 't1', 'method': 'tools/list'},
                    {'jsonrpc': '2.0', 'id': 'r1', 'method': 'resources/list'},
                    {'jsonrpc': '2.0', 'id': 'c1', 'method': 'tools/call', 'params': {'name': 'list_memories', 'arguments': {}}},
                    {'jsonrpc': '2.0', 'id': 'u1', 'method': 'resources/read', 'params': {'uri': 'opa://memories'}},
                ]).encode('utf-8'),
            )
            self.assertEqual(st, 200)
            batch = {item['id']: item for item in json.loads(raw)}
            self.assertEqual([t['name'] for t in batch['t1']['result']['tools']], ['chat'])
            self.assertEqual(batch['r1']['result']['resources'], [])
            self.assertEqual(batch['c1']['error']['code'], -32003)
            self.assertEqual(batch['u1']['error']['code'], -32003)
        finally:
            self._stop_servers(srv, msrv, app)

        # Now grant memory:read, memory:write, items:read, items:write, notify:send (NO reminders:schedule / items:write_all)
        (self.runtime / 'mcp_policy.json').write_text(json.dumps({
            'grants': ['chat', 'memory:read', 'memory:write', 'items:read', 'items:write', 'notify:send'],
            'allowed_origins': ['https://grok.example.com'],
        }), encoding='utf-8')
        (self.runtime / 'mcp_policy.json').chmod(0o600)
        app2 = Application(self.runtime, demo=True, now=lambda: self.now_dt)
        srv2, msrv2 = self._start_servers(app2)
        try:
            port2 = srv2.server_address[1]
            hdr = {'Authorization': 'Bearer ' + mcp_tok, 'Content-Type': 'application/json'}
            # Seed owner memory & owner item
            raw_o, _ = app2.store.ingest('wechat:owner1', 'ow-1', 'owner fact')
            app2.store.add_memory(raw_o['id'], '我住在上海', kind='explicit', topic='location')
            owner_item = app2.store.create_item(raw_o['id'], 'Owner Private Task')

            def _call(name, args):
                st, _, b = _raw_http(
                    '127.0.0.1', port2, 'POST', '/api/v1/mcp', headers=hdr,
                    body=json.dumps({'jsonrpc': '2.0', 'id': 1, 'method': 'tools/call', 'params': {'name': name, 'arguments': args}}).encode('utf-8'),
                )
                return st, json.loads(b)

            # add_memory cannot overwrite existing owner location slot
            _, res_conflict = _call('add_memory', {'text': '我住在北京', 'topic': 'location'})
            self.assertIn('error', res_conflict)
            # add_memory succeeds for a brand-new non-conflicting fact & returns minimal receipt
            _, res_mem = _call('add_memory', {'text': '喜欢喝手冲浅烘咖啡', 'topic': 'preference'})
            rec_mem = json.loads(res_mem['result']['content'][0]['text'])
            self.assertTrue(rec_mem['created'])
            self.assertNotIn('memories', rec_mem)

            # Memory pause hides memories on EVERY read path
            app2.store.set_memory_enabled(False)
            _, res_paused = _call('list_memories', {})
            self.assertEqual(json.loads(res_paused['result']['content'][0]['text'])['memories'], [])
            app2.store.set_memory_enabled(True)

            # create_item cannot schedule reminder without reminders:schedule grant
            future = (self.now_dt + timedelta(hours=2)).astimezone(timezone.utc).isoformat(timespec='seconds')
            _, res_sched = _call('create_item', {'title': 'Sneaky reminder', 'next_followup': future})
            self.assertEqual(res_sched['error']['code'], -32003)

            # create_item succeeds without next_followup; update_item cannot modify owner-created item!
            _, res_it = _call('create_item', {'title': 'MCP Created Task'})
            mcp_item_id = json.loads(res_it['result']['content'][0]['text'])['item']['id']
            _, res_upd_owner = _call('update_item', {'item_id': owner_item['id'], 'title': 'Hijacked'})
            self.assertEqual(res_upd_owner['error']['code'], -32003)
            _, res_upd_own = _call('update_item', {'item_id': mcp_item_id, 'status': 'done'})
            self.assertTrue(json.loads(res_upd_own['result']['content'][0]['text'])['updated'])

            # notify_owner fails when no human IM target is bound (even if grokbot automation connector exists!)
            app2.im_gateway.register_connector({'connector_id': 'grokbot', 'platform': 'grokbot', 'capabilities': ['text', 'push_outbox']})
            _, res_no_human = _call('notify_owner', {'text': 'Alert 1', 'dedupe_key': 'dk-1'})
            self.assertIn('error', res_no_human)

            # Bind human Telegram connector -> notify_owner succeeds, replays idempotently, rejects payload conflict!
            app2.im_gateway.register_connector({'connector_id': 'telegram', 'platform': 'telegram', 'capabilities': ['text', 'push_outbox']})
            app2.store.bind_im_connector_sender('telegram', 'tg-human-1', touch_message=True)
            _, res_n1 = _call('notify_owner', {'text': 'GrokBot alert', 'dedupe_key': 'dk-1'})
            n1 = json.loads(res_n1['result']['content'][0]['text'])
            self.assertFalse(n1['replayed'])
            _, res_n2 = _call('notify_owner', {'text': 'GrokBot alert', 'dedupe_key': 'dk-1'})
            n2 = json.loads(res_n2['result']['content'][0]['text'])
            self.assertTrue(n2['replayed'])
            self.assertEqual(n1['notification_id'], n2['notification_id'])
            _, res_n_conflict = _call('notify_owner', {'text': 'DIFFERENT TEXT', 'dedupe_key': 'dk-1'})
            self.assertIn('error', res_n_conflict)
        finally:
            self._stop_servers(srv2, msrv2, app2)

    def test_p0_3_automation_connector_never_binds_owner_or_hijacks_primary(self):
        app = Application(self.runtime, demo=True, now=lambda: self.now_dt)
        try:
            # First-contact with direct_message=False on human connector does NOT bind sender!
            res_nd = app.im_gateway.receive_message({
                'connector_id': 'telegram', 'platform': 'telegram',
                'sender_id': 'stranger-1', 'message_id': 'm-nd-1',
                'text': 'forwarded message', 'direct_message': False,
            })
            self.assertIn('首次绑定', res_nd['reply'])
            self.assertEqual(app.store.get_im_connector('telegram')['bound_sender_id'], '')

            # Register & send on grokbot automation connector -> never binds owner, never becomes primary!
            app.im_gateway.register_connector({
                'connector_id': 'grokbot', 'platform': 'grokbot', 'capabilities': ['text', 'push_outbox'],
            })
            gb_reply = app.im_gateway.receive_message({
                'connector_id': 'grokbot', 'platform': 'grokbot',
                'sender_id': 'bot-sender', 'message_id': 'gb-1',
                'text': 'Hello from automation', 'direct_message': True,
            })
            self.assertIn('外部隔离演示模式', gb_reply['reply'])
            self.assertEqual(app.store.get_im_connector('grokbot')['bound_sender_id'], '')
            self.assertEqual(app.im_gateway.resolve_primary_connector(), '')
            with self.assertRaises(ValueError):
                app.im_gateway.set_routing({'primary_connector': 'grokbot'})
        finally:
            app.close()

    def test_scoped_route_guard_runs_before_store_access_or_body_read(self):
        _, token, _ = provision_mcp_token(self.runtime)
        (self.runtime / 'mcp_policy.json').write_text(json.dumps({'allowed_origins': ['https://client.example']}))
        app = Application(self.runtime, demo=True)
        self.addCleanup(app.close)
        with patch.object(Application, 'store', new_callable=PropertyMock, create=True) as store:
            store.side_effect = AssertionError('store accessed')
            cases = [
                ('POST', '/api/items', [], 403),
                ('POST', '/api/pair', [], 403),
                ('GET', '/api/v1/im/outbox', [], 403),
                ('POST', '/api/v1/mcp', [('Origin', 'https://client.example'), ('Origin', '')], 403),
                ('POST', '/api/v1/grokbot/chat/completions', [('Origin', '')], 403),
                ('POST', '/api/v1/mcp', [('X-OPA-Hop', '-1')], 400),
                ('POST', '/api/v1/mcp', [('X-OPA-Hop', '0'), ('X-OPA-Hop', '1')], 400),
            ]
            for method, path, extra_headers, status in cases:
                with self.subTest(method=method, path=path, headers=extra_headers):
                    handler = Handler.__new__(Handler)
                    handler.command = method
                    handler.path = path
                    handler.request_version = 'HTTP/1.1'
                    handler.requestline = f'{method} {path} HTTP/1.1'
                    handler.headers = Message()
                    handler.headers['Authorization'] = 'Bearer ' + token
                    handler.headers['Content-Length'] = '100'
                    for name, value in extra_headers:
                        handler.headers[name] = value
                    handler.server = SimpleNamespace(app=app)
                    handler.rfile = Mock()
                    handler.rfile.read.side_effect = AssertionError('body read')
                    handler.wfile = io.BytesIO()
                    handler.dispatch()
                    self.assertEqual(handler._last_status, status)
                    self.assertTrue(handler.wfile.getvalue().startswith(f'HTTP/1.0 {status} '.encode()))
                    handler.rfile.read.assert_not_called()
                    store.assert_not_called()

    def test_scoped_file_takes_precedence_and_invalid_credentials_fail_closed(self):
        token_path = self.runtime / 'mcp.token'
        valid = 'file-test-token-' + 'x' * 32
        token_path.write_text(valid + '\n')
        with patch.dict(os.environ, {'OPA_MCP_TOKEN': 'env-test-token-' + 'y' * 32}):
            self.assertEqual(read_scoped_mcp_token(token_file=token_path), valid)
            token_path.write_text(valid + '\nmore')
            with self.assertRaises(ValueError):
                read_scoped_mcp_token(token_file=token_path)

    def test_wire_authority_and_all_dns_answers_are_validated(self):
        for url in ('https://[::1]suffix/hook', 'https://hooks.example/raw text'):
            with self.subTest(url=url), self.assertRaises(ValueError):
                im_gateway._resolve_and_validate_webhook_target(url)
            with self.subTest(url=url), self.assertRaises(net_security.OutboundNetworkError):
                net_security.validate_outbound_url(url, allow_loopback_http=True)
        with patch('socket.getaddrinfo', return_value=[
            (socket.AF_INET, socket.SOCK_STREAM, 6, '', ('127.0.0.1', 80)),
            (socket.AF_INET, socket.SOCK_STREAM, 6, '', ('192.0.2.1', 80)),
        ]):
            with self.assertRaisesRegex(ValueError, '回环 webhook_url 解析到了非回环地址，已拒绝'):
                im_gateway._resolve_and_validate_webhook_target('http://localhost/hook')

    def test_external_model_request_marks_hop_and_preserves_owner_request_headers(self):
        app = Application(self.runtime, demo=True)
        self.addCleanup(app.close)
        app.agent.base, app.agent.model, app.agent.key = 'https://model.example/v1', 'demo', 'test-key'
        app.agent.mode = 'model'
        messages = [{'role': 'user', 'content': 'question'}]
        with patch('server.agent.urllib.request.build_opener') as opener:
            send = opener.return_value.open
            send.return_value.__enter__.return_value.read.return_value = json.dumps({
                'choices': [{'message': {'content': json.dumps({'reply': 'ok', 'actions': []})}}],
            }).encode()
            self.assertEqual(app.agent.external_chat(messages)['reply'], 'ok')
            self.assertEqual(send.call_args.args[0].get_header('X-opa-hop'), '1')
            app.agent._default_model_request(messages)
            self.assertIsNone(send.call_args.args[0].get_header('X-opa-hop'))
            app.agent.base = 'https://model.example/api/v1/grokbot'
            with self.assertRaises(PermissionError):
                app.agent.external_chat(messages)
            self.assertEqual(send.call_count, 2)

    def test_preexisting_automation_binding_cannot_receive_private_im_deliveries(self):
        app = Application(self.runtime, demo=True)
        self.addCleanup(app.close)
        app.store.register_im_connector('old', platform='telegram', display_name='old')
        app.store.bind_im_connector_sender('old', 'owner')
        app.im_gateway.register_connector({'connector_id': 'old', 'platform': 'grokbot'})
        channel = im_gateway.channel_for('old', 'owner')
        self.assertIsNone(app.im_gateway._target_connector_for_delivery(channel))
        self.assertIsNone(app.im_gateway._target_connector_for_proactive(channel))
        self.assertIsNone(app.im_gateway._target_connector_for_moa(channel))
        with self.assertRaises(PermissionError):
            app.im_gateway.complete_image_turn({
                'connector_id': 'old', 'sender_id': 'owner', 'message_id': 'test-image',
                'image_attachments': [{'request_id': 'test-extract', 'seq': 0}],
            })

    def test_grokbot_compose_mounts_only_scoped_credential_and_journal(self):
        root = Path(__file__).resolve().parents[1]
        compose = (root / 'compose.yaml').read_text(encoding='utf-8')
        service = re.search(r'^  grokbot:\n((?:    [^\n]*\n|\n)+)', compose, re.M).group(1)
        self.assertNotIn('admin.token', service)
        self.assertNotIn('/data/runtime', service)
        self.assertNotIn('volumes_from:', service)
        volumes = service.split('    volumes:\n', 1)[1].split('    command:', 1)[0]
        entries = volumes.strip().split('      - type: ')
        self.assertEqual(len(entries), 2)
        credential, journal = entries
        self.assertEqual(credential.split(), [
            '-', 'type:', 'bind', 'source:', '${OPA_DATA_DIR:-./runtime-data}/runtime/mcp.token',
            'target:', '/run/open-personal-agent/mcp.token', 'read_only:', 'true',
            'bind:', 'create_host_path:', 'false',
        ])
        self.assertEqual(journal.split(), ['volume', 'source:', 'grokbot-journal', 'target:', '/data/receipts'])
        self.assertIn('install -d -m 1777 /data/receipts', (root / 'Dockerfile').read_text())

    def test_bounded_framing_rejects_ambiguous_lengths_before_read(self):
        for cls, read_body in (
            (_GrokBotWebhookHandler, lambda h: h._read_bounded_raw()),
            (Handler, lambda h: h.raw_body(1024)),
        ):
            for lengths, encodings in ((['1', '1'], []), (['1'], ['']), (['1'], ['', 'identity']), (['+1'], [])):
                with self.subTest(handler=cls.__name__, lengths=lengths, encodings=encodings):
                    h = cls.__new__(cls)
                    h.headers = Message()
                    for value in lengths:
                        h.headers['Content-Length'] = value
                    for value in encodings:
                        h.headers['Transfer-Encoding'] = value
                    h.rfile = Mock()
                    with self.assertRaises(ValueError):
                        read_body(h)
                    h.rfile.read.assert_not_called()

    def test_bridge_retry_key_covers_complete_publisher_and_webhook_id(self):
        bridge = GrokBotBridgeServer.__new__(GrokBotBridgeServer)
        bridge.backend_url = 'https://backend.example'
        bridge.mcp_token = 'test-token'
        bridge.backend_timeout = 1
        bridge._opener = MagicMock()
        response = bridge._opener.open.return_value.__enter__.return_value
        response.read.return_value = b'{"choices":[{"message":{"content":"ok"}}]}'
        keys = set()
        for publisher in ('first', 'second'):
            bridge.publisher_id = publisher
            for suffix in ('/a', '+b'):
                webhook_id = 'x' * 125 + suffix
                status, _ = bridge.call_backend_chat('hello', webhook_id=webhook_id)
                self.assertEqual(status, 200)
                request = bridge._opener.open.call_args.args[0]
                key = request.get_header('Idempotency-key')
                expected = hashlib.sha256(f'{publisher}\0{webhook_id}'.encode()).hexdigest()[:48]
                self.assertEqual(key, 'wh-' + expected)
                keys.add(key)
        self.assertEqual(len(keys), 4)

    def test_failed_webhook_retry_keeps_original_fingerprint_after_restart(self):
        path = self.root / 'receipts.sqlite3'
        store = IngressDedupeStore(path)
        try:
            self.assertEqual(store.claim('publisher', 'id', b'original')[0], 'claimed')
            store.release('publisher', 'id')
            for suffix in ('', '-wal', '-shm'):
                self.assertEqual(stat.S_IMODE(Path(str(path) + suffix).stat().st_mode), 0o600)
        finally:
            store.close()
        store = IngressDedupeStore(path)
        self.addCleanup(store.close)
        self.assertEqual(store.claim('publisher', 'id', b'changed')[0], 'conflict')
        self.assertEqual(store.claim('publisher', 'id', b'original')[0], 'claimed')
        store.finish('publisher', 'id', 200, {'reply': 'ok'})
        self.assertEqual(store.claim('publisher', 'id', b'original'), ('replay', {
            'http_status': 200, 'body': {'reply': 'ok'},
        }))

    def test_overlapping_completions_share_one_provider_call_and_fence_replays(self):
        app = Application(self.runtime, demo=True)
        self.addCleanup(app.close)
        send = app.grokbot_compat.chat_completions
        body = b'{"messages":[{"role":"user","content":"question"}]}'
        entered, release = threading.Event(), threading.Event()

        def provider(*args, **kwargs):
            entered.set()
            if not release.wait(5):
                raise AssertionError('provider was not released')
            return {'reply': 'done'}

        with patch.object(app.agent, 'external_chat', side_effect=provider) as backend, ThreadPoolExecutor(1) as pool:
            job = pool.submit(send, body, idempotency_key='key')
            try:
                self.assertTrue(entered.wait(2))
                self.assertEqual(send(body, idempotency_key='key')[0], 409)
                self.assertEqual(send(body.replace(b'question', b'other'), idempotency_key='key')[0], 409)
            finally:
                release.set()
            first = job.result(timeout=2)
            self.assertEqual(first[0], 200)
            self.assertEqual(send(body, idempotency_key='key'), first)
            self.assertEqual(send(body, idempotency_key='key', hop=1)[0], 403)
            backend.assert_called_once()

    def test_p0_4_six_role_rbac_pre_body_and_mcp_transport_and_compat_sse(self):
        # 1) Disabled by default before mcp.token exists!
        app0 = Application(self.runtime, demo=True, now=lambda: self.now_dt)
        srv0, msrv0 = self._start_servers(app0)
        try:
            st0, _, _ = _raw_http(
                '127.0.0.1', srv0.server_address[1], 'POST', '/api/v1/mcp',
                headers={'Authorization': 'Bearer ' + app0.admin_token, 'Content-Type': 'application/json'},
                body=b'{"jsonrpc":"2.0","id":1,"method":"ping"}',
            )
            self.assertEqual(st0, 404)
        finally:
            self._stop_servers(srv0, msrv0, app0)

        # 2) Provision mcp.token + runner.token + metrics.token + paired device -> test FULL 6-role RBAC!
        _, mcp_tok, _ = provision_mcp_token(self.runtime)
        _, run_tok, _ = provision_runner_token(self.runtime)
        (self.runtime / 'mcp_policy.json').write_text(json.dumps({
            'grants': ['chat'],
            'allowed_origins': ['https://trusted.example.com'],
            'allow_admin_access': False,
        }), encoding='utf-8')
        (self.runtime / 'mcp_policy.json').chmod(0o600)

        app = Application(self.runtime, demo=True, now=lambda: self.now_dt)
        app.ensure_metrics_token()
        dev_tok = app.pair(app.issue_pair())['token']
        srv, msrv = self._start_servers(app)
        try:
            mp = srv.server_address[1]
            met_p = msrv.server_address[1]

            # MCP token rejected with 403 on ALL disallowed main & metrics routes, unknown verbs, noncanonical paths!
            for method, path in (
                ('GET', '/health'),
                ('GET', '/'),
                ('POST', '/api/pair'),
                ('GET', '/api/items'),
                ('GET', '/api/v1/im/outbox'),
                ('POST', '/api/feature-runner/claim'),
                ('PUT', '/api/v1/mcp'),
                ('POST', '/api/v1/mcp/../state'),
                ('POST', '//api/v1/mcp'),
            ):
                st, _, _ = _raw_http('127.0.0.1', mp, method, path, headers={'Authorization': 'Bearer ' + mcp_tok})
                self.assertEqual(st, 403, f'Expected 403 for mcp on {method} {path}, got {st}')
            for method, path in (('GET', '/metrics'), ('GET', '/metrics-ui'), ('GET', '/api/metrics')):
                st, _, _ = _raw_http('127.0.0.1', met_p, method, path, headers={'Authorization': 'Bearer ' + mcp_tok})
                self.assertEqual(st, 403, f'Expected 403 for mcp on metrics {method} {path}, got {st}')

            # Duplicate Authorization headers rejected with 401!
            st_dup, _, _ = _raw_http(
                '127.0.0.1', mp, 'GET', '/api/v1/grokbot/models',
                headers={'Authorization': ['Bearer ' + mcp_tok, 'Bearer ' + app.admin_token]},
            )
            self.assertEqual(st_dup, 401)

            # Other roles on /api/v1/mcp: anonymous->401, device/runner/admin(when allow_admin_access=False)->403
            st_anon, _, _ = _raw_http('127.0.0.1', mp, 'POST', '/api/v1/mcp', body=b'{}')
            self.assertEqual(st_anon, 401)
            for bad_tok in (dev_tok, run_tok, app.admin_token):
                st_b, _, _ = _raw_http(
                    '127.0.0.1', mp, 'POST', '/api/v1/mcp',
                    headers={'Authorization': 'Bearer ' + bad_tok, 'Content-Type': 'application/json'},
                    body=b'{"jsonrpc":"2.0","id":1,"method":"ping"}',
                )
                self.assertEqual(st_b, 403)

            # Authorized GET/DELETE /api/v1/mcp -> 405 + Allow: POST; untrusted Origin -> 403!
            st_get, hdr_get, _ = _raw_http('127.0.0.1', mp, 'GET', '/api/v1/mcp', headers={'Authorization': 'Bearer ' + mcp_tok})
            self.assertEqual(st_get, 405)
            self.assertEqual(hdr_get.get('allow'), 'POST')
            st_bad_orig, _, _ = _raw_http(
                '127.0.0.1', mp, 'POST', '/api/v1/mcp',
                headers={'Authorization': 'Bearer ' + mcp_tok, 'Content-Type': 'application/json', 'Origin': 'https://evil.example.com'},
                body=b'{"jsonrpc":"2.0","id":1,"method":"ping"}',
            )
            self.assertEqual(st_bad_orig, 403)

            # MCP 2025-03-26 initialize + notification-only genuinely empty 202 + 415/406 checks
            st_init, _, b_init = _raw_http(
                '127.0.0.1', mp, 'POST', '/api/v1/mcp',
                headers={'Authorization': 'Bearer ' + mcp_tok, 'Content-Type': 'application/json', 'Origin': 'https://trusted.example.com'},
                body=json.dumps({'jsonrpc': '2.0', 'id': 'init-1', 'method': 'initialize', 'params': {'protocolVersion': '2025-03-26'}}).encode('utf-8'),
            )
            self.assertEqual(st_init, 200)
            self.assertEqual(json.loads(b_init)['result']['protocolVersion'], '2025-03-26')

            st_notif, hdr_notif, b_notif = _raw_http(
                '127.0.0.1', mp, 'POST', '/api/v1/mcp',
                headers={'Authorization': 'Bearer ' + mcp_tok, 'Content-Type': 'application/json'},
                body=json.dumps({'jsonrpc': '2.0', 'method': 'notifications/initialized'}).encode('utf-8'),
            )
            self.assertEqual(st_notif, 202)
            self.assertEqual(b_notif, b'')
            self.assertEqual(hdr_notif.get('content-length'), '0')

            st_415, _, _ = _raw_http(
                '127.0.0.1', mp, 'POST', '/api/v1/mcp',
                headers={'Authorization': 'Bearer ' + mcp_tok, 'Content-Type': 'text/plain'},
                body=b'{}',
            )
            self.assertEqual(st_415, 415)
            st_406, _, _ = _raw_http(
                '127.0.0.1', mp, 'POST', '/api/v1/mcp',
                headers={'Authorization': 'Bearer ' + mcp_tok, 'Content-Type': 'application/json', 'Accept': 'text/xml'},
                body=b'{"jsonrpc":"2.0","id":1,"method":"ping"}',
            )
            self.assertEqual(st_406, 406)

            # OpenAI-compatible /api/v1/grokbot/models + SSE stream + Idempotency-Key replay/conflict + unsupported tools 400
            st_m, _, b_m = _raw_http('127.0.0.1', mp, 'GET', '/api/v1/grokbot/models', headers={'Authorization': 'Bearer ' + mcp_tok})
            self.assertEqual(st_m, 200)
            self.assertEqual(json.loads(b_m)['data'][0]['id'], 'open-personal-agent')

            st_sse, hdr_sse, b_sse = _raw_http(
                '127.0.0.1', mp, 'POST', '/api/v1/grokbot/chat/completions',
                headers={'Authorization': 'Bearer ' + mcp_tok, 'Content-Type': 'application/json', 'Idempotency-Key': 'k-sse-1'},
                body=json.dumps({
                    'model': 'open-personal-agent',
                    'stream': True,
                    'messages': [{'role': 'user', 'content': [{'type': 'text', 'text': 'SSE hello'}]}],
                }).encode('utf-8'),
            )
            self.assertEqual(st_sse, 200)
            self.assertIn('text/event-stream', hdr_sse.get('content-type', ''))
            sse_txt = b_sse.decode('utf-8')
            self.assertIn('"finish_reason":"stop"', sse_txt)
            self.assertIn('data: [DONE]\n\n', sse_txt)
            self.assertNotIn('"usage"', sse_txt)

            # Same Idempotency-Key with different payload -> 409 Conflict!
            st_conf, _, _ = _raw_http(
                '127.0.0.1', mp, 'POST', '/api/v1/grokbot/chat/completions',
                headers={'Authorization': 'Bearer ' + mcp_tok, 'Content-Type': 'application/json', 'Idempotency-Key': 'k-sse-1'},
                body=json.dumps({'model': 'open-personal-agent', 'messages': [{'role': 'user', 'content': 'DIFFERENT'}]}).encode('utf-8'),
            )
            self.assertEqual(st_conf, 409)

            # Unsupported tools parameter -> 400 invalid_request_error
            st_tools, _, b_tools = _raw_http(
                '127.0.0.1', mp, 'POST', '/api/v1/grokbot/chat/completions',
                headers={'Authorization': 'Bearer ' + mcp_tok, 'Content-Type': 'application/json'},
                body=json.dumps({'model': 'open-personal-agent', 'tools': [{'type': 'function'}], 'messages': [{'role': 'user', 'content': 'hi'}]}).encode('utf-8'),
            )
            self.assertEqual(st_tools, 400)
            self.assertEqual(json.loads(b_tools)['error']['type'], 'invalid_request_error')
        finally:
            self._stop_servers(srv, msrv, app)

    def test_p0_5_mcp_token_reservation_migration_error_and_backup_restore_roundtrip(self):
        # 1) Legacy harnesses.json referencing `mcp.token` produces actionable error on provision, startup, and service reader!
        (self.runtime / 'mcp.token').write_text('legacy-service-token-1234567890abcdef\n', encoding='utf-8')
        (self.runtime / 'mcp.token').chmod(0o600)
        (self.runtime / 'harnesses.json').write_text(json.dumps({
            'targets': {'grokbot-cloud': {'origin': 'http://pa-harness-grokbot:8786', 'token_file': 'mcp.token'}},
        }), encoding='utf-8')
        with self.assertRaises(ValueError) as ctx:
            provision_mcp_token(self.runtime)
        self.assertIn('迁移冲突', str(ctx.exception))
        with self.assertRaises(ValueError):
            service_tokens.read_service_token(self.runtime, 'mcp.token')

        # Fix harnesses.json to use grokbot-cloud.token, provision mcp.token, backup -> restore -> live boot!
        (self.runtime / 'mcp.token').unlink()
        (self.runtime / 'grokbot-cloud.token').write_text('svc-grokbot-token-0123456789abcdef0123\n', encoding='utf-8')
        (self.runtime / 'grokbot-cloud.token').chmod(0o600)
        (self.runtime / 'harnesses.json').write_text(json.dumps({
            'targets': {'grokbot-cloud': {'origin': 'http://pa-harness-grokbot:8786', 'token_file': 'grokbot-cloud.token'}},
        }), encoding='utf-8')
        _, mcp_tok, created = provision_mcp_token(self.runtime)
        self.assertTrue(created)
        self.assertFalse((self.runtime / 'state.sqlite3').exists())  # provision did NOT create/migrate DB!
        _, mcp_tok2, created2 = provision_mcp_token(self.runtime)
        self.assertFalse(created2)
        self.assertEqual(mcp_tok, mcp_tok2)

        (self.runtime / 'mcp_policy.json').write_text(json.dumps({'grants': ['chat', 'watch:read']}), encoding='utf-8')
        (self.runtime / 'mcp_policy.json').chmod(0o600)

        app = Application(self.runtime, demo=True, now=lambda: self.now_dt)
        app.close()

        # Encrypted backup + restore drill + live v4 Application boot!
        key_file = self.root / 'backup.key'
        cloud_backup.generate_key_file(key_file)
        bdir = self.root / 'backups'
        mdir = self.root / 'meta'
        bk_res = cloud_backup.run_backup(
            runtime_dir=self.runtime,
            backup_dir=bdir,
            meta_dir=mdir,
            key_file=key_file,
            update_lock_path=None,
            min_free_bytes=1024,
        )
        self.assertTrue(bk_res['ok'])
        self.assertIn('GROKBOT_API_KEY', bk_res['drill']['env_secrets_to_reprovision'])
        arc_path = Path(bk_res['archive_path'])
        ring = cloud_backup.load_key_ring(key_file)

        restored_dir = self.root / 'restored'
        rest_report = cloud_backup.restore_archive(arc_path, restored_dir, ring)
        self.assertTrue(rest_report['ok'])
        booted = Application(restored_dir / 'runtime', demo=True, now=lambda: self.now_dt)
        try:
            self.assertEqual(booted.mcp_token, mcp_tok)
            self.assertEqual(booted.mcp_policy.grants, frozenset({'chat', 'watch:read'}))
            self.assertTrue(booted.health()['ok'])
        finally:
            booted.close()

    def test_p1_grokbot_adapter_three_protocols_toml_media_repair_and_ssrf(self):
        # 1) Offline --check & config.toml parsing (zero network calls)
        toml_path = self.root / 'grok.toml'
        toml_path.write_text(
            '[models]\ndefault = "custom_qwen"\n\n'
            '[model.custom_qwen]\n'
            'model = "qwen3-coder"\n'
            'base_url = "https://gateway.example.com/v1"\n'
            'api_backend = "responses"\n'
            'max_completion_tokens = 2048\n',
            encoding='utf-8',
        )
        cfg = grokbot_adapter.resolve_config({}, config_path=str(toml_path))
        self.assertEqual(cfg['model'], 'qwen3-coder')
        self.assertEqual(cfg['api_backend'], 'responses')
        self.assertEqual(cfg['base_url'], 'https://gateway.example.com/v1')
        self.assertEqual(cfg['max_tokens'], 2048)

        # Reject private/loopback HTTP without explicit allow_loopback_http=1
        with self.assertRaises(grokbot_adapter.AdapterConfigError):
            grokbot_adapter.resolve_config({'PA_GROKBOT_BASE_URL': 'http://127.0.0.1:8080/v1'})
        with self.assertRaises(grokbot_adapter.AdapterConfigError):
            grokbot_adapter.resolve_config({'PA_GROKBOT_EXTRA_HEADERS': '{"Authorization": "Bearer evil"}'})

        # Connect-time DNS SSRF rejection for public hostname resolving to IMDS
        with patch('socket.getaddrinfo', return_value=[(socket.AF_INET, socket.SOCK_STREAM, 6, '', ('169.254.169.254', 443))]):
            with self.assertRaises(grokbot_adapter.ProviderRequestError) as ctx:
                grokbot_adapter._call_provider(cfg, 'sk-test-key', {'model': 'x'})
            self.assertEqual(ctx.exception.exit_code, grokbot_adapter.EXIT_CONFIG_ERROR)

        # 2) Exercise ALL 3 wire protocols + 1-shot repair + no-repair on refusal + image media!
        seen = []
        mode_plan = ['chat_malformed_then_repair', 'responses_ok', 'messages_ok', 'chat_refusal', 'media_image_ok']

        class _MockUpstream(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_POST(self):
                n = int(self.headers.get('Content-Length', '0'))
                doc = json.loads(self.rfile.read(n).decode('utf-8'))
                seen.append((self.path, {k.lower(): v for k, v in self.headers.items()}, doc))
                step = mode_plan[0]
                if step == 'chat_malformed_then_repair':
                    mode_plan[0] = 'chat_repair_reply'
                    out = {'choices': [{'message': {'content': 'not valid json at all'}, 'finish_reason': 'stop'}]}
                elif step == 'chat_repair_reply':
                    mode_plan.pop(0)
                    out = {'choices': [{'message': {'content': '{"reply":"修复成功","actions":[]}'}, 'finish_reason': 'stop'}]}
                elif step == 'responses_ok':
                    mode_plan.pop(0)
                    out = {'status': 'completed', 'output': [{'type': 'message', 'content': [{'type': 'output_text', 'text': '{"reply":"Responses通过","actions":[]}'}]}]}
                elif step == 'messages_ok':
                    mode_plan.pop(0)
                    out = {'stop_reason': 'end_turn', 'content': [{'type': 'text', 'text': '{"reply":"Messages通过","actions":[]}'}]}
                elif step == 'chat_refusal':
                    mode_plan.pop(0)
                    out = {'choices': [{'message': {'content': '', 'refusal': 'policy'}, 'finish_reason': 'content_filter'}]}
                else:
                    mode_plan.pop(0)
                    out = {'choices': [{'message': {'content': '{"analysis":"这是一张测试图片"}'}, 'finish_reason': 'stop'}]}
                raw = json.dumps(out, ensure_ascii=False).encode('utf-8')
                self.send_response(200)
                self.send_header('Content-Type', 'application/json')
                self.send_header('Content-Length', str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

        up = HTTPServer(('127.0.0.1', 0), _MockUpstream)
        up_port = up.server_address[1]
        threading.Thread(target=up.serve_forever, daemon=True).start()
        try:
            base_env = {
                'PA_GROKBOT_BASE_URL': f'http://127.0.0.1:{up_port}/v1',
                'PA_GROKBOT_ALLOW_LOOPBACK_HTTP': '1',
                'PA_GROKBOT_MODEL': 'grok-4',
            }
            msgs = {'messages': [{'role': 'user', 'content': '你好'}]}

            # Chat Completions with 1-shot JSON repair
            c1 = grokbot_adapter.resolve_config({**base_env, 'PA_GROKBOT_API_BACKEND': 'chat_completions'})
            r1 = grokbot_adapter.run_turn(msgs, api_key='sk-grok-secret-test', config=c1)
            self.assertEqual(r1['reply'], '修复成功')
            self.assertEqual(len(seen), 2)

            # Responses wire format
            c2 = grokbot_adapter.resolve_config({**base_env, 'PA_GROKBOT_API_BACKEND': 'responses'})
            r2 = grokbot_adapter.run_turn(msgs, api_key='sk-grok-secret-test', config=c2)
            self.assertEqual(r2['reply'], 'Responses通过')
            self.assertEqual(seen[-1][0], '/v1/responses')

            # Anthropic Messages wire format (`x-api-key` + `anthropic-version`)
            c3 = grokbot_adapter.resolve_config({**base_env, 'PA_GROKBOT_API_BACKEND': 'messages'})
            r3 = grokbot_adapter.run_turn(msgs, api_key='sk-grok-secret-test', config=c3)
            self.assertEqual(r3['reply'], 'Messages通过')
            self.assertEqual(seen[-1][0], '/v1/messages')
            self.assertEqual(seen[-1][1].get('x-api-key'), 'sk-grok-secret-test')
            self.assertEqual(seen[-1][1].get('anthropic-version'), '2023-06-01')

            # Refusal does NOT trigger repair (only 1 call)
            calls_before = len(seen)
            with self.assertRaises(grokbot_adapter.ProviderRequestError) as ref_ctx:
                grokbot_adapter.run_turn(msgs, api_key='sk-grok-secret-test', config=c1)
            self.assertEqual(ref_ctx.exception.exit_code, grokbot_adapter.EXIT_BAD_JSON)
            self.assertEqual(len(seen) - calls_before, 1)

            # Image media analyze succeeds & voice_audio is rejected before transmission!
            r_img = grokbot_adapter.run_turn(
                {'kind': 'image', 'mode': 'analyze', 'data_base64': base64.b64encode(PNG_1X1).decode('ascii')},
                api_key='sk-grok-secret-test', config=c1, media=True,
            )
            self.assertEqual(r_img['analysis'], '这是一张测试图片')
            self.assertTrue(media_payload.supports_media('grokbot', 'native', 'image'))
            self.assertFalse(media_payload.supports_media('grokbot', 'native', 'voice_audio'))
            self.assertEqual(harnesses.command('切换到云端 grokbot'), 'grokbot-cloud')
            self.assertEqual(harnesses.command('切换本地 grok'), 'grokbot-local')
            self.assertEqual(telemetry.normalize_route('/api/v1/mcp'), '/api/v1/mcp')
            self.assertEqual(telemetry.normalize_route('/api/v1/grokbot/chat/completions'), '/api/v1/grokbot/chat/completions')
        finally:
            up.shutdown()
            up.server_close()

        # 3) harness_services key rotation preserves custom backend settings in grokbot.env!
        genv = self.root / 'grokbot.env'
        harness_services._write_grokbot_env(genv, {
            'GROKBOT_API_KEY': 'old-key-123456',
            'PA_GROKBOT_BASE_URL': 'https://custom.example.com/v1',
            'PA_GROKBOT_API_BACKEND': 'responses',
            'PA_GROKBOT_MODEL': 'custom-grok',
        })
        harness_services._write_grokbot_env(genv, {'GROKBOT_API_KEY': 'new-key-987654'})
        reloaded = harness_services._read_grokbot_env(genv)
        self.assertEqual(reloaded['GROKBOT_API_KEY'], 'new-key-987654')
        self.assertEqual(reloaded['PA_GROKBOT_BASE_URL'], 'https://custom.example.com/v1')
        self.assertEqual(reloaded['PA_GROKBOT_API_BACKEND'], 'responses')

    def test_p1_standard_webhooks_bridge_dedupe_and_dual_outbound_trigger_profiles(self):
        # 1) Strict whsec_ base64 signing/verification + boundary timestamps
        raw_secret = b'0123456789abcdef0123456789abcdef'
        whsec = 'whsec_' + base64.b64encode(raw_secret).decode('ascii')
        payload_bytes = '  {"text": "你好 世界 🚀"}  '.encode('utf-8')
        t0 = 1750000000
        sig = sign_standard_webhook(whsec, 'msg_001', str(t0), payload_bytes)
        self.assertEqual(
            verify_standard_webhook(whsec, webhook_id='msg_001', webhook_timestamp=str(t0),
                                    webhook_signature='v1,wrong ' + sig, raw_body=payload_bytes, now=t0 + 300),
            ('msg_001', t0),
        )
        with self.assertRaises(StandardWebhookError):
            verify_standard_webhook(whsec, webhook_id='msg_001', webhook_timestamp=str(t0),
                                    webhook_signature=sig, raw_body=payload_bytes, now=t0 + 301)

        # 2) Live GrokBotBridgeServer with scoped mcp.token, durable dedupe across restart, conflict 409
        _, mcp_tok, _ = provision_mcp_token(self.runtime)
        app = Application(self.runtime, demo=True, now=lambda: self.now_dt)
        srv, msrv = self._start_servers(app)
        jdir = self.root / 'gb-journal'
        dedupe = IngressDedupeStore(jdir / 'ingress.sqlite3')
        bridge = GrokBotBridgeServer(
            ('127.0.0.1', 0),
            backend_url=f'http://127.0.0.1:{srv.server_address[1]}',
            mcp_token=mcp_tok,
            inbound_secret=whsec,
            dedupe_store=dedupe,
            now_fn=lambda: t0,
        )
        threading.Thread(target=bridge.serve_forever, daemon=True).start()
        try:
            bp = bridge.server_address[1]
            # Bad signature rejected BEFORE JSON parsing!
            st_bad, _, _ = _raw_http(
                '127.0.0.1', bp, 'POST', '/webhook',
                headers={'webhook-id': 'msg_bad', 'webhook-timestamp': str(t0), 'webhook-signature': 'v1,invalid'},
                body=b'{not even json',
            )
            self.assertEqual(st_bad, 401)
            # Duplicate header rejected!
            st_dup_h, _, _ = _raw_http(
                '127.0.0.1', bp, 'POST', '/webhook',
                headers={'webhook-id': ['msg_001', 'msg_002'], 'webhook-timestamp': str(t0), 'webhook-signature': sig},
                body=payload_bytes,
            )
            self.assertEqual(st_dup_h, 401)
            # Valid signed event -> 200; replay -> 200 replayed=True; conflicting payload -> 409!
            hdr_ok = {'webhook-id': 'msg_001', 'webhook-timestamp': str(t0), 'webhook-signature': sig}
            st1, _, b1 = _raw_http('127.0.0.1', bp, 'POST', '/webhook', headers=hdr_ok, body=payload_bytes)
            self.assertEqual(st1, 200)
            self.assertIn('你好 世界', json.loads(b1)['reply'])
            st2, _, b2 = _raw_http('127.0.0.1', bp, 'POST', '/webhook', headers=hdr_ok, body=payload_bytes)
            self.assertEqual(st2, 200)
            self.assertTrue(json.loads(b2)['replayed'])
            other_body = b'{"text": "DIFFERENT PAYLOAD"}'
            sig_other = sign_standard_webhook(whsec, 'msg_001', str(t0), other_body)
            st_conf, _, _ = _raw_http(
                '127.0.0.1', bp, 'POST', '/webhook',
                headers={'webhook-id': 'msg_001', 'webhook-timestamp': str(t0), 'webhook-signature': sig_other},
                body=other_body,
            )
            self.assertEqual(st_conf, 409)
        finally:
            bridge.shutdown()
            bridge.server_close()
            dedupe.close()
            self._stop_servers(srv, msrv, app)

        # 3) Dual outbound trigger profiles: grok_routine (Bearer -> 200) vs grok_automation (HMAC -> 202) + crash-safe journal!
        received = []

        class _GrokTarget(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_POST(self):
                n = int(self.headers.get('Content-Length', '0'))
                raw = self.rfile.read(n)
                received.append((self.path, {k.lower(): v for k, v in self.headers.items()}, raw))
                code = 200 if self.path == '/routine' else 202
                self.send_response(code)
                self.send_header('Content-Length', '2')
                self.end_headers()
                self.wfile.write(b'{}')

        gt = HTTPServer(('127.0.0.1', 0), _GrokTarget)
        gp = gt.server_address[1]
        threading.Thread(target=gt.serve_forever, daemon=True).start()
        tj = TriggerJournal(jdir / 'triggers.sqlite3')
        try:
            routine_cli = GrokTriggerClient(
                profile='grok_routine',
                target_url=f'http://127.0.0.1:{gp}/routine',
                bearer_token='routine-bearer-token-123456',
                journal=tj,
                allow_loopback_http=True,
            )
            auto_cli = GrokTriggerClient(
                profile='grok_automation',
                target_url=f'http://127.0.0.1:{gp}/automation',
                signing_secret=whsec,
                journal=tj,
                allow_loopback_http=True,
            )
            r_rt = routine_cli.trigger('deliv-rt-1', {'message': 'hello routine'}, attempt_id='att-1')
            self.assertEqual((r_rt.state, r_rt.http_status, r_rt.replayed), ('sent', 200, False))
            self.assertEqual(received[-1][1].get('authorization'), 'Bearer routine-bearer-token-123456')

            # Replay after restart does NOT resend!
            r_rt_dup = routine_cli.trigger('deliv-rt-1', {'message': 'hello routine'}, attempt_id='att-2')
            self.assertTrue(r_rt_dup.replayed)
            self.assertEqual(len(received), 1)

            r_au = auto_cli.trigger('deliv-au-1', {'event': 'watch_alert'}, now=t0)
            self.assertEqual((r_au.state, r_au.http_status, r_au.replayed), ('sent', 202, False))
            au_hdrs, au_raw = received[-1][1], received[-1][2]
            verify_standard_webhook(
                whsec,
                webhook_id=au_hdrs['webhook-id'],
                webhook_timestamp=au_hdrs['webhook-timestamp'],
                webhook_signature=au_hdrs['webhook-signature'],
                raw_body=au_raw,
                now=t0,
            )
            self.assertEqual(au_hdrs['webhook-id'], 'deliv-au-1')
        finally:
            tj.close()
            gt.shutdown()
            gt.server_close()


if __name__ == '__main__':
    unittest.main()
