"""Portable contract & security tests for PA-146 (Async Downloads + Range Resume + IM Affinity),
PA-139 (Harness backlog), PA-147 (4 MiB UTF-8 Adapter + PDF fallback), and
PA-148 (Context Slimming, Archived URL Cache, 3600s Host TTL & End-to-End IM/Web SSE).
"""
from __future__ import annotations

from contextlib import closing
import hashlib
from http.client import HTTPConnection, parse_headers
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import io
import json
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import threading
import time
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from connectors.sdk import IMGatewayError, InboundMessage, OpenPersonalAgentClient
from connectors.wechat.adapter import IMGatewayWechatBackend
from ops import tenants as tenants_mod
from server import agent as agent_mod
from server import async_downloads, harness_worker, sse, telemetry, web_access
from server.http_server import Application, Handler
from tests.test_memory_atomic_boundaries import http_socketpair_call

ROOT = Path(__file__).resolve().parent.parent


class _LocalRangeServer:
    """Loopback HTTP server for testing HTTP Range 206 resume, ETag change 200 restart, and 416."""

    def __init__(self, payload: bytes, *, etag: str = '"etag-v1"', fail_first_after: int | None = None):
        self.payload = payload
        self.etag = etag
        self.fail_first_after = fail_first_after
        self.calls: list[dict] = []
        parent = self

        class _H(BaseHTTPRequestHandler):
            protocol_version = 'HTTP/1.1'

            def log_message(self, _fmt, *_args):
                pass

            def do_GET(self):
                rng = self.headers.get('Range')
                if_rng = self.headers.get('If-Range')
                parent.calls.append({'path': self.path, 'range': rng, 'if_range': if_rng})
                total = len(parent.payload)
                if rng and rng.startswith('bytes='):
                    start_s = rng[len('bytes='):].split('-', 1)[0]
                    start = int(start_s)
                    if if_rng and if_rng != parent.etag:
                        # Validator changed -> full 200 restart
                        self.send_response(200)
                        self.send_header('Content-Type', 'application/pdf')
                        self.send_header('ETag', parent.etag)
                        self.send_header('Accept-Ranges', 'bytes')
                        self.send_header('Content-Length', str(total))
                        self.end_headers()
                        self.wfile.write(parent.payload)
                        return
                    if start >= total:
                        self.send_response(416)
                        self.send_header('Content-Range', f'bytes */{total}')
                        self.send_header('Content-Length', '0')
                        self.end_headers()
                        return
                    chunk = parent.payload[start:]
                    self.send_response(206)
                    self.send_header('Content-Type', 'application/pdf')
                    self.send_header('ETag', parent.etag)
                    self.send_header('Accept-Ranges', 'bytes')
                    self.send_header('Content-Range', f'bytes {start}-{total - 1}/{total}')
                    self.send_header('Content-Length', str(len(chunk)))
                    self.end_headers()
                    self.wfile.write(chunk)
                    return

                self.send_response(200)
                self.send_header('Content-Type', 'application/pdf')
                self.send_header('ETag', parent.etag)
                self.send_header('Accept-Ranges', 'bytes')
                self.send_header('Content-Length', str(total))
                self.end_headers()
                if parent.fail_first_after is not None and len(parent.calls) == 1:
                    self.wfile.write(parent.payload[:parent.fail_first_after])
                    self.wfile.flush()
                    self.close_connection = True
                    return
                self.wfile.write(parent.payload)

        self._srv = ThreadingHTTPServer(('127.0.0.1', 0), _H)
        self.port = self._srv.server_address[1]
        self._th = threading.Thread(target=self._srv.serve_forever, daemon=True)
        self._th.start()

    @property
    def url(self) -> str:
        return f'http://127.0.0.1:{self.port}/paper.pdf'

    def close(self):
        self._srv.shutdown()
        self._srv.server_close()


class TestPA146AsyncDownloadsAndIMAffinity(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix='opa_pa146_')
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)

    def test_download_job_strict_im_recipient_affinity_and_http_role_scoping(self):
        """P0-3: download_job notifications bind strictly to originating (connector, sender_hash); primary switch & rebind never leak."""
        with closing(Application(str(self.root / 'app'), demo=True)) as app:
            # Register two IM connectors: telegram (A) and slack (B)
            app.im_gateway.register_connector({
                'connector_id': 'telegram', 'platform': 'telegram',
                'display_name': 'Telegram', 'capabilities': ['text', 'push_outbox'],
            })
            app.im_gateway.register_connector({
                'connector_id': 'slack', 'platform': 'slack',
                'display_name': 'Slack', 'capabilities': ['text', 'push_outbox'],
            })
            # Bind owners on both A and B
            app.im_gateway.receive_message({
                'connector_id': 'telegram', 'platform': 'telegram',
                'sender_id': 'tg-owner-A', 'message_id': 'bind-a', 'text': '你好',
            })
            app.im_gateway.receive_message({
                'connector_id': 'slack', 'platform': 'slack',
                'sender_id': 'slack-owner-B', 'message_id': 'bind-b', 'text': '你好',
            })
            ch_a = app.store.db.execute(
                "SELECT channel FROM messages WHERE external_id='bind-a'"
            ).fetchone()['channel']
            self.assertTrue(ch_a.startswith('im:telegram:'))

            # Enqueue a download job originated on Telegram channel A and simulate completion notification
            job, status = app.downloads.enqueue(
                request_key='req-im-dl-affinity-1',
                channel=ch_a,
                source_message_id='msg-src-a',
                url='https://example.org/report.pdf',
                requested_url='https://example.org/report.pdf',
                kind='pdf',
                title='Quarterly Report',
                trigger_code='remote_timeout',
                trigger_origin='remote',
                trigger_stage='body',
                trigger_message='timeout',
            )
            self.assertEqual(status, 'created')
            with app.store.transaction():
                app.downloads._maybe_enqueue_wechat_notification_in_tx(
                    job['id'], ch_a, f"后台下载 {job['id']} 已完成", dedupe_key=f"dl:{job['id']}:done",
                )

            # 1) While A is bound to tg-owner-A, ONLY telegram sees the notification (never slack)!
            tg_out = app.im_gateway.outbox(connector_id='telegram')['items']
            sl_out = app.im_gateway.outbox(connector_id='slack')['items']
            self.assertEqual([x['source_id'] for x in tg_out if x.get('source_type') == 'download_job'], [job['id']])
            self.assertEqual([x for x in sl_out if x.get('source_type') == 'download_job'], [])

            # 2) Switch primary connector to Slack (B) -> Slack STILL must NOT receive Telegram's download notification!
            app.im_gateway.set_routing({'primary_connector': 'slack'})
            sl_out2 = app.im_gateway.outbox(connector_id='slack')['items']
            self.assertEqual([x for x in sl_out2 if x.get('source_type') == 'download_job'], [])
            tg_out2 = app.im_gateway.outbox(connector_id='telegram')['items']
            self.assertEqual([x['source_id'] for x in tg_out2 if x.get('source_type') == 'download_job'], [job['id']])

            # 3) Rebind Telegram (A) to a different sender -> NEITHER new Telegram owner NOR primary Slack receives old notification!
            app.im_gateway.delete_connector('telegram')
            app.im_gateway.register_connector({
                'connector_id': 'telegram', 'platform': 'telegram',
                'display_name': 'Telegram', 'capabilities': ['text', 'push_outbox'],
            })
            app.im_gateway.receive_message({
                'connector_id': 'telegram', 'platform': 'telegram',
                'sender_id': 'tg-new-owner-C', 'message_id': 'bind-c', 'text': '你好',
            })
            tg_out3 = app.im_gateway.outbox(connector_id='telegram')['items']
            sl_out3 = app.im_gateway.outbox(connector_id='slack')['items']
            self.assertEqual([x for x in tg_out3 if x.get('source_type') == 'download_job'], [])
            self.assertEqual([x for x in sl_out3 if x.get('source_type') == 'download_job'], [])

            # 4) HTTP /api/downloads role scoping: admin sees IM job; paired device is strictly scoped to debug channel!
            code_pair = app.issue_pair()
            dev_tok = app.pair(code_pair)['token']
            srv = SimpleNamespace(app=app)
            st_adm, _, body_adm = http_socketpair_call(
                Handler, srv, 'GET', f'/api/downloads/{job["id"]}',
                headers={'Authorization': f'Bearer {app.admin_token}'},
            )
            self.assertEqual(st_adm, 200)
            self.assertEqual(json.loads(body_adm)['job']['id'], job['id'])

            st_dev_cross, _, _ = http_socketpair_call(
                Handler, srv, 'GET', f'/api/downloads?channel={ch_a}',
                headers={'Authorization': f'Bearer {dev_tok}'},
            )
            self.assertEqual(st_dev_cross, 403)
            st_dev_list, _, body_dev_list = http_socketpair_call(
                Handler, srv, 'GET', '/api/downloads',
                headers={'Authorization': f'Bearer {dev_tok}'},
            )
            self.assertEqual(st_dev_list, 200)
            self.assertEqual(json.loads(body_dev_list)['items'], [])
            st_dev_get, _, _ = http_socketpair_call(
                Handler, srv, 'GET', f'/api/downloads/{job["id"]}',
                headers={'Authorization': f'Bearer {dev_tok}'},
            )
            self.assertEqual(st_dev_get, 404)

    def test_download_metric_routes(self):
        for path, label in (
            ('/api/downloads?channel=private', '/api/downloads'),
            ('/api/downloads/D-123?channel=private', '/api/downloads/:id'),
            ('/api/downloads/D-987', '/api/downloads/:id'),
            ('/api/downloads/D-123/unknown', '/other'),
        ):
            with self.subTest(path=path):
                self.assertEqual(telemetry.normalize_route(path), label)
                self.assertIn(label, telemetry.LABEL_ALLOWLISTS['route'])

    def test_range_416_completes_matching_file_and_resets_wrong_length(self):
        part = self.root / 'paper.part'
        meta = self.root / 'paper.meta.json'
        url = 'http://papers.example.org/paper.pdf'
        pdf = b'%PDF-1.4\nsynthetic\n%%EOF\n'
        wa = web_access.WebAccess(resolver=lambda *_: ['93.184.216.34'])
        for matches in (True, False):
            with self.subTest(matches=matches):
                local = pdf if matches else pdf + b'extra'
                part.write_bytes(local)
                meta.write_text(json.dumps({'url_hash': hashlib.sha256(url.encode()).hexdigest(),
                                            'etag': '"v1"'}), encoding='utf-8')
                client, peer = socket.socketpair()
                with client, peer, patch.object(web_access, 'open_socket', return_value=client):
                    peer.sendall(f'HTTP/1.1 416 Range Not Satisfiable\r\nContent-Range: bytes */{len(pdf)}\r\n'
                                 'Content-Length: 0\r\n\r\n'.encode('ascii'))
                    if matches:
                        result = wa.stream_download_to_file(url, part, meta_path=meta, require_pdf=True)
                        self.assertTrue(result['resumed'])
                        self.assertEqual((result['size'], result['bytes_added']), (len(pdf), 0))
                        self.assertEqual(part.read_bytes(), pdf)
                        self.assertEqual(json.loads(meta.read_text())['total_bytes'], len(pdf))
                    else:
                        with self.assertRaises(web_access.WebError) as caught:
                            wa.stream_download_to_file(url, part, meta_path=meta, require_pdf=True)
                        self.assertEqual(caught.exception.http_status, 416)
                        self.assertTrue(caught.exception.retryable)
                        self.assertFalse(part.exists())
                        self.assertFalse(meta.exists())
                    peer.settimeout(2)
                    with peer.makefile('rb') as request:
                        self.assertEqual(request.readline(), b'GET /paper.pdf HTTP/1.1\r\n')
                        headers = parse_headers(request)
                    self.assertEqual(headers['Range'], f'bytes={len(local)}-')
                    self.assertEqual(headers['If-Range'], '"v1"')

    def test_http_range_resume_etag_restart_and_416(self):
        """Use a real TCP peer for a 206 resume, a changed validator, and an EOF range probe."""
        pdf_bytes = b'%PDF-1.4\n' + (b'A' * 4096) + b'\n%%EOF\n'
        srv = _LocalRangeServer(pdf_bytes, etag='"v1"', fail_first_after=1024)
        self.addCleanup(srv.close)

        part = self.root / 'dl.part'
        meta = self.root / 'dl.meta.json'
        wa = web_access.WebAccess(resolver=lambda *_a, **_kw: ['93.184.216.34'])
        pub_url = 'http://papers.example.org/paper.pdf'

        def _connect_loopback(*_args, **_kw):
            return socket.create_connection(('127.0.0.1', srv.port), timeout=5.0)

        with patch.object(web_access, 'open_socket', side_effect=_connect_loopback):
            # 1) First attempt cuts off after 1024 bytes -> partial file preserved
            with self.assertRaises(web_access.WebError):
                wa.stream_download_to_file(pub_url, part, meta_path=meta, max_bytes=1024 * 1024, slice_timeout=5.0, require_pdf=True)
            self.assertTrue(part.exists())
            self.assertEqual(part.stat().st_size, 1024)

            # 2) Second attempt sends Range: bytes=1024- + If-Range: "v1" -> receives 206 and completes!
            res = wa.stream_download_to_file(pub_url, part, meta_path=meta, max_bytes=1024 * 1024, slice_timeout=5.0, require_pdf=True)
            self.assertEqual(part.read_bytes(), pdf_bytes)
            self.assertTrue(res['resumed'])
            self.assertEqual(srv.calls[1]['range'], 'bytes=1024-')
            self.assertEqual(srv.calls[1]['if_range'], '"v1"')

            # 3) Change server ETag to "v2" while stale partial has "v1" -> server returns 200 full restart!
            part.write_bytes(pdf_bytes[:512])
            srv.etag = '"v2"'
            res2 = wa.stream_download_to_file(pub_url, part, meta_path=meta, max_bytes=1024 * 1024, slice_timeout=5.0, require_pdf=True)
            self.assertEqual(part.read_bytes(), pdf_bytes)
            self.assertFalse(res2['resumed'])
            self.assertEqual(srv.calls[-1]['range'], 'bytes=512-')
            self.assertEqual(srv.calls[-1]['if_range'], '"v1"')

            # With the updated validator, requesting the next byte at EOF returns 416.
            completed = wa.stream_download_to_file(pub_url, part, meta_path=meta, require_pdf=True)
            self.assertEqual(srv.calls[-1]['range'], f'bytes={len(pdf_bytes)}-')
            self.assertEqual(srv.calls[-1]['if_range'], '"v2"')
            self.assertTrue(completed['resumed'])
            self.assertEqual(completed['bytes_added'], 0)
            self.assertEqual(part.read_bytes(), pdf_bytes)


class TestPA139PA147PA148HarnessAdapterContextAndSSE(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix='opa_pa148_')
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)

    def test_pa139_backlog_and_pa147_adapter_4mib_utf8_boundaries(self):
        """PA-139 request_queue_size=64 and PA-147 4 MiB UTF-8 adapter stdin exact boundary & overflow."""
        self.assertEqual(harness_worker.Server.request_queue_size, 64)
        for mod_path in ('ops/dsh_adapter.py', 'ops/antigravity_adapter.py', 'ops/grokbot_adapter.py'):
            src = (ROOT / mod_path).read_text(encoding='utf-8')
            self.assertIn('MAX_INPUT = 4 * 1024 * 1024', src, mod_path)

        # Verify antigravity_adapter rejects 4 MiB + 1 byte and invalid UTF-8 cleanly via subprocess
        over = b'{' + (b' ' * (4 * 1024 * 1024)) + b'}'
        r_over = subprocess.run(
            [sys.executable, str(ROOT / 'ops' / 'antigravity_adapter.py')],
            input=over, capture_output=True, timeout=15,
        )
        self.assertNotEqual(r_over.returncode, 0)
        r_bad_utf8 = subprocess.run(
            [sys.executable, str(ROOT / 'ops' / 'antigravity_adapter.py')],
            input=b'\xff\xfe\xfd', capture_output=True, timeout=15,
        )
        self.assertNotEqual(r_bad_utf8.returncode, 0)

    def test_pa148_host_3600s_vs_tenant_110s_and_caddy_sse_flush(self):
        """PA-148: Host default 3600s (configurable 110..3600), tenant locked 110s, Caddyfile & tenants.py flush_interval -1."""
        with closing(Application(str(self.root / 'host'), demo=True)) as host_app:
            self.assertEqual(host_app.agent._turn_budget_seconds(image_turn=True), 300.0)
            for opa, pa, expected in (
                ('', '', 3600), ('', '1800', 1800), ('  ', '205', 205),
                (' 305 ', '1800', 305), ('30', '1800', 110), ('99999', '1800', 3600),
                ('', '30', 110), ('', '99999', 3600), ('invalid', '1800', 3600),
            ):
                with self.subTest(opa=opa, pa=pa), patch.dict('os.environ', {
                    'OPA_HOST_TURN_BUDGET_SECONDS': opa, 'PA_HOST_TURN_BUDGET_SECONDS': pa,
                }):
                    self.assertEqual(host_app.agent._turn_budget_seconds(), expected)

        tdir = self.root / 'tenant'
        tdir.mkdir()
        (tdir / 'mcp_policy.json').write_text(json.dumps({
            'grants': ['chat'], 'allowed_origins': [], 'allow_admin_access': False,
            'external_model_target': 'default', 'max_concurrency': 1,
        }), encoding='utf-8')
        (tdir / 'mcp_policy.json').chmod(0o600)
        with closing(Application(str(tdir), demo=True, tenant_mode=True, tenant_id='ttl-t1', allow_tenant_bootstrap=True)) as tapp:
            self.assertEqual(tapp.agent._turn_budget_seconds(), 110.0)
            status, headers, body = http_socketpair_call(
                Handler, SimpleNamespace(app=tapp), 'POST', '/api/chat',
                {'message_id': 'tenant-sse', 'text': '你好'},
                {'Authorization': f'Bearer {tapp.admin_token}', 'Accept': 'text/event-stream'},
            )
            self.assertEqual(status, 200)
            self.assertEqual(headers['content-type'].split(';')[0], 'application/json')
            self.assertTrue(json.loads(body)['reply'])

        # Static Caddyfile and generated host Caddyfile both include flush_interval -1 with blocked_metrics BEFORE @api
        caddy_static = (ROOT / 'ops' / 'Caddyfile').read_text(encoding='utf-8')
        self.assertIn('flush_interval -1', caddy_static)
        self.assertLess(caddy_static.index('@blocked_metrics'), caddy_static.index('@api'))
        self.assertNotIn('x_session', caddy_static)

        host_caddy = tenants_mod.render_caddyfile([])
        self.assertIn('flush_interval -1', host_caddy)
        self.assertLess(host_caddy.index('@blocked_metrics'), host_caddy.index('@api'))
        self.assertNotIn('x_session', host_caddy)

    def test_im_credential_paste_validates_envelope_without_writes(self):
        with closing(Application(str(self.root), demo=True)) as app:
            server = SimpleNamespace(app=app)
            headers = {'Authorization': f'Bearer {app.admin_token}', 'Accept': 'text/event-stream'}
            marker = 'synthetic-marker-for-redaction'
            payload = {'connector_id': ' CLI ', 'platform': 'cli', 'sender_id': 'owner',
                       'message_id': 'example', 'text': 'ct0=' + marker}
            before = app.store.db.total_changes
            for body, expected in (
                (payload, 200), ({**payload, 'connector_id': 'bad/id'}, 400),
                ({**payload, 'sender_id': ''}, 400), ({**payload, 'unknown': marker}, 400),
                ([payload], 400), ('{', 400),
            ):
                with self.subTest(body=type(body), expected=expected):
                    status, _, raw = http_socketpair_call(Handler, server, 'POST', '/api/v1/im/messages',
                                                          body, headers)
                    self.assertEqual(status, expected)
                    self.assertNotIn(marker.encode(), raw)
                    if expected == 200:
                        result = json.loads(raw)
                        self.assertEqual(result['connector_id'], 'cli')
                        self.assertIn('未保存', result['reply'])
            self.assertEqual(app.store.db.total_changes, before)
            self.assertEqual(app.store.db.execute('SELECT COUNT(*) FROM messages').fetchone()[0], 0)
            for path in self.root.rglob('*'):
                if path.is_file():
                    self.assertFalse(marker.encode() in path.read_bytes(), path.name)

    def test_disconnected_sse_worker_holds_slot_until_completion(self):
        with closing(Application(str(self.root), demo=True)) as app:
            slots = threading.BoundedSemaphore(1)
            server = SimpleNamespace(app=app, long_turn_slots=Mock(wraps=slots), sse_heartbeat_interval=0.02)
            headers = {'Authorization': f'Bearer {app.admin_token}', 'Accept': 'text/event-stream'}
            payload = {'message_id': 'busy', 'text': '你好'}
            started, finish = threading.Event(), threading.Event()

            def blocked_chat(*args, **kwargs):
                started.set()
                if not finish.wait(5):
                    raise TimeoutError('test worker timed out')
                return {'reply': 'done'}

            client, peer = socket.socketpair()
            with client, peer, patch.object(app.agent, 'chat', side_effect=blocked_chat) as chat:
                handler = threading.Thread(target=Handler, args=(peer, ('127.0.0.1', 0), server), daemon=True)
                handler.start()
                with closing(HTTPConnection('localhost')) as conn:
                    conn.sock = client
                    client.settimeout(3)
                    conn.request('POST', '/api/chat', json.dumps(payload), headers)
                    try:
                        with conn.getresponse() as resp:
                            self.assertEqual(resp.status, 200)
                            self.assertTrue(started.wait(2))
                        conn.close()
                        handler.join(2)
                        self.assertFalse(handler.is_alive())
                        status, hdr, raw = http_socketpair_call(Handler, server, 'POST', '/api/chat', payload, headers)
                        self.assertEqual(status, 429)
                        self.assertEqual(hdr['retry-after'], '5')
                        self.assertEqual(json.loads(raw)['error']['code'], 'server_busy')
                        self.assertEqual(chat.call_count, 1)
                        server.long_turn_slots.release.assert_not_called()
                    finally:
                        finish.set()
            self.assertTrue(slots.acquire(timeout=2))
            server.long_turn_slots.release.assert_called_once_with()
            slots.release()
            status, _, raw = http_socketpair_call(Handler, server, 'POST', '/api/chat', payload, headers)
            self.assertEqual(status, 200)
            self.assertEqual(raw.count(b'event: result\n'), 1)
            self.assertEqual(server.long_turn_slots.release.call_count, 2)

    def test_sse_error_is_one_terminal_frame_and_sdk_preserves_details(self):
        with closing(Application(str(self.root), demo=True)) as app:
            msg = InboundMessage(connector_id='cli', platform='cli', sender_id='owner',
                                 message_id='sse-error', text='你好')
            error = agent_mod.ModelError('test upstream failure', stage='model', kind='upstream',
                                        upstream_status=503, retry_after_seconds=5)
            server = SimpleNamespace(app=app, long_turn_slots=Mock(wraps=threading.BoundedSemaphore(1)))
            with patch.object(app.im_gateway, 'receive_message', side_effect=error):
                status, headers, raw = http_socketpair_call(
                    Handler, server, 'POST', '/api/v1/im/messages', msg.to_payload(),
                    {'Authorization': f'Bearer {app.admin_token}', 'Accept': 'text/event-stream'},
                )
            self.assertEqual(status, 200)
            self.assertEqual(headers['content-type'].split(';')[0], 'text/event-stream')
            events = [frame for frame in raw.rstrip().split(b'\n\n') if frame.startswith(b'event:')]
            self.assertEqual([f.splitlines()[0] for f in events if not f.startswith(b'event: progress')],
                             [b'event: error'])
            self.assertTrue(events[-1].startswith(b'event: error\n'))
            server.long_turn_slots.release.assert_called_once_with()

            client = OpenPersonalAgentClient('http://localhost', token=app.admin_token)
            response = io.BytesIO(raw)
            response.headers = {'Content-Type': headers['content-type']}
            with patch.object(client._opener, 'open', return_value=response), self.assertRaises(IMGatewayError) as ctx:
                client.send_message(msg)
            self.assertEqual((ctx.exception.status, ctx.exception.code), (502, 'model_error'))
            self.assertEqual(str(ctx.exception), 'test upstream failure')
            self.assertTrue(ctx.exception.uncertain)
            self.assertEqual(ctx.exception.details['stage'], 'model')
            self.assertEqual(ctx.exception.details['retry_after_seconds'], 5)

    def test_pa148_end_to_end_im_gateway_sdk_and_wechat_adapter_sse(self):
        """PA-148 + P1: Real loopback HTTP SSE streaming across /api/v1/im/messages, OpenPersonalAgentClient, and IMGatewayWechatBackend."""
        with closing(Application(str(self.root / 'sse_app'), demo=True)) as app:
            app.im_gateway.register_connector({
                'connector_id': 'cli-sse', 'platform': 'cli',
                'display_name': 'CLI SSE', 'capabilities': ['text', 'push_outbox'],
            })
            # Wrap agent.chat to emit progress events and verify heartbeat + progress + result arrive over SSE!
            orig_chat = app.agent.chat

            def slow_chat(*args, **kwargs):
                cb = kwargs.get('progress_cb')
                time.sleep(0.25)
                if callable(cb):
                    cb('prefetch')
                time.sleep(0.25)
                if callable(cb):
                    cb('model')
                time.sleep(0.25)
                return orig_chat(*args, **kwargs)

            server = ThreadingHTTPServer(('127.0.0.1', 0), Handler)
            server.app = app
            port = server.server_address[1]
            th = threading.Thread(target=server.serve_forever, daemon=True)
            th.start()
            self.addCleanup(server.server_close)
            self.addCleanup(server.shutdown)

            events_seen = []
            with patch.object(app.agent, 'chat', side_effect=slow_chat), \
                 patch.object(sse, 'DEFAULT_HEARTBEAT_SECONDS', 0.04), \
                 patch.object(sse, 'MIN_PROGRESS_INTERVAL_SECONDS', 0.01):
                client = OpenPersonalAgentClient(f'http://127.0.0.1:{port}', token=app.admin_token)
                reply = client.send_message(
                    InboundMessage(
                        connector_id='cli-sse',
                        platform='cli',
                        sender_id='owner-sse',
                        message_id='sse-m1',
                        text='你好',
                    ),
                    on_event=events_seen.append,
                )
                self.assertTrue(reply.reply)
                self.assertEqual(reply.connector_id, 'cli-sse')
                stages = [ev.get('stage') for ev in events_seen if isinstance(ev, dict)]
                self.assertIn('queued', stages)
                self.assertIn('prefetch', stages)
                self.assertIn('model', stages)

                # Legacy non-SSE JSON mode still works cleanly
                reply_json = client.send_message(
                    InboundMessage(
                        connector_id='cli-sse',
                        platform='cli',
                        sender_id='owner-sse',
                        message_id='sse-m2',
                        text='再你好一次',
                    ),
                    stream=False,
                )
                self.assertTrue(reply_json.reply)

                # WeChat Showcase adapter also negotiates SSE with 3660s timeout on /api/v1/im/messages
                captured = []

                class _CapHTTP:
                    def request(self, method, url, headers, payload, timeout=None):
                        captured.append((method, url.split(str(port), 1)[1], headers.get('Accept'), timeout))
                        return {'reply': '收到', 'mode': 'demo', 'items': []}

                wx_be = IMGatewayWechatBackend(f'http://127.0.0.1:{port}', token=app.admin_token, http=_CapHTTP())
                wx_be.call('POST', '/api/v1/im/messages', {'text': 'hi'})
                wx_be.call('POST', '/api/v1/im/image-turn', {})
                wx_be.call('POST', '/api/v1/im/media', {})
                self.assertEqual(captured, [
                    ('POST', '/api/v1/im/messages', 'text/event-stream', 3660),
                    ('POST', '/api/v1/im/image-turn', None, 360),
                    ('POST', '/api/v1/im/media', None, 240),
                ])

    def test_pa148_context_slimming_get_item_and_archived_url_cache_isolation(self):
        """PA-148: Context budgets, get_item allowed_item_ids isolation, and same-channel archived URL cache visibility."""
        with closing(Application(str(self.root / 'ctx_app'), demo=True)) as app:
            # Create 45 items and confirm context items JSON stays bounded & get_item enforces allowed_item_ids
            ids = []
            for i in range(45):
                raw, _ = app.store.ingest('debug', f'm-item-{i}', f'记一下：任务 {i} ' + ('详细内容' * 40))
                it = app.store.create_item(
                    raw['id'], f'任务 {i} ' + ('详情' * 20), type='task',
                    facts=['事实 ' + ('内容' * 30)], suggestions=[], next_action='',
                )
                ids.append(it['id'])
            ctx, _, _ = app.agent._build_context(
                text='查看任务', channel='debug', raw_id='raw-check', item_id=ids[-1],
                modality='text', allow_writes=True, verified_owner=True,
            )
            items_len = len(json.dumps(ctx.get('items') or [], ensure_ascii=False))
            self.assertLessEqual(items_len, 14500)
            # Item 45 (pinned) is present and accessible via get_item; unauthorized ID is rejected!
            allowed = app.agent._turn.allowed_item_ids
            self.assertIn(ids[-1], allowed)
            res_ok, _ = app.agent._execute_tool(
                {'tool': 'get_item', 'item_id': ids[-1]},
                channel='debug', before_message_id='raw-check', allowed_files=frozenset(),
                collected_sources=[], allow_writes=True,
            )
            self.assertTrue(res_ok['ok'])
            res_bad, _ = app.agent._execute_tool(
                {'tool': 'get_item', 'item_id': 'nonexistent-item-999'},
                channel='debug', before_message_id='raw-check', allowed_files=frozenset(),
                collected_sources=[], allow_writes=True,
            )
            self.assertFalse(res_bad['ok'])

            # Same-channel archived URL cache hit vs cross-channel isolation & post-forget isolation
            app.im_gateway.register_connector({
                'connector_id': 'telegram', 'platform': 'telegram',
                'display_name': 'Telegram', 'capabilities': ['text', 'push_outbox'],
            })
            app.im_gateway.receive_message({
                'connector_id': 'telegram', 'platform': 'telegram',
                'sender_id': 'tg-cache-owner', 'message_id': 'tg-b0', 'text': '你好',
            })
            ch_tg = app.store.db.execute("SELECT channel FROM messages WHERE external_id='tg-b0'").fetchone()['channel']
            entry = app.inbox.upload({
                'source': 'manual', 'title': 'ArXiv Paper',
                'text': '论文正文：Transformer 注意力机制详解。',
                'request_id': 'req-cache-1',
            })['entry']
            job, _ = app.downloads.enqueue(
                request_key='req-cache-job-1',
                channel=ch_tg, source_message_id='tg-b0',
                url='https://arxiv.org/pdf/2501.00001', requested_url='https://arxiv.org/pdf/2501.00001',
                kind='pdf', title='Paper', trigger_code='remote_timeout',
                trigger_origin='remote', trigger_stage='body', trigger_message='to',
            )
            with app.store.transaction():
                res_mid = app.downloads._insert_synthetic_message_in_tx(
                    job, '已完成下载', entry=entry, when_utc='2026-12-09T01:00:00+00:00',
                )
                app.store.db.execute(
                    "UPDATE download_jobs SET status='done', entry_id=?, result_message_id=?, finished_at='2026-12-09T01:00:00+00:00' WHERE id=?",
                    (entry['id'], res_mid, job['id']),
                )
            # Current message AFTER res_mid on same Telegram channel -> cache hit!
            cur_raw, _ = app.store.ingest(ch_tg, 'tg-after', '总结 https://arxiv.org/pdf/2501.00001')
            hit = app.downloads.find_completed_for_url(ch_tg, 'https://arxiv.org/pdf/2501.00001', before_message_id=cur_raw['id'])
            self.assertIsNotNone(hit)
            self.assertEqual(hit['entry_id'], entry['id'])
            # Different channel -> ZERO hit!
            other_raw, _ = app.store.ingest('wechat:other', 'wx-other', '总结 https://arxiv.org/pdf/2501.00001')
            self.assertIsNone(app.downloads.find_completed_for_url('wechat:other', 'https://arxiv.org/pdf/2501.00001', before_message_id=other_raw['id']))
            # After clear_memories() -> memory_context_floor advances -> prior cached file no longer visible!
            app.store.clear_memories()
            after_clear, _ = app.store.ingest(ch_tg, 'tg-after-clear', '再总结 https://arxiv.org/pdf/2501.00001')
            self.assertIsNone(app.downloads.find_completed_for_url(ch_tg, 'https://arxiv.org/pdf/2501.00001', before_message_id=after_clear['id']))


if __name__ == '__main__':
    unittest.main()
