"""End-to-end offline tests for OpenPersonalAgent's Universal IM Gateway (/api/v1/im/*),
Python Connector SDK, WeChat Showcase Adapter, Telegram Connector, Webhook Connector, and CLI Connector.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import re
import tempfile
import threading
import unittest
from unittest.mock import patch
import urllib.error
import urllib.request

from bridge.wechat_bridge import Bridge, StateStore
from connectors.cli import CLIConnector
from connectors.sdk import (
    IMConnector,
    IMGatewayError,
    InboundMessage,
    OpenPersonalAgentClient,
    resolve_admin_token,
    verify_webhook_signature,
)
from connectors.telegram import TelegramBotAPI, TelegramConnector
from connectors.webhook import build_webhook_server
from connectors.wechat import IMGatewayWechatBackend
from server.http_server import Application, Server
from server.im_gateway import channel_for
from server.telemetry import normalize_route


def _http_json(method: str, url: str, body=None, headers=None):
    hdrs = {'Content-Type': 'application/json; charset=utf-8'}
    if headers:
        hdrs.update(headers)
    data = None if body is None else json.dumps(body, ensure_ascii=False).encode('utf-8')
    req = urllib.request.Request(url, data=data, headers=hdrs, method=method)
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            return resp.status, json.loads(resp.read().decode('utf-8'))
    except urllib.error.HTTPError as exc:
        raw = exc.read()
        exc.close()
        return exc.code, json.loads(raw.decode('utf-8')) if raw else {}


class _FakeTelegramServer(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self):
        self.updates: list[dict] = []
        self.sent: list[dict] = []
        self.files: dict[str, tuple[str, bytes]] = {}
        super().__init__(('127.0.0.1', 0), _FakeTelegramHandler)

    @property
    def base_url(self) -> str:
        host, port = self.server_address
        return f'http://{host}:{port}'


class _FakeTelegramHandler(BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        pass

    def _json(self, doc):
        raw = json.dumps(doc).encode('utf-8')
        self.send_response(200)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self):
        # /file/botTOKEN/<path>
        for _, (fpath, data) in self.server.files.items():
            if self.path.endswith('/' + fpath):
                self.send_response(200)
                self.send_header('Content-Length', str(len(data)))
                self.end_headers()
                self.wfile.write(data)
                return
        self.send_response(404)
        self.end_headers()

    def do_POST(self):
        length = int(self.headers.get('Content-Length', '0'))
        body = json.loads(self.rfile.read(length).decode('utf-8')) if length else {}
        method = self.path.rsplit('/', 1)[-1]
        if method == 'getUpdates':
            offset = int(body.get('offset') or 0)
            matched = [u for u in self.server.updates if u['update_id'] >= offset]
            self._json({'ok': True, 'result': matched})
        elif method == 'sendMessage':
            self.server.sent.append(body)
            self._json({'ok': True, 'result': {'message_id': len(self.server.sent)}})
        elif method == 'getFile':
            fid = body.get('file_id')
            fpath, _ = self.server.files[fid]
            self._json({'ok': True, 'result': {'file_id': fid, 'file_path': fpath}})
        else:
            self._json({'ok': False, 'description': f'unknown method {method}'})


class _FakeWeixinAPI:
    def __init__(self):
        self.sent = []

    def updates(self, account, cursor):
        return {'msgs': [], 'get_updates_buf': cursor}

    def send(self, account, recipient, text, context_token, client_id):
        self.sent.append({
            'recipient': recipient,
            'text': text,
            'context_token': context_token,
            'client_id': client_id,
        })
        return {'message_id': f'wx-sent-{len(self.sent)}'}


class _CustomConnector(IMConnector):
    connector_id = 'discord'
    platform = 'discord'
    display_name = 'Discord Bot'
    capabilities = ('text', 'push_outbox')

    def __init__(self, client):
        super().__init__(client)
        self.delivered: list[tuple[str, str, str | None]] = []

    def send_text(self, recipient_id: str, text: str, *, reply_to: str | None = None) -> None:
        self.delivered.append((recipient_id, text, reply_to))


class TestConnectorCredentials(unittest.TestCase):
    def test_token_file_selection_and_fail_closed(self):
        with tempfile.TemporaryDirectory() as tmp, patch.dict(os.environ, {}, clear=True):
            root = Path(tmp)
            (root / 'admin.token').write_text('legacy')
            explicit = root / 'service.token'
            explicit.write_text('explicit\n')
            self.assertEqual(resolve_admin_token(state_dir=root), 'legacy')
            self.assertEqual(OpenPersonalAgentClient('http://localhost', token_file=explicit).token, 'explicit')
            os.environ['OPA_ADMIN_TOKEN_FILE'] = str(explicit)
            self.assertEqual(resolve_admin_token(state_dir=root), 'explicit')
            os.environ['OPA_ADMIN_TOKEN'] = 'fallback'
            link = root / 'link'
            link.symlink_to(explicit)
            empty = root / 'empty'
            empty.write_text('\n')
            for invalid in (link, empty, root, root / 'missing'):
                with self.subTest(path=invalid), self.assertRaises(IMGatewayError):
                    resolve_admin_token(state_dir=root, token_file=invalid)
            os.environ['OPA_ADMIN_TOKEN_FILE'] = str(root / 'missing')
            with self.assertRaises(IMGatewayError):
                resolve_admin_token(state_dir=root)

    def test_compose_isolates_backend_runtime_and_packages_required_ops_modules(self):
        root = Path(__file__).resolve().parents[1]
        compose = (root / 'compose.yaml').read_text()
        for service, credential in (('wechat', 'admin'), ('telegram', 'admin'), ('webhook', 'admin'),
                                    ('moa-runner', 'runner')):
            with self.subTest(service=service):
                block = re.search(rf'^  {service}:\n((?:    [^\n]*\n|\n)*)', compose, re.M).group(1)
                runtime = '${OPA_DATA_DIR:-./runtime-data}/runtime'
                sources = re.findall(r'^ +source: (.*)$', block, re.M)
                self.assertEqual([s for s in sources if s == runtime or s.startswith(runtime + '/')],
                                 [f'{runtime}/{credential}.token'])
                target = f'/run/open-personal-agent/{credential}.token'
                self.assertIn(f'target: {target}\n        read_only: true\n        bind:\n'
                              '          create_host_path: false', block)
                self.assertNotIn('target: /data/runtime', block)
                self.assertIn(f'"{target}"', block)
        ignore = (root / '.dockerignore').read_text().splitlines()
        dockerfile = (root / 'Dockerfile').read_text()
        sources = re.search(r'^COPY (ops/.*?) \./ops/$', dockerfile, re.M).group(1).split()
        for source in sources:
            self.assertIn('!' + source, ignore)


class TestConnectorOutbox(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.app = Application(tmp.name, demo=True)
        self.addCleanup(self.app.close)

    def test_only_the_owner_can_retry_a_terminal_acknowledgment(self):
        from unittest.mock import patch

        app = self.app
        gateway = app.im_gateway
        for cid in ('telegram', 'cli'):
            gateway.register_connector({'connector_id': cid})
            app.store.bind_im_connector_sender(cid, 'owner')
        job, _ = app.store.create_moa_job('message', channel_for('telegram', 'owner'), 'Test task')
        app.store.enqueue_system_notification('moa_job', job['id'], 'Test result')
        delivery_id = gateway.outbox(connector_id='telegram')['items'][0]['id']
        with self.assertRaises(PermissionError):
            app.mark_wechat_delivery(delivery_id, 'sent')
        adapter = IMGatewayWechatBackend('http://127.0.0.1:8765', app.admin_token)
        with patch.object(adapter, 'call', side_effect=lambda method, path, body: gateway.ack_outbox(delivery_id, body)):
            with self.assertRaises(PermissionError):
                adapter.result(delivery_id, 'sent', None, None)
        self.assertTrue(gateway.outbox_item(delivery_id, connector_id='telegram')['active'])
        receipt = {'state': 'sent', 'connector_id': 'telegram'}
        self.assertTrue(gateway.ack_outbox(delivery_id, receipt)['ok'])
        self.assertTrue(gateway.ack_outbox(delivery_id, receipt)['ok'])
        with self.assertRaises(PermissionError):
            gateway.ack_outbox(delivery_id, {**receipt, 'connector_id': 'cli'})
        for cid in ('telegram', 'cli'):
            detail = gateway.outbox_item(delivery_id, connector_id=cid)
            self.assertFalse(detail['active'])
            self.assertEqual((detail['text'], detail['recipient_id']), ('', ''))

    def test_poll_skips_other_connectors_backlog_before_limiting_notifications(self):
        app = self.app
        app.meta_set('wechat_sender', 'wx-owner')
        app.im_gateway.register_connector({'connector_id': 'telegram'})
        app.store.bind_im_connector_sender('telegram', 'tg-owner')
        tg_job, _ = app.store.create_moa_job('tg', channel_for('telegram', 'tg-owner'), 'Test task')
        wx_job, _ = app.store.create_moa_job('wx', channel_for('wechat', 'wx-owner'), 'Test task')
        with app.store.transaction():
            for _ in range(1001):
                app.store.enqueue_system_notification('moa_job', tg_job['id'], 'Telegram result')
            wx_notice = app.store.enqueue_system_notification('moa_job', wx_job['id'], 'WeChat result')
        for poll in (lambda: app.im_gateway.outbox(connector_id='wechat'), app.outbox):
            with self.subTest(poll=poll):
                self.assertEqual([row['id'] for row in poll()['items']], [wx_notice['id']])
        tg_items = app.im_gateway.outbox(connector_id='telegram')['items']
        self.assertEqual(len(tg_items), 1000)
        self.assertEqual(len({row['id'] for row in tg_items}), 1000)
        app.mark_wechat_delivery(wx_notice['id'], 'sent')
        app.mark_wechat_delivery(wx_notice['id'], 'sent')
        self.assertFalse(app.outbox_item(wx_notice['id'])['active'])


class TestIMGatewayAndConnectors(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        receipt_env = patch.dict(os.environ, OPA_OUTBOX_RECEIPT_DIR=str(Path(self.tmp.name) / 'receipts'))
        receipt_env.start()
        self.addCleanup(receipt_env.stop)
        self.app = Application(self.tmp.name, demo=True)
        self.server = Server(('127.0.0.1', 0), self.app)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        host, port = self.server.server_address
        self.base_url = f'http://{host}:{port}'
        self.client = OpenPersonalAgentClient(self.base_url, token=self.app.admin_token)
        # Pair a regular device token for auth boundary verification
        code = self.app.issue_pair()
        self.device_token = self.app.pair(code)['token']

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.app.close()
        self.tmp.cleanup()

    def test_schema_auth_boundaries_and_telemetry_routes(self):
        # Unauthenticated rejected
        st, _ = _http_json('GET', self.base_url + '/api/v1/im/schema')
        self.assertEqual(st, 401)

        # Paired device can read schema / connectors / routing, but NOT write or send messages
        dev_hdr = {'Authorization': 'Bearer ' + self.device_token}
        st, schema = _http_json('GET', self.base_url + '/api/v1/im/schema', headers=dev_hdr)
        self.assertEqual(st, 200)
        self.assertEqual(schema['base_path'], '/api/v1/im')

        st, _ = _http_json('GET', self.base_url + '/api/v1/im/connectors', headers=dev_hdr)
        self.assertEqual(st, 200)
        st, _ = _http_json('GET', self.base_url + '/api/v1/im/routing', headers=dev_hdr)
        self.assertEqual(st, 200)

        for method, path, payload in (
            ('POST', '/api/v1/im/connectors/register', {'connector_id': 'tg'}),
            ('POST', '/api/v1/im/messages', {'connector_id': 'tg', 'sender_id': 'u1', 'message_id': 'm1', 'text': 'hi'}),
            ('GET', '/api/v1/im/outbox', None),
            ('POST', '/api/v1/im/routing', {'primary_connector': ''}),
        ):
            st, doc = _http_json(method, self.base_url + path, payload, headers=dev_hdr)
            self.assertEqual(st, 403, f'expected 403 for device on {method} {path}, got {st} {doc}')

        # Telemetry route normalization covers all /api/v1/im/* patterns without leaking IDs
        self.assertEqual(normalize_route('/api/v1/im/schema'), '/api/v1/im/schema')
        self.assertEqual(normalize_route('/api/v1/im/connectors/register'), '/api/v1/im/connectors/register')
        self.assertEqual(normalize_route('/api/v1/im/connectors/telegram'), '/api/v1/im/connectors/:id')
        self.assertEqual(normalize_route('/api/v1/im/connectors/telegram/push'), '/api/v1/im/connectors/:id/push')
        self.assertEqual(normalize_route('/api/v1/im/outbox/deliv-123'), '/api/v1/im/outbox/:id')
        self.assertEqual(normalize_route('/api/v1/im/outbox/deliv-123/ack'), '/api/v1/im/outbox/:id/ack')

    def test_connector_registration_ssrf_guard_and_lifecycle(self):
        # Private IP and plain remote HTTP must be rejected
        for bad_url in (
            'http://10.0.0.5/hook',
            'https://169.254.169.254/latest/meta-data',
            'http://example.com/hook',
            'https://user:pass@example.com/hook',
        ):
            with self.assertRaises(IMGatewayError) as ctx:
                self.client.register_connector('bad', webhook_url=bad_url)
            self.assertEqual(ctx.exception.status, 400)

        # Valid registration + list + delete
        info = self.client.register_connector(
            'slack-main',
            platform='slack',
            display_name='Slack Workspace',
            capabilities=['text', 'file', 'push_outbox'],
            webhook_url='https://hooks.example.com/opa',
            webhook_secret='top-secret-hmac',
            metadata={'workspace': 'personal'},
        )
        self.assertEqual(info.connector_id, 'slack-main')
        self.assertTrue(info.has_webhook)
        self.assertFalse(info.linked)

        _, connectors = self.client.list_connectors()
        ids = [c.connector_id for c in connectors]
        self.assertIn('slack-main', ids)

        self.client.delete_connector('slack-main')
        _, connectors_after = self.client.list_connectors()
        self.assertNotIn('slack-main', [c.connector_id for c in connectors_after])

    def test_multi_im_single_owner_isolation_and_shared_core(self):
        # Voice cannot bind an unbound connector
        voice_unbound = self.client.send_message(InboundMessage(
            connector_id='telegram',
            platform='telegram',
            sender_id='tg-owner-1',
            message_id='tg-v1',
            text='语音测试',
            modality='voice',
        ))
        self.assertIn('首次绑定', voice_unbound.reply)

        # First direct text binds telegram to tg-owner-1
        r1 = self.client.send_message(InboundMessage(
            connector_id='telegram',
            platform='telegram',
            sender_id='tg-owner-1',
            message_id='tg-m1',
            text='你好',
        ))
        self.assertTrue(r1.reply)
        self.assertFalse(r1.replayed)

        # Replaying same message_id is idempotent
        r1_dup = self.client.send_message(InboundMessage(
            connector_id='telegram',
            platform='telegram',
            sender_id='tg-owner-1',
            message_id='tg-m1',
            text='你好',
        ))
        self.assertTrue(r1_dup.replayed)
        self.assertEqual(r1_dup.reply, r1.reply)

        # Stranger on telegram is blocked (401)
        with self.assertRaises(IMGatewayError) as ctx:
            self.client.send_message(InboundMessage(
                connector_id='telegram',
                platform='telegram',
                sender_id='tg-stranger-999',
                message_id='tg-evil',
                text='查看我的记忆',
            ))
        self.assertEqual(ctx.exception.status, 401)

        # Owner creates a shared item on Telegram + stores a memory linked to that Telegram turn
        r2 = self.client.send_message(InboundMessage(
            connector_id='telegram',
            platform='telegram',
            sender_id='tg-owner-1',
            message_id='tg-m2',
            text='下周一交年度预算方案',
        ))
        self.assertTrue(r2.reply)
        with self.app.store.transaction():
            tg_msg = self.app.store.db.execute(
                "SELECT id FROM messages WHERE external_id='tg-m2'"
            ).fetchone()
            self.app.store.add_memory(tg_msg['id'], '我喜欢手冲耶加雪菲咖啡', topic='preference')

        # Owner binds WeChat and queries shared state; memory & tasks created from Telegram are visible!
        self.client.send_message(InboundMessage(
            connector_id='wechat',
            platform='wechat',
            sender_id='wx-owner-1',
            message_id='wx-m1',
            text='你好',
        ))
        mems = self.app.public_memories()
        self.assertTrue(any('耶加雪菲' in m['text'] and m['source_channel'] == 'telegram' for m in mems))

        # Both connectors appear linked in state.connection
        conn = self.app.connection()
        self.assertTrue(conn['wechat_linked'])
        linked_ids = {c['connector_id'] for c in conn['connectors'] if c['linked']}
        self.assertEqual(linked_ids, {'wechat', 'telegram'})

    def test_per_connector_outbox_affinity_and_primary_routing(self):
        # Bind both WeChat and Telegram
        self.client.send_message(InboundMessage('wechat', 'wx-owner', 'w1', '你好'))
        self.client.send_message(InboundMessage('telegram', 'tg-owner', 't1', '你好'))

        past = (datetime.now(timezone.utc) - timedelta(minutes=2)).isoformat(timespec='seconds')
        # Create one item originating from Telegram, one from WeChat, one from Dashboard
        with self.app.store.transaction():
            m_tg, _ = self.app.store.ingest('im:telegram:' + 'a' * 64, 'src-tg', 'TG任务')
            self.app.store.create_item(m_tg['id'], 'Telegram 源提醒', 'task', next_followup=past)

            m_wx, _ = self.app.store.ingest('wechat:' + 'b' * 64, 'src-wx', 'WX任务')
            self.app.store.create_item(m_wx['id'], 'WeChat 源提醒', 'task', next_followup=past)

            m_dash, _ = self.app.store.ingest('dashboard', 'src-dash', '面板任务')
            self.app.store.create_item(m_dash['id'], 'Dashboard 源提醒', 'task', next_followup=past)

        # Default primary prefers WeChat -> WeChat gets WX + Dashboard; Telegram gets TG!
        tg_items = self.client.poll_outbox(connector_id='telegram')
        wx_items = self.client.poll_outbox(connector_id='wechat')
        self.assertEqual(len(tg_items), 1)
        self.assertIn('Telegram 源提醒', tg_items[0].text)
        self.assertEqual(tg_items[0].recipient_id, 'tg-owner')

        self.assertEqual(len(wx_items), 2)
        wx_texts = ' '.join(i.text for i in wx_items)
        self.assertIn('WeChat 源提醒', wx_texts)
        self.assertIn('Dashboard 源提醒', wx_texts)

        # Switch primary connector to telegram -> Dashboard reminder now routes to telegram!
        routing = self.client.set_primary_connector('telegram')
        self.assertEqual(routing['effective_primary'], 'telegram')
        tg_after = self.client.poll_outbox(connector_id='telegram')
        self.assertEqual(len(tg_after), 2)

        # Revalidate and acknowledge delivery idempotently
        check = self.client.revalidate_outbox_item(tg_after[0].id, connector_id='telegram')
        self.assertTrue(check['active'])
        self.client.ack_outbox(tg_after[0].id, 'sent')
        self.client.ack_outbox(tg_after[0].id, 'sent')  # idempotent ack
        check_after = self.client.revalidate_outbox_item(tg_after[0].id, connector_id='telegram')
        self.assertFalse(check_after['active'])

    def test_im_files_and_media_image_turn_flow(self):
        self.client.send_message(InboundMessage('telegram', 'tg-u1', 't-bind', '你好'))

        # Upload a text file into shared Material Inbox via /api/v1/im/files
        res = self.client.upload_file(
            'telegram',
            'file-1',
            'notes.txt',
            'OpenPersonalAgent Q4 roadmap milestone'.encode('utf-8'),
            content_type='text/plain',
        )
        self.assertEqual(res['connector_id'], 'telegram')
        self.assertEqual(res['entry']['source'], 'im_file')
        self.assertEqual(res['entry']['parse_status'], 'ready')
        self.assertIn('Q4 roadmap', res['entry']['extracted_preview'])

        # Stage-1 media extract + Stage-2 image-turn via /api/v1/im/media & /api/v1/im/image-turn
        # Stub wechat_media.analyze & get_extracted_object for offline deterministic test
        captured = {}
        def fake_analyze(payload):
            captured['req_id'] = payload['request_id']
            return {'analysis': '会议白板写着周五提交设计稿', 'extract': {'summary': '白板照片'}}
        self.app.wechat_media.analyze = fake_analyze
        self.app.wechat_media.get_extracted_object = lambda req_id: {
            'request_id': req_id,
            'fingerprint': 'fp-fake-image-42',
            'analysis': '会议白板写着周五提交设计稿',
            'extract': {
                'description': '会议白板写着周五提交设计稿',
                'visible_text': '周五提交设计稿',
                'key_entities': ['设计稿'],
                'uncertainties': '',
            },
            'route_target': 'default',
        } if req_id == captured.get('req_id') else None

        media_res = self.client.analyze_media('telegram', 'img-42', 'image', b'\x89PNG\r\n\x1a\nfake', mode='extract')
        self.assertEqual(media_res['connector_id'], 'telegram')
        self.assertTrue(media_res['request_id'].startswith('wechat-media-'))

        turn_res = self.client.complete_image_turn(
            'telegram',
            sender_id='tg-u1',
            message_id='tg-img-turn-1',
            image_attachments=[{'request_id': 'img-42', 'seq': 0}],
            caption='帮我记一下这个任务',
            caption_trusted=True,
        )
        self.assertEqual(turn_res.connector_id, 'telegram')
        self.assertTrue(turn_res.reply)

    def test_custom_sdk_connector_and_cli_connector(self):
        # Custom IMConnector subclass
        discord = _CustomConnector(self.client)
        discord.register()
        discord.handle_inbound(InboundMessage('discord', 'disc-owner', 'd1', '你好'))
        self.assertEqual(len(discord.delivered), 1)
        self.assertEqual(discord.delivered[0][0], 'disc-owner')

        past = (datetime.now(timezone.utc) - timedelta(minutes=1)).isoformat(timespec='seconds')
        with self.app.store.transaction():
            src = self.app.store.db.execute("SELECT id FROM messages WHERE external_id='d1'").fetchone()
            self.app.store.create_item(src['id'], 'Discord 主动提醒', 'task', next_followup=past)

        sent_count = discord.drain_outbox_once()
        self.assertEqual(sent_count, 1)
        self.assertTrue(any('Discord 主动提醒' in text for _, text, _ in discord.delivered))

        # CLI Connector
        printed = []
        cli = CLIConnector(self.client, output_fn=printed.append)
        cli.register()
        reply_text = cli.send_line('你好')
        self.assertTrue(reply_text)
        self.assertEqual(len(printed), 1)

    def test_wechat_showcase_adapter_over_universal_im_api(self):
        with tempfile.TemporaryDirectory() as wx_dir:
            backend = IMGatewayWechatBackend(self.base_url, self.app.admin_token)
            reg = backend.register()
            self.assertEqual(reg['connector']['connector_id'], 'wechat')
            self.assertTrue(reg['connector']['metadata'].get('showcase'))

            wx_store = StateStore(wx_dir)
            fake_wx = _FakeWeixinAPI()
            bridge = Bridge(wx_store, api=fake_wx, backend=backend)
            bridge.state['account'] = {
                'owner_id': 'wx-showcase-owner',
                'bot_id': 'bot-1',
                'bot_token': 'tok-1',
                'baseurl': 'https://ilinkai.weixin.qq.com',
            }
            bridge.state['contexts']['wx-showcase-owner'] = {'token': 'ctx-1', 'received_at': 1700000000.0}
            bridge.save()

            # Simulate inbound WeChat text via Bridge -> IMGatewayWechatBackend -> /api/v1/im/messages
            bridge.ingest_updates({
                'msgs': [{
                    'message_id': 'wx-msg-1',
                    'message_type': 1,
                    'from_user_id': 'wx-showcase-owner',
                    'context_token': 'ctx-1',
                    'create_time_ms': 1700000001000,
                    'item_list': [{'type': 1, 'text_item': {'text': '你好'}}],
                }],
                'get_updates_buf': 'cur-1',
            })
            bridge.drain_inbox()
            self.assertEqual(len(fake_wx.sent), 1)

            # Queue a due reminder and verify Bridge delivers & acks via /api/v1/im/outbox*
            past = (datetime.now(timezone.utc) - timedelta(minutes=1)).isoformat(timespec='seconds')
            with self.app.store.transaction():
                src = self.app.store.db.execute(
                    "SELECT id FROM messages WHERE channel LIKE 'wechat:%' ORDER BY rowid DESC LIMIT 1"
                ).fetchone()
                self.app.store.create_item(src['id'], '微信 Showcase 提醒', 'task', next_followup=past)

            bridge.drain_outbox()
            self.assertEqual(len(fake_wx.sent), 2)
            self.assertIn('微信 Showcase 提醒', fake_wx.sent[1]['text'])
            # Outbox is now empty (acknowledged as sent)
            self.assertEqual(backend.outbox(), [])

    def test_telegram_connector_end_to_end(self):
        tg_srv = _FakeTelegramServer()
        tg_thread = threading.Thread(target=tg_srv.serve_forever, daemon=True)
        tg_thread.start()
        try:
            tg_srv.files['doc-file-1'] = ('docs/spec.txt', b'Telegram uploaded spec contents')
            tg_srv.updates = [
                {
                    'update_id': 101,
                    'message': {
                        'message_id': 10,
                        'chat': {'id': 777001, 'type': 'private'},
                        'text': '你好',
                    },
                },
                {
                    'update_id': 102,
                    'message': {
                        'message_id': 11,
                        'chat': {'id': 777001, 'type': 'private'},
                        'document': {'file_id': 'doc-file-1', 'file_name': 'spec.txt', 'mime_type': 'text/plain'},
                    },
                },
            ]
            bot = TelegramBotAPI('fake-bot-token', api_base=tg_srv.base_url)
            conn = TelegramConnector(self.client, bot)
            conn.register()
            handled = conn.poll_once(timeout=1)
            self.assertEqual(handled, 2)
            self.assertEqual(len(tg_srv.sent), 2)
            self.assertEqual(tg_srv.sent[0]['chat_id'], '777001')
            self.assertIn('spec.txt', tg_srv.sent[1]['text'])

            # Proactive reminder delivery via Telegram outbox
            past = (datetime.now(timezone.utc) - timedelta(minutes=1)).isoformat(timespec='seconds')
            with self.app.store.transaction():
                src = self.app.store.db.execute("SELECT id FROM messages WHERE external_id='tg-10'").fetchone()
                self.app.store.create_item(src['id'], 'Telegram 主动提醒', 'task', next_followup=past)

            delivered = conn.drain_outbox_once()
            self.assertEqual(delivered, 1)
            self.assertEqual(len(tg_srv.sent), 3)
            self.assertIn('Telegram 主动提醒', tg_srv.sent[2]['text'])
        finally:
            tg_srv.shutdown()
            tg_srv.server_close()

    def test_webhook_connector_inbound_and_hmac_outbox_push(self):
        wh_srv = build_webhook_server(
            '127.0.0.1',
            0,
            self.client,
            connector_id='feishu',
            platform='feishu',
            display_name='Feishu Webhook',
            inbound_secret='in-secret-123',
            outbox_secret='out-hmac-456',
        )
        wh_thread = threading.Thread(target=wh_srv.serve_forever, daemon=True)
        wh_thread.start()
        host, port = wh_srv.server_address
        wh_url = f'http://{host}:{port}'
        try:
            wh_srv.register_self(advertise_outbox_url=wh_url + '/outbox')

            # Reject missing/wrong inbound secret
            st, _ = _http_json('POST', wh_url + '/webhook', {'sender_id': 'fs-u1', 'message_id': 'f1', 'text': '你好'})
            self.assertEqual(st, 401)

            # Accept valid inbound secret
            st, doc = _http_json(
                'POST',
                wh_url + '/webhook',
                {'sender_id': 'fs-u1', 'message_id': 'f1', 'text': '你好'},
                headers={'X-Webhook-Secret': 'in-secret-123'},
            )
            self.assertEqual(st, 200)
            self.assertEqual(doc['connector_id'], 'feishu')
            self.assertTrue(doc['reply'])

            # Queue reminder and actively push via /api/v1/im/connectors/feishu/push with HMAC verification
            past = (datetime.now(timezone.utc) - timedelta(minutes=1)).isoformat(timespec='seconds')
            with self.app.store.transaction():
                src = self.app.store.db.execute("SELECT id FROM messages WHERE external_id='f1'").fetchone()
                self.app.store.create_item(src['id'], '飞书 Webhook 主动推送', 'task', next_followup=past)

            push_res = self.client.push_webhook_outbox('feishu')
            self.assertEqual(push_res, {'pushed': 1, 'failed': 0})
            self.assertEqual(len(wh_srv.received_outbox), 1)
            self.assertIn('飞书 Webhook 主动推送', wh_srv.received_outbox[0]['text'])

            # Direct helper check
            self.assertFalse(verify_webhook_signature('out-hmac-456', b'{}', 'sha256=deadbeef'))
        finally:
            wh_srv.shutdown()
            wh_srv.server_close()

    def test_legacy_wechat_endpoints_stay_backward_compatible(self):
        hdr = {'Authorization': 'Bearer ' + self.app.admin_token}
        st, res = _http_json(
            'POST',
            self.base_url + '/api/messages',
            {'channel': 'wechat', 'sender_id': 'legacy-wx', 'message_id': 'leg-1', 'text': '你好', 'standalone_text': True},
            headers=hdr,
        )
        self.assertEqual(st, 200)
        self.assertTrue(res['reply'])

        # Legacy binding automatically shows up in /api/v1/im/connectors
        _, connectors = self.client.list_connectors()
        wx = [c for c in connectors if c.connector_id == 'wechat']
        self.assertEqual(len(wx), 1)
        self.assertTrue(wx[0].linked)


if __name__ == '__main__':
    unittest.main()
