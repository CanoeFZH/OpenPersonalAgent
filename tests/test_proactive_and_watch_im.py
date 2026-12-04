"""IM-agnostic Proactive Engine & Watch Radar tests covering Codex R1 #1, #3, #4, #5, #6, #7, and P2."""
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
import hashlib
import hmac
from http.server import BaseHTTPRequestHandler, HTTPServer
import io
import json
import os
from pathlib import Path
import socket
import tempfile
import threading
import unittest
from unittest.mock import patch
import urllib.error
import urllib.request
from zoneinfo import ZoneInfo

from bridge.wechat_bridge import Bridge, StateStore
from connectors.cli.repl import CLIConnector
from connectors.sdk import IMConnector, IMGatewayError, InboundMessage, OpenPersonalAgentClient
from connectors.telegram.connector import TelegramConnector
from connectors.webhook.server import WebhookBridgeServer
from server import harnesses as harness_mod
from server import im_gateway
from server import telemetry
from server.http_server import Application, Server
from server.store import Store

SHANGHAI = ZoneInfo('Asia/Shanghai')
OWNER = 'single-local-owner'


def _sha256(s: str) -> str:
    return hashlib.sha256(s.encode('utf-8')).hexdigest()


def _http_json(base_url, method, path, body=None, token=None):
    data = json.dumps(body).encode('utf-8') if body is not None else None
    headers = {}
    if token:
        headers['Authorization'] = 'Bearer ' + token
    if data is not None:
        headers['Content-Type'] = 'application/json'
    req = urllib.request.Request(base_url + path, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            return resp.status, json.loads(resp.read().decode('utf-8'))
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode('utf-8')
        exc.close()
        return exc.code, json.loads(raw)


class _DummyConnector(IMConnector):
    connector_id = 'telegram'
    platform = 'telegram'
    display_name = 'Telegram'
    capabilities = ('text', 'push_outbox')

    def __init__(self, client, *, send_fn=None):
        super().__init__(client, connector_id='telegram')
        self.sent = []
        self._send_fn = send_fn

    def send_text(self, recipient_id: str, text: str, *, reply_to=None) -> None:
        if self._send_fn is not None:
            self._send_fn(recipient_id, text)
        self.sent.append((recipient_id, text))

    def poll_inbound(self, timeout: float = 1.0):
        return ()


class TestProactiveAndWatchIM(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        receipt_env = patch.dict(os.environ, OPA_OUTBOX_RECEIPT_DIR=str(Path(self.tmp.name) / 'receipts'))
        receipt_env.start()
        self.addCleanup(receipt_env.stop)
        self.now_dt = datetime(2026, 4, 20, 14, 0, tzinfo=SHANGHAI)
        self.app = Application(self.tmp.name, demo=True, now=lambda: self.now_dt)
        self.server = Server(('127.0.0.1', 0), self.app)
        self.port = self.server.server_address[1]
        self.base_url = f'http://127.0.0.1:{self.port}'
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.admin = self.app.admin_token
        self.client = OpenPersonalAgentClient(self.base_url, token=self.admin)

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.app.close()
        self.tmp.cleanup()

    def _bind_connector(self, cid, platform, sender_id, *, capabilities=None, webhook_url='', webhook_secret=''):
        self.app.im_gateway.register_connector({
            'connector_id': cid,
            'platform': platform,
            'display_name': platform.title(),
            'capabilities': capabilities or ['text', 'push_outbox'],
            **({'webhook_url': webhook_url} if webhook_url else {}),
            **({'webhook_secret': webhook_secret} if webhook_secret else {}),
        })
        self.app.store.bind_im_connector_sender(cid, sender_id, touch_message=True)
        return im_gateway.channel_for(cid, sender_id)

    def _create_proactive_l2(self, *, source_channel, topic_key='topic:a', kind='followup_draft', text='Follow up', dedupe='dk1'):
        now_utc = self.now_dt.astimezone(timezone.utc).isoformat(timespec='seconds')
        act = self.app.store.create_proactive_action(
            topic_key=topic_key, kind=kind, tier='L2', status='pending_delivery',
            title='Title', result_text=text, dedupe_key=dedupe,
            evidence_ids=['ev1'], source_channel=source_channel, now_iso=now_utc,
        )
        d = self.app.store.create_proactive_delivery(
            action_id=act['id'], topic_key=topic_key, text=text, now_iso=now_utc,
        )
        return act, d

    def test_p0_1_im_proactive_affinity_blocks_rebound_sender_and_allows_system_watch(self):
        tg_ch_a = self._bind_connector('telegram', 'telegram', 'tg-user-A')
        self._bind_connector('wechat', 'wechat', 'wx-owner-1')
        self.app.store.set_im_primary_connector('wechat')
        self.app.store.update_proactive_config(level='balanced', max_l2_per_day=2)

        # Private IM-originated action for tg-user-A
        _, d_priv = self._create_proactive_l2(
            source_channel=tg_ch_a, topic_key='topic:priv', text='Secret private draft A', dedupe='dk-priv-a',
        )
        # System Watch alert (source_channel='watch')
        _, d_watch = self._create_proactive_l2(
            source_channel='watch', topic_key='watch:entity:deepseek', kind='watch_alert',
            text='DeepSeek V4 released', dedupe='dk-watch-sys',
        )

        # 1) Remove push_outbox from telegram -> private delivery held, zero leak, zero quota
        self.app.im_gateway.register_connector({
            'connector_id': 'telegram', 'platform': 'telegram', 'display_name': 'TG',
            'capabilities': ['text'],
        })
        check_tg = self.app.im_gateway.outbox_item(d_priv['id'], connector_id='telegram')
        check_wx = self.app.im_gateway.outbox_item(d_priv['id'], connector_id='wechat')
        self.assertFalse(check_tg['active'])
        self.assertEqual(check_tg['text'], '')
        self.assertEqual(check_tg['recipient_id'], '')
        self.assertFalse(check_wx['active'])
        self.assertEqual(self.app.store.proactive_quota_state(self.now_dt)['day_used'], 0)

        # 2) Delete & recreate telegram for a DIFFERENT sender B -> still zero leak, zero quota!
        self.app.im_gateway.delete_connector('telegram')
        self._bind_connector('telegram', 'telegram', 'tg-user-B')
        self.app.store.set_im_primary_connector('telegram')
        check_b = self.app.im_gateway.outbox_item(d_priv['id'], connector_id='telegram')
        self.assertFalse(check_b['active'])
        self.assertEqual(check_b['text'], '')
        self.assertEqual(check_b['recipient_id'], '')
        self.assertEqual(self.app.store.proactive_quota_state(self.now_dt)['day_used'], 0)

        # 3) System Watch alert DOES reach the current eligible primary ('telegram'), while private stays hidden!
        out_b = self.app.im_gateway.outbox(connector_id='telegram')['items']
        self.assertNotIn(d_priv['id'], [x['id'] for x in out_b])
        self.assertIn(d_watch['id'], [x['id'] for x in out_b])
        self.assertEqual(next(x['kind'] for x in out_b if x['id'] == d_watch['id']), 'watch_alert')
        self.assertEqual(self.app.store.proactive_quota_state(self.now_dt)['day_used'], 1)
        auth_w = self.app.im_gateway.outbox_item(d_watch['id'], connector_id='telegram')
        self.assertTrue(auth_w['active'])
        self.assertEqual(auth_w['recipient_id'], 'tg-user-B')
        self.assertTrue(auth_w['attempt_id'].startswith('att-'))

    def test_p1_3_persisted_attempt_ack_survives_primary_switch_and_rejects_invalid_acks(self):
        self._bind_connector('telegram', 'telegram', 'tg-owner')
        self._bind_connector('wechat', 'wechat', 'wx-owner')
        self.app.store.set_im_primary_connector('telegram')
        self.app.store.update_proactive_config(level='balanced', max_l2_per_day=2)

        _, d_sys = self._create_proactive_l2(
            source_channel='proactive', topic_key='topic:sys', text='Daily summary', dedupe='dk-p1-3',
        )

        # Omitted connector_id on GET outbox & outbox_item is strictly read-only preview
        preview_list = self.app.im_gateway.outbox(connector_id=None)['items']
        p_row = [x for x in preview_list if x['id'] == d_sys['id']][0]
        self.assertTrue(p_row.get('preview'))
        self.assertFalse(p_row['authorized'])
        preview_item = self.app.im_gateway.outbox_item(d_sys['id'], connector_id=None)
        self.assertFalse(preview_item['active'])
        self.assertTrue(preview_item.get('preview'))

        # Pre-dispatch sent/uncertain ACK rejected; blank or omitted connector_id rejected!
        for bad_payload in (
            {'state': 'sent'},
            {'state': 'sent', 'connector_id': ''},
            {'state': 'sent', 'connector_id': 'telegram'},
            {'state': 'uncertain', 'error': 'net', 'connector_id': 'telegram'},
        ):
            st, _ = _http_json(self.base_url, 'POST', f'/api/v1/im/outbox/{d_sys["id"]}/ack', bad_payload, self.admin)
            self.assertEqual(st, 401, f'Expected 401 for {bad_payload}, got {st}')
        self.assertEqual(self.app.store.proactive_quota_state(self.now_dt)['day_used'], 0)

        # Authorize on telegram -> persists attempt_id + dispatch_connector_id='telegram'
        auth = self.app.im_gateway.outbox_item(d_sys['id'], connector_id='telegram')
        self.assertTrue(auth['active'])
        att_id = auth['attempt_id']

        # Switch primary to wechat AFTER dispatch!
        self.app.store.set_im_primary_connector('wechat')

        # Competing connector (wechat) and wrong attempt_id are rejected
        st_comp, _ = _http_json(
            self.base_url, 'POST', f'/api/v1/im/outbox/{d_sys["id"]}/ack',
            {'state': 'sent', 'connector_id': 'wechat', 'attempt_id': att_id}, self.admin,
        )
        self.assertEqual(st_comp, 401)
        st_stale, _ = _http_json(
            self.base_url, 'POST', f'/api/v1/im/outbox/{d_sys["id"]}/ack',
            {'state': 'sent', 'connector_id': 'telegram', 'attempt_id': 'att-wrong'}, self.admin,
        )
        self.assertEqual(st_stale, 401)

        # Original sending connector (telegram) settles cleanly AFTER primary switch + idempotent retry!
        st_ok, _ = _http_json(
            self.base_url, 'POST', f'/api/v1/im/outbox/{d_sys["id"]}/ack',
            {'state': 'sent', 'connector_id': 'telegram', 'attempt_id': att_id}, self.admin,
        )
        self.assertEqual(st_ok, 200)
        st_retry, _ = _http_json(
            self.base_url, 'POST', f'/api/v1/im/outbox/{d_sys["id"]}/ack',
            {'state': 'sent', 'connector_id': 'telegram', 'attempt_id': att_id}, self.admin,
        )
        self.assertEqual(st_retry, 200)

    def test_proactive_ack_requires_the_winning_attempt_on_both_routes(self):
        channel = self._bind_connector('wechat', 'wechat', 'wx-owner')
        self.app.store.update_proactive_config(level='balanced', max_l2_per_day=2)
        _, delivery = self._create_proactive_l2(source_channel=channel)
        did = delivery['id']
        auth = self.app.im_gateway.outbox_item(did, connector_id='wechat')
        attempt = auth['attempt_id']
        self.assertTrue(attempt)
        self.assertFalse(self.app.im_gateway.outbox_item(did, connector_id='wechat')['attempt_id'])
        routes = (
            (f'/api/v1/im/outbox/{did}/ack', {'state': 'sent', 'connector_id': 'wechat'}),
            (f'/api/outbox/{did}/result', {'state': 'sent'}),
        )
        for path, payload in routes:
            with self.subTest(path=path):
                self.assertEqual(_http_json(self.base_url, 'POST', path, payload, self.admin)[0], 401)
                self.assertEqual(self.app.store.get_proactive_delivery_with_action(did)[0]['status'], 'dispatched')
        for path, payload in routes:
            with self.subTest(path=path):
                payload = {**payload, 'attempt_id': attempt}
                self.assertEqual(_http_json(self.base_url, 'POST', path, payload, self.admin)[0], 200)

    def test_undo_target_and_route_discovery(self):
        for base in ('/api/proactive', '/api/v1/im/proactive'):
            with self.subTest(base=base):
                path = base + '/actions/P-001/undo'
                self.assertEqual(_http_json(self.base_url, 'POST', path, {'action_id': 'P-002'}, self.admin)[0], 400)
                self.assertEqual(_http_json(self.base_url, 'POST', path, {'action_id': None}, self.admin)[0], 400)
                # An equivalent normalized target reaches the store (no such effect in a fresh database).
                self.assertEqual(_http_json(self.base_url, 'POST', path, {'action_id': 'p1'}, self.admin)[0], 404)
                status, result = _http_json(self.base_url, 'POST', base + '/undo', {}, self.admin)
                self.assertEqual(status, 200)
                self.assertFalse(result['undone'])
        status, schema = _http_json(self.base_url, 'GET', '/api/v1/im/schema', token=self.admin)
        self.assertEqual(status, 200)
        routes = {(ep['method'], ep['path']) for ep in schema['endpoints']}
        for suffix in ('proactive/actions/:action_id/undo', 'watch/topics/:topic_key/mute', 'watch/topics/:topic_key/unmute'):
            self.assertIn(('POST', '/api/v1/im/' + suffix), routes)

    def test_role_tokens_cannot_overlap_at_boot(self):
        paired = self.app.pair(self.app.issue_pair())['token']
        for kwargs in ({'metrics_token': self.admin}, {'metrics_token': paired}, {'runner_token': paired}):
            with self.subTest(role=list(kwargs)), self.assertRaisesRegex(ValueError, 'token'):
                Application(self.tmp.name, demo=True, **kwargs)

    def test_sdk_interrupted_send_replays_uncertain_without_a_second_transmission(self):
        self._bind_connector('telegram', 'telegram', 'owner')
        notice = self.app.store.enqueue_system_notification('notice', 'n1', 'Reminder')
        other = _DummyConnector(self.client)

        def interrupt_send(recipient, text):
            # A second process must not settle the temporary uncertain receipt while this send is active.
            self.assertEqual(other.drain_outbox_once(), 0)
            self.assertTrue(self.client.revalidate_outbox_item(notice['id'], connector_id='telegram')['active'])
            raise SystemExit

        with self.assertRaises(SystemExit):
            _DummyConnector(self.client, send_fn=interrupt_send).drain_outbox_once()
        self.assertEqual(other.drain_outbox_once(), 0)
        self.assertEqual(other.sent, [])
        self.assertEqual(self.app.store.list_system_notifications()[0]['status'], 'uncertain')

    def test_p1_4_non_starving_pagination_watch_admission_and_owner_wide_quota_race(self):
        wx_ch = self._bind_connector('wechat', 'wechat', 'wx-owner')
        tg_ch = self._bind_connector('telegram', 'telegram', 'tg-owner')
        self.app.store.update_proactive_config(level='balanced', max_l2_per_day=2)

        # More than ten full pages of foreign deliveries must not hide the next local delivery.
        wx_ids = []
        with self.app.store.transaction():
            for i in range(500):
                _, d = self._create_proactive_l2(
                    source_channel=wx_ch, topic_key=f'topic:wx:{i}', text=f'WX item {i}', dedupe=f'dk-wx-{i}',
                )
                wx_ids.append(d['id'])
        _, d_tg = self._create_proactive_l2(
            source_channel=tg_ch, topic_key='topic:tg', text='Telegram follow-up', dedupe='dk-tg',
        )

        tg_out = self.app.im_gateway.outbox(connector_id='telegram')['items']
        self.assertEqual([x['id'] for x in tg_out], [d_tg['id']])
        with self.app.store.read_connection() as conn:
            statuses = {
                r['id']: r['status']
                for r in conn.execute('SELECT id, status FROM proactive_deliveries').fetchall()
            }
        for wid in wx_ids:
            self.assertEqual(statuses[wid], 'pending', 'Foreign WeChat delivery must stay untouched!')

        # Unroutable pending row (deleted connector) does NOT suppress Watch quota admission!
        del_ch = self._bind_connector('slack', 'slack', 'slack-u1')
        self._create_proactive_l2(source_channel=del_ch, topic_key='topic:slack', text='Orphan', dedupe='dk-orphan')
        self.app.im_gateway.delete_connector('slack')
        # Count with route_resolver excludes unroutable slack pending row
        q_with_resolver = self.app.store.proactive_quota_state(
            self.now_dt, include_pending=True, route_resolver=self.app.im_gateway._proactive_route_resolver,
        )
        q_without_resolver = self.app.store.proactive_quota_state(self.now_dt, include_pending=True)
        self.assertEqual(q_without_resolver['day_used'] - q_with_resolver['day_used'], 1)

        # Concurrent race across TWO independent Store instances with max_l2_per_day=1:
        # 1 Watch alert + 1 ordinary proactive alert -> EXACTLY ONE authorization succeeds!
        with tempfile.TemporaryDirectory() as rtmp:
            db_path = Path(rtmp) / 'race.sqlite3'
            s1 = Store(db_path, OWNER)
            s2 = Store(db_path, OWNER)
            try:
                s1.update_proactive_config(level='balanced', max_l2_per_day=1)
                now_utc = self.now_dt.astimezone(timezone.utc).isoformat(timespec='seconds')
                a1 = s1.create_proactive_action(
                    topic_key='watch:entity:deepseek', kind='watch_alert', tier='L2', status='pending_delivery',
                    title='DS', result_text='DS release', dedupe_key='race-1', evidence_ids=['e1'],
                    source_channel='watch', now_iso=now_utc,
                )
                d1 = s1.create_proactive_delivery(action_id=a1['id'], topic_key='watch:entity:deepseek', text='DS', now_iso=now_utc)
                a2 = s1.create_proactive_action(
                    topic_key='topic:ord', kind='followup_draft', tier='L2', status='pending_delivery',
                    title='Task', result_text='Followup', dedupe_key='race-2', evidence_ids=['e2'],
                    source_channel='proactive', now_iso=now_utc,
                )
                d2 = s1.create_proactive_delivery(action_id=a2['id'], topic_key='topic:ord', text='F', now_iso=now_utc)

                barrier = threading.Barrier(2)

                def _auth(store_obj, did):
                    barrier.wait()
                    return store_obj.authorize_proactive_delivery(
                        did, now=self.now_dt, connector_id='telegram', recipient_id='tg-1',
                    )['active']

                with ThreadPoolExecutor(max_workers=2) as pool:
                    f1 = pool.submit(_auth, s1, d1['id'])
                    f2 = pool.submit(_auth, s2, d2['id'])
                    wins = [f1.result(), f2.result()]
                self.assertEqual(sum(1 for w in wins if w), 1, f'Expected exactly 1 winner, got {wins}')
            finally:
                s1.close()
                s2.close()

    def test_p1_5_revalidated_payload_lost_ack_replay_cli_guard_and_webhook_ssrf(self):
        tg_ch = self._bind_connector('telegram', 'telegram', 'tg-owner-1')
        self.app.store.set_im_primary_connector('telegram')
        self.app.store.update_proactive_config(level='balanced', max_l2_per_day=2)

        _, d = self._create_proactive_l2(
            source_channel='watch', topic_key='watch:entity:qwen', kind='watch_alert',
            text='Fresh revalidated text', dedupe='dk-p1-5',
        )

        # 1) SDK uses revalidated text/recipient + replays lost ACK without re-sending!
        ack_calls = []
        orig_ack = self.client.ack_outbox

        def _flaky_ack(delivery_id, state, *, error=None, connector_id=None, attempt_id=None):
            ack_calls.append((delivery_id, state, attempt_id))
            if len(ack_calls) == 1:
                raise IMGatewayError('transient ack drop', uncertain=True, code='network_error')
            return orig_ack(delivery_id, state, error=error, connector_id=connector_id, attempt_id=attempt_id)

        conn = _DummyConnector(self.client)
        with patch.object(self.client, 'ack_outbox', side_effect=_flaky_ack):
            conn.drain_outbox_once()
            self.assertEqual(len(conn.sent), 1)
            self.assertEqual(conn.sent[0], ('tg-owner-1', 'Fresh revalidated text'))
            restarted = _DummyConnector(self.client)
            restarted.drain_outbox_once()
            self.assertEqual(restarted.sent, [])
            self.assertEqual(len(conn.sent), 1)
            self.assertEqual(len(ack_calls), 2)
            self.assertTrue(ack_calls[0][2].startswith('att-'))

        # 2) CLI connector refuses mismatched recipient_id without printing
        cli = CLIConnector(self.client, sender_id='local-owner')
        with patch('sys.stdout', new_callable=io.StringIO) as buf:
            with self.assertRaises(PermissionError):
                cli.send_text('other-user', 'should never print')
            self.assertEqual(buf.getvalue(), '')

        # 3) Webhook push: revalidates, pins loopback, handles 200 / 3xx / 4xx / 5xx & blocks private DNS
        received_webhooks = []
        response_plan = [200, 302, 400, 503]

        class _HookHandler(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_POST(self):
                n = int(self.headers.get('Content-Length', '0'))
                raw = self.rfile.read(n)
                received_webhooks.append((raw, self.headers.get('X-OPA-Signature', '')))
                code = response_plan.pop(0) if response_plan else 200
                self.send_response(code)
                if code == 302:
                    self.send_header('Location', 'http://169.254.169.254/latest/meta-data/')
                self.end_headers()

        hook_srv = HTTPServer(('127.0.0.1', 0), _HookHandler)
        hook_port = hook_srv.server_address[1]
        threading.Thread(target=hook_srv.serve_forever, daemon=True).start()
        try:
            self._bind_connector(
                'hook1', 'webhook', 'hook-owner',
                capabilities=['text', 'push_outbox', 'webhook'],
                webhook_url=f'http://127.0.0.1:{hook_port}/outbox',
                webhook_secret='top-secret-hmac',
            )
            self.app.store.set_im_primary_connector('hook1')
            notifs = [
                self.app.store.enqueue_system_notification('notice', f'H-{i}', f'msg {i}', dedupe_key=f'hk-{i}')
                for i in range(4)
            ]
            push_res = self.app.im_gateway.push_webhook_outbox('hook1')
            self.assertEqual(push_res, {'pushed': 1, 'failed': 3})
            # Verify HMAC signature on delivered webhook
            raw_0, sig_0 = received_webhooks[0]
            expected_sig = 'sha256=' + hmac.new(b'top-secret-hmac', raw_0, hashlib.sha256).hexdigest()
            self.assertEqual(sig_0, expected_sig)
            with self.app.store.read_connection() as rconn:
                sts = [
                    rconn.execute('SELECT status FROM system_notifications WHERE id=?', (n['id'],)).fetchone()[0]
                    for n in notifs
                ]
            self.assertEqual(sts, ['sent', 'failed', 'failed', 'uncertain'])
        finally:
            hook_srv.shutdown()
            hook_srv.server_close()

        # Connect-time DNS SSRF rejection for non-loopback hostname resolving to private IP
        with patch('socket.getaddrinfo', return_value=[(socket.AF_INET, socket.SOCK_STREAM, 6, '', ('169.254.169.254', 443))]):
            with self.assertRaises(ValueError):
                im_gateway._resolve_and_validate_webhook_target('https://evil.example.com/hook')

        # 4) WeChat bridge replays unacked proactive receipt even after delivery leaves /api/outbox!
        with tempfile.TemporaryDirectory() as btmp:
            bstore = StateStore(Path(btmp))
            sent_acks = []

            class _FakeWechatBackend:
                def outbox(self):
                    return []  # proactive delivery disappeared after dispatch!

                def outbox_item(self, did):
                    return {'active': False}

                def result(self, did, state, reason, client_id, *, attempt_id=None):
                    sent_acks.append((did, state, reason, attempt_id))

            bridge = Bridge(bstore, backend=_FakeWechatBackend())
            bridge.state['account'] = {
                'bot_token': 'tok', 'bot_id': 'bot', 'owner_id': 'wx-u1',
                'baseurl': 'https://ilinkai.weixin.qq.com',
            }
            bridge.state['outbox']['proact-lost-1'] = {
                'id': 'proact-lost-1', 'sender_id': 'wx-u1', 'reply': 'hi',
                'status': 'sent', 'reason': '', 'client_id': 'cid-1',
                'attempt_id': 'att-wx-1', 'acked': False,
            }
            bridge.save()
            bridge.drain_outbox()
            self.assertEqual(sent_acks, [('proact-lost-1', 'sent', '', 'att-wx-1')])
            self.assertTrue(bridge.state['outbox']['proact-lost-1']['acked'])

    def test_p1_6_legacy_outbox_never_steals_or_blocks_mixed_telegram_queue(self):
        tg_ch = self._bind_connector('telegram', 'telegram', 'tg-owner-1')
        self.app.store.set_im_primary_connector('telegram')
        self.app.store.update_proactive_config(level='balanced', max_l2_per_day=2)

        # Create mixed Telegram-routed items: reminder, routine, MOA, feature, proactive, Watch
        raw_tg, _ = self.app.store.ingest(tg_ch, 'm-tg-1', 'remind me')
        due_past = (self.now_dt - timedelta(minutes=5)).astimezone(timezone.utc).isoformat(timespec='seconds')
        item = self.app.store.create_item(raw_tg['id'], 'TG Task', next_followup=due_past)
        rt = self.app.store.create_routine(raw_tg['id'], 'reminder', 'TG Routine', 'daily', '09:00')
        self.app.store.db.execute('UPDATE routines SET next_run_at=? WHERE id=?', (due_past, rt['id']))
        self.app.store.db.commit()
        moa, _ = self.app.store.create_moa_job(raw_tg['id'], tg_ch, 'analyze X')
        self.app.store.enqueue_system_notification('moa_job', moa['id'], 'MOA done', dedupe_key='m-tg-done')
        fj, _ = self.app.store.create_feature_job(raw_tg['id'], tg_ch, 'add feature')
        self.app.store.enqueue_system_notification('feature_job', fj['id'], 'Feature ready', dedupe_key='f-tg-ready')
        _, d_pro = self._create_proactive_l2(source_channel=tg_ch, topic_key='topic:tg', text='TG proactive', dedupe='dk-m1')
        _, d_watch = self._create_proactive_l2(
            source_channel='watch', topic_key='watch:entity:deepseek', kind='watch_alert', text='Watch alert', dedupe='dk-m2',
        )

        # A temporary loss of Telegram push capability must not terminalize its private queue.
        self.app.im_gateway.register_connector({'connector_id': 'telegram', 'capabilities': ['text']})
        self.assertEqual(self.app.outbox()['items'], [])
        self.app.im_gateway.register_connector({'connector_id': 'telegram', 'capabilities': ['text', 'push_outbox']})

        # A) WeChat ABSENT: legacy /api/outbox returns empty AND blocks NOTHING!
        st, legacy_absent = _http_json(self.base_url, 'GET', '/api/outbox', token=self.admin)
        self.assertEqual(st, 200)
        self.assertEqual(legacy_absent['items'], [])
        tg_batch = self.app.im_gateway.outbox(connector_id='telegram')['items']
        self.assertGreaterEqual(len(tg_batch), 6)

        # B) WeChat PRESENT (non-primary): legacy /api/outbox STILL leaves Telegram queue untouched,
        # while WeChat-originated items drain normally!
        wx_ch = self._bind_connector('wechat', 'wechat', 'wx-owner-1')
        raw_wx, _ = self.app.store.ingest(wx_ch, 'm-wx-1', 'wx task')
        wx_item = self.app.store.create_item(raw_wx['id'], 'WX Task', next_followup=due_past)
        st2, legacy_present = _http_json(self.base_url, 'GET', '/api/outbox', token=self.admin)
        self.assertEqual(st2, 200)
        wx_ids = [x.get('item_id') for x in legacy_present['items']]
        self.assertIn(wx_item['id'], wx_ids)
        self.assertNotIn(item['id'], wx_ids)
        # Legacy WeChat cannot settle a Telegram delivery!
        st_steal, _ = _http_json(
            self.base_url, 'POST', f'/api/outbox/{d_pro["id"]}/result', {'state': 'sent'}, self.admin,
        )
        self.assertEqual(st_steal, 401)

    def test_webhook_dispatch_uses_registration_at_authorization(self):
        self._bind_connector('hook', 'webhook', 'owner', webhook_url='https://first.example/hook')
        self.app.store.update_proactive_config(level='balanced', max_l2_per_day=2)
        _, delivery = self._create_proactive_l2(source_channel='proactive')
        gateway = self.app.im_gateway

        def change_registration(url):
            gateway.register_connector({'connector_id': 'hook', 'webhook_url': 'https://next.example/hook'})
            return ('https', 'first.example', 443, '1.1.1.1', 'first.example', '/hook')

        with patch.object(im_gateway, '_resolve_and_validate_webhook_target', side_effect=change_registration), \
                patch.object(gateway, '_post_webhook_pinned') as send:
            self.assertEqual(gateway.push_webhook_outbox('hook')['pushed'], 0)
            send.assert_not_called()
        row, _ = self.app.store.get_proactive_delivery_with_action(delivery['id'])
        self.assertFalse(row['dispatch_attempt_id'])

        with patch('socket.getaddrinfo', return_value=[(socket.AF_INET, socket.SOCK_STREAM, 6, '', ('100.64.0.1', 443))]):
            with self.assertRaises(ValueError):
                im_gateway._resolve_and_validate_webhook_target('https://example.org/hook')

    def test_external_webhook_without_outbox_secret_rejects_delivery(self):
        server = WebhookBridgeServer(('0.0.0.0', 0), self.client, inbound_secret='fixture-secret')
        self.addCleanup(server.server_close)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.shutdown)
        url = f'http://127.0.0.1:{server.server_address[1]}'
        self.assertEqual(_http_json(url, 'POST', '/outbox', {'text': 'unauthenticated'})[0], 403)
        self.assertEqual(server.received_outbox, [])
        with self.assertRaises(ValueError):
            server.register_self(advertise_outbox_url=url + '/outbox')

    def test_p1_7_turn_authority_telegram_forward_reply_device_vs_admin_and_webhook_auth(self):
        # 1) WebhookBridgeServer refuses non-loopback host without inbound_secret
        with self.assertRaises(ValueError):
            WebhookBridgeServer(('0.0.0.0', 0), self.client, inbound_secret='')

        # 2) TelegramConnector maps reply & forward to direct_message=False (unverified!)
        captured_inbound = []

        class _FakeBot:
            def send_message(self, *a, **kw):
                pass

        tg = TelegramConnector(self.client, _FakeBot())
        with patch.object(tg, 'handle_inbound', side_effect=lambda msg, deliver=True: captured_inbound.append(msg)):
            tg.process_update({
                'update_id': 1,
                'message': {
                    'message_id': 10, 'chat': {'id': 777, 'type': 'private'},
                    'text': 'forwarded deepseek news', 'forward_origin': {'type': 'user'},
                },
            })
            tg.process_update({
                'update_id': 2,
                'message': {
                    'message_id': 11, 'chat': {'id': 777, 'type': 'private'},
                    'text': 'replying to something', 'reply_to_message': {'message_id': 9},
                },
            })
            tg.process_update({
                'update_id': 3,
                'message': {
                    'message_id': 12, 'chat': {'id': 777, 'type': 'private'},
                    'text': 'standalone direct question',
                },
            })
        self.assertEqual([m.direct_message for m in captured_inbound], [False, False, True])

        # 3) First contact vs bound direct vs quoted vs pending_file_import vs paired device vs admin dashboard
        self._bind_connector('telegram', 'telegram', 'tg-777')
        # First contact on a new connector binds sender but is NOT verified_owner on that turn!
        self.app.im_gateway.receive_message({
            'connector_id': 'cli', 'platform': 'cli', 'sender_id': 'cli-u1',
            'message_id': 'c-first', 'text': '你好，最近在研究 DeepSeek', 'direct_message': True,
        })
        # Forwarded / non-direct message on bound telegram
        self.app.im_gateway.receive_message({
            'connector_id': 'telegram', 'platform': 'telegram', 'sender_id': 'tg-777',
            'message_id': 'tg-fwd', 'text': '转发：DeepSeek 最新开源进展', 'direct_message': False,
        })
        # Paired device /api/chat vs Admin /api/chat
        code = self.app.issue_pair()
        dev_tok = self.app.pair(code)['token']
        st_dev, res_dev = _http_json(
            self.base_url, 'POST', '/api/chat', {'message_id': 'dev-1', 'text': '/proactive run'}, dev_tok,
        )
        self.assertEqual(st_dev, 200)
        self.assertIn('权限不足', res_dev['reply'])
        st_adm, res_adm = _http_json(
            self.base_url, 'POST', '/api/chat', {'message_id': 'adm-1', 'text': '/watch'}, self.admin,
        )
        self.assertEqual(st_adm, 200)

        with self.app.store.read_connection() as conn:
            provs = {
                r['external_id']: r['verified_owner']
                for r in conn.execute(
                    'SELECT m.external_id, p.verified_owner FROM messages m JOIN message_provenance p ON p.message_id=m.id'
                ).fetchall()
            }
        self.assertEqual(provs['c-first'], 0)
        self.assertEqual(provs['tg-fwd'], 0)
        self.assertEqual(provs['dev-1'], 0)
        self.assertEqual(provs['adm-1'], 1)

    def test_p2_watch_presets_im_api_sdk_undo_idempotency_and_telemetry(self):
        # 1) 9 presets & 22 sources are seeded idempotently on Store init and preserve removed/muted topics
        w0 = self.app.store.watch_state(now=self.now_dt)
        self.assertEqual(len(w0['topics']), 9)
        self.assertEqual(sum(t['source_count'] for t in w0['topics']), 22)
        self.app.store.remove_watch_topic('watch:entity:amd')
        self.app.store.db.execute("DELETE FROM meta WHERE key='watch_seed_version'")
        self.app.store.db.commit()
        with self.app.store.transaction():
            self.app.store._seed_default_watch_topics()
        self.assertEqual(self.app.store.get_watch_topic('watch:entity:amd')['status'], 'removed')

        # 2) SDK /api/v1/im/proactive/* & /api/v1/im/watch/* + URL-encoded delete + 202 async run
        cfg = self.client.update_proactive_settings(level='balanced', max_l2_per_day=2)
        self.assertEqual(cfg['level'], 'balanced')
        pstate = self.client.get_proactive_state()
        self.assertIn('config', pstate)
        wstate = self.client.get_watch_state()
        self.assertGreaterEqual(len(wstate['topics']), 8)
        added = self.client.add_watch_topic('amd')
        self.assertTrue(added['reactivated'] or added['created'])
        muted = self.client.mute_watch_topic('watch:entity:amd', days=3)
        self.assertEqual(muted['topic_key'], 'watch:entity:amd')
        unmuted = self.client.unmute_watch_topic('watch:entity:amd')
        self.assertEqual(unmuted['topic_key'], 'watch:entity:amd')
        removed = self.client.remove_watch_topic('watch:entity:amd')
        self.assertEqual(removed['removed'], 'watch:entity:amd')

        # Async Watch bootstrap returns 202 Accepted
        st202, boot_doc = _http_json(
            self.base_url, 'POST', '/api/v1/im/watch/bootstrap', {'sync': False, 'topic_key': 'watch:entity:deepseek'}, self.admin,
        )
        self.assertEqual(st202, 202)
        self.assertTrue(boot_doc['accepted'])
        self.app.watch.stop_worker(timeout=3.0)

        # Undo idempotency via legacy /api/proactive/undo & SDK /api/v1/im/proactive/actions/:id/undo
        now_utc = self.now_dt.astimezone(timezone.utc).isoformat(timespec='seconds')
        raw_m, _ = self.app.store.ingest('debug', 'm-undo-1', '我习惯用中文回复')
        self.assertIsNone(
            self.app.store.insert_proactive_memory(source_message_id=raw_m['id'], text='习惯用中文回复', topic='preference'),
        )
        self.app.store.record_message_provenance(
            raw_m['id'], 'debug', verified_owner=True, is_standalone=True, memory_eligible=True, is_synthetic=False,
        )
        rec = self.app.store.record_auto_memory_with_action(
            source_message_id=raw_m['id'], text='习惯用中文回复', topic='preference',
            topic_key='topic:pref', evidence_ids=[raw_m['id']], now_iso=now_utc,
        )
        self.assertEqual(rec['status'], 'auto_inserted')
        act_m = rec['action']
        st_u1, u1 = _http_json(
            self.base_url, 'POST', '/api/proactive/undo', {'action_id': act_m['id'], 'idempotency_key': 'idem-u1'}, self.admin,
        )
        self.assertEqual(st_u1, 200)
        self.assertTrue(u1['undone'])
        self.assertFalse(u1['replayed'])
        u2 = self.client.undo_proactive_action(act_m['id'], idempotency_key='idem-u1')
        self.assertTrue(u2['replayed'])
        self.assertFalse(u2['undone'])

        # Telemetry route label normalization is bounded for both legacy & IM routes
        self.assertEqual(telemetry.normalize_route('/api/v1/im/proactive/actions/P-001/confirm'), '/api/v1/im/proactive/actions/:id/confirm')
        self.assertEqual(telemetry.normalize_route('/api/v1/im/watch/topics/watch%3Adeepseek'), '/api/v1/im/watch/topics/:id')
        self.assertEqual(telemetry.normalize_route('/api/settings/proactive'), '/api/settings/proactive')

        # WatchRadarEngine passes no_fallback=True to Harnesses.run
        called_kwargs = []

        class _SpyHarnesses:
            def active_snapshot(self):
                return 'deepseekharness-local', {}

            def registry(self):
                return {'deepseekharness-local': {}}

            def run(self, target, payload, **kwargs):
                called_kwargs.append((target, kwargs))
                return {'decisions': [{'event_ids': ['ev1'], 'action': 'hold_l0', 'headline': 'h', 'why_it_matters': 'w'}]}

        self.app.watch.harnesses = _SpyHarnesses()
        ed = self.app.watch._run_editorial_gate(
            [{'id': 'ev1', 'entity_name': 'DeepSeek', 'title': 'R2', 'summary': 'R2 release',
              'event_kind': 'release', 'tier': 1, 'materiality_score': 80,
              'published_at': '2026-04-20T00:00:00Z', 'publishers': ['deepseek.com']}],
            remaining_daily_budget=2,
        )
        self.assertEqual(ed['mode'], 'editorial')
        self.assertTrue(called_kwargs and called_kwargs[0][1].get('no_fallback') is True)


if __name__ == '__main__':
    unittest.main()
