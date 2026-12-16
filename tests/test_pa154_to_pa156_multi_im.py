"""OpenPersonalAgent multi-IM integration suite for PA-154 / PA-155 / PA-156 (M01–M28).

Covers every OpenPersonalAgent-specific multi-IM requirement:
- R01/R02: Suppressed MOA progress late-ACK idempotency vs strict matching connector_id (and legacy reminder compat).
- R03: Process-local MOA Webhook concurrency mutex (exact single POST under two-thread race, in-flight suppression,
       connector change, exception cleanup).
- R04: Fail-closed MOA target routing on missing job or malformed IM channel vs valid non-IM primary fallback.
- R06: Trusted non-WeChat `im_file` context registration into `channel_objects` (Telegram E2E, mid-upload rebind
       blocked in tx, automation rejected, backward-compatible context-less shared upload).
- M26: Same Markdown payload rendered cleanly on WeChat outbound while preserved verbatim + HMAC-signed on non-WeChat IMs.
"""
from __future__ import annotations

import base64
from datetime import datetime, timedelta, timezone
import hashlib
import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import tempfile
import threading
import unittest
from unittest.mock import patch
import urllib.error
import urllib.request

from bridge.wechat_bridge import Bridge, StateStore, initial_state
from connectors.sdk.client import OpenPersonalAgentClient
from server.agent import ZONE
from server.http_server import Application, Server
from server.im_gateway import channel_for
from server.store import Store


def _http_json(method, url, body=None, *, headers=None):
    data = json.dumps(body, ensure_ascii=False).encode('utf-8') if body is not None else None
    req_headers = dict(headers or {})
    if data is not None:
        req_headers.setdefault('Content-Type', 'application/json')
    req = urllib.request.Request(url, data=data, headers=req_headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            raw = resp.read().decode('utf-8')
            return resp.status, (json.loads(raw) if raw else {})
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode('utf-8', errors='replace')
        try:
            doc = json.loads(raw)
        except ValueError:
            doc = {'raw': raw}
        return exc.code, doc


class _FakeWeChatAPI:
    def __init__(self):
        self.sent = []

    def send(self, account, recipient, text, context, client_id):
        self.sent.append({'recipient': recipient, 'text': text, 'client_id': client_id})
        return {'message_id': f'wx-{len(self.sent)}'}


class TestMoaWebhookClaims(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        app = Application(Path(tmp.name), demo=True)
        self.addCleanup(app.close)
        self.store = app.store
        self.gateway = app.im_gateway
        self.gateway.register_connector({
            'connector_id': 'hook', 'platform': 'feishu', 'display_name': 'Hook',
            'capabilities': ['text', 'push_outbox', 'webhook'],
            'webhook_url': 'http://127.0.0.1:9000/hook', 'webhook_secret': 'fixture-secret',
        })
        self.store.bind_im_connector_sender('hook', 'owner')
        channel = channel_for('hook', 'owner')
        raw, _ = self.store.ingest(channel, 'job', '分析项目')
        self.store.create_moa_job(raw['id'], channel, '分析项目')
        self.job = self.store.claim_next_moa_job()

    def _update(self, **changes):
        self.store.update_moa_job(
            self.job['id'], caller_role='runner', claim_token=self.job['claim_token'], **changes,
        )
        return self.store.list_system_notifications('queued')[0]['id']

    def test_terminal_ack_cannot_bypass_webhook_claim_by_omitting_connector(self):
        nid = self._update(status='done', final_reply='结论')

        def during_post(check, *_args):
            self.assertEqual(check['id'], nid)
            before = self.store.db.total_changes
            for extra in ({}, {'connector_id': 'hook'}):
                with self.subTest(extra=extra), self.assertRaisesRegex(PermissionError, '正由 Webhook 投递'):
                    self.gateway.ack_outbox(nid, {'state': 'sent', **extra})
            self.assertEqual(self.store.db.total_changes, before)
            self.assertEqual(self.store.list_system_notifications('queued')[0]['id'], nid)
            return 'sent', None

        with patch.object(self.gateway, '_send_authorized_webhook', side_effect=during_post) as post:
            self.assertEqual(self.gateway.push_webhook_outbox('hook'), {'pushed': 1, 'failed': 0})
        post.assert_called_once()
        self.assertEqual(self.store.list_system_notifications('sent')[0]['id'], nid)
        self.assertEqual(self.gateway._moa_webhooks_inflight, set())

    def test_superseded_inflight_ack_still_requires_matching_connector(self):
        nid = self._update(stage='delegating', delegated_agents=[{'role': '架构专家'}])

        def during_post(check, *_args):
            terminal = self._update(status='done', final_reply='结论')
            before = self.store.db.total_changes
            with self.assertRaises(PermissionError):
                self.gateway.ack_outbox(terminal, {'state': 'sent'})
            for extra in ({}, {'connector_id': 'other'}):
                with self.assertRaises(PermissionError):
                    self.gateway.ack_outbox(nid, {'state': 'sent', **extra})
            self.assertTrue(self.gateway.ack_outbox(nid, {'state': 'sent', 'connector_id': 'hook'})['ok'])
            self.assertEqual(self.store.db.total_changes, before)
            self.assertEqual(self.gateway.outbox(connector_id='hook')['items'], [])
            return 'sent', None

        with patch.object(self.gateway, '_send_authorized_webhook', side_effect=during_post):
            self.gateway.push_webhook_outbox('hook')
        row = self.store.list_system_notifications('blocked')[0]
        self.assertEqual((row['id'], row['error']), (nid, 'moa_progress_superseded'))
        self.assertEqual(len(self.gateway.outbox(connector_id='hook')['items']), 1)

    def test_poll_started_during_post_cannot_reauthorize_old_queued_snapshot(self):
        nid = self._update(status='done', final_reply='结论')
        started, release = threading.Event(), threading.Event()
        target = self.gateway._target_connector_for_system_notification

        def post(*_args):
            started.set()
            self.assertTrue(release.wait(5))
            return 'sent', None

        def settle_while_reading(row):
            release.set()
            worker.join(5)
            self.assertFalse(worker.is_alive())
            return target(row)

        with patch.object(self.gateway, '_send_authorized_webhook', side_effect=post):
            worker = threading.Thread(target=self.gateway.push_webhook_outbox, args=('hook',))
            worker.start()
            try:
                self.assertTrue(started.wait(5))
                with patch.object(self.gateway, '_target_connector_for_system_notification', side_effect=settle_while_reading):
                    detail = self.gateway.outbox_item(nid, connector_id='hook')
            finally:
                release.set()
                worker.join(5)
        self.assertEqual(self.store.list_system_notifications('sent')[0]['id'], nid)
        self.assertFalse(detail['authorized'])
        self.assertEqual(detail['text'], '')

    def test_invalid_moa_source_does_not_starve_valid_notifications(self):
        self.store.enqueue_system_notification('moa_job', 'M-' + '0' * 39, '孤儿通知')
        self._update(status='done', final_reply='结论')
        items = self.gateway.outbox(connector_id='hook')['items']
        self.assertEqual([r['source_id'] for r in items], [self.job['id']])

    def test_uncaptioned_im_file_cannot_overwrite_a_text_turn(self):
        msg = self.job['message_id']
        self.store.finish(msg, {'reply': '已委派', 'moa_job_id': self.job['id'], 'control_turn': 'moa'})
        before = self.store.message_result(msg)
        files = set(self.gateway.app.inbox.files.iterdir())
        payload = {
            'connector_id': 'hook', 'request_id': 'im-file-' + hashlib.sha256(b'job/0').hexdigest(),
            'bridge_context': {'sender_id': 'owner', 'parent_message_id': 'job', 'seq': 0},
            'file': {'name': 'report.txt', 'content_type': 'text/plain', 'data_base64': 'YWJj'},
        }
        with self.assertRaises(ValueError):
            self.gateway.upload_file(payload)
        self.assertEqual(self.store.message_result(msg), before)
        self.assertEqual(self.store.db.execute('SELECT COUNT(*) FROM channel_objects').fetchone()[0], 0)
        self.assertEqual(self.store.db.execute('SELECT COUNT(*) FROM inbox_entries').fetchone()[0], 0)
        self.assertEqual(set(self.gateway.app.inbox.files.iterdir()), files)
        for seq in range(2):
            payload['bridge_context'].update(parent_message_id='multi', seq=seq)
            payload['request_id'] = 'im-file-' + hashlib.sha256(f'multi/{seq}'.encode()).hexdigest()
            self.gateway.upload_file(payload)
        self.assertEqual(self.store.db.execute('SELECT COUNT(*) FROM channel_objects').fetchone()[0], 2)
        self.assertEqual(self.store.db.execute("SELECT COUNT(*) FROM messages WHERE external_id='multi'").fetchone()[0], 1)


class TestPA154ToPA156MultiIM(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.now = [datetime(2026, 12, 15, 20, 0, tzinfo=ZONE)]
        self.app = Application(self.root / 'runtime', demo=False, now=lambda: self.now[0])
        self.app.agent.mode = 'model'
        self.app.agent.base = 'http://127.0.0.1:9'
        self.app.agent.model = 'mock-model'
        self.app.agent.key = 'synthetic-key'
        self.srv = Server(('127.0.0.1', 0), self.app)
        self.base_url = f'http://127.0.0.1:{self.srv.server_address[1]}'
        self.srv_thread = threading.Thread(target=self.srv.serve_forever, daemon=True)
        self.srv_thread.start()
        self.admin_token = self.app.admin_token
        self.admin_hdrs = {'Authorization': 'Bearer ' + self.admin_token}
        self.client = OpenPersonalAgentClient(self.base_url, token=self.admin_token)

    def tearDown(self):
        self.srv.shutdown()
        self.srv.server_close()
        self.app.close()
        self._tmp.cleanup()

    def _bind_connector(self, cid, platform, sender_id, *, capabilities=None, webhook_url='', webhook_secret='', metadata=None):
        payload = {
            'connector_id': cid,
            'platform': platform,
            'display_name': cid.upper(),
            'capabilities': list(capabilities or ['text', 'file', 'push_outbox']),
        }
        if webhook_url:
            payload['webhook_url'] = webhook_url
        if webhook_secret:
            payload['webhook_secret'] = webhook_secret
        if metadata:
            payload['metadata'] = metadata
        self.app.im_gateway.register_connector(payload)
        self.app.store.bind_im_connector_sender(cid, sender_id)
        if cid == 'wechat':
            self.app.meta_set('wechat_sender', sender_id)
        return channel_for(cid, sender_id)

    def test_m01_to_m07_affinity_same_sender_primary_switch_and_fail_closed_sources(self):
        # M01/M02/M03/M04/M05: Same sender string across WeChat/Telegram/Webhook stays isolated!
        wx_ch = self._bind_connector('wechat', 'wechat', 'shared-owner-id')
        tg_ch = self._bind_connector('telegram', 'telegram', 'shared-owner-id')
        wh_ch = self._bind_connector('feishu', 'feishu', 'shared-owner-id')
        self.assertEqual(len({wx_ch, tg_ch, wh_ch}), 3)

        # Same external message_id across 3 IMs creates 3 independent MOA jobs via internal raw['id'].
        jobs = {}
        for cid, ch in (('wechat', wx_ch), ('telegram', tg_ch), ('feishu', wh_ch)):
            raw, _ = self.app.store.ingest(ch, 'same-ext-1', f'分析 {cid}')
            j, _ = self.app.store.create_moa_job(raw['id'], ch, f'分析 {cid}')
            jobs[cid] = j
        self.assertEqual(len({j['id'] for j in jobs.values()}), 3)

        # Claim and push P1 for Telegram; switch primary to WeChat -> P1 still strictly goes to Telegram!
        for _ in range(3):
            c = self.app.store.claim_next_moa_job()
            self.app.store.update_moa_job(
                c['id'], stage='delegating',
                delegated_agents=[{'role': '产业专家', 'status': 'running'}],
                claim_token=c['claim_token'], caller_role='runner',
            )
            if c['id'] == jobs['telegram']['id']:
                break
            self.app.store.update_moa_job(
                c['id'], status='done', stage='done', final_reply='完成',
                claim_token=c['claim_token'], caller_role='runner',
            )

        self.app.store.set_im_primary_connector('wechat')
        tg_items = self.app.im_gateway.outbox(connector_id='telegram')['items']
        wx_items = self.app.im_gateway.outbox(connector_id='wechat')['items']
        self.assertTrue(any(it['source_id'] == jobs['telegram']['id'] for it in tg_items))
        self.assertFalse(any(it['source_id'] == jobs['telegram']['id'] for it in wx_items))

        # M05: Delete & rebind Telegram to a different sender -> MUST NOT leak to WeChat primary!
        self.app.store.delete_im_connector('telegram')
        self._bind_connector('telegram', 'telegram', 'different-sender')
        self.assertEqual([it for it in self.app.im_gateway.outbox(connector_id='telegram')['items'] if it['source_id'] == jobs['telegram']['id']], [])
        self.assertEqual([it for it in self.app.im_gateway.outbox(connector_id='wechat')['items'] if it['source_id'] == jobs['telegram']['id']], [])

        # M06: Valid non-IM origin (`debug`, `cli`) falls back cleanly to eligible primary (`wechat`).
        r_dbg, _ = self.app.store.ingest('debug', 'dbg-moa-1', 'debug task')
        j_dbg, _ = self.app.store.create_moa_job(r_dbg['id'], 'debug', 'debug task')
        n_dbg = self.app.store.enqueue_system_notification('moa_job', j_dbg['id'], 'debug完成', dedupe_key=f'moa_terminal:{j_dbg["id"]}')
        self.assertEqual(
            self.app.im_gateway._target_connector_for_system_notification(n_dbg)['connector_id'],
            'wechat',
        )

        # R04 + M07: Missing MOA job or malformed IM channel MUST fail closed (return None, NEVER fall back to primary)!
        n_missing = self.app.store.enqueue_system_notification('moa_job', 'M-999', '孤儿通知', dedupe_key='moa_terminal:M-999')
        self.assertIsNone(self.app.im_gateway._target_connector_for_system_notification(n_missing))
        for bad_ch in ('im:telegram:', 'wechat:', '', 'im:telegram:not-hex', 'unknown:foo'):
            with self.subTest(bad_ch=bad_ch):
                self.assertIsNone(self.app.im_gateway._target_connector_for_moa(bad_ch))

    def test_m08_to_m14_suppressed_progress_ack_ownership_missing_cid_and_legacy_wechat(self):
        # R01 + R02 + M08–M13: Suppressed MOA progress ACK matrix + legacy reminder compat!
        wx_ch = self._bind_connector('wechat', 'wechat', 'wx-owner')
        tg_ch = self._bind_connector('telegram', 'telegram', 'tg-owner')

        raw, _ = self.app.store.ingest(tg_ch, 'tg-moa-1', '分析 AMD')
        self.app.store.create_moa_job(raw['id'], tg_ch, '分析 AMD')
        claimed = self.app.store.claim_next_moa_job()
        self.app.store.update_moa_job(
            claimed['id'], stage='delegating',
            delegated_agents=[{'role': '产业专家', 'status': 'running'}],
            claim_token=claimed['claim_token'], caller_role='runner',
        )
        p1_id = self.app.im_gateway.outbox(connector_id='telegram')['items'][0]['id']

        # Complete job -> atomically suppresses P1 to blocked/moa_progress_superseded.
        self.app.store.update_moa_job(
            claimed['id'], status='done', stage='done', final_reply='最终报告',
            claim_token=claimed['claim_token'], caller_role='runner',
        )

        # M08: Revalidation marks suppressed P1 inactive and masks text.
        rev = self.app.im_gateway.outbox_item(p1_id, connector_id='telegram')
        self.assertFalse(rev['active'])
        self.assertEqual(rev['text'], '')

        # M10: Wrong connector (`wechat`) rejected across all 4 states with ZERO store writes!
        writes_before = self.app.store.db.total_changes
        for st_val, err in (('sent', None), ('failed', 'net'), ('uncertain', 'timeout'), ('blocked', 'inactive')):
            with self.assertRaises(PermissionError):
                self.app.im_gateway.ack_outbox(p1_id, {'state': st_val, 'error': err, 'connector_id': 'wechat'})
        self.assertEqual(self.app.store.db.total_changes, writes_before)

        # M11: Missing or blank connector_id rejected on MOA progress ACK!
        with self.assertRaises(PermissionError):
            self.app.im_gateway.ack_outbox(p1_id, {'state': 'sent'})
        with self.assertRaises(PermissionError):
            self.app.im_gateway.ack_outbox(p1_id, {'state': 'sent', 'connector_id': '  '})

        # M13: Legacy WeChat /api/outbox/<id>/result on Telegram's MOA progress returns HTTP 401!
        code, _ = _http_json(
            'POST', f'{self.base_url}/api/outbox/{p1_id}/result',
            {'state': 'sent'}, headers=self.admin_hdrs,
        )
        self.assertEqual(code, 401)

        # M09: Matching connector (`telegram`) late ACKs succeed idempotently across all 4 states, preserving blocked!
        writes_before = self.app.store.db.total_changes
        for st_val, err in (('sent', None), ('failed', 'net'), ('uncertain', 'timeout'), ('blocked', 'inactive')):
            ack_res = self.app.im_gateway.ack_outbox(p1_id, {'state': st_val, 'error': err, 'connector_id': 'telegram'})
            self.assertTrue(ack_res['ok'])
        self.assertEqual(self.app.store.db.total_changes, writes_before)
        p1_row = self.app.store.db.execute('SELECT status, error FROM system_notifications WHERE id=?', (p1_id,)).fetchone()
        self.assertEqual((p1_row['status'], p1_row['error']), ('blocked', 'moa_progress_superseded'))

        # M11 compat: Legacy non-MOA reminder ACK WITHOUT connector_id STILL succeeds!
        past = (self.now[0] - timedelta(minutes=2)).astimezone(timezone.utc).isoformat(timespec='seconds')
        r_rem, _ = self.app.store.ingest(wx_ch, 'rem-1', '提醒')
        self.app.store.create_item(r_rem['id'], '普通提醒', 'task', next_followup=past)
        self.app.store.queue_due(now=self.now[0].astimezone(timezone.utc).isoformat(timespec='seconds'))
        rem_id = self.app.store.list_outbox('queued')[0]['id']
        self.assertTrue(self.app.im_gateway.ack_outbox(rem_id, {'state': 'sent'})['ok'])

        # M12: Spoofed near-match dedupe_key blocked row still strictly rejects conflicting ACK!
        fake = self.app.store.enqueue_system_notification(
            'moa_job', claimed['id'], 'fake', dedupe_key=f'moa_progress:{claimed["id"]}:other',
        )
        self.app.store.mark_delivery(fake['id'], 'blocked', 'moa_progress_superseded')
        with self.assertRaises(ValueError):
            self.app.im_gateway.ack_outbox(fake['id'], {'state': 'sent', 'connector_id': 'telegram'})

    def test_m15_to_m18_concurrent_moa_webhook_mutex_suppression_rebind_and_cleanup(self):
        # R03 + M15/M16/M17/M18: Two concurrent Webhook push threads emit EXACTLY ONE POST!
        wh_posts = []
        post_started = threading.Event()
        release_post = threading.Event()
        post_lock = threading.Lock()
        fail_next = [False]

        class _H(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_POST(self):
                size = int(self.headers.get('Content-Length', '0'))
                raw = self.rfile.read(size)
                sig = self.headers.get('X-OPA-Signature', '')
                with post_lock:
                    wh_posts.append((raw, sig))
                    should_fail = fail_next[0]
                post_started.set()
                release_post.wait(timeout=5.0)
                if should_fail:
                    self.send_response(500)
                    self.end_headers()
                    return
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b'{"ok":true}')

        wh_srv = ThreadingHTTPServer(('127.0.0.1', 0), _H)
        wh_url = f'http://127.0.0.1:{wh_srv.server_address[1]}/hook'
        wh_secret = 'wh-secret-pa156'
        wh_th = threading.Thread(target=wh_srv.serve_forever, daemon=True)
        wh_th.start()
        self.addCleanup(wh_srv.shutdown)
        self.addCleanup(wh_srv.server_close)

        wh_ch = self._bind_connector(
            'feishu-wh', 'feishu', 'fs-owner',
            capabilities=['text', 'push_outbox', 'webhook'],
            webhook_url=wh_url, webhook_secret=wh_secret,
        )
        raw, _ = self.app.store.ingest(wh_ch, 'wh-moa-1', '分析 GPU')
        self.app.store.create_moa_job(raw['id'], wh_ch, '分析 GPU')
        claimed = self.app.store.claim_next_moa_job()
        self.app.store.update_moa_job(
            claimed['id'], stage='delegating',
            delegated_agents=[{'role': '算力专家', 'status': 'running'}],
            claim_token=claimed['claim_token'], caller_role='runner',
        )
        p1_id = self.app.store.list_system_notifications('queued')[0]['id']

        barrier = threading.Barrier(2)
        results = []
        errors = []

        def _push():
            try:
                barrier.wait(5)
                results.append(self.app.im_gateway.push_webhook_outbox('feishu-wh', timeout=5.0))
            except BaseException as exc:
                errors.append(exc)

        t1 = threading.Thread(target=_push)
        t2 = threading.Thread(target=_push)
        t1.start()
        t2.start()
        self.assertTrue(post_started.wait(5.0))

        # M15: While Thread A is mid-POST, P1 is hidden from outbox() and outbox_item()!
        self.assertFalse(self.app.im_gateway.outbox_item(p1_id, connector_id='feishu-wh')['active'])
        self.assertEqual(self.app.im_gateway.outbox(connector_id='feishu-wh')['items'], [])

        # M16: Suppress P1 while POST is in flight (job transitions to synthesizing -> P1 blocked/superseded)!
        self.app.store.update_moa_job(
            claimed['id'], stage='synthesizing',
            delegated_agents=[{'role': '算力专家', 'status': 'done'}],
            claim_token=claimed['claim_token'], caller_role='runner',
        )
        release_post.set()
        t1.join(10)
        t2.join(10)
        self.assertEqual(errors, [])

        # Exactly ONE POST for P1 (no duplicate!), and P1 stays blocked/moa_progress_superseded!
        p1_posts = [p for p in wh_posts if json.loads(p[0].decode('utf-8'))['id'] == p1_id]
        self.assertEqual(len(p1_posts), 1)
        p1_row = self.app.store.db.execute('SELECT status, error FROM system_notifications WHERE id=?', (p1_id,)).fetchone()
        self.assertEqual((p1_row['status'], p1_row['error']), ('blocked', 'moa_progress_superseded'))
        # Verify HMAC signature on raw Webhook payload (M26)!
        raw_bytes, got_sig = p1_posts[0]
        expected_sig = 'sha256=' + hmac.new(wh_secret.encode('utf-8'), raw_bytes, hashlib.sha256).hexdigest()
        self.assertEqual(got_sig, expected_sig)
        # In-flight mutex cleanly released!
        self.assertEqual(self.app.im_gateway._moa_webhooks_inflight, set())

        # M18: Webhook 500 failure releases inflight cleanly and settles failed!
        fail_next[0] = True
        post_started.clear()
        release_post.set()
        self.app.store.update_moa_job(
            claimed['id'], status='done', stage='done', final_reply='### 总结\n- **结论**',
            claim_token=claimed['claim_token'], caller_role='runner',
        )
        out_fail = self.app.im_gateway.push_webhook_outbox('feishu-wh', timeout=5.0)
        self.assertEqual(out_fail['failed'], 1)
        self.assertEqual(self.app.im_gateway._moa_webhooks_inflight, set())

    def test_m19_m20_non_starvation_and_zero_push_keeps_moa_queued(self):
        wx_ch = self._bind_connector('wechat', 'wechat', 'wx-owner')
        tg_ch = self._bind_connector('telegram', 'telegram', 'tg-owner')

        # M19: Flood WeChat with 25 queued notifications; Telegram's MOA notification is still returned!
        r_wx, _ = self.app.store.ingest(wx_ch, 'wx-flood', 'flood')
        j_wx, _ = self.app.store.create_moa_job(r_wx['id'], wx_ch, 'flood')
        for idx in range(25):
            self.app.store.enqueue_system_notification('moa_job', j_wx['id'], f'msg-{idx}', dedupe_key=f'wx-flood-{idx}')

        r_tg, _ = self.app.store.ingest(tg_ch, 'tg-one', 'tg job')
        j_tg, _ = self.app.store.create_moa_job(r_tg['id'], tg_ch, 'tg job')
        self.app.store.enqueue_system_notification('moa_job', j_tg['id'], 'tg通知', dedupe_key=f'moa_terminal:{j_tg["id"]}')
        tg_out = self.app.im_gateway.outbox(connector_id='telegram')['items']
        self.assertEqual([it['source_id'] for it in tg_out], [j_tg['id']])

        # M20: Remove push capability from all connectors -> MOA notifications stay queued (never prematurely blocked)!
        for cid in ('wechat', 'telegram'):
            self.app.im_gateway.register_connector({
                'connector_id': cid, 'platform': cid, 'display_name': cid, 'capabilities': ['text'],
            })
        self.assertEqual(self.app.im_gateway.outbox(connector_id='telegram')['items'], [])
        tg_row = self.app.store.db.execute(
            'SELECT status FROM system_notifications WHERE dedupe_key=?', (f'moa_terminal:{j_tg["id"]}',)
        ).fetchone()
        self.assertEqual(tg_row['status'], 'queued')

    def test_m21_to_m25_non_wechat_im_file_context_rebind_automation_and_cross_im_isolation(self):
        # R06 + M21–M25: Verified Telegram im_file registers channel_objects; context-less shared upload works;
        # mid-upload rebind blocked inside commit tx; automation rejected; cross-IM isolated!
        wx_ch = self._bind_connector('wechat', 'wechat', 'wx-owner')
        tg_ch = self._bind_connector('telegram', 'telegram', 'tg-owner')
        self.app.store.set_moa_auto_route(True)

        # M22: Context-less shared upload keeps backward compatibility (zero channel_objects registered).
        b64_shared = base64.b64encode(b'Shared knowledge doc').decode('ascii')
        res_shared = self.app.im_gateway.upload_file({
            'connector_id': 'telegram',
            'request_id': 'shared-doc-1',
            'file': {'name': 'shared.txt', 'content_type': 'text/plain', 'data_base64': b64_shared},
        })
        self.assertEqual(res_shared['entry']['source'], 'im_file')
        self.assertEqual(
            self.app.store.db.execute('SELECT COUNT(*) FROM channel_objects').fetchone()[0], 0
        )

        # M21: Contextual Telegram upload registers channel_objects in im:telegram:<hash> AND replays idempotently!
        parent_mid = 'tg-doc-101'
        req_id = 'im-file-' + hashlib.sha256(f'{parent_mid}/0'.encode('utf-8')).hexdigest()
        b64_tg = base64.b64encode(b'Quarterly semiconductor roadmap details').decode('ascii')
        ctx_payload = {
            'connector_id': 'telegram',
            'request_id': req_id,
            'file': {'name': 'roadmap-q4-analysis.txt', 'content_type': 'text/plain', 'data_base64': b64_tg},
            'bridge_context': {'sender_id': 'tg-owner', 'parent_message_id': parent_mid, 'seq': 0},
        }
        res_ctx = self.app.im_gateway.upload_file(ctx_payload)
        self.assertFalse(res_ctx['replayed'])
        # Replay does not duplicate channel_objects!
        res_rep = self.app.im_gateway.upload_file(ctx_payload)
        self.assertTrue(res_rep['replayed'])
        self.assertEqual(res_rep['entry']['id'], res_ctx['entry']['id'])
        co_rows = self.app.store.db.execute('SELECT * FROM channel_objects').fetchall()
        self.assertEqual(len(co_rows), 1)
        self.assertEqual(co_rows[0]['channel'], tg_ch)
        self.assertEqual(co_rows[0]['filename'], 'roadmap-q4-analysis.txt')

        # M21 + M25: Telegram follow-up naming `roadmap` stays local; WeChat independent topic routes to MOA!
        fast_calls = []
        main_calls = []
        with patch.object(self.app.agent, '_generate_moa_fast_reply', side_effect=lambda q, timeout=3.6: (fast_calls.append(q), '快速初复')[1]), \
             patch.object(self.app.agent, '_request_model', side_effect=lambda *a, **kw: (main_calls.append(1), {'reply': '本地分析', 'actions': []})[1]):
            r_tg = self.app.agent.chat('帮我分析一下 roadmap 的核心结论', 'tg-fu-1', channel=tg_ch, standalone_text=True)
            self.assertNotIn('moa_job_id', r_tg)
            self.assertEqual(len(main_calls), 1)
            r_wx = self.app.agent.chat('帮我分析一下 roadmap 的核心结论', 'wx-indep-1', channel=wx_ch, standalone_text=True)
            self.assertIn('moa_job_id', r_wx)
            self.assertEqual(len(fast_calls), 1)

        # M24: Automation connector rejected from binding file context!
        self.app.im_gateway.register_connector({
            'connector_id': 'grok-auto', 'platform': 'grokbot', 'display_name': 'Grok', 'capabilities': ['text'],
        })
        self.app.store.bind_im_connector_sender('grok-auto', 'auto-user')
        with self.assertRaises(PermissionError):
            self.app.im_gateway.upload_file({
                'connector_id': 'grok-auto',
                'request_id': 'im-file-' + hashlib.sha256(b'g-1/0').hexdigest(),
                'file': {'name': 'a.txt', 'content_type': 'text/plain', 'data_base64': b64_tg},
                'bridge_context': {'sender_id': 'auto-user', 'parent_message_id': 'g-1', 'seq': 0},
            })

        # M23: Mid-upload connector rebind during extraction is caught inside commit tx (rolls back file & channel_objects)!
        parent_race = 'tg-doc-race'
        req_race = 'im-file-' + hashlib.sha256(f'{parent_race}/0'.encode('utf-8')).hexdigest()
        orig_extract = __import__('server.inbox', fromlist=['extract_file']).extract_file

        def _rebind_mid_upload(*args, **kwargs):
            self.app.store.delete_im_connector('telegram')
            self._bind_connector('telegram', 'telegram', 'new-owner-after-rebind')
            return orig_extract(*args, **kwargs)

        files_before = set(self.app.inbox.files.iterdir())
        with patch('server.inbox.extract_file', side_effect=_rebind_mid_upload):
            with self.assertRaises(PermissionError):
                self.app.im_gateway.upload_file({
                    'connector_id': 'telegram',
                    'request_id': req_race,
                    'file': {'name': 'race.txt', 'content_type': 'text/plain', 'data_base64': b64_tg},
                    'bridge_context': {'sender_id': 'tg-owner', 'parent_message_id': parent_race, 'seq': 0},
                })
        # Zero leaked channel_objects and zero orphaned staging files!
        self.assertEqual(self.app.store.db.execute('SELECT COUNT(*) FROM channel_objects').fetchone()[0], 1)
        self.assertEqual(set(self.app.inbox.files.iterdir()), files_before)

    def test_m26_m28_wechat_formats_while_non_wechat_preserves_raw_markdown_and_zero_dml_reads(self):
        # M26: Same verified Markdown reply -> WeChat bridge renders clean plain text, Telegram/Gateway keeps raw Markdown!
        self._bind_connector('wechat', 'wechat', 'wx-owner')
        self._bind_connector('telegram', 'telegram', 'tg-owner')
        md_reply = '### 核心结论\n- **重点**：查看 [官方报告](https://example.org/doc) [S1]'
        srcs = [{'url': 'https://example.org/doc', 'title': '官方报告', 'kind': 'page_text', 'source_id': 'S1'}]

        with patch.object(self.app.agent, '_run_ai_loop', return_value=({'reply': md_reply, 'actions': []}, srcs, False)):
            tg_res = self.app.im_gateway.receive_message({
                'connector_id': 'telegram', 'platform': 'telegram',
                'sender_id': 'tg-owner', 'message_id': 'tg-md-1',
                'text': '看看报告', 'direct_message': True,
            })
            wx_res = self.app.im_gateway.receive_message({
                'connector_id': 'wechat', 'platform': 'wechat',
                'sender_id': 'wx-owner', 'message_id': 'wx-md-1',
                'text': '看看报告', 'direct_message': True,
            })

        # Gateway keeps verified Markdown link intact for Telegram & raw backend response!
        self.assertIn('[官方报告](https://example.org/doc)', tg_res['reply'])
        self.assertIn('### 核心结论', tg_res['reply'])

        # WeChat bridge formats on outbound send without mutating stored raw reply!
        st_store = StateStore(self.root / 'bridge-state')
        st = initial_state()
        st['account'] = {'owner_id': 'wx-owner', 'bot_id': 'b1', 'bot_token': 't1', 'baseurl': 'https://ilinkai.weixin.qq.com'}
        st['contexts'] = {'wx-owner': {'token': 'c1', 'updated_at': 1000, 'invalid': False}}
        st_store.save(st)
        wx_api = _FakeWeChatAPI()
        br = Bridge(st_store, wx_api, backend=None)
        rec = {'id': 'wx-md-1', 'sender_id': 'wx-owner', 'reply': wx_res['reply'], 'client_id': 'cid-md', 'status': 'replied'}
        br.send_record(rec)
        self.assertEqual(rec['reply'], wx_res['reply'])
        self.assertIn('【核心结论】', wx_api.sent[0]['text'])
        self.assertIn('官方报告（https://example.org/doc）', wx_api.sent[0]['text'])
        self.assertNotIn('###', wx_api.sent[0]['text'])
        self.assertNotIn('**', wx_api.sent[0]['text'])

        # M28: Read-only outbox/detail/legacy-role inspection produces ZERO DB DML!
        writes_before = self.app.store.db.total_changes
        self.app.im_gateway.outbox(connector_id='telegram')
        self.app.store.list_moa_jobs()
        self.assertEqual(self.app.store.db.total_changes, writes_before)


if __name__ == '__main__':
    unittest.main()
