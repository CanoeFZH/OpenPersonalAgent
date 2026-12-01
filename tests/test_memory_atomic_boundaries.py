"""PA-130 persistence and revision checks, using synthetic owner databases."""
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from http.client import HTTPResponse
from pathlib import Path
import json
import socket
import tempfile
import threading
from threading import Barrier
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from server.http_server import Application, Handler
from server.proactive_engine import ProactiveEngine
from server.store import Store


def http_socketpair_call(handler_cls, server_obj, method, path, body=None, headers=None):
    client_sock, server_sock = socket.socketpair()
    req_headers = {'Host': '127.0.0.1', 'Connection': 'close'}
    if headers:
        req_headers.update(headers)
    payload = b''
    if body is not None:
        if isinstance(body, (dict, list)):
            payload = json.dumps(body, ensure_ascii=False).encode('utf-8')
            req_headers.setdefault('Content-Type', 'application/json')
        elif isinstance(body, str):
            payload = body.encode('utf-8')
        else:
            payload = bytes(body)
        req_headers['Content-Length'] = str(len(payload))
    req = f'{method} {path} HTTP/1.1\r\n' + ''.join(f'{k}: {v}\r\n' for k, v in req_headers.items()) + '\r\n'
    raw_req = req.encode('utf-8') + payload

    def serve():
        try:
            handler_cls(server_sock, ('127.0.0.1', 0), server_obj)
        except Exception:
            pass
        finally:
            try:
                server_sock.close()
            except OSError:
                pass

    t = threading.Thread(target=serve, daemon=True)
    t.start()
    try:
        try:
            client_sock.sendall(raw_req)
        except BrokenPipeError:
            pass
        resp = HTTPResponse(client_sock, method=method)
        resp.begin()
        status = resp.status
        resp_headers = {k.lower(): v for k, v in resp.getheaders()}
        resp_body = resp.read()
        resp.close()
        return status, resp_headers, resp_body
    finally:
        client_sock.close()
        t.join(timeout=5)


class MemoryAtomicBoundaryTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name) / 'owner.sqlite'
        self.store = Store(self.path, 'owner')
        self.addCleanup(self.store.close)
        self.now = datetime(2026, 12, 1, 12, tzinfo=timezone.utc)
        clock = patch('server.store.now_iso', return_value=self.now.isoformat())
        clock.start()
        self.addCleanup(clock.stop)

    def source(self, text, *, key='turn', standalone=True, provenance_channel='wechat:owner', result=None,
               finished=True):
        row, _ = self.store.ingest('wechat:owner', key, text)
        self.store.record_message_provenance(row['id'], provenance_channel, verified_owner=True,
                                             is_standalone=standalone)
        if finished:
            self.store.finish(row['id'], result if result is not None else {'reply': 'ok'})
        return row['id']

    @staticmethod
    def capture(store, mid, fact, **kwargs):
        return store.record_auto_memory_with_action(
            source_message_id=mid, text=fact, topic='diet', **kwargs,
        )

    def test_capture_rechecks_owner_source_and_config_at_commit(self):
        fact = '我平时喜欢喝美式'
        for label, text, fields in (
            ('forwarded', fact, {'standalone': False}),
            ('different-channel', fact, {'provenance_channel': 'debug'}),
            ('unrelated', '我周末喜欢徒步', {}),
            ('control', fact, {'result': {'control_turn': 'feedback_case'}}),
        ):
            with self.subTest(label=label):
                mid = self.source(text, key=label, **fields)
                self.assertEqual(self.capture(self.store, mid, fact)['status'], 'excluded')
        mid = self.source(fact)
        self.store.update_proactive_config(level='off')
        self.assertEqual(self.capture(self.store, mid, fact)['status'], 'level_off')
        self.assertEqual(self.store.list_proactive_actions(), [])
        self.store.update_proactive_config(level='balanced', memory_mode='confirm')
        self.assertEqual(self.capture(self.store, mid, fact, memory_mode='auto')['status'], 'draft_created')
        self.assertEqual(self.store.list_memories(), [])

    def test_snapshot_skips_ineligible_before_eighty_and_scans_tail(self):
        valid_id = self.source('我平时喜欢喝美式')
        for i in range(81):
            with self.subTest(message=i):
                if i % 3 == 0:
                    self.source('日常信息', key=str(i), result={'control_turn': 'help'})
                elif i % 3 == 1:
                    self.source('我平时喜欢喝红茶' + '原' * 1250 + ' API key', key=str(i))
                else:
                    self.source('我平时喜欢喝清茶', key=str(i), standalone=False)
        snapshot = self.store.proactive_behavior_snapshot(now_iso=self.now.isoformat())
        self.assertEqual([r['id'] for r in snapshot['memory_messages']], [valid_id])

    def test_only_current_explicit_owner_fact_overrides_proactive_settings(self):
        fact = '我平时喜欢喝美式'
        self.store.update_proactive_config(memory_mode='confirm')
        draft = self.capture(self.store, self.source(fact), fact)['action']
        self.store.update_proactive_config(level='off', memory_mode='confirm')
        for label, text, fields in (
            ('implicit', fact, {'finished': False}),
            ('different-clause', '记住我喜欢游泳。' + fact, {'finished': False}),
            ('finished', '记住：' + fact, {}),
        ):
            with self.subTest(label=label):
                mid = self.source(text, key=label, **fields)
                self.assertEqual(self.capture(self.store, mid, fact, verified_explicit_request=True)['status'], 'level_off')
        mid = self.source('记住：' + fact, key='explicit', finished=False)
        self.assertEqual(self.capture(self.store, mid, fact, verified_explicit_request=True,
                                      require_completed_source=True)['status'], 'excluded')
        self.assertEqual(self.store.list_memories(), [])
        accepted = self.capture(self.store, mid, fact, verified_explicit_request=True)
        self.assertEqual(accepted['status'], 'auto_inserted')
        self.assertEqual(self.store.get_proactive_action(draft['id'])['status'], 'invalidated')
        undo = self.store.undo_proactive_memory(action_id=accepted['action']['id'])
        self.assertTrue(undo['undone'])
        self.assertEqual(self.store.list_memories(), [])
        retry_mid = self.source('请记住：' + fact, key='reaffirmed', finished=False)
        restored = self.capture(self.store, retry_mid, fact, verified_explicit_request=True)
        self.assertEqual(restored['status'], 'auto_inserted')
        self.assertNotEqual(restored['action']['id'], accepted['action']['id'])
        self.assertFalse(self.store.undo_proactive_memory(action_id=accepted['action']['id'])['undone'])
        self.assertEqual([m['id'] for m in self.store.list_memories()], [restored['memory']['id']])

    def test_draft_cannot_overwrite_a_later_or_revised_conflict(self):
        fact = '我平时喜欢喝美式咖啡'
        current = '我平时不喜欢喝美式咖啡'
        self.store.update_proactive_config(memory_mode='confirm')
        mid = self.source(fact)
        draft = self.capture(self.store, mid, fact)['action']
        old = self.store.add_memory(self.source(current, key='opposite'), current, topic='diet')
        with self.assertRaises(ValueError):
            self.store.confirm_proactive_action(draft['id'])
        self.assertEqual(self.store.list_memories()[0]['text'], current)

        other_fact = '我其实喜欢喝美式咖啡'
        conflict = self.capture(self.store, self.source(other_fact, key='new-wording'), other_fact)['action']
        self.assertTrue(conflict['payload']['conflict'])
        self.store.update_memory(old['id'], '我不喜欢喝美式咖啡')
        with self.assertRaises(ValueError):
            self.store.confirm_proactive_action(conflict['id'])
        self.assertEqual(self.store.list_memories()[0]['text'], '我不喜欢喝美式咖啡')

    def test_hygiene_same_second_restored_edit_and_excluded_source(self):
        dirty = '我喜欢吃辣 你推荐哪家饭店'
        mid = self.source(dirty)
        mem = self.store.add_memory(mid, dirty, topic='diet')
        engine = ProactiveEngine(self.store, now=lambda: self.now)
        def proposal():
            return next(a for a in engine.run_cycle(force_ignore_interval=True)['actions']
                        if a['kind'] == 'memory_hygiene')
        first = proposal()
        self.store.update_memory(mem['id'], '我喜欢火锅')
        self.store.update_memory(mem['id'], dirty)
        with self.assertRaises(ValueError):
            self.store.confirm_proactive_action(first['id'])
        self.assertEqual(self.store.list_memories()[0]['text'], dirty)
        second = proposal()
        self.assertIsNotNone(self.store.consume_proactive_nudge(second['id'], now_iso=self.now.isoformat()))
        self.store.mark_message_memory_ineligible(mid)
        with self.assertRaises(ValueError):
            self.store.confirm_proactive_action(second['id'])
        self.assertEqual(self.store.list_memories()[0]['text'], dirty)
        self.assertFalse(any(a['kind'] == 'memory_hygiene'
                             for a in engine.run_cycle(force_ignore_interval=True)['actions']))

    def test_two_connections_racing_and_rollback_leave_exactly_one_effect(self):
        fact = '我平时喜欢喝美式'
        mid = self.source(fact)
        with patch.object(self.store, 'record_proactive_memory_effect', side_effect=RuntimeError):
            with self.assertRaises(RuntimeError):
                self.capture(self.store, mid, fact)
        self.assertEqual(self.store.list_memories(), [])
        self.assertEqual(self.store.list_proactive_actions(), [])
        other = Store(self.path, 'owner')
        self.addCleanup(other.close)
        barrier = Barrier(2)
        def write(store, background):
            barrier.wait(timeout=5)
            return self.capture(store, mid, fact, require_completed_source=background)['status']
        with ThreadPoolExecutor(max_workers=2) as executor:
            fg = executor.submit(write, self.store, False)
            bg = executor.submit(write, other, True)
            self.assertCountEqual([fg.result(timeout=10), bg.result(timeout=10)], ['auto_inserted', 'deduped'])
        self.assertEqual(len(self.store.list_memories()), 1)
        self.assertEqual(len(self.store.list_proactive_actions()), 1)
        self.assertEqual(self.store.db.execute('SELECT COUNT(*) FROM proactive_memory_effects').fetchone()[0], 1)
        tenant = Store(self.path.with_name('other.sqlite'), 'other')
        self.addCleanup(tenant.close)
        self.assertEqual(self.capture(tenant, mid, fact)['status'], 'excluded')
        self.assertEqual(tenant.list_proactive_actions(), [])


class MemoryHTTPAuthorityTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.app = Application(tmp.name, demo=True)
        self.addCleanup(self.app.close)
        self.app.agent.base = 'https://example.invalid/v1'
        self.app.agent.model = 'offline-test'
        self.app.agent.key = 'synthetic'
        self.app.agent.mode = 'model'
        self.device = self.post('/api/pair', {'code': self.app.issue_pair()})['token']

    def post(self, path, payload, token=None):
        headers = {'Authorization': 'Bearer ' + token} if token else {}
        status, _, response = http_socketpair_call(
            Handler, SimpleNamespace(app=self.app), 'POST', path, body=payload, headers=headers,
        )
        body = json.loads(response)
        self.assertEqual(status, 200, body)
        return body

    def chat(self, token, key, message):
        return self.post('/api/chat', {'text': message, 'message_id': key}, token)['reply']

    def wechat(self, key, message):
        return self.post('/api/messages', {
            'channel': 'wechat', 'sender_id': 'synthetic-owner', 'message_id': key,
            'text': message, 'standalone_text': True,
        }, self.app.admin_token)['reply']

    def test_paired_explicit_model_writes_are_denied_and_admin_remember_succeeds(self):
        fact = '我平时喜欢喝美式'
        add = {'op': 'add_memory', 'text': fact, 'topic': 'diet', 'kind': 'explicit'}
        with patch.object(self.app.agent, '_request_model', return_value={'reply': '已记住。', 'actions': [add]}):
            device_reply = self.chat(self.device, 'paired-add', '记住：' + fact)
            self.assertIn('未实际改动长期记忆', device_reply)
            self.assertNotIn('已记住', device_reply)
            self.assertEqual(self.app.store.list_memories(), [])
            self.chat(self.app.admin_token, 'admin-add', '记住：' + fact)
        before = self.app.store.list_memories()
        self.assertEqual([m['text'] for m in before], [fact])
        cases = [
            ('paired-update', '纠正一下，我平时不喜欢喝美式', {
                'op': 'update_memory', 'memory_id': before[0]['id'], 'text': '我平时不喜欢喝美式', 'topic': 'diet',
            }),
            ('paired-clear', '清空全部记忆', {'op': 'clear_memories'}),
        ]
        revision = self.app.store.memory_context_version()
        for key, text, action in cases:
            with self.subTest(key=key), patch.object(
                self.app.agent, '_request_model', return_value={'reply': '已记住。', 'actions': [action]},
            ):
                reply = self.chat(self.device, key, text)
                self.assertIn('未实际改动长期记忆', reply)
                self.assertNotIn('已记住', reply)
                self.assertEqual(self.app.store.list_memories(), before)
                self.assertEqual(self.app.store.memory_context_version(), revision)

    def test_draft_acknowledgement_and_confirm_undo_require_authority(self):
        self.app.store.update_proactive_config(memory_mode='confirm')
        fact = '我平时喜欢喝美式'
        with patch.object(self.app.agent, '_request_model', return_value={'reply': '已记住。', 'actions': []}):
            self.wechat('bind', '你好')
            reply = self.wechat('wx-draft', fact)
        action, = self.app.store.list_proactive_actions()
        self.assertEqual(action['kind'], 'remember_draft')
        confirm = '/proactive confirm ' + action['id']
        undo = '/proactive undo ' + action['id']
        self.assertIn(confirm, reply)
        self.assertNotIn('已记住', reply)
        self.assertEqual(self.app.store.list_memories(), [])
        self.assertIn('权限不足', self.chat(self.device, 'paired-confirm', confirm))
        self.assertEqual(self.app.store.get_proactive_action(action['id'])['status'], action['status'])
        self.assertEqual(self.app.store.list_memories(), [])
        self.assertIn('已新增长期记忆', self.wechat('wx-confirm', confirm))
        self.assertEqual([m['text'] for m in self.app.store.list_memories()], [fact])
        self.assertIn('权限不足', self.chat(self.device, 'paired-undo', undo))
        self.assertEqual(self.app.store.get_proactive_action(action['id'])['status'], 'consumed')
        self.assertEqual([m['text'] for m in self.app.store.list_memories()], [fact])
        self.chat(self.app.admin_token, 'admin-undo', undo)
        self.assertEqual(self.app.store.get_proactive_action(action['id'])['status'], 'undone')
        self.assertEqual(self.app.store.list_memories(), [])
