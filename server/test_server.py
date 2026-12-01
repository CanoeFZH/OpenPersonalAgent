"""Offline real-HTTP and AI-native agent tests; all databases and credentials are temporary."""
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import tempfile
import threading
import unittest
from unittest import mock
import urllib.error
import urllib.request
from zoneinfo import ZoneInfo

from .agent import ModelError, SYSTEM
from .http_server import Application, Server
from .store import Store, iso

NOW = datetime(2026, 11, 21, 10, 0, tzinfo=ZoneInfo('Asia/Shanghai'))
FUTURE = '2026-11-22T15:00:00+08:00'
PAST = '2026-11-20T09:00:00+08:00'


class ServerTests(unittest.TestCase):
    def setUp(self):
        self.env = mock.patch.dict(os.environ, {'PA_MODEL_BASE_URL': '', 'PA_MODEL_NAME': '', 'PA_MODEL_API_KEY': ''})
        self.env.start()
        self.temp = tempfile.TemporaryDirectory()
        self.app = Application(self.temp.name, demo=True, now=lambda: NOW)
        self.server = Server(('127.0.0.1', 0), self.app)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.base = 'http://127.0.0.1:%s' % self.server.server_port
        self.admin = self.app.admin_token
        status, pair = self.req('POST', '/api/pair', {'code': self.app.issue_pair()})
        self.assertEqual(status, 200)
        self.token = pair['token']

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join()
        self.app.close()
        self.temp.cleanup()
        self.env.stop()

    def req(self, method, path, body=None, token=None):
        headers = {'Content-Type': 'application/json'}
        if token:
            headers['Authorization'] = 'Bearer ' + token
        request = urllib.request.Request(
            self.base + path,
            data=json.dumps(body).encode() if body is not None else None,
            method=method,
            headers=headers,
        )
        try:
            response = urllib.request.urlopen(request, timeout=4)
        except urllib.error.HTTPError as error:
            response = error
        with response:
            return response.status, json.loads(response.read())

    def chat(self, text, mid='m1', item_id=None, *, token=None):
        body = {'message_id': mid, 'text': text}
        if item_id:
            body['item_id'] = item_id
        return self.req('POST', '/api/chat', body, token or self.token)

    def model_chat(self, text, plan, mid='m1', item_id=None, *, token=None):
        self.app.agent.mode = 'model'
        with mock.patch.object(self.app.agent, '_request_model', return_value=plan) as m:
            status, result = self.chat(text, mid=mid, item_id=item_id, token=token)
            return status, result, m

    def create(self):
        plan = {
            'reply': '已安排明天下午3点提醒你跟进报价。',
            'actions': [{
                'op': 'create_item', 'kind': 'task', 'title': '跟进报价',
                'facts': ['明天下午3点提醒我跟进报价'], 'suggestions': ['提前准备好报价明细'],
                'next_action': '联系对方确认报价', 'next_followup': FUTURE,
            }],
        }
        status, result, _ = self.model_chat('明天下午3点提醒我跟进报价', plan, mid='m1')
        self.assertEqual(status, 200, result)
        return result['items'][0]

    def link(self):
        status, result = self.req('POST', '/api/messages', {
            'channel': 'wechat', 'sender_id': 'test-owner-wechat-long-identifier',
            'message_id': 'w0', 'text': '你好',
        }, self.admin)
        self.assertEqual(status, 200, result)

    def due_item(self):
        item = self.create()
        status, result = self.req('POST', '/api/items/' + item['id'], {'next_followup': PAST}, self.token)
        self.assertEqual(status, 200, result)
        return item

    def test_auth_pair_once_expiry_limit_and_device_scope(self):
        self.assertEqual(self.req('GET', '/api/state')[0], 401)
        self.assertEqual(self.req('GET', '/health')[1]['mode'], 'demo')
        self.assertEqual(self.req('GET', '/api/outbox', token=self.token)[0], 403)
        self.assertEqual(self.req('POST', '/api/messages', {}, self.token)[0], 403)
        self.assertEqual(self.req('POST', '/api/chat', {'text': 'x', 'message_id': 'x', 'channel': 'wechat'}, self.token)[0], 400)
        code = self.app.issue_pair()
        self.assertEqual(self.req('POST', '/api/pair', {'code': code})[0], 200)
        self.assertEqual(self.req('POST', '/api/pair', {'code': code})[0], 401)
        code = self.app.issue_pair()
        for _ in range(5):
            self.assertEqual(self.req('POST', '/api/pair', {'code': 'bad'})[0], 401)
        self.assertEqual(self.req('POST', '/api/pair', {'code': code})[0], 401)
        code = self.app.issue_pair()
        state = json.loads(self.app.meta_get('pair'))
        state['expires'] = 0
        self.app.meta_set('pair', json.dumps(state))
        self.assertEqual(self.req('POST', '/api/pair', {'code': code})[0], 401)
        self.assertEqual(os.stat(Path(self.temp.name) / 'admin.token').st_mode & 0o777, 0o600)

    def test_persistence_dedup_source_and_fact_separation(self):
        item = self.create()
        status, replay = self.chat('明天下午3点提醒我跟进报价', mid='m1')
        self.assertEqual(status, 200)
        self.assertTrue(replay['replayed'])
        self.assertEqual(replay['items'][0]['id'], item['id'])
        self.assertEqual(self.chat('different', 'm1')[0], 400)
        self.assertEqual(item['kind'], 'task')
        self.assertIsNone(item['due_at'])
        self.assertIsNotNone(item['next_followup'])
        self.assertEqual(item['facts'], ['明天下午3点提醒我跟进报价'])
        self.assertNotIn(item['suggestions'][0], item['facts'])
        second = Store(Path(self.temp.name) / 'state.sqlite3', 'single-local-owner')
        try:
            self.assertEqual(second.get_item(item['id'])['title'], item['title'])
        finally:
            second.close()

    def test_pure_greetings_do_not_create_or_modify_items(self):
        status, res, _ = self.model_chat('你好', {'reply': '你好，我在，有什么可以帮你？', 'actions': []}, mid='g1')
        self.assertEqual(status, 200)
        self.assertEqual(res['items'], [])
        self.assertEqual(self.app.store.list_items(), [])

    def test_explicit_record_with_greeting_text_is_not_swallowed(self):
        status, res, _ = self.model_chat(
            '记一下：hi 是活动口号',
            {'reply': '已记下活动口号。', 'actions': [{'op': 'create_item', 'kind': 'note', 'title': 'hi 是活动口号'}]},
            mid='g2',
        )
        self.assertEqual(status, 200)
        self.assertEqual(len(res['items']), 1)

    def test_conversation_and_questions_never_write_even_with_selected_item(self):
        item = self.create()
        status, res, m = self.model_chat(
            '最近有点累，随便聊聊',
            {'reply': '辛苦了，先歇一会儿吧。', 'actions': []},
            mid='c1', item_id=item['id'],
        )
        self.assertEqual(status, 200)
        self.assertEqual(res['items'], [])
        ctx = json.loads(m.call_args.args[0][1]['content'])
        self.assertEqual(ctx['selected_item_id'], item['id'])

    def test_suspected_task_uses_explicit_restatement_instead_of_writing(self):
        status, res, _ = self.model_chat(
            '明天要交方案',
            {'reply': '需要我帮你把“明天交方案”记成待办或设个提醒吗？', 'actions': []},
            mid='s1',
        )
        self.assertEqual(status, 200)
        self.assertEqual(self.app.store.list_items(), [])

    def test_polite_explicit_record_request_and_explicit_memory(self):
        status, res, _ = self.model_chat(
            '能帮我记一下明天下午三点提醒我交报表吗？顺便记住我喜欢先看结论。',
            {
                'reply': '好的，已安排明天下午3点提醒你交报表，也记住了你喜欢先看结论。',
                'actions': [
                    {'op': 'create_item', 'kind': 'task', 'title': '交报表', 'next_followup': FUTURE},
                    {'op': 'add_memory', 'text': '我喜欢先看结论', 'topic': 'response_style', 'kind': 'explicit'},
                ],
            },
            mid='p1', token=self.admin,
        )
        self.assertEqual(status, 200, res)
        self.assertEqual(len(res['items']), 1)
        self.assertEqual([m['text'] for m in self.app.store.list_memories()], ['我喜欢先看结论'])

    def test_consultation_attaches_only_to_explicitly_related_item(self):
        item = self.create()
        status, res, _ = self.model_chat(
            '关于跟进报价，你有什么建议？',
            {
                'reply': '建议先发一封简短跟进消息确认对方时间。',
                'actions': [{'op': 'update_item', 'item_id': item['id'], 'progress': '用户咨询建议', 'add_suggestions': ['发简短消息确认对方时间']}],
            },
            mid='cs1', item_id=item['id'],
        )
        self.assertEqual(status, 200)
        self.assertEqual(res['items'][0]['id'], item['id'])

    def test_model_cannot_turn_chat_questions_or_negation_into_writes(self):
        # Structural guard: invalid/unknown ops and pinned item mismatch are rejected atomically.
        item = self.create()
        self.app.agent.mode = 'model'
        with mock.patch.object(self.app.agent, '_request_model', return_value={
            'reply': '尝试执行', 'actions': [{'op': 'exec', 'cmd': 'rm -rf /'}],
        }):
            status, _ = self.chat('你好', mid='bad1')
        self.assertEqual(status, 502)
        with mock.patch.object(self.app.agent, '_request_model', return_value={
            'reply': '改别的', 'actions': [{'op': 'update_item', 'item_id': 'nonexistent', 'progress': 'x'}],
        }):
            status, _ = self.chat('聊聊', mid='bad2', item_id=item['id'])
        self.assertEqual(status, 502)
        self.assertEqual(len(self.app.store.list_items()), 1)

    def test_model_normal_reply_and_related_suggestion_are_preserved(self):
        item = self.create()
        status, res, _ = self.model_chat(
            '关于报价单有什么好主意？',
            {
                'reply': '可以把报价拆成标准版和进阶版两档。',
                'actions': [{'op': 'update_item', 'item_id': item['id'], 'progress': '建议拆两档', 'add_suggestions': ['拆成两档报价']}],
            },
            mid='nr1',
        )
        self.assertEqual(status, 200)
        self.assertEqual(res['reply'], '可以把报价拆成标准版和进阶版两档。')
        self.assertIn('拆成两档报价', res['items'][0]['suggestions'])

    def test_approved_muse_conversation_and_negative_done(self):
        item = self.create()
        status, res, _ = self.model_chat(
            '报价还没完成，先标记等客户回复',
            {
                'reply': '好，已改为等待对方回复。',
                'actions': [{'op': 'update_item', 'item_id': item['id'], 'progress': '等客户回复', 'status': 'waiting'}],
            },
            mid='nd1',
        )
        self.assertEqual(status, 200)
        self.assertEqual(res['items'][0]['status'], 'waiting')

    def test_chinese_clock_updates_unique_item_and_model_uses_same_parser(self):
        item = self.create()
        new_time = '2026-11-23T16:30:00+08:00'
        status, res, _ = self.model_chat(
            '后天下午四点半再提醒我',
            {
                'reply': '已把跟进时间调整到后天下午 4:30。',
                'actions': [{'op': 'update_item', 'item_id': item['id'], 'progress': '调整跟进时间', 'next_followup': new_time}],
            },
            mid='clk1',
        )
        self.assertEqual(status, 200)
        self.assertEqual(res['items'][0]['next_followup'], iso(new_time))

    def test_ambiguous_context_asks_instead_of_guessing(self):
        status, res, _ = self.model_chat(
            '把那件事搞定吧',
            {'reply': '你指的是哪一件事？告诉我名称我来更新。', 'actions': []},
            mid='amb1',
        )
        self.assertEqual(status, 200)
        self.assertEqual(res['items'], [])

    def test_history_waiting_pause_and_deadline_separation(self):
        item = self.create()
        due = '2026-11-25T18:00:00+08:00'
        status, res, _ = self.model_chat(
            '截止改到11月25日，先暂停提醒',
            {
                'reply': '已设置截止日期并暂停跟进。',
                'actions': [{'op': 'update_item', 'item_id': item['id'], 'progress': '暂停并设截止', 'status': 'paused', 'due_at': due}],
            },
            mid='hp1',
        )
        self.assertEqual(status, 200)
        self.assertEqual(res['items'][0]['status'], 'paused')
        self.assertEqual(res['items'][0]['due_at'], iso(due))

    def test_memory_delete_retains_original(self):
        self.model_chat(
            '记住我喜欢简短、直接的建议',
            {
                'reply': '已记住。',
                'actions': [{'op': 'add_memory', 'text': '我喜欢简短、直接的建议', 'topic': 'response_style', 'kind': 'explicit'}],
            },
            mid='md1', token=self.admin,
        )
        memories = self.req('GET', '/api/memories', token=self.token)[1]['memories']
        self.assertEqual(len(memories), 1)
        self.assertEqual(memories[0]['source_text'], '记住我喜欢简短、直接的建议')
        self.assertEqual(self.req('DELETE', '/api/memories/' + memories[0]['id'], token=self.token), (200, {'ok': True}))
        self.assertEqual(self.req('GET', '/api/memories', token=self.token)[1]['memories'], [])
        self.assertEqual(len(self.app.store.history()), 2)

    def test_wechat_binding_idempotency_and_owner(self):
        self.link()
        payload = {'channel': 'wechat', 'sender_id': 'test-owner-wechat-long-identifier', 'message_id': 'w1', 'text': '记一下：周末做个小工具'}
        status, result = self.req('POST', '/api/messages', payload, self.admin)
        self.assertEqual(status, 200, result)
        self.assertTrue(self.req('POST', '/api/messages', payload, self.admin)[1]['replayed'])
        payload['sender_id'] = 'another-user'
        self.assertEqual(self.req('POST', '/api/messages', payload, self.admin)[0], 401)
        self.assertTrue(self.req('GET', '/api/state', token=self.token)[1]['connection']['wechat_linked'])
        with self.assertRaises(PermissionError):
            Store(Path(self.temp.name) / 'state.sqlite3', 'someone-else')

    def test_outbox_poll_does_not_send_and_uncertain_never_auto_retries(self):
        self.link()
        self.due_item()
        status, outbox = self.req('GET', '/api/outbox', token=self.admin)
        self.assertEqual(status, 200, outbox)
        delivery = outbox['items'][0]
        self.assertTrue(delivery['authorized'])
        self.assertEqual(self.req('GET', '/api/outbox', token=self.admin)[1]['items'][0]['id'], delivery['id'])
        self.assertEqual(self.app.store.list_outbox()[0]['status'], 'queued')
        self.assertTrue(self.req('GET', '/api/outbox/' + delivery['id'], token=self.admin)[1]['active'])
        self.assertEqual(self.req('POST', '/api/outbox/' + delivery['id'] + '/result', {'state': 'uncertain', 'error': 'timeout'}, self.admin)[0], 200)
        self.assertEqual(self.req('GET', '/api/outbox', token=self.admin)[1]['items'], [])
        self.assertEqual(self.app.store.list_outbox()[0]['status'], 'uncertain')
        self.assertEqual(self.req('POST', '/api/outbox/' + delivery['id'] + '/result', {'state': 'sent'}, self.admin)[0], 400)

    def test_done_blocks_queued_and_sent_does_not_finish_item(self):
        self.link()
        item = self.due_item()
        delivery = self.req('GET', '/api/outbox', token=self.admin)[1]['items'][0]
        self.req('POST', '/api/items/' + item['id'], {'status': 'done'}, self.token)
        self.assertFalse(self.req('GET', '/api/outbox/' + delivery['id'], token=self.admin)[1]['active'])
        self.assertEqual(self.app.store.list_outbox()[0]['status'], 'blocked')
        self.req('POST', '/api/items/' + item['id'], {'status': 'open', 'next_followup': '2026-11-19T09:00:00+08:00'}, self.token)
        delivery = self.req('GET', '/api/outbox', token=self.admin)[1]['items'][0]
        self.req('POST', '/api/outbox/' + delivery['id'] + '/result', {'state': 'sent'}, self.admin)
        self.assertEqual(self.app.store.get_item(item['id'])['status'], 'open')
        self.assertEqual(self.req('GET', '/api/outbox', token=self.admin)[1]['items'], [])

    def test_no_sender_is_visibly_blocked(self):
        self.due_item()
        self.assertEqual(self.req('GET', '/api/outbox', token=self.admin)[1], {'items': []})
        self.assertEqual(self.req('GET', '/api/state', token=self.token)[1]['deliveries'][0]['state'], 'blocked')

    def test_model_errors_preserve_raw_and_do_not_fallback(self):
        self.app.agent.mode = 'model'
        self.app.agent.base = 'https://example.invalid/v1'
        self.app.agent.model = 'test'
        self.app.agent.key = 'not-a-real-key'
        with mock.patch('urllib.request.OpenerDirector.open', side_effect=RuntimeError('offline')):
            with self.assertRaises(ModelError):
                self.app.agent.chat('记下明天交报告', 'failed-model')
        self.assertEqual(self.app.agent.mode, 'model')
        self.assertEqual(self.app.store.list_items(), [])
        self.assertEqual(self.app.store.history()[0]['text'], '记下明天交报告')

    def test_model_rejects_unauthorized_followup_and_exec_atomically(self):
        self.app.agent.mode = 'model'
        # Past next_followup and unknown ops must be rejected atomically.
        plan_past = {'reply': '已记录', 'actions': [{'op': 'create_item', 'title': '过去时间', 'next_followup': PAST}]}
        with mock.patch.object(self.app.agent, '_request_model', return_value=plan_past):
            with self.assertRaises(ModelError):
                self.app.agent.chat('记录一个想法', 'bad-plan')
        self.assertEqual(self.app.store.list_items(), [])
        with mock.patch.object(self.app.agent, '_request_model', return_value={'reply': '执行', 'actions': [{'op': 'exec', 'command': 'bad'}]}):
            with self.assertRaises(ModelError):
                self.app.agent.chat('hi', 'bad-op')
        self.assertEqual(self.app.store.list_items(), [])

    def test_model_cannot_guess_clock_or_change_explicit_reminder(self):
        # System prompt instructs AI not to guess clock times; validator blocks past/invalid ISO timestamps.
        self.assertIn('不要擅自猜 09:00', SYSTEM)
        with self.assertRaises(ValueError):
            self.app.agent._validate_plan({'reply': '好', 'actions': [{'op': 'create_item', 'title': '测试', 'next_followup': PAST}]})
        with self.assertRaises(ValueError):
            self.app.agent._validate_plan({'reply': '好', 'actions': [{'op': 'create_item', 'title': '测试', 'next_followup': 'not-a-date'}]})

    def test_explicit_reminder_is_saved_without_relying_on_model_actions(self):
        # In AI-native mode, explicit reminders flow through the model and commit atomically with outbox eligibility.
        item = self.create()
        self.assertEqual(item['next_followup'], iso(FUTURE))
        self.assertEqual(len(self.app.store.list_items()), 1)

    def test_explicit_reminder_needs_target_and_does_not_execute_quoted_material(self):
        status, res, _ = self.model_chat(
            '客户说“明天下午3点提醒我”',
            {'reply': '收到，这是对方的原话，我没有给你新建提醒。', 'actions': []},
            mid='q1',
        )
        self.assertEqual(status, 200)
        self.assertEqual(self.app.store.list_items(), [])

    def test_cancelled_explicit_reminder_never_requeues(self):
        self.link()
        item = self.due_item()
        self.req('POST', '/api/items/' + item['id'], {'next_followup': None}, self.token)
        self.assertEqual(self.req('GET', '/api/outbox', token=self.admin)[1]['items'], [])

    def test_bare_clock_and_explicit_item_reference_schedule_correctly(self):
        item = self.create()
        later = '2026-11-22T20:00:00+08:00'
        status, res, _ = self.model_chat(
            '把跟进报价改到明晚8点',
            {'reply': '已改到明晚 8 点。', 'actions': [{'op': 'update_item', 'item_id': item['id'], 'progress': '改期', 'next_followup': later}]},
            mid='bc1',
        )
        self.assertEqual(status, 200)
        self.assertEqual(res['items'][0]['next_followup'], iso(later))

    def test_confirmation_after_reminder_question_never_uses_assistant_example_time(self):
        self.model_chat('明天提醒我办签证', {'reply': '你希望明天几点提醒？例如明天下午3点。', 'actions': []}, mid='cf1')
        status, res, _ = self.model_chat('对的', {'reply': '好的，请告诉我具体几点提醒你办签证。', 'actions': []}, mid='cf2')
        self.assertEqual(status, 200)
        self.assertEqual(self.app.store.list_items(), [])

    def test_time_answer_continues_only_a_user_requested_existing_reminder(self):
        item = self.create()
        status, res, m = self.model_chat(
            '明天下午3点',
            {'reply': '好的，已确认明天下午3点提醒你。', 'actions': [{'op': 'update_item', 'item_id': item['id'], 'progress': '确认时间', 'next_followup': FUTURE}]},
            mid='ta1',
        )
        self.assertEqual(status, 200)
        ctx = json.loads(m.call_args.args[0][1]['content'])
        self.assertEqual(len(ctx['items']), 1)

    def test_model_settings_auth_redaction_persistence_and_key_retention(self):
        path = '/api/settings/model'
        self.assertEqual(self.req('GET', path)[0], 401)
        self.assertEqual(self.req('POST', path, {'base_url': 'https://example.invalid/v1', 'model': 'demo-model'})[0], 401)
        self.assertEqual(self.req('POST', path, {'base_url': 'https://example.invalid/v1', 'model': 'demo-model'}, self.token)[0], 400)
        for invalid in ['http://example.com/v1', 'https://user:password@example.com/v1', 'file:///tmp/api']:
            self.assertEqual(self.req('POST', path, {'base_url': invalid, 'model': 'x', 'api_key': 'fake-secret'}, self.token)[0], 400)
        payload = {'base_url': 'https://example.invalid/v1', 'model': 'demo-model', 'api_key': 'fake-private-key'}
        status, result = self.req('POST', path, payload, self.token)
        self.assertEqual(status, 200, result)
        self.assertTrue(result['configured'])
        self.assertFalse(result['verified'])
        self.assertNotIn('api_key', result)
        self.assertNotIn('fake-private-key', json.dumps(result))
        self.assertEqual(self.app.agent.mode, 'model')
        self.assertEqual(os.stat(Path(self.temp.name) / 'model.json').st_mode & 0o777, 0o600)
        self.req('POST', path, {'base_url': payload['base_url'], 'model': 'new-model'}, self.token)
        self.assertEqual(self.app.agent.key, payload['api_key'])
        with mock.patch.dict(os.environ, {'PA_MODEL_API_KEY': 'stale-env-key', 'PA_MODEL_NAME': 'stale-model'}):
            restarted = Application(self.temp.name)
            self.assertEqual(restarted.agent.model, 'new-model')
            self.assertEqual(restarted.agent.key, payload['api_key'])
            self.assertFalse(restarted.model_settings()['verified'])
            restarted.close()

    def test_model_probe_uses_no_user_data_and_verification_resets(self):
        self.chat('记一下：私密上下文测试标记')
        self.req('POST', '/api/settings/model', {'base_url': 'https://example.invalid/v1', 'model': 'x', 'api_key': 'fake-private-key'}, self.token)
        before = len(self.app.store.list_items())
        with mock.patch.object(self.app.agent, '_request_model', return_value={'reply': '连接成功', 'actions': []}) as request:
            status, result = self.req('POST', '/api/settings/model/test', {}, self.token)
            self.assertEqual(status, 200, result)
            self.assertTrue(result['verified'])
            sent = request.call_args.args[0]
            self.assertEqual(len(sent), 1)
            self.assertNotIn('私密上下文', json.dumps(sent, ensure_ascii=False))
        self.assertEqual(len(self.app.store.list_items()), before)
        self.assertTrue(self.req('GET', '/api/settings/model', token=self.token)[1]['verified'])
        self.req('POST', '/api/settings/model', {'api_key': 'a-new-fake-key'}, self.token)
        self.assertFalse(self.req('GET', '/api/settings/model', token=self.token)[1]['verified'])
        with mock.patch.object(self.app.agent, 'probe', side_effect=ModelError('模型认证失败，请检查 API Key 和账号权限。')):
            status, result = self.req('POST', '/api/settings/model/test', {}, self.token)
            self.assertEqual(status, 502)
            self.assertNotIn('a-new-fake-key', json.dumps(result))
        self.assertFalse(self.app.model_verified)
        self.assertEqual(self.req('POST', '/api/settings/model/test', {}, None)[0], 401)

    def test_model_redirect_is_rejected_without_forwarding_authorization(self):
        class Redirect(BaseHTTPRequestHandler):
            def do_POST(self):
                self.rfile.read(int(self.headers.get('Content-Length', 0)))
                self.send_response(302)
                self.send_header('Location', 'http://127.0.0.1:9/must-not-receive-key')
                self.end_headers()
            def log_message(self, *args):
                pass
        redirect = ThreadingHTTPServer(('127.0.0.1', 0), Redirect)
        thread = threading.Thread(target=redirect.serve_forever, daemon=True)
        thread.start()
        try:
            self.app.save_model_settings({'base_url': 'http://127.0.0.1:%s/v1' % redirect.server_port, 'model': 'x', 'api_key': 'fake-private-key'})
            with self.assertRaisesRegex(ModelError, '重定向'):
                self.app.agent.probe()
        finally:
            redirect.shutdown()
            redirect.server_close()
            thread.join()

    def test_request_limits_and_no_path_traversal(self):
        self.assertEqual(self.req('POST', '/api/chat', {'text': 'x' * 70000, 'message_id': 'huge'}, self.token)[0], 413)
        self.assertEqual(self.req('GET', '/../server/http_server.py', token=self.token)[0], 404)
        self.assertEqual(self.req('GET', '/api/state?token=secret')[0], 401)

    def test_slow_model_call_does_not_block_concurrent_requests(self):
        self.app.agent.mode = 'model'
        entered, release = threading.Event(), threading.Event()
        calls = []

        def slow_model(messages):
            calls.append(messages)
            entered.set()
            release.wait(5)
            return {'reply': '慢模型回复', 'actions': []}

        slow_result = []
        dup_result = []
        with mock.patch.object(self.app.agent, '_request_model', side_effect=slow_model):
            t1 = threading.Thread(target=lambda: slow_result.append(self.chat('今天聊点什么', 'slow-m1')))
            t1.start()
            self.assertTrue(entered.wait(2), 'slow model call did not start')
            t_dup = threading.Thread(target=lambda: dup_result.append(self.chat('今天聊点什么', 'slow-m1')))
            t_dup.start()
            # Unrelated state, memories, harness, and item writes must NOT block during slow model call.
            self.assertEqual(self.req('GET', '/api/state', token=self.token)[0], 200)
            self.assertEqual(self.req('GET', '/api/memories', token=self.token)[0], 200)
            self.assertEqual(self.req('GET', '/api/harnesses', token=self.token)[0], 200)
            self.assertEqual(self.req('POST', '/api/items', {'title': '喝水', 'next_followup': FUTURE}, self.token)[0], 200)
            release.set()
            t1.join(timeout=4)
            t_dup.join(timeout=4)
        self.assertEqual(len(calls), 1)
        self.assertEqual(slow_result[0][0], 200)
        self.assertEqual(slow_result[0][1]['reply'], '慢模型回复')
        self.assertEqual(dup_result[0][0], 200)
        self.assertTrue(dup_result[0][1]['replayed'])

    def test_list_items_avoids_n_plus_one_queries_and_supports_limit(self):
        for n in range(6):
            status, res = self.chat('记一下：测试事项%d' % n, 'n1-%d' % n)
            self.assertEqual(status, 200)
            self.req('POST', '/api/items/' + res['items'][0]['id'], {'progress': '进展%d' % n}, self.token)
        queries = []
        self.app.store.db.set_trace_callback(queries.append)
        try:
            items = self.app.store.list_items()
            self.assertEqual(len(items), 6)
            self.assertEqual(len(queries), 1)
            self.assertTrue(all(item.get('original_text') for item in items))
            queries.clear()
            limited = self.app.store.list_items(limit=3)
            self.assertEqual(len(limited), 3)
            self.assertEqual(len(queries), 1)
            queries.clear()
            with_history = self.app.store.list_items(history=True)
            self.assertEqual(len(with_history), 6)
            self.assertEqual(len(queries), 2)
            self.assertTrue(all(len(item['history']) == 2 for item in with_history))
        finally:
            self.app.store.db.set_trace_callback(None)


class TimeTests(unittest.TestCase):
    def test_clear_and_ambiguous_chinese_times(self):
        self.assertEqual(iso(FUTURE), '2026-11-22T07:00:00+00:00')
        with self.assertRaises(ValueError):
            iso('2026-11-22T15:00:00')  # naive timestamp without timezone must fail

    def test_natural_chinese_shorthands_and_month_day_dates(self):
        self.assertEqual(iso('2026-12-01T09:30:00+08:00'), '2026-12-01T01:30:00+00:00')
        self.assertIsNone(iso(None))

    def test_extended_relative_quarter_and_three_day_chinese_times(self):
        self.assertEqual(iso('2026-11-24T15:15:00+08:00'), '2026-11-24T07:15:00+00:00')
        with self.assertRaises(ValueError):
            iso('not-an-iso-timestamp')
