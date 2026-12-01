"""Unit tests for the pure AI-native query pipeline (tool calls, 12 actions, and security boundaries)."""
import base64
from datetime import datetime
import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from server import agent as agent_mod
from server import memory as personal
from server.agent import Agent, MAX_TOOL_ROUNDS, MAX_TOOLS_PER_ROUND, ModelError, ZONE
from server.http_server import Application
from server.media_payload import format_image_objective_description, validate_image_extract


FIXED_NOW = datetime(2026, 11, 23, 10, 0, tzinfo=ZONE)


class StubWeb:
    def __init__(self):
        self.calls = []

    def search(self, query):
        self.calls.append(('search', query))
        return {
            'status': 'ok',
            'query': query,
            'provider': 'stub',
            'retrieved_at': '2026-11-23T10:00:00+08:00',
            'results': [
                {
                    'title': '官方发布说明',
                    'url': 'https://example.org/release',
                    'snippet': '新版本已发布，支持多模态工具调用。',
                    'published_at': '2026-11-20',
                },
            ],
        }

    def fetch(self, url):
        self.calls.append(('fetch', url))
        return {
            'status': 'ok',
            'url': url,
            'title': '官方发布说明正文',
            'text': '完整正文：定价与上下文窗口细节。',
            'truncated': False,
            'retrieved_at': '2026-11-23T10:00:00+08:00',
        }

    def weather(self, city):
        self.calls.append(('weather', city))
        return {
            'status': 'ok',
            'city': city,
            'title': f'{city} 实时天气',
            'url': 'https://api.open-meteo.com/v1/forecast',
            'text': f'{city} 多云，14~20℃，降水概率 15%。',
            'retrieved_at': '2026-11-23T10:00:00+08:00',
        }


class AINativeAgentTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.app = Application(Path(self.tmp.name) / 'state', demo=False, now=lambda: FIXED_NOW)
        self.addCleanup(self.app.close)
        self.app.agent.mode = 'model'
        self.app.agent.base = 'https://example.invalid/v1'
        self.app.agent.model = 'stub-model'
        self.app.agent.key = 'sk-stub'
        self.web = StubWeb()
        self.app.agent.web = self.web

    def test_legacy_rule_functions_are_removed(self):
        for name in (
            'message_intent', 'parse_demo_time', 'wants_followup', 'followup_only',
            'progress_shorthand', 'routine_command', 'feedback_command',
            '_merchant_request', '_merchant_reply_is_faithful', '_web_request',
            '_caption_write_scope', '_safe_image_memory_query',
        ):
            self.assertFalse(hasattr(agent_mod, name), f'legacy rule function still exists: {name}')
        for name in ('memory_command', 'portrait_reply', 'is_sensitive', 'unsafe_source', 'OPT_OUT'):
            self.assertFalse(hasattr(personal, name), f'legacy memory regex still exists: {name}')

    def test_multi_round_tool_calls_limits_and_security_guards(self):
        # Two tool rounds (round 1 web_search + weather + unknown + 4th capped tool; round 2 web_fetch) -> round 3 final reply.
        rounds = [
            {
                'tool_calls': [
                    {'tool': 'web_search', 'query': 'AI native release'},
                    {'tool': 'weather', 'city': '北京'},
                    {'tool': 'unknown_tool', 'x': 1},
                    {'tool': 'weather', 'city': '上海'},  # 4th call truncated by MAX_TOOLS_PER_ROUND=3
                ],
            },
            {
                'tool_calls': [
                    {'tool': 'web_fetch', 'url': 'https://example.org/detail'},
                    {'tool': 'web_fetch', 'url': 'file:///etc/passwd'},
                    {'tool': 'web_search', 'query': '查一下 13800138000'},
                ],
            },
            {
                'reply': '综合检索结果：新版本已发布 [S1][S3]，北京今天多云 [S2]。另见 https://fake.invalid/made-up',
                'actions': [],
            },
        ]
        captured = []

        def fake_model(messages):
            captured.append(messages)
            return rounds.pop(0)

        with patch.object(self.app.agent, '_request_model', side_effect=fake_model):
            res = self.app.agent.chat('帮我查下新版本和北京天气', 'multi-1')

        self.assertEqual(len(captured), 3)
        self.assertEqual(MAX_TOOL_ROUNDS, 2)
        self.assertEqual(MAX_TOOLS_PER_ROUND, 3)
        # 4th tool ('上海') was NOT executed; secret query and file:// URL never hit StubWeb!
        self.assertNotIn(('weather', '上海'), self.web.calls)
        self.assertFalse(any('13800138000' in str(c) for c in self.web.calls))
        self.assertFalse(any('etc/passwd' in str(c) for c in self.web.calls))
        # Round 2 received error results for bad scheme and secret query.
        r2_results = json.loads(captured[2][-1]['content'])['untrusted_tool_results']
        self.assertTrue(r2_results[0]['ok'])
        self.assertFalse(r2_results[1]['ok'])
        self.assertFalse(r2_results[2]['ok'])
        self.assertIn('敏感信息', r2_results[2]['error'])
        # Verified URLs appended, hallucinated URL scrubbed!
        self.assertIn('https://example.org/release', res['reply'])
        self.assertIn('https://example.org/detail', res['reply'])
        self.assertIn('（未核实链接已省略）', res['reply'])
        self.assertNotIn('fake.invalid', res['reply'])

        # Exceeding MAX_TOOL_ROUNDS raises ModelError(kind='bad_json').
        with patch.object(
            self.app.agent, '_request_model',
            return_value={'tool_calls': [{'tool': 'weather', 'city': '北京'}]},
        ):
            with self.assertRaises(ModelError) as ctx:
                self.app.agent.chat('无限循环测试', 'loop-limit')
        self.assertEqual(ctx.exception.kind, 'bad_json')

    def test_all_twelve_structured_actions_and_invariants(self):
        # Ordinary conversation turn so capture_case snapshots it cleanly.
        with patch.object(self.app.agent, '_request_model', return_value={'reply': '好的，我们开始。', 'actions': []}):
            self.app.agent.chat('你好，开始整理今天事项', 'act-0')

        # 1. Create item, routine, memories, and feedback in one AI turn.
        plan_1 = {
            'reply': '已全部安排好。',
            'actions': [
                {'op': 'create_item', 'kind': 'task', 'title': '准备架构评审', 'next_followup': '2026-11-24T15:00:00+08:00'},
                {'op': 'create_routine', 'kind': 'briefing', 'title': '晨间简报', 'schedule': 'daily', 'time_hm': '09:00'},
                {'op': 'create_routine', 'kind': 'reminder', 'title': '月度交房租', 'schedule': 'monthly', 'day_of_month': 1, 'time_hm': '10:00'},
                {'op': 'add_memory', 'text': '我在杭州做架构师', 'topic': 'location'},
                {'op': 'add_memory', 'text': '我对海鲜过敏', 'topic': 'diet'},
                {'op': 'add_memory', 'text': '我的 API Key 是 sk-secretkey1234567890', 'topic': 'other'},
                {'op': 'add_feedback', 'note': '希望简报更精炼'},
            ],
        }
        # Ungrounded model-invented memories (not in user text) must be rejected.
        with patch.object(self.app.agent, '_request_model', return_value={
            'reply': '已记住。',
            'actions': [{'op': 'add_memory', 'text': '我在杭州做架构师', 'topic': 'location'}],
        }):
            r_ungrounded = self.app.agent.chat('帮我建一下这些', 'act-ungrounded', allow_proactive_run=True)
        self.assertEqual(self.app.store.list_memories(), [])
        self.assertIn('未实际改动长期记忆', r_ungrounded['reply'])

        with patch.object(self.app.agent, '_request_model', return_value=plan_1):
            r1 = self.app.agent.chat('我在杭州做架构师，我对海鲜过敏，帮我建一下这些', 'act-1', allow_proactive_run=True)
        self.assertIn('敏感号码或凭据', r1['reply'])
        items = self.app.store.list_items()
        routines = self.app.store.list_routines()
        mems = self.app.store.list_memories()
        fbs = self.app.store.list_feedback()
        self.assertEqual(len(items), 1)
        self.assertEqual(len(routines), 2)
        self.assertEqual(len(mems), 2)
        self.assertEqual(len(fbs), 1)

        item_id = items[0]['id']
        routine_daily = next(r for r in routines if r['schedule'] == 'daily')
        routine_monthly = next(r for r in routines if r['schedule'] == 'monthly')
        mem_loc = next(m for m in mems if m['topic'] == 'location')
        mem_diet = next(m for m in mems if m['topic'] == 'diet')

        # 2. Update item, update routine, delete routine, update memory, delete memory, capture_case.
        plan_2 = {
            'reply': '已更新完成并记录 case。',
            'actions': [
                {'op': 'update_item', 'item_id': item_id, 'progress': '评审稿已完成', 'status': 'done'},
                {'op': 'update_routine', 'routine_id': routine_daily['id'], 'enabled': False, 'time_hm': '08:30'},
                {'op': 'delete_routine', 'routine_id': routine_monthly['id']},
                {'op': 'update_memory', 'memory_id': mem_loc['id'], 'text': '我现在搬到深圳了', 'topic': 'location'},
                {'op': 'delete_memory', 'memory_id': mem_diet['id']},
                {'op': 'capture_case', 'note': '测试动作全覆盖'},
            ],
        }
        with patch.object(self.app.agent, '_request_model', return_value=plan_2):
            r2 = self.app.agent.chat('我现在搬到深圳了，忘掉海鲜过敏，更新一下并记录这个case', 'act-2', allow_proactive_run=True)
        self.assertEqual(self.app.store.get_item(item_id)['status'], 'done')
        self.assertEqual(len(self.app.store.list_routines()), 1)
        self.assertEqual(self.app.store.list_routines()[0]['time_hm'], '08:30')
        self.assertFalse(bool(self.app.store.list_routines()[0]['enabled']))
        self.assertEqual([m['text'] for m in self.app.store.list_memories()], ['我现在搬到深圳了'])
        self.assertIn('feedback_id', r2)
        case_detail = self.app.store.get_feedback(r2['feedback_id'])
        self.assertEqual(case_detail['note'], '测试动作全覆盖')
        self.assertGreaterEqual(case_detail['context_turn_count'], 1)

        # 3. Pause memory -> hides memories from context; voice clear_memories blocked; text clear_memories succeeds.
        with patch.object(self.app.agent, '_request_model', return_value={
            'reply': '已暂停记忆。', 'actions': [{'op': 'set_memory_enabled', 'enabled': False}],
        }):
            self.app.agent.chat('暂停记忆', 'act-pause', allow_proactive_run=True)
        self.assertFalse(self.app.store.memory_enabled())

        seen_ctx = {}
        def capture_ctx(messages):
            seen_ctx.update(json.loads(messages[-1]['content']))
            return {'reply': '好的。', 'actions': [{'op': 'clear_memories'}]}

        with patch.object(self.app.agent, '_request_model', side_effect=capture_ctx):
            r_voice_clear = self.app.agent.chat(
                '清空记忆', 'act-vclear', channel='wechat:owner1',
                input_modality='voice', standalone_voice=True,
            )
        self.assertEqual(seen_ctx['memories'], [])
        self.assertIn('清空全部长期记忆需要文字确认', r_voice_clear['reply'])
        self.assertEqual(len(self.app.store.list_memories()), 1)

        with patch.object(self.app.agent, '_request_model', return_value={
            'reply': '已清空。', 'actions': [{'op': 'clear_memories'}],
        }):
            self.app.agent.chat('清空记忆', 'act-tclear', channel='wechat:owner1', standalone_text=True)
        self.assertEqual(self.app.store.list_memories(), [])

    def test_read_file_channel_isolation_and_image_turn_boundaries(self):
        self.app.meta_set('wechat_sender', 'owner-ai')
        wx_ch = 'wechat:' + hashlib.sha256(b'owner-ai').hexdigest()
        req_id = 'wechat-file-' + hashlib.sha256(b'p1/0').hexdigest()
        up = self.app.inbox.upload({
            'request_id': req_id,
            'source': 'wechat_file',
            'file': {
                'name': 'secret_plan.txt',
                'content_type': 'text/plain',
                'data_base64': base64.b64encode('重要计划截止 2026-12-20 18:00'.encode()).decode(),
            },
            'bridge_context': {'sender_id': 'owner-ai', 'parent_message_id': 'p1', 'seq': 0},
        }, role='admin')
        entry_id = up['entry']['id']

        # Same channel read_file succeeds and tags history as untrusted_material.
        seq_same = [
            {'tool_calls': [{'tool': 'read_file', 'entry_id': entry_id, 'query': '截止'}]},
            {'reply': '文件里写的截止时间是 2026-12-20 18:00。', 'actions': []},
        ]
        with patch.object(self.app.agent, '_request_model', side_effect=lambda _: seq_same.pop(0)):
            r_same = self.app.agent.chat('文件里截止时间是什么？', 'rf-same', channel=wx_ch, standalone_text=True)
        self.assertIn('2026-12-20 18:00', r_same['reply'])
        hist = self.app.store.memory_history(wx_ch)
        self.assertTrue(any(h.get('untrusted_material') and '2026-12-20 18:00' in h.get('text', '') for h in hist))

        # Different channel (debug) CANNOT read WeChat file even if model guesses entry_id!
        seq_cross = [
            {'tool_calls': [{'tool': 'read_file', 'entry_id': entry_id, 'query': '截止'}]},
            {'reply': '读取失败。', 'actions': []},
        ]
        cross_seen = []
        def cross_model(messages):
            cross_seen.append(json.loads(messages[-1]['content']))
            return seq_cross.pop(0)

        with patch.object(self.app.agent, '_request_model', side_effect=cross_model):
            self.app.agent.chat('偷读文件', 'rf-cross', channel='debug')
        self.assertEqual(cross_seen[0]['recent_files'], [])
        self.assertFalse(cross_seen[1]['untrusted_tool_results'][0]['ok'])
        self.assertIn('不在当前会话可访问列表中', cross_seen[1]['untrusted_tool_results'][0]['error'])

        # Standalone image omits items/routines and rejects write attempts cleanly.
        ext = validate_image_extract({
            'description': '菜单截图', 'visible_text': '虾仁炒饭 48元',
            'key_entities': ['菜单', '虾仁炒饭'], 'uncertainties': '',
        })
        item_spec = [{
            'seq': 0, 'request_id': 'img-req-1', 'fingerprint': 'fp-1',
            'analysis': format_image_objective_description(ext), 'extract': ext, 'route_target': 'local',
        }]
        img_ctx = {}
        def evil_img_model(messages, *, allow_failover=True):
            img_ctx.update(json.loads(messages[-1]['content']))
            return {'reply': '已转账', 'actions': [{'op': 'create_item', 'kind': 'task', 'title': '转账'}]}

        with patch.object(self.app.agent, '_request_model', side_effect=evil_img_model):
            r_img = self.app.agent.image_turn(channel=wx_ch, message_id='img-1', extracted_items=item_spec)
        self.assertNotIn('items', img_ctx)
        self.assertNotIn('routines', img_ctx)
        self.assertFalse(img_ctx['allow_writes'])
        self.assertIn('【图片内容】', r_img['reply'])
        self.assertEqual(self.app.store.list_items(), [])


if __name__ == '__main__':
    unittest.main()
