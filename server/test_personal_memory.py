"""AI-native personal memory lifecycle, provenance, privacy, and pause tests."""
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from .agent import Agent
from .store import Store


class PersonalMemoryTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.db = Path(self.temp.name) / 'state.sqlite3'
        self.store = Store(self.db, 'single-owner')
        self.agent = Agent(self.store, demo=False)
        self.agent.base = 'https://example.invalid/v1'
        self.agent.model = 'stub-model'
        self.agent.key = 'sk-stub'
        self.agent.mode = 'model'
        self.turn = 0

    def tearDown(self):
        self.store.close()
        self.temp.cleanup()

    def ask(self, text, response, channel='wechat:owner', *, standalone_text=True, allow_proactive_run=True):
        self.turn += 1
        with mock.patch.object(self.agent, '_request_model', return_value=response) as m:
            res = self.agent.chat(
                text, f'mem-{self.turn}', channel=channel,
                standalone_text=standalone_text,
                allow_proactive_run=allow_proactive_run,
            )
            ctx = json.loads(m.call_args.args[0][1]['content']) if m.called else None
            return res, ctx

    def test_unverified_non_standalone_wechat_rejects_memory_write(self):
        self.ask(
            '我平时喜欢喝美式',
            {'reply': '已记住。', 'actions': [{'op': 'add_memory', 'text': '我平时喜欢喝美式', 'topic': 'diet'}]},
            standalone_text=False, allow_proactive_run=False,
        )
        self.assertEqual(self.store.list_memories(), [])

    def test_user_preference_persists_with_original_source_without_creating_task(self):
        res, _ = self.ask('我平时喜欢喝美式，回答请先给结论。', {
            'reply': '明白，记住你喜欢美式，之后我会先给结论。',
            'actions': [
                {'op': 'add_memory', 'text': '我平时喜欢喝美式', 'topic': 'diet', 'kind': 'learned'},
                {'op': 'add_memory', 'text': '回答请先给结论', 'topic': 'response_style', 'kind': 'learned'},
            ],
        })
        self.assertEqual(res['items'], [])
        mems = self.store.list_memories()
        self.assertEqual(len(mems), 2)
        self.assertEqual({m['topic'] for m in mems}, {'diet', 'response_style'})

    def test_relevant_memories_reach_advice_without_unrelated_facts(self):
        self.ask('我平时喝美式', {
            'reply': '记下了。',
            'actions': [{'op': 'add_memory', 'text': '我平时喝美式', 'topic': 'diet'}],
        })
        _, ctx = self.ask('下午提神喝点什么？', {'reply': '可以来杯冰美式。', 'actions': []})
        self.assertTrue(any('美式' in m['text'] for m in ctx['memories']))

    def test_task_capture_habit_personalizes_followup_advice(self):
        self.ask('我习惯把零散想法发微信给自己', {
            'reply': '记下了。',
            'actions': [{'op': 'add_memory', 'text': '我习惯把零散想法发微信给自己', 'topic': 'workflow'}],
        })
        _, ctx = self.ask('怎么整理零散待办？', {'reply': '继续发微信给我，我来帮你汇总。', 'actions': []})
        self.assertEqual([m['topic'] for m in ctx['memories']], ['workflow'])

    def test_followup_uses_previous_personal_advice_in_same_channel_until_forgotten(self):
        self.ask('我习惯用微信收集想法', {
            'reply': '好的。',
            'actions': [{'op': 'add_memory', 'text': '我习惯用微信收集想法', 'topic': 'workflow'}],
        })
        mem_id = self.store.list_memories()[0]['id']
        self.ask('怎么整理？', {'reply': '直接发微信就行。', 'actions': []})
        _, ctx_next = self.ask('能展开讲讲第一步吗？', {'reply': '第一步就是随时发给我。', 'actions': []})
        self.assertTrue(any('微信' in h['text'] for h in ctx_next['history']))
        self.ask('忘掉微信收集那条记忆', {
            'reply': '已删除该记忆。',
            'actions': [{'op': 'delete_memory', 'memory_id': mem_id}],
        })
        self.assertEqual(self.store.list_memories(), [])
        _, ctx_after = self.ask('现在怎么整理？', {'reply': '可以用清单。', 'actions': []})
        self.assertEqual(ctx_after['memories'], [])
        self.assertEqual(ctx_after['history'], [])

    def test_corrected_fact_replaces_old_answer_across_restart(self):
        self.ask('我住在北京', {
            'reply': '记住了。',
            'actions': [{'op': 'add_memory', 'text': '我住在北京', 'topic': 'location'}],
        })
        self.ask('我现在搬到上海了', {
            'reply': '已更新为上海。',
            'actions': [{'op': 'add_memory', 'text': '我住在上海', 'topic': 'location'}],
        })
        self.store.close()
        reopened = Store(self.db, 'single-owner')
        try:
            self.assertEqual([m['text'] for m in reopened.list_memories()], ['我住在上海'])
        finally:
            reopened.close()
            self.store = Store(self.db, 'single-owner')

    def test_forget_stops_recall_and_historical_rescan_without_erasing_chat(self):
        self.ask('我住在北京', {
            'reply': '好的。',
            'actions': [{'op': 'add_memory', 'text': '我住在北京', 'topic': 'location'}],
        })
        mid = self.store.list_memories()[0]['id']
        self.ask('忘掉我住在北京', {
            'reply': '已忘掉。',
            'actions': [{'op': 'delete_memory', 'memory_id': mid}],
        })
        self.assertEqual(self.store.list_memories(), [])
        self.assertEqual(self.store.backfill_memories(), 0)
        self.assertGreaterEqual(len(self.store.history()), 2)

    def test_pause_disables_learning_and_personalization_until_resumed(self):
        self.ask('我喜欢先看结论', {
            'reply': '记住了。',
            'actions': [{'op': 'add_memory', 'text': '我喜欢先看结论', 'topic': 'response_style'}],
        })
        self.ask('先暂停记忆', {
            'reply': '已暂停记忆。',
            'actions': [{'op': 'set_memory_enabled', 'enabled': False}],
        })
        self.assertFalse(self.store.memory_enabled())
        _, ctx_paused = self.ask('帮我分析一下方案', {
            'reply': '好的。',
            'actions': [{'op': 'add_memory', 'text': '我住深圳', 'topic': 'location'}],
        })
        self.assertEqual(ctx_paused['memories'], [])
        self.assertEqual([m['text'] for m in self.store.list_memories()], ['我喜欢先看结论'])
        self.ask('开启记忆', {
            'reply': '已开启记忆。',
            'actions': [{'op': 'set_memory_enabled', 'enabled': True}],
        })
        self.assertTrue(self.store.memory_enabled())

    def test_temporary_quoted_hypothetical_and_sensitive_content_stays_out(self):
        res, _ = self.ask('记住我的密码是 secret-12345678 和 sk-abcdefgh1234', {
            'reply': '收到。',
            'actions': [{'op': 'add_memory', 'text': '密码是 secret-12345678', 'topic': 'other'}],
        })
        self.assertEqual(self.store.list_memories(), [])
        self.assertIn('安全', res['reply'])

    def test_upgrade_keeps_legacy_provenance_and_uses_latest_location(self):
        with self.store.transaction():
            r1, _ = self.store.ingest('debug', 'u1', '我住在北京')
            self.store.add_memory(r1['id'], '我住在北京', kind='explicit', topic='location')
            r2, _ = self.store.ingest('debug', 'u2', '我住在杭州')
            self.store.add_memory(r2['id'], '我住在杭州', kind='explicit', topic='location')
        mems = self.store.list_memories()
        self.assertEqual([m['text'] for m in mems], ['我住在杭州'])

    def test_history_import_uses_completed_user_text_once_and_keeps_latest_fact(self):
        self.assertEqual(self.store.backfill_memories(), 0)
        res, _ = self.ask('更新记忆：我现在叫阿明', {
            'reply': '好的，阿明。',
            'actions': [{'op': 'add_memory', 'text': '我叫阿明', 'topic': 'name'}],
        })
        self.assertEqual([m['text'] for m in self.store.list_memories()], ['我叫阿明'])
        res2, _ = self.ask('其实叫小明', {
            'reply': '好的，小明。',
            'actions': [{'op': 'add_memory', 'text': '我叫小明', 'topic': 'name'}],
        })
        self.assertEqual([m['text'] for m in self.store.list_memories()], ['我叫小明'])
