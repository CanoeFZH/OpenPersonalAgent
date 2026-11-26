"""AI-native self-portrait inquiry tests: model sees full memories and respects pause/replay."""
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from .agent import Agent
from .store import Store


class MemoryPortraitTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.store = Store(Path(self.temp.name) / 'state.sqlite3', 'single-owner')
        self.agent = Agent(self.store, demo=False)
        self.agent.base = 'https://example.invalid/v1'
        self.agent.model = 'stub-model'
        self.agent.key = 'sk-stub'
        self.agent.mode = 'model'
        self.turn = 0

    def tearDown(self):
        self.store.close()
        self.temp.cleanup()

    def seed_memory(self, text, topic='workflow'):
        self.turn += 1
        raw, _ = self.store.ingest('wechat:owner', f'seed-{self.turn}', text)
        self.store.add_memory(raw['id'], text, kind='explicit', topic=topic)

    def test_personal_inquiry_recalls_facts_without_keyword_overlap(self):
        self.seed_memory('我习惯把零散想法发微信给自己', 'workflow')
        self.seed_memory('讨论问题时我喜欢先看结论', 'response_style')
        with mock.patch.object(self.agent, '_request_model', return_value={
            'reply': '从你平时分享来看，你习惯先看结论，也喜欢用微信随手记录想法。', 'actions': [],
        }) as m:
            res = self.agent.chat('你觉得我是一个什么样的人？', 'p1', channel='wechat:owner')
        ctx = json.loads(m.call_args.args[0][1]['content'])
        self.assertEqual(len(ctx['memories']), 2)
        self.assertIn('先看结论', res['reply'])

    def test_ambiguous_question_clarifies_and_direct_question_uses_current_memory(self):
        self.seed_memory('我习惯先看结论', 'response_style')
        with mock.patch.object(self.agent, '_request_model', return_value={
            'reply': '你想聊的是你自己，还是另一位朋友？', 'actions': [],
        }):
            res = self.agent.chat('你觉得是什么样的人？', 'p2', channel='wechat:owner')
        self.assertIn('你自己', res['reply'])
        with mock.patch.object(self.agent, '_request_model', return_value={
            'reply': '你做事追求高效，喜欢先看结论。', 'actions': [],
        }) as m:
            res2 = self.agent.chat('我说的是我自己', 'p3', channel='wechat:owner')
        ctx = json.loads(m.call_args.args[0][1]['content'])
        self.assertTrue(any('先看结论' in row['text'] for row in ctx['memories']))
        self.assertIn('先看结论', res2['reply'])

    def test_portrait_is_read_only_and_same_delivery_replays_original_reply(self):
        self.seed_memory('我平时喜欢喝美式', 'diet')
        with mock.patch.object(self.agent, '_request_model', return_value={
            'reply': '你平时喜欢喝美式。', 'actions': [],
        }) as m:
            first = self.agent.chat('评价一下我', 'p-replay', channel='wechat:owner')
            second = self.agent.chat('评价一下我', 'p-replay', channel='wechat:owner')
        self.assertEqual(m.call_count, 1)
        self.assertFalse(first['replayed'])
        self.assertTrue(second['replayed'])
        self.assertEqual(first['reply'], second['reply'])
        self.assertEqual(self.store.list_items(), [])

    def test_no_saved_evidence_or_paused_memory_does_not_invent_portrait(self):
        with mock.patch.object(self.agent, '_request_model', return_value={
            'reply': '目前我记住的关于你的信息还不多。', 'actions': [],
        }) as m:
            self.agent.chat('我是什么样的人？', 'p-empty', channel='wechat:owner')
        ctx = json.loads(m.call_args.args[0][1]['content'])
        self.assertEqual(ctx['memories'], [])

        self.seed_memory('我平时喜欢喝美式', 'diet')
        self.store.set_memory_enabled(False)
        with mock.patch.object(self.agent, '_request_model', return_value={
            'reply': '记忆当前已暂停。', 'actions': [],
        }) as m2:
            self.agent.chat('我是什么样的人？', 'p-paused', channel='wechat:owner')
        ctx2 = json.loads(m2.call_args.args[0][1]['content'])
        self.assertFalse(ctx2['memory_enabled'])
        self.assertEqual(ctx2['memories'], [])

    def test_third_party_quotation_and_aspiration_keep_normal_chat_route(self):
        with mock.patch.object(self.agent, '_request_model', return_value={
            'reply': '这是在讨论你同事的说法，不会误写进你的记忆。', 'actions': [],
        }) as m:
            res = self.agent.chat('同事说“你觉得我是什么样的人”', 'p-quote', channel='wechat:owner')
        self.assertEqual(m.call_count, 1)
        self.assertEqual(res['items'], [])
        self.assertEqual(self.store.list_memories(), [])
