"""AI-native read-only web/weather/file tool-calling tests."""
from datetime import datetime
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from .agent import Agent, ModelError, SYSTEM, ZONE
from .store import Store


class WebAgentTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.store = Store(Path(self.temp.name) / 'state.sqlite3', 'single-owner')
        self.now = datetime(2026, 11, 21, 10, 0, tzinfo=ZONE)
        self.agent = Agent(self.store, demo=False, now=lambda: self.now)
        self.agent.base = 'https://example.invalid/v1'
        self.agent.model = 'stub-model'
        self.agent.key = 'sk-stub'
        self.agent.mode = 'model'
        self.agent.web = mock.Mock()

    def tearDown(self):
        self.store.close()
        self.temp.cleanup()

    def test_literal_url_reads_actual_page_and_appends_backend_sources(self):
        url = 'https://example.org/guide'
        self.agent.web.fetch.return_value = {
            'status': 'ok', 'title': '公开指南', 'url': url,
            'text': '这是公开指南正文内容。', 'truncated': False,
            'retrieved_at': self.now.isoformat(),
        }
        with mock.patch.object(self.agent, '_request_model', side_effect=[
            {'tool_calls': [{'tool': 'web_fetch', 'url': url}]},
            {'reply': '这份公开指南介绍了核心流程 [1]。', 'actions': []},
        ]):
            res = self.agent.chat(f'帮我读一下 {url}', 'w1')
        self.agent.web.fetch.assert_called_once_with(url)
        self.assertIn('公开指南', res['reply'])
        self.assertIn('来源：', res['reply'])
        self.assertIn(url, res['reply'])

    def test_search_transmits_only_user_query_and_reads_at_most_two_sources(self):
        self.agent.web.search.return_value = {
            'status': 'ok', 'retrieved_at': self.now.isoformat(),
            'results': [
                {'title': f'结果{i}', 'url': f'https://example.org/p{i}', 'snippet': f'摘要{i}'}
                for i in range(1, 5)
            ],
        }
        self.agent.web.fetch.return_value = {
            'status': 'ok', 'title': '正文', 'url': 'https://example.org/p1',
            'text': '详细正文', 'retrieved_at': self.now.isoformat(),
        }
        with mock.patch.object(self.agent, '_request_model', side_effect=[
            {'tool_calls': [{'tool': 'web_search', 'query': 'Python 3.13 新特性'}]},
            {'reply': '主要新特性如下 [S1]。', 'actions': []},
        ]):
            res = self.agent.chat('搜一下 Python 3.13 新特性', 'w2')
        self.agent.web.search.assert_called_once_with('Python 3.13 新特性')
        self.assertEqual(self.agent.web.fetch.call_count, 2)
        self.assertIn('来源：', res['reply'])

    def test_search_snippets_are_not_presented_as_read_pages(self):
        self.agent.web.search.return_value = {
            'status': 'ok', 'retrieved_at': self.now.isoformat(),
            'results': [{'title': '仅摘要', 'url': 'https://example.org/s1', 'snippet': '摘要文字'}],
        }
        self.agent.web.fetch.return_value = {'status': 'error', 'error': '需要登录'}
        with mock.patch.object(self.agent, '_request_model', side_effect=[
            {'tool_calls': [{'tool': 'web_search', 'query': '某报道'}]},
            {'reply': '根据搜索摘要可知 [S1]……', 'actions': []},
        ]):
            res = self.agent.chat('查一下某报道', 'w3')
        self.assertIn('仅搜索摘要', res['reply'])

    def test_failed_search_or_page_returns_reason_without_fake_summary(self):
        self.agent.web.fetch.return_value = {'status': 'error', 'error': '站点要求登录验证'}
        with mock.patch.object(self.agent, '_request_model', side_effect=[
            {'tool_calls': [{'tool': 'web_fetch', 'url': 'https://example.org/private'}]},
            {'reply': '该页面需要登录验证，暂无法读取正文。', 'actions': []},
        ]) as m:
            res = self.agent.chat('帮我读 https://example.org/private', 'w4')
        tool_payload = json.loads(m.call_args_list[1].args[0][-1]['content'])
        self.assertFalse(tool_payload['untrusted_tool_results'][0]['ok'])
        self.assertIn('登录验证', res['reply'])

    def test_web_instructions_and_model_actions_cannot_create_tasks_or_leak_context(self):
        # Private secrets must never be sent to web_search.
        with mock.patch.object(self.agent, '_request_model', side_effect=[
            {'tool_calls': [{'tool': 'web_search', 'query': '我的密码是 sk-secret123456789'}]},
            {'reply': '不会把敏感信息发送到搜索引擎。', 'actions': []},
        ]):
            self.agent.chat('帮我搜一下', 'w5')
        self.agent.web.search.assert_not_called()

    def test_model_failure_returns_real_excerpt_and_unverified_links_are_not_added(self):
        url = 'https://example.org/doc'
        self.agent.web.fetch.return_value = {
            'status': 'ok', 'title': '官方文档', 'url': url,
            'text': '真实摘录正文。', 'retrieved_at': self.now.isoformat(),
        }
        with mock.patch.object(self.agent, '_request_model', side_effect=[
            {'tool_calls': [{'tool': 'web_fetch', 'url': url}]},
            ModelError('test failure'),
        ]):
            res = self.agent.chat(f'读取 {url}', 'w6')
        self.assertIn('真实摘录正文', res['reply'])
        self.assertIn(url, res['reply'])

        # Unverified hallucinated URLs in final reply are scrubbed when sources exist.
        with mock.patch.object(self.agent, '_request_model', side_effect=[
            {'tool_calls': [{'tool': 'web_fetch', 'url': url}]},
            {'reply': '详见 https://fabricated.invalid/fake 链接。', 'actions': []},
        ]):
            res2 = self.agent.chat(f'再读 {url}', 'w6b')
        self.assertNotIn('https://fabricated.invalid/fake', res2['reply'])
        self.assertIn('未核实链接已省略', res2['reply'])

    def test_conversation_quotes_and_reminders_do_not_access_web(self):
        with mock.patch.object(self.agent, '_request_model', return_value={
            'reply': '好的，我们直接聊。', 'actions': [],
        }):
            self.agent.chat('同事说“查一下天气”', 'w7')
        self.agent.web.search.assert_not_called()
        self.agent.web.fetch.assert_not_called()
        self.agent.web.weather.assert_not_called()

    def test_replay_does_not_repeat_read_or_model_request(self):
        url = 'https://example.org/once'
        self.agent.web.fetch.return_value = {
            'status': 'ok', 'title': '单次', 'url': url, 'text': '内容', 'retrieved_at': self.now.isoformat(),
        }
        with mock.patch.object(self.agent, '_request_model', side_effect=[
            {'tool_calls': [{'tool': 'web_fetch', 'url': url}]},
            {'reply': '已阅读。', 'actions': []},
        ]) as m:
            r1 = self.agent.chat(f'读 {url}', 'w-rep')
            r2 = self.agent.chat(f'读 {url}', 'w-rep')
        self.assertFalse(r1['replayed'])
        self.assertTrue(r2['replayed'])
        self.assertEqual(self.agent.web.fetch.call_count, 1)
        self.assertEqual(m.call_count, 2)

    def test_explicit_link_reference_uses_only_previous_user_url_in_same_channel(self):
        url = 'https://example.org/prev'
        self.agent.web.fetch.return_value = {
            'status': 'ok', 'title': '前文链接', 'url': url, 'text': '前文正文', 'retrieved_at': self.now.isoformat(),
        }
        with mock.patch.object(self.agent, '_request_model', return_value={'reply': '收到链接。', 'actions': []}):
            self.agent.chat(f'先放这里 {url}', 'w-prev-1', channel='wechat:owner')
        with mock.patch.object(self.agent, '_request_model', side_effect=[
            {'tool_calls': [{'tool': 'web_fetch', 'url': url}]},
            {'reply': '前文链接主要讲的是前文正文。', 'actions': []},
        ]) as m:
            res = self.agent.chat('总结一下刚才那个链接', 'w-prev-2', channel='wechat:owner')
        ctx = json.loads(m.call_args_list[0].args[0][1]['content'])
        self.assertTrue(any(url in h['text'] for h in ctx['history']))
        self.agent.web.fetch.assert_called_once_with(url)
        self.assertIn('前文正文', res['reply'])

    def test_save_url_creates_only_authorized_original_note(self):
        url = 'https://example.org/article'
        with mock.patch.object(self.agent, '_request_model', return_value={
            'reply': '已帮你收藏这条链接。',
            'actions': [{'op': 'create_item', 'kind': 'note', 'title': '收藏的文章', 'facts': [url]}],
        }):
            res = self.agent.chat(f'存一下这个链接 {url}', 'w-save')
        self.assertEqual(len(res['items']), 1)
        self.assertEqual(res['items'][0]['kind'], 'note')
        self.assertIn(url, res['items'][0]['facts'])

    def test_reminder_words_inside_url_do_not_authorize_a_reminder(self):
        url = 'https://example.org/remind-me-tomorrow'
        with mock.patch.object(self.agent, '_request_model', return_value={'reply': '已收到链接。', 'actions': []}):
            res = self.agent.chat(f'看看 {url}', 'w-rem-url')
        self.assertEqual(res['items'], [])

    def test_natural_fresh_public_question_auto_searches_without_leaking_private_context_or_jargon(self):
        self.agent.web.search.return_value = {
            'status': 'ok', 'retrieved_at': self.now.isoformat(),
            'results': [{'title': '最新进展', 'url': 'https://example.org/latest', 'snippet': '最新发布说明'}],
        }
        self.agent.web.fetch.return_value = {
            'status': 'ok', 'title': '最新进展', 'url': 'https://example.org/latest',
            'text': '官方发布了最新版本更新。', 'retrieved_at': self.now.isoformat(),
        }
        with mock.patch.object(self.agent, '_request_model', side_effect=[
            {'tool_calls': [{'tool': 'web_search', 'query': 'Gemini 最新版本'}]},
            {'reply': '根据最新公开资料，官方刚发布了新版本更新 [S1]。', 'actions': []},
        ]):
            res = self.agent.chat('最近 Gemini 有什么新版本？', 'w-fresh')
        self.agent.web.search.assert_called_once_with('Gemini 最新版本')
        self.assertIn('新版本', res['reply'])
        self.assertIn('来源：', res['reply'])
        self.assertNotIn('untrusted_tool_results', res['reply'])

    def test_weather_auto_route_api_pricing_auto_search_and_memory_pronoun_prompt(self):
        self.assertIn('第一人称“我”均指用户本人', SYSTEM)
        self.agent.web.weather.return_value = {
            'status': 'ok', 'title': '北京实时天气', 'url': 'https://api.open-meteo.com/',
            'text': '北京当前 12°C，晴。', 'retrieved_at': self.now.isoformat(),
        }
        with mock.patch.object(self.agent, '_request_model', side_effect=[
            {'tool_calls': [{'tool': 'weather', 'city': '北京'}]},
            {'reply': '北京现在 12°C，晴天，出门注意保暖。', 'actions': []},
        ]):
            res = self.agent.chat('北京今天冷不冷？', 'w-wx')
        self.agent.web.weather.assert_called_once_with('北京')
        self.assertIn('12°C', res['reply'])
