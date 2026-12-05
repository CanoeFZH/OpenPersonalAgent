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

    def test_pa133_read_file_pagination_past_page_100_and_char_8000_enforces_allowed_files(self):
        import base64
        from .inbox import Inbox
        from .test_web_access import _make_multipage_pdf

        class _StubApp:
            tenant_mode = False
            def __init__(self, store, agent, state_dir):
                self.store = store
                self.agent = agent
                self.state_dir = state_dir

        stub_app = _StubApp(self.store, self.agent, Path(self.temp.name))
        inbox = Inbox(stub_app)
        self.agent.inbox = inbox

        # Build 106-page PDF where page 1 has > 9,000 chars (fact after char 8,001) and page 105 has late fact!
        page1 = ('A' * 8200) + ' PAGE1-TAIL-FACT-8500'
        pages = [page1] + [f'Filler page {i}.' for i in range(2, 105)] + ['Page 105 secret fact CANARY-P105-OK.', 'Page 106 end.']
        pdf_bytes = _make_multipage_pdf(pages)
        entry = inbox.upload({
            'request_id': 'rf-106p', 'source': 'manual',
            'file': {'name': 'long_manual.pdf', 'content_type': 'application/pdf',
                     'data_base64': base64.b64encode(pdf_bytes).decode('ascii')},
        })['entry']
        eid = entry['id']

        # 1) Denied when not in allowed_files!
        denied, _ = self.agent._execute_tool(
            {'tool': 'read_file', 'entry_id': eid, 'page_start': 105},
            channel='debug', before_message_id=None, allowed_files=set(), collected_sources=[],
        )
        self.assertFalse(denied['ok'])

        # 2) Query finds page 105 directly (past legacy 100-page & 40,000-char limits!)
        res_q, _ = self.agent._execute_tool(
            {'tool': 'read_file', 'entry_id': eid, 'query': 'CANARY-P105-OK'},
            channel='debug', before_message_id=None, allowed_files={eid}, collected_sources=[],
        )
        self.assertTrue(res_q['ok'], res_q)
        self.assertIn('CANARY-P105-OK', res_q['file']['excerpt'])
        self.assertIn(105, res_q['file']['matched_pages'])

        # 3) Single page > 8,000 chars: call 1 returns <= 8,000 chars + next_offset cursor; call 2 hits PAGE1-TAIL-FACT-8500!
        p1_a, _ = self.agent._execute_tool(
            {'tool': 'read_file', 'entry_id': eid, 'page_start': 1, 'page_end': 1},
            channel='debug', before_message_id=None, allowed_files={eid}, collected_sources=[],
        )
        self.assertTrue(p1_a['ok'])
        self.assertLessEqual(len(p1_a['file']['excerpt']), 8000)
        self.assertTrue(p1_a['file']['has_more'])
        next_off = p1_a['file']['next_offset']
        self.assertGreater(next_off, 7000)

        p1_b, _ = self.agent._execute_tool(
            {'tool': 'read_file', 'entry_id': eid, 'page_start': 1, 'page_end': 1, 'offset': next_off},
            channel='debug', before_message_id=None, allowed_files={eid}, collected_sources=[],
        )
        self.assertTrue(p1_b['ok'])
        self.assertIn('PAGE1-TAIL-FACT-8500', p1_b['file']['excerpt'])
        self.assertFalse(p1_b['file']['has_more'])
        self.assertIsNone(p1_b['file']['next_page'])

        def read(**options):
            return self.agent._execute_tool(
                {'tool': 'read_file', 'entry_id': eid, **options}, channel='debug',
                before_message_id=None, allowed_files={eid}, collected_sources=[],
            )[0]

        for options in ({'offset': -1}, {'page_start': False}, {'page_end': []},
                        {'offset': 1.5}, {'page_start': 'oops'}, {'page_start': 3, 'page_end': 1}):
            with self.subTest(options=options):
                self.assertFalse(read(**options)['ok'])
        only_first = read(page_end='1', query='CANARY-P105-OK')
        self.assertLessEqual(len(only_first['file']['excerpt']), 8000)
        self.assertEqual(only_first['file']['page_range'], '1-1')
        self.assertNotIn('CANARY-P105-OK', only_first['file']['excerpt'])
        with mock.patch.object(inbox, 'get_pdf_index', return_value=(
                {'pages_parsed': 1, 'total_pages': 1}, [{'page': 1, 'text': page1}])):
            sampled = read(query='TAIL-FACT')['file']
            self.assertTrue(sampled['excerpt_truncated'])
            self.assertTrue(sampled['has_more'])
            resumed = read(page_start=sampled['next_page'], offset=sampled['next_offset'])['file']
            self.assertTrue(resumed['has_more'])
            self.assertIn('PAGE1-TAIL-FACT', read(page_start=1, offset=resumed['next_offset'])['file']['excerpt'])
        with mock.patch.object(inbox, 'get_pdf_index', return_value=(
                {'pages_parsed': 2, 'total_pages': 2}, [{'page': 1, 'text': ''}, {'page': 2, 'text': ''}])):
            blank = read(page_start=1, page_end=2)['file']
            self.assertFalse(blank['has_more'])
            self.assertEqual(blank['page_range'], '1-2')
            self.assertIn('无可读文本', blank['excerpt'])

    def test_pa135_dual_url_prefetch_deep_read_round0_fallback_and_opt_out(self):
        u1 = 'https://alpha.example.org/post-1'
        u2 = 'https://beta.example.org/post-2'
        body1 = 'HEAD-A1 ' + ('alpha body ' * 600) + ' MID-A1 ' + ('more alpha ' * 600) + ' TAIL-A1'
        body2 = 'HEAD-B2 ' + ('beta body ' * 600) + ' MID-B2 ' + ('more beta ' * 600) + ' TAIL-B2'

        fetched_urls = []

        def fake_fetch(url, timeout=None, max_text=None, reject_secret_query=False):
            fetched_urls.append(url)
            if url == u1:
                return {'status': 'ok', 'url': u1, 'title': 'Alpha 文章', 'text': body1, 'truncated': False, 'retrieved_at': self.now.isoformat()}
            if url == u2:
                return {'status': 'ok', 'url': u2, 'title': 'Beta 文章', 'text': body2, 'truncated': False, 'retrieved_at': self.now.isoformat()}
            return {'status': 'error', 'error': 'not found'}

        self.agent.web = mock.Mock()
        self.agent.web.fetch = fake_fetch
        self.agent.web.search = mock.Mock()

        # 1) Normal path: 2 URLs -> 2 fetches, 0 searches, 1 single model call with BOTH head+mid+tail facts!
        seen_payloads = []

        def synth_once(msgs):
            seen_payloads.append(json.loads(msgs[-1]['content']))
            return {'reply': '两篇文章分别包含 HEAD-A1/TAIL-A1 [S1] 与 HEAD-B2/TAIL-B2 [S2]。', 'actions': []}

        with mock.patch.object(self.agent, '_request_model', side_effect=synth_once):
            res = self.agent.chat(f'帮我总结对比这两篇：\n{u1}\n{u2}', 'pa135-dual-ok')
        self.assertEqual(fetched_urls, [u1, u2])
        self.agent.web.search.assert_not_called()
        self.assertEqual(len(seen_payloads), 1)
        prefetched = seen_payloads[0]['untrusted_tool_results']
        self.assertEqual(len(prefetched), 2)
        p1_txt = prefetched[0]['page']['text']
        p2_txt = prefetched[1]['page']['text']
        self.assertIn('HEAD-A1', p1_txt)
        self.assertIn('TAIL-A1', p1_txt)
        self.assertIn('HEAD-B2', p2_txt)
        self.assertIn('TAIL-B2', p2_txt)
        # Explicit deep-read budget allows > 6,000 chars total across both articles!
        self.assertGreater(len(p1_txt) + len(p2_txt), 6000)
        self.assertIn(u1, res['reply'])
        self.assertIn(u2, res['reply'])

        # 2) Round-0 total model failure STILL degrades cleanly to real excerpts + both citations!
        fetched_urls.clear()
        with mock.patch.object(self.agent, '_request_model', side_effect=ModelError('all models timed out', kind='provider_timeout')):
            res_deg = self.agent.chat(f'{u1} {u2}', 'pa135-round0-fail')
        self.assertIn('Alpha 文章', res_deg['reply'])
        self.assertIn('Beta 文章', res_deg['reply'])
        self.assertIn(u1, res_deg['reply'])
        self.assertIn(u2, res_deg['reply'])

        # 3) Opt-out ("不要联网", "只保存") & signed/credential URL -> ZERO prefetches!
        for idx, msg in enumerate((
            f'不要联网，先记住 {u1}',
            f'只保存这个链接 {u1}',
            '帮我读 https://signed.example.org/doc?token=secret123456',
        )):
            fetched_urls.clear()
            with mock.patch.object(self.agent, '_request_model', return_value={'reply': '好的。', 'actions': []}):
                self.agent.chat(msg, f'pa135-optout-{idx}')
            self.assertEqual(fetched_urls, [], msg)

    def test_pa135_slow_primary_reserves_budget_for_same_env_failover_peer(self):
        from .harnesses import HarnessError

        class _FakeHarnesses:
            active = 'antigravity-cloud'
            def active_snapshot(self):
                return ('antigravity-cloud', 1)
            def registry(self):
                return {'antigravity-cloud': {}, 'deepseekharness-cloud': {}}
            def __init__(self):
                self.calls = []
            def check(self, target, timeout=None):
                self.calls.append(('check', target, timeout))
                return {'ready': True}
            def run(self, target, messages, timeout=None, priority=None):
                self.calls.append(('run', target, timeout))
                if target == 'antigravity-cloud':
                    raise HarnessError('primary timeout', stage='worker', kind='worker_timeout')
                return {'reply': '备用 DeepSeek 在预算内完成整理。', 'actions': []}
            def commit_failover(self, expected_target, expected_version, peer):
                return True

        fh = _FakeHarnesses()
        self.agent.harnesses = fh
        self.agent.turn_budget_seconds = 110.0
        res = self.agent.chat('测试慢主路切换', 'pa135-slow-primary')
        self.assertIn('备用 DeepSeek', res['reply'])
        # Primary was capped to reserve >= 28s (+ 3s commit), check <= 3s, peer got >= 25s!
        run_primary = next(c for c in fh.calls if c[0] == 'run' and c[1] == 'antigravity-cloud')
        chk_peer = next(c for c in fh.calls if c[0] == 'check' and c[1] == 'deepseekharness-cloud')
        run_peer = next(c for c in fh.calls if c[0] == 'run' and c[1] == 'deepseekharness-cloud')
        self.assertLessEqual(run_primary[2], 79.5)
        self.assertLessEqual(chk_peer[2], 3.0)
        self.assertGreaterEqual(run_peer[2], 25.0)

    def test_pa135_url_intent_and_shared_timeout(self):
        from .agent import _TurnWebSources

        first = 'https://example.org/read?ref=parked'
        second = 'https://example.net/second'
        sources = _TurnWebSources()
        self.assertEqual(self.agent._prefetch_explicit_urls(f'备忘 {first}', sources), ([], False))
        self.agent.web.fetch.assert_not_called()

        now = [100.0]
        calls = []

        def fetch(url, *, timeout, **kwargs):
            calls.append((url, timeout))
            now[0] += timeout
            return {'status': 'ok', 'url': url, 'text': '新闻正文。' * 2800, 'truncated': False}

        self.agent.web.fetch = fetch
        with mock.patch('server.agent.time.monotonic', side_effect=lambda: now[0]):
            results, _ = self.agent._prefetch_explicit_urls(f'价格多少？ {first} {second}', sources)
        self.assertEqual(calls, [(first, 5.0), (second, 5.0)])
        self.assertEqual(len(results), 2)
        self.assertLessEqual(sum(len(item['page']['text']) for item in results), 6000)

        self.agent.web.fetch = mock.Mock(return_value={
            'status': 'ok', 'url': first, 'text': 'Partial article', 'truncated': True,
        })
        results, _ = self.agent._prefetch_explicit_urls(first, _TurnWebSources())
        self.assertTrue(results[0]['page']['truncated'])
        self.assertNotIn('完整送入全文', results[0]['page']['coverage_note'])

        self.agent.web.fetch.reset_mock()
        with mock.patch.object(self.agent, '_request_model', return_value={'reply': '收到', 'actions': []}):
            self.agent.chat(first, 'pa135-forwarded', channel='wechat:bound-owner', standalone_text=False)
        self.agent.web.fetch.assert_not_called()

        from .agent import select_deep_read_excerpts
        pages = [{'page': i, 'text': ('keyword' if i == 3 else 'page') + 'x' * 120} for i in range(1, 11)]
        selected, truncated, coverage = select_deep_read_excerpts(
            '', 'keyword', budget=800, pdf_pages=pages,
            pdf_meta={'total_pages': 10, 'pages_parsed': 10, 'nonempty_pages': 10},
        )
        self.assertIn('keyword', selected)
        self.assertTrue(truncated)
        self.assertNotIn('全部已解析页面', coverage)

    def test_pa135_late_round_and_sticky_relay_budget(self):
        from .gemini_api_client import GeminiAPIClientError
        from .harnesses import HarnessError

        agy, ds = 'antigravity-cloud', 'deepseekharness-cloud'
        now = [100.0]
        self.agent._turn.deadline = now[0] + 110.0
        self.agent.harnesses = router = mock.Mock()
        router.active_snapshot.return_value = (agy, 1)
        router.registry.return_value = {agy: {}, ds: {}}
        self.agent.gemini_api = relay = mock.Mock()
        relay.in_cooldown.return_value = 0

        def consume(timeout):
            self.assertGreater(timeout, 0)
            now[0] += timeout

        def relay_health(*, timeout):
            consume(timeout)
            return {'ready': True}

        relay.health.side_effect = relay_health

        def worker(target, messages, *, timeout):
            consume(timeout)
            if target == agy:
                raise HarnessError('primary timed out', kind='worker_timeout')
            self.assertGreaterEqual(timeout, 25.0)
            return {'reply': 'ok'}

        def relay_chat(messages, *, timeout):
            consume(timeout)
            raise GeminiAPIClientError('timeout', kind='provider_timeout')

        router.check.side_effect = lambda target, *, timeout: consume(timeout)
        relay.chat.side_effect = relay_chat
        router.run.side_effect = worker
        with mock.patch('server.agent.time.monotonic', side_effect=lambda: now[0]):
            for sticky in (False, True):
                now[0] = 100.0
                router.run.reset_mock()
                relay.chat.reset_mock()
                self.agent._turn.pending_failover = None
                self.agent._turn.relay_gemini_api = sticky
                self.assertEqual(self.agent._request_model([]), {'reply': 'ok'})
                self.assertEqual(relay.chat.call_count, 1)
                targets = [call.args[0] for call in router.run.call_args_list]
                self.assertEqual(targets, [ds] if sticky else [agy, ds])
                self.assertLessEqual(now[0], self.agent._turn.deadline - 3.0)

            now[0] = self.agent._turn.deadline - 2.0
            router.run.reset_mock()
            with self.assertRaises(ModelError):
                self.agent._request_model([])
            router.run.assert_not_called()
            self.agent.harnesses = None
            with mock.patch.object(self.agent, '_default_model_request') as default:
                with self.assertRaises(ModelError):
                    self.agent._request_model([])
                default.assert_not_called()
