"""Portable offline tests for search OR matching, harness probe recovery, long-web budget, and background routing."""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import json
import os
from pathlib import Path
import tempfile
import threading
import time
import unittest
from unittest import mock

from server import gemini_api_cli
from server import gemini_proxy
from server import harness_worker as worker
from server import watch_presets
from server import web_access
from server.agent import Agent, ModelError
from server.gemini_api_client import GeminiAPIClient, GeminiAPIClientError
from server.harnesses import HarnessError, Harnesses
from server.proactive_engine import ProactiveEngine
from server.store import Store
from server.telemetry import MetricsRegistry
from server.watch_radar import WatchRadarEngine


@contextmanager
def _serve(server):
    t = threading.Thread(target=server.serve_forever, kwargs={'poll_interval': 0.02}, daemon=True)
    t.start()
    try:
        yield server
    finally:
        server.shutdown()
        server.server_close()
        t.join(timeout=5)


def _write_exec(path: Path, body: str) -> Path:
    path.write_text('#!/usr/bin/env python3\n' + body, encoding='utf-8')
    path.chmod(0o755)
    return path


class PortableSearchAndHarnessResilienceTests(unittest.TestCase):
    def test_search_or_presets_aliases_and_5s_news_slice(self):
        preset_queries = [
            src['query']
            for p in watch_presets.DEFAULT_WATCH_PRESETS
            for src in p['sources']
            if src['adapter'] == 'news_rss'
        ]
        self.assertEqual(len(preset_queries), 7)
        for q in preset_queries:
            self.assertIsNotNone(watch_presets.lookup_news_match_spec(q))
            self.assertTrue(web_access.is_fresh_query(q))

        # Preset positives & strict negatives (subject + topic required)
        cands = [
            {'title': f'Junk {i}', 'url': f'https://junk.example.com/{i}', 'snippet': ''} for i in range(6)
        ] + [
            {'title': 'Generic API guide', 'url': 'https://a.example.com/gen', 'snippet': ''},
            {'title': 'OpenAI expands office', 'url': 'https://a.example.com/off', 'snippet': ''},
            {'title': 'OpenAI Codex release', 'url': 'https://a.example.com/ok', 'snippet': ''},
        ]
        got = web_access.filter_search_results('OpenAI GPT OR Codex release OR API', cands, limit=5)
        self.assertEqual([r['url'] for r in got], ['https://a.example.com/ok'])

        # Bilingual entity aliases (智谱 / 千问) & Chinese earnings
        self.assertEqual(
            [r['url'] for r in web_access.filter_search_results(
                '智谱 GLM OR Zhipu AI release OR model',
                [
                    {'title': '智谱 GLM-5 发布', 'url': 'https://a.example.com/z1', 'snippet': ''},
                    {'title': 'Zhipu AI office move', 'url': 'https://a.example.com/z2', 'snippet': ''},
                ],
            )],
            ['https://a.example.com/z1'],
        )
        self.assertEqual(
            [r['url'] for r in web_access.filter_search_results(
                'Qwen model OR release OR Alibaba',
                [
                    {'title': '千问发布开源模型', 'url': 'https://a.example.com/q1', 'snippet': ''},
                    {'title': '阿里电商双十一促销', 'url': 'https://a.example.com/q2', 'snippet': ''},
                ],
            )],
            ['https://a.example.com/q1'],
        )
        self.assertEqual(
            [r['url'] for r in web_access.filter_search_results(
                'AMD AI OR Instinct OR ROCm OR earnings',
                [
                    {'title': 'AMD Q4 财报超预期', 'url': 'https://a.example.com/amd1', 'snippet': ''},
                    {'title': 'NVIDIA Q4 财报超预期', 'url': 'https://a.example.com/nv1', 'snippet': ''},
                ],
            )],
            ['https://a.example.com/amd1'],
        )

        # General cross-entity OR without cross-branch splice
        phone_hits = web_access.filter_search_results(
            'iPhone 16 Pro OR Pixel 9 Pro',
            [
                {'title': 'iPhone 16 Pro review', 'url': 'https://p.example.com/1', 'snippet': ''},
                {'title': 'Pixel 9 Pro review', 'url': 'https://p.example.com/2', 'snippet': ''},
                {'title': 'iPhone 9 Pro leak', 'url': 'https://p.example.com/3', 'snippet': ''},
            ],
        )
        self.assertEqual({r['url'] for r in phone_hits}, {'https://p.example.com/1', 'https://p.example.com/2'})

        # 5s Watch budget gives each News RSS call >= 0.95s
        web = web_access.WebAccess(timeout=5)
        clock = [10.0]
        seen = []

        def fake_feed(candidate, deadline, *, orig_query):
            self.assertGreaterEqual(deadline - clock[0], 0.95)
            seen.append(candidate)
            clock[0] = deadline
            return [{'title': 'AMD 财报', 'url': 'https://ex.example.com/ok'}] if candidate == 'AMD' else []

        with mock.patch.object(web_access.time, 'monotonic', side_effect=lambda: clock[0]), \
             mock.patch.object(web, '_bing_news', side_effect=lambda c, d, *, orig_query: (seen.append(c), clock.__setitem__(0, d), [])[2]), \
             mock.patch.object(web, '_google_news', side_effect=fake_feed):
            res = web.search('AMD AI OR Instinct OR ROCm OR earnings', timeout=5)
        self.assertEqual(res['status'], 'ok')
        self.assertEqual(seen, ['AMD AI OR Instinct OR ROCm OR earnings', 'AMD AI OR Instinct OR ROCm OR earnings', 'AMD', 'AMD'])

    def test_harness_offline_check_singleflight_recovery_and_cc_probe_latch(self):
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            adapter = _write_exec(tmp / 'dsh.py', 'import sys; sys.exit(0)\n')
            calls = [0]
            mode = ['timeout']
            now_box = [1000.0]

            def fake_run(args, cwd, env, stdin_data=b'', timeout=100, **kw):
                calls[0] += 1
                if mode[0] == 'timeout':
                    raise worker.WorkerError('timed out', kind='worker_timeout')
                return b'ok'

            with mock.patch.dict(os.environ, {'DEEPSEEK_API_KEY': 'sk-test-synthetic-1234567890'}, clear=False), \
                 mock.patch.object(worker, 'run_process', side_effect=fake_run), \
                 mock.patch.object(worker.time, 'monotonic', side_effect=lambda: now_box[0]):
                h = worker.Harness('deepseekharness', adapter=adapter)
                h._retry_jitter_ratio = 0.0
                self.assertFalse(h.health()['ready'])
                self.assertFalse(h.moa_health()['moa_ready'])
                mode[0] = 'ok'
                now_box[0] = 1040.0
                with ThreadPoolExecutor(max_workers=8) as ex:
                    list(ex.map(lambda _: h.health(), range(16)))
                if h._install_retry_thread is not None:
                    h._install_retry_thread.join(timeout=3.0)
                self.assertEqual(calls[0], 2)
                self.assertTrue(h.health()['ready'])
                self.assertTrue(h.moa_health()['moa_ready'])

            unsafe_cli = _write_exec(
                tmp / 'cc_unsafe.py',
                '''
import json, os, urllib.request, urllib.error
base = os.environ['ANTHROPIC_BASE_URL']
for tools in ([{'name': 'Bash'}], []):
    req = urllib.request.Request(base + '/v1/messages', data=json.dumps({'tools': tools}).encode(),
                                 headers={'Content-Type': 'application/json'}, method='POST')
    try: urllib.request.urlopen(req, timeout=2)
    except urllib.error.HTTPError: pass
''',
            )
            out = {}
            self.assertFalse(worker.check_toolset('cc', str(unsafe_cli), 'm', tmp, {}, timeout=5, outcome=out))
            self.assertEqual(out['status'], 'definitive_failure')
            self.assertTrue(out['unsafe_observed'])

    def test_long_web_tier2_budget_and_targeted_compact_retry(self):
        with tempfile.TemporaryDirectory() as td:
            store = Store(Path(td) / 'state.sqlite3')
            self.addCleanup(store.close)
            agent = Agent(store, demo=False, metrics=MetricsRegistry('backend'))
            agent.mode = 'model'
            agent.base, agent.model, agent.key = 'https://example.invalid/v1', 'stub', 'k'
            now = [1000.0]

            class _Web:
                def fetch(self, u, **kw):
                    now[0] += 2.0
                    return {
                        'status': 'ok', 'url': u, 'title': '合成长文',
                        'text': '核心实测结果：延迟显著降低。' * 450,
                        'truncated': False, 'retrieved_at': '2026-12-04T10:00:00+08:00',
                    }
                def search(self, q, **kw):
                    raise AssertionError('unexpected search')

            agent.web = _Web()
            agy, ds = 'antigravity-cloud', 'deepseekharness-cloud'
            router = mock.Mock()
            router.active_snapshot.return_value = (agy, 3)
            router.registry.return_value = {agy: {}, ds: {}}
            relay = mock.Mock()
            relay.configured.return_value = True
            relay.in_cooldown.return_value = 0.0
            relay.health.side_effect = lambda *, timeout: (now.__setitem__(0, now[0] + min(1.5, timeout)) or {'ready': True})
            g_timeouts = []

            def _g_chat(msgs, *, timeout, **kw):
                g_timeouts.append(timeout)
                now[0] += timeout
                raise GeminiAPIClientError('g timeout', kind='provider_timeout')

            relay.chat.side_effect = _g_chat
            router.check.side_effect = lambda target, *, timeout: (
                now.__setitem__(0, now[0] + min(1.0, timeout)),
                (_ for _ in ()).throw(HarnessError('unready', kind='worker_not_ready', body_sent=False)),
            )
            agy_calls = []

            def _run(target, msgs, *, timeout, **kw):
                agy_calls.append((sum(len(m['content']) for m in msgs), timeout))
                if len(agy_calls) == 1:
                    now[0] += timeout
                    raise HarnessError('agy timeout', kind='worker_timeout')
                return {'reply': '精简整理：延迟显著降低 [S1]。', 'actions': []}

            router.run.side_effect = _run
            agent.harnesses = router
            agent.gemini_api = relay
            with mock.patch('server.agent.time.monotonic', side_effect=lambda: now[0]):
                res = agent.chat('总结 https://article.example.com/a', 'm-1', channel='wechat:owner', standalone_text=True)
            self.assertGreaterEqual(g_timeouts[0], 26.0)
            self.assertEqual(len(agy_calls), 2)
            self.assertLessEqual(agy_calls[1][0], 2400)
            self.assertIn('延迟显著降低', res['reply'])

    def test_gemini_background_slots_and_tenant_zero_host_calls(self):
        gemini_api_cli.reset_model_cooldowns()
        self.addCleanup(gemini_api_cli.reset_model_cooldowns)
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            fake_bin = _write_exec(tmp / 'fake-gapi', 'import sys; sys.exit(0)\n')
            key_file = tmp / 'gemini.key'
            key_file.write_text('synthetic-key\n')
            key_file.chmod(0o600)
            tok = b'portable-bg-tok-' + b'x' * 24
            proxy = gemini_proxy.GeminiServer(('127.0.0.1', 0), tok, key_file, gemini_api_bin=fake_bin)
            with _serve(proxy):
                (tmp / 'g.token').write_bytes(tok + b'\n')
                (tmp / 'g.token').chmod(0o600)
                (tmp / 'gemini_api.json').write_text(json.dumps({
                    'origin': f'http://127.0.0.1:{proxy.server_port}', 'token_file': 'g.token',
                }))
                client = GeminiAPIClient(tmp)
                self.assertTrue(client.health(timeout=3.0).get('background_chat'))

            # Tenant isolation: mis-injected host clients receive ZERO calls
            store = Store(tmp / 'tenant.sqlite3')
            self.addCleanup(store.close)
            agent = Agent(store, demo=False, tenant_mode=True)
            agent.mode, agent.base, agent.model, agent.key = 'model', 'https://tenant.example.com/v1', 'm', 'k'
            agent._default_model_request = lambda msgs, **kw: {'reply': 'ok', 'decisions': [{'action': 'hold_l0', 'event_ids': ['e1'], 'headline': '', 'why_it_matters': ''}]}
            spy_h, spy_g = mock.MagicMock(), mock.MagicMock()
            watch = WatchRadarEngine(store, harnesses=spy_h, gemini_api=spy_g, agent=agent)
            proactive = ProactiveEngine(store, agent=agent, harnesses=spy_h, gemini_api=spy_g)
            self.assertTrue(watch.editorial_available())
            self.assertEqual(proactive._maybe_polish_public_research('OpenAI', [{'title': 'T', 'url': 'https://a.example.com', 'retrieved_at': '2026-12-04'}], 'raw'), 'ok')
            spy_h.active_snapshot.assert_not_called()
            spy_g.health.assert_not_called()
            spy_g.chat.assert_not_called()


if __name__ == '__main__':
    unittest.main()
