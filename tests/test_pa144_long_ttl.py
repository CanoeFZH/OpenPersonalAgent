"""Portable PA-144 regression tests: 300s host TTL, worker/CLI caps, DSH temp dirs,
WeChat link-card deep-read prefetch, public-only Tier 4 safety net, and excerpt cleanup.
"""
from contextlib import closing
import io
import json
import os
from pathlib import Path
import stat
import tempfile
import types
import unittest
from unittest import mock

from bridge.wechat_bridge import BackendAPI
from ops import dsh_adapter
from server import gemini_api_cli, harness_worker
from server.agent import Agent, COMMIT_RESERVE_SECONDS, _TurnWebSources
from server.gemini_api_client import GeminiAPIClient, GeminiAPIClientError
from server.harnesses import HarnessError, Harnesses
from server.http_server import Application
from server.store import Store
from server.telemetry import MetricsRegistry
from server.wechat_media import MEDIA_ATTEMPT_CAP


SYNTH_URL = 'https://mp.example.org/s/synth-long-article'
HEAD_MARK = 'HEAD_FACT_ALPHA_42'
TAIL_MARK = 'TAIL_FACT_OMEGA_99'


def _article_4246():
    head = f'【开头】{HEAD_MARK}：公开技术分析。'
    tail = f'【结尾】{TAIL_MARK}：最终结论。'
    unit = '合成正文用于验证完整深读不截断。'
    mid_len = 4246 - len(head) - len(tail)
    text = head + (unit * ((mid_len // len(unit)) + 2))[:mid_len] + tail
    assert len(text) == 4246
    return text


class TestPA144LongTTLPortable(unittest.TestCase):
    def test_bridge_harnesses_worker_gemini_and_tenant_caps(self):
        seen = []

        class _HTTP:
            def request(self, method, url, headers, payload, timeout=None):
                seen.append((method, url.split('8765', 1)[1], timeout))
                return {'reply': 'ok', 'items': []}

        bapi = BackendAPI('http://127.0.0.1:8765', 'tok', http=_HTTP())
        bapi.call('POST', '/api/messages', {})
        bapi.call('POST', '/api/wechat/image-turn', {})
        bapi.call('POST', '/api/wechat/media', {})
        bapi.call('GET', '/api/outbox')
        self.assertEqual(seen, [
            ('POST', '/api/messages', 3660),
            ('POST', '/api/wechat/image-turn', 360),
            ('POST', '/api/wechat/media', 240),
            ('GET', '/api/outbox', 120),
        ])

        client = Harnesses('.', lambda _k: None, lambda _k, _v: None)
        sent = []
        with mock.patch.object(client, 'endpoint', return_value=('http://127.0.0.1:9999', 'tok')), \
                mock.patch.object(client.client, 'open', side_effect=lambda r, timeout: (
                    sent.append((r.selector, timeout, r.get_header('X-personal-agent-timeout')))
                    or io.BytesIO(b'{"result":{"reply":"ok","actions":[]}}')
                )):
            client.request('codex-cloud', '/v1/run', {'messages': []})
            client.request('codex-cloud', '/v1/run', {'messages': []}, timeout=210.0)
            client.request('codex-cloud', '/v1/run', {'messages': []}, timeout=float('inf'),
                           extra_headers={'X-Personal-Agent-Priority': 'background'})
            client.request('codex-cloud', '/v1/media', {'kind': 'image'}, timeout=35.0)
        self.assertEqual(sent, [
            ('/v1/run', 190, None),
            ('/v1/run', 210.0, '208'),
            ('/v1/run', 110, None),
            ('/v1/media', 35.0, '33'),
        ])
        self.assertEqual(harness_worker._default_run_timeout(media=False, is_background=False), 180)
        self.assertEqual(harness_worker._default_run_timeout(media=False, is_background=True), 60)
        self.assertEqual(harness_worker._default_run_timeout(media=True, is_background=False), 100)
        self.assertEqual(MEDIA_ATTEMPT_CAP, 110.0)

        self.assertGreater(
            gemini_api_cli._attempt_timeout(75.0, has_more_candidates=True, foreground_long=True),
            50.0,
        )
        self.assertEqual(
            gemini_api_cli._attempt_timeout(40.0, has_more_candidates=True, foreground_long=True),
            25.0,
        )
        self.assertEqual(
            gemini_api_cli._attempt_timeout(75.0, has_more_candidates=True, background=True, foreground_long=True),
            25.0,
        )

        with tempfile.TemporaryDirectory() as td:
            gc = GeminiAPIClient(Path(td))
            g_seen = []
            with mock.patch.object(gc, '_endpoint', return_value=('http://127.0.0.1:8784', 'gtok')), \
                    mock.patch.object(gc.client, 'open', side_effect=lambda r, timeout: (
                        g_seen.append(r.get_header('X-personal-agent-timeout')) or io.BytesIO(b'{"result":{}}')
                    )):
                gc._request('POST', '/v1/gemini-api/chat', {'messages': []}, timeout=200.0)
                gc._request('POST', '/v1/gemini-api/chat', {'messages': []}, timeout=60.0,
                            extra_headers={'X-Personal-Agent-Priority': 'background'})
            self.assertEqual(g_seen, ['198.5', '30.0'])

            st = Store(Path(td) / 'tenant.sqlite3')
            self.addCleanup(st.close)
            tenant = Agent(st, demo=False, tenant_mode=True)
            self.assertEqual(tenant._turn_budget_seconds(), 110.0)
            tenant.set_saved_host_model_config('https://api.example.test/v1', 'm', 'k')
            self.assertIsNone(tenant._tier4_default_model_snapshot())

    def test_dsh_adapter_isolated_dirs_under_readonly_home(self):
        seen_envs = []

        def _fake_harness(**kwargs):
            class _Agent:
                def run(self, prompt, session_id=None):
                    return types.SimpleNamespace(finish_reason='completed', final_response='{"reply":"ok","actions":[]}')

            class _Ctx:
                def __enter__(self_inner):
                    env = kwargs['env']
                    seen_envs.append((dict(env), kwargs['request_timeout_seconds']))
                    for k in ('HOME', 'XDG_CACHE_HOME', 'XDG_CONFIG_HOME'):
                        p = Path(env[k])
                        assert p.is_dir() and stat.S_IMODE(p.stat().st_mode) == 0o700
                    pkg = Path(env['XDG_CACHE_HOME']) / 'pkg' / 'abc'
                    pkg.mkdir(parents=True, exist_ok=True)
                    (pkg / 'ok').write_text('1', encoding='utf-8')
                    return _Agent()

                def __exit__(self_inner, *exc):
                    return False

            return _Ctx()

        with mock.patch.dict(os.environ, {'HOME': '/'}, clear=False), \
                tempfile.TemporaryDirectory() as td1, tempfile.TemporaryDirectory() as td2:
            r1 = dsh_adapter.run_turn(_fake_harness, {'messages': [{'role': 'user', 'content': 'ping'}]}, 'sk-1', td1, timeout=165.0)
            r2 = dsh_adapter.run_turn(_fake_harness, {'messages': [{'role': 'user', 'content': 'ping'}]}, 'sk-1', td2, timeout=90.0)
        self.assertEqual(r1['reply'], 'ok')
        self.assertEqual(r2['reply'], 'ok')
        self.assertNotEqual(seen_envs[0][0]['XDG_CACHE_HOME'], seen_envs[1][0]['XDG_CACHE_HOME'])
        self.assertEqual(seen_envs[0][1], 165.0)
        self.assertEqual(seen_envs[1][1], 90.0)

    def test_link_card_prefetch_tier4_and_degraded_excerpt_cleanup(self):
        article = _article_4246()
        with tempfile.TemporaryDirectory() as td:
            state = Path(td) / 'state'
            state.mkdir()
            mp = state / 'model.json'
            mp.write_text(json.dumps({
                'base_url': 'https://api.example.test/v1',
                'model': 'fast-synth',
                'api_key': 'sk-saved-synth',
                'verified': True,
            }), encoding='utf-8')
            os.chmod(mp, 0o600)
            with closing(Application(state, demo=False)) as app:
                app.receive({'channel': 'wechat', 'sender_id': 'u1', 'message_id': 'bind', 'text': '/help', 'standalone_text': True})
                fc = []

                class _Web:
                    def fetch(self, u, **kw):
                        fc.append(u)
                        return {'status': 'ok', 'url': u, 'title': '公开长文', 'text': article, 'truncated': False}

                    def search(self, q, **kw):
                        return {'status': 'ok', 'results': []}

                app.agent.web = _Web()
                # Negatives: duplicate URL before dedup, miniprogram, save-only.
                for bad in (
                    f'[链接] 重复 {SYNTH_URL} {SYNTH_URL}',
                    f'[小程序] 卡片 {SYNTH_URL}',
                    f'[链接] 只保存 {SYNTH_URL}',
                ):
                    self.assertEqual(app.agent._prefetch_explicit_urls(bad, _TurnWebSources(), wechat_owner_standalone=True), ([], False))
                self.assertEqual(fc, [])

                now = [1000.0]
                rtr = mock.Mock()
                rtr.active = 'antigravity-cloud'
                rtr.active_snapshot.return_value = ('antigravity-cloud', 1)
                rtr.registry.return_value = {'antigravity-cloud': {}, 'deepseekharness-cloud': {}}
                rtr.check.return_value = {'ready': True}

                def _fail_run(target, msgs, *, timeout=None, **kw):
                    now[0] += 5.0
                    raise HarnessError('timeout', stage='worker', kind='worker_timeout', http_status=502)

                rtr.run.side_effect = _fail_run
                relay = mock.Mock()
                relay.configured.return_value = True
                relay.in_cooldown.return_value = 0
                relay.health.return_value = {'ready': True}
                relay.chat.side_effect = GeminiAPIClientError('g to', stage='provider', kind='provider_timeout', http_status=504)
                app.agent.harnesses = rtr
                app.agent.gemini_api = relay

                t4_calls = []

                def _t4(msgs, *, timeout=None, max_timeout=40.0, role='primary', **kw):
                    t4_calls.append((json.dumps(msgs, ensure_ascii=False), max_timeout, role))
                    return {'reply': f'整理完成：{HEAD_MARK} 与 {TAIL_MARK} [S1]。', 'actions': []}

                with mock.patch('server.agent.time.monotonic', side_effect=lambda: now[0]), \
                        mock.patch.object(app.agent, '_default_model_request', side_effect=_t4):
                    res = app.receive({
                        'channel': 'wechat', 'sender_id': 'u1', 'message_id': 'card-1',
                        'text': f'[链接] 预训练曲线 {SYNTH_URL}', 'standalone_text': True,
                    })
                    replay = app.receive({
                        'channel': 'wechat', 'sender_id': 'u1', 'message_id': 'card-1',
                        'text': f'[链接] 预训练曲线 {SYNTH_URL}', 'standalone_text': True,
                    })
                self.assertEqual(len(fc), 1)
                self.assertEqual(len(t4_calls), 1)
                self.assertIn(HEAD_MARK, t4_calls[0][0])
                self.assertIn(TAIL_MARK, t4_calls[0][0])
                self.assertEqual(t4_calls[0][1], 90.0)
                self.assertEqual(t4_calls[0][2], 'fallback')
                self.assertIn(TAIL_MARK, res['reply'])
                self.assertTrue(replay['replayed'])
                rtr.commit_failover.assert_not_called()

                # Degraded excerpt strips [1]: URL and neutralizes [1].
                srcs = _TurnWebSources()
                app.agent._register_web_source(srcs, {
                    'title': '示例', 'url': SYNTH_URL, 'kind': 'page_text',
                    'text': '结论见 [1]。\n[1]: https://unverified.example/ref\n补充。',
                    'truncated': False,
                }, public_source=True)
                deg, sids = app.agent._build_degraded_web_fallback(srcs, user_text='总结')
                out = app.agent._format_sources_footer(deg, '总结', srcs, web_attempted=True, forced_source_ids=sids)
                self.assertNotIn('[S1]:', out)
                self.assertNotIn('unverified.example', out)
                self.assertIn('（1）', out)


if __name__ == '__main__':
    unittest.main()
