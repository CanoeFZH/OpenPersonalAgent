"""Portable PA-142 verification for OpenPersonalAgent: host commercial search wiring, Watch zero-quota guard, and tenant/backup isolation."""
from __future__ import annotations

import json
import os
from pathlib import Path
import stat
import tempfile
import unittest
from unittest import mock

from ops import cloud_backup as cb
from ops import tenants
from server import http_server
from server import search_providers as sp
from server import web_access as web
from server.http_server import Application


def _write_private(path: Path, data: str | bytes, mode: int = 0o600) -> Path:
    raw = data.encode('utf-8') if isinstance(data, str) else data
    path.write_bytes(raw)
    os.chmod(path, mode)
    return path


def _mock_tavily_response(url: str = 'https://example.org/commercial-result'):
    return {
        'status': 200,
        'body': json.dumps({
            'results': [{
                'title': 'Atlas Commercial Report',
                'url': url,
                'content': 'Atlas commercial search analytical report summary.',
            }],
        }).encode('utf-8'),
    }


def _mock_rss_response():
    body = (
        '<rss><channel>'
        '<item><title>OpenAI launches new GPT model update</title>'
        '<link>https://example.org/public-rss-news</link>'
        '<source>TechWire</source>'
        '<pubDate>Tue, 01 Dec 2026 08:00:00 GMT</pubDate></item>'
        '</channel></rss>'
    ).encode('utf-8')
    return {'status': 200, 'headers': {'content-type': 'application/rss+xml'}, 'body': body}


class TestOpenPersonalAgentCommercialSearchWiring(unittest.TestCase):
    def test_disk_config_validation_and_env_fallback(self):
        canary = 'tvly-synthetic-opa-canary-123456'
        valid_env = {'PA_SEARCH_PROVIDER': 'brave', 'BRAVE_API_KEY': 'env-fallback-key'}
        with tempfile.TemporaryDirectory() as tmp:
            rt = Path(tmp)
            _write_private(rt / 'search.key', canary + '\n', 0o600)
            _write_private(rt / 'search_provider.json', json.dumps({'provider': 'tavily', 'key_file': 'search.key'}), 0o600)
            self.assertEqual(
                sp.load_commercial_search_config(state_dir=rt, env=valid_env, tenant_mode=False),
                {'provider': 'tavily', 'api_key': canary},
            )
            _write_private(rt / 'billing.key', canary + '\n')
            with self.assertRaisesRegex(ValueError, r'billing\.key'):
                sp.load_commercial_search_config(state_dir=rt, env=valid_env)
            (rt / 'billing.key').unlink()
            # Wide permissions or extra field fails closed even with valid env
            os.chmod(rt / 'search.key', 0o644)
            with self.assertRaises(ValueError):
                sp.load_commercial_search_config(state_dir=rt, env=valid_env, tenant_mode=False)
            os.chmod(rt / 'search.key', 0o600)
            _write_private(rt / 'search_provider.json', json.dumps({'provider': 'tavily', 'key_file': '../escape.key'}), 0o600)
            with self.assertRaises(ValueError):
                sp.load_commercial_search_config(state_dir=rt, env=valid_env, tenant_mode=False)
            # Without disk config, env fallback works
            (rt / 'search_provider.json').unlink()
            self.assertEqual(
                sp.load_commercial_search_config(state_dir=rt, env=valid_env, tenant_mode=False),
                {'provider': 'brave', 'api_key': 'env-fallback-key'},
            )

    def test_host_wiring_watch_zero_quota_and_tenant_isolation(self):
        canary = 'tvly-synthetic-opa-runtime-998877'
        with tempfile.TemporaryDirectory() as tmp:
            rt = Path(tmp) / 'host-rt'
            rt.mkdir(mode=0o700)
            _write_private(rt / 'search.key', canary + '\n', 0o600)
            _write_private(rt / 'search_provider.json', json.dumps({'provider': 'tavily', 'key_file': 'search.key'}), 0o600)
            app = Application(rt, demo=True)
            self.addCleanup(app.store.close)
            self.assertEqual(app.agent.web.search_config, {'provider': 'tavily', 'api_key': canary})
            self.assertEqual(app.proactive.web.search_config, {'provider': 'tavily', 'api_key': canary})
            self.assertIsNone(app.watch.web.search_config)

            resolver = mock.Mock(return_value=['93.184.216.34'])
            chat_comm = mock.Mock(return_value=_mock_tavily_response())
            pro_comm = mock.Mock(return_value=_mock_tavily_response('https://example.org/proactive'))
            pub_rss = mock.Mock(return_value=_mock_rss_response())
            app.agent.web.resolver = resolver
            app.agent.web.commercial_requester = chat_comm
            app.agent.web.requester = mock.Mock(side_effect=AssertionError)
            app.proactive.web.resolver = resolver
            app.proactive.web.commercial_requester = pro_comm
            app.proactive.web.requester = mock.Mock(side_effect=AssertionError)

            chat_res = app.agent._web_call('search', 'Atlas commercial report')
            self.assertEqual(chat_res['provider'], 'Commercial (tavily)')
            self.assertEqual(chat_comm.call_count, 1)
            pro_res = app.proactive._run_public_research({
                'topic_key': 'topic:atlas', 'intent': 'general',
                'query': 'Atlas commercial report', 'entity': 'Atlas',
            })
            self.assertIsNotNone(pro_res)
            self.assertEqual(pro_comm.call_count, 1)

            # Even if a commercial WebAccess is forcibly injected into Watch, news_rss passes allow_commercial=False
            forced_comm = mock.Mock(side_effect=AssertionError('Watch must never hit commercial search'))
            app.watch.web = web.WebAccess(
                timeout=10, resolver=resolver, requester=pub_rss,
                search_config={'provider': 'tavily', 'api_key': canary},
                commercial_requester=forced_comm,
            )
            fetched = app.watch._fetch_one_source(
                {'id': 's1', 'topic_key': 'openai', 'adapter': 'news_rss', 'url': '', 'query': 'OpenAI GPT', 'tier': 2},
                deadline=web.time.monotonic() + 5.0,
            )
            self.assertEqual(fetched['status'], 'ok')
            self.assertEqual(forced_comm.call_count, 0)

        # Tenant preflight rejects search_provider.json and never inherits host env
        with tempfile.TemporaryDirectory() as tmp:
            t_rt = Path(tmp) / 'tenant-rt'
            t_rt.mkdir(mode=0o700)
            _write_private(t_rt / 'admin.token', 'A' * 40 + '\n', 0o600)
            _write_private(t_rt / 'mcp.token', 'M' * 40 + '\n', 0o600)
            _write_private(t_rt / 'mcp_policy.json', json.dumps({
                'grants': ['chat'], 'allowed_origins': [], 'allow_admin_access': False,
                'external_model_target': 'default', 'max_concurrency': 2,
            }), 0o600)
            (t_rt / 'search_provider.json').symlink_to(t_rt / 'missing.json')
            with self.assertRaises(ValueError):
                Application(t_rt, demo=True, tenant_id='alice', allow_tenant_bootstrap=True)
            with self.assertRaises(tenants.TenantError):
                tenants._collect_state_dir_credentials(t_rt, tenant=True)
            (t_rt / 'search_provider.json').unlink()
            with mock.patch.dict(os.environ, {'PA_SEARCH_PROVIDER': 'tavily', 'TAVILY_API_KEY': canary}, clear=False):
                tapp = Application(t_rt, demo=True, tenant_id='alice', allow_tenant_bootstrap=True)
                self.addCleanup(tapp.store.close)
                self.assertIsNone(tapp.agent.web.search_config)
                self.assertTrue(tapp.agent.web.strict_tenant_egress)

    def test_host_backup_capture_and_verify_with_search_provider(self):
        canary = 'tvly-synthetic-opa-backup-445566'
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            rt = root / 'state/runtime'
            rt.mkdir(parents=True, mode=0o700)
            app = Application(rt, demo=True)
            app.store.close()
            _write_private(rt / 'search.key', canary + '\n', 0o600)
            _write_private(rt / 'search_provider.json', json.dumps({'provider': 'tavily', 'key_file': 'search.key'}), 0o600)
            stage, _, manifest, report = cb.capture_hot_consistent_stage(
                rt, None, root / 'meta', update_lock_path=None,
            )
            self.assertTrue(report['ok'])
            self.assertIn('runtime/search_provider.json', manifest['files'])
            self.assertIn('runtime/search.key', manifest['files'])
            self.assertEqual(stat.S_IMODE((stage / 'runtime/search.key').stat().st_mode), 0o600)
            self.assertNotIn(canary, json.dumps(report))
            # Source 0644 fails capture
            os.chmod(rt / 'search.key', 0o644)
            with self.assertRaises(cb.BackupError):
                cb.capture_hot_consistent_stage(rt, None, root / 'meta2', update_lock_path=None)

    def test_managed_tenant_role_tokens_reject_owner_search_key_collision_and_split_config(self):
        raw = 'search_key_collision_material_' + '9' * 20
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            owner = base / 'owner'
            owner_rt = owner / 'runtime'
            owner_rt.mkdir(parents=True, mode=0o700)
            _write_private(owner_rt / 'search.key', raw + '\n', 0o600)
            _write_private(owner_rt / 'search_provider.json', json.dumps({'provider': 'tavily', 'key_file': 'search.key'}), 0o600)
            troot = base / 'tenants'
            created = tenants.create_tenant(
                troot, 'alice', grants=['chat'], image='open-personal-agent:test',
                owner_state_dir=owner, offline_bootstrap=True,
            )
            cfg = Path(created['config_dir'])
            rt = Path(created['runtime_dir'])
            # Rotating mcp & wechat_bind keys must skip owner's search key (including pa-wb- prefixed keys)!
            with mock.patch.object(tenants.secrets, 'token_urlsafe', side_effect=[raw, 'm' * 43]):
                tenants.rotate_tenant_mcp_token(troot, 'alice', owner_state_dir=owner, restart_if_running=False)
            self.assertEqual((cfg / 'mcp.token').read_text(encoding='utf-8').strip(), 'm' * 43)
            _write_private(owner_rt / 'search.key', 'pa-wb-' + raw + '\n', 0o600)
            with mock.patch.object(tenants.secrets, 'token_urlsafe', side_effect=[raw, 'w' * 43]):
                tenants.rotate_tenant_wechat_bind_token(troot, 'alice', owner_state_dir=owner)
            self.assertEqual((cfg / 'wechat_bind.token').read_text(encoding='utf-8').strip(), 'pa-wb-' + 'w' * 43)
            # Split config/ dir also rejects search_provider.json!
            _write_private(cfg / 'search_provider.json', '{"provider":"tavily","key_file":"search.key"}\n', 0o600)
            with self.assertRaises(ValueError):
                Application(rt, config_dir=cfg, demo=True, tenant_id='alice', tenant_mode=True)
            (cfg / 'search_provider.json').unlink()



if __name__ == '__main__':
    unittest.main()
