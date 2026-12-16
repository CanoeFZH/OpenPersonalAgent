"""Multi-tenant physical isolation, boundary enforcement, egress containment, and backup tests."""
import ast
import base64
from contextlib import closing, redirect_stderr, redirect_stdout
import hashlib
import http.client
import io
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import sqlite3
import stat
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest import mock

from ops import cloud_backup, feature_guard, https_setup, tenants
from tests.test_billing_gateway import _ComposeNetworks
from server import http_server, tenant_boundary as tb
from server.agent import ModelError, validate_model_url
from server.http_server import Application, Server
from server.net_security import OutboundNetworkError
from server.tenant_boundary import (
    is_tenant_route_allowed,
    preflight_state_dir_tenant,
    resolve_tenant_runtime_env,
    validate_tenant_id,
)
from server.web_access import WebAccess, WebError, normalize_url


def _http_json(port, method, path, body=None, headers=None):
    conn = http.client.HTTPConnection('127.0.0.1', port, timeout=10)
    hdrs = dict(headers or {})
    raw = None
    if body is not None:
        if isinstance(body, (bytes, bytearray)):
            raw = bytes(body)
        else:
            raw = json.dumps(body, ensure_ascii=False).encode('utf-8')
            hdrs.setdefault('Content-Type', 'application/json')
    try:
        conn.request(method, path, body=raw, headers=hdrs)
        resp = conn.getresponse()
        data = resp.read()
        return resp.status, dict(resp.getheaders()), data
    finally:
        conn.close()


def _bootstrap_tenant(root: Path, tid: str, *, grants=None, owner_state_dir=None):
    return tenants.create_tenant(
        root, tid,
        grants=grants or ['chat', 'memory:read', 'memory:write', 'items:read', 'items:write', 'inbox:read'],
        image='open-personal-agent:test',
        owner_state_dir=owner_state_dir,
        uid=os.geteuid() or 10001, gid=os.getegid() or 10001,
        offline_bootstrap=True,
    )


class TestTenantBoundaryStaticAndBootstrap(unittest.TestCase):
    def test_ops_tenants_has_zero_server_imports_and_feature_guard_protects_files(self):
        src = (Path(__file__).resolve().parents[1] / 'ops' / 'tenants.py').read_text(encoding='utf-8')
        tree = ast.parse(src)
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    self.assertNotIn(alias.name.split('.')[0], ('bridge', 'server'),
                                     f'ops/tenants.py must not import {alias.name}')
            elif isinstance(node, ast.ImportFrom) and node.module:
                self.assertNotIn(node.module.split('.')[0], ('bridge', 'server'),
                                 f'ops/tenants.py must not import from {node.module}')
        for protected in (
            'ops/tenants.py',
            'ops/https_setup.py',
            'ops/compose.https.yaml',
            'server/tenant_boundary.py',
            'tests/test_multi_tenant.py',
        ):
            self.assertIn(protected, feature_guard.FORBIDDEN_EXACT_FILES)

    def test_tenant_id_and_env_resolution_fail_closed(self):
        self.assertEqual(validate_tenant_id('alice'), 'alice')
        self.assertEqual(validate_tenant_id('friend-01'), 'friend-01')
        for bad in ('', 'ab', 'a' * 33, 'Alice', 'al--ice', '-alice', 'alice-', 'admin', 'owner', 't', '../a', 'a/b'):
            with self.assertRaises(ValueError, msg=f'expected reject {bad!r}'):
                validate_tenant_id(bad)
        self.assertEqual(resolve_tenant_runtime_env({}), (False, None))
        self.assertEqual(resolve_tenant_runtime_env({'PA_TENANT_MODE': '1', 'PA_TENANT_ID': 'alice'}), (True, 'alice'))
        with self.assertRaises(ValueError):
            resolve_tenant_runtime_env({'PA_TENANT_MODE': '1'})
        with self.assertRaises(ValueError):
            resolve_tenant_runtime_env({'PA_TENANT_MODE': 'yes', 'PA_TENANT_ID': 'alice'})

    def test_alias_conflicts_and_raw_route_boundaries(self):
        for env in (
            {'PA_TENANT_MODE': '1', 'OPA_TENANT_MODE': '0'},
            {'PA_TENANT_ID': 'alice', 'OPA_TENANT_ID': 'bob'},
            {'PA_TENANT_ID': ' alice '},
        ):
            with self.subTest(env=env), self.assertRaises(ValueError):
                resolve_tenant_runtime_env(env)
        for segment in ('%2e', '%25', '%0d', '%3b', '%ab%', '%zz'):
            self.assertFalse(is_tenant_route_allowed('POST', '/api/watch/topics/' + segment + '/mute'))
        self.assertTrue(is_tenant_route_allowed('POST', '/api/watch/topics/%E7%BE%8E%E8%82%A1/mute'))
        for method in ('PUT', 'HEAD', 'OPTIONS', 'PATCH', 'TRACE'):
            self.assertFalse(is_tenant_route_allowed(method, '/health'))

    def test_preflight_rejects_wrong_or_damaged_identity_without_side_effects(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            rt = base / 'runtime'
            rt.mkdir()
            db_file = rt / 'state.sqlite3'
            def check_denied(expected, **kwargs):
                before = {p.name: p.read_bytes() for p in rt.iterdir()}
                with self.assertRaises(ValueError):
                    Application(rt, tenant_id=expected, tenant_mode=expected is not None, **kwargs)
                self.assertEqual({p.name: p.read_bytes() for p in rt.iterdir()}, before)

            with closing(sqlite3.connect(db_file)) as db:
                db.execute('PRAGMA journal_mode=WAL')
                db.execute('CREATE TABLE records (value TEXT)')
                db.execute("INSERT INTO records VALUES ('existing')")
                db.commit()
            check_denied('alice', allow_tenant_bootstrap=True)
            with closing(sqlite3.connect(db_file)) as db:
                db.execute('CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT)')
                db.execute("INSERT INTO meta VALUES ('tenant_id', '')")
                db.commit()
            check_denied(None)
            with closing(sqlite3.connect(db_file)) as db:
                db.execute("UPDATE meta SET value='alice'")
                db.commit()
            check_denied('bob')
            self.assertEqual([p.name for p in rt.iterdir()], ['state.sqlite3'])

    def test_preflight_reads_committed_identity_from_recovery_wal(self):
        import shutil
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            db_file = base / 'state.sqlite3'
            snapshot = base / 'snapshot'
            snapshot.mkdir()
            with closing(sqlite3.connect(db_file)) as db:
                db.execute('PRAGMA journal_mode=WAL')
                db.execute('CREATE TABLE meta(key TEXT PRIMARY KEY, value TEXT)')
                db.execute("INSERT INTO meta VALUES ('tenant_id', 'alice')")
                db.commit()
                for name in ('state.sqlite3', 'state.sqlite3-wal'):
                    shutil.copyfile(base / name, snapshot / name)
                preflight_state_dir_tenant(base, 'alice')
            with self.assertRaises(ValueError):
                preflight_state_dir_tenant(snapshot, 'bob')
            preflight_state_dir_tenant(snapshot, 'alice')
            self.assertFalse((snapshot / 'state.sqlite3-shm').exists())

    def test_bootstrap_permissions_wrong_mount_and_overlap_rejection(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            owner_rt = base / 'owner' / 'runtime'
            owner_app = Application(owner_rt, demo=True)
            owner_app.ensure_mcp_token()
            owner_app.close()

            troot = base / 'tenants-root'
            res_a = _bootstrap_tenant(troot, 'alice', owner_state_dir=base / 'owner')
            res_b = _bootstrap_tenant(troot, 'bob', owner_state_dir=base / 'owner')
            self.assertTrue(res_a['owner_collision_checked'])
            self.assertEqual(res_a['db_verified'], {'user_version': 4, 'tenant_id': 'alice'})
            self.assertNotEqual(res_a['subnet'], res_b['subnet'])

            rt_a = Path(res_a['runtime_dir'])
            cfg_a = Path(res_a['config_dir'])
            rt_b = Path(res_b['runtime_dir'])
            cfg_b = Path(res_b['config_dir'])
            self.assertEqual(stat.S_IMODE(rt_a.stat().st_mode), 0o700)
            self.assertEqual(stat.S_IMODE(cfg_a.stat().st_mode), 0o700)
            self.assertEqual(stat.S_IMODE((rt_a / 'state.sqlite3').stat().st_mode), 0o600)
            for secret_name in ('admin.token', 'mcp.token', 'mcp_policy.json', 'wechat_bind.token'):
                self.assertEqual(stat.S_IMODE((cfg_a / secret_name).stat().st_mode), 0o600)

            # All tokens pairwise distinct across owner, alice, bob (including dedicated wechat_bind.token)
            tokens = {
                (owner_rt / 'admin.token').read_text().strip(),
                (owner_rt / 'mcp.token').read_text().strip(),
                (cfg_a / 'admin.token').read_text().strip(),
                (cfg_a / 'mcp.token').read_text().strip(),
                (cfg_a / 'wechat_bind.token').read_text().strip(),
                (cfg_b / 'admin.token').read_text().strip(),
                (cfg_b / 'mcp.token').read_text().strip(),
                (cfg_b / 'wechat_bind.token').read_text().strip(),
            }
            self.assertEqual(len(tokens), 8)

            # Wrong mount 1: owner opening tenant DB must fail closed BEFORE mutating tenant dir
            before_files = sorted(p.name for p in rt_a.iterdir())
            with self.assertRaises(ValueError):
                Application(rt_a, demo=True)
            self.assertEqual(sorted(p.name for p in rt_a.iterdir()), before_files)

            # Wrong mount 2: tenant opening unmarked owner DB must fail closed BEFORE mutating owner dir
            owner_mtime = (owner_rt / 'state.sqlite3').stat().st_mtime_ns
            with self.assertRaises(ValueError):
                Application(owner_rt, config_dir=cfg_a, demo=True, tenant_id='alice', tenant_mode=True)
            self.assertEqual((owner_rt / 'state.sqlite3').stat().st_mtime_ns, owner_mtime)

            # Wrong mount 3: tenant Alice opening Bob's DB must fail closed
            with self.assertRaises(ValueError):
                Application(rt_b, config_dir=cfg_b, demo=True, tenant_id='alice', tenant_mode=True)

            # Missing DB without allow_tenant_bootstrap must fail closed
            empty_rt = base / 'empty-rt'
            empty_rt.mkdir(mode=0o700)
            with self.assertRaises(ValueError):
                preflight_state_dir_tenant(empty_rt, 'charlie', allow_bootstrap=False)

            # Reject repo overlap & owner overlap
            with self.assertRaises(tenants.TenantError):
                tenants.validate_roots_disjoint(tenants.REPO_ROOT / 'tenants-inside')
            with self.assertRaises(tenants.TenantError):
                tenants.validate_roots_disjoint(base / 'owner', owner_state_dir=base / 'owner')

    def test_tenant_rejects_host_service_files_and_env_overrides(self):
        with tempfile.TemporaryDirectory() as tmp:
            troot = Path(tmp) / 'tenants-root'
            res = _bootstrap_tenant(troot, 'alice', grants=['chat'])
            rt = Path(res['runtime_dir'])
            cfg = Path(res['config_dir'])

            # Ambient PA_MODEL_* and PA_MCP_SCOPES env must be completely ignored in tenant mode!
            with mock.patch.dict(os.environ, {
                'PA_MODEL_BASE_URL': 'https://leaked-owner.example/v1',
                'PA_MODEL_NAME': 'owner-secret-model',
                'PA_MODEL_API_KEY': 'fixture-key-owner-secret-value-123456',
                'PA_MCP_SCOPES': 'chat,memory:read,memory:write,items:write_all',
                'OPA_MCP_SCOPES': 'chat,notify:send',
            }):
                app = Application(rt, config_dir=cfg, demo=True, tenant_id='alice', tenant_mode=True)
                try:
                    self.assertEqual(app.agent.base, '')
                    self.assertEqual(app.agent.key, '')
                    self.assertEqual(app.mcp_policy.grants, frozenset({'chat'}))
                    self.assertIsNone(app.harnesses)
                    self.assertIsNone(app.gemini_api)
                    self.assertIsNone(app.im_gateway)
                    self.assertIsNone(app.wechat_media)
                finally:
                    app.close()

            # Dropping harnesses.json, gemini_api.json, runner.token, or metrics.token in tenant dir fails closed
            for forbidden in ('harnesses.json', 'gemini_api.json', 'runner.token', 'metrics.token'):
                p = rt / forbidden
                p.write_text('{}', encoding='utf-8')
                os.chmod(p, 0o600)
                with self.assertRaises(ValueError, msg=f'should reject {forbidden}'):
                    Application(rt, config_dir=cfg, demo=True, tenant_id='alice', tenant_mode=True)
                p.unlink()
            # Dropping shadow control-plane file in RW runtime/ when RO config_dir is set fails closed!
            shadow = rt / 'mcp_policy.json'
            shadow.write_text('{}', encoding='utf-8')
            os.chmod(shadow, 0o600)
            with self.assertRaises(ValueError):
                Application(rt, config_dir=cfg, demo=True, tenant_id='alice', tenant_mode=True)
            shadow.unlink()

            original = cfg / 'admin.token'
            saved = Path(tmp) / 'saved.token'
            original.rename(saved)
            original.symlink_to(saved)
            saved.chmod(0o400)
            with self.assertRaises(ValueError):
                Application(rt, config_dir=cfg, tenant_id='alice')
            self.assertEqual(stat.S_IMODE(saved.stat().st_mode), 0o400)


class TestMultiTenantRuntimeIsolationAndRoles(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        base = Path(self._tmp.name)
        self.owner_rt = base / 'owner' / 'runtime'
        self.owner_app = Application(self.owner_rt, demo=True)
        self.owner_app.ensure_mcp_token()

        self.troot = base / 'tenants-root'
        res_a = _bootstrap_tenant(
            self.troot, 'alice',
            grants=['chat', 'memory:read', 'memory:write', 'items:read', 'items:write', 'inbox:read', 'notify:send'],
            owner_state_dir=base / 'owner',
        )
        res_b = _bootstrap_tenant(
            self.troot, 'bob',
            grants=['chat', 'memory:read'],
            owner_state_dir=base / 'owner',
        )
        self.rt_a = Path(res_a['runtime_dir'])
        self.cfg_a = Path(res_a['config_dir'])
        self.rt_b = Path(res_b['runtime_dir'])
        self.cfg_b = Path(res_b['config_dir'])
        self.app_a = Application(self.rt_a, config_dir=self.cfg_a, demo=True, tenant_id='alice', tenant_mode=True)
        self.app_b = Application(self.rt_b, config_dir=self.cfg_b, demo=True, tenant_id='bob', tenant_mode=True)

        self.servers = []
        self.ports = {}
        for name, app in (('owner', self.owner_app), ('alice', self.app_a), ('bob', self.app_b)):
            srv = Server(('127.0.0.1', 0), app)
            th = threading.Thread(target=srv.serve_forever, daemon=True)
            th.start()
            self.servers.append(srv)
            self.ports[name] = srv.server_address[1]

    def tearDown(self):
        for srv in self.servers:
            srv.shutdown()
            srv.server_close()
        for app in (self.owner_app, self.app_a, self.app_b):
            app.close()
        self._tmp.cleanup()

    def test_cross_tenant_data_and_credential_isolation(self):
        # Pair a device independently on Alice
        code_a = self.app_a.issue_pair()
        st, _, raw = _http_json(self.ports['alice'], 'POST', '/api/pair', {'code': code_a})
        self.assertEqual(st, 200)
        dev_a = json.loads(raw)['token']

        # Alice creates an item, memory, routine, inbox upload, and watch topic
        hdr_dev_a = {'Authorization': 'Bearer ' + dev_a}
        hdr_admin_a = {'Authorization': 'Bearer ' + self.app_a.admin_token}
        hdr_mcp_a = {'Authorization': 'Bearer ' + self.app_a.mcp_token, 'Accept': 'application/json'}
        hdr_admin_b = {'Authorization': 'Bearer ' + self.app_b.admin_token}
        hdr_admin_o = {'Authorization': 'Bearer ' + self.owner_app.admin_token}

        st, _, raw = _http_json(self.ports['alice'], 'GET', '/health')
        self.assertEqual(st, 200)
        self.assertTrue(json.loads(raw).get('tenant_mode'))

        st, _, raw = _http_json(self.ports['alice'], 'GET', '/api/state', headers=hdr_dev_a)
        self.assertEqual(st, 200)
        state_a = json.loads(raw)
        self.assertTrue(state_a['tenant_mode'])
        self.assertFalse(state_a['harnesses_enabled'])
        self.assertFalse(state_a['feature_dev_enabled'])
        self.assertFalse(state_a['moa_enabled'])

        st, _, raw = _http_json(self.ports['alice'], 'POST', '/api/items', {'title': 'Alice Private Task'}, headers=hdr_dev_a)
        self.assertEqual(st, 200)
        st, _, raw = _http_json(self.ports['alice'], 'POST', '/api/memories', {'text': 'Alice likes oolong tea'}, headers=hdr_dev_a)
        self.assertEqual(st, 200)
        st, _, raw = _http_json(self.ports['alice'], 'POST', '/api/routines', {'title': 'Morning check', 'schedule': 'daily', 'time_hm': '08:30'}, headers=hdr_dev_a)
        self.assertEqual(st, 200)
        st, _, raw = _http_json(
            self.ports['alice'], 'POST', '/api/inbox',
            {
                'request_id': 'req-a-1', 'source': 'manual', 'title': 'Note',
                'file': {
                    'name': 'note.txt', 'content_type': 'text/plain',
                    'data_base64': base64.b64encode(b'hello alice inbox').decode(),
                },
            },
            headers=hdr_dev_a,
        )
        self.assertEqual(st, 200)
        st, _, _ = _http_json(self.ports['alice'], 'POST', '/api/watch/topics', {'topic': 'AI'}, headers=hdr_admin_a)
        self.assertEqual(st, 200)

        # Bob and Owner have ZERO Alice records
        st_b, _, raw_b = _http_json(self.ports['bob'], 'GET', '/api/state', headers=hdr_admin_b)
        self.assertEqual(st_b, 200)
        self.assertEqual(json.loads(raw_b)['items'], [])
        self.assertEqual(json.loads(raw_b)['memories'], [])

        st_o, _, raw_o = _http_json(self.ports['owner'], 'GET', '/api/state', headers=hdr_admin_o)
        self.assertEqual(st_o, 200)
        self.assertEqual(json.loads(raw_o)['items'], [])

        # Cross-tenant credentials rejected everywhere
        for bad_hdr in (hdr_dev_a, hdr_admin_a, hdr_mcp_a):
            st_x, _, _ = _http_json(self.ports['bob'], 'GET', '/api/state', headers=bad_hdr)
            self.assertIn(st_x, (401, 403))
            st_y, _, _ = _http_json(self.ports['owner'], 'GET', '/api/state', headers=bad_hdr)
            self.assertIn(st_y, (401, 403))
        st_z, _, _ = _http_json(self.ports['alice'], 'GET', '/api/state', headers=hdr_admin_o)
        self.assertEqual(st_z, 401)

        # MCP 2025-03-26 & GrokBot JSON + SSE on Alice
        st_m, _, raw_m = _http_json(
            self.ports['alice'], 'POST', '/api/v1/mcp',
            {'jsonrpc': '2.0', 'id': 1, 'method': 'tools/list', 'params': {}},
            headers=hdr_mcp_a,
        )
        self.assertEqual(st_m, 200)
        tool_names = {t['name'] for t in json.loads(raw_m)['result']['tools']}
        self.assertIn('add_memory', tool_names)
        self.assertIn('create_item', tool_names)

        # API-only tenant refuses notify_owner even if grant present (no IM target!)
        st_n, _, raw_n = _http_json(
            self.ports['alice'], 'POST', '/api/v1/mcp',
            {'jsonrpc': '2.0', 'id': 2, 'method': 'tools/call',
             'params': {'name': 'notify_owner', 'arguments': {'text': 'ping', 'dedupe_key': 'k1'}}},
            headers=hdr_mcp_a,
        )
        self.assertEqual(st_n, 200)
        self.assertIn('error', json.loads(raw_n))

        # GrokBot models & SSE stream
        st_gm, _, raw_gm = _http_json(self.ports['alice'], 'GET', '/api/v1/grokbot/models', headers=hdr_mcp_a)
        self.assertEqual(st_gm, 200)
        self.assertEqual(json.loads(raw_gm)['data'][0]['id'], 'open-personal-agent')

        st_gc, hdrs_gc, raw_gc = _http_json(
            self.ports['alice'], 'POST', '/api/v1/grokbot/chat/completions',
            {'model': 'open-personal-agent', 'stream': True, 'messages': [{'role': 'user', 'content': '你好'}]},
            headers=hdr_mcp_a,
        )
        self.assertEqual(st_gc, 200)
        self.assertIn('text/event-stream', hdrs_gc.get('Content-Type', ''))
        self.assertIn(b'data: [DONE]\n\n', raw_gc)

    def test_host_operations_and_chat_commands_blocked_pre_body_in_tenant_mode(self):
        hdr_admin_a = {'Authorization': 'Bearer ' + self.app_a.admin_token}
        hdr_mcp_a = {'Authorization': 'Bearer ' + self.app_a.mcp_token}

        # Every host/WeChat/IM/feature/MOA/harness/feedback/UI route returns 403 directly on tenant backend
        denied = [
            ('GET', '/'),
            ('GET', '/app.js'),
            ('GET', '/api/harnesses'),
            ('POST', '/api/harnesses'),
            ('GET', '/api/feedback'),
            ('POST', '/api/feedback'),
            ('GET', '/api/settings/feature-dev'),
            ('POST', '/api/settings/feature-dev'),
            ('GET', '/api/feature-jobs'),
            ('POST', '/api/feature-jobs/F-001/deploy'),
            ('POST', '/api/feature-jobs/F-001/cancel'),
            ('POST', '/api/feature-diag/request'),
            ('POST', '/api/feature-runner/claim'),
            ('POST', '/api/feature-coordinator/prepare-deploy'),
            ('GET', '/api/settings/moa'),
            ('POST', '/api/settings/moa'),
            ('GET', '/api/moa-jobs'),
            ('POST', '/api/moa-runner/claim'),
            ('POST', '/api/messages'),
            ('POST', '/api/wechat/media'),
            ('POST', '/api/wechat/image-turn'),
            ('GET', '/api/outbox'),
            ('GET', '/api/v1/im/connectors'),
            ('POST', '/api/v1/im/connectors/register'),
            ('PUT', '/api/chat'),
        ]
        for method, path in denied:
            st, _, _ = _http_json(self.ports['alice'], method, path, body={'bad': 'x'} if method == 'POST' else None, headers=hdr_admin_a)
            self.assertEqual(st, 403, f'{method} {path} expected 403, got {st}')

        # MCP token still rejected pre-body on tenant settings route
        st, _, _ = _http_json(self.ports['alice'], 'POST', '/api/settings/model', {'base_url': 'https://a.example/v1'}, headers=hdr_mcp_a)
        self.assertEqual(st, 403)

        # Ordinary chat refuses /feature, /moa, /harness, /feedback with zero DB jobs/feedback created
        for idx, cmd in enumerate(('/feature 加个功能', '/moa 分析一下', '/harness', '/feedback 提个意见')):
            st, _, raw = _http_json(
                self.ports['alice'], 'POST', '/api/chat',
                {'message_id': f'cmd-{idx}', 'text': cmd},
                headers=hdr_admin_a,
            )
            self.assertEqual(st, 200)
            self.assertIn('未开放', json.loads(raw)['reply'])
        self.assertEqual(self.app_a.store.list_feature_jobs(), [])
        self.assertEqual(self.app_a.store.list_moa_jobs(), [])
        self.assertEqual(self.app_a.store.list_feedback(), [])


class TestTenantEgressAndModelKeySecurity(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.troot = Path(self._tmp.name) / 'tenants-root'
        res = _bootstrap_tenant(self.troot, 'alice')
        self.rt = Path(res['runtime_dir'])
        self.cfg = Path(res['config_dir'])
        self.app = Application(self.rt, config_dir=self.cfg, demo=True, tenant_id='alice', tenant_mode=True)

    def tearDown(self):
        self.app.close()
        self._tmp.cleanup()

    def test_provider_change_requires_explicit_key_and_preserves_old_config(self):
        # Initial save succeeds
        self.app.save_model_settings({
            'base_url': 'https://provider-a.example/v1',
            'model': 'model-a',
            'api_key': 'fixture-key-tenant-secret-alpha-1234567890',
        })
        # Changing model on SAME canonical base without api_key is allowed
        self.app.save_model_settings({
            'base_url': 'https://provider-a.example/v1/',
            'model': 'model-a2',
        })
        self.assertEqual(self.app.agent.model, 'model-a2')
        self.assertEqual(self.app.agent.key, 'fixture-key-tenant-secret-alpha-1234567890')

        # Changing host OR path with omitted or blank api_key MUST FAIL and preserve old config!
        for bad_base in ('https://evil-b.example/v1', 'https://provider-a.example/v2'):
            for key_payload in ({}, {'api_key': ''}, {'api_key': '   '}):
                payload = {'base_url': bad_base, 'model': 'model-x', **key_payload}
                with self.assertRaises(ValueError):
                    self.app.save_model_settings(payload)
                self.assertEqual(self.app.agent.base, 'https://provider-a.example/v1')
                self.assertEqual(self.app.agent.model, 'model-a2')
                self.assertEqual(self.app.agent.key, 'fixture-key-tenant-secret-alpha-1234567890')

        # Loopback HTTP rejected in tenant mode, still allowed in owner mode
        with self.assertRaises(ValueError):
            self.app.save_model_settings({
                'base_url': 'http://127.0.0.1:8080/v1',
                'model': 'local',
                'api_key': 'fixture-key-local-1234567890',
            })
        self.assertEqual(validate_model_url('http://127.0.0.1:8080/v1', allow_loopback_http=True), 'http://127.0.0.1:8080/v1')
        with self.assertRaises(ValueError):
            validate_model_url('http://127.0.0.1:8080/v1', allow_loopback_http=False)

    def test_concurrent_edit_during_probe_never_marks_new_revision_verified(self):
        self.app.save_model_settings({
            'base_url': 'https://provider-a.example/v1',
            'model': 'model-a',
            'api_key': 'fixture-key-key-a-1234567890',
        })
        entered = threading.Event()
        release = threading.Event()
        seen_override = []

        def fake_probe(*, config_override=None):
            seen_override.append(config_override)
            entered.set()
            release.wait(timeout=5)
            return True

        with mock.patch.object(self.app.agent, 'probe', side_effect=fake_probe):
            res_box = {}

            def run_probe():
                res_box['result'] = self.app.test_model_settings()

            th = threading.Thread(target=run_probe)
            th.start()
            self.assertTrue(entered.wait(timeout=5))

            # Concurrent save updates to Provider B while Probe A is in flight!
            self.app.save_model_settings({
                'base_url': 'https://provider-b.example/v1',
                'model': 'model-b',
                'api_key': 'fixture-key-key-b-1234567890',
            })
            release.set()
            th.join(timeout=5)

        self.assertEqual(seen_override[0], ('https://provider-a.example/v1', 'model-a', 'fixture-key-key-a-1234567890'))
        self.assertFalse(res_box['result']['verified'])
        self.assertTrue(res_box['result'].get('stale'))
        self.assertFalse(self.app.model_settings()['verified'])
        saved = json.loads((self.rt / 'model.json').read_text(encoding='utf-8'))
        self.assertEqual(saved['base_url'], 'https://provider-b.example/v1')
        self.assertFalse(saved['verified'])

    def test_tenant_model_request_uses_pinned_transport_and_blocks_private_targets(self):
        self.app.save_model_settings({
            'base_url': 'https://api.llm.example.org/v1',
            'model': 'test-model',
            'api_key': 'fixture-key-tenant-only-key-1234567890',
        })
        # Reject private/metadata IP resolution via net_security
        with mock.patch('server.net_security.resolve_and_validate_target', side_effect=OutboundNetworkError('blocked private IP')):
            with self.assertRaises(ModelError):
                self.app.agent._default_model_request([{'role': 'user', 'content': 'hi'}])

        # Verify pinned_request receives validated numeric peer & original TLS hostname + zero redirects
        fake_target = ('https', 'api.llm.example.org', 443, '93.184.216.34', 'api.llm.example.org', '/v1/chat/completions')
        calls = []

        def fake_pinned(target, method, **kwargs):
            calls.append((target, method, kwargs))
            prompt = json.loads(kwargs['body'])['messages']
            answer = {'reply': 'ok', 'actions': []}
            if prompt[0]['role'] == 'system' and 'candidates' in json.loads(prompt[-1]['content']):
                answer = {'decisions': [{'action': 'hold_l0', 'event_ids': ['event-1']}]}
            body = json.dumps({'choices': [{'message': {'content': json.dumps(answer)}}]}).encode('utf-8')
            return 200, {'content-type': 'application/json'}, body

        with mock.patch('server.net_security.resolve_and_validate_target', return_value=fake_target), \
             mock.patch('server.net_security.pinned_request', side_effect=fake_pinned):
            out = self.app.agent._default_model_request([{'role': 'user', 'content': 'hi'}])
            self.assertEqual(out['reply'], 'ok')
            self.assertEqual(len(calls), 1)
            self.assertEqual(calls[0][0][3], '93.184.216.34')
            self.assertEqual(calls[0][0][1], 'api.llm.example.org')

            # Tenant proactive polish & watch editorial also use tenant's pinned model (not host harness!)
            self.assertTrue(self.app.watch.editorial_available())
            polished = self.app.proactive._maybe_polish_public_research(
                'AI', [{'title': 'News', 'url': 'https://example.org', 'retrieved_at': '2026-01-01T00:00:00Z'}], 'raw'
            )
            self.assertEqual(polished, 'ok')
            candidate = {'id': 'event-1', 'entity_name': 'AI', 'event_kind': 'release', 'tier': 2,
                         'materiality_score': 70, 'title': 'Example', 'summary': 'Public excerpt'}
            editorial = self.app.watch._run_editorial_gate([candidate], remaining_daily_budget=1)
            self.assertEqual(editorial['mode'], 'editorial')
            self.assertEqual(editorial['groups'][0]['action'], 'hold_l0')
            self.assertEqual(len(calls), 3)
            for target, method, kwargs in calls:
                self.assertEqual((target, method), (fake_target, 'POST'))
                self.assertEqual(kwargs['headers']['Authorization'], 'Bearer ' + self.app.agent.key)
            sent = json.loads(calls[-1][2]['body'])
            self.assertEqual(json.loads(sent['messages'][-1]['content'])['candidates'][0]['event_id'], 'event-1')
            self.assertIs(self.app.watch.web, self.app.agent.web)
            self.assertIs(self.app.proactive.web, self.app.agent.web)
            self.assertTrue(self.app.watch.web.strict_tenant_egress)

    def test_external_chat_uses_admitted_provider_and_refuses_host_targets(self):
        agent = self.app.agent
        old = ('https://first.example.org/v1', 'first', 'first-example-key')
        new = ('https://next.example.org/v1', 'next', 'next-example-key')
        def configure(values):
            self.app.save_model_settings(dict(zip(('base_url', 'model', 'api_key'), values)))

        configure(old)
        messages = [{'role': 'user', 'content': 'hello'}]
        with mock.patch.object(agent, '_external_sem') as sem, mock.patch.object(
            agent, '_default_model_request', return_value={'reply': 'ok'},
        ) as provider:
            with self.assertRaises(PermissionError):
                agent.external_chat(messages, target='deepseekharness-cloud')
            sem.acquire.assert_not_called()
            provider.assert_not_called()
            def admit(timeout):
                configure(new)
                return True
            sem.acquire.side_effect = admit
            self.assertEqual(agent.external_chat(messages)['reply'], 'ok')
            self.assertEqual(provider.call_args.kwargs['config_override'], old)
            sem.release.assert_called_once_with()

    def test_device_pairing_retries_conflicting_role_and_device_credentials(self):
        old = self.app.pair(self.app.issue_pair())['token']
        code = self.app.issue_pair()
        with mock.patch('server.http_server.secrets.token_urlsafe',
                        side_effect=[self.app.admin_token, self.app.mcp_token, old, 'fresh-example-' * 3]):
            new = self.app.pair(code)['token']
        self.assertEqual(self.app.authenticate('Bearer ' + new), 'device')
        self.assertNotEqual(new, old)
        with self.assertRaises(PermissionError):
            self.app.pair(code)

    def test_tenant_chat_refuses_model_feedback_and_host_tools(self):
        agent = self.app.agent
        for op in ('capture_case', 'add_feedback'):
            with self.subTest(op=op), self.assertRaisesRegex(ValueError, '未开放'):
                agent._validate_plan({'reply': 'ok', 'actions': [{'op': op, 'note': 'fixture'}]})
        with mock.patch.object(agent, '_web_call') as web:
            for tool in ('gemini_generate', 'gemini_deep_research', 'gemini_create_media', 'gemini_analyze'):
                result, _ = agent._execute_tool({'tool': tool}, channel='debug', before_message_id=None,
                                                allowed_files=set(), collected_sources=[])
                self.assertFalse(result['ok'])
                self.assertIn('未开放', result['error'])
            web.assert_not_called()
        self.assertEqual(self.app.store.list_feedback(), [])

    def test_tenant_quota_serializes_instances_charges_orphans_and_allows_replay(self):
        from concurrent.futures import ThreadPoolExecutor
        inbox = self.app.inbox
        peer = Application(self.rt, config_dir=self.cfg, tenant_id='alice')
        self.addCleanup(peer.close)
        barrier = threading.Barrier(2)
        def upload(instance, request_id):
            payload = {'source': 'manual', 'request_id': request_id, 'text': 'abc'}
            barrier.wait(timeout=5)
            try:
                return payload if not instance.upload(payload)['replayed'] else None
            except OverflowError:
                return None

        with mock.patch('server.inbox.TENANT_MAX_INBOX_FILES', 1), ThreadPoolExecutor(max_workers=2) as pool:
            first = pool.submit(upload, inbox, 'first')
            second = pool.submit(upload, peer.inbox, 'second')
            accepted = [p for p in (first.result(), second.result()) if p]
            self.assertEqual(len(accepted), 1)
            self.assertTrue(inbox.upload(accepted[0])['replayed'])
            with self.assertRaises(OverflowError):
                peer.inbox.upload({'source': 'manual', 'request_id': 'third', 'text': 'abc'})
            self.assertEqual(len(list(inbox.files.iterdir())), 1)
            self.assertEqual(len(list((self.rt / '.dispatch-locks').glob('*.lock'))), 1)
        (inbox.files / '.upload-incomplete').write_bytes(b'12345')
        with mock.patch('server.inbox.TENANT_MAX_INBOX_BYTES', 9):
            with self.assertRaises(OverflowError):
                inbox.upload({'source': 'shortcut', 'request_id': 'over', 'text': 'ab'})
            self.assertFalse(inbox.upload({'source': 'shortcut', 'request_id': 'exact', 'text': 'a'})['replayed'])
        with self.assertRaises(ValueError):
            inbox.upload({'source': 'manual', 'request_id': 'bridge', 'text': 'x', 'bridge_context': {}})
        self.assertEqual(len(inbox.list()['items']), 2)

    def test_watch_pending_delivery_does_not_consume_unroutable_quota(self):
        store = self.app.store
        now = self.app.agent.utc_now_iso()
        action = store.create_proactive_action(topic_key='ai', kind='watch_alert', tier='L2',
                                              status='pending_delivery', title='AI', result_text='example',
                                              dedupe_key='watch-test', now_iso=now)
        store.create_proactive_delivery(action_id=action['id'], topic_key='ai', text='example', now_iso=now)
        state = store.proactive_quota_state(now, include_pending=True, route_resolver=self.app.watch.route_resolver)
        self.assertEqual((state['day_used'], state['week_used']), (0, 0))

    def test_eligible_tenant_research_surfaces_in_relevant_chat(self):
        from datetime import datetime, timezone
        now = datetime(2026, 4, 20, 6, tzinfo=timezone.utc)
        store = self.app.store
        research = self.app.proactive
        research.now = lambda: now
        with mock.patch('server.store_items.now_iso', return_value=now.isoformat()):
            message, _ = store.ingest('api', 'travel', '上海旅行的天气如何？')
        store.record_message_provenance(message['id'], 'api', verified_owner=True)
        weather = {'status': 'ok', 'text': '上海晴天', 'title': '上海天气', 'url': 'https://example.org/weather'}
        with mock.patch.object(research.web, 'weather', return_value=weather):
            result = research.run_cycle()
        action, = [a for a in result['actions'] if a['kind'] == 'research']
        self.assertEqual((action['tier'], action['status'], action['payload']['gate_reason']),
                         ('L1', 'ready', 'no_delivery_route'))
        context = store.lookup_proactive_chat_context('上海天气', 'api', now=now)
        self.assertEqual(context['nudge']['id'], action['id'])
        self.assertEqual(store.db.execute('SELECT COUNT(*) FROM proactive_deliveries').fetchone()[0], 0)

    def test_eligible_tenant_watch_uses_chat_despite_legacy_pending_delivery(self):
        from datetime import datetime, timezone
        now = datetime(2026, 4, 20, 6, tzinfo=timezone.utc)
        when = now.isoformat()
        store = self.app.store
        store.update_proactive_config(level='balanced', max_l2_per_day=1)
        old = store.create_proactive_action(topic_key='old', kind='research', tier='L2', status='pending_delivery',
                                           title='Old alert', result_text='old', dedupe_key='old', now_iso=when)
        store.create_proactive_delivery(action_id=old['id'], topic_key='old', text='old', now_iso=when)
        store.add_watch_topic('deepseek', now_iso=when)
        source = store.select_due_watch_sources(now=now)[0]
        item = {'title': 'DeepSeek V4 official model release', 'url': 'https://example.org/news', 'published_at': when}
        event, = store.record_watch_source_items_and_events(source=source, items=[item], effective_tier=1, now_dt=now)
        watch = self.app.watch
        watch.now = lambda: now
        editor = mock.Mock(return_value={'decisions': [{'action': 'push_now', 'event_ids': [event['id']]}]})
        with mock.patch.object(watch, '_editor', editor), mock.patch.object(store, 'select_due_watch_sources', return_value=[]):
            result = watch.run_cycle()
        editor.assert_called_once()
        action, = result['actions']
        self.assertEqual((action['tier'], action['status'], action['payload']['gate_reason']),
                         ('L1', 'ready', 'no_delivery_route'))
        self.assertEqual(store.lookup_proactive_chat_context('DeepSeek', 'api', now=now)['nudge']['id'], action['id'])
        self.assertEqual([r[0] for r in store.db.execute('SELECT action_id FROM proactive_deliveries')], [old['id']])

    def test_tenant_web_access_strict_https_no_proxy_no_redirect_no_fakeip(self):
        import time
        from server import web_access

        # HTTP rejected in strict tenant mode
        with self.assertRaises(WebError):
            normalize_url('http://example.com/news', https_only=True)
        with self.assertRaises(WebError):
            normalize_url('https://example.com:0/news', https_only=True)

        # Fake-IP fallback disabled in strict tenant mode (198.18.x.x fails closed!)
        fake_records = [(2, 1, 6, '', ('198.18.0.10', 443))]
        with mock.patch('server.web_access.socket.getaddrinfo', return_value=fake_records):
            with self.assertRaises(WebError):
                web_access.resolve_public('example.com', 443, 2, allow_fake_ip_fallback=False)

        # Loopback proxy completely bypassed when allow_proxy=False
        with mock.patch.dict(os.environ, {'HTTPS_PROXY': 'http://127.0.0.1:7890'}), \
             mock.patch('server.web_access.socket.create_connection', return_value='direct-sock') as mk_conn, \
             mock.patch('server.web_access.http.client.HTTPConnection') as mk_proxy:
            sock = web_access.open_socket('93.184.216.34', 443, 'https', 5, allow_proxy=False)
            self.assertEqual(sock, 'direct-sock')
            mk_conn.assert_called_once()
            mk_proxy.assert_not_called()

        # Redirect (302) rejected with zero follow-ups in strict tenant mode
        calls = []

        def fake_requester(url, address, timeout, max_bytes, extra_headers=None):
            calls.append((url, address))
            return {'status': 302, 'headers': {'location': 'https://other.example.com/next'}, 'body': b''}

        web = WebAccess(timeout=5, resolver=lambda h, p, t: ['93.184.216.34'], requester=fake_requester, strict_tenant_egress=True)
        with self.assertRaises(WebError):
            web._download('https://example.com/feed.xml', time.monotonic() + 5)
        self.assertEqual(len(calls), 1)
        # HTTP directly rejected at _download entrypoint too
        with self.assertRaises(WebError):
            web._download('http://example.com/feed.xml', time.monotonic() + 5)
        self.assertEqual(len(calls), 1)


class TestCaddyComposeFirewallLifecycleAndBackup(unittest.TestCase):
    def test_caddyfile_raw_uri_and_namespace_isolation_rules(self):
        raw_bad = re.compile(tenants.RAW_URI_BAD_REGEX)
        unknown_t = re.compile(tenants.UNKNOWN_TENANT_REGEX)

        # Ambiguous / traversal / encoded / double-slash raw paths rejected BEFORE dispatch
        for bad_uri in (
            '/t//alice/health',
            '/t/alice//health',
            '/t/alice/../api/state',
            '/t/alice/./health',
            '/t/alice/%2e%2e/api/state',
            '/t%2falice/health',
            '/t/alice%2Fhealth',
            '/t/alice%5chealth',
            '/t/alice\\health',
            '/t/alice%00/health',
            '/t/alice;/health',
        ):
            self.assertIsNotNone(raw_bad.search(bad_uri), f'bad_uri must catch {bad_uri!r}')

        # Legitimate paths & queries (including URL in query string!) MUST NOT be falsely blocked
        for ok_uri in (
            '/health',
            '/api/watch/digest?topic=https://example.com/a//b&limit=5',
            '/t/alice/health',
            '/t/alice/api/v1/mcp',
            '/t/alice/api/watch/topics/%E7%BE%8E%E8%82%A1/mute',
        ):
            self.assertIsNone(raw_bad.search(ok_uri), f'bad_uri falsely blocked {ok_uri!r}')

        # Bare, mixed-case, unknown, neighboring /t paths caught by terminal @unknown_tenant
        for u_uri in ('/t', '/t/', '/t?x=1', '/T/alice/health', '/t/alice', '/t/alice2/health', '/t/suspended/health'):
            self.assertIsNotNone(unknown_t.search(u_uri), f'unknown_tenant must catch {u_uri!r}')
        self.assertIsNone(unknown_t.search('/health'))
        self.assertIsNone(unknown_t.search('/api/state'))

        # Rendered Caddyfile structure & ordering
        caddy = tenants.render_caddyfile([{'id': 'alice'}, {'id': 'bob'}])
        self.assertIn('admin unix//tmp/caddy-admin.sock', caddy)
        self.assertIn('header_down -Set-Cookie', caddy)
        self.assertIn('flush_interval -1', caddy)
        self.assertLess(caddy.index('\n\troute {'), caddy.index('@bad_uri'))
        self.assertLess(caddy.index('@bad_uri'), caddy.index('@tenant_alice'))
        self.assertLess(caddy.index('@tenant_alice'), caddy.index('@tenant_bob'))
        self.assertLess(caddy.index('@tenant_bob'), caddy.index('@unknown_tenant'))
        self.assertLess(caddy.index('@unknown_tenant'), caddy.index('reverse_proxy backend:8765'))

        # Last tenant suspended -> @unknown_tenant STILL blocks /t/* before owner!
        caddy_empty = tenants.render_caddyfile([])
        self.assertNotIn('@tenant_', caddy_empty)
        self.assertIn('@unknown_tenant', caddy_empty)
        self.assertLess(caddy_empty.index('@unknown_tenant'), caddy_empty.index('reverse_proxy backend:8765'))

    def test_lifecycle_rotation_policy_downgrade_render_and_firewall(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            owner_rt = base / 'owner' / 'runtime'
            oapp = Application(owner_rt, demo=True)
            oapp.close()

            troot = base / 'tenants-root'
            _bootstrap_tenant(troot, 'alice', grants=['chat', 'memory:read', 'memory:write'], owner_state_dir=base / 'owner')

            # set-model via stdin/file (no secret in registry/compose/caddyfile!)
            secret_key = 'fixture-key-alice-private-key-99999999999999999'
            key_file = base / 'alice.key'
            key_file.write_text(secret_key + '\n', encoding='utf-8')
            os.chmod(key_file, 0o600)
            mres = tenants.set_tenant_model(
                troot, 'alice',
                base_url='https://api.deepseek.com/v1',
                model='deepseek-chat',
                api_key=secret_key,
                restart_if_running=False,
            )
            self.assertTrue(mres['ok'])
            # Provider change with blank key rejected by CLI helper too
            with self.assertRaises(tenants.TenantError):
                tenants.set_tenant_model(
                    troot, 'alice',
                    base_url='https://api.other.com/v1',
                    model='other',
                    api_key='',
                    restart_if_running=False,
                )

            # Policy downgrade immediately revokes removed tool upon reload
            tenants.set_tenant_policy(troot, 'alice', grants=['chat'], restart_if_running=False)
            app = Application(
                troot / 'tenants' / 'alice' / 'runtime',
                config_dir=troot / 'tenants' / 'alice' / 'config',
                demo=True, tenant_id='alice', tenant_mode=True,
            )
            try:
                self.assertEqual(app.mcp_policy.grants, frozenset({'chat'}))
                self.assertFalse(app.mcp_policy.has_grant('memory:write'))
            finally:
                app.close()

            # Real token rotation generates brand-new token & records revoked hash
            old_tok = (troot / 'tenants' / 'alice' / 'config' / 'mcp.token').read_text().strip()
            rres = tenants.rotate_tenant_mcp_token(troot, 'alice', owner_state_dir=base / 'owner', restart_if_running=False)
            new_tok = (troot / 'tenants' / 'alice' / 'config' / 'mcp.token').read_text().strip()
            self.assertNotEqual(old_tok, new_tok)
            self.assertEqual(rres['revoked_count'], 1)
            reg = tenants.load_registry(troot)
            self.assertIn(hashlib.sha256(old_tok.encode()).hexdigest(), reg['tenants']['alice']['revoked_token_hashes'])

            # Render compose & caddyfile: zero secrets leaked, strict hardening flags present
            render_res = tenants.render_all(troot)
            compose_doc = json.loads(Path(render_res['tenants_compose']).read_text(encoding='utf-8'))
            svc = compose_doc['services']['tenant-alice']
            self.assertTrue(svc['read_only'])
            self.assertEqual(svc['cap_drop'], ['ALL'])
            self.assertEqual(svc['pull_policy'], 'never')
            self.assertNotIn('ports', svc)
            self.assertIn('--metrics-port', svc['command'])
            self.assertEqual(svc['environment']['PA_TENANT_MODE'], '1')
            self.assertEqual(svc['environment']['PA_TENANT_ID'], 'alice')
            self.assertEqual(svc['environment']['PA_PROACTIVE_SCHEDULER'], '0')
            for gpath in (render_res['caddyfile'], render_res['tenants_compose'], render_res['https_override'], str(troot / 'registry.json')):
                txt = Path(gpath).read_text(encoding='utf-8')
                self.assertNotIn(secret_key, txt)
                self.assertNotIn(new_tok, txt)

            # Suspend -> omit from active render, retain data -> resume -> delete -> explicit purge
            tenants.set_tenant_status(troot, 'alice', 'suspended')
            r_susp = tenants.render_all(troot)
            self.assertEqual(r_susp['active_tenants'], [])
            self.assertTrue((troot / 'tenants' / 'alice' / 'runtime' / 'state.sqlite3').is_file())
            tenants.set_tenant_status(troot, 'alice', 'active')
            tenants.delete_tenant(troot, 'alice')
            self.assertTrue((troot / 'tenants' / 'alice' / 'runtime' / 'state.sqlite3').is_file())
            with self.assertRaises(tenants.TenantError):
                tenants.purge_tenant_data(troot, 'alice', confirm_tenant_id='wrong')
            pres = tenants.purge_tenant_data(troot, 'alice', confirm_tenant_id='alice')
            self.assertTrue(pres['purged'])
            self.assertFalse((troot / 'tenants' / 'alice').exists())

            # Firewall rules & https_setup helper
            fw = tenants.render_firewall_rules()
            self.assertIn('DOCKER-USER', fw)
            self.assertIn('169.254.0.0/16', fw)
            self.assertIn('--dport 443 -j RETURN', fw)
            host, env_file = https_setup.configure('agent.example.org', base / 'https-cfg')
            self.assertEqual(host, 'agent.example.org')
            self.assertTrue(env_file.is_file())

    def test_encrypted_tenant_backup_restore_and_revocation_guard(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            troot = base / 'tenants-root'
            _bootstrap_tenant(troot, 'alice')
            rt_a = troot / 'tenants' / 'alice' / 'runtime'
            cfg_a = troot / 'tenants' / 'alice' / 'config'

            # Populate Alice WAL DB + inbox attachment + model.json
            app_a = Application(rt_a, config_dir=cfg_a, demo=True, tenant_id='alice', tenant_mode=True)
            try:
                app_a.create_item({'title': 'Backup Verify Task'})
                app_a.inbox.upload({
                    'request_id': 'bk-1', 'source': 'manual', 'title': 'Doc',
                    'file': {
                        'name': 'doc.txt', 'content_type': 'text/plain',
                        'data_base64': base64.b64encode(b'encrypted tenant payload').decode(),
                    },
                })
                app_a.save_model_settings({
                    'base_url': 'https://api.deepseek.com/v1',
                    'model': 'deepseek-chat',
                    'api_key': 'fixture-key-alice-backup-key-1234567890',
                })
                old_mcp = app_a.mcp_token
            finally:
                app_a.close()

            bdir = base / 'bk-alice' / 'archives'
            mdir = base / 'bk-alice' / 'meta'
            mdir.mkdir(parents=True, mode=0o700)
            kfile = mdir / 'backup.key'
            cloud_backup.generate_key_file(kfile, forbidden_roots=(troot,))

            # Must refuse sharing owner default backup_dir or missing explicit key_file
            with self.assertRaises(cloud_backup.BackupError):
                cloud_backup.run_backup(runtime_dir=rt_a, tenant_id='alice', meta_dir=mdir, key_file=kfile, update_lock_path=None)
            with self.assertRaises(cloud_backup.BackupError):
                cloud_backup.run_backup(runtime_dir=rt_a, tenant_id='alice', backup_dir=bdir, meta_dir=mdir, update_lock_path=None)

            # Owner backup pointed at Alice's tenant runtime MUST FAIL CLOSED
            owner_bdir = base / 'bk-owner' / 'archives'
            owner_mdir = base / 'bk-owner' / 'meta'
            owner_mdir.mkdir(parents=True, mode=0o700)
            owner_kfile = owner_mdir / 'backup.key'
            cloud_backup.generate_key_file(owner_kfile, forbidden_roots=(troot,))
            with self.assertRaises(cloud_backup.BackupError):
                cloud_backup.run_backup(
                    runtime_dir=rt_a, backup_dir=owner_bdir, meta_dir=owner_mdir,
                    key_file=owner_kfile, update_lock_path=None,
                )

            # Valid tenant Alice backup
            bk_res = cloud_backup.run_backup(
                runtime_dir=rt_a,
                tenant_id='alice',
                backup_dir=bdir,
                meta_dir=mdir,
                key_file=kfile,
                update_lock_path=None,
            )
            archive_path = Path(bk_res['archive_path'])
            ring = cloud_backup.load_key_ring(kfile)

            # Cross-tenant (Alice -> Bob) and Tenant -> Owner restores MUST FAIL CLOSED
            with self.assertRaises(cloud_backup.BackupError):
                cloud_backup.restore_archive(
                    archive_path, base / 'restore-bob', ring,
                    active_state_dir=rt_a, expected_tenant_id='bob', revoked_token_hashes=[],
                )
            with self.assertRaises(cloud_backup.BackupError):
                cloud_backup.restore_archive(
                    archive_path, base / 'restore-owner', ring,
                    active_state_dir=rt_a, expected_tenant_id=None,
                )

            # Old archive cannot revive a revoked MCP token!
            revoked_hash = hashlib.sha256(old_mcp.encode('utf-8')).hexdigest()
            with self.assertRaises(cloud_backup.BackupError):
                cloud_backup.restore_archive(
                    archive_path, base / 'restore-revoked', ring,
                    active_state_dir=rt_a, expected_tenant_id='alice',
                    revoked_token_hashes=[revoked_hash],
                )

            # Valid Alice restore round-trips DB, attachment, model.json & policy cleanly!
            restored = cloud_backup.restore_archive(
                archive_path, base / 'restore-alice-ok', ring,
                active_state_dir=rt_a, expected_tenant_id='alice',
                revoked_token_hashes=tenants.load_registry(troot)['tenants']['alice']['revoked_token_hashes'],
            )
            self.assertEqual(restored['tenant_id'], 'alice')
            self.assertEqual(restored['mandatory_inbox_files'], 1)
            restored_app = Application(
                base / 'restore-alice-ok' / 'runtime',
                config_dir=base / 'restore-alice-ok' / 'config',
                demo=True, tenant_id='alice', tenant_mode=True,
            )
            try:
                titles = [i['title'] for i in restored_app.store.list_items()]
                self.assertIn('Backup Verify Task', titles)
                self.assertEqual(restored_app.agent.base, 'https://api.deepseek.com/v1')
            finally:
                restored_app.close()


class _ApplyDocker(_ComposeNetworks):
    """Stateful Docker CLI double for validating operations across separate apply calls."""

    def __init__(self, test, root, data_dir):
        self.test = test
        self.root = root
        self.data_dir = data_dir
        self.gateway_name = 'personal-agent-https-https-gateway-1'
        self.gateway = None
        self.containers = {}
        self.networks = {}
        self.routes = set()
        self.events = []
        self.fail_event = None
        self.edit_model = None
        self.edit_tenants_model = None
        self.edit_inspection = None
        self.image_id = 'sha256:' + 'a' * 64
        self._cid_seq = 0
        self._nid_seq = 0
        self.network_recreate_attempts = []
        self.image_supports_wechat = True
        self.bridge_auth_ok = True
        self.run_handler = None
        self.iptables_handler = _make_fake_linux_iptables()

    def _next_cid(self, name):
        self._cid_seq += 1
        return hashlib.sha256(f'{name}:{self._cid_seq}'.encode('utf-8')).hexdigest()

    def _resolve_container_name(self, ref):
        if ref in self.containers:
            return ref
        for cname, rec in self.containers.items():
            if rec.get('Id') == ref:
                return cname
        return None

    def event(self, name):
        self.events.append(name)
        if self.fail_event == name:
            self.fail_event = None
            raise tenants.TenantError('injected Docker failure at ' + name)

    def model(self):
        path = self.root / 'generated' / 'compose.https.tenants.yaml'
        config = json.loads(path.read_text())
        config['name'] = tenants.DEFAULT_HTTPS_PROJECT
        service = config['services']['https-gateway']
        self.test.assertIn('$$tenant', service['volumes'][0]['source'])
        service['volumes'][0]['source'] = service['volumes'][0]['source'].replace('$$', '$')
        # Compose resolves relative sources, expands env_file, and normalizes ports and networks.
        service['image'] = 'caddy:2.9-alpine'
        service['environment'] = {'PA_PUBLIC_DOMAIN': 'agent.example.org'}
        service['ports'] = [{'target': port, 'published': str(port), 'protocol': 'tcp'} for port in (80, 443)]
        service['networks'] = dict.fromkeys(service['networks'])
        for sub in ('data', 'config'):
            service['volumes'].append({'type': 'bind', 'source': str(self.data_dir / ('caddy-' + sub)),
                                       'target': '/' + sub})
        service['volumes'].append({'type': 'bind', 'source': str(tenants.REPO_ROOT / 'ops/Caddyfile'),
                                   'target': '/etc/caddy/Caddyfile', 'read_only': True})
        if self.edit_model:
            self.edit_model(config, service)
        return config

    def tenants_model(self, compose_path):
        config = json.loads(Path(compose_path).read_text())
        for service in config.get('services', {}).values():
            for vol in service.get('volumes', ()):
                if isinstance(vol, dict) and 'source' in vol:
                    vol['source'] = vol['source'].replace('$$', '$')
        if self.edit_tenants_model:
            self.edit_tenants_model(config)
        return config

    def switch(self, filename):
        text = (self.root / 'generated' / filename).read_text()
        self.test.assertIn('@unknown_tenant', text)
        self.routes = set(re.findall(r'reverse_proxy tenant-([a-z0-9-]+):8765', text))
        for tid in self.routes:
            self.test.assertIn('pa-tenant-' + tid, self.containers)
            self.test.assertIn('pa-tenant-net-' + tid, self.gateway['NetworkSettings']['Networks'])

    def __call__(self, cmd, **kwargs):
        from subprocess import CompletedProcess
        if os.path.basename(cmd[0]) == 'iptables':
            if self.iptables_handler:
                return self.iptables_handler(cmd, **kwargs)
            return CompletedProcess(cmd, 1, '', 'iptables unavailable in test double')
        args = cmd[1:]
        response = ''
        if args[:2] in (['container', 'inspect'], ['network', 'inspect']):
            kind, _, name = args
            if kind == 'container':
                cname = self._resolve_container_name(name)
                record = self.gateway if name == self.gateway_name else (self.containers.get(cname) if cname else None)
            else:
                record = self.networks.get(name)
            if record is None:
                return CompletedProcess(cmd, 1, '', 'No such ' + kind + ': ' + name)
            record = json.loads(json.dumps(record))
            if self.edit_inspection:
                self.edit_inspection(kind, name, record)
            response = json.dumps([record])
        elif args[:2] == ['image', 'inspect']:
            response = self.image_id
        elif args[:2] == ['inspect', '--format']:
            response = 'true' if args[-1] in self.containers else 'false'
        elif args[0] == 'run':
            if 'bridge.wechat_bridge' in args and self.run_handler:
                return self.run_handler(cmd, **kwargs)
            if 'billing_health.sh' in ' '.join(args):
                self.event('probe billing image')
            else:
                self.event('validate caddy')
        elif 'config' in args and args[-2:] == ['--format', 'json']:
            proj = args[args.index('-p') + 1] if '-p' in args else ''
            if proj == tenants.DEFAULT_TENANTS_PROJECT:
                self.event('config tenants')
                response = json.dumps(self.tenants_model(args[args.index('-f') + 1]))
            else:
                self.event('config')
                response = json.dumps(self.model())
        elif args[0] == 'compose' and 'up' in args:
            if 'https-gateway' in args:
                self.test.assertEqual(args[args.index('-p') + 1], tenants.DEFAULT_HTTPS_PROJECT)
                self.event('handover')
                model = self.model()
                service = model['services']['https-gateway']
                self.gateway = {
                    'Id': self._next_cid(self.gateway_name),
                    'State': {'Running': True},
                    'HostConfig': {'PortBindings': {
                        f"{p['target']}/tcp": [{'HostIp': p.get('host_ip', ''), 'HostPort': str(p['published'])}]
                        for p in service['ports']
                    }},
                    'Config': {'Cmd': service['command'], 'Image': service['image'],
                               'Labels': {'com.docker.compose.project': model['name'],
                                          'com.docker.compose.service': 'https-gateway'},
                               'Env': ['PA_PUBLIC_DOMAIN=' + service['environment']['PA_PUBLIC_DOMAIN']]},
                    'NetworkSettings': {'Networks': {n['name']: {} for n in model['networks'].values()}},
                    'Mounts': [{'Type': v['type'], 'Source': v['source'], 'Destination': v['target'],
                                'RW': not v.get('read_only', False)} for v in service['volumes']],
                }
                self._sync_gateway_endpoints()
                self.switch('Caddyfile')
            else:
                self.test.assertEqual(args[args.index('-p') + 1], tenants.DEFAULT_TENANTS_PROJECT)
                doc = json.loads(Path(args[args.index('-f') + 1]).read_text())
                up_idx = args.index('up')
                requested = [a for a in args[up_idx + 1:] if not a.startswith('-')]
                target_svcs = requested if requested else list(doc['services'].keys())
                is_wechat_phase = bool(target_svcs) and all(s.startswith('wechat-tenant-') for s in target_svcs)
                self.event('up wechat' if is_wechat_phase else 'up tenants')
                failure = self._ensure_compose_networks(doc, cmd, check=kwargs.get('check', True))
                if failure:
                    return failure
                for svc_name in target_svcs:
                    service = doc['services'][svc_name]
                    name = service['container_name']
                    role = service['labels'].get('pa.tenant_role', 'backend')
                    prev = self.containers.get(name)
                    if (prev and prev['Config']['Image'] == service['image']
                            and prev['Config']['Labels'].get('pa.access_revision') == service['labels'].get('pa.access_revision')
                            and prev['Config']['Labels'].get('pa.model_revision') == service['labels'].get('pa.model_revision')
                            and prev['Config']['Labels'].get('pa.billing_config_digest') == service['labels'].get('pa.billing_config_digest')
                            and prev['Config']['Labels'].get('pa.pay_portal_config_digest') == service['labels'].get('pa.pay_portal_config_digest')):
                        cid = prev['Id']
                    else:
                        cid = self._next_cid(name)
                    mounts = [{
                        'Type': 'bind',
                        'RW': not v.get('read_only', False),
                        'Destination': v['target'],
                        'Source': v['source'].replace('$$', '$'),
                    } for v in service['volumes']]
                    if role in ('billing', 'pay-portal'):
                        # Remove old memberships for this container before re-attaching desired networks
                        for net in self.networks.values():
                            net['Containers'].pop(name, None)
                        net_settings = {}
                        for nkey, nspec in (service.get('networks') or {}).items():
                            nname = doc['networks'][nkey]['name']
                            ep = {'Name': name}
                            if isinstance(nspec, dict) and nspec.get('ipv4_address'):
                                ep['IPv4Address'] = nspec['ipv4_address']
                            self.networks[nname]['Containers'][name] = ep
                            net_settings[nname] = {
                                'IPAddress': (nspec or {}).get('ipv4_address', ''),
                                'Aliases': list((nspec or {}).get('aliases') or ()),
                            }
                        self.containers[name] = {
                            'Id': cid,
                            'Config': {'Labels': {**service['labels'], 'com.docker.compose.project': doc['name']},
                                       'User': service['user'], 'Image': service['image'], 'Cmd': service.get('command', [])},
                            'State': {'Running': True},
                            'HostConfig': {'ReadonlyRootfs': service['read_only'], 'Privileged': False,
                                           'CapDrop': service['cap_drop'], 'SecurityOpt': service['security_opt']},
                            'Mounts': mounts,
                            'NetworkSettings': {'Networks': net_settings},
                        }
                    elif role == 'wechat':
                        tid = service['labels']['pa.tenant_id']
                        bname = tenants.tenant_container_name(tid)
                        self.test.assertIn(bname, self.containers)
                        bcid = self.containers[bname]['Id']
                        self.containers[name] = {
                            'Id': cid,
                            'Config': {'Labels': {**service['labels'], 'com.docker.compose.project': doc['name']},
                                       'User': service['user'], 'Image': service['image']},
                            'State': {'Running': True},
                            'HostConfig': {'ReadonlyRootfs': service['read_only'], 'Privileged': False,
                                           'CapDrop': service['cap_drop'], 'SecurityOpt': service['security_opt'],
                                           'NetworkMode': f'container:{bcid}'},
                            'Mounts': mounts,
                            'NetworkSettings': {'Networks': {}},
                        }
                    else:
                        tid = service['labels']['pa.tenant_id']
                        if '$tenant' in str(self.root):
                            self.test.assertIn('$$tenant', service['volumes'][0]['source'])
                        network = tenants.tenant_network_name(tid)
                        self.networks[network]['Containers'][name] = {'Name': name}
                        self.containers[name] = {
                            'Id': cid,
                            'Config': {'Labels': {**service['labels'], 'com.docker.compose.project': doc['name']},
                                       'User': service['user'], 'Image': service['image']},
                            'State': {'Running': True},
                            'HostConfig': {'ReadonlyRootfs': service['read_only'], 'Privileged': False,
                                           'CapDrop': service['cap_drop'], 'SecurityOpt': service['security_opt']},
                            'Mounts': mounts,
                            'NetworkSettings': {'Networks': {network: {'Aliases': [svc_name], 'NetworkID': self.networks[network]['Id']}}},
                        }
        elif args[0] == 'exec' and self._resolve_container_name(args[1]) is not None:
            cname = self._resolve_container_name(args[1])
            script = args[-1] if args else ''
            if 'resolve_tenant_wechat_env' in script:
                self.event('probe ' + cname)
                if not self.image_supports_wechat:
                    return CompletedProcess(cmd, 1, '', 'unsupported')
            elif '/api/outbox' in script:
                self.event('bridge-auth ' + cname)
                if not self.bridge_auth_ok:
                    return CompletedProcess(cmd, 1, '', 'bridge auth failed')
            else:
                self.event('health ' + cname)
                if 'tenant_wechat' in script and not self.image_supports_wechat:
                    return CompletedProcess(cmd, 1, '', 'tenant_wechat false')
        elif args[:2] == ['network', 'connect']:
            self.event('connect ' + args[2])
            self.test.assertIn(args[2], self.networks)
            self.gateway['NetworkSettings']['Networks'][args[2]] = {}
            self.networks[args[2]]['Containers'][self.gateway_name] = {'Name': self.gateway_name}
        elif args[:2] == ['exec', self.gateway_name]:
            self.event('reload')
            self.switch(Path(args[args.index('--config') + 1]).name)
        elif args[:2] == ['network', 'disconnect']:
            self.event('disconnect ' + args[2])
            del self.gateway['NetworkSettings']['Networks'][args[2]]
            self.networks[args[2]]['Containers'].pop(self.gateway_name, None)
        elif args[:2] == ['rm', '-f']:
            cname = self._resolve_container_name(args[2]) or args[2]
            self.event('rm ' + cname)
            self.containers.pop(cname, None)
            for net in self.networks.values():
                net['Containers'].pop(cname, None)
        elif args[:2] == ['network', 'rm']:
            nname = self._resolve_network_name(args[2]) or args[2]
            self.event('rm ' + nname)
            self.test.assertNotIn(nname, self.gateway['NetworkSettings']['Networks'])
            self.test.assertFalse(self.networks[nname]['Containers'])
            del self.networks[nname]
        else:
            self.test.fail(f'Unexpected Docker command {args}')
        return CompletedProcess(cmd, 0, response, '')


class TestTenantApply(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        base = Path(directory.name)
        self.root = base / 'operator $tenant'
        _, self.env = https_setup.configure('agent.example.org', base / 'https')
        self.docker = _ApplyDocker(self, self.root, self.env.parent)
        patcher = mock.patch.object(tenants, '_run_cmd', side_effect=self.docker)
        patcher.start()
        self.addCleanup(patcher.stop)
        plat = mock.patch.object(tenants.sys, 'platform', 'linux')
        plat.start()
        self.addCleanup(plat.stop)

    def apply(self, *ids):
        result = tenants.apply_tenants(self.root, https_env_file=self.env, skip_admission_check=True)
        self.assertEqual(result['active_tenants'], sorted(ids))
        self.assertEqual(self.docker.routes, set(ids))
        networks = {tenants.tenant_network_name(tid) for tid in ids}
        self.assertEqual(set(self.docker.networks), networks)
        self.assertEqual(set(self.docker.gateway['NetworkSettings']['Networks']), networks | {tenants.DEFAULT_OWNER_NETWORK})
        self.assertEqual(set(self.docker.containers), {tenants.tenant_container_name(tid) for tid in ids})
        self.assertIsNone(tenants.load_applied(self.root)['in_progress_generation'])
        return result

    def test_apply_churn_preview_and_idempotence(self):
        _bootstrap_tenant(self.root, 'alice')
        self.assertEqual(self.apply('alice')['handover_mode'], 'initial_handover')
        self.assertLess(self.docker.events.index('handover'), self.docker.events.index('reload'))
        _bootstrap_tenant(self.root, 'bob')
        self.docker.events.clear()
        self.assertEqual(self.apply('alice', 'bob')['handover_mode'], 'live_reload')
        events = self.docker.events
        self.assertLess(events.index('health pa-tenant-bob'), events.index('connect pa-tenant-net-bob'))
        self.assertLess(events.index('connect pa-tenant-net-bob'), events.index('reload'))
        self.docker.events.clear()
        self.assertEqual(self.apply('alice', 'bob')['generation'], 2)
        self.assertFalse(any(ev.startswith(('handover', 'connect ', 'disconnect ', 'rm ')) for ev in self.docker.events))

        tenants.delete_tenant(self.root, 'alice')
        _bootstrap_tenant(self.root, 'carol')
        live = self.root / 'generated' / 'Caddyfile'
        previous = live.read_bytes()
        preview = tenants.render_all(self.root)
        self.assertNotEqual(Path(preview['caddyfile']).read_bytes(), previous)
        self.assertEqual(live.read_bytes(), previous)
        self.docker.events.clear()
        self.apply('bob', 'carol')
        events = self.docker.events
        self.assertLess(events.index('connect pa-tenant-net-carol'), events.index('reload'))
        self.assertLess(events.index('reload'), events.index('disconnect pa-tenant-net-alice'))
        self.assertLess(events.index('disconnect pa-tenant-net-alice'), events.index('rm pa-tenant-alice'))
        self.assertLess(events.index('rm pa-tenant-alice'), events.index('rm pa-tenant-net-alice'))

        tenants.set_tenant_status(self.root, 'bob', 'suspended')
        self.apply('carol')
        tenants.set_tenant_status(self.root, 'bob', 'active')
        self.apply('bob', 'carol')
        tenants.delete_tenant(self.root, 'carol')
        self.apply('bob')
        tenants.set_tenant_status(self.root, 'bob', 'suspended')
        empty = self.apply()
        self.docker.events.clear()
        self.assertEqual(self.apply()['generation'], empty['generation'])
        self.assertFalse(any(ev.startswith(('handover', 'connect ', 'disconnect ', 'rm ', 'up tenants'))
                             for ev in self.docker.events))

    def test_apply_retry_before_and_after_ingress_switch(self):
        _bootstrap_tenant(self.root, 'alice')
        self.apply('alice')
        _bootstrap_tenant(self.root, 'bob')
        self.docker.fail_event = 'reload'
        with self.assertRaises(tenants.TenantError):
            self.apply('alice', 'bob')
        pending = tenants.load_applied(self.root)
        self.assertEqual(pending['in_progress_generation'], 2)
        self.assertIn('pa-tenant-net-bob', pending['managed_networks'])
        self.assertEqual(self.docker.routes, {'alice'})
        live = self.root / 'generated' / 'Caddyfile'
        self.assertNotIn('reverse_proxy tenant-bob:', live.read_text())

        # Change the desired state while recovering and prune the never-committed tenant.
        tenants.delete_tenant(self.root, 'bob')
        with self.assertRaises(tenants.TenantError):
            tenants.purge_tenant_data(self.root, 'bob', confirm_tenant_id='bob')
        self.assertEqual(self.apply('alice')['generation'], 2)
        tenants.delete_tenant(self.root, 'alice')
        self.docker.fail_event = 'rm pa-tenant-net-alice'
        with self.assertRaises(tenants.TenantError):
            self.apply()
        self.assertEqual(self.docker.routes, set())
        self.assertNotIn('reverse_proxy tenant-alice:', live.read_text())
        pending = tenants.load_applied(self.root)
        self.assertEqual(pending['in_progress_generation'], 3)
        self.assertEqual(pending['active_tenants'], ['alice'])
        self.assertEqual(self.apply()['generation'], 3)

    def test_apply_repairs_a_gateway_with_an_incorrect_published_port(self):
        _bootstrap_tenant(self.root, 'alice')
        self.apply('alice')
        self.docker.gateway['HostConfig']['PortBindings']['443/tcp'][0]['HostPort'] = '8443'
        result = self.apply('alice')
        self.assertEqual(result['handover_mode'], 'initial_handover')
        self.assertEqual(self.docker.gateway['HostConfig']['PortBindings']['443/tcp'][0]['HostPort'], '443')

    def test_apply_checks_live_container_and_bridge_before_routing(self):
        _bootstrap_tenant(self.root, 'alice')
        name = 'pa-tenant-alice'
        net = 'pa-tenant-net-alice'
        mutations = [
            (name, lambda r: r['NetworkSettings']['Networks'].update(extra={})),
            (name, lambda r: r['Mounts'][0].update(Source=str(self.env.parent))),
            (name, lambda r: r['HostConfig'].update(Privileged=True)),
            (name, lambda r: r['HostConfig'].update(PortBindings={'8765/tcp': [{'HostPort': '8765'}]})),
            (net, lambda r: r['IPAM']['Config'][0].update(Subnet='172.31.1.0/24')),
            (net, lambda r: r['Containers'].update(other={'Name': 'unrelated'})),
        ]
        for resource, change in mutations:
            with self.subTest(resource=resource, change=change):
                self.docker.edit_inspection = lambda _, n, record: change(record) if n == resource else None
                with self.assertRaisesRegex(tenants.TenantError, '隔离配置'):
                    self.apply('alice')
                self.assertFalse(self.docker.routes)
                self.assertFalse((self.root / 'generated/Caddyfile').exists())
        self.docker.edit_inspection = None
        self.apply('alice')

    def test_first_apply_pins_offline_image_across_owner_tag_updates(self):
        _bootstrap_tenant(self.root, 'alice')
        self.apply('alice')
        pinned = self.docker.image_id
        self.docker.image_id = 'sha256:' + 'b' * 64
        self.assertEqual(self.apply('alice')['handover_mode'], 'live_reload')
        self.assertEqual(tenants.load_registry(self.root)['tenants']['alice']['image'], pinned)
        self.assertEqual(self.docker.containers['pa-tenant-alice']['Config']['Image'], pinned)

    def test_deferred_model_change_applies_without_publishing_provider_key(self):
        runtime = Path(_bootstrap_tenant(self.root, 'alice')['runtime_dir'])
        self.apply('alice')
        path = runtime / 'model.json'
        path.write_text(json.dumps({'api_key': 'fixture-without-provider'}))
        path.chmod(0o600)
        settings = dict(base_url='https://model.example.org/v1', model='test', restart_if_running=False)
        with self.assertRaisesRegex(tenants.TenantError, '重新提供'):
            tenants.set_tenant_model(self.root, 'alice', **settings)
        tenants.set_tenant_model(self.root, 'alice', **settings, api_key='fixture-new-provider-key')
        self.apply('alice')
        label = self.docker.containers['pa-tenant-alice']['Config']['Labels']['pa.model_revision']
        tenants.set_tenant_model(self.root, 'alice', **settings, api_key='fixture-next-provider-key')
        self.apply('alice')
        self.assertNotEqual(self.docker.containers['pa-tenant-alice']['Config']['Labels']['pa.model_revision'], label)
        for config in (self.root / 'registry.json', self.root / 'generated/compose.tenants.yaml'):
            self.assertNotIn('fixture-next-provider-key', config.read_text())

    def test_apply_refuses_an_unrelated_gateway_before_changing_services(self):
        _bootstrap_tenant(self.root, 'alice')
        self.apply('alice')
        self.docker.gateway['Config']['Labels']['com.docker.compose.project'] = 'open-personal-agent'
        self.docker.events.clear()
        with self.assertRaisesRegex(tenants.TenantError, 'Compose'):
            self.apply('alice')
        self.assertEqual(self.docker.events, ['validate caddy', 'config'])

    def test_activation_rechecks_owner_peer_and_revoked_credentials(self):
        alice = Path(_bootstrap_tenant(self.root, 'alice')['config_dir'])
        bob = Path(_bootstrap_tenant(self.root, 'bob')['config_dir'])
        owner = self.env.parent / 'runtime'
        owner.mkdir()
        (owner / 'admin.token').write_text('synthetic-owner-' * 3)
        current = bob / 'admin.token'
        saved = current.read_bytes()
        for path in (owner / 'admin.token', alice / 'mcp.token'):
            current.write_bytes(path.read_bytes())
            with self.assertRaisesRegex(tenants.TenantError, '冲突'):
                self.apply('alice', 'bob')
        current.write_bytes(saved)
        current.chmod(0o644)
        with self.assertRaisesRegex(tenants.TenantError, '0600'):
            self.apply('alice', 'bob')
        current.chmod(0o600)
        reg = tenants.load_registry(self.root)
        reg['tenants']['alice']['revoked_token_hashes'] = [tenants.sha256_text(saved.decode().strip())]
        tenants.save_registry(self.root, reg)
        with self.assertRaisesRegex(tenants.TenantError, '吊销'):
            self.apply('alice', 'bob')
        self.assertEqual(self.docker.events, [])

    def test_https_data_overlap_rejected_before_lock_creation(self):
        data_dir = self.env.parent
        data_dir.chmod(0o750)
        with self.assertRaisesRegex(tenants.TenantError, '重叠'):
            tenants.apply_tenants(data_dir, https_env_file=self.env)
        self.assertFalse((data_dir / '.tenants.lock').exists())
        self.assertEqual(stat.S_IMODE(data_dir.stat().st_mode), 0o750)

    def test_validate_resolved_https_model_before_mutation(self):
        _bootstrap_tenant(self.root, 'alice')
        mutations = {
            'wrong compose project': lambda m, g: m.update(name='different-project'),
            'unexpected host mount': lambda m, g: g['volumes'].append({'type': 'bind', 'target': '/extra',
                                                                       'source': str(self.env.parent)}),
            'duplicate generated mount': lambda m, g: g['volumes'].append(g['volumes'][0]),
            'writable generated mount': lambda m, g: g['volumes'][0].update(read_only=False),
            'wrong generated source': lambda m, g: g['volumes'][0].update(source='/unexpected'),
            'missing data': lambda m, g: g['volumes'].pop(1),
            'wrong config source': lambda m, g: g['volumes'][2].update(source='/unexpected'),
            'wrong domain': lambda m, g: g['environment'].update(PA_PUBLIC_DOMAIN='other.example.org'),
            'missing http port': lambda m, g: g['ports'].pop(0),
            'loopback listener': lambda m, g: g['ports'][1].update(host_ip='127.0.0.1'),
            'wrong https port': lambda m, g: g['ports'][1].update(published='8443'),
            'wrong owner network': lambda m, g: m['networks']['assistant'].update(name='wrong'),
            'wrong tenant network': lambda m, g: m['networks']['net_alice'].update(name='wrong'),
            'extra network': lambda m, g: g['networks'].update(net_other=None),
        }
        for label, mutation in mutations.items():
            with self.subTest(label=label):
                self.docker.events.clear()
                self.docker.edit_model = mutation
                with self.assertRaises(tenants.TenantError):
                    self.apply('alice')
                self.assertEqual(self.docker.events, ['validate caddy', 'config'])
                self.assertFalse((self.root / 'applied.json').exists())
                self.assertFalse((self.root / 'generated' / 'Caddyfile').exists())

    def test_apply_requires_current_tenant_access_after_restore(self):
        _bootstrap_tenant(self.root, 'alice')
        self.apply('alice')
        config_dir = tenants.tenant_config_dir(self.root, 'alice')
        compose_path = self.root / 'generated' / 'compose.tenants.yaml'

        def revision():
            service = json.loads(compose_path.read_text())['services']['tenant-alice']
            return service['labels']['pa.access_revision']

        original_revision = revision()
        token = config_dir / 'mcp.token'
        old_token = token.read_bytes()
        tenants.rotate_tenant_mcp_token(self.root, 'alice', restart_if_running=False)
        current_token = token.read_bytes()
        token.write_bytes(old_token)
        self.docker.events.clear()
        with self.assertRaisesRegex(tenants.TenantError, '吊销'):
            self.apply('alice')
        self.assertEqual(self.docker.events, [])
        token.write_bytes(current_token)
        self.apply('alice')
        rotated_revision = revision()
        self.assertNotEqual(original_revision, rotated_revision)

        policy = config_dir / 'mcp_policy.json'
        old_policy = policy.read_bytes()
        tenants.set_tenant_policy(self.root, 'alice', grants=['chat'], restart_if_running=False)
        current_policy = policy.read_bytes()
        policy.write_bytes(old_policy)
        self.docker.events.clear()
        with self.assertRaisesRegex(tenants.TenantError, '策略'):
            self.apply('alice')
        self.assertEqual(self.docker.events, [])
        policy.write_bytes(current_policy)
        self.apply('alice')
        self.assertNotEqual(revision(), rotated_revision)

    def test_retirement_under_low_disk_and_memory(self):
        _bootstrap_tenant(self.root, 'alice')
        with mock.patch.object(tenants.shutil, 'disk_usage', return_value=mock.Mock(free=1)), \
             mock.patch.object(tenants, '_available_host_ram_mib', return_value=1):
            with self.assertRaises(tenants.TenantError):
                tenants.apply_tenants(self.root, https_env_file=self.env)
            self.apply('alice')
            tenants.set_tenant_status(self.root, 'alice', 'suspended')
            result = tenants.apply_tenants(self.root, https_env_file=self.env)
        self.assertEqual(result['active_tenants'], [])
        self.assertEqual(result['admission']['new_tenant_count'], 0)
        self.assertEqual(self.docker.routes, set())

    def test_caddy_query_boundary_headers_and_firewall(self):
        for segment in ('.', '..'):
            self.assertRegex('/t/alice/' + segment + '?page=1', tenants.RAW_URI_BAD_REGEX)
        self.assertNotRegex('/t/alice/health?link=/../test', tenants.RAW_URI_BAD_REGEX)
        caddy = tenants.render_caddyfile([{'id': 'alice'}])
        self.assertIn('header_up -Cookie', caddy)
        self.assertNotIn('header_up -Origin', caddy)
        self.assertIn('header_down -Location', caddy)
        rules = tenants.render_firewall_rules()
        self.assertLess(rules.index('--physdev-is-bridged'), rules.index('-d "$blocked" -j DROP'))


class TestTenantCloudCommands(unittest.TestCase):
    def test_serve_disables_metrics_and_rejects_host_tokens_before_startup(self):
        from ops import cloud_entry
        from server import http_server

        with tempfile.TemporaryDirectory() as tmp:
            created = _bootstrap_tenant(Path(tmp) / 'registry', 'alice')
            runtime = Path(created['runtime_dir'])
            cfg_dir = Path(created['config_dir'])
            env = {'PA_TENANT_MODE': '1', 'PA_TENANT_ID': 'alice', 'PA_TENANT_CONFIG_DIR': str(cfg_dir)}
            with mock.patch.dict(os.environ, env, clear=True), mock.patch.object(os, 'umask'), \
                    mock.patch.object(cloud_entry, 'Server') as server, \
                    mock.patch.object(cloud_entry, 'MetricsServer') as metrics, mock.patch('builtins.print'):
                cloud_entry.main(['serve', '--state-dir', str(runtime), '--config-dir', str(cfg_dir), '--metrics-port', '18876'])
                server.return_value.__enter__.return_value.serve_forever.assert_called_once_with()
                metrics.assert_not_called()
                with mock.patch.object(cloud_entry, 'Application') as app:
                    for command in ('runner-token', 'metrics-token'):
                        with self.subTest(command=command), self.assertRaises(SystemExit):
                            cloud_entry.main([command, '--state-dir', str(runtime)])
                    app.assert_not_called()
                with mock.patch.object(http_server, 'Application') as direct_app:
                    with self.assertRaises(SystemExit):
                        http_server.main(['metrics-token', '--state-dir', str(runtime)])
                    direct_app.assert_not_called()
            self.assertFalse((runtime / 'metrics.token').exists())
            self.assertFalse((runtime / 'runner.token').exists())

    def test_token_commands_check_mount_and_bootstrap_requires_empty_directory(self):
        from ops import cloud_entry

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            owner = root / 'owner'
            Application(owner, demo=True).close()
            tenant = Path(_bootstrap_tenant(root / 'registry', 'alice')['runtime_dir'])
            incomplete = root / 'incomplete'
            incomplete.mkdir()
            (incomplete / 'mcp_policy.json').write_text('{}')
            incomplete.chmod(0o750)
            with mock.patch.dict(os.environ, {}, clear=True), mock.patch.object(os, 'umask'):
                for command in ('mcp-token', 'runner-token'):
                    with self.subTest(command=command), self.assertRaises(ValueError):
                        cloud_entry.main([command, '--state-dir', str(tenant)])
                with self.assertRaises(SystemExit):
                    cloud_entry.main(['init-tenant', '--tenant-id', 'alice', '--state-dir', str(incomplete)])
                self.assertEqual(stat.S_IMODE(incomplete.stat().st_mode), 0o750)
                self.assertEqual({p.name for p in incomplete.iterdir()}, {'mcp_policy.json'})
                with mock.patch.dict(os.environ, {'PA_TENANT_ID': 'alice', 'PA_TENANT_MODE': '1'}):
                    with self.assertRaises(ValueError):
                        cloud_entry.main(['mcp-token', '--state-dir', str(owner)])
                    with self.assertRaises(SystemExit):
                        cloud_entry.main(['init-tenant', '--tenant-id', 'bob', '--state-dir', str(root / 'mismatch')])
            self.assertFalse((tenant / 'runner.token').exists())
            self.assertFalse((owner / 'mcp.token').exists())
            self.assertFalse((root / 'mismatch').exists())

    def test_backup_and_restore_cli_identity_and_revocation(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            registry = base / 'registry'
            runtime = Path(_bootstrap_tenant(registry, 'alice')['runtime_dir'])
            archives = base / 'archives'
            meta = base / 'meta'
            keyfile = meta / 'backup.key'
            cloud_backup.generate_key_file(keyfile)
            backup_args = ['backup', '--runtime-dir', str(runtime), '--backup-dir', str(archives),
                           '--meta-dir', str(meta), '--key-file', str(keyfile), '--no-update-lock', '--json']
            with mock.patch.object(os, 'umask'), mock.patch('builtins.print') as output:
                with self.assertRaisesRegex(cloud_backup.BackupError, 'tenant_id'):
                    cloud_backup.main([*backup_args, '--tenant-id', 'bob'])
                self.assertFalse((archives / '.pa-backup-tenant').exists())
                self.assertFalse((meta / '.pa-backup-tenant').exists())
                cloud_backup.main([*backup_args, '--tenant-id', 'alice'])
                archive = json.loads(output.call_args.args[0])['archive_path']
                args = ['--archive', archive, '--key-file', str(keyfile), '--json']
                tenant_args = ['--tenant-id', 'alice', '--tenant-registry', str(registry / 'registry.json')]
                cloud_backup.main(['restore-drill', *args, *tenant_args])
                drill = json.loads(output.call_args.args[0])
                self.assertEqual(drill['tenant_id'], 'alice')
                self.assertTrue(drill['registry_revocations_checked'])
                with mock.patch.object(Path, 'home', return_value=base / 'empty-home'):
                    with self.assertRaisesRegex(cloud_backup.BackupError, 'tenant-registry'):
                        cloud_backup.main(['restore-drill', *args, '--tenant-id', 'alice'])
                    orphan = base / 'without-registry'
                    with self.assertRaisesRegex(cloud_backup.BackupError, 'tenant-registry'):
                        cloud_backup.main(['restore', *args, '--tenant-id', 'alice', '--destination', str(orphan)])
                    self.assertFalse(orphan.exists())
                for identity in ([], ['--tenant-id', 'bob', '--tenant-registry', str(registry / 'registry.json')]):
                    with self.subTest(identity=identity), self.assertRaises(cloud_backup.BackupError):
                        cloud_backup.main(['restore-drill', *args, *identity])
                restored = base / 'restored'
                cloud_backup.main(['restore', *args, *tenant_args, '--destination', str(restored)])
                self.assertEqual(json.loads(output.call_args.args[0])['tenant_id'], 'alice')
                self.assertTrue((restored / 'runtime' / 'state.sqlite3').is_file())

                tenants.rotate_tenant_mcp_token(registry, 'alice', restart_if_running=False)
                destination = base / 'revoked'
                for command in (['restore-drill'], ['restore', '--destination', str(destination)]):
                    with self.subTest(command=command), self.assertRaisesRegex(cloud_backup.BackupError, '吊销'):
                        cloud_backup.main([*command, *args, *tenant_args])
                self.assertFalse(destination.exists())
                status_before = (meta / 'backup_status.json').read_bytes()
                names_before = {p.name for p in archives.iterdir()}
                for identity in ([], ['--tenant-id', 'bob']):
                    with self.subTest(identity=identity), self.assertRaisesRegex(cloud_backup.BackupError, '绑定'):
                        cloud_backup.main([*backup_args, *identity])
                self.assertEqual(status_before, (meta / 'backup_status.json').read_bytes())
                self.assertEqual(names_before, {p.name for p in archives.iterdir()})

    def test_tenant_backup_requires_runtime_access_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            created = _bootstrap_tenant(base / 'tenants', 'alice')
            rt = Path(created['runtime_dir'])
            cfg = Path(created['config_dir'])
            keyfile = base / 'backup.key'
            cloud_backup.generate_key_file(keyfile)
            for name in ('mcp.token', 'mcp_policy.json'):
                path = cfg / name
                saved = path.read_bytes()
                path.unlink()
                with self.subTest(name=name), self.assertRaisesRegex(cloud_backup.BackupError, re.escape(name)):
                    cloud_backup.run_backup(runtime_dir=rt, tenant_id='alice', key_file=keyfile,
                                            backup_dir=base / 'archives', meta_dir=base / 'meta',
                                            update_lock_path=None)
                path.write_bytes(saved)
                path.chmod(0o600)
            with self.assertRaises(cloud_backup.BackupError):
                cloud_backup._validate_model_json({'base_url': 'https://127.0.0.1/v1', 'model': 'test',
                                                   'api_key': 'test'}, tenant_mode=True)

    def test_backup_rejects_owner_paths_before_capture(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            owner_meta = base / 'owner-meta'
            with mock.patch.object(cloud_backup, 'DEFAULT_META_DIR', owner_meta):
                for archive_dir, keyfile in [
                    (base / 'isolated', owner_meta / 'backup.key'),
                    (base / 'elsewhere' / '..' / 'owner-meta', base / 'separate' / 'backup.key'),
                ]:
                    with self.subTest(path=archive_dir), self.assertRaisesRegex(cloud_backup.BackupError, '禁目录|重叠'):
                        cloud_backup.run_backup(runtime_dir=base / 'unused', tenant_id='alice',
                                                backup_dir=archive_dir, meta_dir=base / 'meta', key_file=keyfile)

    def test_https_env_keeps_path_literal_and_single_line(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            with self.assertRaises(ValueError):
                https_setup.configure('agent.example.org', base / 'bad\npath')
            data = base / "operator's $config"
            _, env = https_setup.configure('agent.example.org', data)
            literal_path = str(data.resolve()).replace("'", "\\'")
            self.assertEqual(env.read_text().splitlines(), ['PA_PUBLIC_DOMAIN=agent.example.org',
                                                           f"PA_DATA_DIR='{literal_path}'"])
            self.assertEqual(tenants.parse_env_file(env)['PA_DATA_DIR'], str(data.resolve()))
            self.assertEqual(stat.S_IMODE(env.stat().st_mode), 0o600)


class TestManualReviewDispatch(unittest.TestCase):
    def test_claim_failures_domains_and_bounded_unlinked_retries(self):
        from server import billing_gateway as bg, payment_store

        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve() / 'tenants'
            tenants.billing_init(root, base_url='https://model.example.org/v1', model='fixture',
                                 api_key='fixture-key', offline=True)
            tenants.pay_init(root, mode='manual_qr', public_domain='agent.example.org',
                             manual_qr_payload='synthetic-qr', max_active_tenants=8, offline=True)
            bdir = tenants.billing_state_dir(root)
            store = payment_store.PaymentStore(bg.BillingStore(bdir))
            sender = mock.Mock(return_value={'ok': False, 'error': 'wechat_unlinked'})

            def order():
                row, secret = store.create_order(order_type='new_tenant', plan_id='starter-30d')
                store.request_manual_review(row['order_id'], order_secret=secret)
                return row['order_id']

            def dispatch():
                return tenants.dispatch_pending_review_notifications(
                    root, worker_id='fixture-ops', offline=True, offline_sender=sender,
                )

            def state(oid):
                with closing(store.billing._connect()) as conn:
                    return dict(conn.execute('SELECT * FROM payment_review_requests WHERE order_id=?', (oid,)).fetchone())

            # A bad token hash fails one row permanently. It must count against the batch
            # while allowing the dispatcher to reach the next valid row.
            first = order()
            second = order()
            with mock.patch.object(tenants, '_send_owner_review_notification') as owner_send:
                skipped = tenants.dispatch_pending_review_notifications(root, offline=True)
                self.assertEqual(skipped['skipped'], 'offline_sender_unavailable')
                self.assertEqual(state(first)['notify_attempts'], 0)
                owner_send.assert_not_called()
            with closing(store.billing._connect()) as conn, conn:
                conn.execute("UPDATE payment_review_requests SET review_token_hash=?, requested_at='' WHERE order_id=?",
                             ('0' * 64, first))
            log = io.StringIO()
            with redirect_stderr(log):
                summary = dispatch()
            self.assertIn('seal_key_mismatch', log.getvalue())
            self.assertEqual((summary['dispatched'], summary['failed']), (0, 2))
            self.assertEqual((state(first)['notify_status'], state(first)['notify_last_error']),
                             ('failed', 'seal_key_mismatch'))
            self.assertEqual(sender.call_count, 1)
            self.assertEqual(state(second)['notify_status'], 'pending')
            for attempt in range(2, payment_store.MAX_REVIEW_NOTIFY_ATTEMPTS + 1):
                with closing(store.billing._connect()) as conn, conn:
                    conn.execute("UPDATE payment_review_requests SET notify_next_attempt_at='' WHERE order_id=?", (second,))
                self.assertEqual(dispatch()['failed'], 1)
                row = state(second)
                self.assertEqual(row['notify_attempts'], attempt)
                self.assertEqual(row['notify_last_error'], 'wechat_unlinked')
                if attempt < payment_store.MAX_REVIEW_NOTIFY_ATTEMPTS:
                    self.assertEqual(row['notify_status'], 'pending')
                    self.assertTrue(row['notify_next_attempt_at'])
            self.assertEqual(state(second)['notify_status'], 'failed')
            self.assertEqual(dispatch()['failed'], 0)
            self.assertEqual(sender.call_count, payment_store.MAX_REVIEW_NOTIFY_ATTEMPTS)

            # Independently drift the registry before applying and the applied Caddy domain.
            for wrong_source in ('registry', 'applied'):
                with self.subTest(wrong_source=wrong_source):
                    oid = order()
                    registry = tenants.load_registry(root)
                    registry['billing']['pay_public_domain'] = (
                        'other.example.org' if wrong_source == 'registry' else 'agent.example.org'
                    )
                    tenants.save_registry(root, registry)
                    if wrong_source == 'applied':
                        applied = tenants.load_applied(root)
                        tenants.save_applied(root, {**applied, 'domain': 'other.example.org'})
                    sender.reset_mock()
                    self.assertEqual(dispatch()['failed'], 1)
                    self.assertEqual((state(oid)['notify_status'], state(oid)['notify_last_error']),
                                     ('failed', 'domain_mismatch'))
                    sender.assert_not_called()

    def test_container_helper_constrains_transport_and_output(self):
        review_token = 'rv' + '9' * 48
        admin_token = 'fixture-admin-' + 'a' * 32
        nid = 'sn-' + 'a' * 32
        msg = tenants._format_manual_review_wechat_text(
            {'order_id': 'fixture', 'review_token': review_token, 'plan_name': 'See https://shop.example.org'},
            canonical_domain='agent.example.org',
        )
        self.assertEqual(re.findall(r'https?://\S+', msg), ['https://agent.example.org/pay/review/' + review_token])
        success = {'ok': True, 'notification_id': nid, 'status': 'queued', 'replayed': False}
        cases = (
            (200, success, None), (200, {**success, 'status': 'sent'}, None),
            (200, {**success, 'status': 'uncertain'}, 'owner_notification_uncertain'),
            (200, {**success, 'status': review_token}, 'loopback_io_error'),
            (200, {**success, 'notification_id': review_token}, 'loopback_io_error'),
            (409, {'error': {'code': 'wechat_unlinked'}}, 'wechat_unlinked'),
            (409, {'error': {'code': 'dedupe_conflict'}}, 'dedupe_conflict'),
            (409, {'error': {'code': admin_token + review_token}}, 'http_409'),
            (307, {'location': 'https://other.example.org/' + review_token}, 'http_307'),
            (200, b' ' * 8192 + json.dumps(success).encode(), 'loopback_io_error'),
        )
        for status, body, error in cases:
            with self.subTest(status=status, error=error):
                def fake_exec(args, *, check, input_text, timeout):
                    self.assertFalse(check)
                    self.assertNotIn(review_token, repr(args))
                    self.assertNotIn(admin_token, repr(args))
                    self.assertEqual(args[-4:-1], ['python', '-I', '-c'])
                    self.assertEqual(json.loads(input_text)['text'], msg)
                    conn = mock.MagicMock()
                    resp = conn.getresponse.return_value
                    resp.status = status
                    raw = body if isinstance(body, bytes) else json.dumps(body).encode()
                    resp.read.side_effect = lambda size: raw[:size]
                    token_file = mock.mock_open(read_data=admin_token.encode())
                    out, err = io.StringIO(), io.StringIO()
                    stdin = mock.Mock(buffer=io.BytesIO(input_text.encode()))
                    with mock.patch('builtins.open', token_file), mock.patch.object(sys, 'stdin', stdin), \
                         mock.patch.object(http.client, 'HTTPConnection', return_value=conn) as connect, \
                         redirect_stdout(out), redirect_stderr(err), self.assertRaises(SystemExit) as stopped:
                        exec(compile(args[-1], '<owner-notify>', 'exec'), {})
                    connect.assert_called_once_with('127.0.0.1', 8765, timeout=8)
                    conn.request.assert_called_once_with('POST', '/api/admin/system-notifications',
                        body=input_text.encode(), headers={'Authorization': 'Bearer ' + admin_token,
                                                         'Content-Type': 'application/json'})
                    conn.close.assert_called_once_with()
                    token_file.assert_called_once_with('/data/runtime/admin.token', 'rb')
                    token_file().read.assert_called_once_with(4097)
                    resp.read.assert_called_once_with(8193)
                    self.assertEqual(err.getvalue(), '')
                    self.assertNotIn(admin_token, out.getvalue())
                    self.assertNotIn(review_token, out.getvalue())
                    return subprocess.CompletedProcess(args, stopped.exception.code, out.getvalue(), err.getvalue())

                with mock.patch.object(tenants, '_resolve_verified_owner_backend_cid', return_value='f' * 64), \
                     mock.patch.object(tenants, '_run_cmd', side_effect=fake_exec):
                    if error:
                        with self.assertRaises(tenants.TenantError) as caught:
                            tenants._send_owner_review_notification(Path('/fixture-owner'), order_id='fixture', text=msg)
                        self.assertEqual(str(caught.exception), error)
                    else:
                        sent = tenants._send_owner_review_notification(Path('/fixture-owner'), order_id='fixture', text=msg)
                        self.assertEqual((sent['notification_id'], sent['status']), (nid, body['status']))

    def test_billing_child_diagnostics_redact_review_tokens(self):
        token = 'rv' + 'f' * 48
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / 'server').mkdir()
            (root / 'server' / 'billing_gateway.py').write_text(
                "import sys\nsys.stderr.write('fixture_error_" + token + "_suffix')\nsys.exit(9)\n",
                encoding='utf-8',
            )
            with mock.patch.object(tenants, 'REPO_ROOT', root), self.assertRaises(tenants.TenantError) as caught:
                tenants._run_billing_cli(root, ['pay-claim-review-notify'], offline=True,
                                         uid=os.geteuid(), gid=os.getegid(), image='fixture-image')
            self.assertIn('exit=9', str(caught.exception))
            self.assertIn('fixture_error_[REDACTED_REVIEW_TOKEN]_suffix', str(caught.exception))
            self.assertNotIn(token, str(caught.exception))
            timeout = subprocess.TimeoutExpired(['fixture', token], 1, output=token, stderr=token)
            for offline in (True, False):
                with self.subTest(offline=offline):
                    target = 'subprocess.run' if offline else 'ops.tenants._run_cmd'
                    args = dict(uid=os.geteuid(), gid=os.getegid(), image='fixture-image', offline=offline)
                    def timed_out_dispatch(*_args, **_kwargs):
                        return tenants._run_billing_cli(root, ['pay-claim-review-notify'], **args)
                    log = io.StringIO()
                    with mock.patch(target, side_effect=timeout), \
                         mock.patch.object(tenants, 'provision_one_pending_order', return_value={'provisioned': False}), \
                         mock.patch.object(tenants, 'dispatch_pending_review_notifications', side_effect=timed_out_dispatch), \
                         mock.patch.object(tenants.time, 'sleep'), redirect_stderr(log):
                        loop = tenants.provision_loop(root, max_iterations=2)
                    self.assertEqual(loop['iterations'], 2)
                    self.assertEqual(log.getvalue().count('计费命令执行超时'), 2)
                    self.assertNotIn(token, log.getvalue())


class TestTenantProvisioningRegressions(unittest.TestCase):
    def test_runtime_identity_sudo_fallback_and_explicit_precedence(self):
        with mock.patch.object(os, 'geteuid', return_value=0), mock.patch.object(os, 'getegid', return_value=0):
            with mock.patch.dict(os.environ, {'SUDO_UID': '1201', 'SUDO_GID': '1202'}, clear=True):
                self.assertEqual(tenants._runtime_identity(None, None), (1201, 1202))
                self.assertEqual(tenants._runtime_identity(1301, None), (1301, 1202))
                self.assertEqual(tenants._runtime_identity(None, 1302), (1201, 1302))
                for value in (0, -1, 2**32 - 1, True):
                    with self.subTest(value=value), self.assertRaises(tenants.TenantError):
                        tenants._runtime_identity(value, None)
            for value in ('', '0', '-1', 'not-numeric', '4294967295'):
                with self.subTest(value=value), mock.patch.dict(os.environ, {'SUDO_UID': value, 'SUDO_GID': '1001'}, clear=True):
                    with self.assertRaises(tenants.TenantError):
                        tenants._runtime_identity(None, None)
            with mock.patch.dict(os.environ, {'SUDO_UID': '1001'}, clear=True), self.assertRaises(tenants.TenantError):
                tenants._runtime_identity(None, None)
        with mock.patch.object(os, 'geteuid', return_value=501), mock.patch.object(os, 'getegid', return_value=20), \
                mock.patch.dict(os.environ, {'SUDO_UID': '1201', 'SUDO_GID': '1202'}):
            self.assertEqual(tenants._runtime_identity(None, None), (501, 20))
            with self.assertRaises(tenants.TenantError):
                tenants._runtime_identity(502, 20)

    def test_sudo_create_uses_nonroot_docker_user_and_private_control_tree(self):
        operator = os.geteuid() or 1201
        group = os.getegid() or 1202
        container_uid = 12345 if operator != 12345 else 12346
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / 'control'
            def docker(cmd, **kwargs):
                self.assertEqual(cmd[cmd.index('--user') + 1], f'{container_uid}:{group}')
                v_flags = [cmd[i + 1] for i, a in enumerate(cmd) if a == '-v']
                runtime = next(v.removesuffix(':/data/runtime') for v in v_flags if v.endswith(':/data/runtime'))
                cfg_arg = next(v.removesuffix(':/run/personal-agent') for v in v_flags if v.endswith(':/run/personal-agent'))
                tenant_env = dict(cmd[i + 1].split('=', 1) for i, a in enumerate(cmd) if a == '-e')
                self.assertEqual(tenant_env['PA_TENANT_MODE'], '1')
                self.assertEqual(tenant_env['PA_TENANT_ID'], 'alice')
                return tenants.subprocess.run(
                    [tenants.sys.executable, '-I', str(tenants.REPO_ROOT / 'ops/cloud_entry.py'),
                     'init-tenant', '--tenant-id', 'alice', '--state-dir', runtime, '--config-dir', cfg_arg],
                    env=tenant_env, check=True, capture_output=True, text=True,
                )
            with mock.patch.object(os, 'geteuid', return_value=0), \
                    mock.patch.dict(os.environ, {'SUDO_UID': str(operator), 'SUDO_GID': str(group)}), \
                    mock.patch.object(os, 'chown') as chown, mock.patch.object(os, 'fchown'), \
                    mock.patch.object(tenants, '_run_cmd', side_effect=docker):
                result = tenants.create_tenant(root, 'alice', image='sha256:' + 'a' * 64, uid=container_uid, grants=['chat'])
            runtime = Path(result['runtime_dir'])
            cfg = Path(result['config_dir'])
            for directory in (root, root / 'tenants', runtime.parent, runtime, cfg):
                self.assertEqual(stat.S_IMODE(directory.stat().st_mode), 0o700)
            for file in (root / 'registry.json', root / '.tenants.lock', cfg / 'admin.token', cfg / 'mcp.token', cfg / 'wechat_bind.token'):
                self.assertEqual(stat.S_IMODE(file.stat().st_mode), 0o600)
            tenant_paths = [Path(c.args[0]) for c in chown.call_args_list if c.args[1:] == (container_uid, group)]
            self.assertIn('runtime', {p.name for p in tenant_paths})
            self.assertIn('config', {p.name for p in tenant_paths})
            self.assertTrue(all(('runtime' in p.parts or 'config' in p.parts) for p in tenant_paths))
            entry = tenants.load_registry(root)['tenants']['alice']
            self.assertEqual((entry['uid'], entry['gid']), (container_uid, group))

    def test_rotation_checks_owner_services_devices_peer_credentials_and_revocations(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / 'tenants-root'
            owner = Path(tmp) / 'owner'
            owner.mkdir()
            service_token = 'service-' + '1' * 36
            (owner / 'svc.token').write_text(service_token)
            (owner / 'harnesses.json').write_text(json.dumps({'targets': {'host': {'token_file': 'svc.token'}}}))
            alice_res = _bootstrap_tenant(root, 'alice', owner_state_dir=owner)
            bob_res = _bootstrap_tenant(root, 'bob', owner_state_dir=owner)
            alice_cfg = Path(alice_res['config_dir'])
            bob_rt = Path(bob_res['runtime_dir'])
            bob_cfg = Path(bob_res['config_dir'])
            peer = (bob_cfg / 'admin.token').read_text().strip()
            device, revoked, fresh = ('device-' + '2' * 36, 'revoked-' + '3' * 36, 'fresh-' + '4' * 36)
            with closing(sqlite3.connect(bob_rt / 'state.sqlite3')) as db:
                db.execute('INSERT INTO devices VALUES (?, ?)', (tenants.sha256_text(device), 'now'))
                db.commit()
            reg = tenants.load_registry(root)
            reg['tenants']['alice']['revoked_token_hashes'] = [tenants.sha256_text(revoked)]
            tenants.save_registry(root, reg)
            with mock.patch.object(tenants.secrets, 'token_urlsafe', side_effect=[service_token, device, peer, revoked, fresh]) as roll:
                tenants.rotate_tenant_mcp_token(root, 'alice', owner_state_dir=owner, restart_if_running=False)
            self.assertEqual(roll.call_count, 5)
            self.assertEqual((alice_cfg / 'mcp.token').read_text().strip(), fresh)
            (bob_cfg / 'admin.token').write_text('malformed')
            with self.assertRaises(tenants.TenantError):
                tenants.rotate_tenant_mcp_token(root, 'alice', owner_state_dir=owner, restart_if_running=False)
            self.assertEqual((alice_cfg / 'mcp.token').read_text().strip(), fresh)

    def test_registry_failure_preserves_previous_token_and_allows_create_retry(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / 'control'
            with mock.patch.object(tenants, 'save_registry', side_effect=OSError('disk full')), self.assertRaises(OSError):
                _bootstrap_tenant(root, 'alice')
            self.assertFalse((root / 'tenants/alice').exists())
            cfg = Path(_bootstrap_tenant(root, 'alice')['config_dir'])
            old = (cfg / 'mcp.token').read_bytes()
            with mock.patch.object(tenants, 'save_registry', side_effect=OSError('disk full')), self.assertRaises(OSError):
                tenants.rotate_tenant_mcp_token(root, 'alice', restart_if_running=False)
            self.assertEqual((cfg / 'mcp.token').read_bytes(), old)
            policy = cfg / 'mcp_policy.json'
            previous_policy = policy.read_bytes()
            with mock.patch.object(tenants, 'save_registry', side_effect=OSError('disk full')), self.assertRaises(OSError):
                tenants.set_tenant_policy(root, 'alice', grants=['chat'], restart_if_running=False)
            self.assertEqual(policy.read_bytes(), previous_policy)

    def test_reserve_deleting_legacy_subnet_and_protect_pending_purge(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / 'control'
            _bootstrap_tenant(root, 'alice')
            applied = tenants.load_applied(root)
            # Legacy journal interrupted after starting a container, before committing it active.
            applied.update(in_progress_generation=1, managed_containers=['pa-tenant-alice'],
                           managed_networks=['pa-tenant-net-alice'])
            tenants.save_applied(root, applied)
            tenants.delete_tenant(root, 'alice')
            with self.assertRaises(tenants.TenantError):
                tenants.purge_tenant_data(root, 'alice', confirm_tenant_id='alice')
            _bootstrap_tenant(root, 'bob')
            self.assertEqual(tenants.load_registry(root)['tenants']['bob']['subnet_index'], 2)

    def test_checkpointed_db_inspection_creates_no_sidecars(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / 'control'
            runtime = Path(_bootstrap_tenant(root, 'alice')['runtime_dir'])
            db_path = runtime / 'state.sqlite3'
            with closing(sqlite3.connect(db_path)) as db:
                db.execute('PRAGMA wal_checkpoint(TRUNCATE)').fetchall()
            before = sorted(p.name for p in runtime.iterdir())
            self.assertNotIn('state.sqlite3-wal', before)
            tenants.verify_sqlite_tenant_marker(db_path, 'alice')
            tenants._read_db_device_hashes(db_path)
            self.assertEqual(sorted(p.name for p in runtime.iterdir()), before)

    def test_cli_model_url_matches_runtime_wire_contract_and_key_mode(self):
        for url in ('https://example.org/a/../b', 'https://example.org/a\\b',
                    'https://example.org/' + 'a' * 1024, 'https://example.org/模型'):
            with self.subTest(url=url):
                with self.assertRaises(tenants.TenantError):
                    tenants.validate_tenant_model_url(url)
                with self.assertRaises(ValueError):
                    validate_model_url(url, allow_loopback_http=False)
        with tempfile.TemporaryDirectory() as tmp:
            key = Path(tmp) / 'provider.key'
            key.write_text('fixture-only-provider-key')
            key.chmod(0o644)
            with self.assertRaises(tenants.TenantError):
                tenants._read_api_key_arg(key, False)
            key.chmod(0o600)
            self.assertEqual(tenants._read_api_key_arg(key, False), 'fixture-only-provider-key')


class TestTenantManagementIdentity(unittest.TestCase):
    def test_live_commands_require_the_tenant_labels_and_runtime_mount(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / 'control'
            created = _bootstrap_tenant(root, 'alice')
            runtime = Path(created['runtime_dir'])
            cfg = Path(created['config_dir'])
            token_path = cfg / 'mcp.token'
            previous = token_path.read_text()
            container_id = 'a' * 64
            info = {
                'Id': container_id, 'State': {'Running': True},
                'Config': {'Labels': {'pa.managed_by': 'pa-tenants', 'pa.tenant_id': 'alice'}},
                'Mounts': [{'Type': 'bind', 'Source': str(runtime), 'Destination': '/data/runtime'}],
            }
            for override in ({'Config': {'Labels': {}}}, {'Mounts': []},
                             {'Mounts': [{'Type': 'bind', 'Source': str(root), 'Destination': '/data/runtime'}]}):
                with self.subTest(override=override), \
                        mock.patch.object(tenants, '_inspect_resource', return_value={**info, **override}), \
                        mock.patch.object(tenants, '_run_cmd') as run:
                    with self.assertRaises(tenants.TenantError):
                        tenants.rotate_tenant_mcp_token(root, 'alice')
                    with self.assertRaises(tenants.TenantError):
                        tenants.issue_tenant_pair_code(root, 'alice')
                    run.assert_not_called()
                    self.assertEqual(token_path.read_text(), previous)
            with mock.patch.object(tenants, '_inspect_resource', return_value=info), \
                    mock.patch.object(tenants, '_restart_tenant') as restart, \
                    mock.patch.object(tenants, '_verify_live_mcp_rotation') as verify:
                result = tenants.rotate_tenant_mcp_token(root, 'alice')
                self.assertTrue(result['live_verified'])
                restart.assert_called_once_with(container_id, docker_bin='docker')
                self.assertEqual(verify.call_args.args, (container_id,))
                self.assertEqual(verify.call_args.kwargs['old_token'], previous.strip())
                self.assertEqual(verify.call_args.kwargs['new_token'], token_path.read_text().strip())

    def test_retiring_peer_token_excluded_until_gateway_cleanup(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / 'control'
            cfg = Path(_bootstrap_tenant(root, 'alice')['config_dir'])
            old_peer = (cfg / 'admin.token').read_text().strip()
            applied = tenants.load_applied(root)
            applied['active_tenants'] = ['alice']
            tenants.save_applied(root, applied)
            tenants.delete_tenant(root, 'alice')
            _bootstrap_tenant(root, 'bob')
            fresh = 'fresh-' + '2' * 36
            with mock.patch.object(tenants.secrets, 'token_urlsafe', side_effect=[old_peer, fresh]) as random_token:
                tenants.rotate_tenant_mcp_token(root, 'bob', restart_if_running=False)
            self.assertEqual(random_token.call_count, 2)

    def test_online_bootstrap_requires_a_local_image_digest(self):
        with mock.patch.object(tenants, '_run_cmd') as run:
            run.return_value.returncode = 1
            with self.assertRaises(tenants.TenantError):
                tenants._resolve_pinned_image('open-personal-agent:local')
            run.return_value.returncode = 0
            run.return_value.stdout = 'sha256:invalid'
            with self.assertRaises(tenants.TenantError):
                tenants._resolve_pinned_image('open-personal-agent:local')
            digest = 'sha256:' + 'f' * 64
            run.return_value.stdout = digest + '\n'
            self.assertEqual(tenants._resolve_pinned_image('open-personal-agent:local'), digest)


class TestTenantOfflinePairing(unittest.TestCase):
    def test_offline_pair_uses_registered_ids_under_sudo(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / 'control'
            created = _bootstrap_tenant(root, 'alice')
            runtime = Path(created['runtime_dir'])
            cfg = Path(created['config_dir'])
            # The ordinary CLI path produces a code redeemable by the real tenant backend.
            code = tenants.issue_tenant_pair_code(root, 'alice', offline=True).split('：')[-1]
            app = Application(runtime, config_dir=cfg, demo=True, tenant_mode=True, tenant_id='alice')
            try:
                self.assertTrue(app.pair(code)['token'])
            finally:
                app.close()
            entry = tenants.load_registry(root)['tenants']['alice']
            with mock.patch.dict(os.environ, {'SUDO_UID': str(root.stat().st_uid)}), \
                    mock.patch.object(os, 'geteuid', return_value=0), mock.patch.object(os, 'fchown'), \
                    mock.patch.object(tenants.subprocess, 'run') as run:
                run.return_value = tenants.subprocess.CompletedProcess([], 0, stdout='issued', stderr='')
                self.assertEqual(tenants.issue_tenant_pair_code(root, 'alice', offline=True), 'issued')
                self.assertEqual(run.call_args.kwargs['user'], entry['uid'])
                self.assertEqual(run.call_args.kwargs['group'], entry['gid'])
                self.assertEqual(run.call_args.kwargs['extra_groups'], [])
                run.side_effect = PermissionError('inaccessible')
                with self.assertRaisesRegex(tenants.TenantError, '--offline'):
                    tenants.issue_tenant_pair_code(root, 'alice', offline=True)


class TestTenantBackupBoundaries(unittest.TestCase):
    def test_recreated_tenant_rejects_archives_from_retired_identity(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            root = base / 'control'
            runtime = Path(_bootstrap_tenant(root, 'alice')['runtime_dir'])
            key = base / 'backup.key'
            cloud_backup.generate_key_file(key)
            archive = cloud_backup.run_backup(tenant_id='alice', runtime_dir=runtime, backup_dir=base / 'archives',
                                              meta_dir=base / 'meta', key_file=key, update_lock_path=None)['archive_path']
            tenants.rotate_tenant_mcp_token(root, 'alice', restart_if_running=False)
            tenants.delete_tenant(root, 'alice')
            with mock.patch.object(tenants.shutil, 'rmtree', side_effect=OSError('interrupted')), self.assertRaises(OSError):
                tenants.purge_tenant_data(root, 'alice', confirm_tenant_id='alice')
            with self.assertRaisesRegex(tenants.TenantError, 'purge'):
                _bootstrap_tenant(root, 'alice')
            tenants.purge_tenant_data(root, 'alice', confirm_tenant_id='alice')
            _bootstrap_tenant(root, 'alice')
            with mock.patch.object(os, 'umask'), self.assertRaisesRegex(cloud_backup.BackupError, '吊销'):
                cloud_backup.main(['restore', '--tenant-id', 'alice', '--tenant-registry', str(root / 'registry.json'),
                                   '--archive', archive, '--key-file', str(key), '--destination', str(base / 'restored')])
            self.assertFalse((base / 'restored').exists())

    def test_all_tenant_backup_inputs_and_restore_destination_exclude_owner_roots(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            owner = base / 'owner'
            owner.mkdir()
            args = dict(tenant_id='alice', backup_dir=base / 'archives', meta_dir=base / 'meta',
                        key_file=base / 'key', runtime_dir=base / 'runtime')
            with mock.patch.object(cloud_backup, 'DEFAULT_STATE_DIR', owner):
                for override in ({'runtime_dir': owner}, {'old_key_files': [owner / 'old.key']},
                                 {'key_dir': owner}, {'s3_config_file': owner / 's3_config.json'}):
                    with self.subTest(arg=override), self.assertRaisesRegex(cloud_backup.BackupError, '禁目录|重叠'):
                        cloud_backup.run_backup(**(args | override))
                with self.assertRaisesRegex(cloud_backup.BackupError, '重叠'):
                    cloud_backup.restore_archive(base / 'archive', owner / 'fresh', [],
                                                 active_state_dir=base / 'other', expected_tenant_id='alice',
                                                 revoked_token_hashes=[])
                self.assertFalse((base / 'meta').exists())
                self.assertEqual(list(owner.iterdir()), [])

    def test_interrupted_unbound_history_and_interchanged_directory_locks(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            first, second, third = [base / name for name in ('first', 'second', 'third')]
            for directory in (first, second, third):
                directory.mkdir(mode=0o700)
            prior_stage = second / '.pa-backup-stage-interrupted'
            prior_stage.mkdir()
            with cloud_backup._backup_directory_locks(first, second):
                with self.assertRaisesRegex(cloud_backup.BackupError, '占用'):
                    with cloud_backup._backup_directory_locks(second, third):
                        self.fail('shared backup directory must be locked in both roles')
                with self.assertRaisesRegex(cloud_backup.BackupError, '缺少租户绑定'):
                    cloud_backup._check_backup_scope(second, 'alice')
            self.assertTrue(prior_stage.is_dir())

    def test_tenant_backup_matches_runtime_policy_and_model_validation(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            created = _bootstrap_tenant(base / 'tenants', 'alice')
            runtime = Path(created['runtime_dir'])
            cfg = Path(created['config_dir'])
            policy = cfg / 'mcp_policy.json'
            saved = policy.read_bytes()
            policy.write_text('{}')
            with self.assertRaisesRegex(cloud_backup.BackupError, 'mcp_policy.json'):
                cloud_backup.capture_hot_consistent_stage(runtime, None, base / 'stages',
                                                          tenant_id='alice', update_lock_path=None)
            policy.write_bytes(saved)
            model = runtime / 'model.json'
            model.touch(mode=0o600)
            for raw in ('{"base_url":"https://catalog.internal./v1","model":"test","api_key":"fixture"}',
                        '{"base_url":"https://api.example.org","model":"a","model":"b","api_key":"fixture"}'):
                model.write_text(raw)
                with self.subTest(raw=raw), self.assertRaisesRegex(cloud_backup.BackupError, 'model.json'):
                    cloud_backup.capture_hot_consistent_stage(runtime, None, base / 'stages',
                                                              tenant_id='alice', update_lock_path=None)

    def test_revoked_device_hash_is_checked_on_drill_and_publish(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            runtime = Path(_bootstrap_tenant(base / 'tenants', 'alice')['runtime_dir'])
            device_hash = hashlib.sha256(b'synthetic previous device').hexdigest()
            with closing(sqlite3.connect(runtime / 'state.sqlite3')) as db:
                db.execute("INSERT INTO devices(token_hash,created_at) VALUES (?, 'now')", (device_hash,))
                db.commit()
            key = base / 'key'
            cloud_backup.generate_key_file(key)
            backup = cloud_backup.run_backup(runtime_dir=runtime, tenant_id='alice', backup_dir=base / 'archives',
                                             meta_dir=base / 'meta', key_file=key, update_lock_path=None)
            archive, ring = backup['archive_path'], cloud_backup.load_key_ring(key)
            with self.assertRaisesRegex(cloud_backup.BackupError, '配对设备凭据已被吊销'):
                cloud_backup.restore_drill(archive, ring, expected_tenant_id='alice', revoked_token_hashes=[device_hash])
            with self.assertRaisesRegex(cloud_backup.BackupError, '配对设备凭据已被吊销'):
                cloud_backup.restore_archive(archive, base / 'destination', ring, expected_tenant_id='alice',
                                             revoked_token_hashes=[device_hash])
            self.assertFalse((base / 'destination').exists())


class TestTenantRuntimeAdmission(unittest.TestCase):
    def test_startup_requires_provisioned_tenant_policy_and_credentials(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            created = _bootstrap_tenant(base / 'tenants', 'alice', grants=['items:read'])
            runtime = Path(created['runtime_dir'])
            cfg = Path(created['config_dir'])
            for name in ('mcp_policy.json', 'mcp.token'):
                path = cfg / name
                saved = path.read_bytes()
                path.unlink()
                with self.subTest(missing=name), self.assertRaisesRegex(ValueError, re.escape(name)):
                    Application(runtime, config_dir=cfg, tenant_id='alice')
                path.write_bytes(saved)
                path.chmod(0o600)
            policy = cfg / 'mcp_policy.json'
            doc = json.loads(policy.read_bytes())
            policy.write_text(json.dumps({k: v for k, v in doc.items() if k != 'grants'}))
            with self.assertRaisesRegex(ValueError, 'mcp_policy.json'):
                Application(runtime, config_dir=cfg, tenant_id='alice')
            policy.write_text(json.dumps(doc))
            for name in ('admin.token', 'mcp.token', 'mcp_policy.json'):
                path = cfg / name
                path.chmod(0o644)
                with self.subTest(mode=name), self.assertRaisesRegex(ValueError, re.escape(name)):
                    Application(runtime, config_dir=cfg, tenant_id='alice')
                self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o644)
                path.chmod(0o600)
            with self.assertRaisesRegex(ValueError, 'mcp.token'):
                Application(runtime, config_dir=cfg, tenant_id='alice', mcp_token='synthetic-only-' * 3)
            with closing(Application(runtime, config_dir=cfg, tenant_id='alice')) as app:
                self.assertEqual(app.mcp_policy.grants, frozenset({'items:read'}))
            owner = base / 'owner'
            with closing(Application(owner, demo=True)) as app:
                self.assertFalse(app.external_integration_enabled())
                self.assertEqual(app.mcp_policy.grants, frozenset({'chat'}))
            (owner / 'admin.token').chmod(0o644)
            with closing(Application(owner, demo=True)):
                self.assertEqual(stat.S_IMODE((owner / 'admin.token').stat().st_mode), 0o600)

    def test_saved_model_requires_private_bounded_unambiguous_tenant_config(self):
        with tempfile.TemporaryDirectory() as tmp:
            created = _bootstrap_tenant(Path(tmp) / 'tenants', 'alice')
            runtime = Path(created['runtime_dir'])
            cfg = Path(created['config_dir'])
            path = runtime / 'model.json'
            model = dict(base_url='https://model.example.org/v1', model='synthetic', api_key='example-only')
            with closing(Application(runtime, config_dir=cfg, tenant_id='alice')) as app:
                app.save_model_settings(model)
            valid = path.read_bytes()
            path.chmod(0o644)
            with self.assertRaisesRegex(ValueError, 'model.json'):
                Application(runtime, config_dir=cfg, tenant_id='alice')
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o644)
            path.chmod(0o600)
            for raw in (valid.ljust(65537),
                        b'{"model":"duplicate",' + valid[1:],
                        json.dumps({**model, 'api_key': 'line1\nline2'}).encode()):
                path.write_bytes(raw)
                with self.subTest(length=len(raw)), self.assertRaisesRegex(ValueError, 'model.json'):
                    Application(runtime, config_dir=cfg, tenant_id='alice')
            path.write_bytes(valid)
            with closing(Application(runtime, config_dir=cfg, tenant_id='alice')) as app:
                self.assertEqual(app.agent.base, model['base_url'])
                for host in ('localhost.', 'localhost.localdomain.', 'private.internal', 'test.local.'):
                    with self.subTest(host=host), self.assertRaises(ValueError):
                        app.save_model_settings({**model, 'base_url': 'https://' + host})
                self.assertEqual(path.read_bytes(), valid)

    def test_ambiguous_database_marker_fails_readonly_preflight(self):
        with tempfile.TemporaryDirectory() as tmp:
            runtime = Path(tmp)
            path = runtime / 'state.sqlite3'
            with closing(sqlite3.connect(path)) as db:
                db.execute('CREATE TABLE meta(key TEXT, value TEXT)')
                db.executemany("INSERT INTO meta VALUES ('tenant_id', ?)", [('alice',), ('bob',)])
                db.commit()
            before = path.read_bytes()
            for tid in (None, 'alice', 'bob'):
                with self.subTest(tid=tid), self.assertRaisesRegex(ValueError, '不唯一'):
                    preflight_state_dir_tenant(runtime, tid)
            self.assertEqual({p.name for p in runtime.iterdir()}, {'state.sqlite3'})
            self.assertEqual(path.read_bytes(), before)

    def test_cloud_entry_rejects_split_config_without_tenant_mode(self):
        from ops import cloud_entry

        with tempfile.TemporaryDirectory() as tmp, mock.patch.dict(os.environ, {}, clear=True), \
                mock.patch.object(os, 'umask'), mock.patch('sys.stderr'), mock.patch('builtins.print'), \
                mock.patch.object(cloud_entry, 'provision_mcp_token', return_value=('path', 'value', False)) as issue, \
                mock.patch.object(cloud_entry, 'preflight_state_dir_tenant') as preflight:
            state = Path(tmp) / 'runtime'
            cfg = Path(tmp) / 'config'
            for command in (['mcp-token'], ['init-tenant', '--tenant-id', 'alice']):
                with self.subTest(command=command), self.assertRaises(SystemExit):
                    cloud_entry.main([*command, '--state-dir', str(state), '--config-dir', str(cfg)])
            preflight.assert_not_called()
            issue.assert_not_called()
            self.assertFalse(state.exists())
            self.assertFalse(cfg.exists())
            cloud_entry.main(['mcp-token', '--state-dir', str(state), '--config-dir', str(cfg / '..' / 'runtime')])
            issue.assert_called_once()

    def test_cloud_entry_rejects_ignored_identity_flags_before_opening_owner(self):
        from ops import cloud_entry

        with tempfile.TemporaryDirectory() as tmp:
            state = Path(tmp) / 'untouched'
            with mock.patch.dict(os.environ, {}, clear=True), mock.patch.object(os, 'umask'), \
                    mock.patch.object(cloud_entry, 'Application') as app, mock.patch('sys.stderr'):
                for command, options in [('serve', ['--tenant-id', 'alice']), ('pair', ['--grants', 'chat']),
                                         ('mcp-token', ['--tenant-id', 'alice'])]:
                    with self.subTest(command=command), self.assertRaises(SystemExit):
                        cloud_entry.main([command, '--state-dir', str(state), *options])
                app.assert_not_called()
            self.assertFalse(state.exists())


class TestTenantBackupMemberAndDirectoryScope(unittest.TestCase):
    def test_tenant_restore_accepts_only_runtime_archive_members(self):
        allowed = ('runtime/admin.token', 'runtime/mcp.token', 'runtime/mcp_policy.json',
                   'runtime/state.sqlite3', 'runtime/model.json', cloud_backup.MANIFEST_NAME,
                   'runtime/inbox-files/' + 'a' * 32 + '.bin')
        for name in allowed:
            with self.subTest(name=name):
                self.assertTrue(cloud_backup.is_allowed_archive_member(name, tenant=True))
        with tempfile.TemporaryDirectory() as tmp:
            stage = Path(tmp)
            for name in ('wechat/state.json', 'wechat/attachments/' + 'a' * 64 + '.bin',
                         'runtime/harnesses.json', 'runtime/gemini_api.json', 'runtime/runner.token',
                         'runtime/metrics.token', 'runtime/fixture-service.token'):
                with self.subTest(name=name):
                    self.assertTrue(cloud_backup.is_allowed_archive_member(name))
                    extractor = cloud_backup._StreamingUstarExtractor(stage, cloud_backup.ArchiveLimits(), tenant=True)
                    with self.assertRaisesRegex(cloud_backup.ArchiveFormatError, '白名单'):
                        extractor.feed(cloud_backup._encode_ustar_header(name, 0, 0))
                    self.assertEqual(list(stage.iterdir()), [])

    def test_owner_pull_and_tenant_backup_refuse_nested_foreign_directory_before_io(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bound = root / 'alice-archive'
            bound.mkdir(mode=0o700)
            cloud_backup.atomic_write_private(bound / '.pa-backup-tenant', 'alice\n')
            nested = bound / 'new-output'
            with self.assertRaisesRegex(cloud_backup.BackupError, '绑定'):
                cloud_backup.pull_from_ssh(ssh_host='fixture', remote_dir='/offline-fixture',
                                           local_backup_dir=nested, local_meta_dir=root / 'meta')
            runtime = root / 'runtime'
            runtime.mkdir(mode=0o700)
            with self.assertRaisesRegex(cloud_backup.BackupError, '绑定'):
                cloud_backup.run_backup(tenant_id='bob', runtime_dir=runtime, backup_dir=root / 'archive',
                                        meta_dir=nested, key_file=root / 'unused', update_lock_path=None)
            self.assertFalse(nested.exists())
            self.assertEqual({p.name for p in bound.iterdir()}, {'.pa-backup-tenant'})
            ledger = bound / 'verified_generations.json'
            with self.assertRaisesRegex(cloud_backup.BackupError, '绑定'):
                cloud_backup.prune_local_destination(bound, ledger)
            client = mock.Mock()
            with self.assertRaisesRegex(cloud_backup.BackupError, '绑定'):
                cloud_backup.prune_s3_destination(client, ledger, expected_tenant_id='bob')
            client.list_objects.assert_not_called()


class TestTenantProactiveProvenance(unittest.TestCase):
    def test_research_uses_verified_sources_before_web_or_model_calls(self):
        with tempfile.TemporaryDirectory() as tmp:
            created = _bootstrap_tenant(Path(tmp) / 'tenants', 'alice')
            runtime = Path(created['runtime_dir'])
            cfg = Path(created['config_dir'])
            with closing(Application(runtime, config_dir=cfg, tenant_id='alice')) as app:
                store = app.store
                legacy, _ = store.ingest('debug', 'legacy', '上海旅行的天气如何？')
                store.create_item(legacy['id'], '北京旅游天气', type='task', facts=[], suggestions=[], next_action='')
                paired, _ = store.ingest('debug', 'device', '帮我留意 SQLite 最新版本')
                store.record_message_provenance(paired['id'], 'debug', verified_owner=False)
                admin, _ = store.ingest('debug', 'tenant-admin', '深圳旅行的天气如何？')
                store.record_message_provenance(admin['id'], 'debug', verified_owner=True)
                with mock.patch.object(app.proactive, '_run_public_research', return_value=None) as research:
                    app.proactive.run_cycle(force_ignore_interval=True)
                research.assert_called_once()
                self.assertIn('深圳', research.call_args.args[0]['query'])


def _write_wechat_state_file(
    wechat_dir: Path,
    *,
    owner_id: str,
    bot_id: str,
    bot_token: str,
    baseurl: str = 'https://ilinkai.weixin.qq.com',
    cursor: str = '',
    contexts: dict | None = None,
    inbox: dict | None = None,
    outbox: dict | None = None,
    mode: int = 0o600,
) -> Path:
    wechat_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(wechat_dir, 0o700)
    doc = {
        'version': 1,
        'cursor': cursor,
        'account': {
            'owner_id': owner_id,
            'bot_id': bot_id,
            'bot_token': bot_token,
            'baseurl': baseurl,
        },
        'login': None,
        'pause_until': 0,
        'contexts': contexts if contexts is not None else {},
        'inbox': inbox if inbox is not None else {},
        'outbox': outbox if outbox is not None else {},
    }
    path = wechat_dir / 'state.json'
    path.write_text(json.dumps(doc, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')
    os.chmod(path, mode)
    return path


def _start_http_server(app: Application):
    srv = Server(('127.0.0.1', 0), app)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv, srv.server_address[1], t


def _stop_http_server(srv: Server, app: Application) -> None:
    srv.shutdown()
    srv.server_close()
    app.close()


def _http_request(port: int, method: str, path: str, *, token: str | None = None, body=None, headers: dict | None = None):
    hdrs = dict(headers or {})
    if token is not None:
        hdrs['Authorization'] = f'Bearer {token}'
    st, rhdrs, raw = _http_json(port, method, path, body=body, headers=hdrs)
    try:
        parsed = json.loads(raw.decode('utf-8')) if raw else {}
    except Exception:
        parsed = {'raw': raw.decode('utf-8', 'replace')}
    return st, rhdrs, parsed


def _configure_tenant_wechat_binding(
    troot: Path,
    tid: str,
    *,
    owner_id: str,
    bot_id: str,
    bot_token: str,
    bridge_token: str | None = None,
) -> str:
    reg = tenants.load_registry(troot)
    entry = reg['tenants'][tid]
    ctrl_dir = tenants._tenant_control_dir(troot, tid, entry)
    wdir = tenants.tenant_wechat_dir(troot, tid)
    _write_wechat_state_file(wdir, owner_id=owner_id, bot_id=bot_id, bot_token=bot_token)
    btok = bridge_token or ('bridge-' + tid + '-' + secrets.token_hex(16))
    bpath = ctrl_dir / 'bridge.token'
    bpath.write_text(btok + '\n', encoding='utf-8')
    os.chmod(bpath, 0o600)
    entry['wechat_enabled'] = True
    entry['wechat_revision'] = int(entry.get('wechat_revision') or 0) + 1
    entry['wechat_owner_id_hash'] = tenants.sha256_text(owner_id)
    entry['wechat_bot_id_hash'] = tenants.sha256_text(bot_id)
    entry['wechat_bot_token_hash'] = tenants.sha256_text(bot_token)
    tenants.save_registry(troot, reg)
    return btok


def _make_fake_linux_iptables(missing_chain: str | None = None):
    from subprocess import CompletedProcess

    def handler(cmd, **kwargs):
        chain = cmd[-1]
        if missing_chain == chain:
            return CompletedProcess(cmd, 1, '', f'iptables: No chain/target/match by that name: {chain}')
        if chain == 'FORWARD':
            return CompletedProcess(cmd, 0, '-A FORWARD -j DOCKER-USER\n', '')
        if chain == 'DOCKER-USER':
            return CompletedProcess(cmd, 0, '-N DOCKER-USER\n-A DOCKER-USER -s 172.30.0.0/16 -j PA_TENANT_EGRESS\n', '')
        if chain == 'PA_TENANT_EGRESS':
            rules = '\n'.join([
                '-N PA_TENANT_EGRESS',
                '-A PA_TENANT_EGRESS -m conntrack --ctstate RELATED,ESTABLISHED -j RETURN',
                *(f'-A PA_TENANT_EGRESS -d 172.30.0.0/16 -p tcp -m physdev --physdev-is-bridged -m tcp --dport {port} -j RETURN' for port in (8765, 8790)),
                '-A PA_TENANT_EGRESS -d 10.0.0.0/8 -j DROP',
                '-A PA_TENANT_EGRESS -d 172.16.0.0/12 -j DROP',
                '-A PA_TENANT_EGRESS -d 192.168.0.0/16 -j DROP',
                '-A PA_TENANT_EGRESS -d 100.64.0.0/10 -j DROP',
                '-A PA_TENANT_EGRESS -d 169.254.0.0/16 -j DROP',
                '-A PA_TENANT_EGRESS -d 127.0.0.0/8 -j DROP',
                '-A PA_TENANT_EGRESS -d 224.0.0.0/4 -j DROP',
                '-A PA_TENANT_EGRESS -p udp -m udp --dport 53 -j RETURN',
                '-A PA_TENANT_EGRESS -p tcp -m tcp --dport 53 -j RETURN',
                '-A PA_TENANT_EGRESS -p tcp -m tcp --dport 443 -j RETURN',
                '-A PA_TENANT_EGRESS -j DROP',
            ]) + '\n'
            return CompletedProcess(cmd, 0, rules, '')
        if chain == 'INPUT':
            return CompletedProcess(
                cmd, 0,
                '-P INPUT ACCEPT\n-A INPUT -s 172.30.0.0/16 -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT\n'
                '-A INPUT -s 172.30.0.0/16 -j DROP\n',
                '',
            )
        return CompletedProcess(cmd, 1, '', 'unknown chain')

    return handler


class TestTenantWeChatDualChannelAndAuth(unittest.TestCase):
    """PA-118: Dual-channel GrokBot + WeChat model parity, strict isolation & pre-body role/loopback guards."""

    def test_dual_channel_grokbot_and_wechat_use_tenant_model_with_zero_cross_leak(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            owner_rt = base / 'owner' / 'runtime'
            owner_rt.mkdir(parents=True)
            troot = base / 'tenants'
            _bootstrap_tenant(troot, 'alice', grants=['chat', 'memory:read', 'items:read'])
            _bootstrap_tenant(troot, 'bob', grants=['chat'])
            rt_a = tenants.tenant_runtime_dir(troot, 'alice')
            cfg_a = tenants.tenant_config_dir(troot, 'alice')
            rt_b = tenants.tenant_runtime_dir(troot, 'bob')
            cfg_b = tenants.tenant_config_dir(troot, 'bob')

            btok_a = _configure_tenant_wechat_binding(
                troot, 'alice', owner_id='wx-alice-1', bot_id='bot-alice-1', bot_token='btok-alice-secret-1',
            )
            btok_b = _configure_tenant_wechat_binding(
                troot, 'bob', owner_id='wx-bob-1', bot_id='bot-bob-1', bot_token='btok-bob-secret-1',
            )
            mcp_a = (cfg_a / 'mcp.token').read_text(encoding='utf-8').strip()
            mcp_b = (cfg_b / 'mcp.token').read_text(encoding='utf-8').strip()

            # Configure tenant Alice & owner with DISTINCT synthetic model providers (NOT demo mode!)
            tenants.set_tenant_model(
                troot, 'alice', base_url='https://alice-llm.example.org/v1', model='alice-model',
                api_key='sk-synthetic-alice-model-key', restart_if_running=False,
            )
            (owner_rt / 'model.json').write_text(json.dumps({
                'base_url': 'https://owner-llm.example.org/v1',
                'model': 'owner-model',
                'api_key': 'sk-synthetic-owner-model-key',
                'verified': True,
            }), encoding='utf-8')
            os.chmod(owner_rt / 'model.json', 0o600)

            alice_model_hits: list[dict] = []
            owner_model_hits: list[dict] = []

            def fake_alice_model(messages, **kwargs):
                alice_model_hits.append({'messages': messages, 'kwargs': kwargs})
                return {
                    'reply': 'ALICE-REAL-MODEL-OK',
                    'actions': [],
                }

            def fake_owner_model(messages, **kwargs):
                owner_model_hits.append({'messages': messages})
                return {'reply': 'OWNER-MODEL', 'actions': []}

            app_owner = Application(owner_rt, demo=False)
            app_a = Application(rt_a, config_dir=cfg_a, demo=False, tenant_id='alice', tenant_mode=True, tenant_wechat_enabled=True)
            app_b = Application(rt_b, config_dir=cfg_b, demo=False, tenant_id='bob', tenant_mode=True, tenant_wechat_enabled=True)
            srv_owner, srv_a, srv_b = _start_http_server(app_owner), _start_http_server(app_a), _start_http_server(app_b)
            try:
                app_a.agent._default_model_request = fake_alice_model
                app_owner.agent._default_model_request = fake_owner_model

                # Loopback /health preserves internal readiness fields (external non-loopback gets minimal {'ok': True}!)
                st_h, _, h_body = _http_request(srv_a[1], 'GET', '/health')
                self.assertEqual(st_h, 200)
                self.assertTrue(h_body.get('tenant_mode'))
                self.assertTrue(h_body.get('tenant_wechat'))

                # 1) GrokBot chat hits Alice's real model (NOT demo, NOT owner!)
                st_g, _, g_body = _http_request(
                    srv_a[1], 'POST', '/api/v1/grokbot/chat/completions',
                    token=mcp_a,
                    body={'model': 'open-personal-agent', 'messages': [{'role': 'user', 'content': '你好，我是通过 GrokBot 问候的'}]},
                )
                self.assertEqual(st_g, 200, g_body)
                self.assertIn('ALICE-REAL-MODEL-OK', g_body['choices'][0]['message']['content'])

                # 2) WeChat standalone text via loopback bridge.token binds Alice and hits Alice's real model!
                st_w, _, w_body = _http_request(
                    srv_a[1], 'POST', '/api/messages',
                    token=btok_a,
                    body={
                        'channel': 'wechat',
                        'sender_id': 'wx-alice-1',
                        'message_id': 'wx-m1',
                        'text': '你好，我是通过微信发来的',
                        'standalone_text': True,
                    },
                )
                self.assertEqual(st_w, 200, w_body)
                self.assertIn('ALICE-REAL-MODEL-OK', w_body['reply'])
                self.assertEqual(w_body.get('mode'), 'model')
                self.assertEqual(app_a.meta_get('wechat_sender'), 'wx-alice-1')
                self.assertEqual(len(alice_model_hits), 2)

                # State connection info accurately reports linked WeChat state!
                admin_a = (cfg_a / 'admin.token').read_text(encoding='utf-8').strip()
                st_c, _, c_body = _http_request(srv_a[1], 'GET', '/api/state', token=admin_a)
                self.assertEqual(st_c, 200)
                self.assertTrue(c_body['connection']['wechat_linked'])
                self.assertTrue(c_body['connection']['tenant_wechat_enabled'])

                # 3) Zero cross-leakage to host owner or peer Bob!
                self.assertEqual(owner_model_hits, [])
                self.assertEqual(app_owner.store.history(), [])
                self.assertEqual(app_owner.meta_get('wechat_sender'), None)
                self.assertEqual(app_b.store.history(), [])
                self.assertEqual(app_b.meta_get('wechat_sender'), None)

                # Cross-tenant tokens rejected!
                st_xb, _, _ = _http_request(srv_b[1], 'POST', '/api/messages', token=btok_a,
                                            body={'channel': 'wechat', 'sender_id': 'wx-alice-1', 'message_id': 'x1', 'text': 'hi', 'standalone_text': True})
                self.assertEqual(st_xb, 401)
                st_xg, _, _ = _http_request(srv_a[1], 'POST', '/api/v1/grokbot/chat/completions', token=mcp_b,
                                            body={'model': 'open-personal-agent', 'messages': [{'role': 'user', 'content': 'hi'}]})
                self.assertEqual(st_xg, 401)
                # Ensure Bob's bridge token never works on Alice or owner
                st_xo, _, _ = _http_request(srv_owner[1], 'POST', '/api/messages', token=btok_b,
                                            body={'channel': 'wechat', 'sender_id': 'wx-bob-1', 'message_id': 'x2', 'text': 'hi'})
                self.assertEqual(st_xo, 401)
            finally:
                _stop_http_server(srv_owner[0], app_owner)
                _stop_http_server(srv_a[0], app_a)
                _stop_http_server(srv_b[0], app_b)

    def test_wechat_route_role_matrix_loopback_spoof_prebody_and_env_validation(self):
        # 1) Env resolution rejects conflicts, invalid values, and non-tenant enable BEFORE touching state!
        self.assertFalse(tb.resolve_tenant_wechat_env({}, tenant_mode=True))
        self.assertTrue(tb.resolve_tenant_wechat_env({'PA_TENANT_WECHAT': '1'}, tenant_mode=True))
        self.assertTrue(tb.resolve_tenant_wechat_env({'OPA_TENANT_WECHAT': '1', 'PA_TENANT_WECHAT': '1'}, tenant_mode=True))
        for bad_env, tmode in (
            ({'PA_TENANT_WECHAT': '1', 'OPA_TENANT_WECHAT': '0'}, True),
            ({'PA_TENANT_WECHAT': 'yes'}, True),
            ({'PA_TENANT_WECHAT': '1'}, False),
        ):
            with self.subTest(bad_env=bad_env, tmode=tmode):
                with self.assertRaises(ValueError):
                    tb.resolve_tenant_wechat_env(bad_env, tenant_mode=tmode)

        # Caddy STILL blocks all WeChat bridge routes externally (404)!
        caddy = tenants.render_caddyfile([{'id': 'alice', 'wechat_enabled': True}])
        for blocked in ('/api/messages', '/api/outbox', '/api/outbox/*', '/api/wechat', '/api/wechat/*', '/api/v1/im', '/api/v1/im/*'):
            self.assertIn(blocked, caddy)

        with tempfile.TemporaryDirectory() as tmp:
            troot = Path(tmp) / 'tenants'
            _bootstrap_tenant(troot, 'alice', grants=['chat', 'items:read'])
            rt = tenants.tenant_runtime_dir(troot, 'alice')
            cfg = tenants.tenant_config_dir(troot, 'alice')
            btok = _configure_tenant_wechat_binding(
                troot, 'alice', owner_id='wx-alice-2', bot_id='bot-alice-2', bot_token='btok-alice-secret-2',
            )
            admin_tok = (cfg / 'admin.token').read_text(encoding='utf-8').strip()
            mcp_tok = (cfg / 'mcp.token').read_text(encoding='utf-8').strip()

            # 2) Default-closed tenant (tenant_wechat_enabled=False): rejects leftover bridge.token at startup,
            #    and without bridge.token blocks WeChat routes pre-body with 403!
            with self.assertRaisesRegex(ValueError, 'bridge.token'):
                Application(rt, config_dir=cfg, demo=True, tenant_id='alice', tenant_mode=True, tenant_wechat_enabled=False)
            btok_bytes = (cfg / 'bridge.token').read_bytes()
            (cfg / 'bridge.token').unlink()
            app_off = Application(rt, config_dir=cfg, demo=True, tenant_id='alice', tenant_mode=True, tenant_wechat_enabled=False)
            srv_off = _start_http_server(app_off)
            try:
                st_h, _, h_off = _http_request(srv_off[1], 'GET', '/health')
                self.assertEqual(st_h, 200)
                self.assertNotIn('tenant_wechat', h_off)
                st_off, _, _ = _http_request(
                    srv_off[1], 'POST', '/api/messages', token=admin_tok,
                    body={'channel': 'wechat', 'sender': 'wx-alice-2', 'message_id': 'off-1', 'text': 'hi', 'standalone_text': True},
                )
                self.assertEqual(st_off, 403)
                with self.assertRaises(PermissionError):
                    app_off.authenticate('Bearer ' + btok)
            finally:
                _stop_http_server(srv_off[0], app_off)
            (cfg / 'bridge.token').write_bytes(btok_bytes)
            os.chmod(cfg / 'bridge.token', 0o600)

            # 3) Enabled tenant (tenant_wechat_enabled=True): strict role matrix + loopback socket check + pre-body 501/403
            app_on = Application(rt, config_dir=cfg, demo=True, tenant_id='alice', tenant_mode=True, tenant_wechat_enabled=True)
            srv_on = _start_http_server(app_on)
            try:
                # Pair a device token to verify device role cannot access bridge routes or spoof bridge_context
                pair_code = app_on.issue_pair()
                st_p, _, p_body = _http_request(srv_on[1], 'POST', '/api/pair', body={'code': pair_code})
                self.assertEqual(st_p, 200, p_body)
                dev_tok = p_body['token']

                # Non-bridge roles (admin, mcp, device) CANNOT invoke WeChat bridge endpoints!
                for role_name, tok in (('admin', admin_tok), ('mcp', mcp_tok), ('device', dev_tok)):
                    for method, path in (('POST', '/api/messages'), ('GET', '/api/outbox'), ('POST', '/api/outbox/d1/result')):
                        with self.subTest(role=role_name, method=method, path=path):
                            st, _, _ = _http_request(srv_on[1], method, path, token=tok, body={} if method == 'POST' else None)
                            self.assertEqual(st, 403)

                # Device token CANNOT pass bridge_context to /api/inbox
                st_ic, _, _ = _http_request(
                    srv_on[1], 'POST', '/api/inbox', token=dev_tok,
                    body={
                        'request_id': 'dev-spoof-1',
                        'source': 'wechat',
                        'title': 'spoof.txt',
                        'bridge_context': {'sender': 'wx-alice-2', 'parent_message_id': 'm1', 'attachment_index': 0},
                        'file': {'name': 'spoof.txt', 'content_type': 'text/plain', 'data_base64': base64.b64encode(b'hi').decode()},
                    },
                )
                self.assertEqual(st_ic, 400)

                # Bridge token CANNOT access admin, MCP, GrokBot, items, memory, settings, or pair routes!
                for method, path in (
                    ('GET', '/api/state'),
                    ('GET', '/api/items'),
                    ('POST', '/api/v1/mcp'),
                    ('POST', '/api/v1/grokbot/chat/completions'),
                    ('POST', '/api/settings/model'),
                    ('POST', '/api/pair/start'),
                    ('POST', '/api/feature-runner/lease'),
                ):
                    with self.subTest(bridge_forbidden=(method, path)):
                        st, _, _ = _http_request(srv_on[1], method, path, token=btok, body={} if method == 'POST' else None)
                        self.assertEqual(st, 403)

                # Loopback bridge token hitting media routes gets pre-body 501 unsupported (NOT 403/500!)
                for media_path in ('/api/wechat/media', '/api/wechat/image-turn'):
                    st_m, _, m_body = _http_request(srv_on[1], 'POST', media_path, token=btok, body={'oversized': 'x'})
                    self.assertEqual(st_m, 501)
                    self.assertEqual((m_body.get('error') or {}).get('code'), 'unsupported')

                # Non-loopback peer spoofing Host/X-Forwarded-For/Forwarded gets pre-body 403!
                with mock.patch.object(http_server.Handler, '_is_loopback_peer', return_value=False):
                    st_spoof, _, _ = _http_request(
                        srv_on[1], 'POST', '/api/messages', token=btok,
                        headers={
                            'Host': '127.0.0.1:8765',
                            'X-Forwarded-For': '127.0.0.1',
                            'Forwarded': 'for=127.0.0.1',
                        },
                        body={'channel': 'wechat', 'sender_id': 'wx-alice-2', 'message_id': 'spoof-1', 'text': 'hi', 'standalone_text': True},
                    )
                    self.assertEqual(st_spoof, 403)

                # Standalone-text guard: non-standalone caption/forwarded text does NOT establish first wechat_sender bind!
                st_ns, _, ns_body = _http_request(
                    srv_on[1], 'POST', '/api/messages', token=btok,
                    body={'channel': 'wechat', 'sender_id': 'wx-alice-2', 'message_id': 'cap-1', 'text': '转发消息', 'standalone_text': False},
                )
                self.assertEqual(st_ns, 200, ns_body)
                self.assertIn('首次绑定', ns_body.get('reply', ''))
                self.assertIsNone(app_on.meta_get('wechat_sender'))

                # Malformed/normalized/multi-segment bridge paths rejected
                for bad_path in ('/api/outbox/a/b/result', '/api/outbox/../state', '/api/outbox/%2e%2e/result'):
                    st_bad, _, _ = _http_request(srv_on[1], 'GET', bad_path, token=btok)
                    self.assertEqual(st_bad, 403)
            finally:
                _stop_http_server(srv_on[0], app_on)


class TestTenantWeChatIdentityAndQrLogin(unittest.TestCase):
    """PA-119: Cross-account identity collision, swapped-dir detection, DB binding, and staged QR login state machine."""

    def setUp(self):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        self.base = Path(td.name)
        self.root = self.base / 'operator $tenant'
        _, self.env = https_setup.configure('agent.example.org', self.base / 'https')
        self.owner_state = self.env.parent
        (self.owner_state / 'runtime').mkdir(parents=True, exist_ok=True)
        (self.owner_state / 'runtime' / 'admin.token').write_text('owner-admin-tok-' + 'a' * 32 + '\n', encoding='utf-8')
        _write_wechat_state_file(
            self.owner_state / 'wechat',
            owner_id='wx-host-owner',
            bot_id='bot-host-owner',
            bot_token='btok-host-owner-secret',
        )
        self.docker = _ApplyDocker(self, self.root, self.owner_state)
        p_plat = mock.patch.object(tenants.sys, 'platform', 'linux')
        p_plat.start()
        self.addCleanup(p_plat.stop)
        p = mock.patch.object(tenants, '_run_cmd', side_effect=self.docker)
        p.start()
        self.addCleanup(p.stop)

    def _apply_all(self):
        return tenants.apply_tenants(self.root, https_env_file=self.env, owner_state_dir=self.owner_state, skip_admission_check=True)

    def test_wechat_identity_collisions_swapped_dirs_db_mismatch_and_corruption_preserve_binding(self):
        _bootstrap_tenant(self.root, 'alice')
        _bootstrap_tenant(self.root, 'bob')
        _bootstrap_tenant(self.root, 'carol')
        self._apply_all()

        # Give Alice and Bob valid distinct WeChat bindings and apply cleanly.
        _configure_tenant_wechat_binding(self.root, 'alice', owner_id='wx-alice', bot_id='bot-alice', bot_token='btok-alice-1')
        _configure_tenant_wechat_binding(self.root, 'bob', owner_id='wx-bob', bot_id='bot-bob', bot_token='btok-bob-1')
        # Suspend Carol AFTER giving her a WeChat state on disk so suspended/disabled/unpurged peers are also scanned!
        _configure_tenant_wechat_binding(self.root, 'carol', owner_id='wx-carol', bot_id='bot-carol', bot_token='btok-carol-1')
        tenants.set_tenant_status(self.root, 'carol', 'suspended')
        res = self._apply_all()
        self.assertEqual(res['active_wechat_tenants'], ['alice', 'bob'])

        # 1) Swapping two valid state.json directories (Alice <-> Bob) MUST fail closed!
        w_a = tenants.tenant_wechat_dir(self.root, 'alice') / 'state.json'
        w_b = tenants.tenant_wechat_dir(self.root, 'bob') / 'state.json'
        orig_a, orig_b = w_a.read_bytes(), w_b.read_bytes()
        w_a.write_bytes(orig_b)
        w_b.write_bytes(orig_a)
        with self.assertRaisesRegex(tenants.TenantError, '指纹'):
            self._apply_all()
        w_a.write_bytes(orig_a)
        w_b.write_bytes(orig_b)

        # 2) DB meta.wechat_sender mismatch MUST fail closed!
        db_a = tenants.tenant_runtime_dir(self.root, 'alice') / 'state.sqlite3'
        with closing(sqlite3.connect(db_a)) as conn:
            conn.execute("INSERT OR REPLACE INTO meta(key,value) VALUES('wechat_sender','wx-someone-else')")
            conn.commit()
        with self.assertRaisesRegex(tenants.TenantError, 'wechat_sender'):
            self._apply_all()
        with closing(sqlite3.connect(db_a)) as conn:
            conn.execute("DELETE FROM meta WHERE key='wechat_sender'")
            conn.commit()

        # 3) Bad permissions (0644), symlink, corrupt JSON -> fail closed!
        os.chmod(w_a, 0o644)
        with self.assertRaisesRegex(tenants.TenantError, '0600'):
            self._apply_all()
        os.chmod(w_a, 0o600)

        w_a.write_text('{bad json', encoding='utf-8')
        with self.assertRaisesRegex(tenants.TenantError, 'JSON'):
            self._apply_all()
        w_a.write_bytes(orig_a)

        w_a.unlink()
        w_a.symlink_to(w_b)
        with self.assertRaisesRegex(tenants.TenantError, '符号链接'):
            self._apply_all()
        w_a.unlink()
        w_a.write_bytes(orig_a)
        os.chmod(w_a, 0o600)

        # 4) Single-field collisions on staged login (owner_id, bot_id, bot_token) against BOTH host owner
        #    (tested with both state-root AND runtime/ forms of owner_state_dir!) and peer tenants (active + suspended)!
        collisions = [
            ('owner_id vs host', 'wx-host-owner', 'bot-new-1', 'btok-new-1', self.owner_state),
            ('bot_id vs host (runtime path)', 'wx-new-2', 'bot-host-owner', 'btok-new-2', self.owner_state / 'runtime'),
            ('bot_token vs host', 'wx-new-3', 'bot-new-3', 'btok-host-owner-secret', self.owner_state),
            ('owner_id vs active peer bob', 'wx-bob', 'bot-new-4', 'btok-new-4', self.owner_state),
            ('bot_id vs suspended peer carol', 'wx-new-5', 'bot-carol', 'btok-new-5', self.owner_state),
            ('bot_token vs active peer bob', 'wx-new-6', 'bot-new-6', 'btok-bob-1', self.owner_state),
        ]
        for label, c_owner, c_bot, c_tok, owner_arg in collisions:
            with self.subTest(collision=label):
                from subprocess import CompletedProcess

                def fake_run(cmd, **kwargs):
                    v_arg = cmd[cmd.index('-v') + 1]
                    sdir = Path(v_arg.split(':', 1)[0])
                    if 'login' in cmd and 'poll' not in cmd:
                        return CompletedProcess(cmd, 0, json.dumps({'ok': True, 'qr_url': 'https://weixin.qq.com/qr/coll-' + c_bot}) + '\n', '')
                    _write_wechat_state_file(sdir, owner_id=c_owner, bot_id=c_bot, bot_token=c_tok)
                    return CompletedProcess(cmd, 0, json.dumps({'ok': True, 'status': 'confirmed'}) + '\n', '')

                self.docker.run_handler = fake_run
                with self.assertRaisesRegex(tenants.TenantError, '冲突'):
                    tenants.wechat_login_tenant(
                        self.root, 'alice', wait=True, timeout_s=30,
                        owner_state_dir=owner_arg, skip_firewall_check=True, render_terminal=False,
                    )
                # Original valid Alice binding is 100% preserved and staging dir cleaned up!
                self.assertEqual(w_a.read_bytes(), orig_a)
                leftover = [p for p in (self.root / 'tenants' / 'alice').iterdir() if p.name.startswith('.wechat-login-')]
                self.assertEqual(leftover, [])

        self.docker.run_handler = None

    def test_staged_qr_login_lifecycle_concurrency_timeout_pin_redirect_and_redaction(self):
        from subprocess import CompletedProcess
        from ops import qr_render

        _bootstrap_tenant(self.root, 'alice')
        self._apply_all()
        w_a = tenants.tenant_wechat_dir(self.root, 'alice') / 'state.json'

        # 1) QR URL validation rejects non-official/userinfo/port/whitespace/oversized URLs
        for bad_url in (
            'http://weixin.qq.com/qr',
            'https://evilweixin.qq.com/qr',
            'https://user:pass@weixin.qq.com/qr',
            'https://weixin.qq.com:8443/qr',
            'https://weixin.qq.com/qr bad',
            'https://weixin.qq.com/' + 'a' * (qr_render.MAX_QR_BYTES + 1),
        ):
            with self.subTest(bad_url=bad_url[:40]), self.assertRaises(tenants.TenantError):
                tenants.validate_wechat_qr_url(bad_url)

        # 2) Failed ephemeral login NEVER leaks secret QR URL in error output!
        secret_qr = 'https://weixin.qq.com/secret-never-echo-token-998877'
        self.docker.run_handler = lambda cmd, **kw: CompletedProcess(cmd, 1, secret_qr, 'stderr ' + secret_qr)
        with self.assertRaises(tenants.TenantError) as ctx:
            tenants.wechat_login_tenant(
                self.root, 'alice', wait=False, owner_state_dir=self.owner_state, skip_firewall_check=True,
            )
        self.assertNotIn(secret_qr, str(ctx.exception))

        # 3) Non-wait start -> PNG (0600, verified decodable!) + challenge_id -> need_verifycode -> --continue-challenge --pin -> confirmed -> apply!
        qr_url = 'https://weixin.qq.com/x/alice-fresh-qr-001'
        png_out = self.base / 'alice-qr.png'
        poll_steps = iter(['scaned_but_redirect', 'need_verifycode', 'confirmed'])

        def login_flow(cmd, **kw):
            v_arg = cmd[cmd.index('-v') + 1]
            sdir = Path(v_arg.split(':', 1)[0])
            # Assert ephemeral container shares verified backend CID & has NO backend token mount!
            net_arg = cmd[cmd.index('--network') + 1]
            self.assertEqual(net_arg, 'container:' + self.docker.containers['pa-tenant-alice']['Id'])
            self.assertNotIn('bridge.token', ' '.join(cmd))
            if 'login' in cmd and 'poll' not in cmd:
                return CompletedProcess(cmd, 0, json.dumps({'ok': True, 'qr_url': qr_url}) + '\n', '')
            st = next(poll_steps)
            if st == 'confirmed':
                self.assertIn('-i', cmd)
                self.assertIn('--pin-stdin', cmd)
                self.assertNotIn('--pin', cmd)
                self.assertNotIn('123456', cmd)
                self.assertEqual(kw.get('input_text'), '123456\n')
                _write_wechat_state_file(sdir, owner_id='wx-alice-fresh', bot_id='bot-alice-fresh', bot_token='btok-alice-fresh-1')
            return CompletedProcess(cmd, 0, json.dumps({'ok': True, 'status': st}) + '\n', '')

        self.docker.run_handler = login_flow
        started = tenants.wechat_login_tenant(
            self.root, 'alice', qr_png=png_out, wait=False,
            owner_state_dir=self.owner_state, skip_firewall_check=True,
        )
        self.assertEqual(started['status'], 'wait')
        self.assertTrue(png_out.is_file())
        self.assertEqual(stat.S_IMODE(png_out.stat().st_mode), 0o600)
        self.assertTrue(started['terminal_qr'])
        cid = started['challenge_id']

        # First wait encounters scaned_but_redirect -> need_verifycode (retains staging dir!)
        with self.assertRaisesRegex(tenants.TenantError, '--pin'):
            tenants.wechat_login_tenant(
                self.root, 'alice', continue_challenge=cid, wait=True, timeout_s=30,
                owner_state_dir=self.owner_state, skip_firewall_check=True,
            )

        # Resume same challenge with --pin and --apply!
        done = tenants.wechat_login_tenant(
            self.root, 'alice', continue_challenge=cid, wait=True, timeout_s=30, pin_code='123456',
            apply_after=True, https_env_file=self.env, owner_state_dir=self.owner_state,
            skip_firewall_check=True, skip_admission_check=True,
        )
        self.assertTrue(done['scan_confirmed'])
        self.assertTrue(done['wechat_bound'])
        self.assertTrue(done['sidecar_ready'])
        self.assertFalse(done['first_message_bound'])
        self.assertIn('pa-wechat-tenant-alice', self.docker.containers)

        # 4) Re-login same (owner_id, bot_id) preserves cursor, contexts & outbox while refreshing bot_token!
        _write_wechat_state_file(
            tenants.tenant_wechat_dir(self.root, 'alice'),
            owner_id='wx-alice-fresh', bot_id='bot-alice-fresh', bot_token='btok-alice-fresh-1',
            cursor='cur-keep-42', contexts={'wx-alice-fresh': {'token': 'ctx-keep', 'received_at': 100}},
            outbox={'d1': {'status': 'uncertain'}},
        )

        def relogin_flow(cmd, **kw):
            v_arg = cmd[cmd.index('-v') + 1]
            sdir = Path(v_arg.split(':', 1)[0])
            if 'login' in cmd and 'poll' not in cmd:
                return CompletedProcess(cmd, 0, json.dumps({'ok': True, 'qr_url': qr_url}) + '\n', '')
            _write_wechat_state_file(sdir, owner_id='wx-alice-fresh', bot_id='bot-alice-fresh', bot_token='btok-alice-refreshed-2')
            return CompletedProcess(cmd, 0, json.dumps({'ok': True, 'status': 'confirmed'}) + '\n', '')

        self.docker.run_handler = relogin_flow
        tenants.wechat_login_tenant(
            self.root, 'alice', wait=True, timeout_s=30, owner_state_dir=self.owner_state,
            skip_firewall_check=True, render_terminal=False,
        )
        merged = json.loads(w_a.read_text(encoding='utf-8'))
        self.assertEqual(merged['cursor'], 'cur-keep-42')
        self.assertEqual(merged['contexts']['wx-alice-fresh']['token'], 'ctx-keep')
        self.assertEqual(merged['outbox']['d1']['status'], 'uncertain')
        self.assertEqual(merged['account']['bot_token'], 'btok-alice-refreshed-2')

        def disable_mid_wait(cmd, **kw):
            if 'poll' in cmd:
                tenants.disable_tenant_wechat(self.root, 'alice')
            return relogin_flow(cmd, **kw)

        self.docker.run_handler = disable_mid_wait
        with self.assertRaisesRegex(tenants.TenantError, '配置已变更'):
            tenants.wechat_login_tenant(self.root, 'alice', wait=True, owner_state_dir=self.owner_state,
                                       skip_firewall_check=True, render_terminal=False)
        self.assertFalse(tenants.load_registry(self.root)['tenants']['alice']['wechat_enabled'])
        self._apply_all()

        # 5) Delete + recreate during unlocked wait rejects late confirmation (instance_id mismatch!)
        def recreate_mid_wait(cmd, **kw):
            v_arg = cmd[cmd.index('-v') + 1]
            sdir = Path(v_arg.split(':', 1)[0])
            if 'login' in cmd and 'poll' not in cmd:
                return CompletedProcess(cmd, 0, json.dumps({'ok': True, 'qr_url': qr_url}) + '\n', '')
            # Mutate instance_id in registry while unlocked wait is running (simulating delete+recreate)!
            reg = tenants.load_registry(self.root)
            reg['tenants']['alice']['instance_id'] = 'f' * 32
            tenants.save_registry(self.root, reg)
            _write_wechat_state_file(sdir, owner_id='wx-late-9', bot_id='bot-late-9', bot_token='btok-late-9')
            return CompletedProcess(cmd, 0, json.dumps({'ok': True, 'status': 'confirmed'}) + '\n', '')

        self.docker.run_handler = recreate_mid_wait
        with self.assertRaisesRegex(tenants.TenantError, '代次'):
            tenants.wechat_login_tenant(
                self.root, 'alice', wait=True, timeout_s=30, owner_state_dir=self.owner_state,
                skip_firewall_check=True, render_terminal=False,
            )

        # 6) binded_redirect rejected on fresh tenant with no verified binding; timeout cleans up staging!
        _bootstrap_tenant(self.root, 'bob')
        self._apply_all()
        self.docker.run_handler = lambda cmd, **kw: CompletedProcess(
            cmd, 0,
            json.dumps({'ok': True, 'qr_url': qr_url} if ('login' in cmd and 'poll' not in cmd) else {'ok': True, 'status': 'binded_redirect'}) + '\n',
            '',
        )
        with self.assertRaisesRegex(tenants.TenantError, '缺少微信状态'):
            tenants.wechat_login_tenant(
                self.root, 'bob', wait=True, timeout_s=10, owner_state_dir=self.owner_state,
                skip_firewall_check=True, render_terminal=False,
            )

        # Timeout test with monotonic clock jump
        mono = [100.0]

        def fake_mono():
            mono[0] += 12.0
            return mono[0]

        self.docker.run_handler = lambda cmd, **kw: CompletedProcess(
            cmd, 0,
            json.dumps({'ok': True, 'qr_url': qr_url} if ('login' in cmd and 'poll' not in cmd) else {'ok': True, 'status': 'wait'}) + '\n',
            '',
        )
        with mock.patch.object(tenants.time, 'monotonic', side_effect=fake_mono), \
             mock.patch.object(tenants.time, 'sleep'):
            with self.assertRaisesRegex(tenants.TenantError, '超时'):
                tenants.wechat_login_tenant(
                    self.root, 'bob', wait=True, timeout_s=10, owner_state_dir=self.owner_state,
                    skip_firewall_check=True, render_terminal=False,
                )
        self.assertEqual([p for p in (self.root / 'tenants' / 'bob').iterdir() if p.name.startswith('.wechat-login-')], [])


class TestTenantWeChatOpsLifecycle(unittest.TestCase):
    """PA-120: Disjoint naming (alice + wechat-alice), two-phase apply, upgrade/rollback, token rotation, cleanup & firewall."""

    def setUp(self):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        self.base = Path(td.name)
        self.root = self.base / 'operator $tenant'
        _, self.env = https_setup.configure('agent.example.org', self.base / 'https')
        self.owner_state = self.env.parent
        (self.owner_state / 'runtime').mkdir(parents=True, exist_ok=True)
        (self.owner_state / 'runtime' / 'admin.token').write_text('owner-admin-ops-' + 'o' * 32 + '\n', encoding='utf-8')
        self.docker = _ApplyDocker(self, self.root, self.owner_state)
        p_plat = mock.patch.object(tenants.sys, 'platform', 'linux')
        p_plat.start()
        self.addCleanup(p_plat.stop)
        p = mock.patch.object(tenants, '_run_cmd', side_effect=self.docker)
        p.start()
        self.addCleanup(p.stop)

    def _apply(self, **kw):
        return tenants.apply_tenants(self.root, https_env_file=self.env, owner_state_dir=self.owner_state, **kw)

    def test_coexisting_alice_and_wechat_alice_two_phase_apply_upgrade_rotation_and_rollback(self):
        _bootstrap_tenant(self.root, 'alice')
        _bootstrap_tenant(self.root, 'wechat-alice')
        _configure_tenant_wechat_binding(self.root, 'alice', owner_id='wx-a1', bot_id='bot-a1', bot_token='btok-a1')
        _configure_tenant_wechat_binding(self.root, 'wechat-alice', owner_id='wx-wa1', bot_id='bot-wa1', bot_token='btok-wa1')

        # 1) Verify completely disjoint Compose service & container names for alice and wechat-alice!
        res = self._apply(skip_admission_check=True)
        self.assertEqual(res['active_tenants'], ['alice', 'wechat-alice'])
        self.assertEqual(res['active_wechat_tenants'], ['alice', 'wechat-alice'])
        self.assertEqual(
            set(self.docker.containers),
            {'pa-tenant-alice', 'pa-wechat-tenant-alice', 'pa-tenant-wechat-alice', 'pa-wechat-tenant-wechat-alice'},
        )
        # Verify two-phase startup order: config tenants -> up tenants (backends) -> health -> up wechat -> bridge-auth -> handover/reload!
        ev = self.docker.events
        self.assertLess(ev.index('config tenants'), ev.index('up tenants'))
        self.assertLess(ev.index('health pa-tenant-alice'), ev.index('up wechat'))
        self.assertLess(ev.index('health pa-tenant-wechat-alice'), ev.index('up wechat'))
        self.assertLess(ev.index('up wechat'), ev.index('bridge-auth pa-wechat-tenant-alice'))

        # Remember wechat-alice's exact CIDs to prove upgrading/rotating alice NEVER disturbs wechat-alice!
        wa_backend_cid = self.docker.containers['pa-tenant-wechat-alice']['Id']
        wa_sidecar_cid = self.docker.containers['pa-wechat-tenant-wechat-alice']['Id']

        # 2) Single-tenant image upgrade & rollback (only alice changes; wechat-alice keeps original CIDs & image!)
        new_digest = 'sha256:' + 'b' * 64
        self.docker.image_id = new_digest
        up = tenants.upgrade_tenant(self.root, 'alice', image='personal-agent:local')
        self.assertTrue(up['changed'])
        self.assertEqual(up['image'], new_digest)
        self._apply(skip_admission_check=True)
        self.assertEqual(self.docker.containers['pa-tenant-alice']['Config']['Image'], new_digest)
        self.assertEqual(self.docker.containers['pa-wechat-tenant-alice']['Config']['Image'], new_digest)
        # Sidecar NetworkMode points to Alice's NEW backend CID!
        self.assertEqual(
            self.docker.containers['pa-wechat-tenant-alice']['HostConfig']['NetworkMode'],
            'container:' + self.docker.containers['pa-tenant-alice']['Id'],
        )
        self.assertEqual(self.docker.containers['pa-tenant-wechat-alice']['Id'], wa_backend_cid)
        self.assertEqual(self.docker.containers['pa-wechat-tenant-wechat-alice']['Id'], wa_sidecar_cid)

        # Rollback alice to previous_image
        rb = tenants.upgrade_tenant(self.root, 'alice', rollback=True)
        self.assertTrue(rb['rollback'])
        self._apply(skip_admission_check=True)
        self.assertEqual(self.docker.containers['pa-tenant-alice']['Config']['Image'], 'sha256:' + 'a' * 64)

        # 3) rotate-bridge-token revokes old token hash and recreates sidecar on apply!
        old_btok = (tenants.tenant_config_dir(self.root, 'alice') / 'bridge.token').read_text(encoding='utf-8').strip()
        old_sidecar_cid = self.docker.containers['pa-wechat-tenant-alice']['Id']
        rot = tenants.rotate_tenant_bridge_token(self.root, 'alice', owner_state_dir=self.owner_state)
        self.assertTrue(rot['apply_required'])
        self.assertIn(tenants.sha256_text(old_btok), tenants.load_registry(self.root)['tenants']['alice']['revoked_token_hashes'])
        self._apply(skip_admission_check=True)
        self.assertNotEqual(self.docker.containers['pa-wechat-tenant-alice']['Id'], old_sidecar_cid)

        # 4) Old image failing capability probe is rejected BEFORE QR login!
        self.docker.image_supports_wechat = False
        with self.assertRaisesRegex(tenants.TenantError, 'upgrade'):
            tenants.wechat_login_tenant(
                self.root, 'alice', wait=False, owner_state_dir=self.owner_state, skip_firewall_check=True,
            )
        self.docker.image_supports_wechat = True

        # 5) Sidecar isolation/auth failure OR Caddy reload failure immediately cleans up newly started sidecar!
        _bootstrap_tenant(self.root, 'bob')
        _configure_tenant_wechat_binding(self.root, 'bob', owner_id='wx-b1', bot_id='bot-b1', bot_token='btok-b1')
        self.docker.bridge_auth_ok = False
        with self.assertRaisesRegex(tenants.TenantError, 'bridge.token'):
            self._apply(skip_admission_check=True)
        self.assertNotIn('pa-wechat-tenant-bob', self.docker.containers)
        self.docker.bridge_auth_ok = True

        self.docker.fail_event = 'reload'
        with self.assertRaises(tenants.TenantError):
            self._apply(skip_admission_check=True)
        # Newly started bob sidecar MUST be cleaned up so it does not keep polling!
        self.assertNotIn('pa-wechat-tenant-bob', self.docker.containers)
        # Existing running alice & wechat-alice sidecars stay alive!
        self.assertIn('pa-wechat-tenant-alice', self.docker.containers)
        self.assertIn('pa-wechat-tenant-wechat-alice', self.docker.containers)

    def test_firewall_gate_disable_suspend_delete_purge_headroom_and_peer_continuity(self):
        _bootstrap_tenant(self.root, 'alice')
        _bootstrap_tenant(self.root, 'wechat-alice')
        self._apply(skip_admission_check=True)

        # 1) Linux firewall verification: missing PA_TENANT_EGRESS fails closed; full rules pass!
        with mock.patch.object(tenants.sys, 'platform', 'linux'):
            self.docker.iptables_handler = _make_fake_linux_iptables(missing_chain='PA_TENANT_EGRESS')
            with self.assertRaisesRegex(tenants.TenantError, '防火墙'):
                tenants.wechat_login_tenant(self.root, 'alice', wait=False, owner_state_dir=self.owner_state)
            self.docker.iptables_handler = _make_fake_linux_iptables()
            fw_res = tenants._verify_linux_tenant_firewall()
            self.assertTrue(fw_res['verified'])
            def incomplete(cmd, **kwargs):
                result = _make_fake_linux_iptables()(cmd, **kwargs)
                result.stdout = '\n'.join(line for line in result.stdout.splitlines() if '--dport 8790' not in line)
                return result
            self.docker.iptables_handler = incomplete
            with self.assertRaisesRegex(tenants.TenantError, '防火墙'):
                tenants._verify_linux_tenant_firewall()
        self.docker.iptables_handler = _make_fake_linux_iptables()

        # 2) Admission headroom counts new 192 MiB WeChat sidecar even when backend is already running!
        _configure_tenant_wechat_binding(self.root, 'alice', owner_id='wx-a2', bot_id='bot-a2', bot_token='btok-a2')
        with mock.patch.object(tenants, '_available_host_ram_mib', return_value=600):
            # 600 - 192 = 408 < 512 OWNER_RESERVE_RAM_MIB -> MUST reject!
            with self.assertRaisesRegex(tenants.TenantError, '内存不足'):
                self._apply(skip_admission_check=False)
        with mock.patch.object(tenants, '_available_host_ram_mib', return_value=900):
            res = self._apply(skip_admission_check=False)
            self.assertEqual(res['admission']['new_wechat_sidecar_count'], 1)
            self.assertEqual(res['admission']['new_tenant_count'], 0)

        # 3) disable-wechat revokes bridge.token, reports explicit pending-apply message, and stops sidecar BEFORE backend recreate!
        dis = tenants.disable_tenant_wechat(self.root, 'alice')
        self.assertTrue(dis['apply_required'])
        self.assertTrue(dis['bridge_token_revoked'])
        self.assertIn('apply', dis['message'])
        self.assertFalse((tenants.tenant_config_dir(self.root, 'alice') / 'bridge.token').exists())
        self.assertFalse((tenants.tenant_runtime_dir(self.root, 'alice') / 'bridge.token').exists())
        self.docker.events.clear()
        self._apply(skip_admission_check=True)
        self.assertNotIn('pa-wechat-tenant-alice', self.docker.containers)
        self.assertLess(self.docker.events.index('rm pa-wechat-tenant-alice'), self.docker.events.index('up tenants'))

        # 4) Re-enable alice WeChat, then delete -> apply retires sidecar FIRST, backend SECOND, network THIRD -> purge!
        _configure_tenant_wechat_binding(self.root, 'alice', owner_id='wx-a2', bot_id='bot-a2', bot_token='btok-a2-new')
        self._apply(skip_admission_check=True)
        wa_cid = self.docker.containers['pa-tenant-wechat-alice']['Id']
        tenants.delete_tenant(self.root, 'alice')
        # Cannot purge before apply removes sidecar & backend!
        with self.assertRaisesRegex(tenants.TenantError, 'apply'):
            tenants.purge_tenant_data(self.root, 'alice', confirm_tenant_id='alice')
        self.docker.events.clear()
        self._apply(skip_admission_check=True)
        ev = self.docker.events
        self.assertLess(ev.index('rm pa-wechat-tenant-alice'), ev.index('rm pa-tenant-alice'))
        self.assertLess(ev.index('rm pa-tenant-alice'), ev.index('rm pa-tenant-net-alice'))
        # Peer wechat-alice untouched!
        self.assertEqual(self.docker.containers['pa-tenant-wechat-alice']['Id'], wa_cid)

        # Purge succeeds and retires alice's bot_token hash!
        pres = tenants.purge_tenant_data(self.root, 'alice', confirm_tenant_id='alice')
        self.assertTrue(pres['purged'])
        self.assertIn(tenants.sha256_text('btok-a2-new'), tenants.load_registry(self.root)['retired_token_hashes']['alice'])


class TestTenantWeChatBackupAndRestore(unittest.TestCase):
    """PA-122: Runtime-only tenant backup excludes wechat/bridge.token, blocks sibling wechat/ outputs & quarantines restored deliveries."""

    def test_tenant_backup_excludes_wechat_blocks_sibling_wechat_and_quarantines_restored_deliveries(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            troot = base / 'tenants'
            _bootstrap_tenant(troot, 'alice')
            rt = tenants.tenant_runtime_dir(troot, 'alice')
            cfg = tenants.tenant_config_dir(troot, 'alice')
            wdir = tenants.tenant_wechat_dir(troot, 'alice')
            _configure_tenant_wechat_binding(troot, 'alice', owner_id='wx-bk-1', bot_id='bot-bk-1', bot_token='btok-bk-1')
            (wdir / 'attachments').mkdir(mode=0o700, exist_ok=True)
            (wdir / 'attachments' / 'cache.bin').write_bytes(b'cached')

            # Populate DB with inbox file + queued outbox, routine_deliveries, system_notifications, proactive_deliveries!
            with closing(Application(rt, config_dir=cfg, demo=True, tenant_id='alice', tenant_mode=True, tenant_wechat_enabled=True)) as app:
                app.meta_set('wechat_sender', 'wx-bk-1')
                app.inbox.upload({
                    'request_id': 'bk-doc-1', 'source': 'manual', 'title': 'note.txt',
                    'file': {'name': 'note.txt', 'content_type': 'text/plain', 'data_base64': base64.b64encode(b'hello').decode()},
                })
                raw, _ = app.store.ingest('wechat', 'm-bk', '提醒我买咖啡')
                item = app.store.create_item(raw['id'], '买咖啡', type='task', next_followup='2026-11-29T01:00:00+00:00')
                with app.store.transaction():
                    app.store.db.execute(
                        "INSERT INTO outbox(id,item_id,scheduled_for,text,status,created_at,updated_at) VALUES (?,?,?,?,?,?,?)",
                        ('ob-1', item['id'], '2026-11-29T01:00:00+00:00', '提醒：买咖啡', 'queued', '2026-11-29T00:00:00+00:00', '2026-11-29T00:00:00+00:00'),
                    )
                    app.store.db.execute(
                        "INSERT INTO system_notifications(id,source_type,source_id,dedupe_key,scheduled_for,text,status,created_at,updated_at) VALUES (?,?,?,?,?,?,?,?,?)",
                        ('sn-1', 'mcp', 'req-1', 'mcp:req-1', '2026-11-29T01:00:00+00:00', '通知', 'queued', '2026-11-29T00:00:00+00:00', '2026-11-29T00:00:00+00:00'),
                    )

            key = base / 'bk-key' / 'backup.key'
            key.parent.mkdir(mode=0o700)
            cloud_backup.generate_key_file(key)

            # 1) Sibling <tenant>/wechat/ is FORBIDDEN as backup dir, meta dir, key file, or restore destination even with --runtime-dir!
            with self.assertRaisesRegex(cloud_backup.BackupError, '重叠'):
                cloud_backup.run_backup(
                    runtime_dir=rt, tenant_id='alice', backup_dir=wdir / 'archives',
                    meta_dir=base / 'meta-bad', key_file=key, update_lock_path=None,
                )
            with self.assertRaisesRegex(cloud_backup.BackupError, '重叠'):
                cloud_backup.run_backup(
                    runtime_dir=rt, tenant_id='alice', backup_dir=base / 'arch-bad',
                    meta_dir=wdir / 'meta', key_file=key, update_lock_path=None,
                )
            bad_key = wdir / 'bad.key'
            cloud_backup.generate_key_file(bad_key)
            with self.assertRaisesRegex(cloud_backup.BackupError, '受禁目录'):
                cloud_backup.run_backup(
                    runtime_dir=rt, tenant_id='alice', backup_dir=base / 'arch-bad2',
                    meta_dir=base / 'meta-bad2', key_file=bad_key, update_lock_path=None,
                )
            bad_key.unlink()

            # 2) Valid backup includes DB + inbox blob, EXCLUDES wechat/state.json, bridge.token, billing.key & caches!
            billing_dir = tenants.billing_state_dir(troot)
            billing_dir.mkdir(mode=0o700)
            (cfg / 'billing.key').write_text('pa-vk-' + 'x' * 40)
            os.chmod(cfg / 'billing.key', 0o600)
            with self.assertRaisesRegex(cloud_backup.BackupError, '重叠'):
                cloud_backup.run_backup(runtime_dir=rt, tenant_id='alice', backup_dir=billing_dir / 'archives',
                                        meta_dir=base / 'unused', key_file=key, update_lock_path=None)
            bk = cloud_backup.run_backup(
                runtime_dir=rt, tenant_id='alice', backup_dir=base / 'archives',
                meta_dir=base / 'meta', key_file=key, update_lock_path=None,
            )
            archive = Path(bk['archive_path'])
            ring = cloud_backup.load_key_ring(key)
            # Reject restore into sibling wechat/ dir!
            with self.assertRaisesRegex(cloud_backup.BackupError, '重叠'):
                cloud_backup.restore_archive(archive, billing_dir / 'restored', ring, active_state_dir=rt,
                                             expected_tenant_id='alice', revoked_token_hashes=[])
            with self.assertRaisesRegex(cloud_backup.BackupError, '重叠'):
                cloud_backup.restore_archive(
                    archive, wdir / 'restored', ring, active_state_dir=rt, expected_tenant_id='alice', revoked_token_hashes=[],
                )

            # 3) Valid restore quarantines pre-restore queued deliveries to `uncertain` and omits bridge.token/wechat!
            dest = base / 'restored-alice'
            res = cloud_backup.restore_archive(
                archive, dest, ring, active_state_dir=rt, expected_tenant_id='alice', revoked_token_hashes=[],
            )
            self.assertTrue(res['wechat_channel_disabled_until_reverified'])
            self.assertEqual(res['quarantined_deliveries']['outbox'], 1)
            self.assertEqual(res['quarantined_deliveries']['system_notifications'], 1)
            self.assertFalse((dest / 'wechat').exists())
            self.assertFalse((dest / 'runtime' / 'bridge.token').exists())
            self.assertFalse((dest / 'runtime' / 'billing.key').exists())
            with closing(sqlite3.connect(dest / 'runtime' / 'state.sqlite3')) as conn:
                self.assertEqual(conn.execute("SELECT status FROM outbox WHERE id='ob-1'").fetchone()[0], 'uncertain')
                self.assertEqual(conn.execute("SELECT status FROM system_notifications WHERE id='sn-1'").fetchone()[0], 'uncertain')
                self.assertEqual(conn.execute("SELECT value FROM meta WHERE key='wechat_sender'").fetchone()[0], 'wx-bk-1')
            # Re-verifying restored runtime against WRONG WeChat account fails closed!
            wrong_root = base / 'wrong-troot'
            _bootstrap_tenant(wrong_root, 'alice')
            wrong_rt = tenants.tenant_runtime_dir(wrong_root, 'alice')
            shutil.copyfile(dest / 'runtime' / 'state.sqlite3', wrong_rt / 'state.sqlite3')
            _configure_tenant_wechat_binding(wrong_root, 'alice', owner_id='wx-wrong-other', bot_id='bot-w', bot_token='btok-w')
            with self.assertRaisesRegex(tenants.TenantError, 'wechat_sender'):
                tenants._verify_wechat_activation(
                    wrong_root, tenants.load_registry(wrong_root)['tenants']['alice'],
                    used_owner_hashes=set(), used_bot_hashes=set(), used_token_hashes=set(),
                )


class TestSelfServeWeChatBindHostOrchestration(unittest.TestCase):
    """PA-128: Host worker orchestration, identity immutability, dual-writer merge, 5-point crash recovery, races & non-starving loop."""

    def _make_docker(self, root: Path, owner_state: Path):
        from tests.test_billing_gateway import _BillingApplyDocker
        from subprocess import CompletedProcess

        class _WxBindDocker(_BillingApplyDocker):
            def __init__(self, test, r, d):
                super().__init__(test, r, d)
                self.image_supports_wechat = True
                self.run_handler = None
                self.fail_next_apply_wechat = False
                self.apply_count = 0

            def __call__(self, cmd, **kwargs):
                args = cmd[1:]
                if args[:2] == ['ps', '-aq']:
                    # Match --filter label=k=v against tracked containers
                    req = {}
                    for i, tok in enumerate(args):
                        if tok == '--filter' and i + 1 < len(args) and args[i + 1].startswith('label='):
                            kv = args[i + 1].removeprefix('label=')
                            k, _, v = kv.partition('=')
                            req[k] = v
                    matched = []
                    for cname, rec in self.containers.items():
                        lbls = (rec.get('Config') or {}).get('Labels') or {}
                        if all(lbls.get(k) == v for k, v in req.items()):
                            matched.append(rec['Id'])
                    return CompletedProcess(cmd, 0, '\n'.join(matched) + ('\n' if matched else ''), '')
                if args[0] == 'run' and 'bridge.wechat_bridge' in args:
                    if self.run_handler:
                        return self.run_handler(cmd, **kwargs)
                    return CompletedProcess(cmd, 1, '', 'no run_handler')
                if args[0] == 'exec' and self._resolve_container_name(args[1]) is not None:
                    cname = self._resolve_container_name(args[1])
                    script = args[-1] if args else ''
                    if 'resolve_tenant_wechat_env' in script:
                        self.events.append('probe ' + cname)
                        if not self.image_supports_wechat:
                            return CompletedProcess(cmd, 1, '', 'old image missing --pin-stdin')
                        return CompletedProcess(cmd, 0, '', '')
                    if '/api/outbox' in script:
                        self.events.append('bridge-auth ' + cname)
                        return CompletedProcess(cmd, 0, '', '')
                    return super().__call__(cmd, **kwargs)
                if args[0] == 'compose' and 'up' in args and 'https-gateway' not in args:
                    doc = json.loads(Path(args[args.index('-f') + 1]).read_text())
                    up_idx = args.index('up')
                    requested = [a for a in args[up_idx + 1:] if not a.startswith('-')]
                    if requested and all(s.startswith('wechat-tenant-') for s in requested):
                        self.events.append('up wechat')
                        failure = self._ensure_compose_networks(doc, cmd, check=kwargs.get('check', True))
                        if failure:
                            return failure
                        if self.fail_next_apply_wechat:
                            self.fail_next_apply_wechat = False
                            return CompletedProcess(cmd, 1, '', 'injected sidecar start failure')
                        for svc_name in requested:
                            svc = doc['services'][svc_name]
                            name = svc['container_name']
                            tid = svc['labels']['pa.tenant_id']
                            bcid = self.containers[tenants.tenant_container_name(tid)]['Id']
                            mounts = [{
                                'Type': 'bind', 'RW': not v.get('read_only', False),
                                'Destination': v['target'], 'Source': v['source'].replace('$$', '$'),
                            } for v in svc['volumes']]
                            self.containers[name] = {
                                'Id': self._next_cid(name),
                                'Config': {'Labels': {**svc['labels'], 'com.docker.compose.project': doc['name']},
                                           'User': svc['user'], 'Image': svc['image']},
                                'State': {'Running': True},
                                'HostConfig': {'ReadonlyRootfs': svc['read_only'], 'Privileged': False,
                                               'CapDrop': svc['cap_drop'], 'SecurityOpt': svc['security_opt'],
                                               'NetworkMode': f'container:{bcid}'},
                                'Mounts': mounts,
                                'NetworkSettings': {'Networks': {}},
                            }
                        return CompletedProcess(cmd, 0, '', '')
                    self.apply_count += 1
                return super().__call__(cmd, **kwargs)

        return _WxBindDocker(self, root, owner_state)

    def _setup_env(self, base: Path):
        from server import billing_gateway as bg, payment_store as pstore_mod
        root = base / 'tenants-root'
        owner = base / 'owner'
        (owner / 'runtime').mkdir(parents=True)
        (owner / 'runtime' / 'admin.token').write_text('owner-admin-tok-' + 'o' * 32 + '\n', encoding='utf-8')
        os.chmod(owner / 'runtime' / 'admin.token', 0o600)
        _write_wechat_state_file(owner / 'wechat', owner_id='wx-host-owner', bot_id='bot-host-owner', bot_token='btok-host-owner')
        env = owner / 'https.env'
        env.write_text(f'PA_PUBLIC_DOMAIN=agent.example.org\nPA_DATA_DIR={owner}\n', encoding='utf-8')
        tenants.billing_init(root, base_url='https://model.example.org/v1', model='fixture', api_key='fixture-key', offline=True)
        tenants.pay_init(root, mode='manual_qr', public_domain='agent.example.org',
                         manual_qr_payload='synthetic-qr', max_active_tenants=6, offline=True)
        docker = self._make_docker(root, owner)
        bstore = bg.BillingStore(root / 'billing')
        pstore = pstore_mod.PaymentStore(bstore)
        return root, owner, env, docker, bstore, pstore

    def test_real_image_probe_and_commit_ack_recovery_on_reconnect(self):
        def run_probe(cmd, **kwargs):
            self.assertEqual(cmd[3:5], ['python', '-c'])
            return subprocess.run([sys.executable, *cmd[4:]], cwd=tenants.REPO_ROOT, capture_output=True)

        with mock.patch.object(tenants, '_run_cmd', side_effect=run_probe):
            tenants._probe_backend_wechat_support('fixture-cid', tenant_id='alice', docker_bin='docker')

        with tempfile.TemporaryDirectory() as tmp:
            root, owner, env, docker, _, store = self._setup_env(Path(tmp))
            _bootstrap_tenant(root, 'alice', owner_state_dir=owner)
            tenants.billing_enable(root, 'alice', amount=10, owner_state_dir=owner, offline=True)
            _configure_tenant_wechat_binding(root, 'alice', owner_id='wx-owner', bot_id='bot', bot_token='fixture-old')
            opts = dict(https_env_file=env, owner_state_dir=owner, skip_admission_check=True, skip_firewall_check=True)
            ipath = tenants._wechat_commit_intent_path(root, 'alice')
            original_cli = tenants._run_billing_cli

            def confirmed(cmd, **kwargs):
                if 'poll' in cmd:
                    stage = Path(cmd[cmd.index('-v') + 1].split(':', 1)[0])
                    _write_wechat_state_file(stage, owner_id='wx-owner', bot_id='bot', bot_token='fixture-new')
                    doc = {'ok': True, 'status': 'confirmed'}
                else:
                    doc = {'ok': True, 'qr_url': 'https://weixin.qq.com/qr/synthetic'}
                return subprocess.CompletedProcess(cmd, 0, json.dumps(doc) + '\n', '')

            docker.run_handler = confirmed

            def claim():
                tok = (tenants.tenant_config_dir(root, 'alice') / 'wechat_bind.token').read_text().strip()
                session, secret = store.create_wechat_bind_session(
                    auth_mode='tenant', tenant_id='alice', tenant_token=tok, client_ip='198.51.100.99',
                )
                claimed = store.claim_wechat_bind_session_lease('w-test')['session']
                return claimed, secret, lambda: store.get_wechat_bind_session(session['session_id'], bind_secret=secret)['status']

            def fail_finish(bdir, args, **kwargs):
                if args[0] == 'pay-wechat-finish-session':
                    raise tenants.TenantError('simulated billing unavailability')
                return original_cli(bdir, args, **kwargs)

            with mock.patch.object(tenants, '_run_cmd', side_effect=docker), \
                 mock.patch.object(tenants, '_available_host_ram_mib', return_value=1600):
                tenants.apply_tenants(root, **opts, offline_billing=True)
                tenants.pay_sync_capacity(root, wechat_worker_enabled=True, offline=True)

                # ACK loss after the durable commit boundary. Retry an unavailable ledger without losing intent.
                session, session_secret, status = claim()

                def lose_begin_ack(bdir, args, **kwargs):
                    response = original_cli(bdir, args, **kwargs)
                    if args[0] == 'pay-wechat-begin-commit':
                        raise tenants.TenantError('simulated lost CLI reply')
                    return response

                with mock.patch.object(tenants, '_run_billing_cli', side_effect=lose_begin_ack):
                    res = tenants.process_wechat_bind_session(root, session, worker_id='w-test', offline=True, **opts)
                self.assertEqual((res['outcome'], status(), ipath.exists()), ('committing', 'committing', True))
                with self.assertRaisesRegex(tenants.TenantError, '待恢复'):
                    tenants.wechat_login_tenant(root, 'alice', wait=True, timeout_s=30, owner_state_dir=owner,
                                                skip_firewall_check=True, render_terminal=False)
                with mock.patch.object(tenants, '_run_billing_cli', side_effect=fail_finish):
                    tenants.recover_wechat_commit_intents(root, **opts, offline=True)
                self.assertTrue(ipath.exists())
                tenants.recover_wechat_commit_intents(root, **opts, offline=True)
                self.assertEqual((status(), ipath.exists()), ('failed', False))

                # Crash between state replacement and registry save during an existing tenant reconnect.
                session, session_secret, status = claim()
                def interrupt(*args):
                    raise RuntimeError('fixture interruption')
                with self.assertRaisesRegex(RuntimeError, 'fixture interruption'):
                    tenants.process_wechat_bind_session(
                        root, session, worker_id='w-test', offline=True, **opts,
                        test_hooks={'after_state_write': interrupt},
                    )
                self.assertNotIn('pa-wechat-tenant-alice', docker.containers)
                self.assertEqual(status(), 'committing')
                with mock.patch.object(tenants, '_run_billing_cli', side_effect=fail_finish):
                    result = tenants.recover_wechat_commit_intents(root, **opts, offline=True)
                self.assertTrue(result['applied'])
                self.assertEqual((status(), ipath.exists()), ('committing', True))
                result = tenants.recover_wechat_commit_intents(root, **opts, offline=True)
                self.assertFalse(result['applied'])
                self.assertEqual((status(), ipath.exists()), ('completed', False))
                self.assertIn('pa-wechat-tenant-alice', docker.containers)
                alice = tenants.load_registry(root)['tenants']['alice']
                self.assertEqual(alice['wechat_bot_token_hash'], tenants.sha256_text('fixture-new'))

                # Deterministic upstream rejection ends a PIN attempt without replaying, retrying or exposing output.
                session, session_secret, status = claim()
                polls = []
                def rejected_pin(cmd, **kwargs):
                    if 'poll' not in cmd:
                        return confirmed(cmd, **kwargs)
                    polls.append('--pin-stdin' in cmd)
                    if len(polls) == 1:
                        return subprocess.CompletedProcess(cmd, 0, '{"status":"need_verifycode"}', '')
                    return subprocess.CompletedProcess(cmd, 1, '{"error_code":"login_rejected"}', 'private-fixture')

                def submit_once(bdir, args, **kwargs):
                    response = original_cli(bdir, args, **kwargs)
                    if args[0] == 'pay-wechat-update-session' and 'need_pin' in args:
                        store.submit_wechat_bind_pin(session['session_id'], bind_secret=session_secret, pin='123456')
                    return response

                docker.run_handler = rejected_pin
                with mock.patch.object(tenants, '_run_billing_cli', side_effect=submit_once):
                    res = tenants.process_wechat_bind_session(root, session, worker_id='w-test', offline=True, **opts)
                self.assertEqual((res['outcome'], status(), polls), ('failed', 'failed', [False, True]))
                self.assertNotIn('private-fixture', str(res))
                self.assertEqual(store.get_wechat_bind_session(session['session_id'], bind_secret=session_secret)['error_code'],
                                 'login_rejected')

                # A Docker client timeout can leave the daemon-side helper alive. Reclaim only this challenge.
                challenge = '1' * 24
                helper_labels = {'pa.bind_challenge_id': challenge, 'pa.tenant_id': 'alice',
                                 'pa.bind_session_id': session['session_id']}
                def time_out(cmd, **kwargs):
                    name = cmd[cmd.index('--name') + 1]
                    docker.containers[name] = {
                        'Id': '7' * 64, 'State': {'Running': True}, 'Config': {'Labels': {
                            **helper_labels, 'pa.tenant_role': tenants.WECHAT_BIND_HELPER_LABEL_ROLE,
                            'pa.managed_by': 'pa-tenants',
                        }},
                    }
                    raise subprocess.TimeoutExpired(cmd, 45)

                docker.run_handler = time_out
                with self.assertRaisesRegex(tenants.TenantError, '超时'):
                    tenants._run_ephemeral_wechat_bridge(
                        ['poll', '--login', '--json-output'], stage_dir=Path(tmp),
                        backend_cid='0' * 64, image='fixture', uid=1000, gid=1000,
                        docker_bin='docker', timeout=45, label='fixture', extra_labels=helper_labels,
                    )
                self.assertNotIn('pa-wx-login-' + challenge, docker.containers)

                # The manual CLI must also discard a confirmation that comes back after its absolute deadline.
                elapsed = [5.0]
                def late_confirm(cmd, **kwargs):
                    response = confirmed(cmd, **kwargs)
                    if 'poll' in cmd:
                        elapsed[0] += 40
                    return response
                docker.run_handler = late_confirm
                with mock.patch.object(tenants.time, 'monotonic', side_effect=lambda: elapsed[0]):
                    with self.assertRaisesRegex(tenants.TenantError, '过期'):
                        tenants.wechat_login_tenant(
                            root, 'alice', wait=True, timeout_s=30, owner_state_dir=owner,
                            skip_firewall_check=True, render_terminal=False,
                        )
                self.assertEqual(tenants.load_registry(root)['tenants']['alice']['wechat_revision'], alice['wechat_revision'])

    def test_reconnect_immutability_before_first_message_dual_writer_merge_and_orphan_cleanup(self):
        from subprocess import CompletedProcess

        with tempfile.TemporaryDirectory() as tmp:
            root, owner, env, docker, bstore, pstore = self._setup_env(Path(tmp))
            _bootstrap_tenant(root, 'alice', owner_state_dir=owner)
            _bootstrap_tenant(root, 'neighbor', owner_state_dir=owner)
            tenants.billing_enable(root, 'alice', amount=10, owner_state_dir=owner, offline=True)
            tenants.billing_enable(root, 'neighbor', amount=10, owner_state_dir=owner, offline=True)
            _configure_tenant_wechat_binding(root, 'alice', owner_id='wx-alice', bot_id='bot-alice', bot_token='btok-alice-1')
            _configure_tenant_wechat_binding(root, 'neighbor', owner_id='wx-neighbor', bot_id='bot-neighbor', bot_token='btok-neighbor-1')
            # Explicitly leave alice's DB wechat_sender EMPTY (before first message!)
            with mock.patch.object(tenants, '_run_cmd', side_effect=docker):
                tenants.apply_tenants(root, https_env_file=env, owner_state_dir=owner, skip_admission_check=True, skip_firewall_check=True)
                neighbor_sidecar_cid = docker.containers['pa-wechat-tenant-neighbor']['Id']

                # 1) Attempting to replace owner OR replace bot_id (same owner!) BEFORE first message MUST FAIL CLOSED!
                for label, bad_owner, bad_bot in (
                    ('change owner before first msg', 'wx-stranger', 'bot-stranger'),
                    ('change bot same owner before first msg', 'wx-alice', 'bot-alice-different'),
                ):
                    with self.subTest(case=label):
                        def bad_login(cmd, **kw):
                            sdir = Path(cmd[cmd.index('-v') + 1].split(':', 1)[0])
                            if 'login' in cmd and 'poll' not in cmd:
                                return CompletedProcess(cmd, 0, json.dumps({'ok': True, 'qr_url': 'https://weixin.qq.com/qr/x'}) + '\n', '')
                            _write_wechat_state_file(sdir, owner_id=bad_owner, bot_id=bad_bot, bot_token='btok-new-bad')
                            return CompletedProcess(cmd, 0, json.dumps({'ok': True, 'status': 'confirmed'}) + '\n', '')
                        docker.run_handler = bad_login
                        with self.assertRaisesRegex(tenants.TenantError, '已登记的微信身份'):
                            tenants.wechat_login_tenant(
                                root, 'alice', wait=True, timeout_s=30, owner_state_dir=owner,
                                skip_firewall_check=True, render_terminal=False,
                            )
                        # Original alice binding & neighbor sidecar untouched!
                        cur_state = json.loads((tenants.tenant_wechat_dir(root, 'alice') / 'state.json').read_text())
                        self.assertEqual(cur_state['account']['owner_id'], 'wx-alice')
                        self.assertEqual(cur_state['account']['bot_id'], 'bot-alice')
                        self.assertEqual(docker.containers['pa-wechat-tenant-neighbor']['Id'], neighbor_sidecar_cid)

                # 2) Valid reconnect stops ONLY alice's old sidecar BEFORE reading latest state.json under bridge.lock & merges cursor/contexts/outbox!
                w_a = tenants.tenant_wechat_dir(root, 'alice')
                _write_wechat_state_file(
                    w_a, owner_id='wx-alice', bot_id='bot-alice', bot_token='btok-alice-1',
                    cursor='cursor-latest-99', contexts={'wx-alice': {'token': 'ctx-99', 'received_at': 200}},
                    inbox={'m1': {'text': 'pending'}}, outbox={'d1': {'status': 'uncertain'}},
                )
                def good_relogin(cmd, **kw):
                    sdir = Path(cmd[cmd.index('-v') + 1].split(':', 1)[0])
                    if 'login' in cmd and 'poll' not in cmd:
                        return CompletedProcess(cmd, 0, json.dumps({'ok': True, 'qr_url': 'https://weixin.qq.com/qr/ok'}) + '\n', '')
                    _write_wechat_state_file(sdir, owner_id='wx-alice', bot_id='bot-alice', bot_token='btok-alice-refreshed')
                    return CompletedProcess(cmd, 0, json.dumps({'ok': True, 'status': 'confirmed'}) + '\n', '')
                docker.run_handler = good_relogin
                docker.events.clear()
                tenants.wechat_login_tenant(
                    root, 'alice', wait=True, timeout_s=30, owner_state_dir=owner,
                    skip_firewall_check=True, render_terminal=False,
                )
                # Verified alice's old sidecar was stopped while neighbor's sidecar stayed untouched!
                self.assertNotIn('pa-wechat-tenant-alice', docker.containers)
                self.assertEqual(docker.containers['pa-wechat-tenant-neighbor']['Id'], neighbor_sidecar_cid)
                merged = json.loads((w_a / 'state.json').read_text())
                self.assertEqual(merged['account']['bot_token'], 'btok-alice-refreshed')
                self.assertEqual(merged['cursor'], 'cursor-latest-99')
                self.assertEqual(merged['contexts']['wx-alice']['token'], 'ctx-99')
                self.assertEqual(merged['inbox']['m1']['text'], 'pending')
                self.assertEqual(merged['outbox']['d1']['status'], 'uncertain')

                # 3) Orphaned helper container cleanup removes ONLY verified wechat-bind-helper containers!
                docker.containers['orphan-helper'] = {
                    'Id': 'c' * 64,
                    'Config': {'Labels': {
                        'pa.managed_by': 'pa-tenants', 'pa.tenant_role': tenants.WECHAT_BIND_HELPER_LABEL_ROLE,
                        'pa.tenant_id': 'alice', 'pa.bind_session_id': 'wb' + '1' * 24,
                    }},
                    'State': {'Running': True},
                }
                docker.containers['unrelated-user'] = {
                    'Id': 'd' * 64,
                    'Config': {'Labels': {'pa.managed_by': 'other-app', 'pa.tenant_role': tenants.WECHAT_BIND_HELPER_LABEL_ROLE}},
                    'State': {'Running': True},
                }
                removed = tenants._cleanup_wechat_bind_helper_containers(docker_bin='docker')
                self.assertEqual(removed, 1)
                self.assertNotIn('orphan-helper', docker.containers)
                self.assertIn('unrelated-user', docker.containers)
                self.assertEqual(docker.containers['pa-wechat-tenant-neighbor']['Id'], neighbor_sidecar_cid)

    def test_five_crash_points_cancel_race_uncertain_pin_old_image_legacy_id_and_nonstarving_loop(self):
        from subprocess import CompletedProcess
        from server import payment_store as pstore_mod
        import time

        with tempfile.TemporaryDirectory() as tmp:
            root, owner, env, docker, bstore, pstore = self._setup_env(Path(tmp))
            _bootstrap_tenant(root, 'alice', owner_state_dir=owner)
            _bootstrap_tenant(root, 'legacy', owner_state_dir=owner)
            tenants.billing_enable(root, 'alice', amount=10, owner_state_dir=owner, offline=True)
            tenants.billing_enable(root, 'legacy', amount=10, owner_state_dir=owner, offline=True)

            # Simulate legacy tenant with empty instance_id in BOTH registry.json & billing_accounts!
            reg = tenants.load_registry(root)
            reg['tenants']['legacy']['instance_id'] = ''
            tenants.save_registry(root, reg)
            with closing(bstore._connect()) as conn, conn:
                conn.execute("UPDATE billing_accounts SET instance_id='' WHERE tenant_id='legacy'")

            with mock.patch.object(tenants, '_run_cmd', side_effect=docker), \
                 mock.patch.object(tenants, '_available_host_ram_mib', return_value=2048):
                tenants.apply_tenants(root, https_env_file=env, owner_state_dir=owner, skip_admission_check=True, skip_firewall_check=True)
                sync_res = tenants.pay_sync_capacity(root, provisioner_enabled=True, wechat_worker_enabled=True, offline=True)
                self.assertIn('legacy', sync_res['instance_backfill']['updated'])
                # Verify persistent instance_id was backfilled into registry, billing_accounts & tenant_auth_hashes!
                legacy_iid = tenants.load_registry(root)['tenants']['legacy']['instance_id']
                self.assertTrue(legacy_iid)
                self.assertEqual(bstore.usage_report('legacy')['accounts'][0]['instance_id'], legacy_iid)

                alice_tok = (tenants.tenant_config_dir(root, 'alice') / 'wechat_bind.token').read_text().strip()
                legacy_tok = (tenants.tenant_config_dir(root, 'legacy') / 'wechat_bind.token').read_text().strip()

                # A) Old pinned image without --pin-stdin fails BEFORE showing QR with image_upgrade_required!
                docker.image_supports_wechat = False
                s_old, sec_old = pstore.create_wechat_bind_session(
                    auth_mode='tenant', tenant_id='alice', tenant_token=alice_tok, client_ip='198.51.100.10',
                )
                c_old = pstore.claim_wechat_bind_session_lease('w-old', lease_seconds=90)
                tenants.process_wechat_bind_session(
                    root, c_old['session'], worker_id='w-old', https_env_file=env, owner_state_dir=owner,
                    skip_admission_check=True, skip_firewall_check=True, offline=True,
                )
                v_old = pstore.get_wechat_bind_session(s_old['session_id'], bind_secret=sec_old)
                self.assertEqual(v_old['status'], 'failed')
                self.assertEqual(v_old['error_code'], 'image_upgrade_required')
                self.assertEqual(v_old['qr_png_base64'], '')
                docker.image_supports_wechat = True

                # B) Uncertain PIN delivery NEVER auto-resends same PIN!
                pin_polls = []
                def uncertain_pin_flow(cmd, **kw):
                    sdir = Path(cmd[cmd.index('-v') + 1].split(':', 1)[0])
                    if 'login' in cmd and 'poll' not in cmd:
                        return CompletedProcess(cmd, 0, json.dumps({'ok': True, 'qr_url': 'https://weixin.qq.com/qr/pin-test'}) + '\n', '')
                    pin_polls.append(('--pin-stdin' in cmd, kw.get('input_text')))
                    if len(pin_polls) == 1:
                        return CompletedProcess(cmd, 0, json.dumps({'ok': True, 'status': 'need_verifycode'}) + '\n', '')
                    if len(pin_polls) == 2:
                        # PIN sent via stdin, then upstream times out (uncertain)!
                        self.assertEqual(kw.get('input_text'), '778899\n')
                        self.assertNotIn('778899', cmd)
                        return CompletedProcess(cmd, 1, '', 'simulated timeout')
                    # 3rd poll MUST NOT resend --pin-stdin!
                    self.assertNotIn('--pin-stdin', cmd)
                    self.assertIsNone(kw.get('input_text'))
                    _write_wechat_state_file(sdir, owner_id='wx-legacy-1', bot_id='bot-legacy-1', bot_token='btok-legacy-1')
                    return CompletedProcess(cmd, 0, json.dumps({'ok': True, 'status': 'confirmed'}) + '\n', '')

                docker.run_handler = uncertain_pin_flow
                s_pin, sec_pin = pstore.create_wechat_bind_session(
                    auth_mode='tenant', tenant_id='legacy', tenant_token=legacy_tok, client_ip='198.51.100.11',
                )
                c_pin = pstore.claim_wechat_bind_session_lease('w-pin', lease_seconds=90)
                # Submit PIN asynchronously once session hits need_pin
                def submit_pin_when_ready():
                    for _ in range(100):
                        st = pstore.get_wechat_bind_session(s_pin['session_id'], bind_secret=sec_pin)
                        if st['status'] == 'need_pin':
                            pstore.submit_wechat_bind_pin(s_pin['session_id'], bind_secret=sec_pin, pin='778899')
                            return
                        time.sleep(0.02)
                t_pin = threading.Thread(target=submit_pin_when_ready, daemon=True)
                t_pin.start()
                res_pin = tenants.process_wechat_bind_session(
                    root, c_pin['session'], worker_id='w-pin', https_env_file=env, owner_state_dir=owner,
                    skip_admission_check=True, skip_firewall_check=True, offline=True,
                )
                t_pin.join(timeout=5)
                self.assertEqual(res_pin['outcome'], 'completed')
                self.assertEqual(pin_polls, [(False, None), (True, '778899\n'), (False, None)])
                self.assertIn('pa-wechat-tenant-legacy', docker.containers)

                # C) Concurrent cancel BEFORE committing wins with ZERO disk/container mutation!
                def confirmed_alice(cmd, **kw):
                    sdir = Path(cmd[cmd.index('-v') + 1].split(':', 1)[0])
                    if 'login' in cmd and 'poll' not in cmd:
                        return CompletedProcess(cmd, 0, json.dumps({'ok': True, 'qr_url': 'https://weixin.qq.com/qr/alice'}) + '\n', '')
                    _write_wechat_state_file(sdir, owner_id='wx-alice-web', bot_id='bot-alice-web', bot_token='btok-alice-web')
                    return CompletedProcess(cmd, 0, json.dumps({'ok': True, 'status': 'confirmed'}) + '\n', '')
                docker.run_handler = confirmed_alice

                s_can, sec_can = pstore.create_wechat_bind_session(
                    auth_mode='tenant', tenant_id='alice', tenant_token=alice_tok, client_ip='198.51.100.12',
                )
                c_can = pstore.claim_wechat_bind_session_lease('w-can', lease_seconds=90)
                res_can = tenants.process_wechat_bind_session(
                    root, c_can['session'], worker_id='w-can', https_env_file=env, owner_state_dir=owner,
                    skip_admission_check=True, skip_firewall_check=True, offline=True,
                    test_hooks={'after_stage_confirmed': lambda sid, tid, sd: pstore.cancel_wechat_bind_session(sid, bind_secret=sec_can)},
                )
                self.assertEqual(res_can['outcome'], 'closed')
                self.assertFalse(tenants.load_registry(root)['tenants']['alice']['wechat_enabled'])
                self.assertFalse((tenants.tenant_wechat_dir(root, 'alice') / 'state.json').exists())
                self.assertNotIn('pa-wechat-tenant-alice', docker.containers)

                # D) Crash point 2: crash AFTER writing intent & state.json BEFORE save_registry -> normal apply recovers cleanly WITHOUT launching sidecar!
                s_c2, sec_c2 = pstore.create_wechat_bind_session(
                    auth_mode='tenant', tenant_id='alice', tenant_token=alice_tok, client_ip='198.51.100.13',
                )
                c_c2 = pstore.claim_wechat_bind_session_lease('w-c2', lease_seconds=90)
                class _SimCrash(RuntimeError):
                    pass
                with self.assertRaises(_SimCrash):
                    tenants.process_wechat_bind_session(
                        root, c_c2['session'], worker_id='w-c2', https_env_file=env, owner_state_dir=owner,
                        skip_admission_check=True, skip_firewall_check=True, offline=True,
                        test_hooks={'after_state_write': lambda *a: (_ for _ in ()).throw(_SimCrash('crash after state write'))},
                    )
                self.assertTrue(tenants._wechat_commit_intent_path(root, 'alice').is_file())
                tenants.apply_tenants(root, https_env_file=env, owner_state_dir=owner, skip_admission_check=True, skip_firewall_check=True, offline_billing=True)
                self.assertFalse(tenants._wechat_commit_intent_path(root, 'alice').exists())
                self.assertEqual(pstore.get_wechat_bind_session(s_c2['session_id'], bind_secret=sec_c2)['status'], 'failed')
                self.assertNotIn('pa-wechat-tenant-alice', docker.containers)
                self.assertFalse((tenants.tenant_wechat_dir(root, 'alice') / 'state.json').exists())

                # E) Crash point 3: crash AFTER save_registry BEFORE apply -> recovery runs apply ONCE and finishes as completed!
                s_c3, sec_c3 = pstore.create_wechat_bind_session(
                    auth_mode='tenant', tenant_id='alice', tenant_token=alice_tok, client_ip='198.51.100.14',
                )
                c_c3 = pstore.claim_wechat_bind_session_lease('w-c3', lease_seconds=90)
                with self.assertRaises(_SimCrash):
                    tenants.process_wechat_bind_session(
                        root, c_c3['session'], worker_id='w-c3', https_env_file=env, owner_state_dir=owner,
                        skip_admission_check=True, skip_firewall_check=True, offline=True,
                        test_hooks={'after_registry_save': lambda *a: (_ for _ in ()).throw(_SimCrash('crash after registry save'))},
                    )
                # While intent is pending in committing, user cancel MUST get 409!
                with self.assertRaises(pstore_mod.PaymentConflictError) as e_com:
                    pstore.cancel_wechat_bind_session(s_c3['session_id'], bind_secret=sec_c3)
                self.assertEqual(e_com.exception.code, 'bind_committing')
                rec3 = tenants.recover_wechat_commit_intents(
                    root, https_env_file=env, owner_state_dir=owner, skip_admission_check=True, skip_firewall_check=True, offline=True,
                )
                self.assertTrue(rec3['applied'])
                self.assertEqual(pstore.get_wechat_bind_session(s_c3['session_id'], bind_secret=sec_c3)['status'], 'completed')
                self.assertIn('pa-wechat-tenant-alice', docker.containers)
                self.assertFalse(tenants._wechat_commit_intent_path(root, 'alice').exists())

                # F) Crash point 4: intent left after apply already succeeded -> recovery finishes directly WITHOUT duplicate apply!
                s_c4, sec_c4 = pstore.create_wechat_bind_session(
                    auth_mode='tenant', tenant_id='alice', tenant_token=alice_tok, client_ip='198.51.100.15',
                )
                c_c4 = pstore.claim_wechat_bind_session_lease('w-c4', lease_seconds=90)
                pstore.begin_wechat_bind_commit(s_c4['session_id'], worker_id='w-c4', lease_gen=c_c4['session']['lease_gen'])
                cur_a = tenants.load_registry(root)['tenants']['alice']
                tenants._write_wechat_commit_intent(tenants._wechat_commit_intent_path(root, 'alice'), {
                    'version': 1, 'session_id': s_c4['session_id'], 'tenant_id': 'alice',
                    'instance_id': cur_a['instance_id'], 'worker_id': 'w-c4', 'lease_gen': c_c4['session']['lease_gen'],
                    'from_wechat_revision': cur_a['wechat_revision'] - 1, 'target_wechat_revision': cur_a['wechat_revision'],
                    'prev_wechat_enabled': True, 'created_at': tenants.utc_now_iso(),
                })
                before_applies = docker.apply_count
                rec4 = tenants.recover_wechat_commit_intents(
                    root, https_env_file=env, owner_state_dir=owner, skip_admission_check=True, skip_firewall_check=True, offline=True,
                )
                self.assertFalse(rec4['applied'])
                self.assertEqual(docker.apply_count, before_applies)
                self.assertEqual(pstore.get_wechat_bind_session(s_c4['session_id'], bind_secret=sec_c4)['status'], 'completed')

                # G) First-bind apply failure rolls back registry & removes bridge.token so later normal apply NEVER starts failed bind!
                _bootstrap_tenant(root, 'carol', owner_state_dir=owner)
                tenants.billing_enable(root, 'carol', amount=10, owner_state_dir=owner, offline=True)
                tenants.apply_tenants(root, https_env_file=env, owner_state_dir=owner, skip_admission_check=True, skip_firewall_check=True)
                tenants.pay_sync_capacity(root, provisioner_enabled=True, wechat_worker_enabled=True, offline=True)
                carol_tok = (tenants.tenant_config_dir(root, 'carol') / 'wechat_bind.token').read_text().strip()
                def confirmed_carol(cmd, **kw):
                    sdir = Path(cmd[cmd.index('-v') + 1].split(':', 1)[0])
                    if 'login' in cmd and 'poll' not in cmd:
                        return CompletedProcess(cmd, 0, json.dumps({'ok': True, 'qr_url': 'https://weixin.qq.com/qr/carol'}) + '\n', '')
                    _write_wechat_state_file(sdir, owner_id='wx-carol-web', bot_id='bot-carol-web', bot_token='btok-carol-web')
                    return CompletedProcess(cmd, 0, json.dumps({'ok': True, 'status': 'confirmed'}) + '\n', '')
                docker.run_handler = confirmed_carol
                docker.fail_next_apply_wechat = True
                s_rb, sec_rb = pstore.create_wechat_bind_session(
                    auth_mode='tenant', tenant_id='carol', tenant_token=carol_tok, client_ip='198.51.100.16',
                )
                c_rb = pstore.claim_wechat_bind_session_lease('w-rb', lease_seconds=90)
                res_rb = tenants.process_wechat_bind_session(
                    root, c_rb['session'], worker_id='w-rb', https_env_file=env, owner_state_dir=owner,
                    skip_admission_check=True, skip_firewall_check=True, offline=True,
                )
                self.assertFalse(res_rb['ok'])
                self.assertEqual(res_rb['outcome'], 'failed')
                self.assertEqual(pstore.get_wechat_bind_session(s_rb['session_id'], bind_secret=sec_rb)['status'], 'failed')
                self.assertFalse(tenants.load_registry(root)['tenants']['carol']['wechat_enabled'])
                self.assertFalse((tenants.tenant_config_dir(root, 'carol') / 'bridge.token').exists())
                self.assertFalse((tenants.tenant_runtime_dir(root, 'carol') / 'bridge.token').exists())
                # Subsequent normal apply MUST NOT start carol's sidecar!
                tenants.apply_tenants(root, https_env_file=env, owner_state_dir=owner, skip_admission_check=True, skip_firewall_check=True)
                self.assertNotIn('pa-wechat-tenant-carol', docker.containers)

                # H) Non-starving provision_loop: while a WeChat bind worker is blocked in a long-poll, heartbeat + order provisioning + review notification ALL proceed!
                long_poll_started = threading.Event()
                long_poll_release = threading.Event()
                def blocking_bind_flow(cmd, **kw):
                    if 'login' in cmd and 'poll' not in cmd:
                        return CompletedProcess(cmd, 0, json.dumps({'ok': True, 'qr_url': 'https://weixin.qq.com/qr/slow'}) + '\n', '')
                    long_poll_started.set()
                    long_poll_release.wait(timeout=5.0)
                    return CompletedProcess(cmd, 0, json.dumps({'ok': True, 'status': 'expired'}) + '\n', '')
                docker.run_handler = blocking_bind_flow

                s_slow, _ = pstore.create_wechat_bind_session(
                    auth_mode='tenant', tenant_id='carol', tenant_token=carol_tok, client_ip='198.51.100.17',
                )
                # Queue a paid order AND a manual-QR review alert simultaneously!
                paid_o, _ = pstore.create_order(order_type='new_tenant', plan_id='starter-30d', client_ip='198.51.100.18')
                pstore.approve_manual_order(paid_o['order_id'], receipt_ref='REF-NONSTARVE-1', amount_cents=1490)
                rev_o, rev_sec = pstore.create_order(order_type='new_tenant', plan_id='starter-30d', client_ip='198.51.100.19')
                pstore.request_manual_review(rev_o['order_id'], order_secret=rev_sec)

                sent_reviews = []
                loop_stop = threading.Event()
                t0 = time.monotonic()
                loop_res = tenants.provision_loop(
                    root, interval_seconds=1.0, max_iterations=2, stop_event=loop_stop,
                    https_env_file=env, owner_state_dir=owner, skip_admission_check=True, skip_firewall_check=True,
                    offline=True, verify_mcp_fn=lambda *a: None,
                    offline_sender=lambda *, order_id, text: (sent_reviews.append(order_id), {'ok': True, 'notification_id': 'sn-' + '1' * 32, 'status': 'queued'})[1],
                )
                elapsed = time.monotonic() - t0
                self.assertTrue(long_poll_started.wait(timeout=3.0))
                self.assertEqual(loop_res['dispatched_wechat_binds'], 1)
                self.assertEqual(loop_res['provisioned_count'], 1)
                self.assertEqual(loop_res['dispatched_reviews'], 1)
                self.assertIn(rev_o['order_id'], sent_reviews)
                self.assertLess(elapsed, 4.0)
                long_poll_release.set()
                loop_stop.set()
                for worker in threading.enumerate():
                    if worker.name == 'pa-wx-bind-' + s_slow['session_id'][:10]:
                        worker.join(timeout=5.0)
                        self.assertFalse(worker.is_alive())


if __name__ == '__main__':
    unittest.main()
