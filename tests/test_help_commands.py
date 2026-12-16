"""Offline acceptance & boundary tests for global /help (/帮助) commands (PA-131)."""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
import io
import json
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from bridge.tests.test_bridge import ACCOUNT, FakeAPI, FakeBackend, NOW, incoming
from bridge.wechat_bridge import Bridge, BridgeScheduler, StateStore, is_recovery_command
from ops import feature_guard
from tests.test_memory_atomic_boundaries import http_socketpair_call
from server import help_commands
from server.agent import Agent, ModelError
from server.harnesses import Harnesses
from server.http_server import Application, Handler, provision_mcp_token
from server.store import Store

ROOT = Path(__file__).resolve().parent.parent


class _CountingBrokenModel:
    def __init__(self):
        self.calls = 0

    def __call__(self, *args, **kwargs):
        self.calls += 1
        raise ModelError('upstream_down', kind='connection')


class _CountingEchoModel:
    def __init__(self):
        self.calls = 0

    def __call__(self, *args, **kwargs):
        self.calls += 1
        return {'reply': '普通模型回复', 'actions': []}


def _make_harnesses(state_dir: Path, store: Store) -> Harnesses:
    def _get(k):
        row = store.db.execute('SELECT value FROM meta WHERE key=?', (k,)).fetchone()
        return row['value'] if row else None

    def _set(k, v):
        with store.transaction():
            store.db.execute(
                'INSERT INTO meta VALUES (?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value', (k, v),
            )

    return Harnesses(state_dir, _get, _set, transaction=store.transaction, read_connection=store.read_connection)


class TestHelpCommandParsingAndTopics(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.state = Path(self.tmp.name)

    def test_aliases_all_eight_topics_case_insensitivity_and_counterexamples(self):
        store = Store(self.state / 'host.sqlite3')
        self.addCleanup(store.close)
        harnesses = _make_harnesses(self.state, store)
        model = _CountingEchoModel()
        agent = Agent(store, demo=False)
        agent.harnesses = harnesses
        agent.mode = 'model'
        agent.base = 'https://example.invalid/v1'
        agent.model = 'stub-model'
        agent.key = 'stub-key'
        agent._request_model = model

        # 1) /help and /帮助 (case & whitespace variants) return identical home menu
        h_en = agent.chat('/help', 'h-1', channel='wechat:owner', standalone_text=True)
        h_zh = agent.chat('/帮助', 'h-2', channel='wechat:owner', standalone_text=True)
        h_up = agent.chat('  /HELP\t', 'h-3', channel='wechat:owner', standalone_text=True)
        self.assertEqual(h_en['reply'], h_zh['reply'])
        self.assertEqual(h_en['reply'], h_up['reply'])
        self.assertEqual(h_en['items'], [])
        self.assertNotIn('control_turn', h_en)
        self.assertEqual(model.calls, 0)
        for topic in ('memory', 'daily', 'proactive', 'watch', 'moa', 'feature', 'harness', 'feedback'):
            self.assertIn(f'/help {topic}', h_en['reply'])

        # 2) All 8 topics via English, uppercase, tabs, /帮助, and Chinese aliases
        alias_pairs = (
            ('memory', 'MEMORY', '记忆'),
            ('daily', 'Daily', '待办'),
            ('proactive', 'PROACTIVE', '主动'),
            ('watch', 'WaTcH', '盯盘'),
            ('moa', 'MOA', '多代理'),
            ('feature', 'Feature', '开发'),
            ('harness', 'HARNESS', '引擎'),
            ('feedback', 'FEEDBACK', '反馈'),
        )
        for idx, (canon, mixed, zh_alias) in enumerate(alias_pairs):
            r1 = agent.chat(f'/help {canon}', f't-{idx}-a', channel='wechat:owner', standalone_text=True)
            r2 = agent.chat(f'/HELP\t{mixed}', f't-{idx}-b', channel='wechat:owner', standalone_text=True)
            r3 = agent.chat(f'/帮助 {zh_alias}', f't-{idx}-c', channel='wechat:owner', standalone_text=True)
            self.assertEqual(r1['reply'], r2['reply'])
            self.assertEqual(r1['reply'], r3['reply'])
            self.assertNotEqual(r1['reply'], help_commands.UNKNOWN_TOPIC_REPLY)
            self.assertNotEqual(r1['reply'], help_commands.INVALID_SYNTAX_REPLY)
            if canon == 'memory':
                self.assertNotIn('/memory', r1['reply'])
            if canon == 'daily':
                self.assertNotIn('/daily', r1['reply'])

        # 3) Unknown topic, multi-arg, multiline nested command, slash-prefixed arg -> fixed reply, zero echo/side effects
        hostile_inputs = (
            ('/help xyz999', help_commands.UNKNOWN_TOPIC_REPLY, 'xyz999'),
            ('/help watch extra_arg_secret', help_commands.INVALID_SYNTAX_REPLY, 'extra_arg_secret'),
            ('/help watch\n/feature deploy F-001', help_commands.INVALID_SYNTAX_REPLY, 'F-001'),
            ('/帮助\n/feedback injected_secret_note', help_commands.INVALID_SYNTAX_REPLY, 'injected_secret_note'),
            ('/help /feature', help_commands.INVALID_SYNTAX_REPLY, '/feature'),
        )
        for idx, (msg_text, expected_reply, forbidden_echo) in enumerate(hostile_inputs):
            res = agent.chat(msg_text, f'bad-{idx}', channel='wechat:owner', standalone_text=True)
            self.assertEqual(res['reply'], expected_reply, msg_text)
            self.assertNotIn(forbidden_echo, res['reply'])
        self.assertEqual(model.calls, 0)
        self.assertEqual(store.list_feedback(), [])
        self.assertEqual(store.list_feature_jobs(), [])
        self.assertEqual(store.list_moa_jobs(), [])

        # 4) Verify /moa list works cleanly (no NameError regression)
        moa_list = agent.chat('/moa list', 'moa-list-1', channel='wechat:owner', standalone_text=True)
        self.assertIn('MOA', moa_list['reply'])
        self.assertEqual(model.calls, 0)

        # 5) False-positive counterexamples MUST follow ordinary chat path (model IS invoked)
        for idx, normal_msg in enumerate(('/helpful', '请解释 /help', '帮助', '你好\n/help')):
            before = model.calls
            res = agent.chat(normal_msg, f'norm-{idx}', channel='wechat:owner', standalone_text=True)
            self.assertEqual(model.calls, before + 1, f'{normal_msg!r} should go to ordinary chat')
            self.assertEqual(res['reply'], '普通模型回复')


class TestHelpHostTenantAndRoleBoundaries(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)

    def test_host_vs_tenant_isolation_no_secret_leak_and_role_boundaries(self):
        host_dir = self.root / 'host'
        tenant_dir = self.root / 'tenant'
        host_dir.mkdir()
        tenant_dir.mkdir()

        host_app = Application(host_dir, demo=True)
        self.addCleanup(host_app.close)
        # Plant sentinels across config, feedback, items, memories, and diagnostics
        sentinels = (
            'SENTINEL_FEEDBACK_9911',
            'SENTINEL_MODEL_URL_8822',
            'SENTINEL_DIAG_LOG_7733',
            'SENTINEL_MEM_6644',
        )
        raw_fb, _ = host_app.store.ingest('debug', 'fb-src', '反馈来源')
        host_app.store.add_feedback(raw_fb['id'], sentinels[0], harness='default')
        host_app.store.add_memory(raw_fb['id'], sentinels[3], topic='other')
        host_app.store.create_feature_job(raw_fb['id'], 'debug', sentinels[2])
        host_app.meta_set('model_url', f'https://example.invalid/{sentinels[1]}')

        # Host without harnesses vs with harnesses
        host_no_h = Agent(host_app.store, demo=True)
        home_no_h = host_no_h.chat('/help', 'nh-1', channel='wechat:owner', standalone_text=True)['reply']
        self.assertNotIn('/help harness', home_no_h)
        self.assertEqual(
            host_no_h.chat('/help harness', 'nh-2', channel='wechat:owner', standalone_text=True)['reply'],
            help_commands.UNKNOWN_TOPIC_REPLY,
        )

        # Host with harnesses (default Application)
        host_home = host_app.agent.chat('/help', 'hh-1', channel='wechat:owner', standalone_text=True)['reply']
        self.assertIn('/help harness', host_home)
        for topic in ('memory', 'daily', 'proactive', 'watch', 'moa', 'feature', 'harness', 'feedback', 'unknown_xyz'):
            out = host_app.agent.chat(f'/help {topic}', f'ht-{topic}', channel='wechat:owner', standalone_text=True)['reply']
            for s in sentinels:
                self.assertNotIn(s, out)
            self.assertNotIn('Lightsail', out)
            self.assertNotIn('AWS', out)

        # Isolated tenant mode
        policy_file = tenant_dir / 'mcp_policy.json'
        policy_file.write_text(json.dumps({
            'grants': ['chat'],
            'allowed_origins': [],
            'allow_admin_access': False,
            'external_model_target': 'default',
            'max_concurrency': 2,
        }), encoding='utf-8')
        policy_file.chmod(0o600)
        tenant_app = Application(
            tenant_dir, demo=True, tenant_mode=True, tenant_id='tenant-help-test', allow_tenant_bootstrap=True,
        )
        self.addCleanup(tenant_app.close)
        tenant_home = tenant_app.agent.chat('/help', 'th-1', channel='wechat:owner', standalone_text=True)['reply']
        for pub in ('memory', 'daily', 'proactive', 'watch'):
            self.assertIn(f'/help {pub}', tenant_home)
        for hidden in ('moa', 'feature', 'harness', 'feedback', 'Lightsail', 'AWS'):
            self.assertNotIn(hidden, tenant_home)

        tenant_unknown = tenant_app.agent.chat('/help random_unknown_topic', 'tu-0', channel='wechat:owner', standalone_text=True)['reply']
        self.assertEqual(tenant_unknown, help_commands.UNKNOWN_TOPIC_REPLY)
        for idx, hidden_tok in enumerate(('moa', 'feature', 'harness', 'feedback', '多代理', '开发', '引擎', '反馈')):
            hidden_reply = tenant_app.agent.chat(
                f'/help {hidden_tok}', f'tu-{idx + 1}', channel='wechat:owner', standalone_text=True,
            )['reply']
            self.assertEqual(hidden_reply, tenant_unknown, f'tenant /help {hidden_tok} must match unknown topic')

        # HTTP role boundaries: paired device vs admin vs anon vs metrics vs runner vs MCP
        srv = SimpleNamespace(app=host_app)
        code = host_app.issue_pair()
        st_pair, _, pair_body = http_socketpair_call(
            Handler, srv, 'POST', '/api/pair',
            body={'code': code},
        )
        self.assertEqual(st_pair, 200, pair_body)
        device_token = json.loads(pair_body)['token']
        admin_token = host_app.admin_token
        runner_token = host_app.ensure_runner_token()
        metrics_token = host_app.ensure_metrics_token()
        _, mcp_token, _ = provision_mcp_token(
            host_dir,
            extra_forbidden_tokens=(admin_token, runner_token, metrics_token),
        )
        host_app.mcp_token = mcp_token

        st_dev, _, dev_body = http_socketpair_call(
            Handler, srv, 'POST', '/api/chat',
            headers={'Authorization': f'Bearer {device_token}'},
            body={'text': '/help watch', 'message_id': 'dev-help-1'},
        )
        self.assertEqual(st_dev, 200, dev_body)
        st_adm, _, adm_body = http_socketpair_call(
            Handler, srv, 'POST', '/api/chat',
            headers={'Authorization': f'Bearer {admin_token}'},
            body={'text': '/help watch', 'message_id': 'adm-help-1'},
        )
        self.assertEqual(st_adm, 200, adm_body)
        self.assertEqual(json.loads(dev_body)['reply'], json.loads(adm_body)['reply'])

        # Paired device still CANNOT execute privileged /watch run or /proactive run
        st_dw, _, dw_body = http_socketpair_call(
            Handler, srv, 'POST', '/api/chat',
            headers={'Authorization': f'Bearer {device_token}'},
            body={'text': '/watch run', 'message_id': 'dev-watch-run'},
        )
        self.assertEqual(st_dw, 200)
        self.assertIn('权限不足', json.loads(dw_body)['reply'])
        st_dp, _, dp_body = http_socketpair_call(
            Handler, srv, 'POST', '/api/chat',
            headers={'Authorization': f'Bearer {device_token}'},
            body={'text': '/proactive run', 'message_id': 'dev-pro-run'},
        )
        self.assertEqual(st_dp, 200)
        self.assertIn('管理员', json.loads(dp_body)['reply'])

        # Anonymous, metrics, runner, MCP cannot enter /api/chat via /help
        for tok, expected_st in ((None, 401), (metrics_token, 401), (runner_token, 403), (mcp_token, 403)):
            hdrs = {'Authorization': f'Bearer {tok}'} if tok else {}
            st, _, _ = http_socketpair_call(
                Handler, srv, 'POST', '/api/chat',
                headers=hdrs,
                body={'text': '/help', 'message_id': f'deny-{expected_st}'},
            )
            self.assertEqual(st, expected_st)

        # MCP also cannot enter /api/messages
        st_mcp_msg, _, _ = http_socketpair_call(
            Handler, srv, 'POST', '/api/messages',
            headers={'Authorization': f'Bearer {mcp_token}'},
            body={'channel': 'wechat', 'sender_id': 'o', 'message_id': 'm1', 'text': '/help', 'standalone_text': True},
        )
        self.assertEqual(st_mcp_msg, 403)


class TestHelpWeChatRecoveryIdempotencyAndZeroPollution(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.state = Path(self.tmp.name)

    def test_wechat_envelopes_first_bind_recovery_lane_and_offline_availability(self):
        # 1) First-bind, replay, subsequent bind, quoted/forwarded/voice/item_id, pending_file_import, broken model
        app_dir = self.state / 'app'
        app_dir.mkdir()
        app = Application(app_dir, demo=True)
        self.addCleanup(app.close)
        broken = _CountingBrokenModel()
        app.agent.mode = 'model'
        app.agent.base = 'https://example.invalid/v1'
        app.agent.model = 'stub-model'
        app.agent.key = 'stub-key'
        app.agent._request_model = broken

        # Unbound first message /help -> binds owner AND returns first-bind notice atomically
        first = app.receive({
            'channel': 'wechat', 'sender_id': 'owner-wx', 'message_id': 'bind-help-1',
            'text': '/help', 'standalone_text': True,
        })
        self.assertEqual(first['reply'], help_commands.UNAUTHORIZED_HELP_REPLY)
        self.assertFalse(first['replayed'])
        self.assertEqual(app.meta_get('wechat_sender'), 'owner-wx')

        # Replaying exact same first-bind message_id MUST still return first-bind notice (replayed=True)
        first_replay = app.receive({
            'channel': 'wechat', 'sender_id': 'owner-wx', 'message_id': 'bind-help-1',
            'text': '/help', 'standalone_text': True,
        })
        self.assertEqual(first_replay['reply'], help_commands.UNAUTHORIZED_HELP_REPLY)
        self.assertTrue(first_replay['replayed'])

        # New message_id after bind -> shows full menu even though model is broken!
        second = app.receive({
            'channel': 'wechat', 'sender_id': 'owner-wx', 'message_id': 'bound-help-2',
            'text': '/帮助', 'standalone_text': True,
        })
        self.assertIn('助手使用指南', second['reply'])
        self.assertFalse(second['replayed'])
        self.assertEqual(broken.calls, 0)

        # Stranger rejected
        with self.assertRaises(PermissionError):
            app.receive({
                'channel': 'wechat', 'sender_id': 'stranger-wx', 'message_id': 'stranger-1',
                'text': '/help', 'standalone_text': True,
            })

        # Quoted / forwarded (standalone_text=False), voice, and item_id -> UNAUTHORIZED_HELP_REPLY
        quoted = app.receive({
            'channel': 'wechat', 'sender_id': 'owner-wx', 'message_id': 'quoted-1',
            'text': '/help', 'standalone_text': False,
        })
        self.assertEqual(quoted['reply'], help_commands.UNAUTHORIZED_HELP_REPLY)
        voice = app.receive({
            'channel': 'wechat', 'sender_id': 'owner-wx', 'message_id': 'voice-1',
            'text': '/help', 'standalone_text': False, 'input_modality': 'voice', 'standalone_voice': True,
        })
        self.assertEqual(voice['reply'], help_commands.UNAUTHORIZED_HELP_REPLY)

        raw_item_src, _ = app.store.ingest('debug', 'it-src', '待办源')
        item = app.store.create_item(raw_item_src['id'], '跟进报价')
        with_item = app.agent.chat('/help', 'item-help-1', channel='debug', item_id=item['id'])
        self.assertEqual(with_item['reply'], help_commands.UNAUTHORIZED_HELP_REPLY)

        # Earlier pending file import MUST NOT block current standalone text /help
        with_pending_file = app.receive({
            'channel': 'wechat', 'sender_id': 'owner-wx', 'message_id': 'pending-file-help',
            'text': '/help watch', 'standalone_text': True, 'pending_file_import': True,
        })
        self.assertIn('跟踪公开动态', with_pending_file['reply'])
        self.assertEqual(broken.calls, 0)

        # Demo mode also zero model calls
        demo_store = Store(self.state / 'demo.sqlite3')
        self.addCleanup(demo_store.close)
        demo_agent = Agent(demo_store, demo=True)
        demo_spy = _CountingEchoModel()
        demo_agent._request_model = demo_spy
        demo_res = demo_agent.chat('/help', 'demo-h-1', channel='wechat:owner', standalone_text=True)
        self.assertIn('助手使用指南', demo_res['reply'])
        self.assertEqual(demo_spy.calls, 0)

        # 2) Bridge envelope checks: group/stranger filtered, recovery lane bypasses blocked normal chat!
        self.assertTrue(is_recovery_command({'standalone_text': True, 'text': '/help'}))
        self.assertTrue(is_recovery_command({'standalone_text': True, 'text': '/帮助 watch'}))
        self.assertFalse(is_recovery_command({'standalone_text': False, 'text': '/help'}))
        self.assertFalse(is_recovery_command({'standalone_text': True, 'text': '/help watch\n/feature deploy F-001'}))
        self.assertFalse(is_recovery_command({'standalone_text': True, 'text': '/help watch extra'}))

        b_store = StateStore(self.state / 'bridge_state')
        api = FakeAPI()
        backend = FakeBackend()
        bridge = Bridge(b_store, api, backend, clock=lambda: float(NOW))
        bridge.state['account'] = dict(ACCOUNT)
        bridge.state['contexts']['owner-1'] = {'token': 'ctx', 'received_at': NOW}
        bridge.save()

        # Stranger & group messages ignored by Bridge ingest
        stranger_msg = incoming(sender='stranger-99', mid='s-1', created=NOW)
        stranger_msg['item_list'][0]['text_item']['text'] = '/help'
        group_msg = incoming(sender='owner-1', mid='g-1', created=NOW)
        group_msg['group_id'] = 'room@chatroom'
        group_msg['item_list'][0]['text_item']['text'] = '/help'
        # Quoted / forwarded messages get standalone_text=False
        quoted_msg = incoming(sender='owner-1', mid='q-1', created=NOW)
        quoted_msg['item_list'][0]['text_item']['text'] = '/help'
        quoted_msg['item_list'][0]['ref_msg'] = {'message_id': 'old'}
        api.batch['msgs'] = [stranger_msg, group_msg, quoted_msg]
        api.batch['get_updates_buf'] = 'c-filter'
        bridge.poll_messages()
        self.assertNotIn('bot-1:s-1', bridge.state['inbox'])
        self.assertNotIn('bot-1:g-1', bridge.state['inbox'])
        self.assertIn('bot-1:q-1', bridge.state['inbox'])
        self.assertFalse(bridge.state['inbox']['bot-1:q-1']['standalone_text'])
        self.assertFalse(is_recovery_command(bridge.state['inbox']['bot-1:q-1']))
        del bridge.state['inbox']['bot-1:q-1']

        entered_slow = threading.Event()
        release_slow = threading.Event()

        def gated_backend(record):
            if record['id'] == 'bot-1:slow-normal':
                entered_slow.set()
                self.assertTrue(release_slow.wait(timeout=5))
                return '普通长任务完成'
            if record['text'].strip() == '/帮助':
                return help_commands.format_help_home()
            return '普通回复'

        backend.message = gated_backend
        slow_msg = incoming(mid='slow-normal', created=NOW + 1)
        slow_msg['item_list'][0]['text_item']['text'] = '帮我慢慢分析一下'
        api.batch['msgs'] = [slow_msg]
        api.batch['get_updates_buf'] = 'c-slow'
        bridge.poll_messages()

        help_msg = incoming(mid='help-fast', created=NOW + 2)
        help_msg['item_list'][0]['text_item']['text'] = '/帮助'
        api.batch['msgs'] = [help_msg]
        api.batch['get_updates_buf'] = 'c-help'

        scheduler = BridgeScheduler(bridge, respect_backoff=True)
        self.addCleanup(scheduler.close)
        try:
            scheduler.step(poll_sync=True)
            self.assertTrue(entered_slow.wait(timeout=3))
            api.batch['msgs'] = []
            deadline = time.monotonic() + 3.0
            while bridge.state['inbox']['bot-1:help-fast']['status'] != 'sent' and time.monotonic() < deadline:
                scheduler.step(poll_sync=True)
                time.sleep(0.01)
            # BEFORE releasing slow normal chat, /帮助 MUST already be delivered!
            self.assertFalse(release_slow.is_set())
            self.assertEqual(bridge.state['inbox']['bot-1:help-fast']['status'], 'sent')
            self.assertEqual(bridge.state['inbox']['bot-1:slow-normal']['status'], 'pending')
            sent_texts = [s[1] for s in api.sent]
            self.assertTrue(any('助手使用指南' in t for t in sent_texts))
            self.assertNotIn('普通长任务完成', sent_texts)

            release_slow.set()
            deadline = time.monotonic() + 3.0
            while bridge.state['inbox']['bot-1:slow-normal']['status'] != 'sent' and time.monotonic() < deadline:
                scheduler.step(poll_sync=True)
                time.sleep(0.01)
            self.assertEqual(bridge.state['inbox']['bot-1:slow-normal']['status'], 'sent')
        finally:
            release_slow.set()

    def test_idempotency_concurrency_restart_crash_boundary_and_privilege_replay(self):
        app_dir = self.state / 'idem'
        app_dir.mkdir()
        app = Application(app_dir, demo=True)

        # 1) Crash during first-bind commit rolls back BOTH binding and receipt cleanly
        orig_finish = app.store.finish
        def boom_finish(*args, **kwargs):
            raise RuntimeError('simulated_crash_during_bind_commit')

        with patch.object(app.store, 'finish', side_effect=boom_finish):
            with self.assertRaises(RuntimeError):
                app.receive({
                    'channel': 'wechat', 'sender_id': 'owner-crash', 'message_id': 'fb-crash-1',
                    'text': '/help', 'standalone_text': True,
                })
        self.assertIsNone(app.meta_get('wechat_sender'))
        self.assertEqual(app.store.db.execute('SELECT COUNT(*) FROM messages').fetchone()[0], 0)

        # Retry after crash succeeds atomically with first-bind notice
        app.store.finish = orig_finish
        r_bind = app.receive({
            'channel': 'wechat', 'sender_id': 'owner-crash', 'message_id': 'fb-crash-1',
            'text': '/help', 'standalone_text': True,
        })
        self.assertEqual(r_bind['reply'], help_commands.UNAUTHORIZED_HELP_REPLY)
        self.assertFalse(r_bind['replayed'])
        self.assertEqual(app.meta_get('wechat_sender'), 'owner-crash')

        # 2) Concurrent same-ID /help requests -> 1 row, 1 finished result, identical reply, replays flagged
        def call_help(_i):
            return app.receive({
                'channel': 'wechat', 'sender_id': 'owner-crash', 'message_id': 'conc-help-1',
                'text': '/help watch', 'standalone_text': True,
            })

        with ThreadPoolExecutor(max_workers=6) as pool:
            results = list(pool.map(call_help, range(6)))
        self.assertEqual(len({r['reply'] for r in results}), 1)
        self.assertIn('跟踪公开动态', results[0]['reply'])
        self.assertEqual(sum(1 for r in results if not r['replayed']), 1)
        self.assertEqual(sum(1 for r in results if r['replayed']), 5)
        cnt = app.store.db.execute("SELECT COUNT(*) FROM messages WHERE external_id='conc-help-1'").fetchone()[0]
        self.assertEqual(cnt, 1)

        # 3) Same ID with different text rejected
        with self.assertRaises(ValueError):
            app.receive({
                'channel': 'wechat', 'sender_id': 'owner-crash', 'message_id': 'conc-help-1',
                'text': '/help daily', 'standalone_text': True,
            })

        # 4) Low-privilege (non-standalone) -> retried as standalone with SAME message_id stays UNAUTHORIZED_HELP_REPLY
        low = app.receive({
            'channel': 'wechat', 'sender_id': 'owner-crash', 'message_id': 'priv-esc-1',
            'text': '/help', 'standalone_text': False,
        })
        self.assertEqual(low['reply'], help_commands.UNAUTHORIZED_HELP_REPLY)
        self.assertFalse(low['replayed'])
        high_retry = app.receive({
            'channel': 'wechat', 'sender_id': 'owner-crash', 'message_id': 'priv-esc-1',
            'text': '/help', 'standalone_text': True,
        })
        self.assertEqual(high_retry['reply'], help_commands.UNAUTHORIZED_HELP_REPLY)
        self.assertTrue(high_retry['replayed'])

        # 5) Admin and paired device sharing same message_id on /api/chat -> identical safe reply + replay flag
        srv = SimpleNamespace(app=app)
        code = app.issue_pair()
        _, _, pb = http_socketpair_call(Handler, srv, 'POST', '/api/pair', body={'code': code})
        dev_tok = json.loads(pb)['token']
        st1, _, b1 = http_socketpair_call(
            Handler, srv, 'POST', '/api/chat',
            headers={'Authorization': f'Bearer {dev_tok}'},
            body={'text': '/help proactive', 'message_id': 'shared-dbg-1'},
        )
        st2, _, b2 = http_socketpair_call(
            Handler, srv, 'POST', '/api/chat',
            headers={'Authorization': f'Bearer {app.admin_token}'},
            body={'text': '/help proactive', 'message_id': 'shared-dbg-1'},
        )
        self.assertEqual((st1, st2), (200, 200))
        d1, d2 = json.loads(b1), json.loads(b2)
        self.assertEqual(d1['reply'], d2['reply'])
        self.assertFalse(d1['replayed'])
        self.assertTrue(d2['replayed'])

        # 6) Restart durability: re-open Application on same state dir and replay conc-help-1
        app.close()
        app2 = Application(app_dir, demo=True)
        self.addCleanup(app2.close)
        after_restart = app2.receive({
            'channel': 'wechat', 'sender_id': 'owner-crash', 'message_id': 'conc-help-1',
            'text': '/help watch', 'standalone_text': True,
        })
        self.assertEqual(after_restart['reply'], results[0]['reply'])
        self.assertTrue(after_restart['replayed'])

    def test_81_consecutive_helps_never_pollute_history_memory_proactive_or_activity(self):
        app_dir = self.state / 'pollute'
        app_dir.mkdir()
        t0 = datetime(2026, 12, 2, 1, 0, 0, tzinfo=timezone.utc)
        now_box = [t0]
        app = Application(app_dir, demo=True)
        self.addCleanup(app.close)
        app.agent.now = lambda: now_box[0]
        for target in ('server.store.now_iso', 'server.http_server.now_iso'):
            fake_clock = patch(target, side_effect=lambda: now_box[0].isoformat(timespec='seconds'))
            fake_clock.start()
            self.addCleanup(fake_clock.stop)

        def request(method, path, body=None):
            status, _, response = http_socketpair_call(
                Handler, SimpleNamespace(app=app), method, path,
                headers={'Authorization': f'Bearer {app.admin_token}'}, body=body,
            )
            self.assertEqual(status, 200, response)
            return json.loads(response)

        # Fill the default 100-turn window so a LIMIT applied before filtering
        # would visibly remove earlier conversations from the HTTP response.
        with app.store.transaction():
            for i in range(100):
                row, _ = app.store.ingest('debug', f'past-{i}', f'既有对话 {i}')
                app.store.finish(row['id'], {'reply': f'既有答复 {i}'})

        # Bind owner and run 1 genuine normal conversation
        app.receive({
            'channel': 'wechat', 'sender_id': 'owner-p', 'message_id': 'bind-0',
            'text': '你好', 'standalone_text': True,
        })
        now_box[0] = t0 + timedelta(minutes=1)
        normal_text = '我喜欢喝美式咖啡，下周需要准备季度技术方案'
        app.receive({
            'channel': 'wechat', 'sender_id': 'owner-p', 'message_id': 'real-chat-1',
            'text': normal_text, 'standalone_text': True,
        })
        real_row = app.store.db.execute(
            "SELECT id, channel FROM messages WHERE external_id='real-chat-1'"
        ).fetchone()
        self.assertIsNotNone(real_row)
        real_msg_id, wx_channel = real_row['id'], real_row['channel']

        # Both topics match /help. A real owner follow-up at the end must trigger both.
        act_ready = app.store.create_proactive_action(
            topic_key='topic:help', kind='brief', tier='L1', status='ready',
            title='咖啡建议', result_text='顺手一提：附近有新开的精品咖啡店',
            dedupe_key='dk-ready-1', source_channel=wx_channel,
            now_iso=now_box[0].isoformat(timespec='seconds'),
        )
        act_sent = app.store.create_proactive_action(
            topic_key='topic:help', kind='brief', tier='L2', status='surfaced',
            title='季度方案', result_text='季度技术方案要点已整理',
            dedupe_key='dk-sent-1', source_channel=wx_channel,
            now_iso=now_box[0].isoformat(timespec='seconds'),
        )
        app.store.db.execute(
            """INSERT INTO proactive_deliveries(
                 id, action_id, topic_key, text, status, sent_at, engaged_at, created_at, updated_at
               ) VALUES (?,?,?,?,?,?,?,?,?)""",
            (
                'pd-sent-1', act_sent['id'], act_sent['topic_key'], '季度技术方案要点已整理', 'sent',
                now_box[0].isoformat(timespec='seconds'), None,
                now_box[0].isoformat(timespec='seconds'), now_box[0].isoformat(timespec='seconds'),
            ),
        )
        app.store.db.commit()

        # Snapshot all invariants BEFORE 81 consecutive help requests
        mem_ver_before = app.store.memory_context_version()
        activity_before = app.store.proactive_last_owner_activity()
        self.assertIsNotNone(activity_before)
        last_wx_before = app.meta_get('wechat_last_message_at')
        items_before = len(app.store.list_items())
        mems_before = len(app.store.list_memories())
        routines_before = len(app.store.list_routines())
        fb_before = len(app.store.list_feedback())
        history_before = request('GET', '/api/chat/history')['messages']
        self.assertEqual(len(history_before), 200)
        self.assertIn(normal_text, [m['text'] for m in history_before])
        state_before = request('GET', '/api/state')

        # Send 81 consecutive /help & /帮助 turns through real WeChat entrypoint
        for i in range(81):
            now_box[0] = t0 + timedelta(minutes=2, seconds=i + 1)
            cmd = '/help' if i % 2 == 0 else '/帮助 watch'
            res = request('POST', '/api/messages', {
                'channel': 'wechat', 'sender_id': 'owner-p', 'message_id': f'help-burst-{i}',
                'text': cmd, 'standalone_text': True,
            })
            self.assertEqual(res['items'], [])
            self.assertFalse(res['replayed'])

        # Verify ALL invariants remain untouched while normal conversation survives 81 helps!
        self.assertEqual(app.store.memory_context_version(), mem_ver_before)
        self.assertEqual(app.store.proactive_last_owner_activity(), activity_before)
        engaged_after = app.store.db.execute("SELECT engaged_at FROM proactive_deliveries WHERE id='pd-sent-1'").fetchone()[0]
        self.assertIsNone(engaged_after)
        ready_status_after = app.store.db.execute('SELECT status FROM proactive_actions WHERE id=?', (act_ready['id'],)).fetchone()[0]
        self.assertEqual(ready_status_after, 'ready')
        self.assertEqual(len(app.store.list_items()), items_before)
        self.assertEqual(len(app.store.list_memories()), mems_before)
        self.assertEqual(len(app.store.list_routines()), routines_before)
        self.assertEqual(len(app.store.list_feedback()), fb_before)
        self.assertIsNotNone(app.meta_get('wechat_last_message_at'))
        self.assertGreater(app.meta_get('wechat_last_message_at'), last_wx_before)
        self.assertEqual(request('GET', '/api/chat/history')['messages'], history_before)
        stamp_after = now_box[0].isoformat(timespec='seconds')
        state_before['connection']['last_message_at'] = stamp_after
        for conn in state_before['connection'].get('connectors') or ():
            if conn.get('connector_id') == 'wechat' or conn.get('id') == 'wechat':
                for ts_key in ('last_message_at', 'last_seen_at', 'updated_at'):
                    if ts_key in conn:
                        conn[ts_key] = stamp_after
        self.assertEqual(request('GET', '/api/state'), state_before)

        help_msg_ids = {
            r[0] for r in app.store.db.execute(
                "SELECT id FROM messages WHERE external_id LIKE 'help-burst-%'"
            ).fetchall()
        }
        self.assertEqual(len(help_msg_ids), 81)
        provenance = app.store.db.execute(
            """SELECT p.verified_owner, p.is_standalone, p.memory_eligible, t.conversational, COUNT(*)
               FROM messages m JOIN message_provenance p ON p.message_id=m.id
               JOIN memory_turns t ON t.message_id=m.id
               WHERE m.external_id LIKE 'help-burst-%' AND p.channel=m.channel
               GROUP BY p.verified_owner, p.is_standalone, p.memory_eligible, t.conversational"""
        ).fetchall()
        self.assertEqual([tuple(r) for r in provenance], [(1, 1, 0, 0, 81)])

        # Web history(limit=80): normal conversation STILL present, ZERO help turns!
        web_hist = app.store.history(limit=80)
        self.assertTrue(any(m['id'] == real_msg_id for m in web_hist))
        self.assertFalse(any(m['id'] in help_msg_ids for m in web_hist))
        self.assertFalse(any('助手使用指南' in m.get('text', '') for m in web_hist))

        # Model memory_history: ZERO help turns!
        model_hist = app.store.memory_history(wx_channel, limit=12)
        self.assertFalse(any('/help' in m.get('text', '') or '/帮助' in m.get('text', '') for m in model_hist))
        self.assertFalse(any('助手使用指南' in m.get('text', '') for m in model_hist))

        # Episode recall: ZERO help turns!
        recalled = app.store.search_memory('助手使用指南 跟踪公开动态', channel=wx_channel, scope='episodes')
        self.assertFalse(any(ep.get('message_id') in help_msg_ids for ep in recalled['episodes']))

        # Feedback snapshot: normal turn present, ZERO help turns!
        sentinel_msg, _ = app.store.ingest(wx_channel, 'fb-anchor', '抓一下刚才的问题')
        fb_turns = app.store.recent_completed_turns(wx_channel, sentinel_msg['id'], limit=10)
        self.assertTrue(any(t['message_id'] == real_msg_id for t in fb_turns))
        self.assertFalse(any(t['message_id'] in help_msg_ids for t in fb_turns))

        # Proactive snapshot (80-message window): real_msg_id STILL inside messages & memory_messages, ZERO helps!
        snap = app.store.proactive_behavior_snapshot(now_iso=(t0 + timedelta(minutes=10)).isoformat(timespec='seconds'))
        msg_ids = {m['id'] for m in snap['messages']}
        mem_msg_ids = {m['id'] for m in snap['memory_messages']}
        self.assertIn(real_msg_id, msg_ids)
        self.assertIn(real_msg_id, mem_msg_ids)
        self.assertTrue(msg_ids.isdisjoint(help_msg_ids))
        self.assertTrue(mem_msg_ids.isdisjoint(help_msg_ids))

        followup = request('POST', '/api/messages', {
            'channel': 'wechat', 'sender_id': 'owner-p', 'message_id': 'real-followup',
            'text': '继续说说 help 这个话题', 'standalone_text': True,
        })
        self.assertIn(act_ready['result_text'], followup['reply'])
        self.assertEqual(app.store.get_proactive_action(act_ready['id'])['status'], 'surfaced')
        self.assertIsNotNone(app.store.get_proactive_action(act_sent['id'])['engaged_at'])
        self.assertIsNotNone(app.store.db.execute(
            "SELECT engaged_at FROM proactive_deliveries WHERE id='pd-sent-1'"
        ).fetchone()[0])

    def test_history_keeps_legacy_and_unfinished_turns_with_their_original_order(self):
        store = Store(self.state / 'history.sqlite3')
        self.addCleanup(store.close)
        for i, result in enumerate((None, '{"control_turn":', '[]', '{"reply":"visible","control_turn":"watch"}',
                                    '{"reply":"hidden","control_turn":"help"}')):
            row, _ = store.ingest('debug', f'old-{i}', f'历史记录 {i}')
            with store.transaction():
                store.db.execute('UPDATE messages SET result=?, created_at=? WHERE id=?',
                                 (result, '2026-12-02T00:00:00+00:00', row['id']))
        self.assertEqual([m['text'] for m in store.history(3)], ['历史记录 1', '历史记录 2', '历史记录 3', 'visible'])
        self.assertEqual([m['text'] for m in store.history(4)][0], '历史记录 0')
        self.assertEqual(store.history(0), [])
        self.assertEqual(store.history(-1), store.history(4))

    def test_legacy_first_bind_receipts_do_not_displace_conversations(self):
        stamp = '2026-12-02T00:00:00+00:00'
        for path in (':memory:', self.state / 'legacy-bind.sqlite3'):
            with self.subTest(path=path), patch('server.store.now_iso', return_value=stamp):
                store = Store(path)
                self.addCleanup(store.close)
                channel = 'wechat:owner'
                with store.transaction():
                    anchor, _ = store.ingest(channel, 'anchor', '/help')
                    store.record_message_provenance(anchor['id'], channel, verified_owner=True, is_standalone=True)
                    store.mark_memory_turn(anchor['id'], conversational=True)
                    store.finish(anchor['id'], {'reply': '旧版本的普通模型回复'})
                    denied = {'reply': '首次绑定请先发送一条独立文字消息', 'control_turn': 'bind_required'}
                    forwarded_text = '请解释 /help 的意思'
                    forwarded, _ = store.ingest(channel, 'forwarded', forwarded_text)
                    store.finish(forwarded['id'], denied)
                    for i in range(81):
                        old, _ = store.ingest(channel, f'old-{i}', '/帮助' if i % 2 else '/HELP watch')
                        store.mark_memory_turn(old['id'])
                        store.finish(old['id'], denied)
                expected = ['/help', '旧版本的普通模型回复', forwarded_text, denied['reply']]
                changes_before = store.db.total_changes
                self.assertEqual([m['text'] for m in store.history(2)], expected)
                snapshot = store.proactive_behavior_snapshot(now_iso=stamp)
                for source in ('messages', 'memory_messages'):
                    self.assertEqual([m['id'] for m in snapshot[source]], [anchor['id']])
                with store.transaction():
                    self.assertEqual([m['text'] for m in store.history(2)], expected)
                    self.assertEqual(store.message_result(old['id']), denied)
                self.assertEqual(store.db.total_changes, changes_before)

    def test_isolated_import_guardrails_and_help_execution(self):
        proc = subprocess.run(
            [
                sys.executable, '-I', '-c',
                'import sys; sys.path.insert(0, sys.argv[1]); '
                'import server.help_commands as hc, server.agent as ag, server.im_gateway as ig, server.store as st, bridge.wechat_bridge as wb; '
                'assert wb.is_recovery_command({"standalone_text": True, "text": "/帮助 watch"}); '
                's = st.Store(":memory:"); '
                'a = ag.Agent(s, demo=True, tenant_mode=True); '
                'r = a.chat("/help", "p-1", channel="im:tg:o", standalone_text=True); '
                'assert "助手使用指南" in r["reply"] and "/help moa" not in r["reply"]; '
                's.close(); print("OK")',
                str(ROOT),
            ],
            capture_output=True, text=True, timeout=15, cwd=ROOT,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        for rel in ('tests/test_help_commands.py', 'tests/test_help_http.py', 'tests/test_help_envelopes.py'):
            with self.assertRaises(feature_guard.GuardViolation):
                feature_guard.validate_changed_paths([rel])

    def test_managed_billing_help_menu_and_account_command_syntax(self):
        from server import managed_billing
        # Host & BYOK home menus do NOT advertise /余额; managed billing menus DO.
        host_home = help_commands.format_help_home(tenant_mode=False, has_harnesses=True, managed_billing=False)
        byok_home = help_commands.format_help_home(tenant_mode=True, has_harnesses=False, managed_billing=False)
        managed_home = help_commands.format_help_home(tenant_mode=True, has_harnesses=False, managed_billing=True)
        self.assertNotIn('/余额', host_home)
        self.assertNotIn('/余额', byok_home)
        self.assertIn('/余额', managed_home)

        # All four aliases parse cleanly; malformed delimiters/extra args fail closed.
        for valid in ('/余额', '/balance', '/BALANCE', '/account', '/额度', '  /余额\t'):
            self.assertEqual(managed_billing.parse_account_command(valid), 'status')
        for bad in ('/余额 extra', '/balance\n/feature', '/account\u3000foo', '/额度\v', '/余额\x00'):
            self.assertEqual(managed_billing.parse_account_command(bad), 'invalid_syntax')
        for non_cmd in ('/balanced', '/余额查询', '看看 /余额', '余额'):
            self.assertIsNone(managed_billing.parse_account_command(non_cmd))

        # Host & BYOK apps do NOT intercept /余额 as managed billing (normal chat behavior preserved).
        host_dir = self.state / 'acct-host'
        host_dir.mkdir()
        app = Application(host_dir, demo=True)
        self.addCleanup(app.close)
        model = _CountingEchoModel()
        app.agent._request_model = model
        app.agent.mode = 'model'
        app.agent.base = 'https://example.invalid/v1'
        app.agent.model = 'stub'
        app.agent.key = 'stub'
        res = app.agent.chat('/余额', 'acct-host-1', channel='wechat:owner', standalone_text=True)
        self.assertEqual(res['reply'], '普通模型回复')
        self.assertEqual(model.calls, 1)



if __name__ == '__main__':
    unittest.main()
