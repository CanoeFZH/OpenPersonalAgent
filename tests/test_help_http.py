"""PA-131: exercise the owner's, bridge's, and external caller's actual HTTP routes."""
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import tempfile
from threading import Barrier
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from tests.test_memory_atomic_boundaries import http_socketpair_call
from server.agent import ModelError
from server.help_commands import INVALID_SYNTAX_REPLY, UNAUTHORIZED_HELP_REPLY, UNKNOWN_TOPIC_REPLY
from server.http_server import Application, Handler, digest


def wx(mid, text='/help', **fields):
    return dict({'channel': 'wechat', 'sender_id': 'owner', 'message_id': mid,
                 'text': text, 'standalone_text': True}, **fields)


class HelpHTTPTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)

    def app(self, name, *, tenant=False):
        directory = self.root / name
        directory.mkdir()
        options = {}
        if tenant:
            policy = {'grants': ['chat'], 'allowed_origins': [], 'allow_admin_access': False,
                      'external_model_target': 'default', 'max_concurrency': 2}
            for filename, value in (
                ('mcp_policy.json', json.dumps(policy)),
                ('bridge.token', 'fixture-' + name + '-bridge-' + 'b' * 32),
                ('mcp.token', 'fixture-' + name + '-mcp-' + 'm' * 32),
            ):
                path = directory / filename
                path.write_text(value, encoding='ascii')
                path.chmod(0o600)
            options = dict(tenant_mode=True, tenant_id=name, tenant_wechat_enabled=True,
                           allow_tenant_bootstrap=True)
        app = Application(directory, demo=True, **options)
        self.addCleanup(app.close)
        return app

    def request(self, app, path, token, body=None, *, status=200):
        headers = {'Accept': 'application/json'}
        if token:
            headers['Authorization'] = 'Bearer ' + token
        actual, _, raw = http_socketpair_call(
            Handler, SimpleNamespace(app=app), 'GET' if body is None else 'POST',
            path, headers=headers, body=body,
        )
        data = json.loads(raw)
        self.assertEqual(actual, status, (path, data))
        return data

    def test_atomic_first_bind_conflicts_and_concurrent_replay(self):
        app = self.app('host')
        path, token = '/api/messages', app.admin_token
        # Crash after writing both the receipt and the owner, at the final timestamp write.
        real_meta_set = app.meta_set

        def fail_on_timestamp(key, value):
            if key == 'wechat_last_message_at':
                raise RuntimeError('injected metadata failure')
            return real_meta_set(key, value)
        with patch.object(app, 'meta_set', side_effect=fail_on_timestamp):
            self.request(app, path, token, wx('first'), status=500)
        self.assertIsNone(app.meta_get('wechat_sender'))
        self.assertIsNone(app.meta_get('wechat_last_message_at'))
        self.assertEqual(app.store.db.execute('SELECT count(*) FROM messages').fetchone()[0], 0)

        second_worker = Application(app.state_dir, demo=True)
        self.addCleanup(second_worker.close)
        workers = (app, second_worker)

        def parallel(mid):
            start = Barrier(6)

            def submit(index):
                start.wait(timeout=5)
                return self.request(workers[index % len(workers)], path, token, wx(mid))
            with ThreadPoolExecutor(max_workers=6) as pool:
                return list(pool.map(submit, range(6)))

        for mid, expected in (('first', UNAUTHORIZED_HELP_REPLY), ('second', '助手使用指南')):
            with self.subTest(mid=mid):
                replies = parallel(mid)
                self.assertTrue(all(expected in r['reply'] for r in replies))
                self.assertEqual(sum(not r['replayed'] for r in replies), 1)
        self.assertEqual(app.meta_get('wechat_sender'), 'owner')
        self.assertEqual(app.store.db.execute('SELECT count(*) FROM messages').fetchone()[0], 2)
        stamp = '2020-01-01T00:00:00+00:00'
        app.meta_set('wechat_last_message_at', stamp)
        for text in ('/help watch', '普通文字', '/help\n'):
            with self.subTest(text=text):
                self.request(app, path, token, wx('second', text), status=400)
                self.assertEqual(app.meta_get('wechat_last_message_at'), stamp)
        self.assertTrue(self.request(app, path, token, wx('first'))['replayed'])
        self.assertEqual(app.meta_get('wechat_last_message_at'), stamp)
        self.assertEqual(self.request(app, path, token, wx('bad', '/help\n'))['reply'], INVALID_SYNTAX_REPLY)

    def test_unbound_forward_and_voice_cannot_bind_on_retry(self):
        for tenant in (False, True):
            for kind, fields in (
                ('forward', {'standalone_text': False}),
                ('voice', {'standalone_text': False, 'standalone_voice': True, 'input_modality': 'voice'}),
            ):
                with self.subTest(tenant=tenant, kind=kind):
                    app = self.app(('tenant-' if tenant else 'host-') + kind, tenant=tenant)
                    token = app.bridge_token if tenant else app.admin_token
                    first = self.request(app, '/api/messages', token, wx('one', **fields))
                    self.assertEqual(first['reply'], UNAUTHORIZED_HELP_REPLY)
                    self.assertFalse(first['replayed'])
                    retry = self.request(app, '/api/messages', token, wx('one'))
                    self.assertEqual(retry['reply'], first['reply'])
                    self.assertTrue(retry['replayed'])
                    self.assertIsNone(app.meta_get('wechat_sender'))
                    self.assertIsNone(app.meta_get('wechat_last_message_at'))
                    history = self.request(app, '/api/chat/history', app.admin_token)
                    self.assertEqual(history['messages'], [])
                    app.store.ingest('wechat:' + digest('owner'), 'pending', '/help')
                    pending = self.request(app, '/api/messages', token, wx('pending'))
                    self.assertEqual(pending['reply'], UNAUTHORIZED_HELP_REPLY)
                    self.assertIsNone(app.meta_get('wechat_sender'))
                    self.assertIsNone(app.meta_get('wechat_last_message_at'))
                    self.assertEqual(self.request(app, '/api/messages', token, wx('two'))['reply'], UNAUTHORIZED_HELP_REPLY)
                    self.assertEqual(app.meta_get('wechat_sender'), 'owner')
                    self.assertIn('助手使用指南', self.request(app, '/api/messages', token, wx('three'))['reply'])
                    self.assertEqual(self.request(app, '/api/messages', token, wx('one'))['reply'], first['reply'])

    def test_http_fields_roles_and_item_context(self):
        app = self.app('host')
        admin = app.admin_token
        pair = self.request(app, '/api/pair', None, {'code': app.issue_pair()})['token']
        chat = {'message_id': 'shared', 'text': '/帮助 watch'}
        for extra in ({'channel': 'wechat'}, {'allow_proactive_run': True}, {'standalone_text': True},
                      {'item_id': ['bad']}, {'item_id': {}}, {'item_id': False}, {'item_id': ''},
                      {'message_id': ['bad']}, {'text': None}):
            with self.subTest(invalid_chat=extra):
                self.request(app, '/api/chat', pair, {**chat, **extra}, status=400)
        for extra in ({'item_id': 'bad'}, {'is_admin': True}, {'standalone_text': 1},
                      {'case_quote_verified': True}, {'input_modality': 'voice'}, {'channel': 'debug'}):
            with self.subTest(invalid_bridge=extra):
                self.request(app, '/api/messages', admin, wx('invalid', **extra), status=400)
        self.assertIsNone(app.meta_get('wechat_sender'))
        runner, metrics, mcp = app.ensure_runner_token(), app.ensure_metrics_token(), app.ensure_mcp_token()
        for token, expected in ((pair, 403), (None, 401), (metrics, 401), (runner, 403), (mcp, 403)):
            self.request(app, '/api/messages', token, wx('denied'), status=expected)
        for token, expected in ((None, 401), (metrics, 401), (runner, 403), (mcp, 403)):
            self.request(app, '/api/chat', token, chat, status=expected)
        self.request(app, '/api/chat', admin, {**chat, 'item_id': 'missing'}, status=404)
        self.assertEqual(app.store.db.execute('SELECT count(*) FROM messages').fetchone()[0], 0)

        src, _ = app.store.ingest('debug', 'item-source', '事项来源')
        item = app.store.create_item(src['id'], '合成事项')
        first = self.request(app, '/api/chat', pair, {**chat, 'item_id': item['id']})
        self.assertEqual(first['reply'], UNAUTHORIZED_HELP_REPLY)
        self.assertFalse(first['replayed'])
        retry = self.request(app, '/api/chat', admin, chat)
        self.assertEqual(retry['reply'], first['reply'])
        self.assertTrue(retry['replayed'])
        for tok in (pair, admin):
            res = self.request(app, '/api/chat', tok, {**chat, 'message_id': 'plain'})
            self.assertIn('跟踪公开动态', res['reply'])
        self.assertEqual(app.store.get_item(item['id'])['title'], '合成事项')
        host_daily = self.request(app, '/api/chat', pair, {'message_id': 'daily', 'text': '/help daily'})
        self.assertIn('图片、语音和文档', host_daily['reply'])

        self.request(app, '/api/chat', admin, {'message_id': 'line', 'text': '/help\n'})
        self.request(app, '/api/chat', admin, {'message_id': 'line', 'text': '/help'}, status=400)
        # Incomplete rows from an older build have no reliable original authorization.
        for legacy_provenance in (False, True):
            with self.subTest(legacy_provenance=legacy_provenance):
                mid = f'pending-{legacy_provenance}'
                raw, _ = app.store.ingest('debug', mid, '/help')
                if legacy_provenance:
                    app.store.record_message_provenance(raw['id'], 'debug', verified_owner=False,
                                                        is_standalone=False, memory_eligible=True)
                before = app.store.memory_context_version()
                body = {'message_id': mid, 'text': '/help'}
                result = self.request(app, '/api/chat', admin, body)
                self.assertEqual(result['reply'], UNAUTHORIZED_HELP_REPLY)
                self.assertFalse(result['replayed'])
                flags = app.store.db.execute(
                    'SELECT verified_owner, is_standalone, memory_eligible FROM message_provenance WHERE message_id=?',
                    (raw['id'],),
                ).fetchone()
                self.assertEqual(tuple(flags), (0, 0, 0))
                self.assertEqual(app.store.memory_context_version(), before + int(legacy_provenance))
                replay = self.request(app, '/api/chat', admin, body)
                self.assertTrue(replay['replayed'])
                self.assertEqual(replay['reply'], result['reply'])
                self.assertEqual(app.store.memory_context_version(), before + int(legacy_provenance))

    def test_moa_config_still_requires_standalone_text_on_wechat(self):
        app = self.app('moa')
        def send(mid, text, **fields):
            return self.request(app, '/api/messages', app.admin_token, wx(mid, text, **fields))

        send('bind', '/help')
        self.assertIn('MOA', send('list', '/moa list')['reply'])
        command = '/moa config 引擎 deepseek'
        for mid, fields in (('forward', {}), ('voice', {'input_modality': 'voice', 'standalone_voice': True})):
            with self.subTest(mid=mid):
                denied = send(mid, command, standalone_text=False, **fields)
                self.assertIn('单独发送文字', denied['reply'])
                retry = send(mid, command)
                self.assertTrue(retry['replayed'])
                self.assertEqual(retry['reply'], denied['reply'])
                self.assertEqual(app.store.moa_engine(), 'auto')
        accepted = send('standalone', command)
        self.assertIn('DeepSeek', accepted['reply'])
        self.assertEqual(app.store.moa_engine(), 'deepseekharness')
        self.assertEqual(app.store.list_moa_jobs(), [])

    def test_tenant_routing_mcp_and_billing_isolation(self):
        app = self.app('test-alice', tenant=True)
        other = self.app('test-bob', tenant=True)
        token = app.bridge_token
        for principal, expected in ((app.admin_token, 403), (app.mcp_token, 403), (other.bridge_token, 401)):
            self.request(app, '/api/messages', principal, wx('bind'), status=expected)
        self.request(app, '/api/chat', token, {'text': '/help', 'message_id': 'denied'}, status=403)
        self.assertIsNone(app.meta_get('wechat_sender'))
        self.request(app, '/api/messages', token, wx('bind'))
        reply = self.request(app, '/api/messages', token, wx('home'))['reply']
        self.assertIn('/help watch', reply)
        self.assertNotIn('/help feature', reply)
        daily = self.request(app, '/api/messages', token, wx('daily', '/帮助 待办'))['reply']
        self.assertIn('带文字转写的语音或普通文档', daily)
        self.assertNotIn('图片', daily)
        for idx, topic in enumerate(('深度任务', '迭代', '引擎', '反馈', '陌生词')):
            with self.subTest(topic=topic):
                result = self.request(app, '/api/messages', token, wx(str(idx), '/帮助 ' + topic))
                self.assertEqual(result['reply'], UNKNOWN_TOPIC_REPLY)

        size_before = app.store.db.execute('SELECT count(*) FROM messages').fetchone()[0]
        with patch.object(app.agent, 'external_chat', wraps=app.agent.external_chat) as external:
            rpc = self.request(app, '/api/v1/mcp', app.mcp_token, {
                'jsonrpc': '2.0', 'id': 1, 'method': 'tools/call',
                'params': {'name': 'chat', 'arguments': {'text': '/help'}},
            })
        self.assertFalse(rpc['result']['isError'])
        reply = json.loads(rpc['result']['content'][0]['text'])['reply']
        self.assertIn('外部隔离演示模式', reply)
        self.assertNotIn('助手使用指南', reply)
        external.assert_called_once_with([{'role': 'user', 'content': '/help'}], target='default', hop=0)
        self.assertEqual(app.store.db.execute('SELECT count(*) FROM messages').fetchone()[0], size_before)
        self.assertIsNone(other.meta_get('wechat_sender'))
        self.assertEqual(other.store.db.execute('SELECT count(*) FROM messages').fetchone()[0], 0)

        inactive = ModelError('当前账号暂停', kind='billing_exhausted', http_status=402)
        with patch.object(app.agent, 'managed_billing', True), patch.object(
                app, 'query_managed_billing_account', side_effect=inactive) as check:
            # Read-only /help remains available to verified bound owner even when billing is paused, with ZERO DB writes.
            frozen_help = self.request(app, '/api/messages', token, wx('frozen'))['reply']
            self.assertIn('助手使用指南', frozen_help)
            self.assertIn('/余额', frozen_help)
            self.assertEqual(app.store.db.execute('SELECT count(*) FROM messages').fetchone()[0], size_before)
            check.assert_called_once_with(require_active=True)
            # Non-read normal chat message IS blocked by active managed billing check!
            frozen_chat = self.request(app, '/api/messages', token, wx('frozen-chat', '记一下明天开会'))['reply']
            self.assertIn('当前账号暂停', frozen_chat)
            self.assertEqual(check.call_count, 2)
            check.assert_called_with(require_active=True)
        self.assertEqual(app.store.db.execute('SELECT count(*) FROM messages').fetchone()[0], size_before)


class TestHelpIMGatewayBoundaries(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.app = Application(Path(self.tmp.name), demo=True)
        self.addCleanup(self.app.close)
        self.srv = SimpleNamespace(app=self.app)
        self.headers = {'Authorization': f'Bearer {self.app.admin_token}'}

    def test_im_gateway_human_direct_first_bind_and_automation_isolation(self):
        st1, _, b1 = http_socketpair_call(
            Handler, self.srv, 'POST', '/api/v1/im/messages', headers=self.headers,
            body={
                'connector_id': 'tg-main', 'platform': 'telegram',
                'sender_id': 'tg-owner-1', 'message_id': 'tg-bind-1',
                'text': '/help', 'direct_message': True,
            },
        )
        self.assertEqual(st1, 200, b1)
        d1 = json.loads(b1)
        self.assertEqual(d1['reply'], UNAUTHORIZED_HELP_REPLY)
        self.assertFalse(d1['replayed'])

        st1r, _, b1r = http_socketpair_call(
            Handler, self.srv, 'POST', '/api/v1/im/messages', headers=self.headers,
            body={
                'connector_id': 'tg-main', 'platform': 'telegram',
                'sender_id': 'tg-owner-1', 'message_id': 'tg-bind-1',
                'text': '/help', 'direct_message': True,
            },
        )
        self.assertEqual(st1r, 200, b1r)
        d1r = json.loads(b1r)
        self.assertEqual(d1r['reply'], UNAUTHORIZED_HELP_REPLY)
        self.assertTrue(d1r['replayed'])

        st2, _, b2 = http_socketpair_call(
            Handler, self.srv, 'POST', '/api/v1/im/messages', headers=self.headers,
            body={
                'connector_id': 'tg-main', 'platform': 'telegram',
                'sender_id': 'tg-owner-1', 'message_id': 'tg-bound-2',
                'text': '/帮助 watch', 'direct_message': True,
            },
        )
        self.assertEqual(st2, 200, b2)
        self.assertIn('跟踪公开动态', json.loads(b2)['reply'])

        with patch.object(
            self.app.agent, 'external_chat',
            return_value={'reply': 'external-chat-ok', 'mode': 'demo'},
        ) as ext_spy:
            st_auto, _, b_auto = http_socketpair_call(
                Handler, self.srv, 'POST', '/api/v1/im/messages', headers=self.headers,
                body={
                    'connector_id': 'grok-auto', 'platform': 'grokbot',
                    'sender_id': 'bot-1', 'message_id': 'auto-help-1',
                    'text': '/help', 'direct_message': True,
                },
            )
        self.assertEqual(st_auto, 200, b_auto)
        self.assertEqual(json.loads(b_auto)['reply'], 'external-chat-ok')
        ext_spy.assert_called_once()
        conn = self.app.store.get_im_connector('grok-auto')
        self.assertFalse(conn.get('bound_sender_id'))
