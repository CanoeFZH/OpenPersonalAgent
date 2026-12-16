"""Focused MCP tests using a file-backed WAL store and the JSON-RPC entry point."""
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from server.agent import Agent
from server.grokbot_compat import GrokBotCompatHandler
from server.inbox import Inbox
from server.mcp_server import McpPolicy, McpServer, load_mcp_policy
from server.store import Store


class McpStoreTests(unittest.TestCase):
    def setUp(self):
        state = TemporaryDirectory()
        self.addCleanup(state.cleanup)
        self.root = Path(state.name)
        self.store = Store(self.root / 'state.sqlite3')
        self.addCleanup(self.store.close)
        self.gateway = Mock()
        policy = McpPolicy(grants=frozenset({'memory:write', 'memory:read', 'notify:send'}))
        self.server = McpServer(SimpleNamespace(
            store=self.store, mcp_policy=policy, im_gateway=self.gateway,
            agent=SimpleNamespace(now=lambda: datetime.now(timezone.utc)),
        ))

    def call(self, name, **arguments):
        status, _, body = self.server.handle_http(json.dumps({
            'jsonrpc': '2.0', 'id': 1, 'method': 'tools/call',
            'params': {'name': name, 'arguments': arguments},
        }).encode())
        self.assertEqual(status, 200)
        reply = json.loads(body)
        return reply['error'] if 'error' in reply else json.loads(reply['result']['content'][0]['text'])

    def test_external_memory_never_replaces_or_resets_owner_state(self):
        source, _ = self.store.ingest('debug', 'owner', 'owner facts')
        self.store.add_memory(source['id'], '我住在上海', topic='location')
        self.store.add_memory(source['id'], '我对海鲜过敏', topic='diet')
        owner_rows = self.store.list_memories()
        version = self.store.memory_context_version()
        with (patch.object(self.store, 'read_connection', side_effect=AssertionError) as reader,
              patch.object(self.store, 'add_memory', side_effect=AssertionError) as replace,
              patch.object(self.store, '_reset_conversation_context', side_effect=AssertionError) as reset):
            for text, topic in [('我住在北京', 'location'), ('我对海鲜过敏，不能吃虾蟹', 'diet')]:
                with self.subTest(text=text):
                    self.assertEqual(self.call('add_memory', text=text, topic=topic)['code'], -32602)
            self.assertEqual(self.call('add_memory', text='我对海鲜过敏', topic='diet'),
                             {'created': False, 'status': 'duplicate'})
            reader.assert_not_called()
            replace.assert_not_called()
            reset.assert_not_called()
        self.assertEqual(self.store.list_memories(), owner_rows)
        self.assertEqual(self.store.memory_context_version(), version)
        with self.store.read_connection() as conn:
            self.assertEqual(conn.execute('SELECT COUNT(*) FROM memory_versions').fetchone()[0], 0)
            self.assertEqual(conn.execute('SELECT COUNT(*) FROM messages').fetchone()[0], 1)
            self.assertIsNone(conn.execute("SELECT value FROM meta WHERE key='memory_context_floor'").fetchone())

    def test_concurrent_external_inserts_create_one_memory_and_source(self):
        version = self.store.memory_context_version()
        with ThreadPoolExecutor(max_workers=4) as pool:
            results = list(pool.map(lambda _: self.call('add_memory', text='手冲浅烘咖啡', topic='diet'), range(4)))
        self.assertEqual(sum(r.get('created', False) for r in results), 1)
        self.assertEqual(results.count({'created': False, 'status': 'duplicate'}), 3)
        self.assertEqual(self.store.memory_context_version(), version + 1)
        with self.store.read_connection() as conn:
            row, = conn.execute("""SELECT p.verified_owner, p.is_synthetic, p.memory_eligible, t.conversational
                FROM memories m JOIN message_provenance p ON p.message_id=m.source_message_id
                JOIN memory_turns t ON t.message_id=p.message_id""")
            self.assertEqual(tuple(row), (0, 1, 0, 0))
            self.assertEqual(conn.execute('SELECT count(*) FROM messages').fetchone()[0], 1)

    def test_external_write_honors_forgotten_terms_exclusions_and_pause(self):
        source, _ = self.store.ingest('debug', 'owner', 'owner fact')
        existing = self.store.add_memory(source['id'], '我对海鲜过敏', topic='diet')
        self.store.delete_memory(existing['id'])
        for text in ('我对海鲜过敏', '带有海鲜的菜单'):
            with self.subTest(text=text):
                self.assertEqual(self.call('add_memory', text=text, topic='diet')['code'], -32602)
        self.store.set_memory_enabled(False)
        self.assertEqual(self.call('add_memory', text='喜欢手工木雕')['code'], -32602)
        self.assertEqual(self.call('add_memory', text='木雕', topic=False)['code'], -32602)
        self.assertEqual(self.store.list_memories(), [])
        with self.store.read_connection() as conn:
            self.assertEqual(conn.execute('SELECT count(*) FROM messages').fetchone()[0], 1)

    def test_memory_list_uses_one_snapshot_across_owner_pause(self):
        source, _ = self.store.ingest('debug', 'owner', 'initial')
        m = self.store.add_memory(source['id'], 'initial')
        list_rows = self.store.list_memories

        def pause_and_edit():
            self.store.set_memory_enabled(False)
            self.store.update_memory(m['id'], 'private edit while paused')

        with ThreadPoolExecutor(max_workers=1) as pool:
            def list_after_pause(*, limit):
                pool.submit(pause_and_edit).result(timeout=5)
                return list_rows(limit=limit)

            with patch.object(self.store, 'list_memories', side_effect=list_after_pause):
                rows = self.call('list_memories')['memories']
        self.assertEqual([r['text'] for r in rows], ['initial'])
        self.assertEqual(self.call('list_memories'), {'memory_enabled': False, 'memories': []})

    def test_notification_replay_after_human_disconnect(self):
        self.gateway.resolve_primary_connector.return_value = 'human'
        first = self.call('notify_owner', text='Notice', dedupe_key='note')
        self.gateway.resolve_primary_connector.return_value = ''
        replay = self.call('notify_owner', text='Notice', dedupe_key='note')
        self.assertTrue(replay['replayed'])
        self.assertEqual(replay['notification_id'], first['notification_id'])
        self.assertEqual(self.call('notify_owner', text='New notice', dedupe_key='next')['code'], -32602)
        self.assertEqual(len(self.store.list_system_notifications()), 1)

    def test_inbox_and_item_tools_return_bounded_store_rows(self):
        app = self.server.app
        app.mcp_policy = McpPolicy(grants=frozenset({'inbox:read', 'items:read', 'items:write'}))
        app.state_dir = self.root
        app.agent.mode = 'demo'
        app.inbox = Inbox(app)
        for key in ('older', 'newer'):
            entry = app.inbox.upload({'source': 'manual', 'request_id': key, 'text': key})['entry']
        with self.store.transaction():
            self.store.db.execute('UPDATE inbox_entries SET summary=? WHERE id=?', ('normal summary', entry['id']))
        self.assertEqual([row['id'] for row in self.call('list_inbox', limit=1)['entries']], [entry['id']])
        detail = self.call('get_inbox_entry', entry_id=entry['id'])
        self.assertEqual((detail['summary'], detail['preview']), ('normal summary', 'newer'))
        self.assertNotIn('extracted_text', detail)
        first = self.call('create_item', title='older task')['item']
        self.call('create_item', title='newer task')
        self.call('update_item', item_id=first['id'], status='done')
        rows = self.call('list_items', status='done', limit=1)['items']
        self.assertEqual([row['id'] for row in rows], [first['id']])

    def test_compat_rejects_ambiguous_json_and_binds_request_options_on_retry(self):
        app = self.server.app
        app.mcp_policy = McpPolicy()
        compat = GrokBotCompatHandler(app)
        request = {'messages': [{'role': 'user', 'content': 'hello'}], 'user': 'one'}
        with patch.object(app.agent, 'external_chat', create=True, return_value={'reply': 'hello'}) as chat:
            for raw in (b'{"messages":[],"messages":[{"role":"user","content":"hi"}]}',
                        b'{"messages":[{"role":"user","content":"hi"}],"temperature":NaN}'):
                self.assertEqual(compat.chat_completions(raw)[0], 400)
            chat.assert_not_called()
            def send(**changes):
                return compat.chat_completions(json.dumps({**request, **changes}).encode(), idempotency_key='retry')
            self.assertEqual(send()[0], 200)
            status, _, data = send(stream=True)
            self.assertEqual(status, 200)
            self.assertIn(b'[DONE]', data)
            self.assertEqual(send(user='two')[0], 409)
            chat.assert_called_once()

    def test_external_model_turn_never_reads_owner_store_or_applies_proposed_actions(self):
        agent = Agent(self.store, demo=True)
        agent.base, agent.model, agent.key = 'https://fixture.invalid/v1', 'fixture', 'synthetic-key'
        agent.mode = 'model'
        caller = [{'role': 'user', 'content': 'fixture question'}]
        with (patch.object(self.store, 'read_connection', side_effect=AssertionError),
              patch.object(self.store, 'transaction', side_effect=AssertionError),
              patch.object(agent, '_default_model_request', return_value={
                  'reply': 'fixture answer', 'actions': [{'type': 'create_item', 'title': 'unused'}],
              }) as provider):
            self.assertEqual(agent.external_chat(caller), {'reply': 'fixture answer', 'mode': 'model'})
            sent, = provider.call_args.args
            self.assertEqual((sent[0]['role'], sent[1:]), ('system', caller))
            self.assertTrue(provider.call_args.kwargs['external'])
            with self.assertRaises(PermissionError):
                agent.external_chat(caller, target='grokbot-local')
            provider.assert_called_once()

    def test_malformed_jsonrpc_preserves_response_shape(self):
        rpc = self.server.handle_http
        status, _, body = rpc(b'{"jsonrpc":"2.0","method":"ping","method":"initialize","id":1}')
        self.assertEqual((status, json.loads(body)['error']['code']), (400, -32700))
        with patch('server.mcp_server.json.loads', side_effect=RecursionError):
            status, _, body = rpc(b'[]')
        self.assertEqual((status, json.loads(body)['error']['code']), (400, -32700))
        for raw in (b'', b'{"jsonrpc":"2.0","id":1,"method":"ping","params":{"x":NaN}}'):
            with self.subTest(raw=raw):
                status, _, body = rpc(raw)
                self.assertEqual((status, json.loads(body)['error']['code']), (400, -32700))
        status, _, body = rpc(b'{"id":{},"jsonrpc":"2.0"}')
        self.assertEqual((status, json.loads(body)['id']), (200, None))
        _, _, body = rpc(b'{"id":null,"method":"ping","jsonrpc":"2.0"}')
        self.assertEqual(json.loads(body)['error']['code'], -32600)
        _, _, body = rpc(json.dumps({'jsonrpc': '2.0', 'id': '\ud800', 'method': 'ping'}).encode())
        self.assertEqual(json.loads(body)['id'], '\ud800')

    def test_accept_matches_json_response_media_type_and_quality(self):
        ping = b'{"jsonrpc":"2.0","id":1,"method":"ping"}'
        for value, expected in [('application/json, text/event-stream', 200), ('application/*', 200),
                                ('text/event-stream', 406), ('application/jsonp', 406),
                                ('*/*, application/json;q=0', 406)]:
            with self.subTest(accept=value):
                self.assertEqual(self.server.handle_http(ping, accept=value)[0], expected)

    def test_policy_rejects_invalid_file_even_with_environment_override(self):
        cases = [('grants', ['typo'], 'OPA_MCP_SCOPES', 'chat'),
                 ('allowed_origins', ['https://[::1]invalid.example'], 'OPA_MCP_ALLOWED_ORIGINS', 'https://example.org'),
                 ('allow_admin_access', None, 'OPA_ENABLE_MCP_ADMIN', '0'),
                 ('external_model_target', 7, 'OPA_EXTERNAL_MODEL_TARGET', 'default')]
        for field, invalid, env, valid_override in cases:
            with self.subTest(field=field):
                (self.root / 'mcp_policy.json').write_text(json.dumps({field: invalid}), encoding='utf-8')
                with self.assertRaises(ValueError):
                    load_mcp_policy(self.root, env={env: valid_override})
        self.assertFalse(self.server.app.mcp_policy.origin_allowed(''))
        self.assertTrue(self.server.app.mcp_policy.origin_allowed(None))

    def test_managed_billing_denies_write_tools_and_allows_readonly_billing_status(self):
        from server.agent import ModelError
        app = self.server.app
        app.mcp_policy = McpPolicy(grants=frozenset({'chat', 'memory:write', 'memory:read', 'items:write'}))
        app.agent.managed_billing = True
        exhausted = ModelError('余额不足，请续费', kind='billing_exhausted', http_status=402, billing_code='insufficient_balance')
        def _query(*, require_active=True, **_kw):
            if require_active:
                raise exhausted
            return {'account': {'tenant_id': 'u-test', 'status': 'active', 'balance': 0.0, 'currency': 'CNY'}}
        app.query_managed_billing_account = Mock(side_effect=_query)

        # Paid/write MCP tool calls fail with billing isError tool response and perform zero DB writes!
        st_w, _, body_w = self.server.handle_http(json.dumps({
            'jsonrpc': '2.0', 'id': 11, 'method': 'tools/call',
            'params': {'name': 'add_memory', 'arguments': {'text': '不应该被写入', 'topic': 'diet'}},
        }).encode('utf-8'))
        self.assertEqual(st_w, 200)
        res_w = json.loads(body_w)['result']
        self.assertTrue(res_w['isError'])
        self.assertEqual(json.loads(res_w['content'][0]['text'])['code'], 'insufficient_quota')
        self.assertEqual(self.store.list_memories(), [])

        # Resource reads also enforce active managed billing with JSON-RPC -32002!
        st_r, _, body_r = self.server.handle_http(json.dumps({
            'jsonrpc': '2.0', 'id': 12, 'method': 'resources/read',
            'params': {'uri': 'opa://memories'},
        }).encode('utf-8'))
        self.assertEqual(st_r, 200)
        self.assertEqual(json.loads(body_r)['error']['code'], -32002)

        # Read-only get_billing_status succeeds even when balance is exhausted!
        st_view = self.call('get_billing_status')
        self.assertEqual(st_view['account']['tenant_id'], 'u-test')
        app.query_managed_billing_account.assert_any_call(require_active=False)

        # GrokBotCompatHandler maps ModelError(402) to HTTP 402 with billing_code!
        compat = GrokBotCompatHandler(app)
        status, _, body = compat.chat_completions(json.dumps({
            'messages': [{'role': 'user', 'content': 'hello'}],
        }).encode('utf-8'))
        self.assertEqual(status, 402)
        payload = json.loads(body)
        self.assertEqual(payload['error']['code'], 'insufficient_balance')
