"""GrokBot subprocess, provider protocol and TLS contracts with an offline transport."""
from pathlib import Path
import json
import os
import ssl
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

from ops import grokbot_adapter as adapter, harness_services
from server import harness_worker
from server.net_security import PinnedHTTPSConnection, pinned_request
from server.service_tokens import read_service_token


class GrokBotAdapterTests(unittest.TestCase):
    def test_service_credentials_require_a_single_link_and_exclude_sqlite_sidecars(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            token = root / 'fixture.token'
            token.write_text('synthetic-worker-token')
            self.assertEqual(read_service_token(root, './fixture.token'), 'synthetic-worker-token')
            alias = root / 'custom.token'
            os.link(token, alias)
            with self.assertRaises(ValueError):
                read_service_token(root, alias.name)
            alias.unlink()
            for name in ('bridge.token', 'wechat_bind.token', 'billing.key'):
                with self.subTest(name=name):
                    role = root / name
                    role.write_bytes(token.read_bytes())
                    with self.assertRaisesRegex(ValueError, 'Role credential'):
                        read_service_token(root, token.name)
                    role.unlink()
            for name in ('state.sqlite3-shm', 'state.sqlite3-wal'):
                with self.subTest(name=name):
                    (root / name).write_text('synthetic-worker-token')
                    with self.assertRaises(ValueError):
                        read_service_token(root, name)

    def test_text_plan_round_trip_for_each_upstream_protocol(self):
        plan = {'reply': 'synthetic fixture', 'actions': []}
        answer = json.dumps(plan)
        cases = (
            ('chat_completions', '/v1/chat/completions', {'choices': [{'message': {'content': answer}}]}),
            ('responses', '/v1/responses', {'status': 'completed', 'output_text': answer}),
            ('messages', '/v1/messages', {'content': [{'type': 'text', 'text': answer}]}),
        )
        for backend, path, envelope in cases:
            with self.subTest(backend=backend):
                config = adapter.resolve_config({'PA_GROKBOT_API_BACKEND': backend})
                with patch.object(adapter, 'resolve_and_validate_target') as resolve, patch.object(
                    adapter, 'pinned_request', return_value=(200, {}, json.dumps(envelope).encode())
                ) as send:
                    result = adapter.run_turn({'messages': [{'role': 'user', 'content': 'hello'}]},
                                              api_key='fixture', config=config)
                self.assertEqual(result, plan)
                self.assertEqual(resolve.call_args.args[0], 'https://api.x.ai' + path)
                self.assertEqual(json.loads(send.call_args.kwargs['body'])['model'], config['model'])
                send.assert_called_once()

    def test_only_selected_auth_header_can_carry_the_worker_key(self):
        for header in ('Host', 'Authorization', 'Cookie', 'Proxy-Authorization', 'x-api-key', 'Connection'):
            with self.subTest(header=header), self.assertRaises(adapter.AdapterConfigError):
                adapter.resolve_config({'PA_GROKBOT_EXTRA_HEADERS': json.dumps({header: 'fixture'})})
        with self.assertRaises(adapter.AdapterConfigError):
            adapter.resolve_config({'PA_GROKBOT_EXTRA_HEADERS': '{"X-Title":"one","x-title":"two"}'})

        with patch.object(adapter, 'resolve_and_validate_target') as resolve:
            for backend, expected in (('messages', 'x-api-key'), ('responses', 'Authorization')):
                config = adapter.resolve_config({'PA_GROKBOT_API_BACKEND': backend})
                with patch.object(adapter, 'pinned_request', return_value=(404, {}, b'')) as send:
                    with self.assertRaises(adapter.ProviderRequestError):
                        adapter._call_provider(config, 'fixture-for-test', {})
                    headers = send.call_args.kwargs['headers']
                    self.assertEqual([k for k, v in headers.items() if 'fixture-for-test' in v], [expected])
            resolve.reset_mock()
            with self.assertRaises(adapter.AdapterConfigError):
                adapter.run_turn({'messages': [{'role': 'user', 'content': 'hi'}]},
                                 api_key='invalid\nkey', config=config)
            resolve.assert_not_called()

    def test_messages_preserve_roles_and_coalesce_adjacent_history(self):
        config = adapter.resolve_config({'PA_GROKBOT_API_BACKEND': 'messages'})
        messages = [
            {'role': 'system', 'content': 'rules'},
            {'role': 'assistant', 'content': 'a'},
            {'role': 'assistant', 'content': 'b'},
            {'role': 'user', 'content': 'c'},
            {'role': 'user', 'content': 'd'},
        ]
        body = adapter._build_text_request(config, messages)
        self.assertIn('rules', body['system'])
        user_context, *history = body['messages']
        self.assertEqual(user_context['role'], 'user')
        self.assertTrue(user_context['content'].strip())
        self.assertEqual(history, [
            {'role': 'assistant', 'content': 'a\n\nb'},
            {'role': 'user', 'content': 'c\n\nd'},
        ])
        self.assertEqual(messages[1]['content'], 'a')
        self.assertEqual(adapter._build_text_request(config, messages[-2:])['messages'], history[-1:])

    def test_http_status_is_preserved_across_subprocess_contract(self):
        # Both the adapter's public exit code and the worker's decoded error
        # are contracts; validating them together detects a code-table mismatch.
        cases = (
            (400, 47, 'proxy_config'), (404, 47, 'proxy_config'),
            (405, 47, 'proxy_config'), (422, 47, 'proxy_config'),
            (415, 47, 'proxy_config'), (408, 45, 'provider_timeout'),
            (401, 42, 'provider_auth'), (403, 42, 'provider_auth'),
            (429, 43, 'provider_quota'), (500, 44, 'provider_overloaded'),
            (502, 44, 'provider_overloaded'), (503, 44, 'provider_overloaded'),
            (504, 45, 'provider_timeout'), (200, 46, 'bad_json'),
        )
        config = adapter.resolve_config({})
        with tempfile.TemporaryDirectory() as tmp, patch.object(adapter, 'resolve_and_validate_target'):
            path = Path(tmp) / 'error.json'
            for status, exit_code, kind in cases:
                with self.subTest(status=status):
                    response = (status, {'retry-after': '15'}, b'private provider response')
                    with patch.object(adapter, 'pinned_request', return_value=response):
                        with self.assertRaises(adapter.ProviderRequestError) as result:
                            adapter._call_provider(config, 'fixture', {})
                    error = result.exception
                    self.assertEqual(error.exit_code, exit_code)
                    self.assertNotIn('private provider response', str(error))
                    adapter._write_error_meta(path, upstream_status=error.upstream_status,
                                              retry_after_seconds=error.retry_after_seconds)
                    with self.assertRaises(harness_worker.WorkerError) as worker_error:
                        harness_worker.run_process(
                            [sys.executable, '-c', f'raise SystemExit({error.exit_code})'],
                            tmp, {}, controlled_adapter=True, provider='grokbot', error_meta_path=path,
                        )
                    self.assertEqual(worker_error.exception.kind, kind)
                    self.assertEqual(worker_error.exception.upstream_status, str(status))
                    if status in (429, 500, 502, 503, 504):
                        self.assertEqual(worker_error.exception.retry_after_seconds, 15)

    def test_error_page_body_cannot_mask_upstream_status(self):
        with patch('server.net_security.PinnedHTTPSConnection') as connection:
            upstream = connection.return_value.getresponse.return_value
            upstream.status = 404
            upstream.getheaders.return_value = []
            target = ('https', 'model.example', 443, '192.0.2.1', 'model.example', '/v1/messages')
            self.assertEqual(pinned_request(target, 'POST', read_body_for_status=200), (404, {}, b''))
            upstream.read.assert_not_called()

    def test_tls_connects_to_pin_and_validates_the_original_hostname(self):
        conn = PinnedHTTPSConnection('192.0.2.4', 'models.example.org', 443)
        self.assertTrue(conn._context.check_hostname)
        self.assertEqual(conn._context.verify_mode, ssl.CERT_REQUIRED)
        with patch('server.net_security.socket.create_connection') as connect:
            with patch.object(conn._context, 'wrap_socket') as wrap:
                conn.connect()
                connect.assert_called_once_with(('192.0.2.4', 443), conn.timeout, conn.source_address)
                wrap.assert_called_once_with(connect.return_value, server_hostname='models.example.org')
                self.assertIs(conn.sock, wrap.return_value)
        conn.close()

    def test_tls_rejects_invalid_certificate_and_closes_raw_socket(self):
        conn = PinnedHTTPSConnection('192.0.2.4', 'models.example.org', 443)
        raw = Mock()
        with patch('server.net_security.socket.create_connection', return_value=raw):
            with patch.object(conn._context, 'wrap_socket', side_effect=ssl.SSLCertVerificationError):
                with self.assertRaises(ssl.SSLCertVerificationError):
                    conn.connect()
        raw.close.assert_called_once_with()
        self.assertIsNone(conn.sock)

    def test_custom_endpoint_appends_path_before_query(self):
        endpoint = 'https://models.example.org/v1/responses?api-version=1'
        for root in ('https://models.example.org/v1/?api-version=1', endpoint):
            self.assertEqual(adapter._endpoint_for(root, 'responses'), endpoint)

    def test_toml_requires_an_unambiguous_configured_backend(self):
        if sys.version_info < (3, 11):
            with self.assertRaises(adapter.AdapterConfigError):
                adapter.resolve_config({}, config_path='/config.toml')
            return
        with tempfile.TemporaryDirectory() as tmp:
            config = Path(tmp) / 'config.toml'
            for doc in (
                '[models]\ndefault = "absent"\n[model.custom]\nmodel = "custom"',
                '[model.one]\nmodel = "one"\n[model.two]\nmodel = "two"',
                '[model.custom]\nbase_url = 12',
                '[model.custom]\nmax_tokens = "64"',
                '[model.custom]\nmax_completion_tokens = true',
                '[model.custom]\ntemperature = "zero"',
                '[model.custom]\ntemperature = ' + '1' * 400,
            ):
                config.write_text(doc, encoding='utf-8')
                with self.subTest(doc=doc), self.assertRaises(adapter.AdapterConfigError):
                    adapter.resolve_config({}, config_path=str(config))
                self.assertEqual(adapter.main(['--check', '--config', str(config)]), adapter.EXIT_CONFIG_ERROR)
            config.write_text('[model.custom]\nmax_tokens=64\nmax_completion_tokens=128\ntemperature=0')
            resolved = adapter.resolve_config({}, config_path=str(config))
            self.assertEqual((resolved['max_tokens'], resolved['temperature']), (128, 0.0))

    def test_noncompleted_responses_cannot_be_used_or_repaired(self):
        config = adapter.resolve_config({'PA_GROKBOT_API_BACKEND': 'responses'})
        messages = {'messages': [{'role': 'user', 'content': 'hello'}]}
        with patch.object(adapter, 'resolve_and_validate_target'):
            for body in (b'{"status":"failed","output_text":"{}"}',
                         b'{"status":"incomplete","output_text":"{}"}',
                         b'{"status":"in_progress","output_text":"{}"}', b'{}'):
                with self.subTest(body=body), patch.object(adapter, 'pinned_request', return_value=(200, {}, body)) as post:
                    with self.assertRaises(adapter.ProviderRequestError) as err:
                        adapter.run_turn(messages, api_key='fixture', config=config)
                    self.assertEqual(err.exception.exit_code, adapter.EXIT_BAD_JSON)
                    post.assert_called_once()

    def test_grokbot_env_rejects_ambiguous_lines_for_read_and_update(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'grokbot.env'
            for separator in ('\r', '\v', '\x85', '\u2028', '\u2029'):
                with self.subTest(separator=repr(separator)):
                    value = 'fixture' + separator + 'PA_GROKBOT_MODEL=other'
                    harness_services.private_write(path, 'GROKBOT_API_KEY=' + value)
                    with self.assertRaises(ValueError):
                        harness_services._read_grokbot_env(path)
                    harness_services.private_write(path, 'GROKBOT_API_KEY=fixture\r\n')
                    with self.assertRaises(ValueError):
                        harness_services._write_grokbot_env(path, {'GROKBOT_API_KEY': value})
                    self.assertEqual(harness_services._read_grokbot_env(path), {'GROKBOT_API_KEY': 'fixture'})
            link = Path(tmp) / 'alias.env'
            link.symlink_to(path)
            with self.assertRaises(ValueError):
                harness_services._read_grokbot_env(link)
            path.chmod(0o644)
            with self.assertRaises(ValueError):
                harness_services._read_grokbot_env(path)
