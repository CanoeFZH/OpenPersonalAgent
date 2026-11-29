"""Comprehensive offline tests for OpenPersonalAgent's 4-layer Multi-Engine MOA Architecture.

Covers:
1. Layer 3 Protocol Translation (`server.moa_protocol`): namespace allowlist, `request_user_input`
   stripping, duplicate `call_id` rejection, `agent_message` v2 metadata & non-text rejection,
   Gemini `thoughtSignature` + cross-model sentinel, DeepSeek thinking `reasoning_content` across
   all parallel `call_id`s + merged assistant turns, Bedrock Converse, and multi-item SSE streaming.
2. Layer 3 Proxy Isolation (`server.gemini_proxy`): `/v1/moa/responses` Codex header guard,
   separate MOA and foreground execution slots under a shared connection limit, isolated
   signature/reasoning caches, and MOA-only quota/breaker fallback.
3. Layer 3 Workers (`server.harness_worker` & `ops.dsh_adapter`): legacy `/health` exact 4 keys,
   `/v1/moa/health` per-mode `moa_modes`, DSH dangerous-plugin isolation, live
   `(job_id, claim_token)` cancel & process-group reaping (0 orphan children).
4. Layer 1 & 2 Control Plane + Standalone Runner (`server.store`, `server.agent`, `ops.moa_runner`):
   legacy DB idempotent migration, `moa_auto_route` default `False`, `claim_token` stripped from
   public views, single-terminal-state & stale-token fencing, active-harness `<=4.0s` fast-reply
   budget before claimable insert, `prepare_isolated_moa_home` symlink/overlap guard, sanitized
   errors, single-instance runner flock preventing overlapping recovery, `--once` claiming <=1 job,
   and pluggable `register_moa_engine()`.
5. Layer 0 + Cross-IM E2E: Telegram reply/forward & Webhook strict bool enforcement, plus full
   Telegram + Webhook + WeChat E2E with colliding `message_id`, standalone `MoaRunnerDaemon`,
   strict source-channel affinity, legacy `/api/outbox` isolation, inactive masking, ack ownership,
   and >50-item non-starvation.
"""
from __future__ import annotations

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request

from connectors.sdk import InboundMessage, OpenPersonalAgentClient, verify_webhook_signature
from connectors.telegram import TelegramBotAPI, TelegramConnector
from connectors.webhook import build_webhook_server
from connectors.wechat import IMGatewayWechatBackend
from ops import dsh_adapter, feature_guard, moa_runner
from server import gemini_proxy, harness_worker, moa_protocol
from server.agent import Agent
from server.http_server import Application, Server
from server.store import Store


def _http_json(method: str, url: str, body=None, headers=None, timeout: float = 10.0):
    hdrs = {'Content-Type': 'application/json; charset=utf-8'}
    if headers:
        hdrs.update(headers)
    data = None if body is None else json.dumps(body, ensure_ascii=False).encode('utf-8')
    req = urllib.request.Request(url, data=data, headers=hdrs, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read()
            return resp.status, json.loads(raw.decode('utf-8')) if raw.strip() else {}
    except urllib.error.HTTPError as exc:
        raw = exc.read()
        exc.close()
        return exc.code, json.loads(raw.decode('utf-8')) if raw.strip() else {}


def _http_raw(method: str, url: str, body=None, headers=None, timeout: float = 10.0):
    hdrs = {'Content-Type': 'application/json; charset=utf-8'}
    if headers:
        hdrs.update(headers)
    data = None if body is None else json.dumps(body, ensure_ascii=False).encode('utf-8')
    req = urllib.request.Request(url, data=data, headers=hdrs, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, resp.read().decode('utf-8', errors='replace')
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode('utf-8', errors='replace')
        exc.close()
        return exc.code, raw


def _codex_moa_tools(*, namespace='multi_agent_v1', include_user_input=False):
    tools = [{
        'type': 'namespace',
        'name': namespace,
        'tools': [
            {
                'type': 'function',
                'name': 'spawn_agent',
                'description': 'Spawn a read-only research subagent.',
                'parameters': {
                    'type': 'object',
                    'properties': {'prompt': {'type': 'string'}, 'role': {'type': 'string'}},
                    'required': ['prompt'],
                },
            },
            {
                'type': 'function',
                'name': 'wait_agent',
                'description': 'Wait for subagents to complete.',
                'parameters': {
                    'type': 'object',
                    'properties': {'ids': {'type': 'array', 'items': {'type': 'string'}}},
                },
            },
        ],
    }]
    if include_user_input:
        tools.append({
            'type': 'function',
            'name': 'request_user_input',
            'description': 'Ask user for clarification.',
            'parameters': {'type': 'object', 'properties': {}},
        })
    return tools


class TestStandaloneMoaRunner(unittest.TestCase):
    def test_deploy_targets_cover_packaged_workers(self):
        for path, workers, expect_app in (
            ('server/harness_worker.py', {'codex', 'cc', 'gemini-proxy', 'antigravity', 'deepseekharness', 'grokbot'}, True),
            ('server/gemini_proxy.py', {'gemini-proxy'}, True),
            ('ops/agy_cli_adapter.py', {'antigravity'}, True),
            ('ops/grokbot_adapter.py', {'grokbot'}, False),
        ):
            with self.subTest(path=path):
                result = feature_guard.classify_deploy_targets([path])
                self.assertEqual(set(result['harness_services']), workers)
                self.assertEqual(result['needs_app_rollout'], expect_app)

    def test_worker_origin_validation(self):
        for origin in ('http://127.0.0.1:8781', 'http://pa-harness-codex:8781'):
            with self.subTest(origin=origin):
                self.assertEqual(moa_runner.WorkerMoaClient(origin, 'unused.token').origin, origin)
                self.assertEqual(moa_runner._validate_worker_origin(origin + '/'), origin)
        for origin in (
            'http://example.org:8781', 'https://127.0.0.1:8781',
            'http://localhost:8781/v1', 'http://localhost:8781//',
            'http://localhost:8781?x=1', 'http://localhost:8781?',
            'http://localhost:8781#fragment', 'http://localhost:8781#',
            'http://user:password@localhost:8781', 'http://@localhost:8781',
        ):
            with self.subTest(origin=origin), self.assertRaises(ValueError):
                moa_runner.WorkerMoaClient(origin, 'unused.token')

    def test_cli_once_claims_one_job_and_honors_no_recover(self):
        from contextlib import redirect_stdout
        from io import StringIO
        from unittest.mock import patch

        store = Store(':memory:')
        self.addCleanup(store.close)
        jobs = [store.create_moa_job(str(i), 'cli', 'Compare options')[0] for i in range(2)]
        with tempfile.TemporaryDirectory() as tmp, patch.object(moa_runner, 'MoaBackendClient') as client:
            backend = client.return_value
            backend.claim_next.side_effect = store.claim_next_moa_job
            backend.update_moa_job.side_effect = store.update_moa_job
            backend.get_moa_job.side_effect = store.get_moa_job
            backend.recover_stale.side_effect = store.recover_stale_moa_jobs
            output = StringIO()
            options = ['--once', '--state-dir', tmp, '--backend', 'http://localhost:8765',
                       '--token-file', 'admin.token', '--no-recover', '--timeout-seconds', '17']
            with patch.object(moa_runner, 'run_agy_moa', return_value={'final_reply': 'Answer'}) as run:
                with redirect_stdout(output):
                    self.assertEqual(moa_runner.main(options), 0)
            client.assert_called_once_with('http://localhost:8765', token_file='admin.token', state_dir=Path(tmp))
            self.assertEqual(run.call_args.kwargs['timeout_seconds'], 17)
            backend.claim_next.assert_called_once_with()
            backend.recover_stale.assert_not_called()
            self.assertEqual(json.loads(output.getvalue()), {
                'locked': True, 'claimed': True, 'recovered': 0, 'job_id': jobs[0]['id'],
                'engine': 'antigravity', 'status': 'done',
            })
            self.assertEqual(store.get_moa_job(jobs[1]['id'])['status'], 'queued')

    def test_default_runner_lock_is_shared_on_read_only_state_directory(self):
        from unittest.mock import Mock

        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            directory.chmod(0o555)
            try:
                first, second = Mock(), Mock()
                competing = moa_runner.MoaRunnerDaemon(second, state_dir=directory)

                def claim_while_locked():
                    self.assertFalse(competing.run_once()['locked'])
                    return None

                first.claim_next.side_effect = claim_while_locked
                first.recover_stale.return_value = []
                self.assertTrue(moa_runner.MoaRunnerDaemon(first, state_dir=directory).run_once()['locked'])
                second.recover_stale.assert_not_called()
                second.claim_next.assert_not_called()
                self.assertEqual(list(directory.iterdir()), [])
            finally:
                directory.chmod(0o700)

    def test_daemon_retries_interrupted_startup_recovery_before_claiming(self):
        from contextlib import redirect_stderr
        from io import StringIO
        from unittest.mock import Mock, call, patch

        stop = threading.Event()
        backend = Mock()
        backend.recover_stale.side_effect = [ConnectionError('offline'), []]
        backend.claim_next.side_effect = stop.set
        with tempfile.TemporaryDirectory() as tmp, patch.object(moa_runner.signal, 'signal'):
            daemon = moa_runner.MoaRunnerDaemon(backend, state_dir=tmp, poll_interval=0.2)
            with redirect_stderr(StringIO()):
                daemon.run_forever(stop_event=stop)
        self.assertEqual(backend.mock_calls, [call.recover_stale(), call.recover_stale(), call.claim_next()])

    def test_runner_revisits_fresh_orphan_after_restart_and_honors_live_lease(self):
        from datetime import datetime, timedelta, timezone
        from unittest.mock import Mock, patch

        elapsed = 0

        def utc_now():
            return (datetime(2026, 1, 1, tzinfo=timezone.utc) + timedelta(seconds=elapsed)).isoformat()

        store = Store(':memory:')
        self.addCleanup(store.close)
        with patch('server.store.now_iso', utc_now), patch.object(moa_runner.time, 'monotonic', lambda: elapsed):
            orphan = store.create_moa_job('first', 'cli', 'Previous request')[0]
            store.claim_next_moa_job()
            pending = store.create_moa_job('second', 'cli', 'Next request')[0]
            backend = Mock()

            def recover(*, stale_only=True):
                return store.recover_stale_moa_jobs(caller_role='runner', min_age_seconds=360 if stale_only else None)

            backend.recover_stale.side_effect = recover
            backend.claim_next.side_effect = store.claim_next_moa_job
            backend.get_moa_job.side_effect = store.get_moa_job_for_runner
            backend.update_moa_job.side_effect = lambda job_id, **kw: store.update_moa_job(job_id, caller_role='runner', **kw)
            stop = threading.Event()

            def advance(_):
                nonlocal elapsed
                elapsed += 60
                self.assertLessEqual(elapsed, 360)

            def execute(job, *, check_cancelled, on_progress):
                nonlocal elapsed
                self.assertEqual(job['id'], pending['id'])
                for _ in range(7):
                    elapsed += 60
                    check_cancelled()
                    self.assertEqual(recover(stale_only=True), [])
                stop.set()
                return {'final_reply': 'Complete'}

            with tempfile.TemporaryDirectory() as tmp, patch.object(stop, 'wait', advance), patch.object(moa_runner.signal, 'signal'):
                daemon = moa_runner.MoaRunnerDaemon(backend, state_dir=tmp, moa_executor=execute)
                daemon.run_forever(stop_event=stop)
            self.assertGreater(backend.recover_stale.call_count, 1)
            self.assertEqual(store.get_moa_job(orphan['id'])['status'], 'failed')
            self.assertEqual(store.get_moa_job(pending['id'])['status'], 'done')

    def test_admin_runner_uses_safe_recovery_and_stops_after_forced_recovery(self):
        from unittest.mock import patch

        client = moa_runner.MoaBackendClient('http://localhost', token='test')
        with patch.object(client, '_request', return_value={'recovered': []}) as request:
            client.recover_stale()
            request.assert_called_once_with('POST', '/api/moa-runner/recover', {'stale_only': True})
            client.recover_stale(stale_only=False)
            request.assert_called_with('POST', '/api/moa-runner/recover', {})

        store = Store(':memory:')
        self.addCleanup(store.close)
        store.create_moa_job('first', 'cli', 'Previous request')
        job = store.claim_next_moa_job()

        def execute(job, *, check_cancelled, on_progress):
            self.assertEqual(store.recover_stale_moa_jobs(caller_role='admin'), [job['id']])
            check_cancelled()
            self.fail('Worker continued after administrator revoked its lease')

        result = moa_runner.execute_moa_job(store, job, moa_executor=execute)
        self.assertEqual(result['status'], 'lease_revoked')
        self.assertEqual(store.get_moa_job(job['id'])['status'], 'failed')

    def test_cancel_arriving_at_terminal_write_is_acknowledged(self):
        from unittest.mock import Mock, patch

        store = Store(':memory:')
        self.addCleanup(store.close)
        update = store.update_moa_job

        def cancel_before_terminal(job_id, **fields):
            if fields.get('status') in ('done', 'failed'):
                store.request_cancel_moa_job(job_id)
            return update(job_id, **fields)

        with patch.object(store, 'update_moa_job', side_effect=cancel_before_terminal):
            for succeeds in (True, False):
                with self.subTest(succeeds=succeeds):
                    store.create_moa_job(str(succeeds), 'cli', 'Compare options')
                    job = store.claim_next_moa_job()
                    execute = Mock(return_value={'final_reply': 'Answer'})
                    if not succeeds:
                        execute.side_effect = RuntimeError('execution failed')
                    summary = moa_runner.execute_moa_job(store, job, moa_executor=execute)
                    self.assertEqual(summary['status'], 'cancelled')
                    self.assertEqual(store.get_moa_job(job['id'])['status'], 'cancelled')
                    notices = [n['text'] for n in store.list_system_notifications() if n['source_id'] == job['id']]
                    self.assertEqual(notices, [f"已停止并取消多代理任务 {job['id']}。"])


class TestMoaProtocol(unittest.TestCase):
    def test_allowlist_strips_request_user_input_and_rejects_shell(self):
        declared, declared_map, _ = moa_protocol.validate_codex_moa_tools(
            _codex_moa_tools(include_user_input=True),
        )
        names = [d['name'] for d in declared]
        self.assertEqual(names, ['spawn_agent', 'wait_agent'])
        self.assertNotIn('request_user_input', names)
        self.assertIn(moa_protocol.encode_tool_name('multi_agent_v1', 'spawn_agent'), declared_map)

        with self.assertRaises(ValueError):
            moa_protocol.validate_codex_moa_tools([
                {'type': 'function', 'name': 'shell', 'parameters': {'type': 'object', 'properties': {}}},
            ])

    def test_duplicate_call_id_rejected_and_agent_message_v2_preserved(self):
        base = {
            'model': 'gpt-5.4',
            'instructions': 'Coordinate experts.',
            'tools': _codex_moa_tools(),
            'input': [
                {'type': 'function_call', 'call_id': 'c1', 'namespace': 'multi_agent_v1', 'name': 'spawn_agent', 'arguments': '{"prompt":"A"}'},
                {'type': 'function_call', 'call_id': 'c1', 'namespace': 'multi_agent_v1', 'name': 'spawn_agent', 'arguments': '{"prompt":"B"}'},
            ],
        }
        with self.assertRaises(ValueError):
            moa_protocol.parse_codex_moa_request(base)

        v2 = {
            'model': 'gpt-5.4',
            'instructions': 'Coordinate experts.',
            'tools': _codex_moa_tools(namespace='collaboration'),
            'input': [
                {
                    'type': 'agent_message',
                    'author': 'researcher-1',
                    'recipient': 'coordinator',
                    'content': [{'type': 'input_text', 'text': 'Findings ready.'}],
                },
            ],
        }
        parsed = moa_protocol.parse_codex_moa_request(v2)
        self.assertEqual(len(parsed['events']), 1)
        ev = parsed['events'][0]
        self.assertIn('researcher-1', ev['text'])
        self.assertIn('coordinator', ev['text'])
        self.assertIn('Findings ready.', ev['text'])

        # Reject non-text blocks inside agent_message
        v2_bad = {
            'model': 'gpt-5.4',
            'tools': _codex_moa_tools(namespace='collaboration'),
            'input': [
                {
                    'type': 'agent_message',
                    'author': 'researcher-1',
                    'content': [{'type': 'input_image', 'image_url': 'https://example.com/a.png'}],
                },
            ],
        }
        with self.assertRaises(ValueError):
            moa_protocol.parse_codex_moa_request(v2_bad)

    def test_gemini_thought_signature_and_cross_model_sentinel(self):
        cache = moa_protocol.ThoughtSignatureCache()
        flat_spawn = moa_protocol.encode_tool_name('multi_agent_v1', 'spawn_agent')
        declared_map = {flat_spawn: ('multi_agent_v1', 'spawn_agent')}
        upstream_reply = {
            'candidates': [{
                'finishReason': 'STOP',
                'content': {
                    'role': 'model',
                    'parts': [{
                        'functionCall': {'name': flat_spawn, 'args': {'prompt': 'Check benchmarks'}},
                        'thoughtSignature': 'sig-gemini-primary-123',
                    }],
                },
            }],
        }
        resp = moa_protocol.from_gemini_moa(
            upstream_reply, 'gpt-5.4', declared_map, upstream_model='gemini-primary', sig_cache=cache,
        )
        call_id = resp['output'][0]['call_id']

        followup = {
            'model': 'gpt-5.4',
            'tools': _codex_moa_tools(),
            'input': [
                {'role': 'user', 'content': 'Compare engines'},
                {'type': 'function_call', 'call_id': call_id, 'namespace': 'multi_agent_v1', 'name': 'spawn_agent', 'arguments': '{"prompt":"Check benchmarks"}'},
                {'type': 'function_call_output', 'call_id': call_id, 'output': 'Done'},
            ],
        }
        # Same model replays exact cached thoughtSignature
        same_req, _ = moa_protocol.to_gemini_moa(
            followup, model='gemini-primary', sig_cache=cache, allow_skip_signature=False,
        )
        fc_part = [p for c in same_req['contents'] for p in c['parts'] if 'functionCall' in p][0]
        self.assertEqual(fc_part.get('thoughtSignature'), 'sig-gemini-primary-123')

        # Confirmed cross-model replay injects SKIP_THOUGHT_SIGNATURE sentinel automatically
        cross_confirmed, _ = moa_protocol.to_gemini_moa(
            followup, model='gemini-fallback', sig_cache=cache, allow_skip_signature=False,
        )
        fc_cross = [p for c in cross_confirmed['contents'] for p in c['parts'] if 'functionCall' in p][0]
        self.assertEqual(fc_cross.get('thoughtSignature'), moa_protocol.SKIP_THOUGHT_SIGNATURE)

        # Unknown call_id (not in sig_cache): omitted unless allow_skip_signature=True
        unknown_followup = {
            'model': 'gpt-5.4',
            'tools': _codex_moa_tools(),
            'input': [
                {'role': 'user', 'content': 'Compare engines'},
                {'type': 'function_call', 'call_id': 'unknown-cid', 'namespace': 'multi_agent_v1', 'name': 'spawn_agent', 'arguments': '{"prompt":"X"}'},
                {'type': 'function_call_output', 'call_id': 'unknown-cid', 'output': 'Done'},
            ],
        }
        unk_no_skip, _ = moa_protocol.to_gemini_moa(
            unknown_followup, model='gemini-fallback', sig_cache=cache, allow_skip_signature=False,
        )
        fc_unk_no_skip = [p for c in unk_no_skip['contents'] for p in c['parts'] if 'functionCall' in p][0]
        self.assertNotIn('thoughtSignature', fc_unk_no_skip)

        unk_skip, _ = moa_protocol.to_gemini_moa(
            unknown_followup, model='gemini-fallback', sig_cache=cache, allow_skip_signature=True,
        )
        fc_unk_skip = [p for c in unk_skip['contents'] for p in c['parts'] if 'functionCall' in p][0]
        self.assertEqual(fc_unk_skip.get('thoughtSignature'), moa_protocol.SKIP_THOUGHT_SIGNATURE)

    def test_deepseek_thinking_reasoning_content_parallel_calls_and_merged_assistant(self):
        cache = moa_protocol.ThoughtSignatureCache()
        flat_spawn = moa_protocol.encode_tool_name('multi_agent_v1', 'spawn_agent')
        declared_map = {flat_spawn: ('multi_agent_v1', 'spawn_agent')}
        ds_reply = {
            'choices': [{
                'finish_reason': 'tool_calls',
                'message': {
                    'role': 'assistant',
                    'content': '',
                    'reasoning_content': 'Plan: spawn two complementary experts in parallel.',
                    'tool_calls': [
                        {'id': 'call_a', 'type': 'function', 'function': {'name': flat_spawn, 'arguments': '{"prompt":"A"}'}},
                        {'id': 'call_b', 'type': 'function', 'function': {'name': flat_spawn, 'arguments': '{"prompt":"B"}'}},
                    ],
                },
            }],
        }
        resp = moa_protocol.from_deepseek_moa(
            ds_reply, 'gpt-5.4', declared_map, upstream_model='deepseek-flash', sig_cache=cache,
        )
        self.assertEqual(len(resp['output']), 2)
        cid_a = resp['output'][0]['call_id']
        cid_b = resp['output'][1]['call_id']
        # Both parallel call_ids must map to cached reasoning_content
        self.assertEqual(cache.get(cid_a, 'deepseek-flash'), 'Plan: spawn two complementary experts in parallel.')
        self.assertEqual(cache.get(cid_b, 'deepseek-flash'), 'Plan: spawn two complementary experts in parallel.')

        followup = {
            'model': 'gpt-5.4',
            'tools': _codex_moa_tools(),
            'input': [
                {'role': 'user', 'content': 'Compare options'},
                {'role': 'assistant', 'content': 'Launching experts now.'},
                {'type': 'function_call', 'call_id': cid_a, 'namespace': 'multi_agent_v1', 'name': 'spawn_agent', 'arguments': '{"prompt":"A"}'},
                {'type': 'function_call', 'call_id': cid_b, 'namespace': 'multi_agent_v1', 'name': 'spawn_agent', 'arguments': '{"prompt":"B"}'},
                {'type': 'function_call_output', 'call_id': cid_a, 'output': 'Result A'},
                {'type': 'function_call_output', 'call_id': cid_b, 'output': 'Result B'},
            ],
        }
        ds_req, _ = moa_protocol.to_deepseek_moa(followup, 'deepseek-flash', sig_cache=cache)
        assistant_msgs = [m for m in ds_req['messages'] if m.get('role') == 'assistant']
        # Adjacent assistant text + parallel tool calls merged into a single assistant message with reasoning_content
        self.assertEqual(len(assistant_msgs), 1)
        self.assertEqual(assistant_msgs[0]['content'], 'Launching experts now.')
        self.assertEqual(len(assistant_msgs[0]['tool_calls']), 2)
        self.assertEqual(
            assistant_msgs[0]['reasoning_content'],
            'Plan: spawn two complementary experts in parallel.',
        )

    def test_bedrock_converse_and_multi_item_sse(self):
        payload = {
            'model': 'gpt-5.4',
            'instructions': 'Coordinate experts.',
            'tools': _codex_moa_tools(),
            'input': [
                {'role': 'user', 'content': 'Analyze trade-offs'},
                {'type': 'function_call', 'call_id': 'c1', 'namespace': 'multi_agent_v1', 'name': 'spawn_agent', 'arguments': '{"prompt":"Cost"}'},
                {'type': 'function_call_output', 'call_id': 'c1', 'output': 'Low cost'},
            ],
        }
        br_req, declared_map = moa_protocol.to_bedrock_moa(payload)
        self.assertIn('toolConfig', br_req)
        self.assertEqual(len(br_req['toolConfig']['tools']), 2)
        flat_spawn = moa_protocol.encode_tool_name('multi_agent_v1', 'spawn_agent')

        br_resp = moa_protocol.from_bedrock_moa(
            {
                'stopReason': 'tool_use',
                'output': {
                    'message': {
                        'role': 'assistant',
                        'content': [
                            {'toolUse': {'toolUseId': 'tu-1', 'name': flat_spawn, 'input': {'prompt': 'A'}}},
                            {'toolUse': {'toolUseId': 'tu-2', 'name': flat_spawn, 'input': {'prompt': 'B'}}},
                        ],
                    },
                },
            },
            'gpt-5.4',
            declared_map,
        )
        self.assertEqual(len(br_resp['output']), 2)
        events = list(moa_protocol.stream_moa_events(br_resp))
        added = [ev for name, ev in events if name == 'response.output_item.added']
        self.assertEqual([ev['output_index'] for ev in added], [0, 1])


class TestGeminiProxyMoa(unittest.TestCase):
    def test_moa_route_header_guard_capacity_isolation_and_quota_fallback(self):
        release_moa = threading.Event()
        moa_started = threading.Event()
        calls = {'foreground': 0, 'moa_models': [], 'inject_quota': True}

        class _FakeUpstream:
            def __init__(self):
                self.lock = threading.Lock()

            def generate(self, key, model, body, *, timeout=60):
                is_moa = bool(body.get('tools'))
                if is_moa:
                    with self.lock:
                        calls['moa_models'].append(model)
                        inject_quota = calls['inject_quota']
                    if model == 'gemini-3-pro' and inject_quota:
                        raise gemini_proxy.UpstreamError(
                            429, 'quota', retryable=True, kind='provider_quota',
                            upstream_status='429', retry_after_seconds=1,
                        )
                    text0 = body.get('contents', [{}])[0].get('parts', [{}])[0].get('text', '')
                    if text0 == 'BLOCK_ME':
                        moa_started.set()
                        release_moa.wait(timeout=5.0)
                    return {
                        'candidates': [{
                            'finishReason': 'STOP',
                            'content': {'role': 'model', 'parts': [{'text': f'moa-ok:{model}'}]},
                        }],
                    }
                with self.lock:
                    calls['foreground'] += 1
                return {
                    'candidates': [{
                        'finishReason': 'STOP',
                        'content': {'role': 'model', 'parts': [{'text': '{"reply":"fg-ok"}'}]},
                    }],
                }

        with tempfile.TemporaryDirectory() as tmp:
            key_file = Path(tmp) / 'key'
            key_file.write_text('fake-gemini-key', encoding='utf-8')
            key_file.chmod(0o600)
            fb_file = Path(tmp) / 'fallback_model'
            fb_file.write_text('gemini-2.5-flash', encoding='utf-8')
            fb_file.chmod(0o600)
            token_str = 'p' * 40
            srv = gemini_proxy.GeminiServer(
                ('127.0.0.1', 0), token_str.encode('ascii'), str(key_file),
                model='gemini-3-pro',
                upstream=_FakeUpstream(),
            )
            t = threading.Thread(target=srv.serve_forever, daemon=True)
            t.start()
            try:
                base = f'http://127.0.0.1:{srv.server_address[1]}'
                # 1. Non-codex caller rejected with 403
                st, _ = _http_json(
                    'POST', base + '/v1/moa/responses',
                    {'model': 'gpt-5.4', 'input': 'hi', 'tools': []},
                    headers={'Authorization': 'Bearer ' + token_str, 'User-Agent': 'curl/8.0'},
                )
                self.assertEqual(st, 403)

                # 2. Codex caller succeeds and falls back on 429 quota error
                codex_hdrs = {
                    'Authorization': 'Bearer ' + token_str,
                    'X-Personal-Agent-Client': 'codex',
                    'User-Agent': 'codex_cli_rs/0.118.0',
                    'OpenAI-Beta': 'responses=experimental',
                }
                moa_body = {
                    'model': 'gpt-5.4',
                    'stream': False,
                    'tools': _codex_moa_tools(),
                    'input': [{'role': 'user', 'content': 'Quick check'}],
                }
                st, doc = _http_json('POST', base + '/v1/moa/responses', moa_body, headers=codex_hdrs)
                self.assertEqual(st, 200)
                self.assertIn('gemini-3-pro', calls['moa_models'])
                self.assertIn('gemini-2.5-flash', calls['moa_models'])
                self.assertEqual(doc['output'][0]['content'][0]['text'], 'moa-ok:gemini-2.5-flash')

                # 3. Occupy MOA slots (6 active) and confirm foreground /v1/responses is NOT starved
                calls['inject_quota'] = False
                block_body = dict(moa_body)
                block_body['input'] = [{'role': 'user', 'content': 'BLOCK_ME'}]
                for _ in range(6):
                    th = threading.Thread(
                        target=_http_raw,
                        args=('POST', base + '/v1/moa/responses', block_body, codex_hdrs, 8.0),
                        daemon=True,
                    )
                    th.start()
                self.assertTrue(moa_started.wait(timeout=3.0))
                time.sleep(0.15)

                fg_t0 = time.monotonic()
                fg_st, _ = _http_raw(
                    'POST', base + '/v1/responses',
                    {'model': 'gpt-5.4', 'stream': False, 'input': 'Hello foreground'},
                    headers={'Authorization': 'Bearer ' + token_str},
                    timeout=3.0,
                )
                fg_elapsed = time.monotonic() - fg_t0
                self.assertEqual(fg_st, 200)
                self.assertLess(fg_elapsed, 1.5)
                self.assertGreaterEqual(calls['foreground'], 1)
            finally:
                release_moa.set()
                srv.shutdown()
                srv.server_close()


class TestHarnessWorkerMoa(unittest.TestCase):
    def test_cancel_requires_the_active_job_and_claim_token(self):
        worker = object.__new__(harness_worker.Server)
        worker._moa_state_lock = threading.Lock()
        cancel, done = threading.Event(), threading.Event()
        done.set()
        for job_id, token in ((None, 'tok'), ('job', ''), ('job', None)):
            with self.assertRaises(ValueError):
                worker.register_active_moa(job_id, cancel, done, claim_token=token)
        worker.register_active_moa('job', cancel, done, claim_token='tok')
        for job_id, token in ((None, None), ('job', ''), (None, 'tok'), ('job', 'stale'), ('other', 'tok')):
            with self.subTest(job_id=job_id, token=token):
                self.assertFalse(worker.cancel_active_moa(job_id, claim_token=token))
                self.assertFalse(cancel.is_set())
        self.assertTrue(worker.cancel_active_moa('job', claim_token='tok'))
        self.assertTrue(cancel.is_set())

    def test_codex_swarm_remains_available_if_only_subagents_probe_fails(self):
        from unittest.mock import patch

        with patch.object(harness_worker.Harness, 'prepare', return_value=None), patch.object(
            harness_worker, 'check_codex_moa_toolset', side_effect=lambda *args, mode: mode == 'swarm',
        ):
            harness = harness_worker.Harness('codex', binary='codex')
        state = harness.moa_health()
        self.assertTrue(state['moa_ready'])
        self.assertEqual(state['moa_modes'], {'subagents': False, 'workflow': False, 'swarm': True})

    def test_health_contract_live_cancel_fencing_and_process_group_reap(self):
        with tempfile.TemporaryDirectory() as tmp:
            pid_file = Path(tmp) / 'grandchild.pid'
            fake_adapter = Path(tmp) / 'fake_dsh.py'
            fake_adapter.write_text(
                'import json, os, subprocess, sys, time\n'
                'if "--check" in sys.argv:\n'
                '    print("ok")\n'
                '    sys.exit(0)\n'
                'if "--moa" in sys.argv:\n'
                '    _ = sys.stdin.read()\n'
                '    child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"])\n'
                f'    open({str(pid_file)!r}, "w").write(str(child.pid))\n'
                '    time.sleep(30)\n'
                '    print(json.dumps({"final_reply": "late"}))\n'
                '    sys.exit(0)\n'
                'print(json.dumps({"reply": "ok"}))\n',
                encoding='utf-8',
            )
            fake_adapter.chmod(0o700)

            old_key = os.environ.get('DEEPSEEK_API_KEY')
            os.environ['DEEPSEEK_API_KEY'] = 'sk-test-offline-key'
            try:
                harness = harness_worker.Harness('deepseekharness', adapter=str(fake_adapter))
                token_str = 'w' * 40
                srv = harness_worker.Server(('127.0.0.1', 0), harness, token_str.encode('ascii'))
                t = threading.Thread(target=srv.serve_forever, daemon=True)
                t.start()
                try:
                    base = f'http://127.0.0.1:{srv.server_address[1]}'
                    hdrs = {'Authorization': 'Bearer ' + token_str}

                    # Legacy /health keeps exact 4 keys
                    st, health = _http_json('GET', base + '/health', headers=hdrs)
                    self.assertEqual(st, 200)
                    self.assertEqual(set(health.keys()), {'kind', 'provider', 'ready', 'reason'})
                    self.assertTrue(health['ready'])

                    # /v1/moa/health exposes moa_ready + per-mode moa_modes
                    st, mhealth = _http_json('GET', base + '/v1/moa/health', headers=hdrs)
                    self.assertEqual(st, 200)
                    self.assertTrue(mhealth['moa_ready'])
                    self.assertIn('moa_modes', mhealth)

                    # Start a long-running MOA job with claim_token
                    res_box = {}
                    def _run():
                        res_box['status'], res_box['doc'] = _http_json(
                            'POST', base + '/v1/moa',
                            {
                                'job_id': 'job-cancel-1',
                                'claim_token': 'tok-valid-1',
                                'request_text': 'Analyze deeply',
                                'mode': 'subagents',
                                'timeout_seconds': 30,
                            },
                            headers=hdrs,
                            timeout=20.0,
                        )
                    run_th = threading.Thread(target=_run, daemon=True)
                    run_th.start()

                    # Wait for grandchild pid to appear
                    deadline = time.monotonic() + 5.0
                    while not pid_file.exists() and time.monotonic() < deadline:
                        time.sleep(0.05)
                    self.assertTrue(pid_file.exists(), 'fake worker did not spawn grandchild')
                    gc_pid = int(pid_file.read_text(encoding='utf-8').strip())

                    # Wrong claim_token must NOT cancel the running job
                    cst_wrong, cdoc_wrong = _http_json(
                        'POST', base + '/v1/moa/cancel',
                        {'job_id': 'job-cancel-1', 'claim_token': 'tok-STALE'},
                        headers=hdrs,
                    )
                    self.assertEqual(cst_wrong, 200)
                    self.assertFalse(cdoc_wrong['cancelled'])
                    self.assertTrue(run_th.is_alive())

                    # Matching (job_id, claim_token) cancels cleanly and reaps grandchild process group
                    cst, cdoc = _http_json(
                        'POST', base + '/v1/moa/cancel',
                        {'job_id': 'job-cancel-1', 'claim_token': 'tok-valid-1'},
                        headers=hdrs,
                    )
                    self.assertEqual(cst, 200)
                    self.assertTrue(cdoc['cancelled'])
                    run_th.join(timeout=8.0)
                    self.assertFalse(run_th.is_alive())
                    self.assertEqual(res_box['status'], 499)
                    self.assertEqual(res_box['doc'].get('kind'), 'cancelled')

                    # Confirm grandchild process is dead (0 orphan children)
                    reap_deadline = time.monotonic() + 3.0
                    alive = True
                    while time.monotonic() < reap_deadline:
                        try:
                            os.kill(gc_pid, 0)
                            time.sleep(0.05)
                        except ProcessLookupError:
                            alive = False
                            break
                    self.assertFalse(alive, f'grandchild pid {gc_pid} survived worker cancellation!')
                finally:
                    srv.shutdown()
                    srv.server_close()
            finally:
                if old_key is None:
                    os.environ.pop('DEEPSEEK_API_KEY', None)
                else:
                    os.environ['DEEPSEEK_API_KEY'] = old_key

    def test_dsh_adapter_moa_blocks_dangerous_plugins(self):
        for dangerous in ('tool-bash', 'tool-fs', 'tool-web', 'mcp-resources', 'subprocess', 'bash-sandbox', 'tool-ask-user', 'tool-subagent-fork'):
            self.assertIn(dangerous, dsh_adapter.MOA_DISABLED_PLUGINS)
        prompt = dsh_adapter.build_moa_prompt('Compare Redis vs SQLite', mode='subagents')
        self.assertNotIn('微信', prompt)
        self.assertIn('适合聊天阅读', prompt)


class TestMoaControlPlaneAndRunner(unittest.TestCase):
    def test_deploy_consumption_requires_prepared_grant_even_on_first_attempt(self):
        store = Store(':memory:')
        self.addCleanup(store.close)
        job, _ = store.create_feature_job('first', 'cli', 'Feature')
        key = job['id']
        lease = store.claim_next_feature_job(caller_role='runner')['claim_token']
        store.update_feature_job(
            key, caller_role='runner', claim_token=lease, status='awaiting_deploy', pr_number=1,
            head_sha='a' * 40, pr_url='https://github.com/example/example/pull/1',
        )
        store.request_deploy_feature_job(key)
        with self.assertRaises(PermissionError):
            store.redeem_feature_deploy_grant(key)
        self.assertEqual(store.get_feature_job(key)['status'], 'deploy_queued')
        grant = store.redeem_feature_deploy_grant(key, prepare_only=True)['deploy_grant_id']
        for _ in range(2):
            self.assertEqual(store.redeem_feature_deploy_grant(key, pending_grant_id=grant)['status'], 'deploying')

    def test_diagnostic_recovery_preserves_active_lease_and_fences_stale_worker(self):
        from unittest.mock import patch

        store = Store(':memory:')
        self.addCleanup(store.close)
        with patch('server.store.now_iso', return_value='2026-01-01T12:00:00+00:00'):
            diag, _ = store.create_diag_request()
            first = store.claim_next_diag_request()['claim_token']
            self.assertEqual(store.recover_stale_diag_requests(caller_role='runner'), [])
            self.assertIsNone(store.claim_next_diag_request())
        with patch('server.store.now_iso', return_value='2026-01-01T12:16:00+00:00'):
            self.assertEqual(store.recover_stale_diag_requests(caller_role='runner'), [diag['id']])
            second = store.claim_next_diag_request()['claim_token']
            with self.assertRaises(PermissionError):
                store.finish_diag_request(diag['id'], 'late', caller_role='runner', claim_token=first)
            saved = store.finish_diag_request(diag['id'], 'done', caller_role='runner', claim_token=second)
            self.assertEqual(saved['result_text'], 'done')

    def test_running_job_rejects_tokenless_progress_and_notifications(self):
        store = Store(':memory:')
        self.addCleanup(store.close)
        job, _ = store.create_moa_job('msg', 'cli', 'Compare options')
        store.claim_next_moa_job()
        public_job = store.get_moa_job(job['id'])
        for token in (None, ''):
            with self.subTest(token=token):
                writes = store.db.total_changes
                result = store.update_moa_job(
                    job['id'], claim_token=token, stage='delegating',
                    delegated_agents=[{'role': 'Analyst'}], notify_text='Progress',
                )
                self.assertEqual(result, public_job)
                self.assertNotIn('claim_token', result)
                self.assertEqual(store.db.total_changes, writes)
                self.assertEqual(store.list_system_notifications(), [])

    def test_stale_job_recovery_honors_pending_cancellation(self):
        store = Store(':memory:')
        self.addCleanup(store.close)
        for cancel in (False, True):
            with self.subTest(cancel=cancel):
                job, _ = store.create_moa_job(str(cancel), 'cli', 'Compare options')
                key = job['id']
                store.claim_next_moa_job()
                if cancel:
                    store.request_cancel_moa_job(key)
                self.assertEqual(store.recover_stale_moa_jobs('Restart'), [key])
                self.assertEqual(store.recover_stale_moa_jobs('Restart'), [])
                recovered = store.get_moa_job(key)
                self.assertEqual(recovered['status'], 'cancelled' if cancel else 'failed')
                self.assertEqual(recovered['stage'], 'cancelled' if cancel else 'interrupted')
                self.assertTrue(recovered['finished_at'])
                token = store.db.execute('SELECT claim_token FROM moa_jobs WHERE id=?', (key,)).fetchone()[0]
                self.assertEqual(token, '')
                notices = [n for n in store.list_system_notifications() if n['source_id'] == key]
                self.assertEqual([n['dedupe_key'] for n in notices], [f'moa_terminal:{key}'])
                if cancel:
                    self.assertEqual(recovered['error'], '用户已取消任务')
                    self.assertEqual(notices[0]['text'], f'已停止并取消多代理任务 {key}。')
                else:
                    self.assertIn('Restart', recovered['error'])
                    self.assertIn('preparing', recovered['error'])
                    self.assertIn('失败', notices[0]['text'])

    def test_paired_device_can_read_moa_settings_and_job_but_cannot_cancel(self):
        from http.client import HTTPResponse
        from socket import socketpair
        from types import SimpleNamespace
        from server.http_server import Handler

        with tempfile.TemporaryDirectory() as tmp:
            app = Application(tmp, demo=True)
            try:
                token = app.pair(app.issue_pair())['token']
                job, _ = app.store.create_moa_job('msg', 'cli', 'Compare options')
                self.assertTrue(app.store.claim_next_moa_job()['claim_token'])
                job_path = '/api/v1/im/moa/jobs/' + job['id']

                def request(method, path):
                    client, server = socketpair()
                    with client, server:
                        client.sendall(f'{method} {path} HTTP/1.0\r\nAuthorization: Bearer {token}\r\n\r\n'.encode())
                        Handler(server, ('127.0.0.1', 0), SimpleNamespace(app=app))
                        with HTTPResponse(client) as response:
                            response.begin()
                            return response.status, json.load(response)

                status, settings = request('GET', '/api/v1/im/moa/settings')
                self.assertEqual(status, 200)
                self.assertEqual(settings, app.store.moa_config())
                self.assertNotIn('claim_token', settings)
                status, data = request('GET', job_path)
                self.assertEqual(status, 200)
                self.assertEqual(data['job']['id'], job['id'])
                self.assertNotIn('claim_token', data['job'])
                self.assertEqual(request('POST', job_path + '/cancel')[0], 403)
                self.assertFalse(app.store.get_moa_job(job['id'])['cancel_requested'])
            finally:
                app.close()

    def test_legacy_db_migration_and_claim_token_fencing(self):
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / 'legacy.db'
            conn = sqlite3.connect(db_path)
            conn.execute(
                '''CREATE TABLE moa_jobs (
                    id TEXT PRIMARY KEY,
                    seq INTEGER NOT NULL UNIQUE,
                    message_id TEXT UNIQUE,
                    channel TEXT NOT NULL,
                    request_text TEXT NOT NULL,
                    trigger_source TEXT NOT NULL DEFAULT 'command',
                    mode TEXT NOT NULL DEFAULT 'subagents',
                    status TEXT NOT NULL,
                    stage TEXT NOT NULL DEFAULT 'queued',
                    fast_reply TEXT NOT NULL DEFAULT '',
                    delegated_agents_json TEXT NOT NULL DEFAULT '[]',
                    final_reply TEXT NOT NULL DEFAULT '',
                    duration_seconds REAL,
                    error TEXT NOT NULL DEFAULT '',
                    cancel_requested INTEGER NOT NULL DEFAULT 0,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    started_at TEXT,
                    finished_at TEXT
                )'''
            )
            conn.commit()
            conn.close()

            store = Store(str(db_path))
            try:
                # Fresh DB / migrated DB defaults moa_auto_route to False
                self.assertFalse(store.moa_auto_route())
                self.assertTrue(store.moa_enabled())

                # Verify migrated columns exist
                cols = {r[1] for r in store.db.execute('PRAGMA table_info(moa_jobs)').fetchall()}
                self.assertIn('engine', cols)
                self.assertIn('claim_token', cols)

                # Enqueue job, verify public views strip claim_token, claim returns claim_token
                created, replayed = store.create_moa_job(
                    'msg-legacy-1',
                    'im:telegram:abc123',
                    'Compare architectures',
                    mode='subagents',
                    engine='codex',
                    fast_reply='收到，先给你简答。',
                )
                self.assertFalse(replayed)
                self.assertNotIn('claim_token', created)
                self.assertNotIn('claim_token', store.get_moa_job(created['id']))
                self.assertNotIn('claim_token', store.list_moa_jobs()[0])

                claimed = store.claim_next_moa_job()
                self.assertIsNotNone(claimed)
                tok = claimed.get('claim_token')
                self.assertTrue(tok and len(tok) >= 16)
                self.assertNotIn('claim_token', store.get_moa_job(created['id']))

                # Stale claim_token update is rejected (fenced: status/error unchanged, no outbox written)
                rejected = store.update_moa_job(
                    created['id'],
                    claim_token='stale-token',
                    status='failed',
                    stage='failed',
                    error='stale',
                    notify_text='stale failure',
                    notify_key=f'moa_terminal:{created["id"]}',
                )
                self.assertEqual(rejected['status'], 'running')
                self.assertEqual(rejected['error'], '')
                self.assertEqual(store.get_moa_job(created['id'])['status'], 'running')
                self.assertEqual(len([n for n in store.list_system_notifications(limit=50) if n['source_id'] == created['id']]), 0)

                # Valid claim_token completes job once and writes 1 notification
                done = store.update_moa_job(
                    created['id'],
                    claim_token=tok,
                    status='done',
                    stage='done',
                    final_reply='Final synthesis ready.',
                    notify_text='Final synthesis ready.',
                    notify_key=f'moa_terminal:{created["id"]}',
                    record_history=True,
                )
                self.assertEqual(done['status'], 'done')

                # Second terminal transition cannot overwrite terminal state or duplicate outbox
                second = store.update_moa_job(
                    created['id'],
                    claim_token=tok,
                    status='cancelled',
                    stage='cancelled',
                    notify_text='Duplicate cancel',
                    notify_key=f'moa_terminal:{created["id"]}',
                )
                self.assertEqual(second['status'], 'done')
                self.assertEqual(store.get_moa_job(created['id'])['status'], 'done')
                notifs = store.list_system_notifications(limit=50)
                self.assertEqual(len([n for n in notifs if n['source_id'] == created['id']]), 1)
            finally:
                store.close()

    def test_active_harness_fast_reply_budget_and_insert_order(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = Store(str(Path(tmp) / 'agent.db'))
            seen_events = []

            class _SlowHarness:
                active = 'codex-cloud'

                def active_snapshot(self):
                    return ('codex-cloud', 1)

                def run(self, target, messages, *, timeout=None, priority=None):
                    seen_events.append(('fast_reply_timeout', target, timeout))
                    # Must NOT have inserted a claimable queued job yet!
                    seen_events.append(('jobs_during_fast_reply', len(store.list_moa_jobs())))
                    return {'reply': 'Quick preliminary answer.'}

            orig_create = store.create_moa_job
            def _tracked_create(*args, **kwargs):
                seen_events.append(('create_moa_job', kwargs.get('engine')))
                return orig_create(*args, **kwargs)
            store.create_moa_job = _tracked_create

            try:
                agent = Agent(store, demo=False)
                agent.mode = 'model'
                agent.harnesses = _SlowHarness()
                out = agent.chat(
                    '/moa @codex 深入对比 SQLite 与 DuckDB',
                    'msg-fast-1',
                    channel='im:telegram:deadbeef',
                    standalone_text=True,
                )
                self.assertIn('moa_job_id', out)
                self.assertEqual(out['moa_engine'], 'codex')
                # Fast reply ran BEFORE create_moa_job, with timeout strictly <= 4.0s
                self.assertEqual(seen_events[0][0], 'fast_reply_timeout')
                self.assertEqual(seen_events[0][1], 'codex-cloud')
                self.assertLessEqual(seen_events[0][2], 4.0)
                self.assertEqual(seen_events[1], ('jobs_during_fast_reply', 0))
                self.assertEqual(seen_events[2], ('create_moa_job', 'codex'))
            finally:
                store.close()

    def test_prepare_isolated_moa_home_guards_overlap_and_symlink(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            agy_home = base / 'agy-home'
            settings = agy_home / '.gemini' / 'antigravity-cli' / 'settings.json'
            settings.parent.mkdir(parents=True, exist_ok=True)
            settings.write_text('{"locked": true}', encoding='utf-8')

            with self.assertRaises(ValueError):
                moa_runner.prepare_isolated_moa_home(agy_home, agy_home)
            self.assertTrue(settings.is_file())

            with self.assertRaises(ValueError):
                moa_runner.prepare_isolated_moa_home(agy_home, agy_home / 'sub-moa')
            self.assertTrue(settings.is_file())

            link = base / 'moa-link'
            link.symlink_to(agy_home)
            with self.assertRaises(ValueError):
                moa_runner.prepare_isolated_moa_home(agy_home, link)
            self.assertTrue(settings.is_file())

    def test_error_sanitization_and_single_instance_flock_and_custom_engine(self):
        acc = moa_runner.MoaStreamAccumulator()
        msg = moa_runner._format_moa_error(1, acc, 'Traceback /secret/path/token.json leaked=abc')
        self.assertNotIn('/secret/path', msg)
        self.assertNotIn('leaked=abc', msg)

        with tempfile.TemporaryDirectory() as tmp:
            lock_path = Path(tmp) / '.moa-runner.lock'
            recover_calls = []
            claimed_jobs = []
            started = threading.Event()
            release = threading.Event()

            class _FakeBackend:
                def __init__(self):
                    self.queue = [
                        {'id': 'j1', 'engine': 'custom-demo', 'mode': 'subagents', 'request_text': 'Task 1', 'claim_token': 't1'},
                        {'id': 'j2', 'engine': 'custom-demo', 'mode': 'subagents', 'request_text': 'Task 2', 'claim_token': 't2'},
                    ]
                    self.updates = []

                def recover_stale(self):
                    recover_calls.append(1)
                    return []

                def claim_next(self):
                    if not self.queue:
                        return None
                    job = self.queue.pop(0)
                    claimed_jobs.append(job['id'])
                    return job

                def get_moa_job(self, job_id):
                    return {'id': job_id, 'status': 'running', 'cancel_requested': False}

                def update_moa_job(self, job_id, **fields):
                    self.updates.append((job_id, fields))
                    return {'id': job_id, **fields}

            class _CustomEngine(moa_runner.MoaEngineRunner):
                engine = 'custom-demo'

                def execute(self, job, *, check_cancelled=None, on_progress=None, timeout_seconds=300, context=None):
                    started.set()
                    release.wait(timeout=5.0)
                    return {
                        'final_reply': f'Custom answer for {job["request_text"]}',
                        'delegated_agents': [{'role': 'CustomExpert', 'type_name': 'custom', 'status': 'done'}],
                        'duration_seconds': 0.5,
                    }

            moa_runner.register_moa_engine('custom-demo', _CustomEngine())
            try:
                self.assertIn('custom-demo', moa_runner.list_moa_engines())
                backend = _FakeBackend()
                daemon_a = moa_runner.MoaRunnerDaemon(backend, lock_file=lock_path)
                daemon_b = moa_runner.MoaRunnerDaemon(backend, lock_file=lock_path)

                res_a = {}
                th_a = threading.Thread(target=lambda: res_a.update(daemon_a.run_once(recover=True)), daemon=True)
                th_a.start()
                self.assertTrue(started.wait(timeout=3.0))

                # Overlapping daemon_b MUST fail lock cleanly and NEVER call recover_stale()
                res_b = daemon_b.run_once(recover=True)
                self.assertFalse(res_b['locked'])
                self.assertFalse(res_b['claimed'])
                self.assertEqual(len(recover_calls), 1)

                release.set()
                th_a.join(timeout=5.0)
                self.assertTrue(res_a['locked'])
                self.assertTrue(res_a['claimed'])
                self.assertEqual(res_a['job_id'], 'j1')
                self.assertEqual(res_a['status'], 'done')
                self.assertEqual(claimed_jobs, ['j1'])
                self.assertEqual(len(backend.queue), 1)
            finally:
                moa_runner.unregister_moa_engine('custom-demo')


class TestCrossImMoaEndToEnd(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.state_dir = self.root / 'runtime'
        self.app = Application(str(self.state_dir), demo=True)
        self.srv = Server(('127.0.0.1', 0), self.app)
        self.thread = threading.Thread(target=self.srv.serve_forever, daemon=True)
        self.thread.start()
        self.base_url = f'http://127.0.0.1:{self.srv.server_address[1]}'
        self.admin_token = (self.state_dir / 'admin.token').read_text(encoding='utf-8').strip()
        self.admin_hdrs = {'Authorization': 'Bearer ' + self.admin_token}
        self.client = OpenPersonalAgentClient(self.base_url, token=self.admin_token)

    def tearDown(self):
        self.srv.shutdown()
        self.srv.server_close()
        self.app.close()
        self.tmp.cleanup()

    def _start_mock_worker(self, engine_name: str, token: str):
        recorded = []

        class _H(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_POST(self):
                if self.headers.get('Authorization') != 'Bearer ' + token:
                    self.send_response(401)
                    self.end_headers()
                    return
                size = int(self.headers.get('Content-Length', '0'))
                body = json.loads(self.rfile.read(size).decode('utf-8')) if size else {}
                recorded.append((self.path, body))
                if self.path == '/v1/moa':
                    out = {
                        'result': {
                            'final_reply': f'[{engine_name}] 综合结论：{body.get("request_text")}',
                            'delegated_agents': [{'role': f'{engine_name}-expert', 'type_name': 'research', 'status': 'done'}],
                            'duration_seconds': 0.8,
                            'native_subagent_calls': 2,
                        },
                    }
                    raw = json.dumps(out, ensure_ascii=False).encode('utf-8')
                    self.send_response(200)
                    self.send_header('Content-Type', 'application/json')
                    self.send_header('Content-Length', str(len(raw)))
                    self.end_headers()
                    self.wfile.write(raw)
                    return
                self.send_response(404)
                self.end_headers()

        srv = ThreadingHTTPServer(('127.0.0.1', 0), _H)
        th = threading.Thread(target=srv.serve_forever, daemon=True)
        th.start()
        tok_path = self.root / f'{engine_name}.token'
        tok_path.write_text(token, encoding='utf-8')
        return srv, f'http://127.0.0.1:{srv.server_address[1]}', tok_path, recorded

    def test_telegram_reply_forward_and_webhook_strict_bool(self):
        captured = []

        class _FakeClient:
            def send_message(self, msg):
                captured.append(msg)
                from connectors.sdk.types import AgentReply
                return AgentReply(reply='ok', mode='demo', connector_id='telegram')

            def register_connector(self, *args, **kwargs):
                return None

        api = TelegramBotAPI('fake-token', api_base='http://127.0.0.1:1')
        tg = TelegramConnector(_FakeClient(), api, allowed_chat_id='1001')
        tg.send_text = lambda *a, **k: None

        self.assertTrue(tg.process_update({'update_id': 1, 'message': {'message_id': 10, 'chat': {'id': 1001, 'type': 'private'}, 'text': 'hello'}}))
        self.assertTrue(tg.process_update({'update_id': 2, 'message': {'message_id': 11, 'chat': {'id': 1001, 'type': 'private'}, 'reply_to_message': {'message_id': 9}, 'text': 'replied'}}))
        self.assertTrue(tg.process_update({'update_id': 3, 'message': {'message_id': 12, 'chat': {'id': 1001, 'type': 'private'}, 'forward_origin': {'type': 'user'}, 'text': 'forwarded'}}))
        self.assertEqual([m.direct_message for m in captured], [True, False, False])

        # Webhook strictly rejects string "false" for direct_message / quoted_assistant
        self.client.register_connector('wh-bool', platform='webhook', capabilities=['text', 'push_outbox'])
        wh = build_webhook_server(
            '127.0.0.1',
            0,
            self.client,
            connector_id='wh-bool',
            platform='webhook',
            inbound_secret='sec-1',
        )
        t = threading.Thread(target=wh.serve_forever, daemon=True)
        t.start()
        try:
            wh_url = f'http://127.0.0.1:{wh.server_address[1]}/webhook'
            st, doc = _http_json(
                'POST', wh_url,
                {'sender_id': 'u1', 'message_id': 'm1', 'text': 'hi', 'direct_message': 'false'},
                headers={'X-Webhook-Secret': 'sec-1'},
            )
            self.assertEqual(st, 400)
            self.assertIn('boolean', doc.get('error', '').lower())

            st2, _ = _http_json(
                'POST', wh_url,
                {'sender_id': 'u1', 'message_id': 'm2', 'text': 'hi', 'quoted_assistant': 'true'},
                headers={'X-Webhook-Secret': 'sec-1'},
            )
            self.assertEqual(st2, 400)
        finally:
            wh.shutdown()
            wh.server_close()

    def test_cross_im_moa_e2e_strict_affinity_isolation_and_non_starvation(self):
        codex_srv, codex_origin, codex_tok, codex_calls = self._start_mock_worker('codex', 'c' * 40)
        dsh_srv, dsh_origin, dsh_tok, dsh_calls = self._start_mock_worker('deepseekharness', 'd' * 40)

        wh_pushes = []
        wh_secret = 'wh-hmac-secret-123'

        class _OutboxSink(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_POST(self):
                size = int(self.headers.get('Content-Length', '0'))
                raw = self.rfile.read(size)
                sig = self.headers.get('X-OPA-Signature', '')
                wh_pushes.append((raw, sig, json.loads(raw.decode('utf-8'))))
                self.send_response(200)
                self.send_header('Content-Type', 'application/json')
                self.send_header('Content-Length', '11')
                self.end_headers()
                self.wfile.write(b'{"ok":true}')

        sink_srv = ThreadingHTTPServer(('127.0.0.1', 0), _OutboxSink)
        threading.Thread(target=sink_srv.serve_forever, daemon=True).start()
        sink_url = f'http://127.0.0.1:{sink_srv.server_address[1]}/outbox'

        try:
            # Pair a device token to verify RBAC on /api/v1/im/moa/*
            code = self.app.issue_pair()
            pst, pdoc = _http_json('POST', self.base_url + '/api/pair', {'code': code, 'name': 'Test Web'})
            self.assertEqual(pst, 200)
            device_hdrs = {'Authorization': 'Bearer ' + pdoc['token']}

            # Register 3 IM connectors: telegram, feishu-wh (webhook), and wechat
            self.client.register_connector('telegram', platform='telegram', capabilities=['text', 'push_outbox'])
            self.client.register_connector(
                'feishu-wh', platform='feishu', capabilities=['text', 'push_outbox', 'webhook'],
                webhook_url=sink_url, webhook_secret=wh_secret,
            )
            wx_backend = IMGatewayWechatBackend(self.base_url, self.admin_token)
            wx_backend.register()

            # Bind all 3 connectors with colliding external message_id="msg-bind"
            self.client.send_message(InboundMessage(
                connector_id='telegram', platform='telegram', sender_id='tg-owner', message_id='msg-bind', text='你好',
            ))
            self.client.send_message(InboundMessage(
                connector_id='feishu-wh', platform='feishu', sender_id='fs-owner', message_id='msg-bind', text='你好',
            ))
            wx_backend.message({
                'id': 'msg-bind', 'sender_id': 'wx-owner', 'text': '你好',
                'received_at': time.time(), 'standalone_text': True,
            })

            # Submit MOA jobs from all 3 IMs with COLLIDING external message_id="msg-1"
            tg_reply = self.client.send_message(InboundMessage(
                connector_id='telegram', platform='telegram', sender_id='tg-owner', message_id='msg-1',
                text='/moa @codex Telegram 对比方案 A 与 B',
            ))
            fs_reply = self.client.send_message(InboundMessage(
                connector_id='feishu-wh', platform='feishu', sender_id='fs-owner', message_id='msg-1',
                text='/moa @deepseek Feishu 调研本地模型方案',
            ))
            wx_reply_text = wx_backend.message({
                'id': 'msg-1', 'sender_id': 'wx-owner', 'text': '/moa @codex WeChat 对比部署成本',
                'received_at': time.time(), 'standalone_text': True,
            })
            self.assertIn('已委派后台 Codex 多代理执行', wx_reply_text)
            wx_jobs = [j for j in self.app.store.list_moa_jobs() if j['channel'].startswith('wechat:')]
            self.assertEqual(len(wx_jobs), 1)
            wx_reply_doc = {'moa_job_id': wx_jobs[0]['id']}

            self.assertTrue(tg_reply.moa_job_id)
            self.assertEqual(tg_reply.moa_engine, 'codex')
            self.assertTrue(fs_reply.moa_job_id)
            self.assertEqual(fs_reply.moa_engine, 'deepseekharness')
            self.assertTrue(wx_reply_doc.get('moa_job_id'))
            self.assertEqual(len({tg_reply.moa_job_id, fs_reply.moa_job_id, wx_reply_doc['moa_job_id']}), 3)

            # RBAC on /api/v1/im/moa/*: device can GET (and never sees claim_token), cannot POST settings
            gst, gdoc = _http_json('GET', self.base_url + '/api/v1/im/moa/jobs', headers=device_hdrs)
            self.assertEqual(gst, 200)
            self.assertEqual(len(gdoc['jobs']), 3)
            for j in gdoc['jobs']:
                self.assertNotIn('claim_token', j)
            dst, _ = _http_json('POST', self.base_url + '/api/v1/im/moa/settings', {'engine': 'codex'}, headers=device_hdrs)
            self.assertEqual(dst, 403)
            ast, adoc = _http_json('POST', self.base_url + '/api/v1/im/moa/settings', {'engine': 'codex'}, headers=self.admin_hdrs)
            self.assertEqual(ast, 200)
            self.assertEqual(adoc['moa_engine'], 'codex')

            # Run standalone MoaRunnerDaemon (via HTTP MoaBackendClient) to process all 3 jobs
            runner_backend = moa_runner.MoaBackendClient(self.base_url, state_dir=self.state_dir)
            daemon = moa_runner.MoaRunnerDaemon(
                runner_backend,
                state_dir=self.state_dir,
                worker_endpoints={
                    'codex': (codex_origin, codex_tok),
                    'deepseekharness': (dsh_origin, dsh_tok),
                },
            )
            results = [daemon.run_once(recover=(i == 0)) for i in range(4)]
            self.assertEqual([r['claimed'] for r in results], [True, True, True, False])
            self.assertEqual([r['status'] for r in results[:3]], ['done', 'done', 'done'])
            self.assertEqual(len(codex_calls), 2)
            self.assertEqual(len(dsh_calls), 1)
            for _, payload in codex_calls + dsh_calls:
                self.assertTrue(payload.get('claim_token'))

            # Switch primary_connector to wechat — Telegram & Feishu MOA jobs MUST STILL route strictly to their source IM!
            self.client.set_primary_connector('wechat')

            # Legacy /api/outbox MUST ONLY see WeChat's MOA job, NEVER Telegram's or Feishu's!
            lst, ldoc = _http_json('GET', self.base_url + '/api/outbox', headers=self.admin_hdrs)
            self.assertEqual(lst, 200)
            legacy_source_ids = [it.get('source_id') for it in ldoc['items']]
            self.assertEqual(legacy_source_ids, [wx_reply_doc['moa_job_id']])

            # Each IM's outbox strictly receives ONLY its own MOA job
            tg_out = self.client.poll_outbox('telegram')
            fs_out = self.client.poll_outbox('feishu-wh')
            wx_out = self.client.poll_outbox('wechat')
            self.assertEqual([i.raw.get('source_id') for i in tg_out], [tg_reply.moa_job_id])
            self.assertEqual([i.raw.get('source_id') for i in fs_out], [fs_reply.moa_job_id])
            self.assertEqual([i.raw.get('source_id') for i in wx_out], [wx_reply_doc['moa_job_id']])
            self.assertIn('[codex]', tg_out[0].text)
            self.assertIn('[deepseekharness]', fs_out[0].text)

            # Wrong-connector revalidation masks the payload and a receipt from that connector is rejected.
            wrong_check = self.client.revalidate_outbox_item(tg_out[0].id, connector_id='wechat')
            self.assertFalse(wrong_check['active'])
            self.assertEqual(wrong_check['text'], '')
            self.assertEqual(wrong_check['recipient_id'], '')
            wrong_ack_st, _ = _http_json(
                'POST', f'{self.base_url}/api/v1/im/outbox/{tg_out[0].id}/ack',
                {'state': 'sent', 'connector_id': 'wechat'},
                headers=self.admin_hdrs,
            )
            self.assertEqual(wrong_ack_st, 401)
            legacy_ack_st, _ = _http_json(
                'POST', f'{self.base_url}/api/outbox/{tg_out[0].id}/result',
                {'state': 'sent'}, headers=self.admin_hdrs,
            )
            self.assertEqual(legacy_ack_st, 401)
            self.assertEqual([item.id for item in self.client.poll_outbox('telegram')], [tg_out[0].id])

            # Active webhook push delivers Feishu's MOA synthesis with valid HMAC signature
            push_res = self.client.push_webhook_outbox('feishu-wh')
            self.assertEqual(push_res['pushed'], 1)
            self.assertEqual(len(wh_pushes), 1)
            raw_body, sig_hdr, parsed_push = wh_pushes[0]
            self.assertTrue(verify_webhook_signature(wh_secret, raw_body, sig_hdr))
            self.assertEqual(parsed_push.get('source_id'), fs_reply.moa_job_id)

            # Deleting Telegram connector MUST NEVER misroute Telegram's pending MOA notification to primary (wechat)!
            self.client.delete_connector('telegram')
            self.assertEqual([i.raw.get('source_id') for i in self.client.poll_outbox('wechat')], [wx_reply_doc['moa_job_id']])
            _, ldoc2 = _http_json('GET', self.base_url + '/api/outbox', headers=self.admin_hdrs)
            self.assertEqual([it.get('source_id') for it in ldoc2['items']], [wx_reply_doc['moa_job_id']])

            # Non-starvation: enqueue 60 pending notifications on feishu-wh, then 1 new MOA job on wechat
            self.client.ack_outbox(wx_out[0].id, 'sent', connector_id='wechat')
            wx_hash = hashlib.sha256(b'wx-owner').hexdigest()
            for idx in range(60):
                self.app.store.enqueue_system_notification(
                    'moa_job',
                    fs_reply.moa_job_id,
                    f'backlog text {idx}',
                    dedupe_key=f'moa_backlog:{idx}',
                )
            wx_starve_job, _ = self.app.store.create_moa_job(
                'msg-starve-1',
                'wechat:' + wx_hash,
                'Starvation check',
                mode='subagents',
                engine='codex',
                fast_reply='Fast ack',
            )
            self.app.store.enqueue_system_notification(
                'moa_job',
                wx_starve_job['id'],
                'Never starved!',
                dedupe_key=f'moa_terminal:{wx_starve_job["id"]}',
            )
            wx_after = self.client.poll_outbox('wechat')
            self.assertIn(wx_starve_job['id'], [i.raw.get('source_id') for i in wx_after])
        finally:
            codex_srv.shutdown()
            codex_srv.server_close()
            dsh_srv.shutdown()
            dsh_srv.server_close()
            sink_srv.shutdown()
            sink_srv.server_close()


if __name__ == '__main__':
    unittest.main()
