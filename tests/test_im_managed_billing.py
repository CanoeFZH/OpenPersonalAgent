"""Managed-billing admission, read-only account commands, outbox gating, and isolation tests for multi-IM Gateway.

Covers every required scenario from the public OpenPersonalAgent managed-billing IM contract:
- Human connectors (WeChat, Telegram, CLI, signed webhook) and automation connectors.
- Strict pre-registration / pre-binding / pre-ingest active checks.
- Read-only /余额 (/balance, /account, /额度) and static /help availability when inactive.
- Connector delimiter preservation and malformed command rejection without model calls.
- Post-admission 402 formatting, retryable gateway timeouts, replay immutability,
  outbox freeze + ACK continuity, host/BYOK zero-overhead, and real tenant default IM denial.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import http.client
import json
import os
from pathlib import Path
import tempfile
import threading
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from connectors.cli.repl import CLIConnector
from connectors.telegram.connector import TelegramConnector
from connectors.webhook.server import WebhookBridgeServer
from ops import tenants
from server import help_commands, managed_billing
from server.agent import ModelError
from server.http_server import Application, Handler, Server
from tests.test_memory_atomic_boundaries import http_socketpair_call


class _ManagedIMFixture:
    """Host Application with injected managed-billing callbacks to exercise multi-IM gateway policy."""

    def __init__(self, root: Path, *, tenant_id: str = 'u-im-test', pay_url: str = 'https://pay.example.org/pay'):
        self.root = root
        self.app = Application(root / 'state', demo=False, now=lambda: datetime(2026, 12, 16, 4, 0, tzinfo=timezone.utc))
        self.app.tenant_id = tenant_id
        self.app.public_pay_url = pay_url
        self.app.agent.mode = 'model'
        self.app.agent.base = 'https://model.example.invalid/v1'
        self.app.agent.model = 'synthetic-chat'
        self.app.agent.key = 'sk-secret-managed-key-must-never-leak'
        self.app.agent.managed_billing = {'url': 'http://127.0.0.1:8790/v1', 'model': 'synthetic-chat', 'key': 'pa-vk-secret-must-never-leak'}

        self.billing_calls: list[bool] = []
        self.billing_mode = 'active'  # active | frozen | exhausted | expired | daily | timeout
        self.account_snapshot = {
            'tenant_id': tenant_id,
            'status': 'active',
            'currency': 'CNY',
            'balance': 15.0,
            'available_balance': 15.0,
            'today_tokens': 1200,
            'reserved_tokens': 0,
            'daily_token_limit': 300_000,
            'expires_at': '2027-01-15T00:00:00+00:00',
            'allowed': True,
            'deny_code': '',
        }
        self.model_calls: list[str] = []
        self.external_calls: list[list[dict]] = []
        self.next_model_error: Exception | None = None

        self.app.query_managed_billing_account = self._query_billing
        self.app.agent._request_model = self._fake_model
        orig_external = self.app.agent.external_chat

        def _fake_external(messages, **kwargs):
            self.external_calls.append(messages)
            if self.next_model_error is not None:
                err = self.next_model_error
                self.next_model_error = None
                raise err
            return {'reply': 'AUTOMATION_OK', 'mode': 'model'}

        self._orig_external = orig_external
        self.app.agent.external_chat = _fake_external
        self.srv = SimpleNamespace(app=self.app)
        self.headers = {'Authorization': f'Bearer {self.app.admin_token}'}

    def close(self):
        self.app.close()

    def _query_billing(self, *, require_active=True, timeout=3.0):
        self.billing_calls.append(bool(require_active))
        if self.billing_mode == 'timeout':
            raise ModelError('计费网关暂不可用，请稍后重试', kind='connection', http_status=503, billing_code='billing_unavailable')
        snap = dict(self.account_snapshot)
        if self.billing_mode == 'frozen':
            snap.update({'status': 'frozen', 'allowed': False, 'deny_code': 'account_frozen'})
            if require_active:
                raise ModelError('当前账号已暂停计费服务', kind='billing_exhausted', http_status=402, billing_code='account_frozen')
        elif self.billing_mode == 'exhausted':
            snap.update({'balance': 0.0, 'available_balance': 0.0, 'allowed': False, 'deny_code': 'insufficient_quota'})
            if require_active:
                raise ModelError('当前模型余额不足', kind='billing_exhausted', http_status=402, billing_code='insufficient_quota')
        elif self.billing_mode == 'expired':
            snap.update({'allowed': False, 'deny_code': 'subscription_expired'})
            if require_active:
                raise ModelError('当前套餐已到期', kind='billing_exhausted', http_status=402, billing_code='subscription_expired')
        elif self.billing_mode == 'daily':
            snap.update({'allowed': False, 'deny_code': 'daily_limit_reached'})
            if require_active:
                raise ModelError('今日可用额度已达上限', kind='billing_exhausted', http_status=402, billing_code='daily_limit_reached')
        return snap

    def _fake_model(self, messages, **kwargs):
        self.model_calls.append(json.dumps(messages, ensure_ascii=False))
        if self.next_model_error is not None:
            err = self.next_model_error
            self.next_model_error = None
            raise err
        return {'reply': 'MODEL_REPLY_OK', 'actions': []}

    def db_counts(self) -> dict[str, int]:
        tables = ('messages', 'items', 'memories', 'im_connectors', 'outbox', 'routine_deliveries', 'system_notifications', 'proactive_deliveries')
        existing = {r[0] for r in self.app.store.db.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
        return {
            t: self.app.store.db.execute(f'SELECT COUNT(*) FROM {t}').fetchone()[0]
            for t in tables if t in existing
        }

    def post_im(self, body: dict, *, headers: dict | None = None) -> tuple[int, dict]:
        hdrs = dict(self.headers)
        if headers:
            hdrs.update(headers)
        st, _, raw = http_socketpair_call(Handler, self.srv, 'POST', '/api/v1/im/messages', headers=hdrs, body=body)
        return st, json.loads(raw)

    def assert_no_secrets(self, payload: object) -> None:
        dumped = json.dumps(payload, ensure_ascii=False)
        for secret in ('sk-secret-managed-key-must-never-leak', 'pa-vk-secret-must-never-leak', self.app.admin_token):
            assert secret not in dumped, f'secret leaked in {dumped}'


class TestManagedBillingIMGateway(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.fx = _ManagedIMFixture(self.root)
        self.addCleanup(self.fx.close)

    def test_active_managed_human_message_checks_before_binding(self):
        before = self.fx.db_counts()
        self.assertEqual(before['im_connectors'], 0)
        st, body = self.fx.post_im({
            'connector_id': 'tg-main', 'platform': 'telegram',
            'sender_id': 'tg-owner-1', 'message_id': 'tg-1',
            'text': '你好，开始吧', 'direct_message': True,
        })
        self.assertEqual(st, 200, body)
        self.assertEqual(body['connector_id'], 'tg-main')
        self.assertEqual(body['reply'], 'MODEL_REPLY_OK')
        self.assertEqual(self.fx.billing_calls, [True])
        self.assertEqual(len(self.fx.model_calls), 1)
        conn = self.fx.app.store.get_im_connector('tg-main')
        self.assertEqual(conn['bound_sender_id'], 'tg-owner-1')
        self.fx.assert_no_secrets(body)

    def test_frozen_message_does_not_register_bind_or_ingest(self):
        self.fx.billing_mode = 'frozen'
        before = self.fx.db_counts()
        for cid, platform in (('tg-frz', 'telegram'), ('cli-frz', 'cli'), ('wh-frz', 'webhook')):
            with self.subTest(connector=cid):
                st, body = self.fx.post_im({
                    'connector_id': cid, 'platform': platform,
                    'sender_id': f'owner-{cid}', 'message_id': f'm-{cid}',
                    'text': '帮我记一下明天开会', 'direct_message': True,
                })
                self.assertEqual(st, 200, body)
                self.assertEqual(body['connector_id'], cid)
                self.assertIn('暂停', body['reply'])
                self.assertNotIn('?tab=topup', body['reply'])
                self.fx.assert_no_secrets(body)
        self.assertEqual(self.fx.billing_calls, [True, True, True])
        self.assertEqual(self.fx.model_calls, [])
        self.assertEqual(self.fx.external_calls, [])
        self.assertEqual(self.fx.db_counts(), before)

    def test_exhausted_and_expired_messages_return_actionable_reply(self):
        # Bind Telegram owner while active
        self.fx.post_im({
            'connector_id': 'tg-main', 'platform': 'telegram',
            'sender_id': 'tg-owner', 'message_id': 'bind-1',
            'text': 'hello', 'direct_message': True,
        })
        self.fx.billing_calls.clear()
        self.fx.model_calls.clear()
        counts_before = self.fx.db_counts()
        conn_before = self.fx.app.store.get_im_connector('tg-main')

        self.fx.billing_mode = 'exhausted'
        st1, b1 = self.fx.post_im({
            'connector_id': 'tg-main', 'platform': 'telegram',
            'sender_id': 'tg-owner', 'message_id': 'exh-1',
            'text': '总结一下今天的待办', 'direct_message': True,
        })
        self.assertEqual(st1, 200)
        self.assertIn('余额不足', b1['reply'])
        self.assertIn('https://pay.example.org/pay?tab=topup&tenant=u-im-test', b1['reply'])
        self.assertEqual(b1['connector_id'], 'tg-main')

        self.fx.billing_mode = 'expired'
        st2, b2 = self.fx.post_im({
            'connector_id': 'tg-main', 'platform': 'telegram',
            'sender_id': 'tg-owner', 'message_id': 'exp-1',
            'text': '再帮我查一个资料', 'direct_message': True,
        })
        self.assertEqual(st2, 200)
        self.assertIn('到期', b2['reply'])
        self.assertIn('纯余额加油包不能恢复已到期账号', b2['reply'])
        self.assertIn('https://pay.example.org/pay?tab=topup&tenant=u-im-test', b2['reply'])

        self.assertEqual(self.fx.billing_calls, [True, True])
        self.assertEqual(self.fx.model_calls, [])
        self.assertEqual(self.fx.db_counts(), counts_before)
        self.assertEqual(self.fx.app.store.get_im_connector('tg-main')['last_message_at'], conn_before['last_message_at'])
        self.fx.assert_no_secrets((b1, b2))

    def test_balance_aliases_are_read_only_across_human_connectors(self):
        # Bind 4 distinct human connectors (wechat, telegram, cli, webhook)
        connectors = (
            ('wechat', 'wechat', 'wx-owner', '/余额'),
            ('tg-main', 'telegram', 'tg-owner', '/balance'),
            ('cli-main', 'cli', 'cli-owner', '/ACCOUNT'),
            ('wh-main', 'webhook', 'wh-owner', '/额度'),
        )
        for cid, plat, sid, _ in connectors:
            self.fx.post_im({
                'connector_id': cid, 'platform': plat, 'sender_id': sid,
                'message_id': f'bind-{cid}', 'text': 'hi', 'direct_message': True,
            })
        self.fx.billing_calls.clear()
        self.fx.model_calls.clear()
        self.fx.billing_mode = 'exhausted'
        counts_before = self.fx.db_counts()
        last_seen_before = {cid: self.fx.app.store.get_im_connector(cid)['last_message_at'] for cid, _, _, _ in connectors}

        for cid, plat, sid, alias in connectors:
            with self.subTest(connector=cid, alias=alias):
                st, body = self.fx.post_im({
                    'connector_id': cid, 'platform': plat, 'sender_id': sid,
                    'message_id': f'bal-{cid}', 'text': alias, 'direct_message': True,
                })
                self.assertEqual(st, 200, body)
                self.assertEqual(body['connector_id'], cid)
                self.assertIn('【我的账户】', body['reply'])
                self.assertIn('u-im-test', body['reply'])
                self.assertIn('余额或额度不足', body['reply'])
                self.fx.assert_no_secrets(body)

        # All 4 calls queried read-only (require_active=False), zero model calls, zero DB writes or timestamp changes!
        self.assertEqual(self.fx.billing_calls, [False, False, False, False])
        self.assertEqual(self.fx.model_calls, [])
        self.assertEqual(self.fx.db_counts(), counts_before)
        for cid, _, _, _ in connectors:
            self.assertEqual(self.fx.app.store.get_im_connector(cid)['last_message_at'], last_seen_before[cid])

    def test_inactive_help_is_static_and_does_not_touch_owner_state(self):
        self.fx.post_im({
            'connector_id': 'tg-main', 'platform': 'telegram',
            'sender_id': 'tg-owner', 'message_id': 'bind-1',
            'text': 'hi', 'direct_message': True,
        })
        self.fx.billing_calls.clear()
        self.fx.model_calls.clear()
        self.fx.billing_mode = 'frozen'
        counts_before = self.fx.db_counts()
        conn_before = self.fx.app.store.get_im_connector('tg-main')

        st, body = self.fx.post_im({
            'connector_id': 'tg-main', 'platform': 'telegram',
            'sender_id': 'tg-owner', 'message_id': 'help-frozen-1',
            'text': '/help', 'direct_message': True,
        })
        self.assertEqual(st, 200)
        self.assertEqual(body['connector_id'], 'tg-main')
        self.assertIn('助手使用指南', body['reply'])
        self.assertIn('/余额', body['reply'])
        self.assertEqual(self.fx.billing_calls, [True])
        self.assertEqual(self.fx.model_calls, [])
        self.assertEqual(self.fx.db_counts(), counts_before)
        self.assertEqual(self.fx.app.store.get_im_connector('tg-main')['last_message_at'], conn_before['last_message_at'])

    def test_unbound_balance_does_not_claim_owner_identity(self):
        before = self.fx.db_counts()
        st, body = self.fx.post_im({
            'connector_id': 'tg-new', 'platform': 'telegram',
            'sender_id': 'stranger-first', 'message_id': 'ub-1',
            'text': '/余额', 'direct_message': True,
        })
        self.assertEqual(st, 200)
        self.assertEqual(body['reply'], managed_billing.UNAUTHORIZED_ACCOUNT_REPLY)
        self.assertEqual(body['connector_id'], 'tg-new')
        self.assertEqual(self.fx.billing_calls, [])
        self.assertEqual(self.fx.model_calls, [])
        self.assertEqual(self.fx.db_counts(), before)
        self.assertIsNone(self.fx.app.store.get_im_connector('tg-new', required=False))

    def test_wrong_sender_cannot_read_account_or_renewal_link(self):
        self.fx.post_im({
            'connector_id': 'tg-main', 'platform': 'telegram',
            'sender_id': 'real-owner', 'message_id': 'bind-1',
            'text': 'hi', 'direct_message': True,
        })
        self.fx.billing_calls.clear()
        self.fx.model_calls.clear()
        counts_before = self.fx.db_counts()
        for text in ('/余额', '/help', '普通聊天'):
            with self.subTest(text=text):
                st, body = self.fx.post_im({
                    'connector_id': 'tg-main', 'platform': 'telegram',
                    'sender_id': 'attacker-99', 'message_id': f'atk-{text}',
                    'text': text, 'direct_message': True,
                })
                self.assertEqual(st, 401, body)
                self.assertEqual(body['error']['code'], 'unauthorized')
                dumped = json.dumps(body, ensure_ascii=False)
                self.assertNotIn('u-im-test', dumped)
                self.assertNotIn('pay.example.org', dumped)
        self.assertEqual(self.fx.billing_calls, [])
        self.assertEqual(self.fx.model_calls, [])
        self.assertEqual(self.fx.db_counts(), counts_before)

    def test_voice_quote_forward_and_automation_cannot_read_balance(self):
        self.fx.post_im({
            'connector_id': 'tg-main', 'platform': 'telegram',
            'sender_id': 'tg-owner', 'message_id': 'bind-1',
            'text': 'hi', 'direct_message': True,
        })
        self.fx.billing_calls.clear()
        self.fx.model_calls.clear()
        counts_before = self.fx.db_counts()

        # Voice, quoted, and non-direct (group/forward) from owner -> UNAUTHORIZED_ACCOUNT_REPLY & zero billing query!
        for tag, extra in (
            ('voice', {'modality': 'voice', 'direct_message': True, 'quoted_assistant': False}),
            ('quoted', {'modality': 'text', 'direct_message': True, 'quoted_assistant': True}),
            ('non_direct', {'modality': 'text', 'direct_message': False, 'quoted_assistant': False}),
        ):
            with self.subTest(case=tag):
                st, body = self.fx.post_im({
                    'connector_id': 'tg-main', 'platform': 'telegram',
                    'sender_id': 'tg-owner', 'message_id': f'bal-{tag}',
                    'text': '/余额', **extra,
                })
                self.assertEqual(st, 200)
                self.assertEqual(body['reply'], managed_billing.UNAUTHORIZED_ACCOUNT_REPLY)
                self.assertNotIn('u-im-test', body['reply'])
                self.assertNotIn('pay.example.org', body['reply'])
        self.assertEqual(self.fx.billing_calls, [])
        self.assertEqual(self.fx.model_calls, [])
        self.assertEqual(self.fx.db_counts(), counts_before)

        # Automation connector sending /余额 NEVER receives account status or renewal link (runs isolated external_chat when active, generic denial when frozen)!
        st_auto_ok, b_auto_ok = self.fx.post_im({
            'connector_id': 'bot-auto', 'platform': 'grokbot',
            'sender_id': 'cron-1', 'message_id': 'auto-bal-1',
            'text': '/余额', 'direct_message': True,
        })
        self.assertEqual(st_auto_ok, 200)
        self.assertEqual(b_auto_ok['reply'], 'AUTOMATION_OK')
        self.assertNotIn('【我的账户】', b_auto_ok['reply'])
        self.assertNotIn('pay.example.org', b_auto_ok['reply'])
        self.assertEqual(len(self.fx.external_calls), 1)

        self.fx.billing_mode = 'frozen'
        st_auto_frz, b_auto_frz = self.fx.post_im({
            'connector_id': 'bot-auto', 'platform': 'grokbot',
            'sender_id': 'cron-1', 'message_id': 'auto-bal-2',
            'text': '/余额', 'direct_message': True,
        })
        self.assertEqual(st_auto_frz, 200)
        self.assertNotIn('u-im-test', b_auto_frz['reply'])
        self.assertNotIn('pay.example.org', b_auto_frz['reply'])
        self.assertEqual(len(self.fx.external_calls), 1)

    def test_account_command_delimiters_survive_connector_normalization(self):
        # 1) Shared help_commands.normalize_chat_text
        for bad in ('/余额\n', '/balance\r\n', '/account\u3000', '/额度\v'):
            norm = help_commands.normalize_chat_text(bad)
            self.assertEqual(managed_billing.parse_account_command(norm), 'invalid_syntax', repr(bad))

        # 2) TelegramConnector preserves trailing newline / Unicode whitespace before calling backend!
        tg_captured: list[str] = []
        fake_client = Mock()
        fake_client.send_message.side_effect = lambda msg: (tg_captured.append(msg.text), SimpleNamespace(reply='ok', mode='model', replayed=False))[1]
        fake_bot = Mock()
        tg = TelegramConnector(fake_client, fake_bot, connector_id='tg-norm')
        for idx, raw in enumerate(('/余额\n', '/balance\u3000', '/account\r\n/feature')):
            tg.process_update({
                'update_id': idx + 1,
                'message': {
                    'message_id': idx + 10,
                    'chat': {'id': 42, 'type': 'private'},
                    'from': {'id': 42},
                    'text': raw,
                },
            })
        self.assertEqual(len(tg_captured), 3)
        for text in tg_captured:
            self.assertEqual(managed_billing.parse_account_command(text), 'invalid_syntax', repr(text))

        # 3) CLIConnector preserves trailing delimiter before send_line!
        cli_captured: list[str] = []
        cli_client = Mock()
        cli_client.list_outbox.return_value = []
        cli_client.send_message.side_effect = lambda msg: (cli_captured.append(msg.text), SimpleNamespace(reply='ok', mode='model', replayed=False))[1]
        cli = CLIConnector(cli_client, connector_id='cli-norm', sender_id='local-u')
        with patch('builtins.input', side_effect=['/余额\u3000', '/balance\n', '/quit']), patch('builtins.print'):
            cli.run_repl(outbox_interval=60.0)
        self.assertEqual(len(cli_captured), 2)
        for text in cli_captured:
            self.assertEqual(managed_billing.parse_account_command(text), 'invalid_syntax', repr(text))

        # 4) Signed WebhookBridgeServer preserves trailing delimiter before calling gateway client!
        from connectors.sdk import AgentReply
        wh_captured: list[str] = []
        wh_client = Mock()
        wh_client.send_message.side_effect = lambda msg: (wh_captured.append(msg.text), AgentReply(reply='ok', mode='model', connector_id='wh-norm'))[1]
        wh_secret = 'wh-secret-' + 's' * 24
        wh_srv = WebhookBridgeServer(('127.0.0.1', 0), wh_client, connector_id='wh-norm', platform='slack', inbound_secret=wh_secret)
        wh_port = wh_srv.server_address[1]
        threading.Thread(target=wh_srv.serve_forever, daemon=True).start()
        try:
            body_bytes = json.dumps({
                'sender_id': 'u1', 'message_id': 'wh-m1', 'text': '/额度\n',
            }).encode('utf-8')
            sig = 'sha256=' + hmac.new(wh_secret.encode('utf-8'), body_bytes, hashlib.sha256).hexdigest()
            conn = http.client.HTTPConnection('127.0.0.1', wh_port, timeout=5)
            try:
                conn.request('POST', '/webhook', body=body_bytes, headers={
                    'Content-Type': 'application/json', 'X-OPA-Signature': sig,
                })
                resp = conn.getresponse()
                resp.read()
                self.assertEqual(resp.status, 200)
            finally:
                conn.close()
        finally:
            wh_srv.shutdown()
            wh_srv.server_close()
        self.assertEqual(len(wh_captured), 1)
        self.assertEqual(managed_billing.parse_account_command(wh_captured[0]), 'invalid_syntax')

    def test_malformed_account_command_never_reaches_model(self):
        self.fx.post_im({
            'connector_id': 'tg-main', 'platform': 'telegram',
            'sender_id': 'tg-owner', 'message_id': 'bind-1',
            'text': 'hi', 'direct_message': True,
        })
        self.fx.billing_calls.clear()
        self.fx.model_calls.clear()
        counts_before = self.fx.db_counts()
        for idx, bad in enumerate(('/余额 extra', '/balance\n/feature', '/account\u3000foo', '/额度\u200bbar', '/余额\x00')):
            with self.subTest(bad=bad):
                st, body = self.fx.post_im({
                    'connector_id': 'tg-main', 'platform': 'telegram',
                    'sender_id': 'tg-owner', 'message_id': f'mal-{idx}',
                    'text': bad, 'direct_message': True,
                })
                self.assertEqual(st, 200)
                self.assertEqual(body['reply'], managed_billing.INVALID_ACCOUNT_SYNTAX_REPLY)
                self.assertEqual(body['connector_id'], 'tg-main')
        self.assertEqual(self.fx.billing_calls, [])
        self.assertEqual(self.fx.model_calls, [])
        self.assertEqual(self.fx.db_counts(), counts_before)

    def test_automation_remains_isolated_and_requires_active_account(self):
        before = self.fx.db_counts()
        # Frozen automation -> denied pre-registration (ZERO connector row created, ZERO external_chat calls!)
        self.fx.billing_mode = 'frozen'
        st_f, b_f = self.fx.post_im({
            'connector_id': 'auto-1', 'platform': 'grokbot',
            'sender_id': 'job-1', 'message_id': 'a-1',
            'text': 'run summary', 'direct_message': True,
        })
        self.assertEqual(st_f, 200)
        self.assertEqual(b_f['connector_id'], 'auto-1')
        self.assertIn('暂停', b_f['reply'])
        self.assertEqual(self.fx.db_counts(), before)
        self.assertEqual(self.fx.external_calls, [])

        # Active automation -> runs isolated external_chat, NEVER binds owner or becomes primary routing!
        self.fx.billing_mode = 'active'
        st_ok, b_ok = self.fx.post_im({
            'connector_id': 'auto-1', 'platform': 'grokbot',
            'sender_id': 'job-1', 'message_id': 'a-2',
            'text': 'run summary', 'direct_message': True,
        })
        self.assertEqual(st_ok, 200)
        self.assertEqual(b_ok['reply'], 'AUTOMATION_OK')
        self.assertEqual(len(self.fx.external_calls), 1)
        self.assertEqual(self.fx.model_calls, [])
        rec = self.fx.app.store.get_im_connector('auto-1')
        self.assertEqual(rec['bound_sender_id'], '')
        self.assertEqual(self.fx.app.im_gateway.resolve_primary_connector(), '')

    def test_post_admission_provider_402_uses_same_safe_formatter(self):
        self.fx.post_im({
            'connector_id': 'tg-main', 'platform': 'telegram',
            'sender_id': 'tg-owner', 'message_id': 'bind-1',
            'text': 'hi', 'direct_message': True,
        })
        self.fx.billing_calls.clear()
        self.fx.next_model_error = ModelError(
            '余额不足', kind='billing_exhausted', http_status=402, billing_code='insufficient_quota',
        )
        st, body = self.fx.post_im({
            'connector_id': 'tg-main', 'platform': 'telegram',
            'sender_id': 'tg-owner', 'message_id': 'race-402',
            'text': '请帮我分析这份财报', 'direct_message': True,
        })
        self.assertEqual(st, 200)
        self.assertEqual(body['connector_id'], 'tg-main')
        expected_tail = managed_billing.format_actionable_402_reply(
            code='insufficient_quota', detail='余额不足 原始消息已保存，尚未执行任何事项操作。',
            tenant_id='u-im-test', public_pay_url='https://pay.example.org/pay',
        )
        self.assertEqual(body['reply'], expected_tail)
        self.fx.assert_no_secrets(body)

        # Also test SSE streaming response shape on post-admission 402!
        self.fx.next_model_error = ModelError(
            '套餐已到期', kind='billing_exhausted', http_status=402, billing_code='subscription_expired',
        )
        st_sse, hdrs_sse, raw_sse = http_socketpair_call(
            Handler, self.fx.srv, 'POST', '/api/v1/im/messages',
            headers={**self.fx.headers, 'Accept': 'text/event-stream'},
            body={
                'connector_id': 'tg-main', 'platform': 'telegram',
                'sender_id': 'tg-owner', 'message_id': 'race-402-sse',
                'text': '再来一次', 'direct_message': True,
            },
        )
        self.assertEqual(st_sse, 200)
        self.assertIn('text/event-stream', hdrs_sse.get('content-type', ''))
        sse_text = raw_sse.decode('utf-8')
        self.assertIn('纯余额加油包不能恢复已到期账号', sse_text)
        self.fx.assert_no_secrets(sse_text)

    def test_gateway_timeout_is_retryable_and_does_not_write(self):
        self.fx.billing_mode = 'timeout'
        before = self.fx.db_counts()
        st, body = self.fx.post_im({
            'connector_id': 'tg-to', 'platform': 'telegram',
            'sender_id': 'tg-owner', 'message_id': 'to-1',
            'text': 'hello', 'direct_message': True,
        })
        self.assertEqual(st, 503, body)
        self.assertEqual(body['error']['code'], 'model_error')
        self.assertEqual(body['error']['billing_code'], 'billing_unavailable')
        self.assertEqual(self.fx.model_calls, [])
        self.assertEqual(self.fx.db_counts(), before)
        self.fx.assert_no_secrets(body)

    def test_real_gateway_client_fails_closed_on_timeout_or_wrong_tenant(self):
        app = self.fx.app
        del app.query_managed_billing_account
        app._managed_billing_cfg = app.agent.managed_billing
        with patch('urllib.request.build_opener') as opener:
            request = opener.return_value.open
            for active in (True, False):
                for failure in ('timeout', 'mismatched'):
                    with self.subTest(active=active, failure=failure):
                        request.side_effect = TimeoutError() if failure == 'timeout' else None
                        request.return_value.__enter__.return_value.read.return_value = json.dumps({
                            **self.fx.account_snapshot, 'ok': True, 'tenant_id': 'different',
                        }).encode()
                        with self.assertRaises(ModelError) as caught:
                            app.query_managed_billing_account(require_active=active)
                        self.assertEqual((caught.exception.http_status, caught.exception.billing_code),
                                         (503, 'billing_unavailable'))

    def test_rejected_control_turns_cannot_gain_authority_on_retry(self):
        app = self.fx.app
        base = {'sender_id': 'owner', 'message_id': 'hello', 'text': 'hello'}
        app.receive({**base, 'channel': 'wechat', 'standalone_text': True})
        self.fx.billing_calls.clear()
        before = self.fx.db_counts()
        for index, extra in enumerate(({'quoted_assistant': True}, {'modality': 'voice'})):
            msg = {**base, 'connector_id': 'wechat', 'text': '/余额', 'message_id': f'no-{index}'}
            self.assertEqual(self.fx.post_im({**msg, **extra})[1]['reply'], managed_billing.UNAUTHORIZED_ACCOUNT_REPLY)
            replay = self.fx.post_im(msg)[1]
            self.assertTrue(replay['replayed'])
            self.assertEqual(replay['reply'], managed_billing.UNAUTHORIZED_ACCOUNT_REPLY)
        wx = {**base, 'channel': 'wechat', 'message_id': 'wx-balance', 'text': '/余额', 'standalone_text': True}
        self.assertEqual(app.receive({**wx, 'standalone_text': False})['reply'], managed_billing.UNAUTHORIZED_ACCOUNT_REPLY)
        self.assertEqual(self.fx.billing_calls, [])
        self.assertEqual(self.fx.db_counts(), before)
        help_msg = {**wx, 'message_id': 'wx-help', 'text': '/help'}
        denied = app.receive({**help_msg, 'standalone_text': False})
        self.fx.billing_mode = 'frozen'
        replay = app.receive(help_msg)
        self.assertEqual(denied['reply'], help_commands.UNAUTHORIZED_HELP_REPLY)
        self.assertTrue(replay['replayed'])
        self.assertEqual(replay['reply'], denied['reply'])
        self.assertEqual(self.fx.billing_calls, [True])

    def test_provider_denial_preserves_managed_reason_and_unmanaged_http_status(self):
        payload = {'connector_id': 'tg-main', 'sender_id': 'owner', 'message_id': 'm1', 'text': 'hello'}
        for managed in (True, False):
            with self.subTest(managed=managed):
                self.fx.app.agent.managed_billing = managed
                self.fx.next_model_error = ModelError(
                    'provider-detail', kind='billing_exhausted', http_status=402, billing_code='account_frozen',
                )
                status, body = self.fx.post_im({**payload, 'message_id': str(managed)})
                if managed:
                    self.assertEqual(status, 200)
                    self.assertIn('暂停', body['reply'])
                    self.assertNotIn('provider-detail', body['reply'])
                    self.assertNotIn('pay.example.org', body['reply'])
                else:
                    self.assertEqual(status, 402)

    def test_duplicate_message_cannot_upgrade_owner_authorization(self):
        self.fx.post_im({
            'connector_id': 'tg-main', 'platform': 'telegram',
            'sender_id': 'tg-owner', 'message_id': 'bind-1',
            'text': 'hi', 'direct_message': True,
        })
        # First send non-standalone (quoted) /help under message_id 'dup-auth-1' -> stores UNAUTHORIZED_HELP_REPLY
        st1, b1 = self.fx.post_im({
            'connector_id': 'tg-main', 'platform': 'telegram',
            'sender_id': 'tg-owner', 'message_id': 'dup-auth-1',
            'text': '/help', 'direct_message': True, 'quoted_assistant': True,
        })
        self.assertEqual(st1, 200)
        self.assertEqual(b1['reply'], help_commands.UNAUTHORIZED_HELP_REPLY)
        self.assertFalse(b1['replayed'])

        # Replay SAME message_id with elevated flags (standalone direct_message=True, quoted_assistant=False) -> MUST stay UNAUTHORIZED!
        st2, b2 = self.fx.post_im({
            'connector_id': 'tg-main', 'platform': 'telegram',
            'sender_id': 'tg-owner', 'message_id': 'dup-auth-1',
            'text': '/help', 'direct_message': True, 'quoted_assistant': False,
        })
        self.assertEqual(st2, 200)
        self.assertEqual(b2['reply'], help_commands.UNAUTHORIZED_HELP_REPLY)
        self.assertTrue(b2['replayed'])
        self.assertEqual(b2['connector_id'], 'tg-main')

    def test_managed_media_and_files_require_active_account_before_side_effects(self):
        app = self.fx.app
        routes = (
            ('media', {'request_id': 'img-1', 'kind': 'image', 'data_base64': 'YQ=='}),
            ('image-turn', {'sender_id': 'owner', 'message_id': 'm-1',
                            'image_attachments': [{'seq': 0, 'request_id': 'img-1'}]}),
            ('files', {'request_id': 'file-1', 'file': {}}),
        )
        before = self.fx.db_counts()
        with patch.object(app.wechat_media, 'analyze', return_value={}) as analyze, \
                patch.object(app.wechat_media, 'get_extracted_object', return_value={'analysis': 'ok'}) as extract, \
                patch.object(app.inbox, 'upload', return_value={}) as upload:
            for mode, status in (('frozen', 402), ('timeout', 503), ('active', 200)):
                self.fx.billing_mode = mode
                for route, body in routes:
                    with self.subTest(mode=mode, route=route):
                        self.fx.billing_calls.clear()
                        st, _, raw = http_socketpair_call(
                            Handler, self.fx.srv, 'POST', '/api/v1/im/' + route,
                            headers=self.fx.headers, body={'connector_id': 'tg-media', **body},
                        )
                        self.assertEqual(st, status, raw)
                        self.assertEqual(self.fx.billing_calls, [True])
                        self.fx.assert_no_secrets(json.loads(raw))
                if status != 200:
                    self.assertEqual(self.fx.db_counts(), before)
                    for action in (analyze, extract, upload):
                        action.assert_not_called()
            for action in (analyze, extract, upload):
                action.assert_called_once()

    def test_frozen_outbox_does_not_claim_or_push_new_delivery(self):
        # Bind Telegram push-capable connector & enqueue a due reminder
        self.fx.app.store.register_im_connector('tg-main', platform='telegram', display_name='TG', capabilities=['text', 'push_outbox'])
        self.fx.app.store.bind_im_connector_sender('tg-main', 'tg-owner', touch_message=True)
        self.fx.app.store.set_im_primary_connector('tg-main')
        due_iso = (self.fx.app.agent.now() - timedelta(minutes=2)).isoformat(timespec='seconds')
        self.fx.app.create_item({'title': '准备周报', 'next_followup': due_iso})
        self.fx.app.store.queue_due()

        # Freeze billing -> outbox returns empty & delivery remains untouched ('queued')
        self.fx.billing_mode = 'frozen'
        self.fx.billing_calls.clear()
        ob = self.fx.app.im_gateway.outbox(connector_id='tg-main')
        self.assertEqual(ob, {'items': [], 'connector_id': 'tg-main'})
        self.assertEqual(self.fx.billing_calls, [True])
        self.assertEqual(len(self.fx.app.store.list_outbox('queued')), 1)

    def test_freeze_between_listing_and_revalidation_preserves_ack(self):
        self.fx.app.store.register_im_connector('tg-main', platform='telegram', display_name='TG', capabilities=['text', 'push_outbox'])
        self.fx.app.store.bind_im_connector_sender('tg-main', 'tg-owner', touch_message=True)
        self.fx.app.store.set_im_primary_connector('tg-main')
        due_iso = (self.fx.app.agent.now() - timedelta(minutes=2)).isoformat(timespec='seconds')
        self.fx.app.create_item({'title': '交电费', 'next_followup': due_iso})

        # Step 1: Active listing retrieves the due delivery
        ob = self.fx.app.im_gateway.outbox(connector_id='tg-main')
        self.assertEqual(len(ob['items']), 1)
        delivery_id = ob['items'][0]['id']

        # Step 2: Account freezes BEFORE revalidation -> outbox_item denies authorization!
        self.fx.billing_mode = 'frozen'
        detail = self.fx.app.im_gateway.outbox_item(delivery_id, connector_id='tg-main')
        self.assertFalse(detail['active'])
        self.assertTrue(detail['retryable'])
        self.assertFalse(detail['authorized'])
        self.assertEqual(detail['text'], '')
        self.assertEqual(detail['recipient_id'], '')

        # Step 3: If connector already delivered before freeze, ACK STILL succeeds cleanly so retries stop!
        ack = self.fx.app.im_gateway.ack_outbox(delivery_id, {'state': 'sent', 'connector_id': 'tg-main'})
        self.assertEqual(ack, {'ok': True, 'delivery_id': delivery_id})
        self.assertEqual(len(self.fx.app.store.list_outbox('queued')), 0)

    def test_host_and_byok_do_not_query_managed_gateway(self):
        # 1) Plain host Application never touches managed billing
        host_app = Application(self.root / 'plain-host', demo=True)
        self.addCleanup(host_app.close)
        with patch.object(host_app, 'query_managed_billing_account', side_effect=AssertionError('must not query')) as spy:
            res = host_app.im_gateway.receive_message({
                'connector_id': 'tg-h', 'platform': 'telegram',
                'sender_id': 'u-h', 'message_id': 'm-h1',
                'text': '/余额', 'direct_message': True,
            })
            self.assertEqual(res['connector_id'], 'tg-h')
            spy.assert_not_called()

        # 2) BYOK tenant (tenant_billing=None) never touches managed billing
        troot = self.root / 'tenants-byok'
        created = tenants.create_tenant(troot, 'byok-u', grants=['chat'], image='open-personal-agent:local', offline_bootstrap=True)
        byok_app = Application(
            Path(created['runtime_dir']), config_dir=Path(created['config_dir']),
            demo=True, tenant_id='byok-u', tenant_mode=True,
        )
        self.addCleanup(byok_app.close)
        with patch.object(byok_app, 'query_managed_billing_account', side_effect=AssertionError('BYOK must not query')) as spy2:
            res2 = byok_app.agent.chat('/余额', 'm-byok', channel='debug')
            self.assertIn('reply', res2)
            spy2.assert_not_called()

    def test_tenant_default_still_denies_im_gateway_before_body(self):
        """Real tenant_mode=True boundary: /api/v1/im/* remains strictly denied (403) pre-body with im_gateway=None."""
        troot = self.root / 'tenants-real'
        created = tenants.create_tenant(troot, 'alice', grants=['chat'], image='open-personal-agent:local', offline_bootstrap=True)
        t_app = Application(
            Path(created['runtime_dir']), config_dir=Path(created['config_dir']),
            demo=True, tenant_id='alice', tenant_mode=True,
        )
        self.addCleanup(t_app.close)
        self.assertIsNone(t_app.im_gateway)

        t_srv = Server(('127.0.0.1', 0), t_app)
        t_port = t_srv.server_address[1]
        threading.Thread(target=t_srv.serve_forever, daemon=True).start()
        try:
            for method, path in (
                ('GET', '/api/v1/im/connectors'),
                ('POST', '/api/v1/im/messages'),
                ('POST', '/api/v1/im/media'),
                ('POST', '/api/v1/im/image-turn'),
                ('POST', '/api/v1/im/files'),
                ('GET', '/api/v1/im/outbox'),
                ('POST', '/api/v1/im/outbox/d-1/ack'),
            ):
                with self.subTest(route=(method, path)):
                    conn = http.client.HTTPConnection('127.0.0.1', t_port, timeout=5)
                    try:
                        # Send deliberately malformed JSON body to prove denial happens BEFORE body parsing!
                        conn.request(method, path, body=b'{invalid-json' if method == 'POST' else None, headers={
                            'Authorization': f'Bearer {t_app.admin_token}',
                            'Content-Type': 'application/json',
                        })
                        resp = conn.getresponse()
                        resp.read()
                        self.assertEqual(resp.status, 403)
                    finally:
                        conn.close()
        finally:
            t_srv.shutdown()
            t_srv.server_close()


if __name__ == '__main__':
    unittest.main()
