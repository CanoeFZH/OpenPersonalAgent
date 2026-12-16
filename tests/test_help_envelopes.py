"""PA-131 exercises raw bridge envelopes through the real backend HTTP handlers."""
import json
from pathlib import Path
import tempfile
import threading
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from bridge.tests.test_bridge import ACCOUNT, FakeAPI, NOW, incoming
from bridge.wechat_bridge import BackendAPI, Bridge, BridgeScheduler, StateStore, is_recovery_command
from tests.test_memory_atomic_boundaries import http_socketpair_call

import struct
import zlib

def make_png(width=4, height=4, rgb=(120, 160, 200)):
    raw = b"".join(b"\x00" + bytes(rgb) * width for _ in range(height))
    def chunk(tag, data):
        return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", zlib.crc32(tag + data) & 0xFFFFFFFF)
    return (
        b"\x89PNG\r\n\x1a\n"
        + chunk(b"IHDR", struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0))
        + chunk(b"IDAT", zlib.compress(raw))
        + chunk(b"IEND", b"")
    )

from server import help_commands as help_cmd
from server.http_server import Application, Handler


class HelpEnvelopeTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.app = Application(self.root / 'app', demo=True)
        self.addCleanup(self.app.close)
        self.backend = BackendAPI('http://127.0.0.1', self.app.admin_token)
        self.backend.call = self.request
        self.api = FakeAPI()
        self.bridge = Bridge(StateStore(self.root / 'bridge'), self.api, self.backend, clock=lambda: NOW)
        self.bridge.state['account'] = dict(ACCOUNT)
        self.request('POST', '/api/messages', {
            'channel': 'wechat', 'sender_id': ACCOUNT['owner_id'], 'message_id': 'bind',
            'text': '你好', 'standalone_text': True,
        })

    def request(self, method, path, payload=None):
        status, _, body = http_socketpair_call(
            Handler, SimpleNamespace(app=self.app), method, path, body=payload,
            headers={'Authorization': f'Bearer {self.app.admin_token}'},
        )
        self.assertEqual(status, 200, (path, body))
        return json.loads(body)

    def envelope(self, mid, text):
        msg = incoming(mid=mid)
        msg['item_list'][0]['text_item']['text'] = text
        return msg

    def test_help_grammar_from_raw_envelope_to_reply(self):
        home = ('home', '')
        invalid = ('invalid_syntax', '')
        rows = [
            ('  /HELP\t', home), ('/帮助\t动态', ('topic', 'watch')),
            ('/help ' + 'x' * 32, ('topic', 'x' * 32)),
            ('/help ' + 'x' * 33, invalid), ('/help' + ' ' * 60 + 'watch', invalid),
            ('/help\n', invalid), ('\r\n/帮助', invalid), ('/help watch\r\n', invalid),
            ('/help\u3000watch', invalid), ('/help watch\u3000', invalid),
            ('/help\vwatch', invalid), ('/帮助\f', invalid), ('/help watch\vfoo', invalid),
            ('/help\u200bwatch', invalid), ('/帮助\u2028反馈', invalid),
            ('/help\x00', invalid),
            ('/帮助 watch/feedback', invalid), ('/help a\x00b', invalid),
            ('/help w\u200batch', invalid), ('/help wa\u202etch', invalid),
            ('/help <tag>', ('topic', '<tag>')), ('/help ?', ('topic', '?')),
            ('/help 🚲', ('topic', '🚲')), ('/help watch\u0301', ('topic', 'watch\u0301')),
            # No Unicode compatibility folding of the slash command or its topic.
            ('／ｈｅｌｐ watch', None), ('/ｈｅｌｐ watch', None), ('/he\u200blp watch', None),
            ('/helpful', None), ('/帮助我', None),
            ('/help ｗａｔｃｈ', ('topic', 'ｗａｔｃｈ')),
        ]
        self.api.batch['msgs'] = [self.envelope(i, text) for i, (text, _) in enumerate(rows)]
        self.bridge.poll_messages()
        for i, (text, spec) in enumerate(rows):
            with self.subTest(text=text):
                rec = self.bridge.state['inbox'][f'bot-1:{i}']
                self.assertIs(rec['standalone_text'], True)
                self.assertEqual(help_cmd.parse_help_command(text), spec)
                self.assertEqual(help_cmd.parse_help_command(rec['text']), spec)
                recovery = spec is not None and spec[0] in ('home', 'topic')
                self.assertEqual(help_cmd.is_recovery_help_command(text), recovery)
                self.assertEqual(is_recovery_command(rec), recovery)
        self.app.agent.mode = 'model'
        self.app.agent.base = 'https://example.invalid/v1'
        self.app.agent.model = 'synthetic-chat'
        self.app.agent.key = 'synthetic'
        with patch.object(self.app.agent, '_request_model', return_value={
            'reply': '普通回复', 'actions': [],
        }) as model:
            self.bridge.drain_inbox()
        self.assertEqual(model.call_count, sum(spec is None for _, spec in rows))
        self.assertEqual(len(self.api.sent), len(rows))
        for i, (text, spec) in enumerate(rows):
            with self.subTest(text=text):
                row = self.app.store.db.execute(
                    'SELECT text, result FROM messages WHERE external_id=?', (f'bot-1:{i}',)
                ).fetchone()
                stored = json.loads(row['result'])
                if spec is None:
                    self.assertNotEqual(stored.get('control_turn'), 'help')
                    self.assertEqual(stored['reply'], '普通回复')
                    continue
                self.assertEqual(stored.get('control_turn'), 'help')
                self.assertEqual(row['text'], text.strip(' \t'))
                reply = help_cmd.format_help_reply(spec, has_harnesses=True)
                self.assertEqual(stored['reply'], reply)
                self.assertTrue(self.api.sent[i][1].endswith(reply))

        # Dropping a newline changes an invalid command into a menu request.
        # Identical IDs cannot turn the original receipt into a different command.
        newline_id = next(i for i, (text, _) in enumerate(rows) if text == '/help\n')
        payload = {
            'channel': 'wechat', 'sender_id': ACCOUNT['owner_id'], 'message_id': f'bot-1:{newline_id}',
            'standalone_text': True, 'text': '/help',
        }
        status, _, _ = http_socketpair_call(
            Handler, SimpleNamespace(app=self.app), 'POST', '/api/messages', body=payload,
            headers={'Authorization': f'Bearer {self.app.admin_token}'},
        )
        self.assertEqual(status, 400)
        replay = self.request('POST', '/api/messages', {**payload, 'text': '/help\n'})
        self.assertTrue(replay['replayed'])
        self.assertEqual(replay['reply'], help_cmd.INVALID_SYNTAX_REPLY)

    def test_attachments_forwards_and_quotes_never_open_help(self):
        image = self.envelope('image', '/help')
        image['item_list'].append({'type': 2, 'image_item': {}})
        file = self.envelope('file', '/help')
        file['item_list'].append({'type': 4, 'file_item': {'file_name': 'synthetic.txt'}})
        forward = self.envelope('forward', '/help')
        forward['metadata'] = {'context': [{'original': {'envelope': [{'is_forwarded': True}]}}]}
        quote = self.envelope('quote', '/help')
        quote['item_list'][0]['ref_msg'] = {'message_id': 'earlier-assistant-reply'}
        forwarded_quote = self.envelope('forwarded-quote', '/help')
        forwarded_quote['ref_msg'] = quote['item_list'][0]['ref_msg']
        forwarded_quote['metadata'] = forward['metadata']
        self.bridge.state['sent_assistant_ids'] = {'earlier-assistant-reply': {
            'bot_id': ACCOUNT['bot_id'], 'sender_id': ACCOUNT['owner_id'],
        }}
        voice = incoming(mid='voice')
        voice['item_list'] = [{'type': 3, 'voice_item': {'text': '/帮助'}}]
        self.api.batch['msgs'] = [image, file, forward, quote, forwarded_quote, voice]
        self.bridge.poll_messages()
        inbox = self.bridge.state['inbox']
        self.assertTrue(inbox['bot-1:quote']['case_quote_verified'])
        self.assertFalse(inbox['bot-1:forwarded-quote'].get('case_quote_verified'))
        for record in inbox.values():
            self.assertFalse(record.get('standalone_text'))
            self.assertFalse(is_recovery_command(record))

        # Real file import and two-stage image handlers; only downloads and the
        # visual model are replaced. OCR and file contents can also contain /help.
        extract = {'description': '合成文字截图', 'visible_text': '/help',
                   'key_entities': [], 'uncertainties': ''}
        with patch.object(self.bridge.file_downloader, 'download', return_value=b'/help'), \
             patch.object(self.bridge.file_downloader, 'download_image', return_value=make_png()), \
             patch.object(self.app.wechat_media, '_candidates', return_value=['synthetic-vision']), \
             patch.object(self.app.harnesses, 'request', return_value={'result': extract}):
            self.bridge.drain_inbox()
        self.assertEqual(len(self.api.sent), 6)
        for mid in ('image', 'file', 'forward', 'quote', 'forwarded-quote', 'voice'):
            with self.subTest(mid=mid):
                record = inbox[f'bot-1:{mid}']
                self.assertEqual(record['status'], 'sent')
                self.assertNotIn('助手使用指南', record['reply'])
                if mid == 'image':
                    self.assertIn('合成文字截图', record['image_turn_reply'])
                else:
                    self.assertIn(help_cmd.UNAUTHORIZED_HELP_REPLY, record['reply'])
        self.assertEqual(inbox['bot-1:file']['files'][0]['status'], 'imported')

    def test_scheduler_only_bypasses_blocked_chat_for_valid_help(self):
        entered, release = threading.Event(), threading.Event()
        self.api.batch['msgs'] = [self.envelope('slow', '你好'), self.envelope('invalid', '/help\n'),
                                  self.envelope('valid', '/帮助\t动态')]
        self.bridge.poll_messages()
        self.api.batch['msgs'] = []
        scheduler = BridgeScheduler(self.bridge)
        self.addCleanup(scheduler.close)
        original_message = self.backend.message

        def gated_message(record):
            if record['id'] == 'bot-1:slow':
                entered.set()
                self.assertTrue(release.wait(5))
            return original_message(record)

        def await_delivery(mid):
            deadline = time.monotonic() + 3
            record = self.bridge.state['inbox']['bot-1:' + mid]
            while record['status'] != 'sent' and time.monotonic() < deadline:
                scheduler.step(poll_sync=True)
                scheduler.wait_for_work(timeout=0.01)
            self.assertEqual(record['status'], 'sent', mid)
            return record['reply']

        with patch.object(self.backend, 'message', side_effect=gated_message):
            scheduler.step(poll_sync=True)
            try:
                self.assertTrue(entered.wait(2))
                self.assertIn('跟踪公开动态', await_delivery('valid'))
                self.assertEqual(self.bridge.state['inbox']['bot-1:invalid']['status'], 'pending')
                self.assertEqual(len(self.api.sent), 1)
            finally:
                release.set()
            await_delivery('slow')
            self.assertIn(help_cmd.INVALID_SYNTAX_REPLY, await_delivery('invalid'))

    def test_tenant_hidden_aliases_match_an_unknown_topic(self):
        tenant_dir = self.root / 'tenant'
        tenant_dir.mkdir()
        policy = tenant_dir / 'mcp_policy.json'
        policy.write_text(json.dumps({
            'grants': ['chat'], 'allow_admin_access': False, 'allowed_origins': [],
            'external_model_target': 'default', 'max_concurrency': 2,
        }), encoding='utf-8')
        policy.chmod(0o600)
        tenant = Application(
            tenant_dir, demo=True, tenant_mode=True,
            tenant_id='pa131-aliases', allow_tenant_bootstrap=True,
        )
        self.addCleanup(tenant.close)
        srv = SimpleNamespace(app=tenant)
        aliases = ('moa', 'MoA', '多代理', '深度任务', 'feature', '开发', '迭代',
                   'rsi', '自进化', '进化',
                   'harness', '引擎', 'feedback', '反馈', '未知主题')
        for i, alias in enumerate(aliases):
            with self.subTest(alias=alias):
                text = '/帮助 ' + alias
                self.assertTrue(is_recovery_command({'text': text, 'standalone_text': True}))
                status, _, body = http_socketpair_call(
                    Handler, srv, 'POST', '/api/chat',
                    headers={'Authorization': f'Bearer {tenant.admin_token}'},
                    body={'text': text, 'message_id': f'hidden-{i}'},
                )
                self.assertEqual(status, 200, body)
                self.assertEqual(json.loads(body), {
                    'reply': help_cmd.UNKNOWN_TOPIC_REPLY, 'mode': 'demo', 'items': [],
                    'replayed': False, 'history_visible': False,
                })

    def test_account_command_envelopes_preserve_delimiters_and_reject_malformed(self):
        from server import managed_billing
        rows = [
            ('/余额', 'status'),
            ('/balance', 'status'),
            ('/ACCOUNT', 'status'),
            ('/额度', 'status'),
            ('/余额\n', 'invalid_syntax'),
            ('/balance\r\n/feature', 'invalid_syntax'),
            ('/account\u3000foo', 'invalid_syntax'),
            ('/额度\u200bbar', 'invalid_syntax'),
            ('/balanced', None),
        ]
        self.api.batch['msgs'] = [self.envelope(f'acct-{i}', text) for i, (text, _) in enumerate(rows)]
        self.bridge.poll_messages()
        for i, (text, expected_spec) in enumerate(rows):
            with self.subTest(text=text):
                rec = self.bridge.state['inbox'][f'bot-1:acct-{i}']
                self.assertIs(rec['standalone_text'], True)
                self.assertEqual(managed_billing.parse_account_command(rec['text']), expected_spec)
        self.app.agent.mode = 'model'
        self.app.agent.base = 'https://example.invalid/v1'
        self.app.agent.model = 'synthetic-chat'
        self.app.agent.key = 'synthetic'
        acct_info = {
            'status': 'active', 'currency': 'CNY', 'balance': 12.5, 'available_balance': 12.5,
            'today_tokens': 100, 'daily_token_limit': 300000, 'expires_at': '2027-01-01T00:00:00+00:00',
        }
        with patch.object(self.app.agent, 'managed_billing', True), \
             patch.object(self.app, 'query_managed_billing_account', return_value=acct_info), \
             patch.object(self.app.agent, '_request_model', return_value={'reply': '普通模型回复', 'actions': []}) as model:
            self.bridge.drain_inbox()
        # ONLY '/balanced' (spec=None) reaches the model; all valid & malformed account commands never hit the model!
        self.assertEqual(model.call_count, 1)
        for i, (text, expected_spec) in enumerate(rows):
            rec = self.bridge.state['inbox'][f'bot-1:acct-{i}']
            if expected_spec == 'invalid_syntax':
                self.assertEqual(rec['reply'], managed_billing.INVALID_ACCOUNT_SYNTAX_REPLY)
            elif expected_spec == 'status':
                self.assertIn('【我的账户】', rec['reply'])
                self.assertIn('¥12.50', rec['reply'])
            else:
                self.assertEqual(rec['reply'], '普通模型回复')
