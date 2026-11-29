"""Offline coverage for durable outbound trigger receipts."""
from pathlib import Path
import sqlite3
import ssl
import tempfile
import unittest
from unittest.mock import patch

from connectors.grokbot import GrokTriggerClient, TriggerJournal


class GrokTriggerTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name) / 'triggers.sqlite3'

    def open_journal(self):
        journal = TriggerJournal(self.path)
        self.addCleanup(journal.close)
        return journal

    def client(self, journal, *, profile='grok_routine', url='https://triggers.example.org/submit'):
        auth = ({'bearer_token': 'fixture-for-routine'} if profile == 'grok_routine'
                else {'signing_secret': 'fixture-for-automation'})
        return GrokTriggerClient(profile=profile, target_url=url, journal=journal, **auth)

    @patch('connectors.grokbot.trigger.pinned_request', return_value=(200, {}, b''))
    @patch('connectors.grokbot.trigger.resolve_and_validate_target')
    def test_receipt_replays_only_the_same_logical_request_across_restart(self, resolve, send):
        journal = TriggerJournal(self.path)
        try:
            result = self.client(journal).trigger('event', {'a': 1, 'b': 2})
            self.assertEqual(result.state, 'sent')
        finally:
            journal.close()
        restarted = self.open_journal()
        client = self.client(restarted)
        replay = client.trigger('event', {'b': 2, 'a': 1}, attempt_id='retry')
        self.assertTrue(replay.replayed)
        self.assertEqual(replay.http_status, 200)
        for other, body in ((client, {'a': 3}),
                            (self.client(restarted, url='https://triggers.example.org/other'), {'a': 1, 'b': 2}),
                            (self.client(restarted, profile='grok_automation'), {'a': 1, 'b': 2})):
            with self.assertRaises(ValueError):
                other.trigger('event', body)
        resolve.assert_called_once()
        send.assert_called_once()

    @patch('connectors.grokbot.trigger.resolve_and_validate_target')
    def test_deterministic_preflight_errors_never_claim_a_delivery(self, resolve):
        journal = self.open_journal()
        client = self.client(journal, profile='grok_automation')
        for did, payload, now in (('bad\nid', {}, None), ('invalid', {'v': float('nan')}, None),
                                  ('invalid', {'v': object()}, None), ('invalid', {'v': 1}, -1)):
            with self.assertRaises(ValueError):
                client.trigger(did, payload, now=now)
            self.assertIsNone(journal.get(did))
        resolve.assert_not_called()

    @patch('connectors.grokbot.trigger.resolve_and_validate_target')
    def test_confirmed_tls_failure_and_ambiguous_timeout_are_distinguished(self, resolve):
        client = self.client(self.open_journal())
        for did, err, expected in (('cert', ssl.SSLCertVerificationError, 'failed'),
                                   ('timeout', TimeoutError, 'uncertain')):
            with patch('connectors.grokbot.trigger.pinned_request', side_effect=err) as send:
                self.assertEqual(client.trigger(did, {}).state, expected)
                self.assertTrue(client.trigger(did, {}).replayed)
                send.assert_called_once()

    @patch('connectors.grokbot.trigger.resolve_and_validate_target')
    def test_migration_preserves_unverified_receipt_without_resubmission(self, resolve):
        conn = sqlite3.connect(self.path)
        try:
            conn.execute("""CREATE TABLE grok_trigger_receipts(
                delivery_id TEXT PRIMARY KEY, profile TEXT, state TEXT, http_status INTEGER,
                error_code TEXT, attempt_id TEXT, created_at REAL, updated_at REAL)""")
            conn.execute("INSERT INTO grok_trigger_receipts VALUES('old','grok_routine','sent',200,'','',0,0)")
            conn.commit()
        finally:
            conn.close()
        self.path.chmod(0o600)
        journal = self.open_journal()
        result = self.client(journal).trigger('old', {'new': True})
        self.assertEqual((result.replayed, result.state, result.error_code),
                         (True, 'uncertain', 'legacy_receipt_unverified'))
        self.assertEqual(journal.get('old')['state'], 'sent')
        resolve.assert_not_called()
