"""Owner research attribution, Watch display-only history, and scheduler configuration."""
from datetime import datetime, timezone
import json
import os
import tempfile
import unittest
from unittest.mock import patch

from ops.cloud_entry import _env_with_fallback
from server import watch_commands
from server.agent import ModelError
from server.http_server import Application
from server.proactive_engine import _extract_research_and_thread_candidates


class TestProactiveContext(unittest.TestCase):
    def test_retrying_first_contact_keeps_original_authority(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        app = Application(tmp.name, demo=True)
        self.addCleanup(app.close)
        message = {
            'connector_id': 'telegram', 'platform': 'telegram', 'sender_id': 'owner',
            'message_id': 'initial', 'text': 'DeepSeek 最新发布',
        }
        with patch.object(app.agent, '_demo_reply', side_effect=ModelError('retry')):
            with self.assertRaises(ModelError):
                app.im_gateway.receive_message(message)
        with patch.object(app.store, 'lookup_proactive_chat_context', wraps=app.store.lookup_proactive_chat_context) as lookup:
            app.im_gateway.receive_message(message)
            lookup.assert_not_called()
            self.assertFalse(app.store.proactive_last_owner_activity())
            app.im_gateway.receive_message({**message, 'message_id': 'next'})
            lookup.assert_called_once()
            self.assertTrue(app.store.proactive_last_owner_activity())

    def test_interrupt_after_initial_binding_does_not_promote_retried_message(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        app = Application(tmp.name, demo=True)
        self.addCleanup(app.close)
        for receive, fields in (
            (app.im_gateway.receive_message, {'connector_id': 'telegram'}),
            (app.receive, {'channel': 'wechat', 'standalone_text': True}),
        ):
            with self.subTest(fields=fields):
                payload = {**fields, 'sender_id': 'owner', 'message_id': 'first', 'text': '你好'}
                with patch.object(app.agent, 'chat', side_effect=RuntimeError('interrupted')):
                    with self.assertRaisesRegex(RuntimeError, 'interrupted'):
                        receive(payload)
                with patch.object(app.store, 'lookup_proactive_chat_context') as lookup:
                    receive(payload)
                    lookup.assert_not_called()

    def test_maximum_length_connector_id_can_receive_chat(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        app = Application(tmp.name, demo=True)
        self.addCleanup(app.close)
        connector_id = 'c' * 48
        res = app.im_gateway.receive_message({
            'connector_id': connector_id, 'platform': 'custom', 'sender_id': 'owner',
            'message_id': 'initial', 'text': '你好',
        })
        self.assertEqual(res['connector_id'], connector_id)

    def test_watch_excerpt_and_nudge_stay_out_of_model_context(self):
        now = datetime(2026, 4, 20, 6, tzinfo=timezone.utc)
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        app = Application(tmp.name, demo=True, now=lambda: now)
        self.addCleanup(app.close)
        store = app.store
        topic_key = 'watch:entity:amd'
        source = store.select_due_watch_sources(now=now, topic_key=topic_key)[0]
        marker = 'external-feed-headline'
        event, = store.record_watch_source_items_and_events(
            source=source, now_dt=now, effective_tier=1,
            items=[{'url': 'https://example.org/releases/v8', 'published_at': now.isoformat(),
                    'title': 'AMD v8 ' + marker}],
        )
        store.update_watch_event_status(event['id'], 'hold_l0')
        app.agent.mode = 'model'
        clean_reply = '可以，我们来讨论 AMD 发布计划。'

        def model(messages):
            self.assertNotIn(marker, json.dumps(messages, ensure_ascii=False))
            return {'reply': clean_reply, 'actions': []}

        with patch.object(app.agent, '_request_model', side_effect=model) as requests:
            for tier in ('L0', 'L1'):
                with self.subTest(tier=tier):
                    if tier == 'L1':
                        alert = store.create_proactive_action(
                            topic_key=topic_key, kind='watch_alert', tier=tier, status='ready',
                            title='AMD', result_text=marker, dedupe_key='amd-release',
                            source_channel='watch', evidence_ids=[event['id']],
                        )
                        store.record_watch_action_members(alert['id'], [(topic_key, event['id'])])
                        store.update_watch_event_status(event['id'], 'hold_l0', action_id=alert['id'])

                    text = '聊聊 AMD 发布计划'
                    reply = app.agent.chat(text, tier, allow_proactive_run=True)
                    self.assertIn(marker, reply['reply'])
                    self.assertNotIn('watch_reply_prefix_length', reply)
                    message, _ = store.ingest('debug', tier, text)
                    stored = message['result']
                    self.assertEqual(stored['watch_reply_prefix_length'], len(clean_reply))
                    self.assertEqual(watch_commands.reply_for_model(stored), clean_reply)
                    self.assertEqual(store.memory_history('debug')[-1]['text'], clean_reply)
                    replay = app.agent.chat(text, tier, allow_proactive_run=True)
                    self.assertTrue(replay['replayed'])
                    self.assertEqual(replay['reply'], reply['reply'])
            app.agent.chat('接着聊', 'next', allow_proactive_run=True)
        self.assertEqual(requests.call_count, 3)
        episodes = store.search_memory('AMD 发布计划', channel='debug', scope='episodes')['episodes']
        self.assertTrue(episodes)
        self.assertTrue(all(turn['assistant'] == clean_reply for turn in episodes))

    def test_same_topic_research_keeps_verified_evidence_with_its_origin(self):
        now = datetime(2026, 4, 20, 6, tzinfo=timezone.utc)
        topic = 'DeepSeek 最新发布'
        snapshot = {
            'messages': [{'id': 'm1', 'text': topic, 'verified_owner': True, 'channel': 'im:telegram:a'}],
            'items': [{'id': 'task', 'title': topic, 'status': 'open', 'source_message_id': 'm2',
                       'source_verified_owner': True, 'source_channel': 'im:wechat:b'}],
            'moa_jobs': [{'id': 'job', 'request_text': topic, 'message_id': 'm3', 'channel': 'im:telegram:a',
                          'source_verified_owner': False}],
            'stuck_tasks': [],
        }
        _, (candidate,), _ = _extract_research_and_thread_candidates(snapshot, now)
        self.assertEqual(candidate['channel'], 'im:telegram:a')
        self.assertEqual(candidate['evidence_ids'], ['m1'])
        self.assertFalse(candidate['source_item_id'])

    def test_scheduler_env_precedence(self):
        primary = 'OPA_PROACTIVE_SCHEDULER'
        legacy = 'PA_PROACTIVE_SCHEDULER'
        for env, expected in [
            ({primary: '0', legacy: '1'}, '0'), ({primary: '1', legacy: '0'}, '1'),
            ({primary: '', legacy: '1'}, '1'), ({legacy: '1'}, '1'), ({}, '0'),
        ]:
            with self.subTest(env=env), patch.dict(os.environ, env, clear=True):
                self.assertEqual(_env_with_fallback(primary, legacy, '0'), expected)
