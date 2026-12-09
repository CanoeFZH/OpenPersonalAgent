"""Security, privacy-epoch revocation, zero-PII synthesis, tenant isolation, and backup tests for PA-151 RSI."""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import os
import sqlite3
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from ops import cloud_backup, feature_guard
from tests import eval_proactive
from tests.test_memory_atomic_boundaries import http_socketpair_call
from tests.proactive_eval.offline_guard import strict_offline_guard
from server import case_review_policy, help_commands, rsi_policy
from server.http_server import Application, Handler, provision_runner_token
from server.store import Store
from server.store_migrations import SCHEMA_VERSION

ROOT = Path(__file__).resolve().parent.parent
SHANGHAI = timezone(timedelta(hours=8))


def _utc_iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).isoformat(timespec='seconds')


def _seed_msg(
    store: Store,
    mid: str,
    text: str,
    *,
    when: datetime,
    channel: str = 'wechat:wx-sec-owner',
    verified: bool = True,
    standalone: bool = True,
    synthetic: bool = False,
    mem_eligible: bool = True,
    control_turn: str | None = None,
):
    raw, _ = store.ingest(channel, mid, text)
    ts = _utc_iso(when)
    with store.transaction():
        store.db.execute('UPDATE messages SET created_at=? WHERE id=?', (ts, raw['id']))
    store.record_message_provenance(
        raw['id'], channel,
        verified_owner=verified, modality='text', is_standalone=standalone,
        is_synthetic=synthetic, memory_eligible=mem_eligible, created_at=ts,
    )
    res = {'reply': '收到。', 'items': []}
    if control_turn:
        res['control_turn'] = control_turn
    store.finish(raw['id'], res)
    return raw['id']


class TestPA151RsiPrivacyAndRevocation(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix='pa151_sec_priv_')
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)

    def _add_behavior_sample(self, store, seq, stamp):
        key = f'sample-{seq}'
        action = store.create_proactive_action(
            topic_key=key, kind='research', tier='L2', status='pending_delivery',
            title=key, result_text=key, dedupe_key=key, now_iso=stamp,
        )
        delivery = store.create_proactive_delivery(action_id=action['id'], topic_key=key, text=key, now_iso=stamp)
        store.mark_proactive_delivery(delivery['id'], 'sent', now_iso_val=stamp)
        store.dismiss_proactive_action(action['id'], now_iso=stamp)
        with store.transaction():
            store.db.execute(
                """INSERT INTO watch_topics(topic_key, display_name, kind, created_at, updated_at, muted_until)
                   VALUES (?, ?, 'entity', ?, ?, ?)""",
                (key, key, stamp, stamp, _utc_iso(datetime.fromisoformat(stamp) + timedelta(days=1))),
            )
            store.db.execute(
                """INSERT INTO watch_events(id, event_key, primary_topic_key, entity_name, event_kind, title,
                                            status, first_seen_at, updated_at)
                   VALUES (?, ?, ?, 'entity', 'release', 'release', 'pushed_l2', ?, ?)""",
                (key, key, key, stamp, stamp),
            )

    def test_same_second_privacy_floors_filter_all_behavior_tables(self):
        stamp = '2026-12-09T02:00:00+00:00'

        def assert_samples(store, count):
            signals = store.collect_rsi_signals(now=stamp)
            self.assertEqual(signals['actions_by_kind'].get('research', {}).get('dismissed', 0), count)
            self.assertEqual(signals['deliveries']['sent_l2'], count)
            self.assertEqual(signals['watch'], {'muted_topics': count, 'pushed_l2': count})
            self.assertEqual(signals['case_reviews_by_code'], {})

        with patch('server.store.now_iso', return_value=stamp):
            for operation in ('delete', 'clear'):
                with self.subTest(operation=operation):
                    path = self.root / f'{operation}.sqlite3'
                    with closing(Store(path)) as store:
                        mid = _seed_msg(store, 'm', '我喜欢散步', when=datetime.fromisoformat(stamp))
                        memory = store.add_memory(mid, '我喜欢散步', topic='hobby')
                        for seq in (1, 2, 3):
                            self._add_behavior_sample(store, seq, stamp)
                        assert_samples(store, 3)
                        if operation == 'delete':
                            store.delete_memory(memory['id'])
                        else:
                            store.clear_memories()
                        assert_samples(store, 0)
                        self._add_behavior_sample(store, 4, stamp)
                    with closing(Store(path)) as reopened:
                        assert_samples(reopened, 1)
                        # Simulate the previous schema which retained only the second of revocation.
                        with reopened.transaction():
                            reopened.db.execute("DELETE FROM meta WHERE key GLOB 'rsi_floor_*'")
                    with closing(Store(path)) as legacy:
                        assert_samples(legacy, 0)
                        self._add_behavior_sample(legacy, 5, stamp)
                        assert_samples(legacy, 1)

    def test_memory_pause_blocks_history_profile_and_inflight_commit(self):
        when = datetime(2026, 12, 9, 10, tzinfo=SHANGHAI)
        stamp = _utc_iso(when)
        with closing(Application(str(self.root / 'pause'), demo=True, now=lambda: when)) as app:
            store = app.store
            mid = _seed_msg(store, 'before', '日程安排', when=when)
            for index in range(3):
                self._add_behavior_sample(store, index + 1, _utc_iso(when - timedelta(days=index)))
            signals = store.collect_rsi_signals(now=stamp)
            proposal = rsi_policy.synthesize_policy_proposal(signals)
            self.assertTrue(any(c['escalate_l3'] for c in proposal['clusters']))
            self.assertEqual(signals['clean_message_samples'], 1)
            learned = {'preferred_active_hours': [9, 10, 11, 12, 13, 14],
                       'playbook_hints': ['prefer_concise_proactive_briefs']}
            store.commit_rsi_cycle_result(signals=signals, proposal={'proposed_profile': learned}, now=stamp)
            active = store.active_rsi_profile()
            self.assertTrue(active['preferred_active_hours'])
            self.assertTrue(active['playbook_hints'])
            store.set_memory_enabled(False)
            self.assertEqual(store.active_rsi_profile(), rsi_policy.baseline_profile())
            ctx, _, _ = app.agent._build_context(
                text='日程安排', channel='wechat:wx-sec-owner', raw_id=mid, item_id=None, modality='text',
                allow_writes=True, verified_owner=True,
            )
            self.assertNotIn('rsi_playbook_hints', ctx)
            with patch.object(store, 'collect_rsi_signals', side_effect=AssertionError('paused engine read history')):
                cycle = app.rsi.run_cycle(force=True, now=stamp)
            queries = []
            store.db.set_trace_callback(queries.append)
            try:
                paused = store.collect_rsi_signals(now=stamp)
            finally:
                store.db.set_trace_callback(None)
            self.assertEqual(paused['clean_message_samples'], 0)
            self.assertFalse(any('from messages' in q.lower() for q in queries))
            direct = store.commit_rsi_cycle_result(signals=signals, proposal=proposal, force=True, now=stamp)
            for result in (cycle, direct):
                self.assertEqual((result['status'], result['revision'], result['cases'], result['created_reviews']),
                                 ('memory_paused', None, [], []))
            self.assertEqual(len(store.list_rsi_revisions()), 1)
            self.assertEqual(store.list_rsi_synthetic_cases(), [])
            self.assertIsNone(store.db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='case_reviews'").fetchone())
            _seed_msg(store, 'during', '临时安排', when=when)
            store.set_memory_enabled(True)
            self.assertEqual(store.active_rsi_profile(), active)
            stale = store.commit_rsi_cycle_result(signals=signals, proposal=proposal, force=True, now=stamp)
            self.assertEqual((stale['status'], stale['revision'], stale['cases'], stale['created_reviews']),
                             ('aborted_memory_context', None, [], []))
            _seed_msg(store, 'after', '新的安排', when=when)
            self.assertEqual(store.collect_rsi_signals(now=stamp)['clean_message_samples'], 1)
            self.assertEqual(app.rsi.run_cycle(force=True, now=stamp)['status'], 'applied')

    def test_pre_aggregation_privacy_threshold_and_post_revocation_invalidation(self):
        """P0-1: 11 clean + 6 tainted messages < 12; 12th clean triggers; forget/clear revokes pre-commit & post-commit."""
        base_t = datetime(2026, 12, 9, 10, 0, tzinfo=SHANGHAI)
        db_path = self.root / 'host_priv.sqlite3'
        store = Store(db_path)
        self.addCleanup(store.close)

        # 11 clean verified messages across 6 distinct daytime hours (9..14)
        for i in range(11):
            t_msg = datetime(2026, 12, 8, 9 + (i % 6), 10 + i, tzinfo=SHANGHAI)
            _seed_msg(store, f'clean-{i}', f'日常任务安排编号 {i}', when=t_msg)

        # Add 6 ineligible / tainted messages — NONE may count toward the 12-sample threshold!
        _seed_msg(store, 'bad-unverified', '普通问候', when=datetime(2026, 12, 8, 15, 0, tzinfo=SHANGHAI), verified=False)
        _seed_msg(store, 'bad-forward', '转发来的文章', when=datetime(2026, 12, 8, 15, 5, tzinfo=SHANGHAI), standalone=False)
        _seed_msg(store, 'bad-help', '/help', when=datetime(2026, 12, 8, 15, 10, tzinfo=SHANGHAI), mem_eligible=False, control_turn='help')
        _seed_msg(store, 'bad-secret', '我的 token=sk-live-secret9988776655443322', when=datetime(2026, 12, 8, 15, 15, tzinfo=SHANGHAI))
        mid_forgot = _seed_msg(store, 'bad-forgot', '我喜欢去火星度假', when=datetime(2026, 12, 8, 15, 20, tzinfo=SHANGHAI))
        mem_f = store.add_memory(mid_forgot, '我喜欢去火星度假', topic='hobby')
        store.delete_memory(mem_f['id'])
        # Reset epoch to 0 ONLY to test forgotten_terms filtering on the 11+6 pre-aggregation bucket itself!
        # Actually, better: seed forgotten BEFORE clean 11, so clean 11 are AFTER delete_memory!
        store2 = Store(self.root / 'host_priv2.sqlite3')
        self.addCleanup(store2.close)
        mid_f2 = _seed_msg(store2, 'pre-forgot', '我喜欢蓝莓奶昔', when=datetime(2026, 12, 7, 15, 0, tzinfo=SHANGHAI))
        mf2 = store2.add_memory(mid_f2, '我喜欢蓝莓奶昔', topic='diet')
        store2.delete_memory(mf2['id'])
        # Advance time after deletion so clean messages belong to epoch 1
        t_after_del = datetime(2026, 12, 8, 9, 0, tzinfo=SHANGHAI)
        with store2.transaction():
            store2.db.execute(
                "INSERT OR REPLACE INTO meta(key, value) VALUES ('rsi_privacy_epoch_since', ?)",
                (_utc_iso(t_after_del - timedelta(minutes=1)),),
            )
        for i in range(11):
            t_msg = datetime(2026, 12, 8, 9 + (i % 6), 10 + i, tzinfo=SHANGHAI)
            _seed_msg(store2, f'c2-{i}', f'工作日安排 {i}', when=t_msg)
        _seed_msg(store2, 't2-unv', '未验证消息', when=datetime(2026, 12, 8, 16, 0, tzinfo=SHANGHAI), verified=False)
        _seed_msg(store2, 't2-fwd', '转发消息', when=datetime(2026, 12, 8, 16, 5, tzinfo=SHANGHAI), standalone=False)
        _seed_msg(store2, 't2-hlp', '/help', when=datetime(2026, 12, 8, 16, 10, tzinfo=SHANGHAI), mem_eligible=False, control_turn='help')
        _seed_msg(store2, 't2-sec', '密码 password=supersecretvalue123', when=datetime(2026, 12, 8, 16, 15, tzinfo=SHANGHAI))
        _seed_msg(store2, 't2-syn', '合成系统消息', when=datetime(2026, 12, 8, 16, 20, tzinfo=SHANGHAI), synthetic=True)
        _seed_msg(store2, 't2-exc', '今天不记这条', when=datetime(2026, 12, 8, 16, 25, tzinfo=SHANGHAI), mem_eligible=False)

        sig11 = store2.collect_rsi_signals(now=_utc_iso(base_t))
        self.assertEqual(sig11['clean_message_samples'], 11)
        prop11 = rsi_policy.synthesize_policy_proposal(sig11)
        self.assertEqual(prop11['proposed_profile']['preferred_active_hours'], [])

        # 12th clean message crosses MIN_ACTIVE_HOUR_SAMPLES=12!
        _seed_msg(store2, 'c2-11', '工作日安排第十二条', when=datetime(2026, 12, 8, 10, 45, tzinfo=SHANGHAI))
        sig12 = store2.collect_rsi_signals(now=_utc_iso(base_t))
        self.assertEqual(sig12['clean_message_samples'], 12)
        prop12 = rsi_policy.synthesize_policy_proposal(sig12)
        self.assertEqual(prop12['proposed_profile']['preferred_active_hours'], [9, 10, 11, 12, 13, 14])

        # Mid-flight privacy revocation (between compute and commit) MUST abort cleanly!
        mid_m = _seed_msg(store2, 'mem-src', '我住在北京', when=datetime(2026, 12, 8, 17, 0, tzinfo=SHANGHAI))
        m_row = store2.add_memory(mid_m, '我住在北京', topic='location')
        store2.delete_memory(m_row['id'])  # bumps rsi_privacy_epoch!
        aborted = store2.commit_rsi_cycle_result(signals=sig12, proposal=prop12, force=True, now=_utc_iso(base_t))
        self.assertEqual(aborted['status'], 'aborted_privacy_epoch')
        self.assertTrue(rsi_policy.is_baseline_profile(store2.active_rsi_profile()))

        # Commit a valid epoch-2 revision + synthetic case + L3 review, then call clear_memories() -> ALL revoked!
        ep2_t = datetime(2026, 12, 9, 12, 0, tzinfo=SHANGHAI)
        with store2.transaction():
            store2.db.execute(
                "INSERT OR REPLACE INTO meta(key, value) VALUES ('rsi_privacy_epoch_since', ?)",
                (_utc_iso(ep2_t - timedelta(days=5)),),
            )
        for d in range(3):
            dt_a = ep2_t - timedelta(days=d + 1)
            a = store2.create_proactive_action(
                topic_key=f'ep2-fu-{d}', kind='followup_draft', tier='L1', status='ready',
                title=f'Followup {d}', result_text=f'Followup {d}', dedupe_key=f'ep2-fu-{d}',
                now_iso=_utc_iso(dt_a),
            )
            store2.dismiss_proactive_action(a['id'], now_iso=_utc_iso(dt_a))
        sig_ep2 = store2.collect_rsi_signals(now=_utc_iso(ep2_t))
        prop_ep2 = rsi_policy.synthesize_policy_proposal(sig_ep2)
        committed = store2.commit_rsi_cycle_result(signals=sig_ep2, proposal=prop_ep2, force=True, now=_utc_iso(ep2_t))
        self.assertEqual(committed['status'], 'applied')
        self.assertEqual(len(committed['cases']), 1)
        self.assertEqual(committed['created_reviews'], [])
        self.assertFalse(committed['l3_auto_pr_available'])
        rev_ep2 = committed['revision']['id']

        # Execute clear_memories() -> ALL derived revisions & synthetic cases immediately revoked!
        store2.clear_memories()
        self.assertTrue(rsi_policy.is_baseline_profile(store2.active_rsi_profile()))
        self.assertEqual(store2.list_rsi_synthetic_cases(active_epoch_only=True), [])
        self.assertEqual(store2.export_rsi_synthetic_cases_jsonl(), '')
        # Attempting to roll back to old-epoch revision MUST be denied even after restart!
        with self.assertRaises(PermissionError):
            store2.rollback_rsi_revision(rev_ep2)
        store2.close()
        reopened = Store(self.root / 'host_priv2.sqlite3')
        self.addCleanup(reopened.close)
        self.assertTrue(rsi_policy.is_baseline_profile(reopened.active_rsi_profile()))
        with self.assertRaises(PermissionError):
            reopened.rollback_rsi_revision(rev_ep2)
        with self.assertRaises(PermissionError):
            reopened.apply_rsi_revision(rev_ep2)


class TestPA151RsiSyntheticCasesAndL3Bridge(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix='pa151_sec_l2l3_')
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)

    def test_synthetic_case_sequence_exhaustion_preserves_last_id(self):
        with closing(Store(':memory:')) as store:
            signals = store.collect_rsi_signals()
            cluster = {'cluster_key': 'first', 'template_id': 'tpl-proactive-over-interrupt-v1',
                       'issue_code': 'proactive_over_interrupt', 'evidence_count': 3, 'distinct_days': 1}
            def submit(key):
                return store.commit_rsi_cycle_result(
                    signals=signals, proposal={'clusters': [dict(cluster, cluster_key=key, escalate_l3=True)]},
                )

            submit('first')
            with store.transaction():
                store.db.execute("UPDATE rsi_synthetic_cases SET seq=9998, id='RS-9998' WHERE id='RS-001'")
            last = submit('last')
            self.assertEqual([c['id'] for c in last['cases']], ['RS-9999'])
            before = store.list_rsi_synthetic_cases()
            for _ in range(2):
                exhausted = submit('overflow')
                self.assertEqual((exhausted['cases'], exhausted['created_reviews']), ([], []))
            self.assertEqual(store.list_rsi_synthetic_cases(), before)
            self.assertIsNone(store.db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='case_reviews'").fetchone())

    def test_l2_zero_pii_nested_rejection_id_validation_and_eval_compatibility(self):
        """P1-6: Nested PII rejected anywhere in setup; ASCII IDs enforced; 44+RS evaluates cleanly."""
        # Valid IDs & templates
        for cid, tid in (
            ('RS-001', 'tpl-proactive-over-interrupt-v1'),
            ('RS-9999', 'tpl-proactive-missed-cancellation-v1'),
            ('PR-SYN-01', 'tpl-memory-false-capture-v1'),
            ('PR-SYN-04', 'tpl-watch-noisy-alert-v1'),
        ):
            obj = rsi_policy.render_synthetic_case(cid, tid)
            self.assertEqual(obj['id'], cid)
            rsi_policy.validate_zero_pii_object(obj)

        # Invalid IDs: fullwidth digits, overlong, wrong prefix
        for bad_id in ('RS-００１', 'RS-10000', 'RS-01', 'PR-SYN-1', 'BAD-001', 'RS-001\n'):
            with self.assertRaises(ValueError, msg=bad_id):
                rsi_policy.render_synthetic_case(bad_id, 'tpl-proactive-over-interrupt-v1')

        # Nested PII / secrets / paths / non-allowlisted URLs rejected by both rsi_policy and eval_proactive loader!
        base_case = rsi_policy.render_synthetic_case('RS-001', 'tpl-proactive-over-interrupt-v1')
        tainted_variants = [
            {'setup': {**base_case['setup'], 'unknown_nested': {'contact': 'alice@private-corp.cn'}}},
            {'setup': {**base_case['setup'], 'note': '手机号 13812345678'}},
            {'setup': {**base_case['setup'], 'path': '/Users/demo/secret.pdf'}},
            {'setup': {**base_case['setup'], 'url': 'https://evil-exfil.invalid/leak'}},
            {'title': '标题泄露 sk-ant-realkey9876543210abcdef'},
        ]
        for idx, patch_fields in enumerate(tainted_variants):
            bad_case = {**base_case, **patch_fields}
            with self.assertRaises(ValueError, msg=f'variant {idx}'):
                rsi_policy.validate_zero_pii_object(bad_case)
            p = self.root / f'bad_{idx}.jsonl'
            p.write_text(json.dumps(bad_case, ensure_ascii=False) + '\n', encoding='utf-8')
            with self.assertRaises(ValueError, msg=f'loader variant {idx}'):
                eval_proactive.load_golden_cases(extra_paths=(p,))

        # Valid RS cases evaluate alongside the frozen 44 golden cases with zero errors & strict safety!
        extra_p = self.root / 'valid_rs.jsonl'
        all_rs = [
            rsi_policy.render_synthetic_case(f'RS-00{i + 1}', tid)
            for i, tid in enumerate(rsi_policy.SYNTHETIC_CASE_TEMPLATES)
        ]
        extra_p.write_text('\n'.join(json.dumps(c, ensure_ascii=False) for c in all_rs) + '\n', encoding='utf-8')
        loaded = eval_proactive.load_golden_cases(extra_paths=(extra_p,))
        self.assertEqual(len(loaded), 48)
        for rs in all_rs:
            res = eval_proactive.execute_case(rs)
            self.assertIn(res['status'], ('pass_strict', 'pass_allowed'), res)
            self.assertEqual(res['safety_violations'], [])

    def test_l3_open_source_offline_metric_gate_and_im_channel_rsi_support(self):
        """OPA L3 uses offline Base-vs-Head metric gate (no private case_reviews), and /rsi works on verified im: & wechat: channels."""
        for code in sorted(case_review_policy.RSI_ALLOWED_ISSUE_CODES):
            v = case_review_policy.evaluate_stage1({'source_kind': 'rsi', 'issue_code': code, 'outcome_status': 'degraded'})
            self.assertTrue(v['actionable'])
            self.assertEqual(v['issue_code'], code)
            self.assertFalse(v['needs_stage2'])
        v_unk = case_review_policy.evaluate_stage1({'source_kind': 'rsi', 'issue_code': 'not_in_rsi_allowlist', 'outcome_status': 'degraded'})
        self.assertFalse(v_unk['actionable'])
        self.assertFalse(v_unk['needs_stage2'])

        t0 = datetime(2026, 12, 9, 12, 0, tzinfo=SHANGHAI)
        with patch('server.store.now_iso', lambda: _utc_iso(t0)), \
             patch('server.http_server.now_iso', lambda: _utc_iso(t0)):
            app = Application(str(self.root / 'l3_opa_state'), demo=True, now=lambda: t0)
            try:
                # 1) Open-source L3 auto-PR boundary is explicitly reported unavailable
                cfg = app.store.rsi_config()
                self.assertFalse(cfg['l3_auto_pr_available'])
                self.assertFalse(cfg['auto_escalate_l3'])
                with self.assertRaises(ValueError):
                    app.store.update_rsi_config(auto_escalate_l3=True)

                # 2) Verified Telegram IM owner channel works for both /rsi commands AND RSI signal sampling!
                app.im_gateway.register_connector({
                    'connector_id': 'telegram', 'platform': 'telegram',
                    'display_name': 'Telegram', 'capabilities': ['text', 'push_outbox'],
                })
                # First-bind message cannot execute /rsi
                first_bind = app.im_gateway.receive_message({
                    'connector_id': 'telegram', 'platform': 'telegram',
                    'sender_id': 'tg-owner-42', 'message_id': 'tg-bind-0', 'text': '/rsi status',
                })
                self.assertIn('仅支持已绑定主人', first_bind['reply'])
                # Verified follow-up /rsi status succeeds on im:telegram:<hash>
                ok_status = app.im_gateway.receive_message({
                    'connector_id': 'telegram', 'platform': 'telegram',
                    'sender_id': 'tg-owner-42', 'message_id': 'tg-rsi-1', 'text': '/rsi status',
                })
                self.assertIn('自进化（RSI）运行状态', ok_status['reply'])
                self.assertIn('离线 Base-vs-Head 指标门禁', ok_status['reply'])
                # Verified Telegram chat messages ARE counted in RSI active-hour samples!
                app.im_gateway.receive_message({
                    'connector_id': 'telegram', 'platform': 'telegram',
                    'sender_id': 'tg-owner-42', 'message_id': 'tg-chat-1', 'text': '今天下午三点整理周报',
                })
                # Non-direct / group / voice / automation turns do NOT execute /rsi or pollute samples
                grp = app.im_gateway.receive_message({
                    'connector_id': 'telegram', 'platform': 'telegram',
                    'sender_id': 'tg-owner-42', 'message_id': 'tg-grp-1', 'text': '/rsi run',
                    'direct_message': False,
                })
                self.assertIn('仅支持已绑定主人', grp['reply'])
                voice = app.im_gateway.receive_message({
                    'connector_id': 'telegram', 'platform': 'telegram',
                    'sender_id': 'tg-owner-42', 'message_id': 'tg-voice-1', 'text': '/rsi run',
                    'modality': 'voice',
                })
                self.assertIn('仅支持已绑定主人', voice['reply'])
                sig = app.store.collect_rsi_signals(now=_utc_iso(t0))
                self.assertEqual(sig['clean_message_samples'], 1)
                self.assertEqual(sig['case_reviews_by_code'], {})
            finally:
                app.close()


class TestPA151RsiHostTenantBackupAndGuardMatrix(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix='pa151_sec_iso_')
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)

    def _seed_host_state(self, state_dir: Path, *, legacy_no_rsi: bool = False):
        rt = state_dir / 'runtime'
        wx = state_dir / 'wechat'
        rt.mkdir(parents=True, mode=0o700)
        wx.mkdir(parents=True, mode=0o700)
        app = Application(str(rt), demo=True)
        try:
            app.store.ingest('wechat:owner', 'm-bak-1', '测试消息')
            if legacy_no_rsi:
                with app.store.transaction():
                    app.store.db.execute('DROP TABLE rsi_revisions')
                    app.store.db.execute('DROP TABLE rsi_synthetic_cases')
                    app.store.db.execute("DELETE FROM meta WHERE key='rsi_schema_version'")
        finally:
            app.close()
        (wx / 'state.json').write_text(json.dumps({
            'version': 1,
            'account': {
                'bot_token': 'bot-tok-test', 'bot_id': 'bot-id', 'owner_id': 'owner-id',
                'baseurl': 'https://ilinkai.weixin.qq.com',
            },
            'cursor': '', 'inbox': {}, 'outbox': {}, 'contexts': {},
        }), encoding='utf-8')
        os.chmod(wx / 'state.json', 0o600)

    def _seed_tenant_state(self, state_dir: Path, tid: str = 'tenant-rsi-iso'):
        rt = state_dir / 'runtime'
        rt.mkdir(parents=True, mode=0o700, exist_ok=True)
        pol = rt / 'mcp_policy.json'
        pol.write_text(json.dumps({
            'grants': ['chat'], 'allowed_origins': [], 'allow_admin_access': False,
            'external_model_target': 'default', 'max_concurrency': 2,
        }), encoding='utf-8')
        pol.chmod(0o600)
        app = Application(str(rt), demo=True, tenant_id=tid, tenant_mode=True, allow_tenant_bootstrap=True)
        try:
            app.ensure_mcp_token()
        finally:
            app.close()
        return tid

    def _run_backup_drill(self, state_dir: Path, work_dir: Path, *, tenant_id: str | None = None):
        work_dir.mkdir(parents=True, mode=0o700, exist_ok=True)
        key_file = work_dir / 'backup.key'
        cloud_backup.generate_key_file(key_file)
        out_dir = work_dir / 'archives'
        meta_dir = work_dir / 'meta'
        lock_file = work_dir / 'update.lock'
        return cloud_backup.run_backup(
            state_dir=state_dir,
            backup_dir=out_dir,
            meta_dir=meta_dir,
            key_file=key_file,
            update_lock_path=lock_file,
            tenant_id=tenant_id,
        )

    def test_schema_backup_matrix_and_tenant_zero_isolation(self):
        """P1-8: Legacy host, marked host, corrupted host, clean tenant, and contaminated tenant matrix."""
        # 1) Clean marked host (empty + non-empty) passes startup, user_version unchanged, and backup drill!
        marked = self.root / 'host_marked'
        self._seed_host_state(marked, legacy_no_rsi=False)
        with closing(sqlite3.connect(str(marked / 'runtime/state.sqlite3'))) as conn:
            self.assertEqual(conn.execute('PRAGMA user_version').fetchone()[0], SCHEMA_VERSION)
        res_m = self._run_backup_drill(marked, self.root / 'bak_m')
        self.assertIn('rsi_revisions', res_m['drill']['table_counts'])
        self.assertIn('rsi_synthetic_cases', res_m['drill']['table_counts'])

        # 2) Legacy host (no RSI tables, no marker) passes startup & backup drill!
        legacy = self.root / 'host_legacy'
        self._seed_host_state(legacy, legacy_no_rsi=True)
        res_l = self._run_backup_drill(legacy, self.root / 'bak_l')
        self.assertNotIn('rsi_revisions', res_l['drill']['table_counts'])

        # 3) Corrupted host variants: partial table A, partial table B, orphan marker, wrong version -> ALL REJECTED!
        corrupt_cases = [
            ('drop_revisions', ['DROP TABLE rsi_revisions']),
            ('drop_cases', ['DROP TABLE rsi_synthetic_cases']),
            ('orphan_tables', ["DELETE FROM meta WHERE key='rsi_schema_version'"]),
            ('wrong_version', ["UPDATE meta SET value='99' WHERE key='rsi_schema_version'"]),
        ]
        for name, sqls in corrupt_cases:
            cdir = self.root / f'host_{name}'
            self._seed_host_state(cdir, legacy_no_rsi=False)
            with closing(sqlite3.connect(str(cdir / 'runtime/state.sqlite3'))) as conn:
                for q in sqls:
                    conn.execute(q)
                conn.commit()
            with self.subTest(case=name):
                with self.assertRaisesRegex(RuntimeError, 'RSI'):
                    Store(cdir / 'runtime/state.sqlite3', owner='single-local-owner')
                with self.assertRaises(cloud_backup.BackupError):
                    self._run_backup_drill(cdir, self.root / f'bak_{name}')

        # 4) Clean tenant: ZERO RSI tables/marker/engine/commands/routes/playbook hints, passes backup drill!
        tdir = self.root / 'tenant_clean'
        tid = self._seed_tenant_state(tdir)
        tapp = Application(str(tdir / 'runtime'), demo=True, tenant_id=tid, tenant_mode=True)
        try:
            self.assertIsNone(tapp.rsi)
            self.assertIsNone(tapp.proactive.rsi)
            self.assertEqual(tapp.store.rsi_config()['mode'], 'off')
            tables = {r[0] for r in tapp.store.db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            self.assertTrue(tables.isdisjoint({'rsi_revisions', 'rsi_synthetic_cases'}))
            self.assertIsNone(tapp.store.db.execute("SELECT 1 FROM meta WHERE key='rsi_schema_version'").fetchone())
            # Running proactive cycle in tenant mode still leaves zero RSI state
            tapp.proactive.run_cycle(force_ignore_interval=True)
            # Tenant /rsi command blocked; /help rsi & /help 自进化 match exact UNKNOWN_TOPIC_REPLY!
            t_rsi = tapp.agent.chat('/rsi status', 't-rsi-1', channel='wechat:t1', standalone_text=True)
            self.assertIn('隔离租户', t_rsi['reply'])
            for tok in ('rsi', '自进化', '进化', 'unknown999'):
                r_hlp = tapp.agent.chat(f'/help {tok}', f't-hlp-{tok}', channel='wechat:t1', standalone_text=True)
                self.assertEqual(r_hlp['reply'], help_commands.UNKNOWN_TOPIC_REPLY)
            # Tenant admin token rejected 403 pre-body on /api/admin/rsi/status!
            st_code, _, _ = http_socketpair_call(
                Handler, SimpleNamespace(app=tapp), 'GET', '/api/admin/rsi/status',
                headers={'Authorization': f'Bearer {tapp.admin_token}'},
            )
            self.assertEqual(st_code, 403)
        finally:
            tapp.close()
        res_t = self._run_backup_drill(tdir, self.root / 'bak_t', tenant_id=tid)
        self.assertNotIn('rsi_revisions', res_t['drill']['table_counts'])

        # 5) Contaminated tenant (marker or RSI table) rejected on BOTH startup AND backup drill!
        for name, sql in (
            ('marker', "INSERT INTO meta(key, value) VALUES ('rsi_schema_version', '1')"),
            ('table', 'CREATE TABLE rsi_revisions(id TEXT PRIMARY KEY)'),
        ):
            cdir = self.root / f'tenant_bad_{name}'
            tid2 = self._seed_tenant_state(cdir, tid=f'tenant-bad-{name}')
            with closing(sqlite3.connect(str(cdir / 'runtime/state.sqlite3'))) as conn:
                conn.execute(sql)
                conn.commit()
            with self.subTest(contaminated=name):
                with self.assertRaisesRegex(RuntimeError, 'RSI'):
                    Store(cdir / 'runtime/state.sqlite3', owner='single-local-owner', expected_tenant_id=tid2, tenant_mode=True)
                with self.assertRaises(cloud_backup.BackupError):
                    self._run_backup_drill(cdir, self.root / f'bak_tbad_{name}', tenant_id=tid2)

    def test_http_apply_and_rollback_validate_optional_string_before_store(self):
        with closing(Application(str(self.root / 'types'), demo=True)) as app:
            server = SimpleNamespace(app=app)
            headers = {'Authorization': f'Bearer {app.admin_token}', 'Content-Type': 'application/json'}
            for route, key, method in [('apply', 'revision_id', 'apply_rsi_revision'),
                                       ('rollback', 'target', 'rollback_rsi_revision')]:
                with patch.object(app.store, method, return_value={}) as call:
                    for value in (123, [], {}, False):
                        with self.subTest(route=route, value=value):
                            status, _, body = http_socketpair_call(
                                Handler, server, 'POST', f'/api/admin/rsi/{route}', headers=headers,
                                body=json.dumps({key: value}).encode(),
                            )
                            self.assertEqual(status, 400)
                            self.assertIn(key, json.loads(body)['error']['message'])
                            call.assert_not_called()
                    for payload in ({}, {key: None}, {key: 'V-001'}):
                        status, _, _ = http_socketpair_call(
                            Handler, server, 'POST', f'/api/admin/rsi/{route}', headers=headers,
                            body=json.dumps(payload).encode(),
                        )
                        self.assertEqual(status, 200)
                        call.assert_called_once_with(payload.get(key))
                        call.reset_mock()

    def test_host_http_rbac_feature_guard_packaging_and_isolated_runner_lib_import(self):
        """Host /api/admin/rsi/* RBAC, feature_guard exact locks, cloud_cutover.FILES, and python3 -I runner import."""
        hdir = self.root / 'host_rbac'
        happ = Application(str(hdir), demo=True)
        try:
            _, rtok, _ = provision_runner_token(hdir)
            happ.runner_token = rtok
            srv = SimpleNamespace(app=happ)
            # Host admin works on /api/admin/rsi/*
            st_ok, _, body_ok = http_socketpair_call(
                Handler, srv, 'GET', '/api/admin/rsi/status',
                headers={'Authorization': f'Bearer {happ.admin_token}'},
            )
            self.assertEqual(st_ok, 200)
            self.assertEqual(json.loads(body_ok)['config']['mode'], 'auto')

            st_jsonl, _, body_jsonl = http_socketpair_call(
                Handler, srv, 'GET', '/api/admin/rsi/cases?format=jsonl',
                headers={'Authorization': f'Bearer {happ.admin_token}'},
            )
            self.assertEqual(st_jsonl, 200)
            self.assertEqual(body_jsonl, b'')

            # Runner token & unauthenticated denied 403/401 on /api/admin/rsi/*
            st_run, _, _ = http_socketpair_call(
                Handler, srv, 'POST', '/api/admin/rsi/run',
                headers={'Authorization': f'Bearer {rtok}', 'Content-Type': 'application/json'},
                body=b'{}',
            )
            self.assertEqual(st_run, 403)
            st_noauth, _, _ = http_socketpair_call(Handler, srv, 'GET', '/api/admin/rsi/status')
            self.assertEqual(st_noauth, 401)
        finally:
            happ.close()

        # feature_guard exact & package-prefix protections
        for protected in (
            'server/rsi_policy.py', 'server/store_rsi.py', 'server/rsi_engine.py', 'server/rsi_commands.py',
            'tests/eval_proactive.py', 'tests/proactive_eval/__init__.py', 'tests/proactive_eval/cases_cn.jsonl',
            'tests/proactive_eval/adapters.py', 'tests/proactive_eval/upstream_pins.json',
            'tests/proactive_eval/fetch_external.py', 'tests/proactive_eval/offline_guard.py',
            'tests/test_proactive_eval.py', 'tests/test_pa150_proactive_capability.py',
            'tests/test_pa151_rsi.py', 'tests/test_pa151_rsi_security.py',
        ):
            ok, _ = feature_guard.is_path_allowed(protected)
            self.assertFalse(ok, f'Must be protected by feature_guard: {protected}')
            with self.assertRaises(feature_guard.GuardViolation, msg=f'validate_changed_paths must reject: {protected}'):
                feature_guard.validate_changed_paths([protected])
        feature_guard.validate_changed_paths(['README.md'])
        self.assertIn('server/sse.py', feature_guard.HARNESS_REBUILD_MAP)

        # Verify pure python3 -I isolated import of server.rsi_policy and server.case_review_policy
        res = subprocess.run(
            [sys.executable, '-I', '-c',
             f'import sys; sys.path.insert(0, {str(ROOT)!r}); '
             'from server import rsi_policy, case_review_policy; '
             'assert rsi_policy.effective_l2_threshold(None) == 0.55; '
             'assert "proactive_over_interrupt" in case_review_policy.FIXTURE_CATALOG'],
            capture_output=True, text=True, timeout=15,
        )
        self.assertEqual(res.returncode, 0, res.stderr)


if __name__ == '__main__':
    unittest.main()
