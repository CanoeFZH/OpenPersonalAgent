"""Offline functional tests for PA-151 User-Data Recursive Self-Improvement (RSI) L1/L2/Commands."""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from server import help_commands
from server import proactive_policy
from server import rsi_commands
from server import rsi_policy
from server.http_server import Application
from server.store import Store

SHANGHAI = timezone(timedelta(hours=8))


def _utc_iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).isoformat(timespec='seconds')


def _bind_owner(app: Application, sender: str = 'wx-rsi-owner', mid: str = 'bind-rsi-0'):
    return app.receive({
        'channel': 'wechat',
        'sender_id': sender,
        'message_id': mid,
        'text': '你好',
        'standalone_text': True,
    })


def _seed_verified_msg(store: Store, mid: str, text: str, *, when: datetime, channel: str = 'wechat:wx-rsi-owner'):
    raw, _ = store.ingest(channel, mid, text)
    ts = _utc_iso(when)
    with store.transaction():
        store.db.execute('UPDATE messages SET created_at=? WHERE id=?', (ts, raw['id']))
    store.record_message_provenance(
        raw['id'], channel,
        verified_owner=True, modality='text', is_standalone=True,
        is_synthetic=False, memory_eligible=True, created_at=ts,
    )
    store.finish(raw['id'], {'reply': '好的，收到。', 'items': []})
    return raw['id']


class TestPA151RsiPolicyAndL1Lifecycle(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix='pa151_l1_')
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)

    def test_clamp_enforces_hard_redlines_on_tampered_db_profile(self):
        store = Store(self.root / 'host.sqlite3')
        self.addCleanup(store.close)
        # Directly insert a tampered revision with out-of-range/NaN/arbitrary hints/tier promotion!
        tampered = {
            'value_threshold_delta': 9.9,
            'kind_tier_caps': {'followup_draft': 'L2', 'research': 'L1', 'unknown_kind': 'L0'},
            'topic_cooldown_multiplier': 0.2,
            'preferred_active_hours': [9, 10],  # too narrow (< 6) -> cleared!
            'memory_capture_caution': True,
            'playbook_hints': [
                'prefer_l1_over_l2_research',
                'arbitrary_injected_prompt_override',
                'ask_before_auto_memory',
                'avoid_noisy_watch_alerts',
                'prefer_concise_proactive_briefs',
                'ground_answers_with_verified_sources',  # > 4 -> truncated!
            ],
        }
        now_s = '2026-12-09T02:00:00+00:00'
        with store.transaction():
            store.db.execute(
                '''INSERT INTO rsi_revisions(
                     id, seq, mode, status, parent_revision_id, privacy_epoch,
                     memory_cleared_floor, memory_context_floor, fingerprint, signal_digest,
                     profile_json, diff_json, signals_json, reason_summary, created_at, applied_at, rolled_back_at
                   ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)''',
                (
                    'V-001', 1, 'auto', 'applied', '', 0, 0, 0, 'fp1', 'sd1',
                    json.dumps(tampered), '{}', '{}', 'tampered', now_s, now_s, '',
                ),
            )
            store.db.execute("INSERT OR REPLACE INTO meta(key, value) VALUES ('rsi_active_revision_id', 'V-001')")

        active = store.active_rsi_profile()
        self.assertEqual(rsi_policy.effective_l2_threshold(active), 0.75)
        self.assertEqual(active['value_threshold_delta'], 0.20)
        self.assertEqual(active['topic_cooldown_multiplier'], 1.0)
        self.assertEqual(active['kind_tier_caps'], {'research': 'L1'})
        self.assertEqual(active['preferred_active_hours'], [])
        self.assertTrue(active['memory_capture_caution'])
        self.assertEqual(len(active['playbook_hints']), 4)
        self.assertNotIn('arbitrary_injected_prompt_override', active['playbook_hints'])

        # NaN / Inf / negative values also fail closed to safe bounds
        clamped_nan = rsi_policy.clamp_policy_profile({
            'value_threshold_delta': float('nan'),
            'topic_cooldown_multiplier': float('inf'),
            'preferred_active_hours': [True, 99, -1],
        })
        self.assertEqual(clamped_nan['value_threshold_delta'], 0.0)
        self.assertEqual(clamped_nan['topic_cooldown_multiplier'], 1.0)
        self.assertEqual(clamped_nan['preferred_active_hours'], [])

    def test_l1_modes_6h_throttle_rollback_protection_restart_and_concurrency(self):
        t0 = datetime(2026, 12, 9, 10, 0, tzinfo=SHANGHAI)
        clock = [t0]
        db_path = self.root / 'concurrent.sqlite3'

        with patch('server.store.now_iso', lambda: _utc_iso(clock[0])), \
             patch('server.http_server.now_iso', lambda: _utc_iso(clock[0])):
            app = Application(str(self.root / 'state1'), demo=True, now=lambda: clock[0])
            try:
                _bind_owner(app)
                # Seed 3 ignored L2 deliveries older than 48h -> drives value_threshold_delta >= +0.15
                for i in range(3):
                    sent_t = t0 - timedelta(days=5 - i)
                    act = app.store.create_proactive_action(
                        topic_key=f'topic-{i}', kind='research', tier='L2', status='pending_delivery',
                        title=f'Topic {i}', result_text=f'Brief {i}', dedupe_key=f'dk-{i}',
                        now_iso=_utc_iso(sent_t),
                    )
                    deliv = app.store.create_proactive_delivery(
                        action_id=act['id'], topic_key=f'topic-{i}', text=f'Brief {i}', now_iso=_utc_iso(sent_t),
                    )
                    app.store.mark_proactive_delivery(deliv['id'], 'sent', now_iso_val=_utc_iso(sent_t))

                # 1) shadow mode: records revision but active profile stays baseline
                app.store.update_rsi_config(mode='shadow')
                out_sh = app.rsi.run_cycle(trigger='scheduler', force=False)
                self.assertEqual(out_sh['status'], 'shadow')
                self.assertTrue(rsi_policy.is_baseline_profile(app.store.active_rsi_profile()))

                # 2) confirm mode: creates pending revision; active stays baseline until apply
                app.store.update_rsi_config(mode='confirm')
                out_cf = app.rsi.run_cycle(trigger='scheduler', force=False)
                self.assertEqual(out_cf['status'], 'pending')
                pend_id = out_cf['revision']['id']
                self.assertTrue(rsi_policy.is_baseline_profile(app.store.active_rsi_profile()))
                applied = app.store.apply_rsi_revision(pend_id)
                self.assertEqual(applied['status'], 'applied')
                # Duplicate apply is idempotent
                self.assertEqual(app.store.apply_rsi_revision(pend_id)['id'], pend_id)
                self.assertGreater(app.store.active_rsi_profile()['value_threshold_delta'], 0.0)

                # 3) Rollback restores baseline and prevents immediate scheduler re-override on identical signals
                rb = app.store.rollback_rsi_revision()
                self.assertEqual(rb['rolled_back_from'], pend_id)
                self.assertEqual(rb['active_revision_id'], '')
                self.assertTrue(rsi_policy.is_baseline_profile(app.store.active_rsi_profile()))

                app.store.update_rsi_config(mode='auto')
                out_skip = app.rsi.run_cycle(trigger='scheduler', force=False)
                self.assertEqual(out_skip['status'], 'skipped_after_rollback')
                self.assertTrue(rsi_policy.is_baseline_profile(app.store.active_rsi_profile()))

                # 4) Manual force=True applies V-003, queues notification, and enforces exact 5:59:59 vs 6:00:00 throttle
                out_auto = app.rsi.run_cycle(trigger='manual', force=True)
                self.assertEqual(out_auto['status'], 'applied')
                rev_auto = out_auto['revision']['id']
                notifs = app.store.db.execute(
                    "SELECT text FROM system_notifications WHERE source_type='rsi_revision' AND source_id=?", (rev_auto,)
                ).fetchall()
                self.assertEqual(len(notifs), 1)
                self.assertIn('/rsi rollback', notifs[0]['text'])

                # Add 3 dismissed research actions to create a new diff; test 5:59:59 vs 6:00:00 boundary!
                for j in range(3):
                    a = app.store.create_proactive_action(
                        topic_key=f'res-dis-{j}', kind='research', tier='L1', status='ready',
                        title=f'Res {j}', result_text=f'Res {j}', dedupe_key=f'rd-{j}',
                        now_iso=_utc_iso(clock[0]),
                    )
                    app.store.dismiss_proactive_action(a['id'], now_iso=_utc_iso(clock[0]))

                clock[0] = t0 + timedelta(hours=5, minutes=59, seconds=59)
                out_559 = app.rsi.run_cycle(trigger='scheduler', force=False)
                self.assertEqual(out_559['status'], 'throttled_cooldown')

                clock[0] = t0 + timedelta(hours=6)
                out_600 = app.rsi.run_cycle(trigger='scheduler', force=False)
                self.assertEqual(out_600['status'], 'applied')
                self.assertEqual(app.store.active_rsi_profile()['kind_tier_caps'].get('research'), 'L1')

                # 5) off mode returns baseline and performs zero writes
                app.store.update_rsi_config(mode='off')
                self.assertTrue(rsi_policy.is_baseline_profile(app.store.active_rsi_profile()))
                out_off = app.rsi.run_cycle(trigger='manual', force=True)
                self.assertEqual(out_off['status'], 'disabled')
                app.store.update_rsi_config(mode='auto')
                self.assertEqual(app.store.active_rsi_profile()['kind_tier_caps'].get('research'), 'L1')
            finally:
                app.close()

            # 6) Restart persistence
            app2 = Application(str(self.root / 'state1'), demo=True, now=lambda: clock[0])
            try:
                self.assertEqual(app2.store.active_rsi_profile()['kind_tier_caps'].get('research'), 'L1')
            finally:
                app2.close()

        # 7) Concurrent two-Store race on commit_rsi_cycle_result
        s1 = Store(db_path)
        s2 = Store(db_path)
        self.addCleanup(s1.close)
        self.addCleanup(s2.close)
        sig = s1.collect_rsi_signals(now=_utc_iso(t0))
        prop = {
            'proposed_profile': {'value_threshold_delta': 0.10},
            'reason_summary': 'concurrent race test',
            'clusters': [],
        }
        with ThreadPoolExecutor(max_workers=2) as pool:
            f1 = pool.submit(s1.commit_rsi_cycle_result, signals=sig, proposal=prop, force=False, now=_utc_iso(t0))
            f2 = pool.submit(s2.commit_rsi_cycle_result, signals=sig, proposal=prop, force=False, now=_utc_iso(t0))
            r1, r2 = f1.result(), f2.result()
        applied_cnt = sum(1 for r in (r1, r2) if r['status'] == 'applied')
        self.assertEqual(applied_cnt, 1)

    def test_apply_rejects_off_and_shadow_without_changing_revision(self):
        store = Store(':memory:')
        self.addCleanup(store.close)
        store.update_rsi_config(mode='confirm')
        result = store.commit_rsi_cycle_result(
            signals=store.collect_rsi_signals(), proposal={'proposed_profile': {'value_threshold_delta': 0.1}},
        )
        pending = result['revision']
        for mode in ('shadow', 'off'):
            store.update_rsi_config(mode=mode)
            for target in (pending['id'], None):
                with self.subTest(mode=mode, target=target), self.assertRaisesRegex(ValueError, 'confirm.*auto'):
                    store.apply_rsi_revision(target)
            self.assertEqual(store.list_rsi_revisions(), [pending])
            self.assertEqual(store.rsi_config()['active_revision_id'], '')
        store.update_rsi_config(mode='confirm')
        self.assertEqual(store.apply_rsi_revision()['status'], 'applied')
        self.assertEqual(store.active_rsi_profile(), pending['profile'])

    def _make_l2(self, store, key, kind, urgency, when):
        stamp = _utc_iso(when)
        action = store.create_proactive_action(
            topic_key=key, kind=kind, tier='L2', status='pending_delivery',
            title=key, result_text=key, dedupe_key=key, now_iso=stamp,
            payload={'value_score': 0.9, 'urgency': urgency},
        )
        delivery = store.create_proactive_delivery(
            action_id=action['id'], topic_key=key, text=key, now_iso=stamp,
            initial_status='watch_pending' if kind == 'watch_alert' else 'pending',
        )
        return action['id'], delivery['id']

    def _apply_profile(self, store, when, **profile):
        stamp = _utc_iso(when)
        result = store.commit_rsi_cycle_result(
            signals=store.collect_rsi_signals(now=stamp), proposal={'proposed_profile': profile},
            force=True, now=stamp,
        )
        self.assertEqual(result['status'], 'applied')

    def test_watch_active_hours_release_and_l1_cap_on_pending_or_reserved(self):
        when = datetime(2026, 12, 9, 14, tzinfo=SHANGHAI)
        stamp = _utc_iso(when)
        key = 'watch:entity:qwen'
        for reserve_again in (False, True):
            with self.subTest(reserve_again=reserve_again):
                store = Store(':memory:')
                self.addCleanup(store.close)
                store.update_proactive_config(level='balanced', max_l2_per_day=1)
                aid, did = self._make_l2(store, key, 'watch_alert', 0.60, when)
                with store.transaction():
                    store.db.execute(
                        """INSERT INTO watch_events(id, event_key, primary_topic_key, entity_name, event_kind,
                               title, status, action_id, first_seen_at, updated_at)
                           VALUES ('event', 'event', ?, 'Qwen', 'release', 'Release', 'queued_l2', ?, ?, ?)""",
                        (key, aid, stamp, stamp),
                    )
                    store.record_watch_action_members(aid, [(key, 'event')])
                self.assertEqual(store.list_proactive_deliveries_for_outbox(now=when)[0]['status'], 'watch_reserved')
                self._apply_profile(store, when, preferred_active_hours=[9, 10, 11, 12, 13, 15])
                released = store.authorize_proactive_delivery(did, now=when)
                self.assertFalse(released['active'])
                self.assertEqual(released['reason'], 'rsi_outside_active_hours')
                self.assertEqual(released['delivery']['status'], 'watch_pending')
                self.assertIsNone(released['delivery']['reserved_at'])
                self.assertEqual(store.proactive_quota_state(when)['day_used'], 0)
                self.assertEqual(store.get_watch_event('event')['status'], 'queued_l2')
                if reserve_again:
                    store.rollback_rsi_revision('baseline', now=stamp)
                    self.assertEqual(store.list_proactive_deliveries_for_outbox(now=when)[0]['status'], 'watch_reserved')
                self._apply_profile(store, when, kind_tier_caps={'watch_alert': 'L1'})
                self.assertEqual(store.list_proactive_deliveries_for_outbox(now=when), [])
                receipt = store.authorize_proactive_delivery(did, now=when)['delivery']
                self.assertEqual((receipt['status'], receipt['error']), ('cancelled', 'rsi_kind_cap_l1'))
                action = store.get_proactive_action(aid)
                self.assertEqual((action['tier'], action['status']), ('L1', 'ready'))
                self.assertEqual(store.get_watch_event('event')['status'], 'hold_l0')
                self.assertEqual(store.proactive_quota_state(when)['day_used'], 0)

    def test_outbox_reuses_released_daily_slot_for_next_urgent_delivery(self):
        store = Store(':memory:')
        self.addCleanup(store.close)
        when = datetime(2026, 12, 9, 14, tzinfo=SHANGHAI)
        store.update_proactive_config(level='balanced', max_l2_per_day=1)
        _, first = self._make_l2(store, 'normal', 'research', 0.60, when)
        _, urgent = self._make_l2(store, 'urgent', 'research', 0.85, when)
        offers = store.list_proactive_deliveries_for_outbox(now=when)
        self.assertEqual([(d['id'], d['status']) for d in offers], [(first, 'reserved')])
        self.assertEqual(store.proactive_quota_state(when)['day_used'], 1)
        self._apply_profile(store, when, preferred_active_hours=[9, 10, 11, 12, 13, 15])
        offers = store.list_proactive_deliveries_for_outbox(now=when)
        self.assertEqual([(d['id'], d['status']) for d in offers], [(urgent, 'reserved')])
        released = store.db.execute('SELECT status, reserved_at FROM proactive_deliveries WHERE id=?', (first,)).fetchone()
        self.assertEqual(tuple(released), ('pending', None))
        self.assertEqual(store.proactive_quota_state(when)['day_used'], 1)
        self.assertTrue(store.authorize_proactive_delivery(urgent, now=when)['active'])

    def test_delivery_20_plus_1_non_starvation_urgency_quiet_hours_and_nudge_cap(self):
        t_day = datetime(2026, 12, 9, 14, 0, tzinfo=SHANGHAI)  # hour 14
        store = Store(self.root / 'deliv.sqlite3')
        self.addCleanup(store.close)
        store.update_proactive_config(level='balanced', max_l2_per_day=2)

        # 1) 20+1 starvation regression test: 20 cooled deliveries + 1 eligible delivery
        for i in range(20):
            tk = f'cooled-topic-{i}'
            store.upsert_proactive_thread(
                topic_key=tk, topic=tk, summary=tk, evidence_ids=[], heat_score=1.0,
                now_iso=_utc_iso(t_day - timedelta(hours=1)),
            )
            with store.transaction():
                store.db.execute(
                    'UPDATE proactive_threads SET last_surfaced_at=? WHERE topic_key=?',
                    (_utc_iso(t_day - timedelta(hours=1)), tk),
                )
            act = store.create_proactive_action(
                topic_key=tk, kind='research', tier='L2', status='pending_delivery',
                title=f'Cooled {i}', result_text=f'Cooled {i}', dedupe_key=f'cool-{i}',
                payload={'value_score': 0.80, 'urgency': 0.70},
                expires_at=_utc_iso(t_day + timedelta(hours=24)),
                now_iso=_utc_iso(t_day - timedelta(minutes=30 - i)),
            )
            store.create_proactive_delivery(
                action_id=act['id'], topic_key=tk, text=f'Cooled {i}',
                now_iso=_utc_iso(t_day - timedelta(minutes=30 - i)),
            )

        act21 = store.create_proactive_action(
            topic_key='fresh-topic-21', kind='research', tier='L2', status='pending_delivery',
            title='Fresh 21', result_text='Fresh 21', dedupe_key='fresh-21',
            payload={'value_score': 0.80, 'urgency': 0.70},
            expires_at=_utc_iso(t_day + timedelta(hours=24)),
            now_iso=_utc_iso(t_day - timedelta(minutes=1)),
        )
        deliv21 = store.create_proactive_delivery(
            action_id=act21['id'], topic_key='fresh-topic-21', text='Fresh 21',
            now_iso=_utc_iso(t_day - timedelta(minutes=1)),
        )
        offered = store.list_proactive_deliveries_for_outbox(now=t_day)
        self.assertEqual([r['id'] for r in offered], [deliv21['id']])

        # 2) Preferred active hours: urgency=0.849 deferred (and stale reservation released!), urgency=0.85 allowed during day
        #    but STILL blocked during Shanghai quiet hours (23:00)!
        prof_hours = rsi_policy.clamp_policy_profile({
            'preferred_active_hours': [9, 10, 11, 12, 13, 18, 19, 20],  # excludes hour 14
        })
        store.commit_rsi_cycle_result(
            signals=store.collect_rsi_signals(now=_utc_iso(t_day)),
            proposal={'proposed_profile': prof_hours, 'reason_summary': 'active hours', 'clusters': []},
            force=True, now=_utc_iso(t_day),
        )
        # deliv21 (urgency=0.70 < 0.85) was reserved BEFORE version switch; authorize must defer AND release reservation!
        auth21 = store.authorize_proactive_delivery(deliv21['id'], now=t_day)
        self.assertFalse(auth21['active'])
        self.assertEqual(auth21['reason'], 'rsi_outside_active_hours')
        self.assertEqual(auth21['delivery']['status'], 'pending')
        self.assertEqual(store.proactive_quota_state(t_day)['day_used'], 0)

        # Boundary test: 0.849 deferred, 0.85 exempt from preferred_active_hours, 0.85 still blocked in quiet hours!
        gate_849 = proactive_policy.evaluate_l2_gate(
            now=t_day, config=store.proactive_config(), thread_state=None,
            quota_state={'day_used': 0, 'week_used': 0, 'in_backoff': False},
            last_owner_activity_at=None, value_score=0.80, novelty=0.85, actionability=0.80,
            verified_owner_evidence=True, rsi_profile=prof_hours, kind='research', urgency=0.849,
        )
        self.assertEqual(gate_849, {'decision': 'defer_later', 'reason': 'rsi_outside_active_hours'})

        gate_850 = proactive_policy.evaluate_l2_gate(
            now=t_day, config=store.proactive_config(), thread_state=None,
            quota_state={'day_used': 0, 'week_used': 0, 'in_backoff': False},
            last_owner_activity_at=None, value_score=0.80, novelty=0.85, actionability=0.80,
            verified_owner_evidence=True, rsi_profile=prof_hours, kind='research', urgency=0.85,
        )
        self.assertEqual(gate_850, {'decision': 'allow_l2', 'reason': 'eligible'})

        t_quiet = datetime(2026, 12, 9, 23, 0, tzinfo=SHANGHAI)
        gate_quiet_850 = proactive_policy.evaluate_l2_gate(
            now=t_quiet, config=store.proactive_config(), thread_state=None,
            quota_state={'day_used': 0, 'week_used': 0, 'in_backoff': False},
            last_owner_activity_at=None, value_score=0.80, novelty=0.85, actionability=0.80,
            verified_owner_evidence=True, rsi_profile=prof_hours, kind='research', urgency=0.85,
        )
        self.assertEqual(gate_quiet_850, {'decision': 'defer_later', 'reason': 'quiet_hours'})

        # 3) kind_tier_caps=L0 blocks ready/L1 nudge in lookup & consume AND cancels pending delivery cleanly;
        #    dispatched/uncertain deliveries stay intact across rollback!
        nudge_act = store.create_proactive_action(
            topic_key='docker', kind='followup_draft', tier='L1', status='ready',
            title='是否需要跟进：Docker 镜像清理', result_text='Docker 镜像清理建议',
            dedupe_key='fu-docker', expires_at=_utc_iso(t_day + timedelta(hours=24)),
            now_iso=_utc_iso(t_day),
        )
        self.assertIsNotNone(store.lookup_proactive_chat_context('Docker 镜像怎么样了', 'wechat:owner', now=t_day)['nudge'])

        prof_cap_l0 = rsi_policy.clamp_policy_profile({
            'kind_tier_caps': {'followup_draft': 'L0', 'research': 'L0'},
        })
        store.commit_rsi_cycle_result(
            signals=store.collect_rsi_signals(now=_utc_iso(t_day)),
            proposal={'proposed_profile': prof_cap_l0, 'reason_summary': 'cap L0', 'clusters': []},
            force=True, now=_utc_iso(t_day + timedelta(seconds=10)),
        )
        self.assertIsNone(store.lookup_proactive_chat_context('Docker 镜像怎么样了', 'wechat:owner', now=t_day)['nudge'])
        self.assertIsNone(store.consume_proactive_nudge(nudge_act['id'], now_iso=_utc_iso(t_day)))
        # Permanent downgrade on pending research delivery
        auth_downgraded = store.authorize_proactive_delivery(deliv21['id'], now=t_day)
        self.assertFalse(auth_downgraded['active'])
        self.assertEqual(auth_downgraded['reason'], 'rsi_kind_cap_l0')
        self.assertEqual(auth_downgraded['delivery']['status'], 'cancelled')
        self.assertEqual(store.get_proactive_action(act21['id'])['tier'], 'L0')

        # Dispatched delivery is never reverted by rollback
        act_disp = store.create_proactive_action(
            topic_key='rust-disp', kind='research', tier='L2', status='pending_delivery',
            title='Rust', result_text='Rust', dedupe_key='rust-disp',
            payload={'value_score': 0.85, 'urgency': 0.90},
            expires_at=_utc_iso(t_day + timedelta(hours=24)), now_iso=_utc_iso(t_day),
        )
        deliv_disp = store.create_proactive_delivery(
            action_id=act_disp['id'], topic_key='rust-disp', text='Rust', now_iso=_utc_iso(t_day),
        )
        store.rollback_rsi_revision('baseline', now=_utc_iso(t_day + timedelta(seconds=20)))
        self.assertTrue(store.authorize_proactive_delivery(deliv_disp['id'], now=t_day)['active'])
        # Apply another revision and roll back again -> dispatched status remains dispatched!
        store.commit_rsi_cycle_result(
            signals=store.collect_rsi_signals(now=_utc_iso(t_day)),
            proposal={'proposed_profile': prof_cap_l0, 'reason_summary': 're-cap', 'clusters': []},
            force=True, now=_utc_iso(t_day + timedelta(seconds=30)),
        )
        store.rollback_rsi_revision('baseline', now=_utc_iso(t_day + timedelta(seconds=40)))
        disp_row = store.db.execute('SELECT status FROM proactive_deliveries WHERE id=?', (deliv_disp['id'],)).fetchone()
        self.assertEqual(disp_row['status'], 'dispatched')

    def test_memory_capture_caution_foreground_background_and_playbook_injection(self):
        t0 = datetime(2026, 12, 9, 10, 0, tzinfo=SHANGHAI)
        with patch('server.store.now_iso', lambda: _utc_iso(t0)), \
             patch('server.http_server.now_iso', lambda: _utc_iso(t0)):
            app = Application(str(self.root / 'mem_state'), demo=True, now=lambda: t0)
            try:
                _bind_owner(app)
                owner_ch = app.store.db.execute("SELECT channel FROM messages WHERE channel GLOB 'wechat:*' LIMIT 1").fetchone()[0]
                self.assertEqual(app.store.proactive_config()['memory_mode'], 'auto')

                # Activate memory_capture_caution + playbook hints via RSI
                app.store.commit_rsi_cycle_result(
                    signals=app.store.collect_rsi_signals(now=_utc_iso(t0)),
                    proposal={
                        'proposed_profile': {
                            'memory_capture_caution': True,
                            'playbook_hints': ['ask_before_auto_memory', 'prefer_concise_proactive_briefs'],
                        },
                        'reason_summary': 'auto memory undo high',
                        'clusters': [],
                    },
                    force=True, now=_utc_iso(t0),
                )
                # Stored user config stays 'auto'!
                self.assertEqual(app.store.proactive_config()['memory_mode'], 'auto')

                # Foreground auto-inferred memory (uncommitted turn) -> downgraded to remember_draft!
                raw_fg, _ = app.store.ingest(owner_ch, 'm-fg-1', '我不吃香菜')
                app.store.record_message_provenance(
                    raw_fg['id'], owner_ch,
                    verified_owner=True, modality='text', is_standalone=True,
                    is_synthetic=False, memory_eligible=True, created_at=_utc_iso(t0),
                )
                rec_fg = app.store.record_auto_memory_with_action(
                    source_message_id=raw_fg['id'], text='我不吃香菜', topic='diet',
                    channel=owner_ch, confidence=0.92, now_iso=_utc_iso(t0),
                )
                self.assertEqual(rec_fg['status'], 'draft_created')
                self.assertEqual(app.store.list_memories(), [])

                # Background proactive auto-inferred memory (completed turn) -> ALSO downgraded to remember_draft!
                mid_bg = _seed_verified_msg(app.store, 'm-bg-1', '我不吃葱花', when=t0 + timedelta(seconds=30), channel=owner_ch)
                rec_bg = app.store.record_auto_memory_with_action(
                    source_message_id=mid_bg, text='我不吃葱花', topic='diet',
                    channel=owner_ch, confidence=0.92,
                    require_completed_source=True, now_iso=_utc_iso(t0 + timedelta(seconds=30)),
                )
                self.assertEqual(rec_bg['status'], 'draft_created')
                self.assertEqual(app.store.list_memories(), [])

                # Explicit remember still succeeds directly on uncommitted foreground turn!
                raw_exp, _ = app.store.ingest(owner_ch, 'm-exp-1', '记住我对花生过敏')
                app.store.record_message_provenance(
                    raw_exp['id'], owner_ch,
                    verified_owner=True, modality='text', is_standalone=True,
                    is_synthetic=False, memory_eligible=True, created_at=_utc_iso(t0 + timedelta(minutes=1)),
                )
                mid2 = raw_exp['id']
                rec_exp = app.store.record_auto_memory_with_action(
                    source_message_id=mid2, text='我对花生过敏', topic='diet',
                    channel=owner_ch, confidence=0.95, verified_explicit_request=True,
                    memory_kind='explicit', now_iso=_utc_iso(t0 + timedelta(minutes=1)),
                )
                self.assertEqual(rec_exp['status'], 'auto_inserted')
                self.assertEqual(len(app.store.list_memories()), 1)

                # Agent._build_context injects rsi_playbook_hints ONLY for verified owner!
                ctx_owner, _, _ = app.agent._build_context(
                    text='今天聊点什么', channel=owner_ch, raw_id=mid2,
                    item_id=None, modality='text', allow_writes=True, verified_owner=True,
                )
                self.assertEqual(
                    [h['id'] for h in ctx_owner.get('rsi_playbook_hints') or []],
                    ['ask_before_auto_memory', 'prefer_concise_proactive_briefs'],
                )
                ctx_unverified, _, _ = app.agent._build_context(
                    text='今天聊点什么', channel='debug', raw_id=mid2,
                    item_id=None, modality='text', allow_writes=True, verified_owner=False,
                )
                self.assertNotIn('rsi_playbook_hints', ctx_unverified)

                # Rollback immediately restores auto memory capture and removes hints!
                app.store.rollback_rsi_revision('baseline', now=_utc_iso(t0 + timedelta(minutes=2)))
                mid3 = _seed_verified_msg(app.store, 'm-fg-2', '我平时喜欢喝美式咖啡', when=t0 + timedelta(minutes=3), channel=owner_ch)
                rec_after = app.store.record_auto_memory_with_action(
                    source_message_id=mid3, text='我平时喜欢喝美式咖啡', topic='diet',
                    channel=owner_ch, confidence=0.92,
                    require_completed_source=True, now_iso=_utc_iso(t0 + timedelta(minutes=3)),
                )
                self.assertEqual(rec_after['status'], 'auto_inserted')
                ctx_after, _, _ = app.agent._build_context(
                    text='今天聊点什么', channel=owner_ch, raw_id=mid3,
                    item_id=None, modality='text', allow_writes=True, verified_owner=True,
                )
                self.assertNotIn('rsi_playbook_hints', ctx_after)
            finally:
                app.close()

    def test_rsi_slash_commands_zero_pollution_and_help_topic(self):
        t0 = datetime(2026, 12, 9, 10, 0, tzinfo=SHANGHAI)
        with patch('server.store.now_iso', lambda: _utc_iso(t0)), \
             patch('server.http_server.now_iso', lambda: _utc_iso(t0)):
            app = Application(str(self.root / 'cmd_state'), demo=True, now=lambda: t0)
            try:
                _bind_owner(app)
                last_act_before = app.store.proactive_last_owner_activity()
                hist_before = len(app.store.memory_history('wechat:wx-rsi-owner', limit=50))

                # /help includes /help rsi and aliases preserve existing feature/review bindings
                h_home = app.receive({
                    'channel': 'wechat', 'sender_id': 'wx-rsi-owner', 'message_id': 'h-rsi-home',
                    'text': '/help', 'standalone_text': True,
                })
                self.assertIn('/help rsi', h_home['reply'])
                h_rsi_en = app.receive({
                    'channel': 'wechat', 'sender_id': 'wx-rsi-owner', 'message_id': 'h-rsi-1',
                    'text': '/help rsi', 'standalone_text': True,
                })
                h_rsi_zh = app.receive({
                    'channel': 'wechat', 'sender_id': 'wx-rsi-owner', 'message_id': 'h-rsi-2',
                    'text': '/帮助 自进化', 'standalone_text': True,
                })
                self.assertEqual(h_rsi_en['reply'], h_rsi_zh['reply'])
                self.assertIn('/rsi rollback', h_rsi_en['reply'])
                self.assertEqual(help_commands.parse_help_command('/help 迭代'), ('topic', 'feature'))
                self.assertEqual(help_commands.parse_help_command('/help 自进化'), ('topic', 'rsi'))
                self.assertEqual(help_commands.parse_help_command('/help 进化'), ('topic', 'rsi'))

                # /rsi commands work cleanly and NEVER pollute history or owner activity!
                for idx, cmd in enumerate(('/rsi', '/rsi report', '/rsi run', '/rsi mode confirm', '/rsi cases', '/rsi rollback baseline', '/rsi help')):
                    r = app.receive({
                        'channel': 'wechat', 'sender_id': 'wx-rsi-owner', 'message_id': f'rsi-cmd-{idx}',
                        'text': cmd, 'standalone_text': True,
                    })
                    self.assertTrue(r['reply'])
                    self.assertNotIn('control_turn', r)
                self.assertEqual(app.store.proactive_last_owner_activity(), last_act_before)
                self.assertEqual(len(app.store.memory_history('wechat:wx-rsi-owner', limit=50)), hist_before)

                app.store.set_memory_enabled(False)
                paused = app.receive({
                    'channel': 'wechat', 'sender_id': 'wx-rsi-owner', 'message_id': 'rsi-paused',
                    'text': '/rsi run', 'standalone_text': True,
                })
                self.assertIn('本轮 RSI 自进化已跳过', paused['reply'])

                # Replay idempotency
                rep = app.receive({
                    'channel': 'wechat', 'sender_id': 'wx-rsi-owner', 'message_id': 'rsi-cmd-0',
                    'text': '/rsi', 'standalone_text': True,
                })
                self.assertTrue(rep['replayed'])

                # Non-standalone (forwarded/quoted/voice) rejected!
                fwd = app.receive({
                    'channel': 'wechat', 'sender_id': 'wx-rsi-owner', 'message_id': 'rsi-fwd',
                    'text': '/rsi mode off', 'standalone_text': False,
                })
                self.assertIn('单独发送文字', fwd['reply'])
                self.assertEqual(app.store.rsi_config()['mode'], 'confirm')
            finally:
                app.close()


if __name__ == '__main__':
    unittest.main()
