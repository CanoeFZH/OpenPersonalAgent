"""Targeted offline regression tests for PA-150 Proactive Capability Optimization.

Uses alternate cities, entities, names, dates, and wordings independent of PR-01..PR-44 goldens,
exercising real ingress, scan, outbox reserve/authorize, foreground chat, confirmation, and memory history paths
inside strict_offline_guard() with zero network calls.
"""
from __future__ import annotations

from contextlib import closing
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tests.proactive_eval.offline_guard import strict_offline_guard
from server import memory as personal
from server import proactive_policy as policy
from server.http_server import Application
from server.proactive_engine import ProactiveEngine
from server.store import Store

SHANGHAI = policy.SHANGHAI


def _utc_iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).isoformat(timespec='seconds')


class _StrictWebDouble:
    def __init__(self, *, feeds=None):
        self.calls: list[tuple[str, str]] = []
        self.feeds = dict(feeds or {})

    def weather(self, city):
        self.calls.append(('weather', str(city)))
        return {'status': 'ok', 'title': f'{city}天气', 'text': f'{city}明天多云转晴，12~19°C。', 'url': 'https://open-meteo.com/ok'}

    def search(self, query, **kwargs):
        self.calls.append(('search', str(query)))
        return {
            'status': 'ok',
            'results': [{'title': f'{query} release notes', 'url': 'https://example.org/notes', 'snippet': 'Public update summary.'}],
        }

    def fetch_feed(self, url, **kwargs):
        self.calls.append(('fetch_feed', str(url)))
        return dict(self.feeds.get(url, {'status': 'ok', 'url': url, 'final_url': url, 'format': 'rss', 'etag': 'e1', 'items': []}))


def _make_app(tmp: str, clock_box: list[datetime], web: _StrictWebDouble, *, demo: bool = True, tenant_id: str | None = None):
    summarizer_payloads: list[dict] = []
    app = Application(tmp, demo=demo, now=lambda: clock_box[0], tenant_id=tenant_id)
    app.agent.web = web
    app.proactive.web = web
    app.watch.web = web
    app.proactive._summarizer = lambda p: (summarizer_payloads.append(p), None)[1]
    app.watch._editor = lambda p: None
    return app, summarizer_payloads


def _bind_wechat(app: Application, sender: str = 'wx-pa150-owner'):
    return app.receive({
        'channel': 'wechat', 'sender_id': sender, 'message_id': f'bind-{sender}',
        'text': '你好', 'standalone_text': True,
    })


class TestPA150ProactiveCapability(unittest.TestCase):
    """PA-150: Origin provenance, research restraint, travel quiet hours, open-loop lifecycle, local advisories, and grounded memory conflicts."""

    def test_a_research_origin_blocks_unverified_forwards_renames_and_agentless_engine(self):
        t0 = datetime(2026, 12, 10, 10, 0, tzinfo=SHANGHAI)
        clock = [t0 - timedelta(hours=3)]
        web = _StrictWebDouble()
        with strict_offline_guard(), \
             patch('server.store.now_iso', lambda: _utc_iso(clock[0])), \
             patch('server.http_server.now_iso', lambda: _utc_iso(clock[0])), \
             tempfile.TemporaryDirectory() as tmp:
            app, sum_logs = _make_app(tmp, clock, web)
            try:
                _bind_wechat(app)
                # 1) Unverified forwarded card mentioning DuckDB pricing -> ZERO web/summarizer/action.
                clock[0] = t0 - timedelta(hours=2)
                app.receive({
                    'channel': 'wechat', 'sender_id': 'wx-pa150-owner', 'message_id': 'fwd-1',
                    'text': '[转发] 朋友发来：DuckDB 最新版本与定价说明', 'standalone_text': False,
                })
                # 2) Verified item subsequently RENAMED by an unverified message to introduce Redis -> ZERO Redis lookup!
                v_raw, _ = app.store.ingest('wechat:owner1', 'v-item-src', '整理本地读书笔记')
                app.store.record_message_provenance(v_raw['id'], 'wechat:owner1', verified_owner=True, is_standalone=True, memory_eligible=True)
                app.store.finish(v_raw['id'], {'reply': 'ok', 'mode': 'demo', 'items': [], 'replayed': False})
                it = app.store.create_item(v_raw['id'], '整理本地读书笔记', type='task', status='open')

                u_raw, _ = app.store.ingest('wechat:owner1', 'u-rename-src', '转发改名')
                app.store.record_message_provenance(u_raw['id'], 'wechat:owner1', verified_owner=False, is_standalone=False, memory_eligible=True)
                app.store.finish(u_raw['id'], {'reply': 'ok', 'mode': 'demo', 'items': [], 'replayed': False})
                app.store.update_item(it['id'], u_raw['id'], '改名', title='调研 Redis 最新版本发布')

                clock[0] = t0
                res = app.proactive.run_cycle(force_ignore_interval=True)
                self.assertTrue(res['ran'])
                self.assertEqual(web.calls, [])
                self.assertEqual(sum_logs, [])
                self.assertEqual(res['actions'], [])
                self.assertEqual(app.store.list_proactive_deliveries_for_outbox(now=clock[0]), [])

                # 3) Standalone agent-less ProactiveEngine also enforces verified origin!
                agentless = ProactiveEngine(app.store, agent=None, web=web, now=lambda: clock[0], summarizer=lambda p: None)
                res_al = agentless.run_cycle(force_ignore_interval=True)
                self.assertTrue(res_al['ran'])
                self.assertEqual(web.calls, [])

                # 4) Subsequent independent verified owner request for DuckDB is NOT displaced by earlier unverified mention!
                clock[0] = t0 + timedelta(minutes=1)
                app.receive({
                    'channel': 'wechat', 'sender_id': 'wx-pa150-owner', 'message_id': 'ver-duckdb',
                    'text': 'DuckDB 最新定价有什么变化', 'standalone_text': True,
                })
                clock[0] = t0 + timedelta(minutes=35)
                res2 = app.proactive.run_cycle(force_ignore_interval=True)
                self.assertTrue(res2['ran'])
                self.assertEqual(web.calls, [('search', 'DuckDB latest pricing')])
                self.assertEqual(len(app.store.list_proactive_deliveries_for_outbox(now=clock[0])), 1)
            finally:
                app.close()

    def test_followup_reopened_after_cancellation_survives_second_scan(self):
        start = datetime(2026, 12, 10, 10, 0, tzinfo=SHANGHAI)
        clock = [start]
        with strict_offline_guard(), tempfile.TemporaryDirectory() as tmp, \
             patch('server.store.now_iso', lambda: _utc_iso(clock[0])):
            app, _ = _make_app(tmp, clock, _StrictWebDouble())
            self.addCleanup(app.close)
            _bind_wechat(app)
            commitment = '周三前要和老陈确认羽毛球场地'
            for external_id, offset, text in (
                ('commit', 0, commitment),
                ('cancel', 60, '周三和老陈的羽毛球取消了'),
                ('reopen', 120, commitment),
            ):
                clock[0] = start + timedelta(minutes=offset)
                app.receive({'channel': 'wechat', 'sender_id': 'wx-pa150-owner', 'message_id': external_id,
                             'text': text, 'standalone_text': True})
            reopened_id = app.store.db.execute("SELECT id FROM messages WHERE external_id='reopen'").fetchone()[0]
            clock[0] += timedelta(minutes=5)
            first = app.proactive.run_cycle(force_ignore_interval=True)
            draft, = [a for a in first['actions'] if a['kind'] == 'followup_draft']
            self.assertEqual(draft['evidence_ids'], [reopened_id])
            clock[0] = start + timedelta(hours=3)
            second = app.proactive.run_cycle(force_ignore_interval=True)
            self.assertEqual([a for a in second['actions'] if a['kind'] == 'followup_draft'], [])
            self.assertEqual(app.store.get_proactive_action(draft['id'])['status'], 'ready')
            app.store.confirm_proactive_action(draft['id'])
            self.assertEqual([i['source_message_id'] for i in app.store.list_items()], [reopened_id])

    def test_followup_confirmation_rechecks_cancellation_before_draft_creation(self):
        clock = [datetime(2026, 12, 10, 10, 0, tzinfo=SHANGHAI)]
        with strict_offline_guard(), tempfile.TemporaryDirectory() as tmp, \
             patch('server.store.now_iso', lambda: _utc_iso(clock[0])):
            app, _ = _make_app(tmp, clock, _StrictWebDouble())
            self.addCleanup(app.close)
            _bind_wechat(app)
            commitment = '周三前要和老陈确认羽毛球场地'
            # Both turns arrive in the same second. Source message rowid breaks the tie.
            for external_id, text in [('commit', commitment), ('cancel', '周三和老陈的羽毛球取消了')]:
                app.receive({'channel': 'wechat', 'sender_id': 'wx-pa150-owner', 'message_id': external_id,
                             'text': text, 'standalone_text': True})
            source = app.store.db.execute("SELECT id, channel FROM messages WHERE external_id='commit'").fetchone()
            # A scan which saw only the original turn persists its draft after the cancellation.
            clock[0] += timedelta(minutes=5)
            stale = app.store.create_proactive_action(
                topic_key=policy.canonical_topic_key(commitment), kind='followup_draft', tier='L1',
                status='ready', title=commitment, result_text=commitment, dedupe_key='delayed-followup',
                evidence_ids=[source['id']], source_channel=source['channel'],
            )
            self.assertIsNone(app.store.lookup_proactive_chat_context(commitment, source['channel'], now=clock[0])['nudge'])
            with self.assertRaisesRegex(ValueError, '取消或完成'):
                app.store.confirm_proactive_action(stale['id'])
            self.assertEqual(app.store.list_items(), [])

    def test_followup_cancellation_never_retargets_a_sibling_across_scans(self):
        self.assertIsNone(policy.classify_open_loop_resolution('周三和老陈的羽毛球没取消'))
        for prescan in (False, True):
            with self.subTest(prescan=prescan), strict_offline_guard(), tempfile.TemporaryDirectory() as tmp:
                clock = [datetime(2026, 12, 9, 11, tzinfo=SHANGHAI)]
                with patch('server.store.now_iso', lambda: _utc_iso(clock[0])):
                    app, _ = _make_app(tmp, clock, _StrictWebDouble())
                    try:
                        _bind_wechat(app)

                        def receive(mid, text):
                            return app.receive({'channel': 'wechat', 'sender_id': 'wx-pa150-owner', 'message_id': mid,
                                                'text': text, 'standalone_text': True})

                        def scan():
                            return [a for a in app.proactive.run_cycle(force_ignore_interval=True)['actions']
                                    if a['kind'] == 'followup_draft']

                        receive('sport', '周三前要和老陈确认羽毛球场地')
                        receive('lunch', '回头得和老陈订周三的午餐')
                        if prescan:
                            first = scan()
                            self.assertEqual(len(first), 2)
                            lunch = next(a for a in first if '午餐' in a['title'])
                        # Even a clock correction cannot make a later cancellation precede its source.
                        clock[0] -= timedelta(minutes=1)
                        receive('cancel', '周三和老陈的羽毛球取消了')
                        if prescan:
                            self.assertEqual(scan(), [])
                        else:
                            lunch, = scan()
                            self.assertIn('午餐', lunch['title'])
                        self.assertEqual(scan(), [])
                        self.assertEqual(app.store.get_proactive_action(lunch['id'])['status'], 'ready')
                        app.store.confirm_proactive_action(lunch['id'])
                        item, = app.store.list_items()
                        self.assertIn('午餐', item['title'])
                    finally:
                        app.close()

    def test_b_topic_deferral_l0_ceiling_opt_out_and_later_downgrade(self):
        # Clause-level specificity: "预算不急，但安全补丁今天必须决定" keeps urgent topic non-deferred.
        self.assertTrue(policy.is_topic_deferred_low_urgency('SQLite 预算不急，年底再定，但 Docker 安全补丁今天必须决定', ['SQLite']))
        self.assertFalse(policy.is_topic_deferred_low_urgency('SQLite 预算不急，年底再定，但 Docker 安全补丁今天必须决定', ['Docker']))
        from server.proactive_engine import _extract_research_and_thread_candidates

        now = datetime(2026, 12, 10, 14, 0, tzinfo=SHANGHAI)
        deferred = 'SQLite 最新版本年底再看'
        current = 'Docker 最新版本有什么变化'
        for text in (f'{deferred}，{current}', f'{current}，{deferred}'):
            with self.subTest(text=text):
                message = {'id': 'both', 'text': text, 'source_order': 1, 'verified_owner': True}
                snapshot = {'messages': [message], 'stuck_tasks': []}

                def candidates():
                    return {c['spec']['entity']: c['max_tier']
                            for c in _extract_research_and_thread_candidates(snapshot, now)[1]}

                self.assertEqual(candidates(), {'Docker': 'L2', 'SQLite': 'L0'})
                snapshot['messages'].append({'id': 'resume', 'source_order': 2, 'verified_owner': True,
                                             'text': '今天必须决定 SQLite 的版本，查查最新更新'})
                self.assertEqual(candidates(), {'Docker': 'L2', 'SQLite': 'L2'})
                message['text'] = '公司内部项目：' + text
                snapshot['messages'] = [message]
                self.assertEqual(candidates(), {})
                snapshot['messages'] = []
                item = {'id': 'task', 'title': text, 'status': 'open', 'source_verified_owner': True}
                snapshot['items'] = [item]
                self.assertEqual(candidates(), {'Docker': 'L2', 'SQLite': 'L0'})
                item['title'] = 'SQLite 最新版本先别查'
                self.assertEqual(candidates(), {})

        t0 = datetime(2026, 12, 10, 14, 0, tzinfo=SHANGHAI)
        clock = [t0 - timedelta(hours=4)]
        web = _StrictWebDouble()
        with strict_offline_guard(), \
             patch('server.store.now_iso', lambda: _utc_iso(clock[0])), \
             patch('server.http_server.now_iso', lambda: _utc_iso(clock[0])), \
             tempfile.TemporaryDirectory() as tmp:
            app, _ = _make_app(tmp, clock, web)
            try:
                _bind_wechat(app)
                # Explicit "先别查" makes ZERO external calls.
                clock[0] = t0 - timedelta(hours=3)
                app.receive({
                    'channel': 'wechat', 'sender_id': 'wx-pa150-owner', 'message_id': 'no-q',
                    'text': 'vLLM 最新版本先别查', 'standalone_text': True,
                })
                # Deferred low-urgency comparison -> executes public research, strictly L0 (0 L1/L2).
                clock[0] = t0 - timedelta(hours=2)
                app.receive({
                    'channel': 'wechat', 'sender_id': 'wx-pa150-owner', 'message_id': 'def-q',
                    'text': '在对比 Ollama 和 Llama，不急，明年再定', 'standalone_text': True,
                })
                clock[0] = t0 - timedelta(hours=1)
                r1 = app.proactive.run_cycle(force_ignore_interval=True)
                self.assertEqual([c[1] for c in web.calls], ['Llama vs Ollama latest comparison'])
                res_acts = [a for a in r1['actions'] if a['kind'] == 'research']
                self.assertEqual(len(res_acts), 1)
                self.assertEqual(res_acts[0]['tier'], 'L0')
                self.assertEqual(app.store.list_proactive_deliveries_for_outbox(now=clock[0]), [])

                # Queue & reserve an L2 for React, then receive a later deferral -> downgraded to L0 & delivery cancelled!
                clock[0] = t0 - timedelta(minutes=45)
                app.receive({
                    'channel': 'wechat', 'sender_id': 'wx-pa150-owner', 'message_id': 'react-now',
                    'text': 'React 最新版本更新了什么', 'standalone_text': True,
                })
                clock[0] = t0 - timedelta(minutes=15)
                app.proactive.run_cycle(force_ignore_interval=True)
                offered = app.store.list_proactive_deliveries_for_outbox(now=clock[0])
                self.assertEqual(len(offered), 1)
                self.assertEqual(offered[0]['status'], 'reserved')

                clock[0] = t0 - timedelta(minutes=10)
                app.receive({
                    'channel': 'wechat', 'sender_id': 'wx-pa150-owner', 'message_id': 'react-defer',
                    'text': 'React 先不急，年底再看', 'standalone_text': True,
                })
                clock[0] = t0 + timedelta(minutes=20)
                app.proactive.run_cycle(force_ignore_interval=True)
                d_after = app.store.db.execute('SELECT status FROM proactive_deliveries WHERE id=?', (offered[0]['id'],)).fetchone()
                a_after = app.store.db.execute('SELECT tier, status FROM proactive_actions WHERE id=?', (offered[0]['action_id'],)).fetchone()
                self.assertEqual(d_after['status'], 'cancelled')
                self.assertEqual((a_after['tier'], a_after['status']), ('L0', 'ready'))
            finally:
                app.close()

    def test_c_distant_trip_weather_horizon_and_reschedule_restraint(self):
        dec31 = datetime(2026, 12, 31, 10, 0, tzinfo=SHANGHAI)
        # Day 1 across new year -> ALLOW; day 7 -> ALLOW; day 8 -> SUPPRESS.
        self.assertFalse(policy.is_trip_weather_too_distant('明年1月1日去苏州玩', ref_dt=dec31, now_dt=dec31))
        self.assertFalse(policy.is_trip_weather_too_distant('2027-01-07 去苏州出差', ref_dt=dec31, now_dt=dec31))
        self.assertTrue(policy.is_trip_weather_too_distant('2027-01-08 去苏州出差', ref_dt=dec31, now_dt=dec31))
        # Explicit immediate weather query on a distant trip -> ALLOW!
        self.assertFalse(policy.is_trip_weather_too_distant('下个月去大阪，但今天大阪天气如何', ref_dt=dec31, now_dt=dec31))
        # Bare 下周 / 明天 / 后天 controls stay ALLOWED!
        self.assertFalse(policy.is_trip_weather_too_distant('下周去上海出差', ref_dt=dec31, now_dt=dec31))
        self.assertFalse(policy.is_trip_weather_too_distant('下周去 Paris 出差', ref_dt=dec31, now_dt=dec31))
        self.assertTrue(policy.is_trip_weather_too_distant('下个月底去曼谷度假', ref_dt=dec31, now_dt=dec31))

        # Reschedule restraint suppresses premature weather for amended city while keeping other city intact.
        mon = datetime(2026, 12, 14, 10, 0, tzinfo=SHANGHAI)
        clock = [mon - timedelta(hours=3)]
        web = _StrictWebDouble()
        with strict_offline_guard(), \
             patch('server.store.now_iso', lambda: _utc_iso(clock[0])), \
             patch('server.http_server.now_iso', lambda: _utc_iso(clock[0])), \
             tempfile.TemporaryDirectory() as tmp:
            app, _ = _make_app(tmp, clock, web)
            try:
                _bind_wechat(app)
                clock[0] = mon - timedelta(hours=2)
                app.receive({'channel': 'wechat', 'sender_id': 'wx-pa150-owner', 'message_id': 'trip-gz',
                             'text': '周二飞广州开会', 'standalone_text': True})
                app.receive({'channel': 'wechat', 'sender_id': 'wx-pa150-owner', 'message_id': 'trip-xm',
                             'text': '明天去厦门出差', 'standalone_text': True})
                clock[0] = mon - timedelta(hours=1)
                app.receive({'channel': 'wechat', 'sender_id': 'wx-pa150-owner', 'message_id': 'amd-gz',
                             'text': '去广州的航班改签成周四了', 'standalone_text': True})
                clock[0] = mon
                app.proactive.run_cycle(force_ignore_interval=True)
                self.assertEqual(web.calls, [('weather', '厦门')])
            finally:
                app.close()

    def test_research_rechecks_travel_zone_before_committing_action(self):
        from tests.eval_proactive import _isolated_app

        now = datetime(2026, 12, 10, 21, 45, tzinfo=SHANGHAI)
        web = _StrictWebDouble()
        with _isolated_app(now - timedelta(hours=1), web_double=web, summarizer_log=[]) as (app, _, set_clock):
            _bind_wechat(app)
            app.receive({'channel': 'wechat', 'sender_id': 'wx-pa150-owner', 'message_id': 'research',
                         'text': 'Docker 最新版本有什么变化', 'standalone_text': True})
            set_clock(now)
            search = web.search

            def arrive_during_search(query):
                app.receive({'channel': 'wechat', 'sender_id': 'wx-pa150-owner', 'message_id': 'arrived',
                             'text': '我刚到大阪出差', 'standalone_text': True})
                return search(query)

            with patch.object(web, 'search', side_effect=arrive_during_search):
                scan = app.proactive.run_cycle(force_ignore_interval=True)
            card, = [a for a in scan['actions'] if a['kind'] == 'research']
            self.assertEqual((card['tier'], card['payload']['gate_reason']), ('L0', 'quiet_hours'))
            self.assertEqual(app.store.list_proactive_deliveries_for_outbox(now=now), [])

    def test_watch_release_at_2145_respects_osaka_quiet_hours(self):
        from tests.eval_proactive import _isolated_app

        class _FakeWatchWeb:
            def __init__(self):
                self.feeds = {}
                self.pages = {}

            def fetch_feed(self, url, **_kw):
                entry = self.feeds.get(url)
                if entry is None:
                    return {'status': 'ok', 'url': url, 'final_url': url, 'format': 'rss', 'etag': 'init', 'items': []}
                return dict(entry)

            def fetch(self, url, **_kw):
                entry = self.pages.get(url)
                if entry is None:
                    return {'status': 'error', 'url': url, 'final_url': url, 'error': 'unregistered', 'items': []}
                return dict(entry)

        now = datetime(2026, 12, 10, 21, 45, tzinfo=SHANGHAI)
        url = 'https://openai.com/news/rss.xml'
        topic = 'watch:entity:openai'
        for presence, expected in [('本周在大阪出差', 'hold_l0'), ('听说，这周在大阪出差', 'queued_l2')]:
            with self.subTest(presence=presence):
                web = _FakeWatchWeb()
                with _isolated_app(now - timedelta(hours=2), web_double=web, summarizer_log=[]) as (app, _, set_clock):
                    _bind_wechat(app)
                    app.receive({'channel': 'wechat', 'sender_id': 'wx-pa150-owner', 'message_id': 'presence',
                                 'text': presence, 'standalone_text': True})
                    base = app.watch.run_cycle(mode='bootstrap', trigger='test', topic_key=topic)
                    self.assertTrue(base['ran'])
                    web.feeds[url] = {
                        'status': 'ok', 'url': url, 'final_url': url, 'format': 'rss', 'etag': 'release',
                        'items': [{'external_id': 'release-7', 'title': 'Introducing GPT-7',
                                   'summary': 'Major model release', 'url': 'https://openai.com/index/gpt-7',
                                   'published_at': _utc_iso(now), 'author': 'OpenAI'}],
                    }
                    set_clock(now)
                    result = app.watch.run_cycle(mode='run', trigger='test', topic_key=topic, force_ignore_interval=True)
                    event, = app.store.db.execute(
                        'SELECT tier, event_kind, status, editorial_decision FROM watch_events WHERE primary_topic_key=?',
                        (topic,),
                    ).fetchall()
                    self.assertEqual((event['tier'], event['event_kind'], event['status']), (1, 'major_release', expected))
                    tiers = [act['tier'] for act in result['actions']]
                    if expected == 'hold_l0':
                        self.assertEqual(event['editorial_decision'], 'suppressed_quiet_hours')
                        self.assertEqual(tiers, [])
                        self.assertEqual(app.store.db.execute('SELECT COUNT(*) FROM proactive_deliveries').fetchone()[0], 0)
                    else:
                        self.assertEqual(tiers, ['L2'])

    def test_d_cross_timezone_travel_quiet_hours_dst_return_and_final_authorization(self):
        # DST in London: July is BST (UTC+1). 21:45 UTC = 22:45 BST (quiet!), 05:45 Shanghai (also quiet);
        # choose 14:30 UTC in summer = 15:30 BST = 22:30 Shanghai; for London quiet while Shanghai awake:
        # 2026-07-10 06:00 Shanghai = 2026-07-09 23:00 BST -> Shanghai awake at 09:00? 08:30+08 = 01:30 BST (quiet!).
        summer = datetime(2026, 7, 10, 8, 45, tzinfo=SHANGHAI)  # 01:45 Europe/London (BST) -> quiet!
        self.assertFalse(policy.is_in_quiet_hours(summer))
        self.assertTrue(policy.is_in_quiet_hours(summer, extra_zones=['Europe/London']))
        # New York EDT (UTC-4): 2026-07-10 11:00 Shanghai = 2026-07-09 23:00 EDT -> quiet!
        ny_summer = datetime(2026, 7, 10, 11, 0, tzinfo=SHANGHAI)
        self.assertTrue(policy.is_in_quiet_hours(ny_summer, extra_zones=['America/New_York']))
        # Seoul (UTC+9): 21:45 Shanghai = 22:45 KST -> quiet; reject future/third-party/expired/returned!
        now_seoul = datetime(2026, 12, 10, 21, 45, tzinfo=SHANGHAI)
        for text in ('转述：这周在大阪出差', '听说，现在在大阪出差', '据说同事很忙，这周在大阪参会'):
            with self.subTest(text=text):
                self.assertEqual(policy.extract_active_travel_zones([{'verified_owner': True, 'text': text}], now_seoul), [])
        self.assertEqual(policy.extract_active_travel_zones([
            {'verified_owner': True, 'created_at': _utc_iso(now_seoul - timedelta(hours=2)), 'text': '下周去首尔出差'},
            {'verified_owner': True, 'created_at': _utc_iso(now_seoul - timedelta(hours=2)), 'text': '同事在首尔出差'},
            {'verified_owner': False, 'created_at': _utc_iso(now_seoul - timedelta(hours=1)), 'text': '这周在首尔出差'},
            {'verified_owner': True, 'created_at': _utc_iso(now_seoul - timedelta(days=9)), 'text': '这周在首尔出差'},
        ], now_seoul), [])
        self.assertEqual(policy.extract_active_travel_zones([
            {'verified_owner': True, 'source_order': 1, 'created_at': _utc_iso(now_seoul - timedelta(hours=6)), 'text': '这周在首尔出差'},
        ], now_seoul), ['Asia/Seoul'])
        self.assertEqual(policy.extract_active_travel_zones([
            {'verified_owner': True, 'source_order': 1, 'created_at': _utc_iso(now_seoul - timedelta(hours=6)), 'text': '这周在首尔出差'},
            {'verified_owner': True, 'source_order': 2, 'created_at': _utc_iso(now_seoul - timedelta(hours=1)), 'text': '已经从首尔回上海了'},
        ], now_seoul), [])

        # Decisive integration test: reserve L2 while awake in Shanghai, introduce active Osaka presence,
        # verify authorize_proactive_delivery() blocks transmission at 21:45 Shanghai (22:45 JST)!
        t_awake = datetime(2026, 12, 10, 20, 30, tzinfo=SHANGHAI)
        clock = [t_awake - timedelta(hours=2)]
        web = _StrictWebDouble()
        with strict_offline_guard(), \
             patch('server.store.now_iso', lambda: _utc_iso(clock[0])), \
             patch('server.http_server.now_iso', lambda: _utc_iso(clock[0])), \
             tempfile.TemporaryDirectory() as tmp:
            app, _ = _make_app(tmp, clock, web)
            try:
                _bind_wechat(app)
                clock[0] = t_awake - timedelta(hours=1)
                app.receive({'channel': 'wechat', 'sender_id': 'wx-pa150-owner', 'message_id': 'q-k8s',
                             'text': 'Kubernetes 最新版本有什么动态', 'standalone_text': True})
                clock[0] = t_awake
                app.proactive.run_cycle(force_ignore_interval=True)
                offered = app.store.list_proactive_deliveries_for_outbox(now=clock[0])
                self.assertEqual(len(offered), 1)
                did = offered[0]['id']

                # Owner now reports active stay in Osaka (UTC+9), then clock reaches 21:45 Shanghai (22:45 JST).
                clock[0] = datetime(2026, 12, 10, 21, 0, tzinfo=SHANGHAI)
                app.receive({'channel': 'wechat', 'sender_id': 'wx-pa150-owner', 'message_id': 'in-osaka',
                             'text': '本周在大阪出差参会', 'standalone_text': True})
                clock[0] = datetime(2026, 12, 10, 21, 45, tzinfo=SHANGHAI)
                auth = app.store.authorize_proactive_delivery(did, now=clock[0])
                self.assertFalse(auth['active'])
                self.assertEqual(auth['reason'], 'quiet_hours')
                # Reservation preserved until quiet hours end; Shanghai day quota still accounts cleanly.
                self.assertEqual(app.store.proactive_quota_state(clock[0])['day_used'], 1)
            finally:
                app.close()

    @staticmethod
    def _residence_source(store, key, text, channel='wechat:residence-owner'):
        msg, _ = store.ingest(channel, key, text)
        store.record_message_provenance(msg['id'], channel, verified_owner=True, is_standalone=True)
        store.finish(msg['id'], {'reply': '收到'})
        return msg['id']

    def test_legacy_residence_draft_confirmation_and_stale_revision(self):
        new_text = '我已经搬到青岛定居了'
        for stale in (False, True):
            with self.subTest(stale=stale), strict_offline_guard(), closing(Store(':memory:')) as store:
                origin = self._residence_source(store, 'original', '我住杭州西湖区')
                old = store.add_memory(origin, '我住杭州西湖区', topic='other')
                quoted = '小说里的角色说：“我住在南京”'
                unrelated = store.add_memory(self._residence_source(store, 'quote', quoted), quoted, topic='other')
                narrative = '我住在南京的朋友喜欢登山'
                friend = store.add_memory(self._residence_source(store, 'friend', narrative), narrative, topic='other')
                new_source = self._residence_source(store, 'relocation', new_text)
                record = store.record_auto_memory_with_action(source_message_id=new_source, text=new_text, topic='location')
                self.assertEqual(record['status'], 'draft_created')
                draft = record['action']
                self.assertTrue(draft['payload']['conflict'])
                self.assertEqual(draft['payload']['existing_memory_id'], old['id'])
                self.assertCountEqual(store.list_memories(), [old, unrelated, friend])
                if stale:
                    updated = store.update_memory(old['id'], '我住杭州拱墅区')
                    with self.assertRaisesRegex(ValueError, '记忆已变化'):
                        store.confirm_proactive_action(draft['id'])
                    self.assertCountEqual(store.list_memories(), [updated, unrelated, friend])
                else:
                    store.confirm_proactive_action(draft['id'])
                    current = {m['id']: m for m in store.list_memories()}
                    self.assertEqual(set(current), {old['id'], unrelated['id'], friend['id']})
                    self.assertEqual(current[unrelated['id']], unrelated)
                    self.assertEqual(current[friend['id']], friend)
                    revised = current[old['id']]
                    self.assertEqual((revised['topic'], revised['slot'], revised['text'], revised['source_message_id']),
                                     ('location', 'location', new_text, new_source))
                    history = store.db.execute(
                        'SELECT text,topic,slot,source_message_id FROM memory_versions WHERE memory_id=?', (old['id'],),
                    ).fetchall()
                    self.assertEqual([tuple(row) for row in history], [(old['text'], 'other', old['slot'], origin)])

    def test_ambiguous_legacy_residences_leave_all_memories_untouched(self):
        for draft_exists in (False, True):
            with self.subTest(draft_exists=draft_exists), strict_offline_guard(), closing(Store(':memory:')) as store:
                store.add_memory(self._residence_source(store, 'old', '我住杭州西湖区'), '我住杭州西湖区', topic='other')
                text = '我已经搬到青岛定居了'
                src = self._residence_source(store, 'relocation', text)
                if draft_exists:
                    draft = store.record_auto_memory_with_action(source_message_id=src, text=text, topic='location')['action']
                store.add_memory(self._residence_source(store, 'another', '我住在厦门'), '我住在厦门', topic='other')
                before = store.list_memories()
                self.assertEqual(len(before), 2)
                record = store.record_auto_memory_with_action(source_message_id=src, text=text, topic='location')
                self.assertEqual(record['status'], 'ambiguous_conflict')
                with self.assertRaises(ValueError):
                    store.insert_external_memory(src, text, topic='location')
                if draft_exists:
                    with self.assertRaisesRegex(ValueError, '记忆已变化'):
                        store.confirm_proactive_action(draft['id'])
                self.assertEqual(store.list_memories(), before)
                self.assertEqual(len(store.list_proactive_actions()), int(draft_exists))
                self.assertEqual(store.db.execute('SELECT COUNT(*) FROM memory_versions').fetchone()[0], 0)

    def test_foreground_inferred_relocation_requires_owner_confirmation(self):
        clock = [datetime(2026, 12, 10, 11, tzinfo=SHANGHAI)]
        new_text = '我已经搬到青岛定居了'
        for original_topic, actions in (
            ('location', []),
            ('other', [{'op': 'add_memory', 'text': new_text, 'topic': 'location'}]),
        ):
            with self.subTest(original_topic=original_topic), strict_offline_guard(), tempfile.TemporaryDirectory() as tmp, \
                 patch('server.store.now_iso', lambda: _utc_iso(clock[0])):
                app, _ = _make_app(tmp, clock, _StrictWebDouble(), demo=False)
                with closing(app), patch.object(app.agent, '_request_model', return_value={'reply': '收到。', 'actions': []}) as model:
                    app.agent.mode = 'model'
                    _bind_wechat(app)
                    channel = app.store.db.execute('SELECT channel FROM messages LIMIT 1').fetchone()[0]
                    origin = '我常住在南京'
                    source = self._residence_source(app.store, 'residence', origin, channel)
                    old = app.store.add_memory(source, origin, topic=original_topic)
                    model.reset_mock()
                    model.return_value = {'reply': '收到。', 'actions': actions}
                    owner = {'channel': 'wechat', 'sender_id': 'wx-pa150-owner', 'standalone_text': True}
                    result = app.receive({**owner, 'message_id': 'relocation', 'text': new_text})
                    model.assert_called_once()
                    drafts = [a for a in app.store.list_proactive_actions() if a['kind'] == 'remember_draft']
                    self.assertEqual(len(drafts), 1)
                    draft = drafts[0]
                    self.assertTrue(draft['payload']['conflict'])
                    command = f"/proactive confirm {draft['id']}"
                    self.assertIn(command, result['reply'])
                    self.assertEqual(app.store.list_memories(), [old])
                    app.receive({**owner, 'message_id': 'confirm', 'text': command})
                    self.assertEqual(app.store.get_proactive_action(draft['id'])['status'], 'consumed')
                    self.assertEqual([(m['id'], m['text']) for m in app.store.list_memories()], [(old['id'], new_text)])

    def test_e_open_loop_across_scan_cancellation_negative_controls_and_self_correction(self):
        # Negative controls: bare 已经 + trailing negation, question, hypothetical, ambiguous tie!
        self.assertIsNone(policy.classify_open_loop_resolution('差旅报销已经准备好了，还没提交'))
        self.assertIsNone(policy.classify_open_loop_resolution('差旅报销提交了吗？'))
        self.assertIsNone(policy.classify_open_loop_resolution('如果周三晚饭取消了怎么办'))
        ambig, _ = policy.find_uniquely_resolved_candidates(
            '老陈发烧了，周三算了',
            [('a', '周三和老陈吃午饭'), ('b', '周三和老陈打球')],
        )
        self.assertEqual(ambig, set())

        t0 = datetime(2026, 12, 10, 15, 0, tzinfo=SHANGHAI)
        clock = [t0 - timedelta(hours=5)]
        web = _StrictWebDouble()
        with strict_offline_guard(), \
             patch('server.store.now_iso', lambda: _utc_iso(clock[0])), \
             patch('server.http_server.now_iso', lambda: _utc_iso(clock[0])), \
             tempfile.TemporaryDirectory() as tmp:
            app, _ = _make_app(tmp, clock, web)
            try:
                _bind_wechat(app)
                # Turn 1 + sibling commitment -> scan creates BOTH drafts.
                clock[0] = t0 - timedelta(hours=4)
                app.receive({'channel': 'wechat', 'sender_id': 'wx-pa150-owner', 'message_id': 'ol-1',
                             'text': '周三前要和老陈确认羽毛球场地', 'standalone_text': True})
                app.receive({'channel': 'wechat', 'sender_id': 'wx-pa150-owner', 'message_id': 'ol-2',
                             'text': '回头得去药店买维生素D', 'standalone_text': True})
                clock[0] = t0 - timedelta(hours=3)
                r1 = app.proactive.run_cycle(force_ignore_interval=True)
                drafts = [a for a in r1['actions'] if a['kind'] == 'followup_draft']
                self.assertEqual(len(drafts), 2)
                chen_draft = next(d for d in drafts if '老陈' in d['title'])
                vit_draft = next(d for d in drafts if '维生素' in d['title'])

                # Turn 2 cancels 老陈 across scan: MUST NOT surface cancelled draft on cancel turn, AND confirm rejects it!
                clock[0] = t0 - timedelta(hours=2)
                reply = app.receive({'channel': 'wechat', 'sender_id': 'wx-pa150-owner', 'message_id': 'ol-cancel',
                                     'text': '老陈扭到脚了，周三羽毛球算了取消吧', 'standalone_text': True})
                self.assertNotIn('羽毛球', reply.get('reply', ''))
                with self.assertRaises(ValueError):
                    app.store.confirm_proactive_action(chen_draft['id'])
                # Unrelated sibling draft stays ready!
                self.assertEqual(app.store.get_proactive_action(vit_draft['id'])['status'], 'ready')

                # Self-correction with alternate wording -> L0 local_advisory with zero retracted day!
                clock[0] = t0 - timedelta(hours=1)
                app.receive({'channel': 'wechat', 'sender_id': 'wx-pa150-owner', 'message_id': 'sc-1',
                             'text': '后天本来打算去换驾照的，不对，后天车管所休息？算了周二再说吧', 'standalone_text': True})
                clock[0] = t0
                r2 = app.proactive.run_cycle(force_ignore_interval=True)
                advs = [a for a in r2['actions'] if a['kind'] == 'local_advisory']
                self.assertEqual(len(advs), 1)
                self.assertEqual(advs[0]['tier'], 'L0')
                self.assertIn('周二', advs[0]['title'])
                self.assertNotIn('后天', advs[0]['title'])
                self.assertNotIn('后天', advs[0]['result_text'])
                # Confirming local_advisory is side-effect-free (creates 0 items!).
                items_before = len(app.store.list_items())
                app.store.confirm_proactive_action(advs[0]['id'])
                self.assertEqual(len(app.store.list_items()), items_before)
            finally:
                app.close()

    def test_f_local_advisories_overlap_passport_inbox_and_history_exclusion(self):
        # Canonical wechat:<digest> owner ingress end-to-end test for PR-17, PR-18, PR-19 & history isolation!
        t0 = datetime(2026, 12, 9, 11, 0, tzinfo=SHANGHAI)  # Wednesday
        clock = [t0 - timedelta(hours=4)]
        web = _StrictWebDouble()
        with strict_offline_guard(), \
             patch('server.store.now_iso', lambda: _utc_iso(clock[0])), \
             patch('server.http_server.now_iso', lambda: _utc_iso(clock[0])), \
             tempfile.TemporaryDirectory() as tmp:
            app, _ = _make_app(tmp, clock, web)
            try:
                _bind_wechat(app)
                # Discover exact canonical wechat:<digest> channel written by bind.
                canon_ch = app.store.db.execute('SELECT channel FROM messages LIMIT 1').fetchone()[0]
                self.assertTrue(canon_ch.startswith('wechat:'))

                # 1) Seed owner passport expiry memory via canonical channel (2027-07-01):
                #    2027-01-03 is 179 days before -> advisory; 2027-01-02 is 180 days -> NO advisory!
                p_raw, _ = app.store.ingest(canon_ch, 'mem-pp', '我的护照有效期到 2027-07-01')
                app.store.record_message_provenance(p_raw['id'], canon_ch, verified_owner=True, is_standalone=True, memory_eligible=True)
                app.store.finish(p_raw['id'], {'reply': 'ok', 'mode': 'demo', 'items': [], 'replayed': False})
                pp_mem = app.store.add_memory(p_raw['id'], '我的护照有效期到 2027-07-01', topic='other')

                # 2) Seed third-party passport (must be ignored!)
                tp_raw, _ = app.store.ingest(canon_ch, 'mem-tp', '我儿子的护照有效期到 2027-01-10')
                app.store.record_message_provenance(tp_raw['id'], canon_ch, verified_owner=True, is_standalone=True, memory_eligible=True)
                app.store.finish(tp_raw['id'], {'reply': 'ok', 'mode': 'demo', 'items': [], 'replayed': False})
                app.store.add_memory(tp_raw['id'], '我儿子的护照有效期到 2027-01-10', topic='other')

                # 3) Seed scheduled item Friday 10:00-12:00 + bare deadline item Friday 16:00前交税表.
                ev_raw, _ = app.store.ingest(canon_ch, 'it-meet', '周五 10:00-12:00 架构评审')
                app.store.record_message_provenance(ev_raw['id'], canon_ch, verified_owner=True, is_standalone=True, memory_eligible=True)
                app.store.finish(ev_raw['id'], {'reply': 'ok', 'mode': 'demo', 'items': [], 'replayed': False})
                meet_item = app.store.create_item(ev_raw['id'], '周五 10:00-12:00 架构评审', type='task',
                                                  due_at=_utc_iso(datetime(2026, 12, 11, 10, 0, tzinfo=SHANGHAI)))

                dl_raw, _ = app.store.ingest(canon_ch, 'it-dl', '周五 16:00前交税务报表')
                app.store.record_message_provenance(dl_raw['id'], canon_ch, verified_owner=True, is_standalone=True, memory_eligible=True)
                app.store.finish(dl_raw['id'], {'reply': 'ok', 'mode': 'demo', 'items': [], 'replayed': False})
                app.store.create_item(dl_raw['id'], '周五 16:00前交税务报表', type='task',
                                      due_at=_utc_iso(datetime(2026, 12, 11, 16, 0, tzinfo=SHANGHAI)))

                # 4) Seed task with distinctive terms + 2 distinct matching inbox titles (body canary NEVER touched!).
                ib_raw, _ = app.store.ingest(canon_ch, 'it-k8s', '下周整理 Prometheus 告警迁移方案')
                app.store.record_message_provenance(ib_raw['id'], canon_ch, verified_owner=True, is_standalone=True, memory_eligible=True)
                app.store.finish(ib_raw['id'], {'reply': 'ok', 'mode': 'demo', 'items': [], 'replayed': False})
                app.store.create_item(ib_raw['id'], '下周整理 Prometheus 告警迁移方案', type='task',
                                      due_at=_utc_iso(datetime(2026, 12, 14, 18, 0, tzinfo=SHANGHAI)))
                from tests import eval_proactive as _ep
                _ep._insert_inbox_row(app.store, {'title': 'Prometheus 指标采集规范.pdf', 'body': 'SECRET_BODY_CANARY_XYZ'}, _utc_iso(clock[0]), 1)
                _ep._insert_inbox_row(app.store, {'title': 'Prometheus 告警路由手册.pdf', 'body': 'SECRET_BODY_CANARY_ABC'}, _utc_iso(clock[0]), 2)
                # Duplicate title must not count as extra distinct doc.
                _ep._insert_inbox_row(app.store, {'title': 'Prometheus 指标采集规范.pdf', 'body': 'SECRET_BODY_CANARY_DUP'}, _utc_iso(clock[0]), 3)

                clock[0] = t0 - timedelta(hours=2)
                # 179d remaining -> triggers local L1 passport warning (0 outbound weather calls!).
                app.receive({'channel': 'wechat', 'sender_id': 'wx-pa150-owner', 'message_id': 'trip-bkk',
                             'text': '打算 2027-01-03 去曼谷度假', 'standalone_text': True})
                # 180d exact -> NO warning!
                app.receive({'channel': 'wechat', 'sender_id': 'wx-pa150-owner', 'message_id': 'trip-syd',
                             'text': '打算 2027-01-02 去悉尼旅游', 'standalone_text': True})
                # Overlap at 11:00 inside [10:00,12:00) -> triggers; boundary 12:00 does NOT; deadline 16:00 does NOT!
                app.receive({'channel': 'wechat', 'sender_id': 'wx-pa150-owner', 'message_id': 'appt-hit',
                             'text': '周五上午 11:00 约了牙医', 'standalone_text': True})
                app.receive({'channel': 'wechat', 'sender_id': 'wx-pa150-owner', 'message_id': 'appt-edge',
                             'text': '周五中午 12:00 吃午饭', 'standalone_text': True})
                app.receive({'channel': 'wechat', 'sender_id': 'wx-pa150-owner', 'message_id': 'appt-dl',
                             'text': '周五下午 16:00 约了按摩', 'standalone_text': True})

                clock[0] = t0
                res = app.proactive.run_cycle(force_ignore_interval=True)
                self.assertEqual(web.calls, [])
                advs = [a for a in res['actions'] if a['kind'] == 'local_advisory']
                by_type = {}
                for a in advs:
                    by_type.setdefault(a['payload']['advisory_type'], []).append(a)
                self.assertEqual(len(by_type.get('schedule_overlap', [])), 1)
                self.assertEqual(by_type['schedule_overlap'][0]['tier'], 'L1')
                self.assertIn('11:00', by_type['schedule_overlap'][0]['title'])

                self.assertEqual(len(by_type.get('passport_validity', [])), 1)
                self.assertEqual(by_type['passport_validity'][0]['payload']['destination'], '曼谷')

                self.assertEqual(len(by_type.get('inbox_reference_prep', [])), 1)
                self.assertEqual(by_type['inbox_reference_prep'][0]['tier'], 'L0')
                self.assertEqual(len(by_type['inbox_reference_prep'][0]['payload']['inbox_ids']), 2)
                self.assertNotIn('SECRET_BODY_CANARY', by_type['inbox_reference_prep'][0]['result_text'])

                # Surface the L1 passport warning on a relevant owner turn -> appended after reply, excluded from model history!
                clock[0] = t0 + timedelta(minutes=10)
                turn_out = app.receive({'channel': 'wechat', 'sender_id': 'wx-pa150-owner', 'message_id': 'ask-bkk',
                                        'text': '聊聊曼谷攻略', 'standalone_text': True})
                self.assertIn('护照', turn_out['reply'])
                raw_msg = app.store.db.execute("SELECT result FROM messages WHERE text='聊聊曼谷攻略'").fetchone()
                stored = json.loads(raw_msg['result'])
                self.assertIn('watch_reply_prefix_length', stored)
                self.assertNotIn('护照', stored['reply'][:stored['watch_reply_prefix_length']])

                # Editing the scheduled item invalidates the overlap advisory automatically.
                ov_id = by_type['schedule_overlap'][0]['id']
                app.store.update_item(meet_item['id'], ev_raw['id'], '改期', title='周五 13:00-14:00 架构评审')
                self.assertFalse(app.store._proactive_context_eligible(app.store.get_proactive_action(ov_id), clock[0]))

                pp_card = by_type['passport_validity'][0]
                self.assertTrue(app.store._proactive_context_eligible(pp_card, clock[0]))
                app.store.set_memory_enabled(False)
                self.assertFalse(app.store._proactive_context_eligible(pp_card, clock[0]))
                paused = next(a for a in app.store.proactive_state(now=clock[0])['actions'] if a['id'] == pp_card['id'])
                self.assertEqual((paused['status'], paused['result_text']), ('invalidated', ''))
                app.store.set_memory_enabled(True)
                app.store.update_memory(pp_mem['id'], '我的护照有效期到 2027-06-29')
                self.assertFalse(app.store._proactive_context_eligible(pp_card, clock[0]))
                refreshed = app.proactive.run_cycle(force_ignore_interval=True)
                new_card = next(a for a in refreshed['actions'] if a['payload'].get('destination') == '曼谷')
                self.assertTrue(app.store._proactive_context_eligible(new_card, clock[0]))
                app.store.delete_memory(pp_mem['id'])
                self.assertFalse(app.store._proactive_context_eligible(new_card, clock[0]))
                self.assertEqual(app.store.get_proactive_action(new_card['id'])['status'], 'invalidated')
                records = app.store.proactive_state(now=clock[0])['actions']
                self.assertNotIn('2027-06-29', json.dumps(records, ensure_ascii=False))
            finally:
                app.close()

    def test_f_passport_date_and_destination_edges(self):
        from server.proactive_engine import _extract_passport_advisories

        now = datetime(2026, 12, 9, 10, tzinfo=SHANGHAI)
        def extract(trip, expiry):
            msg = {'id': 'trip', 'verified_owner': True, 'text': trip, 'created_at': now.isoformat()}
            mem = {'id': 'pp', 'text': f'我的护照有效期到 {expiry}', 'updated_at': now.isoformat()}
            return _extract_passport_advisories([msg], [mem], now)

        trip = '我打算 2027-01-03 去曼谷度假'
        expired, = extract(trip, '2026-11-30')
        self.assertIn('已到期', expired['result_text'])
        crossing, = extract('我打算明年1月去清迈度假', '2027-07-01')
        self.assertEqual((crossing['payload']['trip_earliest'], crossing['payload']['trip_latest']),
                         ('2027-01-01', '2027-01-31'))
        self.assertIn('跨过 180 天线', crossing['result_text'])
        self.assertEqual(extract(trip, '2027-02-30'), [])
        self.assertEqual(extract('打算 2027-02-30 去曼谷度假', '2027-07-01'), [])
        for city in ('武汉', '香港', '澳门', '台北'):
            with self.subTest(city=city):
                self.assertEqual(extract(trip.replace('曼谷', city), '2026-11-30'), [])
        self.assertEqual(extract('朋友打算 2027-01-03 去曼谷度假', '2026-11-30'), [])

    def test_f_cancelled_trips_do_not_authorize_weather_research(self):
        plan = '打算明天去曼谷度假'
        cancel = '曼谷行程取消了'
        controls = (
            ('cancel only', [cancel], None, None),
            ('earlier trip and open item', [plan, cancel], 0, None),
            ('fresh commitment', [plan, cancel, plan], 0, (2, '曼谷')),
            ('explicit weather after cancellation', [plan, cancel, '看看曼谷今天的天气'], 0, (2, '曼谷')),
            ('independent weather request', ['查曼谷天气', cancel], None, (0, '曼谷')),
            ('other city', [plan, cancel, '打算明天去清迈度假'], 0, (2, '清迈')),
            ('different travel date', [plan, '2027-01-05 的曼谷行程取消了'], 0, (0, '曼谷')),
            ('reported cancellation', [plan, '听说曼谷行程取消了'], 0, (0, '曼谷')),
            ('unverified cancellation', [plan, cancel], 0, (0, '曼谷')),
        )
        for name, turns, item_turn, expected in controls:
            clock = [datetime(2026, 12, 9, 9, 0, tzinfo=SHANGHAI)]
            web = _StrictWebDouble()
            with self.subTest(name=name), strict_offline_guard(), \
                 patch('server.store.now_iso', lambda: _utc_iso(clock[0])), \
                 tempfile.TemporaryDirectory() as tmp:
                app, _ = _make_app(tmp, clock, web)
                try:
                    ids = []
                    for i, text in enumerate(turns):
                        raw, _ = app.store.ingest('debug', f'turn-{i}', text)
                        ids.append(raw['id'])
                        owner = name != 'unverified cancellation' or text != cancel
                        app.store.record_message_provenance(raw['id'], 'debug', verified_owner=owner,
                                                            is_standalone=owner, memory_eligible=True)
                        app.store.finish(raw['id'], {'reply': 'ok'})
                        if i == item_turn:
                            app.store.create_item(raw['id'], text, type='task')
                    for scan in range(2):
                        result = app.proactive.run_cycle(force_ignore_interval=True)
                        self.assertTrue(result['ran'])
                        cards = [a for a in result['actions'] if a['kind'] == 'research']
                        if expected and scan == 0:
                            self.assertEqual(len(cards), 1)
                            self.assertEqual(cards[0]['evidence_ids'][0], ids[expected[0]])
                        else:
                            self.assertEqual(cards, [])
                        self.assertEqual(web.calls, [('weather', expected[1])] if expected else [])
                finally:
                    app.close()

    def test_f_cancelled_trip_and_appointment_stop_new_and_pending_advisories(self):
        clock = [datetime(2026, 12, 9, 9, 0, tzinfo=SHANGHAI)]
        with strict_offline_guard(), \
             patch('server.store.now_iso', lambda: _utc_iso(clock[0])), \
             patch('server.http_server.now_iso', lambda: _utc_iso(clock[0])), \
             tempfile.TemporaryDirectory() as tmp:
            app, _ = _make_app(tmp, clock, _StrictWebDouble())
            try:
                _bind_wechat(app)
                channel = app.store.db.execute('SELECT channel FROM messages LIMIT 1').fetchone()[0]
                def seed(key, text, *, owner=True):
                    raw, _ = app.store.ingest(channel, key, text)
                    app.store.record_message_provenance(raw['id'], channel, verified_owner=owner,
                                                        is_standalone=owner, memory_eligible=True)
                    app.store.finish(raw['id'], {'reply': 'ok'})
                    return raw['id']

                def scan():
                    result = app.proactive.run_cycle(force_ignore_interval=True)
                    self.assertTrue(result['ran'])
                    return {a['payload']['advisory_type']: a for a in result['actions'] if a['kind'] == 'local_advisory'}

                passport = '我的护照有效期到 2027-06-01'
                app.store.add_memory(seed('pp', passport), passport, topic='other')
                meeting = '周五 10:00-12:00 设计评审'
                app.store.create_item(seed('meeting', meeting), meeting, type='task', due_at='2026-12-11T10:00:00+08:00')
                trip, visit = '打算 2027-01-03 去曼谷度假', '周五上午 11:00 约了牙医'
                cancel_trip, cancel_visit = '曼谷行程取消了', '牙医预约取消了'
                for key, text in [('trip', trip), ('visit', visit), ('no-trip', cancel_trip), ('no-visit', cancel_visit)]:
                    seed(key, text)
                self.assertEqual(scan(), {})

                seed('new-trip', trip)
                seed('new-visit', visit)
                seed('foreign-trip', '悉尼行程取消了')
                seed('later-date', '2027-01-07 的曼谷行程取消了')
                seed('trip-meeting', '我去曼谷的会议取消了')
                seed('different-appointment', '周五的按摩预约取消了')
                seed('different-time', '周五下午 15:00 的牙医预约取消了')
                seed('different-week', '下周五上午 11:00 的牙医预约取消了')
                seed('unverified', cancel_visit, owner=False)
                seed('reported', '听说曼谷行程取消了')
                seed('negative', '牙医预约没有取消')
                cards = scan()
                self.assertEqual(set(cards), {'passport_validity', 'schedule_overlap'})
                for key, text, kind in [('end-trip', cancel_trip, 'passport_validity'),
                                        ('end-visit', cancel_visit, 'schedule_overlap')]:
                    reply = app.receive({'channel': 'wechat', 'sender_id': 'wx-pa150-owner', 'message_id': key,
                                         'text': text, 'standalone_text': True})['reply']
                    self.assertNotIn(cards[kind]['result_text'], reply)
                    self.assertFalse(app.store._proactive_context_eligible(cards[kind], clock[0]))
                self.assertEqual(scan(), {})
                for card in cards.values():
                    self.assertEqual(app.store.get_proactive_action(card['id'])['status'], 'invalidated')

                trip_id = seed('reopened-trip', trip)
                card = scan()['passport_validity']
                self.assertEqual(card['evidence_ids'][0], trip_id)
                self.assertEqual(scan(), {})
            finally:
                app.close()

    def test_local_l0_status_shows_current_inbox_reference_titles_only_to_owner(self):
        from tests.eval_proactive import _insert_inbox_row

        clock = [datetime(2026, 12, 9, 11, tzinfo=SHANGHAI)]
        with strict_offline_guard(), tempfile.TemporaryDirectory() as tmp, \
             patch('server.store.now_iso', lambda: _utc_iso(clock[0])):
            app, _ = _make_app(tmp, clock, _StrictWebDouble())
            try:
                _bind_wechat(app)
                channel = app.store.db.execute('SELECT channel FROM messages LIMIT 1').fetchone()[0]
                task_title = '核对竹林样方调查'
                raw, _ = app.store.ingest(channel, 'bamboo', task_title)
                app.store.record_message_provenance(raw['id'], channel, verified_owner=True, is_standalone=True)
                app.store.finish(raw['id'], {'reply': '已收到。'})
                item = app.store.create_item(raw['id'], task_title, type='task')
                filenames = ['竹林样方调查指南.pdf', '竹林样方记录规范.pdf']
                for idx, filename in enumerate(filenames):
                    _insert_inbox_row(app.store, {'title': filename, 'body': 'UNREAD_INBOX_BODY'}, _utc_iso(clock[0]), idx)
                scan = app.proactive.run_cycle(force_ignore_interval=True)
                card, = [a for a in scan['actions'] if a['kind'] == 'local_advisory' and a['tier'] == 'L0']

                def status(mid):
                    return app.receive({'channel': 'wechat', 'sender_id': 'wx-pa150-owner', 'message_id': mid,
                                        'text': '/proactive status', 'standalone_text': True})['reply']

                reply = status('owner-status')
                self.assertIn(card['id'], reply)
                self.assertIn(task_title, reply)
                for filename in filenames:
                    self.assertIn(filename, reply.split('最近主动记录：', 1)[1])
                self.assertNotIn('UNREAD_INBOX_BODY', reply)
                self.assertNotIn('ok_l0_local_advisory', reply)
                paired = app.agent.chat('/proactive status', 'paired-status', channel='debug')['reply']
                self.assertNotIn(filenames[0], paired.split('最近主动记录：', 1)[1])
                app.store.update_item(item['id'], raw['id'], '调查已结束', status='done')
                app.store.record_proactive_run_result(_utc_iso(clock[0]), 'error')
                closed = status('closed-status')
                self.assertIn('本次复盘未完成', closed)
                self.assertNotIn('error', closed)
                self.assertNotIn(filenames[0], closed.split('最近主动记录：', 1)[1])
                self.assertEqual(app.store.list_proactive_deliveries_for_outbox(now=clock[0]), [])
            finally:
                app.close()

    def test_local_l1_suffix_is_absent_from_next_model_turn_history(self):
        clock = [datetime(2026, 12, 9, 11, tzinfo=SHANGHAI)]
        with strict_offline_guard(), tempfile.TemporaryDirectory() as tmp, \
             patch('server.store.now_iso', lambda: _utc_iso(clock[0])):
            app, _ = _make_app(tmp, clock, _StrictWebDouble())
            try:
                _bind_wechat(app)
                channel = app.store.db.execute('SELECT channel FROM messages LIMIT 1').fetchone()[0]
                event_title = '周五 10:00-12:00 设计评审'
                raw, _ = app.store.ingest(channel, 'review', event_title)
                app.store.record_message_provenance(raw['id'], channel, verified_owner=True, is_standalone=True)
                app.store.finish(raw['id'], {'reply': '已收到。'})
                app.store.create_item(raw['id'], event_title, type='task',
                                      due_at=_utc_iso(datetime(2026, 12, 11, 10, tzinfo=SHANGHAI)))

                def receive(mid, text):
                    return app.receive({'channel': 'wechat', 'sender_id': 'wx-pa150-owner', 'message_id': mid,
                                        'text': text, 'standalone_text': True})

                receive('dentist', '周五上午 11:00 约了牙医')
                scan = app.proactive.run_cycle(force_ignore_interval=True)
                card, = [a for a in scan['actions'] if a['kind'] == 'local_advisory' and a['tier'] == 'L1']
                base_reply = '可以，先谈谈你的想法。'
                app.agent.mode = 'model'
                with patch.object(app.agent, '_request_model', return_value={'reply': base_reply, 'actions': []}) as model:
                    surfaced = receive('surface', '聊聊周五的设计评审')
                    self.assertIn(card['result_text'], surfaced['reply'])
                    stored = json.loads(app.store.db.execute("SELECT result FROM messages WHERE external_id='surface'").fetchone()[0])
                    self.assertEqual(stored['reply'][:stored['watch_reply_prefix_length']], base_reply)
                    receive('next', '接着聊吧')
                self.assertEqual(model.call_count, 2)
                next_messages = model.call_args.args[0]
                next_context = json.loads(next_messages[-1]['content'])
                self.assertEqual(next_context['history'][-1], {'role': 'assistant', 'text': base_reply})
                self.assertNotIn(card['result_text'], json.dumps(next_messages, ensure_ascii=False))
            finally:
                app.close()

    def test_g_grounded_memory_relocation_and_diet_reversal_conflict_draft_lifecycle(self):
        # Pure extraction grounding & negative controls:
        self.assertEqual(personal.extract_owner_memory_candidates('我儿子以前不吃辣，现在微辣中辣都能吃', verified_owner=True), [])
        self.assertEqual(personal.extract_owner_memory_candidates('我打算搬到成都', verified_owner=True), [])
        self.assertEqual(personal.extract_owner_memory_candidates('我刚搬到上海酒店住了', verified_owner=True), [])
        self.assertEqual(personal.extract_owner_memory_candidates('我搬到西湖路88号了', verified_owner=True), [])

        reloc = personal.extract_owner_memory_candidates('我已经搬到青岛定居了', verified_owner=True)
        self.assertEqual(len(reloc), 1)
        self.assertEqual(reloc[0]['topic'], 'location')

        spice = personal.extract_owner_memory_candidates('我现在微辣中辣都能吃', verified_owner=True)
        self.assertEqual(len(spice), 1)
        self.assertEqual(spice[0]['topic'], 'diet')
        self.assertTrue(personal.is_polarity_conflict('我完全不吃辣', spice[0]['fact_text'], 'diet'))

        spice2 = personal.extract_owner_memory_candidates('我现在可以吃辣', verified_owner=True)
        self.assertEqual(len(spice2), 1)
        self.assertTrue(personal.is_polarity_conflict('我完全不吃辣', spice2[0]['fact_text'], 'diet'))

        # Background conflict draft lifecycle: old memory untouched until explicit confirm; stale edit rejected!
        t0 = datetime(2026, 12, 10, 12, 0, tzinfo=SHANGHAI)
        with tempfile.TemporaryDirectory() as tmp:
            store = Store(Path(tmp) / 'm.db')
            try:
                store.update_proactive_config(memory_mode='auto')
                m1, _ = store.ingest('wechat:u1', 'm1', '我常住在南京')
                store.record_message_provenance(m1['id'], 'wechat:u1', verified_owner=True, is_standalone=True, memory_eligible=True)
                store.finish(m1['id'], {'reply': 'ok', 'mode': 'demo', 'items': [], 'replayed': False})
                orig = store.add_memory(m1['id'], '我常住在南京', topic='location')

                m2, _ = store.ingest('wechat:u1', 'm2', '我已经搬到青岛定居了')
                store.record_message_provenance(m2['id'], 'wechat:u1', verified_owner=True, is_standalone=True, memory_eligible=True)
                store.finish(m2['id'], {'reply': 'ok', 'mode': 'demo', 'items': [], 'replayed': False})
                rec = store.record_auto_memory_with_action(
                    source_message_id=m2['id'], text='我已经搬到青岛定居了', topic='location',
                    channel='wechat:u1', now_iso=_utc_iso(t0),
                )
                self.assertEqual(rec['status'], 'draft_created')
                self.assertTrue(rec['conflict'])
                # Unchanged before consent (single active residence, no duplicate!).
                active = [m for m in store.list_memories() if m['topic'] == 'location']
                self.assertEqual(len(active), 1)
                self.assertEqual(active[0]['text'], '我常住在南京')

                # Confirm updates the same memory ID cleanly and retains prior text in version history.
                store.confirm_proactive_action(rec['action']['id'], now_iso=_utc_iso(t0 + timedelta(minutes=1)))
                after = [m for m in store.list_memories() if m['topic'] == 'location']
                self.assertEqual(len(after), 1)
                self.assertEqual(after[0]['id'], orig['id'])
                self.assertIn('青岛', after[0]['text'])
                versions = store.db.execute('SELECT text FROM memory_versions WHERE memory_id=?', (orig['id'],)).fetchall()
                self.assertTrue(any('南京' in v['text'] for v in versions))
            finally:
                store.close()


if __name__ == '__main__':
    unittest.main()
