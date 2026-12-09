"""Domain repository: ProactiveRepository."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
import hashlib
import json
import re
import sqlite3

from . import memory as personal
from . import proactive_commands
from . import proactive_policy
from . import rsi_policy
from . import store_delivery_fsm as delivery_fsm
from . import watch_commands
from . import watch_presets
from . import watch_radar
from . import web_access
from .store_base import (
    KINDS,
    LOCAL_ZONE,
    ROUTINE_KINDS,
    ROUTINE_SCHEDULES,
    STATUSES,
    TURN_MODALITIES,
    UNSET,
    _FOLLOWUP_ANCHOR,
    _MESSAGE_CONTROL_KIND,
    _STUCK_TASK,
    _STUCK_TASK_AGE,
    _blocking_followup_sql,
    clean_optional_string,
    compute_next_routine_run,
    current_now_iso,
    current_now_iso as now_iso,
    iso,
    string,
    strings,
    uid,
)


class ProactiveRepository:
    _FOLLOWUP_GROUP = """a.kind='followup_draft' AND a.source_item_id=:source_item_id
        AND (:source_item_id != '' OR a.topic_key=:topic_key)"""

    def _reconcile_delivery_engagement(self):
        """Copy recorded owner engagement to legacy receipts settled after confirmation."""
        self.db.execute(
            """UPDATE proactive_deliveries SET engaged_at=(
                   SELECT a.engaged_at FROM proactive_actions a WHERE a.id=proactive_deliveries.action_id)
               WHERE status='sent' AND engaged_at IS NULL AND EXISTS
                   (SELECT 1 FROM proactive_actions a WHERE a.id=proactive_deliveries.action_id
                    AND a.engaged_at IS NOT NULL)"""
        )

    def record_genuine_owner_activity(self, when_iso=None):
        stamp = when_iso or now_iso()
        with self.transaction():
            self.db.execute("INSERT OR REPLACE INTO meta VALUES ('proactive_last_owner_activity_at', ?)", (stamp,))

    def proactive_last_owner_activity(self):
        with self.read_connection() as conn:
            row = conn.execute("SELECT value FROM meta WHERE key='proactive_last_owner_activity_at'").fetchone()
            return row[0] if row and row[0] else None

    def proactive_config(self):
        with self.read_connection() as conn:
            rows = dict(conn.execute(
                "SELECT key, value FROM meta WHERE key LIKE 'proactive_%'"
            ).fetchall())
        level = rows.get('proactive_level', 'balanced')
        if level not in proactive_commands.PROACTIVE_LEVELS:
            level = 'balanced'
        if 'proactive_memory_mode' not in rows:
            mem_mode = 'auto'
        else:
            mem_mode = rows.get('proactive_memory_mode')
            if mem_mode not in proactive_commands.PROACTIVE_MEMORY_MODES:
                mem_mode = 'confirm'
        raw_max = rows.get('proactive_max_l2_per_day')
        if raw_max is None:
            max_l2 = proactive_commands.DEFAULT_MAX_L2_PER_DAY
        else:
            try:
                max_l2 = proactive_commands.validate_max_l2_per_day(raw_max)
            except ValueError:
                max_l2 = 0
        qh = rows.get('proactive_quiet_hours', proactive_commands.DEFAULT_QUIET_HOURS)
        try:
            qh = proactive_commands.validate_quiet_hours(qh)
        except ValueError:
            qh = proactive_commands.DEFAULT_QUIET_HOURS
        try:
            interval = max(15, min(720, int(rows.get('proactive_interval_minutes', str(proactive_commands.DEFAULT_INTERVAL_MINUTES)))))
        except (TypeError, ValueError):
            interval = proactive_commands.DEFAULT_INTERVAL_MINUTES
        return {
            'level': level,
            'memory_mode': mem_mode,
            'max_l2_per_day': max_l2,
            'max_l2_per_week': proactive_commands.MAX_L2_PER_WEEK,
            'quiet_hours': qh,
            'interval_minutes': interval,
        }

    def update_proactive_config(self, *, level=UNSET, memory_mode=UNSET, max_l2_per_day=UNSET,
                                quiet_hours=UNSET, interval_minutes=UNSET):
        updates = []
        if level is not UNSET:
            lv = proactive_commands.parse_proactive_level(level) if isinstance(level, str) else ''
            if not lv:
                raise ValueError('level 仅支持 off、quiet 或 balanced')
            updates.append(('proactive_level', lv))
        if memory_mode is not UNSET:
            mm = proactive_commands.parse_proactive_memory_mode(memory_mode) if isinstance(memory_mode, str) else ''
            if not mm:
                raise ValueError('memory_mode 仅支持 confirm 或 auto')
            updates.append(('proactive_memory_mode', mm))
        if max_l2_per_day is not UNSET:
            val = proactive_commands.validate_max_l2_per_day(max_l2_per_day)
            updates.append(('proactive_max_l2_per_day', str(val)))
        if quiet_hours is not UNSET:
            qh = proactive_commands.validate_quiet_hours(quiet_hours)
            updates.append(('proactive_quiet_hours', qh))
        if interval_minutes is not UNSET:
            if isinstance(interval_minutes, bool) or not isinstance(interval_minutes, int) or not 15 <= interval_minutes <= 720:
                raise ValueError('interval_minutes 须为 15 到 720 之间的整数')
            updates.append(('proactive_interval_minutes', str(interval_minutes)))
        if not updates:
            raise ValueError('请指定至少一项主动配置')
        with self.transaction():
            for k, v in updates:
                self.db.execute('INSERT OR REPLACE INTO meta VALUES (?,?)', (k, v))
            cfg = self.proactive_config()
            if cfg['level'] != 'balanced' or cfg['max_l2_per_day'] == 0:
                when = now_iso()
                off = cfg['level'] == 'off'
                reason = 'level_off' if off else 'level_quiet'
                self.db.execute(
                    """UPDATE watch_events SET status='hold_l0', editorial_decision=?, updated_at=?
                       WHERE status='queued_l2' AND action_id IN
                           (SELECT action_id FROM proactive_deliveries WHERE status IN ('watch_pending','watch_reserved'))""",
                    (reason, when),
                )
                self.db.execute(
                    """UPDATE proactive_actions SET tier=CASE WHEN ? THEN tier ELSE 'L1' END,
                              status=?, updated_at=? WHERE status='pending_delivery' AND id IN
                         (SELECT action_id FROM proactive_deliveries WHERE status IN ('pending','reserved','watch_pending','watch_reserved'))""",
                    (off, 'invalidated' if off else 'ready', when),
                )
                delivery_fsm.cancel_proactive_deliveries(self.db, lane='all', reason=reason, when=when)
            return cfg

    def claim_proactive_run_lease(self, now_iso_val, *, ttl_seconds=180, trigger='scheduler'):
        now_dt = proactive_policy.to_shanghai(now_iso_val).astimezone(timezone.utc)
        now_str = now_dt.isoformat(timespec='seconds')
        exp_str = (now_dt + timedelta(seconds=int(ttl_seconds))).isoformat(timespec='seconds')
        with self.transaction():
            active = self.db.execute(
                "SELECT id FROM proactive_runs WHERE status='running' AND expires_at > ? LIMIT 1",
                (now_str,),
            ).fetchone()
            if active is not None:
                return None
            # Expire any stale crashed runs cleanly.
            self.db.execute(
                "UPDATE proactive_runs SET status='error', reason='lease_expired', completed_at=? WHERE status='running' AND expires_at <= ?",
                (now_str, now_str),
            )
            run_id = uid()
            self.db.execute(
                'INSERT INTO proactive_runs(id, trigger, status, reason, started_at, expires_at, completed_at) VALUES (?,?,?,?,?,?,NULL)',
                (run_id, str(trigger or 'scheduler')[:32], 'running', '', now_str, exp_str),
            )
            return run_id

    def proactive_run_lease_active(self, lease_id, now_iso):
        with self.read_connection() as conn:
            return conn.execute(
                "SELECT 1 FROM proactive_runs WHERE id=? AND status='running' AND expires_at>?",
                (lease_id, iso(now_iso)),
            ).fetchone() is not None

    def finish_proactive_run_lease(self, lease_id, completed_at, reason):
        with self.transaction():
            self.db.execute(
                "UPDATE proactive_runs SET status='done', reason=?, completed_at=? WHERE id=? AND status='running'",
                (str(reason or 'ok')[:64], completed_at, lease_id),
            )

    def record_proactive_run_result(self, now_iso_val, reason, *, trigger='scheduler'):
        with self.transaction():
            self.db.execute(
                "INSERT INTO proactive_runs(id, trigger, status, reason, started_at, expires_at, completed_at) VALUES (?,?,?,?,?,?,?)",
                (uid(), str(trigger or 'scheduler')[:32], 'done', str(reason or 'ok')[:64], now_iso_val, now_iso_val, now_iso_val),
            )

    def latest_proactive_run(self, *, trigger_prefix=None, exclude_prefix=None):
        with self.read_connection() as conn:
            if trigger_prefix:
                row = conn.execute(
                    "SELECT * FROM proactive_runs WHERE completed_at IS NOT NULL AND trigger LIKE ? ORDER BY completed_at DESC, rowid DESC LIMIT 1",
                    (str(trigger_prefix) + '%',),
                ).fetchone()
            elif exclude_prefix:
                row = conn.execute(
                    "SELECT * FROM proactive_runs WHERE completed_at IS NOT NULL AND trigger NOT LIKE ? ORDER BY completed_at DESC, rowid DESC LIMIT 1",
                    (str(exclude_prefix) + '%',),
                ).fetchone()
            else:
                row = conn.execute(
                    "SELECT * FROM proactive_runs WHERE completed_at IS NOT NULL ORDER BY completed_at DESC, rowid DESC LIMIT 1"
                ).fetchone()
            return dict(row) if row is not None else None

    def proactive_behavior_snapshot(self, *, now_iso, window_hours=72, extended_days=14):
        """Read strictly bounded, owner-scoped projections across all 6 behavioral sources."""
        now_dt = proactive_policy.to_shanghai(now_iso).astimezone(timezone.utc)
        cutoff_msg = (now_dt - timedelta(hours=int(window_hours))).isoformat(timespec='seconds')
        cutoff_ext = (now_dt - timedelta(days=int(extended_days))).isoformat(timespec='seconds')
        with self.read_connection() as conn:
            mem_floor_row = conn.execute("SELECT value FROM meta WHERE key='memory_cleared_floor'").fetchone()
            mem_cleared_floor = int(mem_floor_row[0]) if mem_floor_row and str(mem_floor_row[0]).isdigit() else 0
            bounds = {
                'floor': mem_cleared_floor, 'recent': cutoff_msg, 'extended': cutoff_ext,
                'now': now_dt.isoformat(), 'stale_before': (now_dt - _STUCK_TASK_AGE).isoformat(),
                'cooldown_start': (now_dt - timedelta(seconds=proactive_policy.TOPIC_COOLDOWN_SECONDS)).isoformat(),
            }
            sources = """WITH sources AS (
                SELECT m.rowid AS source_order, m.id, m.channel, m.text, m.created_at, m.result,
                       p.verified_owner, p.modality, p.is_standalone, p.is_synthetic
                FROM messages m LEFT JOIN message_provenance p ON p.message_id=m.id
                WHERE m.rowid>:floor AND COALESCE(p.memory_eligible,1)=1
                  AND NOT EXISTS (SELECT 1 FROM memory_forgotten_terms f
                                  WHERE f.source_message_id=m.id AND f.through_rowid>=m.rowid)
            ) """

            # 1) Recent messages joined with provenance (excluding synthetic & memory-cleared turns for memory capture)
            msg_rows = conn.execute(
                sources + f"""SELECT * FROM sources WHERE created_at >= :recent
                             AND COALESCE(({_MESSAGE_CONTROL_KIND}), '') NOT IN ('help', 'bind_required')
                             ORDER BY created_at DESC, source_order DESC LIMIT 80""",
                bounds,
            ).fetchall()
            messages = []
            for r in msg_rows:
                res_obj = {}
                if r['result']:
                    try:
                        res_obj = json.loads(r['result'])
                    except ValueError:
                        res_obj = {}
                if not isinstance(res_obj, dict) or res_obj.get('control_turn') or personal.contains_secret(r['text']):
                    continue
                is_synth = bool(r['is_synthetic']) or r['channel'] in ('inbox', 'dashboard')
                verified = bool(r['verified_owner']) and not is_synth
                messages.append({
                    'id': r['id'],
                    'source_order': r['source_order'],
                    'channel': r['channel'],
                    'text': r['text'][:600],
                    'created_at': r['created_at'],
                    'verified_owner': verified,
                    'is_synthetic': is_synth,
                    'memory_eligible': True,
                })

            # Keep 80 eligible turns. Control receipts and secrets must not consume this quota.
            mem_msg_rows = conn.execute(
                """SELECT m.rowid AS source_order, m.id, m.channel, m.text, m.created_at, m.result
                   FROM messages m
                   INNER JOIN message_provenance p ON p.message_id=m.id
                   WHERE m.rowid>:floor
                     AND m.created_at >= :recent
                     AND m.result IS NOT NULL AND m.result != ''
                     AND p.channel=m.channel AND (m.channel='debug' OR m.channel GLOB 'wechat:*' OR m.channel GLOB 'im:*')
                     AND p.verified_owner=1 AND p.is_synthetic=0 AND p.is_standalone=1 AND p.memory_eligible=1
                     AND NOT EXISTS (SELECT 1 FROM memory_forgotten_terms f
                                     WHERE f.source_message_id=m.id AND f.through_rowid>=m.rowid)
                   ORDER BY m.created_at DESC, source_order DESC""",
                bounds,
            )
            memory_messages = []
            for r in mem_msg_rows:
                try:
                    res_obj = json.loads(r['result'])
                except ValueError:
                    continue
                if not isinstance(res_obj, dict) or not res_obj or res_obj.get('control_turn'):
                    continue
                full_text = r['text'] or ''
                if personal.contains_secret(full_text):
                    continue
                memory_messages.append({
                    'id': r['id'],
                    'channel': r['channel'],
                    'text': full_text,
                    'created_at': r['created_at'],
                    'verified_owner': True,
                    'is_synthetic': False,
                    'memory_eligible': True,
                })
                if len(memory_messages) == 80:
                    break

            # 2) Open/waiting items with source provenance & pending reminder check
            item_rows = conn.execute(
                sources + """SELECT i.id, i.type, i.title, i.status, i.due_at, i.next_followup, i.source_message_id,
                          i.created_at, i.updated_at,
                          m.channel AS source_channel, m.source_order AS title_source_order,
                          COALESCE(m.verified_owner, 0) AS source_verified_owner,
                          EXISTS(SELECT 1 FROM outbox o WHERE o.item_id=i.id AND o.status='queued') AS has_pending_reminder
                   FROM items i
                   JOIN sources m ON m.id = i.source_message_id
                   WHERE i.status IN ('open', 'waiting')
                   ORDER BY i.updated_at DESC LIMIT 40""", bounds,
            ).fetchall()
            items = []
            for r in item_rows:
                it = dict(r)
                title_verified = bool(it.get('source_verified_owner'))
                if title_verified:
                    # Reject unverified post-creation item renames from inheriting creator authorization.
                    ev_rows = conn.execute(
                        """SELECT m.rowid AS source_order, e.snapshot, COALESCE(p.verified_owner, 0) AS ev_verified,
                                  COALESCE(p.is_synthetic, 0) AS ev_synth, m.channel AS ev_channel
                           FROM events e
                           JOIN messages m ON m.id = e.source_message_id
                           LEFT JOIN message_provenance p ON p.message_id = e.source_message_id
                           WHERE e.item_id=? ORDER BY e.created_at ASC, e.rowid ASC""",
                        (it['id'],),
                    ).fetchall()
                    prev_title = None
                    for ev in ev_rows:
                        snap_title = None
                        try:
                            snap = json.loads(ev['snapshot']) if ev['snapshot'] else {}
                            if isinstance(snap, dict):
                                snap_title = snap.get('title')
                        except ValueError:
                            snap_title = None
                        if prev_title is not None and snap_title is not None and snap_title != prev_title:
                            ev_ok = (bool(ev['ev_verified']) and not bool(ev['ev_synth'])
                                     and ev['ev_channel'] not in ('inbox', 'dashboard'))
                            title_verified = ev_ok
                            it['title_source_order'] = ev['source_order']
                        if snap_title is not None:
                            prev_title = snap_title
                it['title_verified_owner'] = title_verified
                items.append(it)

            # Apply reminder and cooldown gates before LIMIT so blocked tasks do not occupy the pool.
            topic = 'proactive_topic_key(i.title)'
            stuck_task_rows = conn.execute(
                sources + f"""SELECT i.id, i.type, i.title, i.status, i.due_at, i.next_followup, i.source_message_id,
                          i.created_at, i.updated_at,
                          m.channel AS source_channel,
                          COALESCE(m.verified_owner, 0) AS source_verified_owner
                   FROM items i
                   JOIN sources m ON m.id = i.source_message_id
                   WHERE {_STUCK_TASK}
                     AND COALESCE(julianday(i.updated_at),0) <= julianday(:stale_before)
                     AND NOT EXISTS (SELECT 1 FROM proactive_threads t WHERE t.topic_key={topic}
                         AND (proactive_after(t.muted_until, :now)
                              OR proactive_after(t.last_surfaced_at, :cooldown_start)))
                     AND NOT EXISTS ({_blocking_followup_sql(topic, 'i.id')})
                   ORDER BY COALESCE(julianday(i.updated_at),0), i.rowid LIMIT 20""", bounds,
            ).fetchall()
            stuck_tasks = [dict(r) for r in stuck_task_rows]

            # 3) Bounded Inbox projection (NEVER read extracted_text body or raw file bytes!)
            inbox_entries = []
            try:
                inb_rows = conn.execute(
                    """SELECT id, title, created_at FROM inbox_entries
                       WHERE created_at >= ? ORDER BY created_at DESC LIMIT 12""",
                    (cutoff_ext,),
                ).fetchall()
                inbox_entries = [{'id': r['id'], 'title': (r['title'] or '')[:120], 'created_at': r['created_at']} for r in inb_rows]
            except sqlite3.OperationalError:
                pass

            # 4) Recent MOA jobs (strictly public fields ONLY — NEVER select claim_token!)
            moa_rows = conn.execute(
                sources + """SELECT j.id, j.message_id, j.channel, j.request_text, j.status, j.created_at,
                          COALESCE(m.verified_owner, 0) AS source_verified_owner
                   FROM moa_jobs j JOIN sources m ON m.id=j.message_id
                   WHERE j.created_at >= :extended
                   ORDER BY j.seq DESC LIMIT 10""",
                bounds,
            ).fetchall()
            moa_jobs = [dict(r) for r in moa_rows]

            # 5) Active memories (titles/topics/timestamps for local context and confirmable hygiene review)
            memories = []
            memory_source_texts = {}
            if self._memory_enabled(conn):
                for row in conn.execute(
                    """SELECT a.id, a.text, a.topic, a.updated_at, a.source_message_id, a.superseded,
                              m.text AS source_text FROM memories a
                       JOIN messages m ON m.id=a.source_message_id
                       LEFT JOIN message_provenance p ON p.message_id=m.id
                       WHERE a.superseded='0' AND (m.channel GLOB 'wechat:*' OR m.channel GLOB 'im:*' OR m.channel='debug')
                         AND (p.message_id IS NULL OR
                             (p.memory_eligible=1 AND p.verified_owner=1 AND p.is_synthetic=0
                              AND p.is_standalone=1 AND p.channel=m.channel))
                       ORDER BY a.updated_at DESC, a.rowid DESC LIMIT 60"""
                ):
                    mem = dict(row)
                    source = mem.pop('source_text')
                    if personal.contains_secret(source) or personal.contains_secret(mem['text']):
                        continue
                    memories.append(mem)
                    memory_source_texts[mem['source_message_id']] = source

            # 6) Recent feedback notes (NEVER read feedback_snapshots!)
            fb_rows = conn.execute(
                sources + """SELECT f.id, substr(f.note,1,200) AS note, f.created_at, f.source_message_id
                             FROM feedback f JOIN sources m ON m.id=f.source_message_id
                             WHERE f.created_at >= :extended ORDER BY f.created_at DESC LIMIT 10""",
                bounds,
            ).fetchall()
            feedback = [dict(r) for r in fb_rows]

            return {
                'messages': messages,
                'memory_messages': memory_messages,
                'items': items,
                'stuck_tasks': stuck_tasks,
                'inbox_entries': inbox_entries,
                'moa_jobs': moa_jobs,
                'memories': memories,
                'memory_source_texts': memory_source_texts,
                'feedback': feedback,
            }

    def upsert_proactive_thread(self, *, topic_key, topic, summary, evidence_ids, heat_score, now_iso):
        with self.transaction():
            ev_json = json.dumps(list(dict.fromkeys(str(e) for e in (evidence_ids or [])))[:20], ensure_ascii=False)
            self.db.execute(
                """INSERT INTO proactive_threads(
                     topic_key, topic, summary, evidence_json, heat_score, last_seen_at, updated_at
                   ) VALUES (?,?,?,?,?,?,?)
                   ON CONFLICT(topic_key) DO UPDATE SET
                     topic=excluded.topic,
                     summary=excluded.summary,
                     evidence_json=excluded.evidence_json,
                     heat_score=excluded.heat_score,
                     last_seen_at=excluded.last_seen_at,
                     updated_at=excluded.updated_at""",
                (topic_key, str(topic)[:80], str(summary)[:200], ev_json, float(heat_score), now_iso, now_iso),
            )

    def get_proactive_thread(self, topic_key):
        with self.read_connection() as conn:
            row = conn.execute('SELECT * FROM proactive_threads WHERE topic_key=?', (topic_key,)).fetchone()
            if row is None:
                return None
            d = dict(row)
            try:
                d['evidence_ids'] = json.loads(d.pop('evidence_json') or '[]')
            except ValueError:
                d['evidence_ids'] = []
            return d

    def list_proactive_threads(self, limit=12, now=None):
        now_dt = proactive_policy.to_shanghai(now)
        with self.read_connection() as conn:
            rows = conn.execute(
                'SELECT * FROM proactive_threads ORDER BY heat_score DESC, updated_at DESC LIMIT ?',
                (max(1, min(int(limit), 50)),),
            ).fetchall()
        out = []
        for row in rows:
            d = dict(row)
            try:
                d['evidence_ids'] = json.loads(d.pop('evidence_json') or '[]')
            except ValueError:
                d['evidence_ids'] = []
            d['muted'] = bool(d.get('muted_until') and now_dt < proactive_policy.to_shanghai(d['muted_until']))
            out.append(d)
        return out

    def _invalidate_watch_topic_actions(self, topic_key, when, reason):
        """Cancel all unsent Watch alerts involving this member, including L1-only alerts."""
        actions = self.db.execute(
            """SELECT a.id FROM proactive_actions a
               LEFT JOIN proactive_deliveries d ON d.action_id=a.id
               WHERE a.kind='watch_alert' AND a.status IN ('ready','pending_delivery')
                 AND (d.id IS NULL OR d.status IN ('watch_pending','watch_reserved','cancelled'))
                 AND (a.topic_key=? OR a.id IN
                     (SELECT action_id FROM proactive_action_members WHERE topic_key=?))""",
            (topic_key, topic_key),
        ).fetchall()
        for action in actions:
            action_id = action['id']
            delivery_fsm.cancel_proactive_deliveries(
                self.db, lane='watch', reason=reason, when=when,
                where_sql='action_id=?', params=(action_id,),
            )
            self.db.execute("UPDATE proactive_actions SET status='invalidated', updated_at=? WHERE id=?",
                            (when, action_id))
            self.db.execute(
                """UPDATE watch_events SET status='hold_l0', editorial_decision=?, updated_at=?
                   WHERE action_id=? AND status='queued_l2'""", (reason, when, action_id),
            )

    def _mute_proactive_key(self, topic_key, label, until, when):
        self.db.execute(
            """INSERT INTO proactive_threads(topic_key,topic,summary,last_seen_at,muted_until,updated_at)
               VALUES (?,?,?,?,?,?) ON CONFLICT(topic_key) DO UPDATE
               SET muted_until=excluded.muted_until, updated_at=excluded.updated_at""",
            (topic_key, label[:80], label[:80], when, until, when),
        )
        self._invalidate_watch_topic_actions(topic_key, when, 'topic_muted')
        self.db.execute(
            """UPDATE proactive_actions SET status='dismissed', updated_at=?
               WHERE topic_key=? AND kind<>'watch_alert' AND status IN ('ready','pending_delivery')""",
            (when, topic_key),
        )
        delivery_fsm.cancel_proactive_deliveries(
            self.db, lane='normal', reason='topic_muted', when=when,
            where_sql='topic_key=?', params=(topic_key,),
        )

    def _matching_proactive_topic_keys(self, query):
        keys = proactive_policy.mute_topic_keys(query)
        low = query.strip().casefold()
        for row in self.db.execute('SELECT topic_key, topic FROM proactive_threads'):
            if low and (low in row['topic'].casefold() or low in row['topic_key'].casefold()):
                keys.add(row['topic_key'])
        # A Watch L1 alert may exist before its first proactive thread.
        for row in self.db.execute("SELECT * FROM watch_topics WHERE status='active'"):
            topic = self._watch_topic_row(row)
            terms = [topic['topic_key'], topic['display_name'], *topic['aliases']]
            if any(str(term).casefold() == low for term in terms):
                keys.add(row['topic_key'])
        return keys

    def mute_proactive_topic(self, topic_query, *, days=7, now=None):
        now_dt = proactive_policy.to_shanghai(now).astimezone(timezone.utc)
        now_str = now_dt.isoformat(timespec='seconds')
        until_str = (now_dt + timedelta(days=max(1, int(days)))).isoformat(timespec='seconds')
        with self.transaction():
            keys = self._matching_proactive_topic_keys(topic_query)
            for mk in keys:
                self._mute_proactive_key(mk, topic_query.strip(), until_str, now_str)
        return {'topic': topic_query.strip(), 'topic_keys': sorted(keys), 'muted_until': until_str}

    def unmute_proactive_topic(self, topic_query):
        when = now_iso()
        cleared = 0
        with self.transaction():
            for key in self._matching_proactive_topic_keys(topic_query):
                cleared += self.db.execute(
                    'UPDATE proactive_threads SET muted_until=NULL, updated_at=? WHERE topic_key=? AND muted_until IS NOT NULL',
                    (when, key),
                ).rowcount
        return {'topic': topic_query.strip(), 'cleared': cleared}

    def proactive_action_exists(self, dedupe_key):
        with self.read_connection() as conn:
            return conn.execute('SELECT 1 FROM proactive_actions WHERE dedupe_key=?', (dedupe_key,)).fetchone() is not None

    def is_stuck_task_eligible(self, item_id, *, now=None):
        now_dt = proactive_policy.to_shanghai(now)
        with self.read_connection() as conn:
            return conn.execute(
                f'SELECT 1 FROM items i WHERE i.id=:item AND {_STUCK_TASK}',
                {'item': item_id, 'now': now_dt.isoformat(), 'stale_before': (now_dt - _STUCK_TASK_AGE).isoformat()},
            ).fetchone() is not None

    def has_active_or_recent_followup(self, topic_key, source_item_id='', *, now=None,
                                      cooldown_seconds=proactive_policy.TOPIC_COOLDOWN_SECONDS):
        """An active draft or a recent creation/interaction blocks the same topic or item."""
        now_dt = proactive_policy.to_shanghai(now)
        with self.read_connection() as conn:
            return conn.execute(
                _blocking_followup_sql(':topic', ':item') + ' LIMIT 1',
                {'topic': topic_key, 'item': source_item_id or '', 'now': now_dt.isoformat(),
                 'cooldown_start': (now_dt - timedelta(seconds=cooldown_seconds)).isoformat()},
            ).fetchone() is not None

    def _followup_sibling_already_handled(self, act):
        with self.read_connection() as conn:
            # Older databases can already have a surfaced/consumed copy alongside a ready one.
            # Compare with this draft's creation so a later, legitimate generation stays usable.
            cutoff = proactive_policy.to_shanghai(act['created_at']) - timedelta(seconds=proactive_policy.TOPIC_COOLDOWN_SECONDS)
            return conn.execute(
                f"""SELECT 1 FROM proactive_actions a WHERE {self._FOLLOWUP_GROUP} AND a.id<>:id
                      AND (a.status IN ('consumed','dismissed') OR (a.status='surfaced' AND :status<>'surfaced'))
                      AND proactive_after({_FOLLOWUP_ANCHOR}, :cutoff) LIMIT 1""",
                {**act, 'cutoff': cutoff.isoformat()},
            ).fetchone() is not None

    def _invalidate_sibling_followup_duplicates(self, act, when):
        if act['kind'] != 'followup_draft':
            return
        params = {**act, 'when': when}
        available = f"{self._FOLLOWUP_GROUP} AND a.status IN ('ready','pending_delivery','surfaced')"
        delivery_fsm.cancel_proactive_deliveries(
            self.db, lane='normal', reason='followup_handled', when=when,
            where_sql=f'action_id IN (SELECT a.id FROM proactive_actions a WHERE {available})',
            params=params,
        )
        self.db.execute(
            f"""UPDATE proactive_actions AS a SET status='invalidated', updated_at=:when
                WHERE {available} AND a.id<>:id""", params,
        )

    def has_fresh_proactive_brief(self, topic_key, now_iso_val):
        with self.read_connection() as conn:
            row = conn.execute(
                """SELECT 1 FROM proactive_actions
                   WHERE topic_key=? AND kind='research'
                     AND status IN ('ready', 'pending_delivery', 'surfaced', 'consumed')
                     AND (expires_at IS NULL OR expires_at > ?)
                   LIMIT 1""",
                (topic_key, now_iso_val),
            ).fetchone()
            return row is not None

    def proactive_brief_hash_seen(self, topic_key, content_hash):
        with self.read_connection() as conn:
            rows = conn.execute(
                "SELECT payload_json FROM proactive_actions WHERE topic_key=? AND kind='research' ORDER BY seq DESC LIMIT 10",
                (topic_key,),
            ).fetchall()
        for r in rows:
            try:
                if json.loads(r['payload_json'] or '{}').get('content_hash') == content_hash:
                    return True
            except ValueError:
                pass
        return False

    def _proactive_action_row(self, row):
        d = dict(row)
        try:
            d['evidence_ids'] = json.loads(d.pop('evidence_json') or '[]')
        except ValueError:
            d['evidence_ids'] = []
        try:
            d['payload'] = json.loads(d.pop('payload_json') or '{}')
        except ValueError:
            d['payload'] = {}
        return d

    def create_proactive_action(self, *, topic_key, kind, tier, status, title, result_text, dedupe_key,
                                evidence_ids=None, source_channel='', source_item_id='', payload=None,
                                expires_at=None, memory_context_version=0, now_iso=None):
        when = now_iso or current_now_iso()
        with self.transaction():
            existing = self.db.execute('SELECT * FROM proactive_actions WHERE dedupe_key=?', (dedupe_key,)).fetchone()
            if existing is not None:
                return self._proactive_action_row(existing)
            next_seq = (self.db.execute('SELECT COALESCE(MAX(seq), 0) FROM proactive_actions').fetchone()[0] or 0) + 1
            aid = f'P-{next_seq:03d}'
            final_text = str(result_text or '').replace('{id}', aid)[:4000]
            self.db.execute(
                """INSERT INTO proactive_actions(
                     id, seq, topic_key, kind, tier, status, title, result_text, dedupe_key,
                     evidence_json, source_channel, source_item_id, payload_json,
                     memory_context_version, expires_at, created_at, updated_at
                   ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (
                    aid, next_seq, topic_key, kind, tier, status, str(title)[:160], final_text, dedupe_key,
                    json.dumps(list(evidence_ids or []), ensure_ascii=False),
                    str(source_channel or '')[:160], str(source_item_id or '')[:80],
                    json.dumps(payload or {}, ensure_ascii=False),
                    int(memory_context_version or 0), expires_at, when, when,
                ),
            )
            return self._proactive_action_row(self.db.execute('SELECT * FROM proactive_actions WHERE id=?', (aid,)).fetchone())

    def get_proactive_action(self, action_id):
        key = proactive_commands.normalize_action_id(action_id)
        if not key:
            raise KeyError(f'主动记录 {action_id} 不存在')
        with self.read_connection() as conn:
            row = conn.execute('SELECT * FROM proactive_actions WHERE id=?', (key,)).fetchone()
            if row is None:
                raise KeyError(f'主动记录 {key} 不存在')
            return self._proactive_action_row(row)

    def list_proactive_actions(self, limit=20):
        with self.read_connection() as conn:
            rows = conn.execute(
                'SELECT * FROM proactive_actions ORDER BY seq DESC LIMIT ?',
                (max(1, min(int(limit), 100)),),
            ).fetchall()
            return [self._proactive_action_row(r) for r in rows]

    def _remember_draft_target_current(self, conn, act, probe):
        """Confirmation authorizes the proposed insert or update of one specific revision."""
        if probe['outcome'] == 'duplicate':
            return True
        payload = act['payload']
        if probe['outcome'] == 'new':
            return not payload.get('conflict')
        if probe['outcome'] != 'conflict' or not payload.get('conflict'):
            return False
        existing_id = payload.get('existing_memory_id')
        if existing_id and existing_id != probe['existing_id']:
            return False
        if 'existing_memory_updated_at' not in payload:
            # Older conflict drafts have only a snapshot-wide revision.
            return act['memory_context_version'] == self.memory_context_version()
        row = conn.execute('SELECT updated_at FROM memories WHERE id=?', (probe['existing_id'],)).fetchone()
        return bool(existing_id and row is not None and row['updated_at'] == payload['existing_memory_updated_at'])

    def confirm_proactive_action(self, action_id, *, now_iso=None):
        key = proactive_commands.normalize_action_id(action_id)
        if not key:
            raise KeyError(f'主动记录 {action_id} 不存在')
        when = now_iso or current_now_iso()
        with self.transaction():
            row = self.db.execute('SELECT * FROM proactive_actions WHERE id=?', (key,)).fetchone()
            if row is None:
                raise KeyError(f'主动记录 {key} 不存在')
            act = self._proactive_action_row(row)
            if act['status'] == 'consumed':
                return {'action': act, 'replayed': True, 'message': f'已确认过主动建议 {key}。'}
            if act['status'] in ('dismissed', 'undone', 'expired', 'invalidated'):
                raise ValueError(f'主动建议 {key} 当前状态为 {act["status"]}，无法确认。')
            if act['expires_at'] and proactive_policy.to_shanghai(when) >= proactive_policy.to_shanghai(act['expires_at']):
                raise ValueError(f'主动建议 {key} 已过期，无法确认。')
            payload = act.get('payload') or {}
            msg = f'已采纳主动建议 {key}。'
            if act['kind'] == 'remember_draft':
                fact_text = str(payload.get('fact_text') or '').strip()
                topic = str(payload.get('topic') or 'other')
                src_mid = str(payload.get('source_message_id') or (act['evidence_ids'][0] if act['evidence_ids'] else ''))
                if not fact_text or not src_mid:
                    raise ValueError('记忆草稿缺少必要来源，无法写入')
                if personal.contains_secret(fact_text):
                    raise ValueError('凭据和个人号码不适合保存为长期记忆')
                if not self.memory_enabled():
                    raise ValueError('长期记忆当前已暂停，请先开启记忆后再确认写入')
                if self.is_memory_excluded_or_forgotten(fact_text, topic, src_mid, require_verified_provenance=True,
                                                        require_completed_source=True):
                    raise ValueError('这条草稿的来源已被排除，无法写入长期记忆。')
                probe = self.classify_proactive_memory_candidate(fact_text, topic, source_message_id=src_mid)
                if not self._remember_draft_target_current(self.db, act, probe):
                    raise ValueError('草稿涉及的记忆已变化，无法按原建议写入。')
                outcome = probe['outcome']
                if outcome == 'duplicate':
                    msg = f'长期记忆中已包含这项内容，已关闭草稿 {key}。'
                elif outcome == 'new':
                    mem = self._insert_memory_row(src_mid, personal.make_fact(fact_text, topic), 'explicit')
                    # Older confirmed drafts also recorded effects for pre-existing rows.
                    # Persist insert provenance so undo can distinguish them safely.
                    payload['memory_id'] = mem['id']
                    self.db.execute('UPDATE proactive_actions SET payload_json=? WHERE id=?',
                                    (json.dumps(payload, ensure_ascii=False), key))
                    self.record_proactive_memory_effect(
                        action_id=key, memory_id=mem['id'], memory_text=mem['text'],
                        memory_updated_at=mem['updated_at'], now_iso=when,
                    )
                    msg = f'已新增长期记忆：「{mem["text"]}」。可发送 /proactive undo {key} 撤销。'
                else:
                    mem = self.update_memory(probe['existing_id'], fact_text, topic=topic, require_enabled=True,
                                             source_message_id=src_mid)
                    msg = f'已确认更新既有记忆：「{mem["text"]}」。旧内容已保存在版本历史中。'
            elif act['kind'] == 'memory_hygiene':
                if not self.memory_enabled():
                    raise ValueError('长期记忆当前已暂停，请先开启记忆后再确认整理。')
                hygiene_type = str(payload.get('hygiene_type') or '')
                target_id = str(payload.get('target_memory_id') or '').strip()
                expected_text = str(payload.get('expected_text') or '')
                expected_updated = str(payload.get('expected_updated_at') or '')
                proposed_text = str(payload.get('proposed_text') or '').strip()
                proposed_topic = payload.get('proposed_topic')
                if not target_id or not proposed_text:
                    raise ValueError('记忆整理草稿缺少目标或修订内容，无法确认。')
                if personal.contains_secret(proposed_text):
                    raise ValueError('修订内容包含敏感凭据或号码，已拒绝写入。')
                target_row = self.db.execute(
                    "SELECT * FROM memories WHERE id=? AND superseded='0'", (target_id,)
                ).fetchone()
                if (target_row is None or target_row['text'] != expected_text
                        or (target_row['updated_at'] or '') != expected_updated):
                    raise ValueError('目标记忆已被修改或删除，该整理草稿已失效。')
                if hygiene_type == 'strip_question_noise':
                    mem = self.update_memory(target_id, proposed_text, topic=proposed_topic, require_enabled=True)
                    msg = f'已按确认修订长期记忆：「{mem["text"]}」（原内容已保存在版本历史中）。'
                elif hygiene_type == 'overlap_review':
                    overlap_id = str(payload.get('overlap_memory_id') or '').strip()
                    exp_ov_text = str(payload.get('expected_overlap_text') or '')
                    exp_ov_upd = str(payload.get('expected_overlap_updated_at') or '')
                    overlap_row = self.db.execute(
                        "SELECT * FROM memories WHERE id=? AND superseded='0'", (overlap_id,)
                    ).fetchone() if overlap_id else None
                    if (overlap_row is None
                            or (exp_ov_text and overlap_row['text'] != exp_ov_text)
                            or (exp_ov_upd and (overlap_row['updated_at'] or '') != exp_ov_upd)):
                        raise ValueError('关联保留记忆已发生变化，该整理草稿已失效。')
                    revision = self._next_memory_revision(target_row['updated_at'])
                    self._record_memory_version(target_row, revision, reason='consolidated')
                    self.db.execute(
                        "UPDATE memories SET superseded='1', updated_at=? WHERE id=?",
                        (revision, target_id),
                    )
                    self._reset_conversation_context()
                    msg = f'已按确认归档重叠旧条目并保留：「{overlap_row["text"][:60]}」（旧条目已保存在版本历史中）。'
                else:
                    raise ValueError('不支持的记忆整理类型。')
            elif act['kind'] == 'followup_draft':
                if self._followup_sibling_already_handled(act):
                    raise ValueError('同组跟进草稿已经顺提或处理过了。')
                if self._is_followup_resolved_by_later_turn_conn(self.db, act):
                    self.db.execute(
                        "UPDATE proactive_actions SET status='invalidated', updated_at=? WHERE id=?",
                        (when, key),
                    )
                    raise ValueError('该跟进草稿已被你后续的取消或完成消息关闭。')
                title = str(payload.get('title') or act['title'] or '').replace('是否需要跟进：', '').strip()[:120]
                src_mid = str(act['evidence_ids'][0]) if act['evidence_ids'] else ''
                if act['source_item_id']:
                    if not self.is_stuck_task_eligible(act['source_item_id'], now=when):
                        raise ValueError('关联事项当前不符合停滞任务的跟进条件。')
                    item = self.get_item(act['source_item_id'], history=False)
                    msg = f'已确认跟进既有事项「{item["title"]}」（{item["id"]}）。'
                elif src_mid and self.db.execute('SELECT 1 FROM messages WHERE id=?', (src_mid,)).fetchone():
                    item = self.create_item(src_mid, title, type='task', facts=[title], suggestions=[], next_action=title)
                    msg = f'已为你转为待办事项：「{item["title"]}」。'
                else:
                    raise ValueError('跟进草稿缺少原始消息，无法创建待办。')
                self._invalidate_sibling_followup_duplicates(act, when)
            elif act['kind'] == 'local_advisory':
                # Purely informational local note/advisory: side-effect-free acknowledgement (never creates items/reminders).
                if not self._proactive_context_eligible(act, proactive_policy.to_shanghai(when)):
                    raise ValueError('本地提示的来源或安排已变化。')
                msg = f'已标记本地提示「{act["title"][:48]}」为已知晓。'
            elif act['kind'] == 'watch_alert':
                self.db.execute(
                    """UPDATE watch_events SET status='delivered', updated_at=?
                       WHERE action_id=? AND status IN ('queued_l2','hold_l0')""", (when, key),
                )
                self._mark_proactive_topics_surfaced(key, act['topic_key'], when)
            elif act['kind'] == 'watch_suggest':
                target_tkey = str(payload.get('topic_key') or act['topic_key'] or '').strip()
                target_spec = str(payload.get('raw_spec') or payload.get('display_name') or target_tkey).strip()
                if not target_tkey or not target_spec:
                    raise ValueError('盯盘推荐缺少目标话题，无法确认。')
                added = self.add_watch_topic(target_spec, auth_origin='explicit', now_iso=when)
                msg = f'已为你将「{added["topic"]["display_name"]}」加入动态盯盘，并安排静默建基线（后续仅提醒重要新进展）。'
            # Explicit confirmation releases an unsent reservation in either lane.
            delivery_fsm.cancel_proactive_deliveries(
                self.db, lane='all', reason='confirmed', when=when,
                where_sql='action_id=?', params=(key,),
            )
            self.db.execute(
                "UPDATE proactive_actions SET status='consumed', engaged_at=?, updated_at=? WHERE id=?",
                (when, when, key),
            )
            member_rows = self.db.execute(
                'SELECT DISTINCT topic_key FROM proactive_action_members WHERE action_id=?', (key,),
            ).fetchall()
            for tk in dict.fromkeys([act['topic_key'], *(m['topic_key'] for m in member_rows)]):
                self.db.execute(
                    'UPDATE proactive_threads SET ignored_streak=0, updated_at=? WHERE topic_key=?',
                    (when, tk),
                )
            self.db.execute(
                "UPDATE proactive_deliveries SET engaged_at=?, updated_at=? WHERE action_id=? AND status='sent'",
                (when, when, key),
            )
            updated = self._proactive_action_row(self.db.execute('SELECT * FROM proactive_actions WHERE id=?', (key,)).fetchone())
            return {'action': updated, 'replayed': False, 'message': msg}

    def _mark_proactive_topics_surfaced(self, action_id, primary_topic, when):
        # Native Watch L1 actions can surface before their first proactive thread exists.
        self.db.execute(
            """INSERT INTO proactive_threads(topic_key, topic, last_seen_at, last_surfaced_at, updated_at)
               SELECT topic_key, display_name, :when, :when, :when FROM watch_topics
               WHERE topic_key=:primary OR topic_key IN
                   (SELECT topic_key FROM proactive_action_members WHERE action_id=:action)
               ON CONFLICT(topic_key) DO UPDATE SET last_surfaced_at=:when, updated_at=:when""",
            {'when': when, 'primary': primary_topic, 'action': action_id},
        )
        self.db.execute(
            'UPDATE proactive_threads SET last_surfaced_at=?, updated_at=? WHERE topic_key=?',
            (when, when, primary_topic),
        )

    def dismiss_proactive_action(self, action_id, *, now_iso=None):
        key = proactive_commands.normalize_action_id(action_id)
        if not key:
            raise KeyError(f'主动记录 {action_id} 不存在')
        when = now_iso or current_now_iso()
        with self.transaction():
            row = self.db.execute('SELECT * FROM proactive_actions WHERE id=?', (key,)).fetchone()
            if row is None:
                raise KeyError(f'主动记录 {key} 不存在')
            act = self._proactive_action_row(row)
            if act['kind'] == 'followup_draft':
                if act['status'] == 'dismissed':
                    return {'action': act, 'message': f'已忽略过主动建议 {key}。'}
                if act['status'] not in ('ready', 'pending_delivery', 'surfaced'):
                    raise ValueError(f'主动建议 {key} 当前状态为 {act["status"]}，无法忽略。')
                if act['expires_at'] and proactive_policy.to_shanghai(when) >= proactive_policy.to_shanghai(act['expires_at']):
                    raise ValueError(f'主动建议 {key} 已过期。')
                self._invalidate_sibling_followup_duplicates(act, when)
            self.db.execute(
                "UPDATE proactive_actions SET status='dismissed', updated_at=? WHERE id=?",
                (when, key),
            )
            delivery_fsm.cancel_proactive_deliveries(
                self.db, lane='all', reason='dismissed', when=when,
                where_sql='action_id=?', params=(key,),
            )
            self.db.execute(
                """UPDATE watch_events SET status='hold_l0', editorial_decision='dismissed', updated_at=?
                   WHERE action_id=? AND status='queued_l2' AND EXISTS
                     (SELECT 1 FROM proactive_deliveries WHERE action_id=? AND status='cancelled')""",
                (when, key, key),
            )
            self._mark_proactive_topics_surfaced(key, act['topic_key'], when)
            updated = self._proactive_action_row(self.db.execute('SELECT * FROM proactive_actions WHERE id=?', (key,)).fetchone())
            return {'action': updated, 'message': f'已忽略主动建议 {key}，短期内不会再打扰该主题。'}

    def proactive_quota_state(self, now=None, *, exclude_reservation_id=None, include_pending=False, route_resolver=None):
        """Compute Shanghai-day L2 count, rolling 7-day L2 count, and implicit-ignore backoff state."""
        now_sh = proactive_policy.to_shanghai(now)
        week_cutoff = now_sh - timedelta(days=7)
        with self.read_connection() as conn:
            rows = conn.execute(
                """SELECT d.id, d.action_id, d.status, d.reserved_at, d.authorized_at,
                          d.sent_at, d.engaged_at, d.created_at,
                          a.source_channel AS action_source_channel, a.kind AS action_kind
                   FROM proactive_deliveries d
                   LEFT JOIN proactive_actions a ON a.id = d.action_id
                   WHERE d.status IN ('reserved', 'dispatched', 'watch_reserved', 'watch_dispatched', 'sent', 'uncertain')
                      OR (? AND d.status IN ('pending','watch_pending'))
                   ORDER BY d.created_at ASC""", (include_pending,),
            ).fetchall()
        day_used = 0
        week_used = 0
        history = []
        for r in rows:
            d = dict(r)
            if d['status'] in ('reserved', 'watch_reserved') and d['id'] == exclude_reservation_id:
                continue
            pending = d['status'] in ('pending', 'watch_pending')
            if pending and route_resolver is not None:
                # Unroutable pending rows (e.g., deleted/rebound IM connector) must not suppress Watch admission!
                arow_stub = {'source_channel': d.get('action_source_channel') or '', 'kind': d.get('action_kind') or ''}
                if route_resolver(arow_stub, d) is None:
                    continue
            # Anchor quota on authorization/reservation time so a late ACK across midnight keeps its original day!
            anchor = d['created_at'] if pending else (d['authorized_at'] or d['reserved_at'] or d['sent_at'] or d['created_at'])
            if anchor:
                instant = proactive_policy.to_shanghai(anchor)
                if instant.date() == now_sh.date():
                    day_used += 1
                if week_cutoff <= instant <= now_sh:
                    week_used += 1
            if not pending:
                history.append(d)
        backoff = proactive_policy.compute_backoff_state(history, now_sh)
        return {
            'day_used': day_used,
            'week_used': week_used,
            **backoff,
        }

    def create_proactive_delivery(self, *, action_id, topic_key, text, now_iso, initial_status=UNSET):
        with self.transaction():
            existing = self.db.execute('SELECT * FROM proactive_deliveries WHERE action_id=?', (action_id,)).fetchone()
            if existing is not None:
                return dict(existing)
            action = self.db.execute('SELECT kind FROM proactive_actions WHERE id=?', (action_id,)).fetchone()
            if action is None:
                raise sqlite3.IntegrityError('推送关联的主动建议不存在')
            st = 'watch_pending' if action['kind'] == 'watch_alert' else 'pending'
            if initial_status is not UNSET and initial_status != st:
                raise delivery_fsm.InvalidDeliveryTransitionError(f'该主动建议的推送初始状态必须为 {st}')
            did = 'proact-' + uid()
            self.db.execute(
                """INSERT INTO proactive_deliveries(
                     id, action_id, topic_key, text, status, created_at, updated_at
                   ) VALUES (?,?,?,?,?,?,?)""",
                (did, action_id, topic_key, str(text)[:4000], st, now_iso, now_iso),
            )
            return dict(self.db.execute('SELECT * FROM proactive_deliveries WHERE id=?', (did,)).fetchone())

    def _active_travel_zones_conn(self, conn, now_sh, *, max_age_days=7):
        cutoff = (now_sh.astimezone(timezone.utc) - timedelta(days=max(1, int(max_age_days)))).isoformat(timespec='seconds')
        floor_row = conn.execute("SELECT value FROM meta WHERE key='memory_cleared_floor'").fetchone()
        floor = int(floor_row[0]) if floor_row and str(floor_row[0]).isdigit() else 0
        rows = conn.execute(
            """SELECT m.rowid AS source_order, m.text, m.created_at, m.channel, m.result
               FROM messages m
               INNER JOIN message_provenance p ON p.message_id = m.id
               WHERE m.rowid > ? AND m.created_at >= ?
                 AND p.verified_owner = 1 AND p.is_synthetic = 0 AND COALESCE(p.memory_eligible, 1) = 1
                 AND m.channel NOT IN ('inbox', 'dashboard')
               ORDER BY m.created_at DESC, m.rowid DESC LIMIT 40""",
            (floor, cutoff),
        ).fetchall()
        msgs = []
        for r in rows:
            res_obj = {}
            if r['result']:
                try:
                    res_obj = json.loads(r['result'])
                except ValueError:
                    res_obj = {}
            if isinstance(res_obj, dict) and res_obj.get('control_turn'):
                continue
            txt = r['text'] or ''
            if personal.contains_secret(txt):
                continue
            msgs.append({
                'source_order': r['source_order'],
                'text': txt[:400],
                'created_at': r['created_at'],
                'verified_owner': True,
                'is_synthetic': False,
            })
        return proactive_policy.extract_active_travel_zones(msgs, now_sh, max_age_days=max_age_days)

    def active_travel_zones(self, now=None, *, max_age_days=7):
        """Return bounded active non-Shanghai travel IANA zones from recent verified owner turns."""
        now_sh = proactive_policy.to_shanghai(now)
        with self.read_connection() as conn:
            return self._active_travel_zones_conn(conn, now_sh, max_age_days=max_age_days)

    def _later_verified_turns_conn(self, conn, source_message_id):
        """Stream eligible owner turns in ingest order, including an in-progress incoming turn."""
        rows = conn.execute(
            f"""SELECT m.rowid AS source_order, m.text, m.created_at
               FROM messages m
               JOIN message_provenance p ON p.message_id=m.id AND p.channel=m.channel
               WHERE m.rowid > (SELECT rowid FROM messages WHERE id=?)
                 AND p.verified_owner = 1 AND p.is_synthetic = 0 AND COALESCE(p.memory_eligible, 1) = 1
                 AND m.channel NOT IN ('inbox', 'dashboard')
                 AND COALESCE(({_MESSAGE_CONTROL_KIND}), '') = ''
               ORDER BY m.rowid""", (source_message_id,),
        )
        for row in rows:
            if row['text'] and not personal.contains_secret(row['text']):
                yield row

    def _resolved_followups_before_rowid(self, conn, text, resolver_rowid):
        drafts = conn.execute(
            """SELECT a.id, src.id AS source_id FROM proactive_actions a
               JOIN messages src ON src.id=CASE WHEN json_valid(a.evidence_json)
                                               THEN json_extract(a.evidence_json, '$[0]') END
               WHERE a.kind='followup_draft' AND a.source_item_id=''
                 AND a.status IN ('ready','surfaced','pending_delivery') AND src.rowid < ?""",
            (resolver_rowid,),
        ).fetchall()
        if not drafts:
            return []
        # Replay the source turns as of this resolver, even if its strongest match never
        # produced a draft or that draft was invalidated by an earlier scan.
        horizon_days = (proactive_policy.DEFAULT_SCAN_WINDOW_HOURS + proactive_policy.ACTION_EXPIRY_HOURS) / 24
        turns = conn.execute(
            f"""SELECT m.id, m.text FROM messages m
                JOIN message_provenance p ON p.message_id=m.id AND p.channel=m.channel
                WHERE m.rowid < :resolver
                  AND julianday(m.created_at) >= (SELECT julianday(created_at) - :days FROM messages WHERE rowid=:resolver)
                  AND m.rowid > COALESCE((SELECT CAST(value AS INTEGER) FROM meta WHERE key='memory_cleared_floor'),0)
                  AND NOT EXISTS (SELECT 1 FROM memory_forgotten_terms f
                                  WHERE f.source_message_id=m.id AND f.through_rowid>=m.rowid)
                  AND p.verified_owner=1 AND p.is_synthetic=0 AND COALESCE(p.memory_eligible,1)=1
                  AND m.channel NOT IN ('inbox','dashboard') AND COALESCE(({_MESSAGE_CONTROL_KIND}), '')=''
                ORDER BY m.rowid""", {'resolver': resolver_rowid, 'days': horizon_days},
        )
        pairs = [(msg['id'], snippet) for msg, snippet in proactive_policy.active_open_loop_sources(turns)]
        matched, _ = proactive_policy.find_uniquely_resolved_candidates(text, pairs)
        return [draft['id'] for draft in drafts if draft['source_id'] in matched]

    def _is_followup_resolved_by_later_turn_conn(self, conn, act):
        evidence_ids = act.get('evidence_ids')
        if act.get('kind') != 'followup_draft' or act.get('source_item_id') or not evidence_ids:
            return False
        for turn in self._later_verified_turns_conn(conn, evidence_ids[0]):
            if proactive_policy.classify_open_loop_resolution(turn['text']):
                if act['id'] in self._resolved_followups_before_rowid(conn, turn['text'], turn['source_order']):
                    return True
        return False

    def invalidate_resolved_followup_drafts_for_text(self, text, *, resolver_message_id, now_iso=None):
        """Invalidate a uniquely matched unconfirmed followup_draft when a verified owner turn cancels/completes it."""
        if not proactive_policy.classify_open_loop_resolution(text):
            return []
        when = now_iso or current_now_iso()
        invalidated = []
        with self.transaction():
            resolver = self.db.execute('SELECT rowid FROM messages WHERE id=?', (resolver_message_id,)).fetchone()
            if resolver is None:
                return []
            matched = self._resolved_followups_before_rowid(self.db, text, resolver[0])
            for aid in sorted(matched):
                self.db.execute(
                    "UPDATE proactive_actions SET status='invalidated', updated_at=? WHERE id=?",
                    (when, aid),
                )
                delivery_fsm.cancel_proactive_deliveries(
                    self.db, lane='normal', reason='followup_resolved', when=when,
                    where_sql='action_id=?', params=(aid,),
                )
                invalidated.append(aid)
        return invalidated

    def downgrade_deferred_research_topic(self, topic_key, *, now_iso=None):
        """Downgrade ready L1 or unsent L2 research actions for topic_key to silent L0 on explicit owner deferral."""
        when = now_iso or current_now_iso()
        if not topic_key:
            return 0
        with self.transaction():
            rows = self.db.execute(
                """SELECT id, tier, status FROM proactive_actions
                   WHERE topic_key=? AND kind='research'
                     AND ((tier='L1' AND status='ready') OR (tier='L2' AND status='pending_delivery'))""",
                (topic_key,),
            ).fetchall()
            changed = 0
            for r in rows:
                if r['status'] == 'pending_delivery':
                    delivery_fsm.cancel_proactive_deliveries(
                        self.db, lane='all', reason='owner_deferred', when=when,
                        where_sql='action_id=?', params=(r['id'],),
                    )
                cur = self.db.execute(
                    "UPDATE proactive_actions SET tier='L0', status='ready', updated_at=? WHERE id=?",
                    (when, r['id']),
                )
                changed += cur.rowcount
            return changed

    def _check_proactive_delivery_eligibility(self, drow, arow, now_sh, *, extra_quiet_zones=None):
        """Re-verify every proactive policy gate immediately before offering or sending a delivery."""
        cfg = self.proactive_config()
        if cfg['level'] != 'balanced' or cfg['max_l2_per_day'] <= 0:
            return False, 'level_not_balanced'
        if arow is None or arow['status'] not in ('pending_delivery', 'ready'):
            return False, 'action_inactive'
        if (drow['status'] in delivery_fsm.PRE_DISPATCH_WATCH_STATES) != (arow['kind'] == 'watch_alert'):
            return False, 'invalid_lane'
        if arow['expires_at'] and now_sh >= proactive_policy.to_shanghai(arow['expires_at']):
            return False, 'expired'
        if arow['source_item_id']:
            try:
                it = self.get_item(arow['source_item_id'])
                if it['status'] not in ('open', 'waiting'):
                    return False, 'source_item_closed'
            except KeyError:
                return False, 'source_item_missing'

        rsi_prof = (
            None if getattr(self, 'tenant_mode', False)
            else (self._active_rsi_profile_conn(self.db) if hasattr(self, '_active_rsi_profile_conn') else None)
        )
        cd_mult = rsi_policy.effective_cooldown_multiplier(rsi_prof) if rsi_prof is not None else 1.0
        if rsi_prof is not None and arow['kind'] in (rsi_prof.get('kind_tier_caps') or {}):
            kind_cap = rsi_policy.effective_kind_cap(rsi_prof, arow['kind'])
            if kind_cap == 'L0':
                return False, 'rsi_kind_cap_l0'
            if kind_cap == 'L1':
                return False, 'rsi_kind_cap_l1'

        try:
            payload = json.loads(arow['payload_json']) if arow['payload_json'] else {}
            if not isinstance(payload, dict):
                payload = {}
        except ValueError:
            payload = {}

        if rsi_prof is not None:
            eff_thresh = rsi_policy.effective_l2_threshold(rsi_prof)
            raw_val = payload.get('value_score')
            if raw_val is None and arow['kind'] == 'watch_alert' and payload.get('materiality_score') is not None:
                try:
                    raw_val = min(1.0, float(payload['materiality_score']) / 100.0)
                except (TypeError, ValueError):
                    raw_val = None
            if raw_val is not None:
                try:
                    if float(raw_val) < eff_thresh:
                        return False, 'rsi_below_l2_threshold'
                except (TypeError, ValueError):
                    pass

        if arow['kind'] == 'watch_alert':
            with self.read_connection() as conn:
                members = conn.execute(
                    'SELECT DISTINCT topic_key FROM proactive_action_members WHERE action_id=?', (arow['id'],)
                ).fetchall()
            member_keys = [m['topic_key'] for m in members] or [drow['topic_key']]
            for mk in member_keys:
                if not self.is_watch_topic_deliverable(mk, now=now_sh, cooldown_multiplier=cd_mult):
                    return False, 'watch_member_invalid'
        else:
            tstate = self.get_proactive_thread(drow['topic_key'])
            if tstate and tstate.get('muted_until') and now_sh < proactive_policy.to_shanghai(tstate['muted_until']):
                return False, 'topic_muted'
            if tstate and tstate.get('last_surfaced_at'):
                elapsed = (now_sh - proactive_policy.to_shanghai(tstate['last_surfaced_at'])).total_seconds()
                if elapsed < proactive_policy.topic_cooldown_seconds(tstate, multiplier=cd_mult):
                    return False, 'topic_cooldown'
        tz_extra = extra_quiet_zones
        if tz_extra is None:
            tz_extra = self._active_travel_zones_conn(self.db, now_sh)
        if proactive_policy.is_in_quiet_hours(now_sh, cfg['quiet_hours'], extra_zones=tz_extra):
            return False, 'quiet_hours'
        if rsi_prof is not None:
            raw_urg = payload.get('urgency')
            if raw_urg is None and arow['kind'] == 'watch_alert' and payload.get('materiality_score') is not None:
                try:
                    raw_urg = min(1.0, float(payload['materiality_score']) / 100.0)
                except (TypeError, ValueError):
                    raw_urg = 0.60
            urg_val = 0.60 if raw_urg is None else raw_urg
            if rsi_policy.is_outside_preferred_active_hours(now_sh, rsi_prof, urgency=urg_val):
                return False, 'rsi_outside_active_hours'
        last_act = self.proactive_last_owner_activity()
        if last_act:
            act_elapsed = (now_sh - proactive_policy.to_shanghai(last_act)).total_seconds()
            if 0 <= act_elapsed < proactive_policy.ACTIVE_CHAT_DEFERRAL_SECONDS:
                return False, 'active_chat_deferral'
        quota = self.proactive_quota_state(now_sh, exclude_reservation_id=drow['id'])
        if quota['in_backoff']:
            return False, 'auto_backoff'
        if quota['day_used'] >= cfg['max_l2_per_day']:
            return False, 'daily_budget'
        if quota['week_used'] >= proactive_commands.MAX_L2_PER_WEEK:
            return False, 'weekly_budget'
        return True, 'eligible'

    def _reserve_proactive_delivery(self, row, now_sh):
        target_status = 'watch_reserved' if row['status'].startswith('watch_') else 'reserved'
        # A reservation carried over midnight must acquire a slot in today's budget.
        if (row['status'] == target_status and row['reserved_at']
                and proactive_policy.to_shanghai(row['reserved_at']).date() == now_sh.date()):
            return dict(row)
        stamp = now_sh.astimezone(timezone.utc).isoformat(timespec='seconds')
        return delivery_fsm.transition_proactive_delivery(
            self.db, row['id'], target_status, operation='reserve', when=stamp, reserved_at=stamp,
        )

    def _handle_ineligible_delivery(self, delivery, action, reason, when):
        """Release a permanent rejection, RSI downgrade, active-chat downgrade, or stale reservation under writer tx."""
        if reason == 'active_chat_deferral' and action is not None and action['status'] == 'pending_delivery':
            reason = 'deferred_to_l1'
            self.db.execute(
                "UPDATE proactive_actions SET tier='L1', status='ready', updated_at=? WHERE id=?",
                (when, action['id']),
            )
        elif reason in ('rsi_kind_cap_l0', 'rsi_kind_cap_l1', 'rsi_below_l2_threshold'):
            target_tier = 'L0' if reason == 'rsi_kind_cap_l0' else 'L1'
            if action is not None and action['status'] == 'pending_delivery':
                self.db.execute(
                    "UPDATE proactive_actions SET tier=?, status='ready', updated_at=? WHERE id=?",
                    (target_tier, when, action['id']),
                )
        elif reason in ('expired', 'source_item_closed', 'source_item_missing', 'topic_muted',
                        'action_inactive', 'watch_member_invalid', 'invalid_lane'):
            self.db.execute(
                "UPDATE proactive_actions SET status=?, updated_at=? WHERE id=? AND status='pending_delivery'",
                ('expired' if reason == 'expired' else 'invalidated', when, delivery['action_id']),
            )
        else:
            # For RSI active-hours deferral, release stale reservation back to pending so it
            # neither holds a ghost quota slot nor dies permanently; keep legacy quiet_hours reservation semantics intact.
            if reason == 'rsi_outside_active_hours' and delivery['status'] in ('reserved', 'watch_reserved'):
                pending_st = 'watch_pending' if delivery['status'] == 'watch_reserved' else 'pending'
                return delivery_fsm.transition_proactive_delivery(
                    self.db, delivery['id'], pending_st, operation='release', when=when, reserved_at=None,
                )
            return delivery
        self.db.execute(
            """UPDATE watch_events SET status='hold_l0', editorial_decision=?, updated_at=?
               WHERE action_id=? AND status='queued_l2'""",
            (reason, when, delivery['action_id']),
        )
        return delivery_fsm.transition_proactive_delivery(
            self.db, delivery['id'], 'cancelled', operation='cancel', when=when, error=reason,
        )

    def get_proactive_delivery_with_action(self, delivery_id):
        """Read-only lookup of a proactive_deliveries row joined with its proactive_actions metadata."""
        with self.read_connection() as conn:
            drow = conn.execute('SELECT * FROM proactive_deliveries WHERE id=?', (delivery_id,)).fetchone()
            if drow is None:
                return None, None
            arow = conn.execute('SELECT * FROM proactive_actions WHERE id=?', (drow['action_id'],)).fetchone()
            return dict(drow), (dict(arow) if arow is not None else None)

    def list_proactive_deliveries_for_outbox(self, *, now=None, route_resolver=None,
                                             filter_connector_id=None, reserve=True, limit=20):
        """Return currently authorized proactive L2 deliveries, filtering by route BEFORE any mutation.

        - Paginates across pre-dispatch rows so one connector's backlog cannot starve another connector's row 21+.
        - Never mutates, cancels, downgrades, or reserves deliveries belonging to another connector or an unbound/rebound IM recipient.
        - When `reserve=False` (read-only preview), returns eligible deliveries without mutating state or burning quota.
        """
        now_sh = proactive_policy.to_shanghai(now)
        now_str = now_sh.astimezone(timezone.utc).isoformat(timespec='seconds')
        cap = max(1, min(int(limit), 50))
        offered = []
        def _scan(conn, *, mutate):
            travel_zones = None
            last_rowid = 0
            while len(offered) < cap:
                rows = conn.execute(
                    """SELECT rowid AS _q_rowid, * FROM proactive_deliveries
                       WHERE status IN ('pending', 'reserved', 'watch_pending', 'watch_reserved')
                         AND rowid > ?
                       ORDER BY rowid ASC LIMIT 50""",
                    (last_rowid,),
                ).fetchall()
                if not rows:
                    break
                if travel_zones is None:
                    travel_zones = self._active_travel_zones_conn(conn, now_sh)
                for row in rows:
                    last_rowid = int(row['_q_rowid'])
                    drow = dict(row)
                    drow.pop('_q_rowid', None)
                    arow = conn.execute('SELECT * FROM proactive_actions WHERE id=?', (drow['action_id'],)).fetchone()
                    target = None
                    if route_resolver is not None:
                        target = route_resolver(arow, drow)
                        if target is None:
                            # Hold unroutable/rebound IM-derived delivery untouched (zero leak, zero quota burn).
                            continue
                        if filter_connector_id and target.get('connector_id') != filter_connector_id:
                            # Foreign connector row: skip WITHOUT mutating delivery, action, or Watch event.
                            continue
                    ok, reason = self._check_proactive_delivery_eligibility(
                        drow, arow, now_sh, extra_quiet_zones=travel_zones,
                    )
                    if not ok:
                        if mutate:
                            self._handle_ineligible_delivery(drow, arow, reason, now_str)
                        continue
                    item = dict(self._reserve_proactive_delivery(drow, now_sh)) if mutate else dict(drow)
                    item['action_kind'] = arow['kind']
                    if target is not None:
                        item['_route_target'] = target
                    offered.append(item)
                    if len(offered) >= cap:
                        break

        if reserve:
            with self.transaction():
                _scan(self.db, mutate=True)
        else:
            with self.read_connection() as conn:
                _scan(conn, mutate=False)
        return offered

    def authorize_proactive_delivery(self, delivery_id, *, now=None, reserve=True,
                                     connector_id=None, recipient_id=None, route_resolver=None):
        """Final backend authorization recheck invoked right before transmit; atomically records the winning attempt."""
        now_sh = proactive_policy.to_shanghai(now)
        now_str = now_sh.astimezone(timezone.utc).isoformat(timespec='seconds')
        with self.transaction():
            drow = self.db.execute('SELECT * FROM proactive_deliveries WHERE id=?', (delivery_id,)).fetchone()
            if drow is None:
                return None
            arow = self.db.execute('SELECT * FROM proactive_actions WHERE id=?', (drow['action_id'],)).fetchone()
            target = None
            if route_resolver is not None:
                target = route_resolver(arow, drow)
                if target is None:
                    return {'delivery': dict(drow), 'active': False, 'reason': 'no_recipient', 'target': None, 'attempt_id': ''}
                if connector_id and target.get('connector_id') != connector_id:
                    return {'delivery': dict(drow), 'active': False, 'reason': 'route_mismatch', 'target': None, 'attempt_id': ''}
            if not reserve:
                return {'delivery': dict(drow), 'active': False, 'reason': 'no_recipient', 'target': target, 'attempt_id': ''}
            if drow['status'] not in delivery_fsm.PRE_DISPATCH_STATES:
                return {'delivery': dict(drow), 'active': False, 'reason': f'status_{drow["status"]}', 'target': target, 'attempt_id': ''}
            travel_zones = self._active_travel_zones_conn(self.db, now_sh)
            ok, reason = self._check_proactive_delivery_eligibility(drow, arow, now_sh, extra_quiet_zones=travel_zones)
            attempt_id = ''
            if ok:
                # Permanently mark dispatched AND record winning send attempt identity atomically!
                disp_st = 'watch_dispatched' if drow['status'].startswith('watch_') else 'dispatched'
                res_at = drow['reserved_at'] or now_str
                if proactive_policy.to_shanghai(res_at).date() != now_sh.date():
                    res_at = now_str
                eff_cid = target['connector_id'] if target else (connector_id or None)
                eff_recip = target['bound_sender_id'] if target else (recipient_id or None)
                attempt_id = 'att-' + uid()
                drow = delivery_fsm.transition_proactive_delivery(
                    self.db, drow['id'], disp_st, operation='authorize', when=now_str,
                    reserved_at=res_at, authorized_at=now_str,
                    dispatch_connector_id=eff_cid,
                    dispatch_recipient_id=eff_recip,
                    dispatch_attempt_id=attempt_id,
                )
            else:
                drow = self._handle_ineligible_delivery(drow, arow, reason, now_str)
            return {'delivery': dict(drow), 'active': ok, 'reason': reason, 'target': target, 'attempt_id': attempt_id}

    def mark_proactive_delivery(self, delivery_id, status, error=None, *, now_iso_val=None,
                                connector_id=None, attempt_id=None, require_dispatched=False):
        """Commit terminal delivery ACK atomically via the central FSM, reconciling confirm-before-sent engagement."""
        if status not in delivery_fsm.TERMINAL_DELIVERY_STATES:
            raise ValueError('发送结果必须是 sent、failed、blocked 或 uncertain')
        if status != 'sent':
            error = string(error, 'error', 1000)
        when = now_iso_val or current_now_iso()
        with self.transaction():
            drow = self.db.execute('SELECT * FROM proactive_deliveries WHERE id=?', (delivery_id,)).fetchone()
            if drow is None:
                raise KeyError('发送记录不存在')
            persisted_cid = drow['dispatch_connector_id'] or ''
            persisted_att = drow['dispatch_attempt_id'] or ''
            if require_dispatched:
                if not connector_id:
                    raise PermissionError('确认主动推送回执必须提供有效的 connector_id')
                if persisted_cid and connector_id != persisted_cid:
                    raise PermissionError(f'连接器 {connector_id} 无权确认由 {persisted_cid} 派发的推送 {delivery_id}')
                if persisted_att and attempt_id != persisted_att:
                    raise PermissionError(f'发送尝试标识不匹配，拒绝确认推送 {delivery_id}')
                if drow['status'] in delivery_fsm.PRE_DISPATCH_STATES and status in ('sent', 'uncertain'):
                    raise PermissionError(f'推送 {delivery_id} 尚未通过发送前授权，拒绝直接标记 {status}')
                if drow['status'] == 'cancelled' and not persisted_cid and status in ('sent', 'uncertain'):
                    raise PermissionError(f'推送 {delivery_id} 已取消且从未派发，拒绝标记 {status}')
                if drow['status'] in delivery_fsm.TERMINAL_DELIVERY_STATES and not persisted_cid and drow['status'] != status:
                    raise PermissionError(f'连接器 {connector_id} 无权覆盖推送 {delivery_id} 的终态')
            elif connector_id and persisted_cid and connector_id != persisted_cid:
                raise PermissionError(f'连接器 {connector_id} 无权确认由 {persisted_cid} 派发的推送 {delivery_id}')
            if drow['status'] in delivery_fsm.TERMINAL_DELIVERY_STATES:
                if drow['status'] == status:
                    return dict(drow)
                delivery_fsm.validate_delivery_transition(drow['status'], status, operation='settle')
            arow = self.db.execute(
                'SELECT status, engaged_at FROM proactive_actions WHERE id=?', (drow['action_id'],)
            ).fetchone()
            sent_at = when if status == 'sent' else drow['sent_at']
            reserved_at = drow['reserved_at'] or (when if status in ('sent', 'uncertain') else None)
            authorized_at = drow['authorized_at'] or (reserved_at if status in ('sent', 'uncertain') else None)
            # Reconcile prior explicit confirmation so confirm-before-ACK and ACK-before-confirm produce identical backoff.
            engaged_at = UNSET
            if status == 'sent' and not drow['engaged_at'] and arow is not None:
                if arow['engaged_at'] or arow['status'] == 'consumed':
                    engaged_at = arow['engaged_at'] or when
            updated = delivery_fsm.transition_proactive_delivery(
                self.db,
                delivery_id,
                status,
                operation='settle',
                when=when,
                error=(None if status == 'sent' else error),
                reserved_at=reserved_at,
                authorized_at=authorized_at,
                sent_at=sent_at,
                engaged_at=engaged_at,
            )
            if status == 'sent':
                self.db.execute(
                    """UPDATE proactive_actions SET status='surfaced', surfaced_at=?, updated_at=?
                       WHERE id=? AND status IN ('ready','pending_delivery')""",
                    (when, when, drow['action_id']),
                )
                self._mark_proactive_topics_surfaced(drow['action_id'], drow['topic_key'], when)
                self.db.execute(
                    """UPDATE watch_events SET status='delivered', updated_at=? WHERE action_id=?
                       AND (status IN ('queued_l2','hold_l0') OR (status='drop' AND editorial_decision='topic_removed'))""",
                    (when, drow['action_id']),
                )
            elif status == 'uncertain':
                self.db.execute(
                    """UPDATE watch_events SET status='hold_l0', editorial_decision='delivery_uncertain',
                       updated_at=? WHERE action_id=? AND status='queued_l2'""", (when, drow['action_id']),
                )
                # Retain conservative reservation; never auto-resend; do NOT start non-response ignore clock!
                self.db.execute(
                    """UPDATE proactive_actions SET status='surfaced', updated_at=?
                       WHERE id=? AND status IN ('ready','pending_delivery')""",
                    (when, drow['action_id']),
                )
            else:
                self.db.execute(
                    "UPDATE proactive_actions SET status='invalidated', updated_at=? WHERE id=? AND status='pending_delivery'",
                    (when, drow['action_id']),
                )
                self.db.execute(
                    "UPDATE watch_events SET status='hold_l0', editorial_decision=?, updated_at=? WHERE action_id=? AND status='queued_l2'",
                    (f'delivery_{status}', when, drow['action_id']),
                )
            return updated

    def advisory_plan_cancelled(self, advisory):
        payload = advisory.get('payload') or {}
        if payload.get('advisory_type') not in ('schedule_overlap', 'passport_validity'):
            return False
        evidence = advisory.get('evidence_ids') or []
        if not evidence:
            return False
        with self.read_connection() as conn:
            return any(proactive_policy.advisory_plan_cancelled(payload, turn['text'], turn['created_at'])
                       for turn in self._later_verified_turns_conn(conn, evidence[0]))

    def invalidate_cancelled_advisories(self, now_iso):
        with self.transaction():
            rows = self.db.execute(
                """SELECT * FROM proactive_actions WHERE kind='local_advisory' AND status IN ('ready','surfaced')
                   AND (expires_at IS NULL OR proactive_after(expires_at, ?))""", (now_iso,)
            ).fetchall()
            for row in rows:
                if self.advisory_plan_cancelled(self._proactive_action_row(row)):
                    # A fresh commitment to the same trip may later reuse its destination/date key.
                    self.db.execute(
                        """UPDATE proactive_actions SET status='invalidated', updated_at=?,
                           dedupe_key=dedupe_key || ':cancelled:' || id WHERE id=?""", (now_iso, row['id'])
                    )

    def _proactive_context_eligible(self, act, now_sh):
        with self.read_connection() as conn:
            if act['expires_at'] and now_sh >= proactive_policy.to_shanghai(act['expires_at']):
                return False
            if act['kind'] == 'followup_draft':
                if self._followup_sibling_already_handled(act):
                    return False
                if act['source_item_id'] and not self.is_stuck_task_eligible(act['source_item_id'], now=now_sh):
                    return False
                if not act['source_item_id'] and self._is_followup_resolved_by_later_turn_conn(conn, act):
                    return False
            elif act['kind'] == 'local_advisory':
                adv_type = str((act.get('payload') or {}).get('advisory_type') or '')
                pl = act.get('payload') or {}
                if self.advisory_plan_cancelled(act):
                    return False
                if adv_type == 'schedule_overlap':
                    if not act['source_item_id']:
                        return False
                    irow = conn.execute(
                        "SELECT title, due_at, status FROM items WHERE id=?", (act['source_item_id'],)
                    ).fetchone()
                    if (irow is None or irow['status'] not in ('open', 'waiting')
                            or (pl.get('expected_item_title') and irow['title'] != pl['expected_item_title'])
                            or (pl.get('expected_item_due_at') is not None and (irow['due_at'] or '') != (pl['expected_item_due_at'] or ''))):
                        return False
                elif adv_type == 'passport_validity':
                    if not self.memory_enabled():
                        return False
                    mid = str(pl.get('memory_id') or '')
                    mrow = conn.execute(
                        "SELECT updated_at FROM memories WHERE id=? AND superseded='0'", (mid,)
                    ).fetchone() if mid else None
                    if mrow is None or (mrow['updated_at'] or '') != str(pl.get('expected_memory_updated_at') or ''):
                        return False
                elif adv_type == 'inbox_reference_prep':
                    if act['source_item_id']:
                        irow = conn.execute(
                            "SELECT status FROM items WHERE id=?", (act['source_item_id'],)
                        ).fetchone()
                        if irow is None or irow['status'] not in ('open', 'waiting'):
                            return False
                    inb_ids = [str(x) for x in (pl.get('inbox_ids') or []) if x]
                    if len(inb_ids) < 2:
                        return False
                    try:
                        q_marks = ','.join('?' for _ in inb_ids)
                        found = conn.execute(
                            f'SELECT COUNT(*) FROM inbox_entries WHERE id IN ({q_marks})', tuple(inb_ids)
                        ).fetchone()[0]
                        if int(found) < len(inb_ids):
                            return False
                    except sqlite3.OperationalError:
                        return False
            elif act['source_item_id'] and not conn.execute(
                "SELECT 1 FROM items WHERE id=? AND status IN ('open','waiting')", (act['source_item_id'],)
            ).fetchone():
                return False
            if act['kind'] == 'watch_alert':
                members = conn.execute(
                    'SELECT DISTINCT topic_key FROM proactive_action_members WHERE action_id=?', (act['id'],)
                ).fetchall()
                member_keys = [m['topic_key'] for m in members] or [act['topic_key']]
                for mk in member_keys:
                    if not self.is_watch_topic_deliverable(mk, now=now_sh):
                        return False
            elif act['kind'] == 'watch_suggest':
                if self.get_watch_topic(act['topic_key']) is not None:
                    return False
            thread = self.get_proactive_thread(act['topic_key'])
            if thread and thread['muted_until'] and now_sh < proactive_policy.to_shanghai(thread['muted_until']):
                return False
            payload = act['payload']
            if act['kind'] == 'remember_auto':
                return self.memory_enabled() and conn.execute(
                    """SELECT 1 FROM proactive_memory_effects e JOIN memories m ON m.id=e.memory_id
                       WHERE e.action_id=? AND e.memory_id=? AND e.undone=0 AND m.superseded='0'
                         AND m.text=e.memory_text AND m.updated_at=e.memory_updated_at
                         AND m.kind IN ('proactive_inferred', 'learned')""",
                    (act['id'], payload.get('memory_id')),
                ).fetchone() is not None
            if act['kind'] == 'remember_draft':
                fact = personal.make_fact(payload.get('fact_text', ''), payload.get('topic'))
                source_id = payload.get('source_message_id')
                if self._is_memory_excluded_or_forgotten_conn(
                    conn, fact.text, fact.topic, source_id, require_verified_provenance=True,
                    require_completed_source=True,
                ):
                    return False
                probe = self._classify_memory_candidate(conn, fact, source_message_id=source_id)
                return self._remember_draft_target_current(conn, act, probe)
            if act['kind'] == 'memory_hygiene':
                if not self.memory_enabled():
                    return False
                tid = str(payload.get('target_memory_id') or '').strip()
                trow = conn.execute("SELECT text, updated_at FROM memories WHERE id=? AND superseded='0'", (tid,)).fetchone() if tid else None
                if (trow is None or trow['text'] != str(payload.get('expected_text') or '')
                        or (trow['updated_at'] or '') != str(payload.get('expected_updated_at') or '')):
                    return False
                if payload.get('hygiene_type') == 'overlap_review':
                    oid = str(payload.get('overlap_memory_id') or '').strip()
                    orow = conn.execute("SELECT text, updated_at FROM memories WHERE id=? AND superseded='0'", (oid,)).fetchone() if oid else None
                    if (orow is None
                            or (payload.get('expected_overlap_text') and orow['text'] != payload.get('expected_overlap_text'))
                            or (payload.get('expected_overlap_updated_at') and (orow['updated_at'] or '') != payload.get('expected_overlap_updated_at'))):
                        return False
                return True
            return True

    @staticmethod
    def _im_channel_allows_chat(source_channel, current_channel):
        src = (source_channel or '').strip()
        if src.startswith('wechat:') or src.startswith('im:'):
            return bool(current_channel) and current_channel == src
        return True

    def lookup_proactive_chat_context(self, text, channel, *, now=None, skip_if_contended=True):
        """Fast (<2ms) read-only WAL lookup of relevant L0 briefs and at-most-one L1 nudge."""
        with self.read_connection(blocking=not skip_if_contended) as conn:
            if conn is None:
                return {'briefs': [], 'nudge': None, 'skipped_contended': True}
            cfg = self.proactive_config()
            if cfg['level'] == 'off':
                return {'briefs': [], 'nudge': None, 'skipped_contended': False}
            now_sh = proactive_policy.to_shanghai(now)
            rows = conn.execute(
                """SELECT * FROM proactive_actions
                   WHERE status='ready' AND tier IN ('L0', 'L1')
                     AND (expires_at IS NULL OR proactive_after(expires_at, ?))
                   ORDER BY seq DESC LIMIT 20""",
                (now_sh.isoformat(),),
            ).fetchall()
            if not rows:
                return {'briefs': [], 'nudge': None, 'skipped_contended': False}
            q_kws = set(k.casefold() for k in personal.extract_keywords(text or '', 'other') if len(k) >= 2)
            q_norm = personal.normalized(text or '')
            # Pre-compute any open followup_draft resolved by the current incoming turn itself (never surface on cancel turn!).
            resolved_now = set()
            if text and proactive_policy.classify_open_loop_resolution(text):
                fu_pairs = [
                    (r['id'], f"{r['title']} {r['result_text']}")
                    for r in rows if r['kind'] == 'followup_draft' and not (r['source_item_id'] or '')
                ]
                if fu_pairs:
                    resolved_now, _ = proactive_policy.find_uniquely_resolved_candidates(text, fu_pairs)
            briefs = []
            best_nudge = None
            best_score = 0.0
            rsi_prof = (
                None if getattr(self, 'tenant_mode', False)
                else (self._active_rsi_profile_conn(conn) if hasattr(self, '_active_rsi_profile_conn') else None)
            )
            for row in rows:
                act = self._proactive_action_row(row)
                if not self._im_channel_allows_chat(act.get('source_channel') or '', channel):
                    continue
                if act['id'] in resolved_now:
                    continue
                if not self._proactive_context_eligible(act, now_sh):
                    continue
                # Relevance match against user's current turn (unrelated chat receives ZERO nudge!)
                act_kws = set(k.casefold() for k in personal.extract_keywords(f"{act['title']} {act['result_text'][:200]}", 'other') if len(k) >= 2)
                overlap = len(q_kws & act_kws)
                raw_parts = [p for p in act['topic_key'].replace(':', '|').split('|') if len(p) >= 2 and p != 'watch']
                if act['topic_key'].startswith('watch:'):
                    wt = self.get_watch_topic(act['topic_key'], now=now_sh)
                    if wt:
                        raw_parts.extend([wt['display_name'], *wt['aliases']])
                topic_hit = any(personal.normalized(tok) in q_norm for tok in raw_parts if len(personal.normalized(tok)) >= 2)
                score = overlap + (2.0 if topic_hit else 0.0)
                if score <= 0:
                    continue
                if act['kind'] == 'research' and len(briefs) < 2:
                    briefs.append({
                        'id': act['id'],
                        'title': act['title'],
                        'summary': (act.get('payload') or {}).get('summary') or act['result_text'][:300],
                        'sources': (act.get('payload') or {}).get('sources') or [],
                    })
                l1_capped_l0 = (rsi_prof is not None and rsi_policy.effective_kind_cap(rsi_prof, act['kind']) == 'L0')
                if act['tier'] == 'L1' and not l1_capped_l0 and score > best_score:
                    best_score = score
                    best_nudge = act
            return {'briefs': briefs, 'nudge': best_nudge, 'skipped_contended': False}

    def consume_proactive_nudge(self, action_id, *, channel=None, now_iso=None):
        """Atomically consume a ready L1 nudge inside Agent.chat's result_transaction (single consumer!)."""
        when = now_iso or current_now_iso()
        with self.transaction():
            row = self.db.execute(
                "SELECT * FROM proactive_actions WHERE id=? AND status='ready' AND tier='L1'", (action_id,)
            ).fetchone()
            if row is None or self.proactive_config()['level'] == 'off':
                return None
            act = self._proactive_action_row(row)
            if channel is not None and not self._im_channel_allows_chat(act.get('source_channel') or '', channel):
                return None
            if not getattr(self, 'tenant_mode', False) and hasattr(self, '_active_rsi_profile_conn'):
                if rsi_policy.effective_kind_cap(self._active_rsi_profile_conn(self.db), act['kind']) == 'L0':
                    return None
            if not self._proactive_context_eligible(act, proactive_policy.to_shanghai(when)):
                return None
            self.db.execute(
                "UPDATE proactive_actions SET status='surfaced', surfaced_at=?, updated_at=? WHERE id=? AND status='ready' AND tier='L1'",
                (when, when, action_id),
            )
            self._invalidate_sibling_followup_duplicates(act, when)
            self._mark_proactive_topics_surfaced(action_id, act['topic_key'], when)
            if act['kind'] == 'watch_alert':
                self.db.execute(
                    """UPDATE watch_events SET status='delivered', updated_at=?
                       WHERE action_id=? AND status IN ('hold_l0','queued_l2')""", (when, action_id),
                )
            return self.get_proactive_action(action_id)

    def record_proactive_engagement(self, text, channel, *, now=None):
        """Detect attributable owner reply to a recent sent L2 push and mark it engaged."""
        now_sh = proactive_policy.to_shanghai(now)
        now_str = now_sh.astimezone(timezone.utc).isoformat(timespec='seconds')
        cutoff = now_sh - timedelta(hours=48)
        q_kws = set(k.casefold() for k in personal.extract_keywords(text or '', 'other') if len(k) >= 2)
        q_norm = personal.normalized(text or '')
        if not q_kws and len(q_norm) < 4:
            return False
        with self.transaction():
            rows = self.db.execute(
                """SELECT d.id AS delivery_id, d.action_id, d.topic_key, d.sent_at,
                          d.dispatch_connector_id, d.dispatch_recipient_id,
                          a.title, a.result_text, a.source_channel
                   FROM proactive_deliveries d
                   JOIN proactive_actions a ON a.id = d.action_id
                   WHERE d.status='sent' AND d.engaged_at IS NULL AND d.sent_at IS NOT NULL AND a.status='surfaced'
                   ORDER BY julianday(d.sent_at) DESC, d.rowid DESC""",
            )
            for r in rows:
                # Constrain delivery-specific engagement attribution to the exact dispatched channel/recipient when recorded.
                dcid = (r['dispatch_connector_id'] or '').strip()
                drecip = (r['dispatch_recipient_id'] or '').strip()
                if dcid and drecip:
                    h = hashlib.sha256(drecip.encode('utf-8')).hexdigest()
                    expected_ch = ('wechat:' + h) if dcid == 'wechat' else f'im:{dcid}:{h}'
                    if channel and channel != expected_ch:
                        continue
                elif r['source_channel'] and (r['source_channel'].startswith('wechat:') or r['source_channel'].startswith('im:')):
                    if channel and channel != r['source_channel']:
                        continue
                sent = proactive_policy.to_shanghai(r['sent_at'])
                if sent < cutoff:
                    break
                if sent > now_sh:
                    continue
                act_kws = set(k.casefold() for k in personal.extract_keywords(f"{r['title']} {r['result_text'][:200]}", 'other') if len(k) >= 2)
                member_rows = self.db.execute(
                    'SELECT DISTINCT topic_key FROM proactive_action_members WHERE action_id=?', (r['action_id'],)
                ).fetchall()
                all_tkeys = list(dict.fromkeys([r['topic_key'], *(m['topic_key'] for m in member_rows)]))
                topic_tokens = []
                for tk in all_tkeys:
                    topic_tokens.extend(p for p in tk.replace(':', '|').split('|') if len(p) >= 2 and p != 'watch')
                    if tk.startswith('watch:'):
                        wt = self.get_watch_topic(tk, now=now_sh)
                        if wt:
                            topic_tokens.extend([wt['display_name'], *wt['aliases']])
                topic_hit = any(personal.normalized(tok) in q_norm for tok in topic_tokens if len(personal.normalized(tok)) >= 2)
                if (q_kws & act_kws) or topic_hit:
                    self.db.execute('UPDATE proactive_deliveries SET engaged_at=?, updated_at=? WHERE id=?', (now_str, now_str, r['delivery_id']))
                    self.db.execute("UPDATE proactive_actions SET engaged_at=?, status='consumed', updated_at=? WHERE id=?", (now_str, now_str, r['action_id']))
                    for tk in all_tkeys:
                        self.db.execute('UPDATE proactive_threads SET ignored_streak=0, updated_at=? WHERE topic_key=?', (now_str, tk))
                    return True
        return False

    def proactive_state(self, *, now=None, scheduler_active=False):
        """Redacted status view for /proactive and GET /api/proactive/state (single WAL snapshot)."""
        now_sh = proactive_policy.to_shanghai(now)
        with self.read_connection():
            cfg = self.proactive_config()
            quota = self.proactive_quota_state(now_sh)
            threads = self.list_proactive_threads(limit=10, now=now_sh)
            actions = []
            for a in self.list_proactive_actions(limit=15):
                title, detail = a['title'], a['result_text'][:400]
                if a['kind'] == 'local_advisory' and (
                    cfg['level'] == 'off' or a['status'] not in ('ready', 'surfaced')
                    or not self._proactive_context_eligible(a, now_sh)
                ):
                    title, detail = '本地提示', ''
                actions.append({
                    'id': a['id'], 'topic_key': a['topic_key'], 'kind': a['kind'],
                    'tier': a['tier'], 'status': a['status'], 'title': title,
                    'result_text': detail, 'created_at': a['created_at'],
                    'surfaced_at': a.get('surfaced_at'), 'expires_at': a.get('expires_at'),
                })
            last_run = self.latest_proactive_run()
            last_owner = self.proactive_last_owner_activity()
        return {
            'config': cfg,
            'quota': quota,
            'scheduler_active': bool(scheduler_active),
            'last_owner_activity_at': last_owner,
            'last_run': {
                'trigger': last_run['trigger'],
                'status': last_run['status'],
                'reason': last_run['reason'],
                'completed_at': last_run['completed_at'],
            } if last_run else None,
            'threads': threads,
            'actions': actions,
        }
