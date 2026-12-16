"""Domain repository: ItemsRepository."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
import hashlib
import json
import re

from . import memory as personal
from . import proactive_commands
from . import proactive_policy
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
    chat_text,
    clean_optional_string,
    compute_next_routine_run,
    current_now_iso as now_iso,
    iso,
    string,
    strings,
    uid,
)


_BRIEFING_SLOT_META_PREFIX = 'briefing_slot:'


def _canonical_routine_slot(scheduled_for):
    try:
        return iso(scheduled_for)
    except (ValueError, OverflowError):
        return None


def _routine_clock(time_hm):
    # The existing HH:MM validator accepts Unicode decimal digits in the units positions.
    if isinstance(time_hm, str) and not time_hm.isascii():
        return re.sub(r'\d', lambda m: str(int(m[0])), time_hm)
    return time_hm


def _routine_slot_key(schedule, time_hm, weekday=None, day_of_month=None):
    eff_weekday = weekday if schedule == 'weekly' else None
    eff_dom = day_of_month if schedule == 'monthly' else None
    return (schedule, _routine_clock(time_hm), eff_weekday, eff_dom)


class ItemsRepository:
    def ingest(self, channel, message_id, text):
        channel = string(channel, 'channel', 160)
        message_id = string(message_id, 'message_id', 200)
        text = chat_text(text)
        with self.transaction():
            existing = self.db.execute('SELECT * FROM messages WHERE channel=? AND external_id=?', (channel, message_id)).fetchone()
            if existing:
                if existing['text'] != text:
                    raise ValueError('相同 message_id 不能用于不同内容')
                result = dict(existing)
                result['result'] = json.loads(result['result']) if result['result'] else None
                return result, True
            data = {'id': uid(), 'channel': channel, 'external_id': message_id, 'text': text, 'created_at': now_iso(), 'result': None}
            self.db.execute('INSERT INTO messages VALUES (:id,:channel,:external_id,:text,:created_at,:result)', data)
            return data, False

    def finish(self, message_id, result):
        with self.transaction():
            self.db.execute('UPDATE messages SET result=? WHERE id=?', (json.dumps(result, ensure_ascii=False), message_id))

    def message_result(self, message_id):
        with self.read_connection() as conn:
            row = conn.execute('SELECT result FROM messages WHERE id=?', (message_id,)).fetchone()
        return json.loads(row['result']) if row and row['result'] else None

    def _source(self, source_message_id):
        if not self.db.execute('SELECT 1 FROM messages WHERE id=?', (source_message_id,)).fetchone():
            raise ValueError('原始消息不存在')

    def _item(self, row):
        if row is None:
            raise KeyError('事项不存在')
        item = dict(row)
        item['facts'] = json.loads(item['facts'])
        item['suggestions'] = json.loads(item['suggestions'])
        return item

    def get_item(self, item_id, history=True):
        with self.read_connection() as conn:
            item = self._item(conn.execute('SELECT * FROM items WHERE id=?', (item_id,)).fetchone())
            source = conn.execute('SELECT text,channel,external_id FROM messages WHERE id=?', (item['source_message_id'],)).fetchone()
            item['original_text'] = source['text']
            item['source_channel'] = source['channel']
            if history:
                item['history'] = [dict(r) for r in conn.execute('SELECT * FROM events WHERE item_id=? ORDER BY created_at,rowid', (item_id,))]
                for event in item['history']:
                    event['snapshot'] = json.loads(event['snapshot'])
            return item

    def list_items(self, history=False, limit=None, *, status=None):
        with self.read_connection() as conn:
            sql = '''SELECT i.*, m.text AS original_text, m.channel AS source_channel
                FROM items i JOIN messages m ON m.id=i.source_message_id'''
            params = []
            if status is not None:
                sql += ' WHERE i.status=?'
                params.append(status)
            sql += ' ORDER BY i.created_at DESC, i.rowid DESC'
            if limit is not None:
                sql += ' LIMIT ?'
                params.append(int(limit))
            items = [self._item(r) for r in conn.execute(sql, params).fetchall()]
            if history and items:
                by_item = {item['id']: [] for item in items}
                placeholders = ','.join('?' for _ in by_item)
                for row in conn.execute(
                    f'SELECT * FROM events WHERE item_id IN ({placeholders}) ORDER BY created_at, rowid',
                    tuple(by_item),
                ):
                    event = dict(row)
                    event['snapshot'] = json.loads(event['snapshot'])
                    by_item[event['item_id']].append(event)
                for item in items:
                    item['history'] = by_item[item['id']]
            return items

    def _event(self, item_id, source, text):
        snapshot = self.get_item(item_id, history=False)
        self.db.execute('INSERT INTO events VALUES (?,?,?,?,?,?)',
                        (uid(), item_id, source, text, json.dumps(snapshot, ensure_ascii=False), now_iso()))

    def create_item(self, source_message_id, title, type='task', facts=None, suggestions=None,
                    next_action='', status='open', due_at=None, next_followup=None):
        title = string(title, 'title', 160)
        next_action = string(next_action, 'next_action', 1000, True)
        if type not in KINDS or status not in STATUSES:
            raise ValueError('事项类型或状态不支持')
        facts = strings([] if facts is None else facts, 'facts')
        suggestions = strings([] if suggestions is None else suggestions, 'suggestions')
        due_at, next_followup = iso(due_at), iso(next_followup)
        if status in {'done', 'paused'}:
            next_followup = None
        with self.transaction():
            self._source(source_message_id)
            item_id, when = uid(), now_iso()
            self.db.execute('INSERT INTO items VALUES (?,?,?,?,?,?,?,?,?,?,?,?)',
                (item_id, type, title, status, json.dumps(facts, ensure_ascii=False), json.dumps(suggestions, ensure_ascii=False),
                 next_action, due_at, next_followup, source_message_id, when, when))
            self._event(item_id, source_message_id, '记录事项')
            return self.get_item(item_id)

    def update_item(self, item_id, source_message_id, progress, status=UNSET, next_action=UNSET,
                    due_at=UNSET, next_followup=UNSET, add_facts=None, add_suggestions=None, title=UNSET):
        progress = string(progress, 'progress', 4000)
        facts = strings([] if add_facts is None else add_facts, 'add_facts')
        suggestions = strings([] if add_suggestions is None else add_suggestions, 'add_suggestions')
        with self.transaction():
            self._source(source_message_id)
            old = self.get_item(item_id)
            status = old['status'] if status is UNSET else status
            if status not in STATUSES:
                raise ValueError('事项状态不支持')
            next_action = old['next_action'] if next_action is UNSET else string(next_action, 'next_action', 1000, True)
            title = old['title'] if title is UNSET else string(title, 'title', 160)
            due_at = old['due_at'] if due_at is UNSET else iso(due_at)
            next_followup = old['next_followup'] if next_followup is UNSET else iso(next_followup)
            if status in {'done', 'paused'}:
                next_followup = None
            self.db.execute('UPDATE items SET title=?,status=?,facts=?,suggestions=?,next_action=?,due_at=?,next_followup=?,updated_at=? WHERE id=?',
                (title, status, json.dumps(old['facts'] + facts, ensure_ascii=False), json.dumps(old['suggestions'] + suggestions, ensure_ascii=False),
                 next_action, due_at, next_followup, now_iso(), item_id))
            self._event(item_id, source_message_id, progress)
            for delivery in self.db.execute("SELECT * FROM outbox WHERE item_id=? AND status='queued'", (item_id,)).fetchall():
                if status in {'done', 'paused'} or delivery['scheduled_for'] != next_followup:
                    self._delivery_event(delivery['id'], 'blocked', '事项已停止跟进或改期')
            return self.get_item(item_id)

    def history(self, limit=100):
        with self.read_connection() as conn:
            rows = conn.execute(
                f"""SELECT id, text, created_at, channel, result FROM messages
                   WHERE CASE ({_MESSAGE_CONTROL_KIND})
                        WHEN 'help' THEN 0
                        WHEN 'bind_required' THEN NOT is_help_text(text)
                        ELSE 1 END
                   ORDER BY created_at DESC, rowid DESC LIMIT ?""",
                (limit,),
            ).fetchall()
            history = []
            for row in reversed(rows):
                history.append({'id': row['id'], 'role': 'user', 'text': row['text'], 'created_at': row['created_at'], 'channel': row['channel']})
                try:
                    result = json.loads(row['result']) if row['result'] else None
                except (ValueError, TypeError):
                    result = None
                if isinstance(result, dict):
                    history.append({'id': row['id'] + '-reply', 'role': 'assistant', 'text': result.get('reply', ''),
                                    'mode': result.get('mode', 'demo'), 'created_at': row['created_at'], 'channel': row['channel']})
            return history

    def item_deliveries(self, item_id, limit=20):
        with self.read_connection() as conn:
            rows = conn.execute(
                'SELECT * FROM outbox WHERE item_id=? ORDER BY scheduled_for DESC, rowid DESC LIMIT ?',
                (item_id, int(limit)),
            ).fetchall()
            return [dict(r) for r in rows]

    def recent_sent_reminder(self, within_seconds=1800, now=None, *, channel=None):
        ref = now if now is not None else datetime.now(timezone.utc)
        if isinstance(ref, str):
            ref = datetime.fromisoformat(ref.replace('Z', '+00:00'))
        cutoff = (ref.astimezone(timezone.utc) - timedelta(seconds=within_seconds)).isoformat(timespec='seconds')
        with self.read_connection() as conn:
            if channel:
                row = conn.execute('''SELECT i.*, m.text AS original_text, m.channel AS source_channel
                    FROM outbox o
                    JOIN items i ON i.id=o.item_id
                    JOIN messages m ON m.id=i.source_message_id
                    WHERE o.status='sent' AND o.updated_at>=? AND i.status IN ('open','waiting')
                      AND m.channel=?
                    ORDER BY o.updated_at DESC, o.rowid DESC LIMIT 1''', (cutoff, str(channel))).fetchone()
            else:
                row = conn.execute('''SELECT i.*, m.text AS original_text, m.channel AS source_channel
                    FROM outbox o
                    JOIN items i ON i.id=o.item_id
                    JOIN messages m ON m.id=i.source_message_id
                    WHERE o.status='sent' AND o.updated_at>=? AND i.status IN ('open','waiting')
                    ORDER BY o.updated_at DESC, o.rowid DESC LIMIT 1''', (cutoff,)).fetchone()
            return self._item(row) if row else None

    def _routine(self, row):
        if row is None:
            raise KeyError('例行提醒不存在')
        data = dict(row)
        data['enabled'] = bool(data['enabled'])
        return data

    def list_routines(self):
        with self.read_connection() as conn:
            rows = conn.execute('SELECT * FROM routines ORDER BY enabled DESC, time_hm ASC, created_at ASC').fetchall()
            return [self._routine(r) for r in rows]

    def get_routine(self, routine_id):
        with self.read_connection() as conn:
            return self._routine(conn.execute('SELECT * FROM routines WHERE id=?', (routine_id,)).fetchone())

    def _find_matching_enabled_briefing(self, conn, schedule, time_hm, weekday=None, day_of_month=None, *, exclude_id=None):
        slot = _routine_slot_key(schedule, time_hm, weekday, day_of_month)
        rows = conn.execute(
            """SELECT * FROM routines
               WHERE kind='briefing' AND enabled=1 AND schedule=? AND (time_hm=? OR time_hm GLOB '*[^0-9:]*')
                 AND weekday IS ? AND day_of_month IS ? AND id IS NOT ?
               ORDER BY created_at, id""",
            (*slot, exclude_id),
        )
        return next((self._routine(row) for row in rows if _routine_clock(row['time_hm']) == slot[1]), None)

    def find_enabled_briefing_slot(self, schedule, time_hm, weekday=None, day_of_month=None, *, exclude_id=None):
        with self.read_connection() as conn:
            return self._find_matching_enabled_briefing(
                conn, schedule, time_hm, weekday=weekday, day_of_month=day_of_month, exclude_id=exclude_id,
            )

    @staticmethod
    def _routine_slot_occupied(conn, scheduled_for, *, exclude_id=None, reminder_id=None):
        # Narrow the indexed ranges to the possible local dates. Use Store.iso for
        # exact comparisons because SQLite datetime() misses offsets such as +0800.
        slot = _canonical_routine_slot(scheduled_for)
        if slot is None:
            return True
        params = {'slot': slot, 'prefix': _BRIEFING_SLOT_META_PREFIX, 'exclude': exclude_id, 'rid': reminder_id}
        if reminder_id is None:
            tombstones = conn.execute(
                """SELECT substr(key, length(:prefix) + 1) FROM meta
                   WHERE key >= :prefix || date(:slot, '-1 day') AND key < :prefix || date(:slot, '+2 days')""",
                params,
            )
            if any(_canonical_routine_slot(row[0]) == slot for row in tombstones):
                return True
        source = "routine_id IN (SELECT id FROM routines WHERE kind='briefing')" if reminder_id is None else "routine_id=:rid"
        candidates = conn.execute(
            f"""SELECT scheduled_for FROM routine_deliveries
                WHERE {source} AND id IS NOT :exclude AND scheduled_for >= date(:slot, '-1 day')
                  AND scheduled_for < date(:slot, '+2 days')""",
            params,
        )
        return any(_canonical_routine_slot(row[0]) == slot for row in candidates)

    def routine_delivery_slot_eligible(self, delivery_row, routine, *, conn=None):
        """Legacy duplicates fail closed. Never replace or renumber an in-flight ID."""
        if routine['kind'] != 'briefing':
            return True
        if conn is None:
            with self.read_connection() as read_conn:
                return self.routine_delivery_slot_eligible(delivery_row, routine, conn=read_conn)
        return not self._routine_slot_occupied(
            conn, delivery_row['scheduled_for'], exclude_id=delivery_row['id'],
        )

    def create_routine(self, source_message_id, kind, title, schedule, time_hm, weekday=None, day_of_month=None, enabled=True, now=None):
        if kind not in ROUTINE_KINDS:
            raise ValueError('例行类型仅支持 briefing 或 reminder')
        title = string(title, 'title', 160)
        enabled_flag = 1 if enabled else 0
        computed_next = compute_next_routine_run(
            schedule, time_hm, weekday=weekday, day_of_month=day_of_month, after=now,
        )
        time_hm = _routine_clock(time_hm)
        next_run = computed_next if enabled_flag else None
        with self.transaction():
            self._source(source_message_id)
            if kind == 'briefing' and enabled_flag:
                existing = self._find_matching_enabled_briefing(
                    self.db, schedule, time_hm, weekday=weekday, day_of_month=day_of_month,
                )
                if existing is not None:
                    return existing
            routine_id, when = 'rtn-' + uid(), now_iso()
            self.db.execute(
                '''INSERT INTO routines(id,kind,title,schedule,weekday,day_of_month,time_hm,enabled,
                   next_run_at,last_run_at,source_message_id,created_at,updated_at)
                   VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)''',
                (routine_id, kind, title, schedule, weekday, day_of_month, time_hm, enabled_flag, next_run, None,
                 source_message_id, when, when),
            )
            return self.get_routine(routine_id)

    def update_routine(self, routine_id, title=UNSET, schedule=UNSET, time_hm=UNSET,
                       weekday=UNSET, day_of_month=UNSET, enabled=UNSET, now=None):
        with self.transaction():
            old = self.get_routine(routine_id)
            new_title = old['title'] if title is UNSET else string(title, 'title', 160)
            new_schedule = old['schedule'] if schedule is UNSET else schedule
            new_time = old['time_hm'] if time_hm is UNSET else time_hm
            if weekday is UNSET:
                new_weekday = old['weekday'] if new_schedule == 'weekly' else None
            else:
                new_weekday = weekday
            if day_of_month is UNSET:
                new_dom = old.get('day_of_month') if new_schedule == 'monthly' else None
            else:
                new_dom = day_of_month
            new_enabled = old['enabled'] if enabled is UNSET else bool(enabled)
            computed_next = compute_next_routine_run(
                new_schedule, new_time, weekday=new_weekday, day_of_month=new_dom, after=now,
            )
            new_time = _routine_clock(new_time)
            old_slot = _routine_slot_key(old['schedule'], old['time_hm'], old['weekday'], old.get('day_of_month'))
            new_slot = _routine_slot_key(new_schedule, new_time, new_weekday, new_dom)
            # An unchanged enabled slot introduces no new collision, even on a legacy duplicate.
            if old['kind'] == 'briefing' and new_enabled and (not old['enabled'] or old_slot != new_slot):
                conflict = self._find_matching_enabled_briefing(
                    self.db, new_schedule, new_time, weekday=new_weekday, day_of_month=new_dom,
                    exclude_id=routine_id,
                )
                if conflict is not None:
                    raise ValueError('该档期已有启用的本地待办简报')
            if not new_enabled:
                next_run = None
            elif old['enabled'] and old_slot == new_slot and old.get('next_run_at'):
                next_run = old['next_run_at']
            else:
                next_run = computed_next
            self.db.execute(
                'UPDATE routines SET title=?,schedule=?,weekday=?,day_of_month=?,time_hm=?,enabled=?,next_run_at=?,updated_at=? WHERE id=?',
                (new_title, new_schedule, new_weekday, new_dom, new_time, 1 if new_enabled else 0, next_run, now_iso(), routine_id),
            )
            if not new_enabled:
                self.db.execute(
                    "UPDATE routine_deliveries SET status='blocked',error=?,updated_at=? WHERE routine_id=? AND status='queued'",
                    ('例行提醒已暂停', now_iso(), routine_id),
                )
            return self.get_routine(routine_id)

    def delete_routine(self, routine_id):
        with self.transaction():
            routine = self.get_routine(routine_id)
            if routine['kind'] == 'briefing':
                rows = self.db.execute(
                    'SELECT DISTINCT scheduled_for FROM routine_deliveries WHERE routine_id=?',
                    (routine_id,),
                ).fetchall()
                for row in rows:
                    canon = _canonical_routine_slot(row['scheduled_for'])
                    if canon:
                        self.db.execute(
                            'INSERT OR REPLACE INTO meta(key, value) VALUES (?, ?)',
                            (_BRIEFING_SLOT_META_PREFIX + canon, '1'),
                        )
            self.db.execute('DELETE FROM routines WHERE id=?', (routine_id,))

    def get_message(self, message_id):
        with self.read_connection() as conn:
            row = conn.execute('SELECT * FROM messages WHERE id=?', (message_id,)).fetchone()
            if row is None:
                return None
            return {**dict(row), 'result': json.loads(row['result']) if row['result'] else None}

    def recent_completed_turns(self, channel, before_message_id, *, limit=10, is_excluded=None):
        """Return up to `limit` most recent completed turns before `before_message_id` in chronological order."""
        limit = max(0, int(limit))
        if limit == 0:
            return []
        with self.read_connection() as conn:
            cur = conn.execute('SELECT rowid FROM messages WHERE id=?', (before_message_id,)).fetchone()
            if cur is None:
                return []
            rows = conn.execute(
                '''SELECT m.id, m.text, m.created_at, m.result
                   FROM messages m
                   LEFT JOIN feedback f ON f.source_message_id = m.id
                   WHERE m.channel=? AND m.rowid < ? AND m.result IS NOT NULL AND f.id IS NULL
                   ORDER BY m.rowid DESC''',
                (channel, cur['rowid']),
            )
            collected = []
            for row in rows:
                try:
                    result = json.loads(row['result'])
                except (ValueError, TypeError):
                    continue
                if not isinstance(result, dict):
                    continue
                reply = result.get('reply')
                if not isinstance(reply, str) or not reply.strip():
                    continue
                if result.get('control_turn'):
                    continue
                if is_excluded is not None and is_excluded(row['text'], result):
                    continue
                raw_mod = result.get('modality')
                turn_entry = {
                    'message_id': row['id'],
                    'user': row['text'],
                    'assistant': reply,
                    'created_at': row['created_at'],
                    'mode': str(result.get('mode') or 'demo'),
                    'modality': raw_mod if raw_mod in TURN_MODALITIES else 'text',
                }
                if isinstance(result.get('objects'), list) and result['objects']:
                    turn_entry['objects'] = result['objects']
                collected.append(turn_entry)
                if len(collected) >= limit:
                    break
            collected.reverse()
            return collected

    def add_feedback(self, source_message_id, note, harness='default'):
        note = string(note, 'note', 500)
        harness = string(harness or 'default', 'harness', 64)
        with self.transaction():
            self._source(source_message_id)
            fid, when = 'fb-' + uid(), now_iso()
            self.db.execute(
                '''INSERT INTO feedback(id,note,harness,status,source_message_id,created_at,context_turn_count)
                   VALUES (?,?,?,?,?,?,?)''',
                (fid, note, harness, 'open', source_message_id, when, None),
            )
            row = self.db.execute(
                '''SELECT id,note,harness,status,source_message_id,created_at,context_turn_count
                   FROM feedback WHERE id=?''',
                (fid,),
            ).fetchone()
            return dict(row)

    def add_feedback_case(self, source_message_id, note, turns, *, harness='default', channel='',
                          truncated=False, redacted=False, max_snapshot_bytes=49152):
        note = string(note, 'note', 500)
        harness = string(harness or 'default', 'harness', 64)
        channel = string(channel or '', 'channel', 200, empty=True)
        if not isinstance(turns, list):
            raise ValueError('turns 必须是列表')
        if max_snapshot_bytes < 2:
            raise ValueError('快照字节上限至少为 2（空数组）')
        # Measure the exact JSON that will be stored, including its new turn numbers.
        for removed in range(len(turns) + 1):
            packed_turns = [dict(turn, turn=i) for i, turn in enumerate(turns[removed:], 1)]
            serialized = json.dumps(packed_turns, ensure_ascii=False, separators=(',', ':'))
            if len(serialized.encode('utf-8')) <= max_snapshot_bytes:
                break
        snap_truncated = truncated or removed > 0
        with self.transaction():
            self._source(source_message_id)
            fid, when = 'fb-' + uid(), now_iso()
            self.db.execute(
                '''INSERT INTO feedback(id,note,harness,status,source_message_id,created_at,context_turn_count)
                   VALUES (?,?,?,?,?,?,?)''',
                (fid, note, harness, 'open', source_message_id, when, len(packed_turns)),
            )
            self.db.execute(
                '''INSERT INTO feedback_snapshots(feedback_id,version,channel,turns,truncated,redacted,created_at)
                   VALUES (?,?,?,?,?,?,?)''',
                (fid, 1, channel, serialized, 1 if snap_truncated else 0, 1 if redacted else 0, when),
            )
            return self.get_feedback(fid)

    def list_feedback(self, limit=50, *, channel=None, cases_only=False):
        with self.read_connection() as conn:
            clauses, params = [], []
            join = ''
            if channel is not None:
                join = ' JOIN messages m ON m.id = f.source_message_id'
                clauses.append('m.channel = ?')
                params.append(channel)
            if cases_only:
                clauses.append('f.context_turn_count IS NOT NULL AND f.status = ?')
                params.append('open')
            where = (' WHERE ' + ' AND '.join(clauses)) if clauses else ''
            params.append(int(limit))
            rows = conn.execute(
                f'''SELECT f.id, f.note, f.harness, f.status, f.source_message_id, f.created_at, f.context_turn_count
                    FROM feedback f{join}{where}
                    ORDER BY f.created_at DESC, f.rowid DESC LIMIT ?''',
                params,
            ).fetchall()
            return [dict(r) for r in rows]

    def get_feedback(self, feedback_id):
        with self.read_connection() as conn:
            row = conn.execute(
                '''SELECT f.id, f.note, f.harness, f.status, f.source_message_id, f.created_at, f.context_turn_count,
                          s.version AS snapshot_version, s.channel AS snapshot_channel, s.turns AS snapshot_turns,
                          s.truncated AS snapshot_truncated, s.redacted AS snapshot_redacted
                   FROM feedback f
                   LEFT JOIN feedback_snapshots s ON s.feedback_id = f.id
                   WHERE f.id=?''',
                (feedback_id,),
            ).fetchone()
            if row is None:
                raise KeyError('反馈记录不存在')
            turns = []
            if row['snapshot_turns']:
                try:
                    decoded = json.loads(row['snapshot_turns'])
                    if isinstance(decoded, list):
                        turns = decoded
                except ValueError:
                    turns = []
            return {
                'id': row['id'],
                'note': row['note'],
                'harness': row['harness'],
                'status': row['status'],
                'source_message_id': row['source_message_id'],
                'created_at': row['created_at'],
                'context_turn_count': row['context_turn_count'],
                'channel': row['snapshot_channel'] or '',
                'turns': turns,
                'truncated': bool(row['snapshot_truncated']),
                'redacted': bool(row['snapshot_redacted']),
            }

    def delete_feedback(self, feedback_id):
        with self.transaction():
            row = self.db.execute('SELECT id FROM feedback WHERE id=?', (feedback_id,)).fetchone()
            if not row:
                raise KeyError('反馈记录不存在')
            self.db.execute('DELETE FROM feedback WHERE id=?', (feedback_id,))

    def briefing_text(self, now=None):
        ref = now if now is not None else datetime.now(LOCAL_ZONE)
        if isinstance(ref, str):
            ref = datetime.fromisoformat(ref.replace('Z', '+00:00')).astimezone(LOCAL_ZONE)
        else:
            ref = ref.astimezone(LOCAL_ZONE)
        end_of_day = datetime(ref.year, ref.month, ref.day, 23, 59, 59, tzinfo=LOCAL_ZONE).astimezone(timezone.utc).isoformat(timespec='seconds')
        ref_utc = ref.astimezone(timezone.utc).isoformat(timespec='seconds')
        with self.read_connection():
            open_items = [i for i in self.list_items() if i['status'] in {'open', 'waiting'}]
        overdue = [i for i in open_items if i['next_followup'] and i['next_followup'] <= ref_utc]
        today = [i for i in open_items if i['next_followup'] and ref_utc < i['next_followup'] <= end_of_day]
        waiting = [i for i in open_items if i['status'] == 'waiting' and i not in overdue and i not in today]
        lines = [f'例行简报（{ref.strftime("%m月%d日")}）：']
        if overdue:
            lines.append('· 待补跟进（%d）：' % len(overdue) + '；'.join(i['title'] for i in overdue[:5]))
        if today:
            lines.append('· 今日待跟进（%d）：' % len(today) + '；'.join(
                f"{i['title']}({datetime.fromisoformat(i['next_followup']).astimezone(LOCAL_ZONE).strftime('%H:%M')})"
                for i in today[:5]
            ))
        if waiting:
            lines.append('· 等待对方（%d）：' % len(waiting) + '；'.join(i['title'] for i in waiting[:4]))
        if len(lines) == 1:
            lines.append('今天暂无到期或超期待办，轻松安排即可。')
        return '\n'.join(lines)

    def due(self, now=None):
        when = iso(now) if now is not None else now_iso()
        with self.read_connection() as conn:
            rows = conn.execute('''SELECT i.*, m.text AS original_text, m.channel AS source_channel
                FROM items i JOIN messages m ON m.id=i.source_message_id
                WHERE i.status IN ('open','waiting')
                AND i.next_followup IS NOT NULL AND i.next_followup<=?
                AND NOT EXISTS(SELECT 1 FROM outbox o WHERE o.item_id=i.id AND o.scheduled_for=i.next_followup AND o.status='sent')
                ORDER BY i.next_followup''', (when,)).fetchall()
            return [self._item(r) for r in rows]

    def queue_due(self, now=None):
        when_iso = iso(now) if now is not None else now_iso()
        with self.transaction():
            for item in self.due(when_iso):
                existing = self.db.execute('SELECT 1 FROM outbox WHERE item_id=? AND scheduled_for=?', (item['id'], item['next_followup'])).fetchone()
                if existing:
                    continue
                message = '跟进一下「%s」：现在进展怎样？' % item['title']
                if item['next_action']:
                    message += '\n上次的下一步：' + item['next_action']
                delivery_id, when = uid(), now_iso()
                self.db.execute('INSERT INTO outbox VALUES (?,?,?,?,?,?,?,?)',
                    (delivery_id, item['id'], item['next_followup'], message, 'queued', None, when, when))
                self.db.execute('INSERT INTO delivery_events VALUES (?,?,?,?,?)', (uid(), delivery_id, 'queued', None, when))
            candidates = self.db.execute(
                '''SELECT * FROM routines
                   WHERE enabled=1 AND next_run_at < date(?, '+2 days')''',
                (when_iso,),
            )
            due_routines = [
                (slot, row) for row in candidates
                if (slot := _canonical_routine_slot(row['next_run_at'])) and slot <= when_iso
            ]
            due_routines.sort(key=lambda entry: (entry[0], entry[1]['created_at'], entry[1]['id']))
            for scheduled_for, row in due_routines:
                routine = self._routine(row)
                next_run = compute_next_routine_run(
                    routine['schedule'], routine['time_hm'], weekday=routine['weekday'],
                    day_of_month=routine.get('day_of_month'), after=when_iso,
                )
                self.db.execute(
                    'UPDATE routines SET last_run_at=?,next_run_at=?,updated_at=? WHERE id=?',
                    (scheduled_for, next_run, now_iso(), routine['id']),
                )
                is_briefing = routine['kind'] == 'briefing'
                if self._routine_slot_occupied(self.db, scheduled_for, reminder_id=None if is_briefing else routine['id']):
                    continue
                message = (self.briefing_text(when_iso) if is_briefing
                           else '例行提醒「%s」：到时间处理或跟进一下。' % routine['title'])
                now_stamp = now_iso()
                self.db.execute(
                    'INSERT INTO routine_deliveries VALUES (?,?,?,?,?,?,?,?)',
                    ('rt-' + uid(), routine['id'], scheduled_for, message, 'queued', None, now_stamp, now_stamp),
                )
            return self.list_outbox()

    def list_outbox(self, status=None):
        with self.read_connection() as conn:
            if status is not None:
                if status not in {'queued', 'sent', 'failed', 'blocked', 'uncertain'}:
                    raise ValueError('发送状态不支持')
                rows = conn.execute('SELECT * FROM outbox WHERE status=? ORDER BY scheduled_for,rowid', (status,))
            else:
                rows = conn.execute('SELECT * FROM outbox ORDER BY created_at DESC,rowid DESC LIMIT 100')
            return [dict(r) for r in rows]

    def list_routine_deliveries(self, status=None):
        with self.read_connection() as conn:
            if status is not None:
                if status not in {'queued', 'sent', 'failed', 'blocked', 'uncertain'}:
                    raise ValueError('发送状态不支持')
                rows = conn.execute('SELECT * FROM routine_deliveries WHERE status=? ORDER BY scheduled_for,rowid', (status,))
            else:
                rows = conn.execute('SELECT * FROM routine_deliveries ORDER BY created_at DESC,rowid DESC LIMIT 50')
            return [dict(r) for r in rows]

    def enqueue_system_notification(self, source_type, source_id, text, *, dedupe_key=None):
        source_type = string(source_type, 'source_type', 60)
        source_id = string(source_id, 'source_id', 80)
        text = string(text, '通知内容', 4000)
        key = clean_optional_string(dedupe_key, 'dedupe_key', 160) or None
        with self.transaction():
            if key:
                existing = self.db.execute('SELECT * FROM system_notifications WHERE dedupe_key=?', (key,)).fetchone()
                if existing is not None:
                    return dict(existing)
            when = now_iso()
            nid = 'sn-' + uid()
            self.db.execute(
                'INSERT INTO system_notifications VALUES (?,?,?,?,?,?,?,?,?,?)',
                (nid, source_type, source_id, key, when, text, 'queued', None, when, when),
            )
            return dict(self.db.execute('SELECT * FROM system_notifications WHERE id=?', (nid,)).fetchone())

    def list_system_notifications(self, status=None, limit=50):
        with self.read_connection() as conn:
            if status is not None:
                if status not in {'queued', 'sent', 'failed', 'blocked', 'uncertain'}:
                    raise ValueError('发送状态不支持')
                rows = conn.execute(
                    'SELECT * FROM system_notifications WHERE status=? ORDER BY scheduled_for,rowid LIMIT ?',
                    (status, max(1, min(int(limit), 200))),
                )
            else:
                rows = conn.execute(
                    'SELECT * FROM system_notifications ORDER BY created_at DESC,rowid DESC LIMIT ?',
                    (max(1, min(int(limit), 200)),),
                )
            return [dict(r) for r in rows]

    def iter_queued_system_notifications(self, *, page_size=200):
        """Yield queued system notifications in keyset-paginated batches over read_connection()."""
        batch_cap = max(1, min(int(page_size), 500))
        last_rowid = 0
        while True:
            with self.read_connection() as conn:
                rows = conn.execute(
                    """SELECT rowid AS queue_rowid, * FROM system_notifications
                       WHERE status='queued' AND rowid > ?
                       ORDER BY rowid ASC LIMIT ?""",
                    (last_rowid, batch_cap),
                ).fetchall()
            if not rows:
                break
            for r in rows:
                notice = dict(r)
                last_rowid = int(notice.pop('queue_rowid'))
                yield notice

    def _delivery_event(self, delivery_id, status, error):
        when = now_iso()
        self.db.execute('UPDATE outbox SET status=?,error=?,updated_at=? WHERE id=?', (status, error, when, delivery_id))
        self.db.execute('INSERT INTO delivery_events VALUES (?,?,?,?,?)', (uid(), delivery_id, status, error, when))

    def mark_delivery(self, delivery_id, status, error=None, *, connector_id=None, attempt_id=None, require_dispatched=False):
        if isinstance(delivery_id, str) and delivery_id.startswith('proact-'):
            return self.mark_proactive_delivery(
                delivery_id, status, error,
                connector_id=connector_id, attempt_id=attempt_id, require_dispatched=require_dispatched,
            )
        if status not in {'sent', 'failed', 'blocked', 'uncertain'}:
            raise ValueError('发送结果必须是 sent、failed、blocked 或 uncertain')
        if status != 'sent':
            error = string(error, 'error', 1000)
        with self.transaction():
            row = self.db.execute('SELECT * FROM outbox WHERE id=?', (delivery_id,)).fetchone()
            if row is not None:
                if row['status'] != 'queued':
                    if row['status'] == status:
                        return dict(row)
                    raise ValueError('仅待发送记录可以标记发送结果')
                item = self.get_item(row['item_id'])
                if status == 'sent' and (item['status'] not in {'open', 'waiting'} or item['next_followup'] != row['scheduled_for']):
                    raise ValueError('已失效的跟进不能标记已发送')
                self._delivery_event(delivery_id, status, None if status == 'sent' else error)
                return dict(self.db.execute('SELECT * FROM outbox WHERE id=?', (delivery_id,)).fetchone())
            rrow = self.db.execute('SELECT * FROM routine_deliveries WHERE id=?', (delivery_id,)).fetchone()
            if rrow is not None:
                if rrow['status'] != 'queued':
                    if rrow['status'] == status:
                        return dict(rrow)
                    raise ValueError('仅待发送记录可以标记发送结果')
                self.db.execute(
                    'UPDATE routine_deliveries SET status=?,error=?,updated_at=? WHERE id=?',
                    (status, None if status == 'sent' else error, now_iso(), delivery_id),
                )
                return dict(self.db.execute('SELECT * FROM routine_deliveries WHERE id=?', (delivery_id,)).fetchone())
            srow = self.db.execute('SELECT * FROM system_notifications WHERE id=?', (delivery_id,)).fetchone()
            if srow is None:
                raise KeyError('发送记录不存在')
            if srow['status'] != 'queued':
                if srow['status'] == status:
                    return dict(srow)
                # Narrow idempotent ACK exception for in-flight MOA progress notifications superseded
                # atomically by a newer stage or terminal state (preserves blocked/moa_progress_superseded).
                if (
                    srow['status'] == 'blocked'
                    and srow['error'] == 'moa_progress_superseded'
                    and srow['source_type'] == 'moa_job'
                    and srow['dedupe_key'] in (
                        f"moa_progress:{srow['source_id']}:delegating",
                        f"moa_progress:{srow['source_id']}:synthesizing",
                    )
                ):
                    return dict(srow)
                raise ValueError('仅待发送记录可以标记发送结果')
            self.db.execute(
                'UPDATE system_notifications SET status=?,error=?,updated_at=? WHERE id=?',
                (status, None if status == 'sent' else error, now_iso(), delivery_id),
            )
            return dict(self.db.execute('SELECT * FROM system_notifications WHERE id=?', (delivery_id,)).fetchone())
