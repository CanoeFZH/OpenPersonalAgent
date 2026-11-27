"""SQLite storage for a single authenticated owner; no network or model execution."""
import calendar
import hashlib
import json
import os
import re
import sqlite3
import threading
import uuid
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from zoneinfo import ZoneInfo

from . import memory as personal

UNSET = object()
STATUSES = {'open', 'waiting', 'paused', 'done'}
KINDS = {'task', 'note', 'idea'}
ROUTINE_KINDS = {'briefing', 'reminder'}
ROUTINE_SCHEDULES = {'daily', 'weekdays', 'weekly', 'monthly'}
TURN_MODALITIES = {'text', 'voice', 'image', 'file'}
LOCAL_ZONE = ZoneInfo('Asia/Shanghai')


def compute_next_routine_run(schedule, time_hm, weekday=None, day_of_month=None, after=None):
    """Compute the next strictly future UTC ISO timestamp for a Beijing-time routine."""
    if schedule not in ROUTINE_SCHEDULES:
        raise ValueError('周期类型仅支持 daily、weekdays、weekly 或 monthly')
    if not isinstance(time_hm, str) or not re.fullmatch(r'([01]\d|2[0-3]):[0-5]\d', time_hm):
        raise ValueError('例行时间格式必须为 HH:MM（00:00–23:59）')
    if schedule == 'weekly':
        if type(weekday) is not int or not 0 <= weekday <= 6:
            raise ValueError('每周例行需要指定星期（0=周一 … 6=周日）')
        if day_of_month is not None:
            raise ValueError('仅每月例行支持指定日期')
    elif schedule == 'monthly':
        if type(day_of_month) is not int or not 1 <= day_of_month <= 31:
            raise ValueError('每月例行需要指定日期（1–31）')
        if weekday is not None:
            raise ValueError('仅每周例行支持指定星期')
    else:
        if weekday is not None:
            raise ValueError('仅每周例行支持指定星期')
        if day_of_month is not None:
            raise ValueError('仅每月例行支持指定日期')
    hour, minute = (int(part) for part in time_hm.split(':'))
    if after is None:
        ref = datetime.fromisoformat(now_iso()).astimezone(LOCAL_ZONE)
    elif isinstance(after, str):
        ref = datetime.fromisoformat(after.replace('Z', '+00:00')).astimezone(LOCAL_ZONE)
    else:
        ref = after.astimezone(LOCAL_ZONE)
    if schedule == 'monthly':
        year, month = ref.year, ref.month
        for _ in range(3):
            last_day = calendar.monthrange(year, month)[1]
            day = min(day_of_month, last_day)
            candidate = datetime(year, month, day, hour, minute, 0, tzinfo=LOCAL_ZONE)
            if candidate > ref:
                return candidate.astimezone(timezone.utc).isoformat(timespec='seconds')
            month += 1
            if month > 12:
                month = 1
                year += 1
        raise ValueError('无法计算下次执行时间')
    for offset in range(0, 9):
        candidate_date = ref.date() + timedelta(days=offset)
        if schedule == 'weekdays' and candidate_date.weekday() >= 5:
            continue
        if schedule == 'weekly' and candidate_date.weekday() != weekday:
            continue
        candidate = datetime(candidate_date.year, candidate_date.month, candidate_date.day,
                             hour, minute, 0, tzinfo=LOCAL_ZONE)
        if candidate > ref:
            return candidate.astimezone(timezone.utc).isoformat(timespec='seconds')
    raise ValueError('无法计算下次执行时间')


def now_iso():
    return datetime.now(timezone.utc).isoformat(timespec='seconds')


def iso(value):
    if value is None:
        return None
    if not isinstance(value, str):
        raise ValueError('时间必须为含时区的 ISO8601 字符串')
    try:
        parsed = datetime.fromisoformat(value.replace('Z', '+00:00'))
    except ValueError:
        raise ValueError('时间格式不正确')
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise ValueError('时间必须包含时区')
    return parsed.astimezone(timezone.utc).isoformat(timespec='seconds')


def string(value, name, limit=4000, empty=False):
    if not isinstance(value, str) or len(value) > limit or (not empty and not value.strip()):
        raise ValueError('%s 必须是%s不超过 %s 字符的文本' % (name, '' if empty else '非空、', limit))
    return value.strip()


def clean_optional_string(value, name, limit=4000):
    if value is None:
        return ''
    return string(value, name, limit, empty=True)


def strings(value, name, limit=30):
    if not isinstance(value, list) or len(value) > limit:
        raise ValueError('%s 必须为最多 %s 条的文本列表' % (name, limit))
    return [string(v, name, 1000) for v in value]


def uid():
    return uuid.uuid4().hex


class Store:
    def __init__(self, path, owner='local-owner'):
        self.owner = string(owner, 'owner', 200)
        is_memory = str(path) == ':memory:'
        path = Path(path)
        self.path = None if is_memory else path.resolve()
        if not is_memory:
            path.parent.mkdir(parents=True, exist_ok=True)
        self.lock = threading.RLock()
        self.depth = 0
        self._mem_locks_guard = threading.Lock()
        self._mem_locks = {}
        self.db = sqlite3.connect(str(path), check_same_thread=False, isolation_level=None)
        self.db.row_factory = sqlite3.Row
        self.db.execute('PRAGMA foreign_keys=ON')
        self.db.execute('PRAGMA journal_mode=WAL')
        self.db.execute('PRAGMA busy_timeout=5000')
        self.db.executescript('''
        CREATE TABLE IF NOT EXISTS meta(key TEXT PRIMARY KEY,value TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS messages(id TEXT PRIMARY KEY,channel TEXT NOT NULL,external_id TEXT NOT NULL,
          text TEXT NOT NULL,created_at TEXT NOT NULL,result TEXT,UNIQUE(channel,external_id));
        CREATE TABLE IF NOT EXISTS items(id TEXT PRIMARY KEY,type TEXT NOT NULL,title TEXT NOT NULL,status TEXT NOT NULL,
          facts TEXT NOT NULL,suggestions TEXT NOT NULL,next_action TEXT NOT NULL,due_at TEXT,next_followup TEXT,
          source_message_id TEXT NOT NULL REFERENCES messages(id),created_at TEXT NOT NULL,updated_at TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS events(id TEXT PRIMARY KEY,item_id TEXT NOT NULL REFERENCES items(id),
          source_message_id TEXT NOT NULL REFERENCES messages(id),text TEXT NOT NULL,snapshot TEXT NOT NULL,created_at TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS memories(id TEXT PRIMARY KEY,text TEXT NOT NULL,
          source_message_id TEXT NOT NULL REFERENCES messages(id),created_at TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS outbox(id TEXT PRIMARY KEY,item_id TEXT NOT NULL REFERENCES items(id),
          scheduled_for TEXT NOT NULL,text TEXT NOT NULL,status TEXT NOT NULL,error TEXT,created_at TEXT NOT NULL,updated_at TEXT NOT NULL,
          UNIQUE(item_id,scheduled_for));
        CREATE TABLE IF NOT EXISTS delivery_events(id TEXT PRIMARY KEY,outbox_id TEXT NOT NULL REFERENCES outbox(id),
          status TEXT NOT NULL,error TEXT,created_at TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS routines(id TEXT PRIMARY KEY,kind TEXT NOT NULL,title TEXT NOT NULL,
          schedule TEXT NOT NULL,weekday INTEGER,day_of_month INTEGER,time_hm TEXT NOT NULL,enabled INTEGER NOT NULL DEFAULT 1,
          next_run_at TEXT,last_run_at TEXT,source_message_id TEXT NOT NULL REFERENCES messages(id),
          created_at TEXT NOT NULL,updated_at TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS routine_deliveries(id TEXT PRIMARY KEY,
          routine_id TEXT NOT NULL REFERENCES routines(id) ON DELETE CASCADE,
          scheduled_for TEXT NOT NULL,text TEXT NOT NULL,status TEXT NOT NULL,error TEXT,
          created_at TEXT NOT NULL,updated_at TEXT NOT NULL,UNIQUE(routine_id,scheduled_for));
        CREATE TABLE IF NOT EXISTS feedback(id TEXT PRIMARY KEY,note TEXT NOT NULL,
          harness TEXT NOT NULL,status TEXT NOT NULL DEFAULT 'open',
          source_message_id TEXT NOT NULL REFERENCES messages(id),created_at TEXT NOT NULL,
          context_turn_count INTEGER);
        CREATE TABLE IF NOT EXISTS feedback_snapshots(
          feedback_id TEXT PRIMARY KEY REFERENCES feedback(id) ON DELETE CASCADE,
          version INTEGER NOT NULL DEFAULT 1,
          channel TEXT NOT NULL,
          turns TEXT NOT NULL,
          truncated INTEGER NOT NULL DEFAULT 0,
          redacted INTEGER NOT NULL DEFAULT 0,
          created_at TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS channel_objects(
          id TEXT PRIMARY KEY,
          channel TEXT NOT NULL,
          parent_message_id TEXT NOT NULL,
          seq INTEGER NOT NULL,
          kind TEXT NOT NULL,
          object_ref TEXT NOT NULL,
          message_id TEXT REFERENCES messages(id),
          filename TEXT,
          parse_status TEXT,
          extracted_chars INTEGER,
          preview TEXT,
          summary_json TEXT NOT NULL,
          created_at TEXT NOT NULL,
          UNIQUE(channel, parent_message_id, seq, kind));
        CREATE INDEX IF NOT EXISTS idx_channel_objects_lookup
          ON channel_objects(channel, kind, parent_message_id, seq);
        CREATE TABLE IF NOT EXISTS multimodal_dispatches(
          scope TEXT NOT NULL,
          dispatch_key TEXT NOT NULL,
          fingerprint TEXT NOT NULL,
          status TEXT NOT NULL,
          result_json TEXT,
          error TEXT,
          updated_at TEXT NOT NULL,
          PRIMARY KEY(scope, dispatch_key));
        CREATE TABLE IF NOT EXISTS feature_jobs(
          id TEXT PRIMARY KEY,
          seq INTEGER NOT NULL UNIQUE,
          message_id TEXT UNIQUE,
          channel TEXT NOT NULL,
          request_text TEXT NOT NULL,
          status TEXT NOT NULL,
          stage TEXT NOT NULL DEFAULT 'queued',
          branch_name TEXT NOT NULL DEFAULT '',
          base_sha TEXT NOT NULL DEFAULT '',
          head_sha TEXT NOT NULL DEFAULT '',
          pr_number INTEGER,
          pr_url TEXT NOT NULL DEFAULT '',
          summary TEXT NOT NULL DEFAULT '',
          changed_files_json TEXT NOT NULL DEFAULT '[]',
          diff_stat TEXT NOT NULL DEFAULT '',
          regression_summary TEXT NOT NULL DEFAULT '',
          deploy_result TEXT NOT NULL DEFAULT '',
          error TEXT NOT NULL DEFAULT '',
          diagnostic_log TEXT NOT NULL DEFAULT '',
          cancel_requested INTEGER NOT NULL DEFAULT 0,
          created_at TEXT NOT NULL,
          updated_at TEXT NOT NULL,
          started_at TEXT,
          finished_at TEXT,
          deployed_at TEXT);
        CREATE TABLE IF NOT EXISTS diag_requests(
          id TEXT PRIMARY KEY,
          job_id TEXT NOT NULL DEFAULT '',
          status TEXT NOT NULL,
          result_text TEXT NOT NULL DEFAULT '',
          created_at TEXT NOT NULL,
          updated_at TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS moa_jobs(
          id TEXT PRIMARY KEY,
          seq INTEGER NOT NULL UNIQUE,
          message_id TEXT UNIQUE,
          channel TEXT NOT NULL,
          request_text TEXT NOT NULL,
          trigger_source TEXT NOT NULL DEFAULT 'command',
          mode TEXT NOT NULL DEFAULT 'subagents',
          engine TEXT NOT NULL DEFAULT 'antigravity',
          claim_token TEXT NOT NULL DEFAULT '',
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
          finished_at TEXT);
        CREATE TABLE IF NOT EXISTS system_notifications(
          id TEXT PRIMARY KEY,
          source_type TEXT NOT NULL,
          source_id TEXT NOT NULL,
          dedupe_key TEXT UNIQUE,
          scheduled_for TEXT NOT NULL,
          text TEXT NOT NULL,
          status TEXT NOT NULL,
          error TEXT,
          created_at TEXT NOT NULL,
          updated_at TEXT NOT NULL);
        CREATE INDEX IF NOT EXISTS system_notifications_queue ON system_notifications(scheduled_for)
          WHERE status='queued';
        CREATE TABLE IF NOT EXISTS im_connectors(
          connector_id TEXT PRIMARY KEY,
          platform TEXT NOT NULL,
          display_name TEXT NOT NULL,
          capabilities_json TEXT NOT NULL DEFAULT '["text","push_outbox"]',
          bound_sender_id TEXT NOT NULL DEFAULT '',
          webhook_url TEXT NOT NULL DEFAULT '',
          webhook_secret TEXT NOT NULL DEFAULT '',
          metadata_json TEXT NOT NULL DEFAULT '{}',
          created_at TEXT NOT NULL,
          updated_at TEXT NOT NULL,
          last_seen_at TEXT NOT NULL,
          last_message_at TEXT);
        ''')
        try:
            with self.transaction():
                self.db.execute('INSERT OR IGNORE INTO meta VALUES (?,?)', ('owner', self.owner))
                self.assert_owner(self.owner)
                self._migrate_memory()
                routine_cols = {row['name'] for row in self.db.execute('PRAGMA table_info(routines)')}
                if 'day_of_month' not in routine_cols:
                    self.db.execute('ALTER TABLE routines ADD COLUMN day_of_month INTEGER')
                fb_cols = {row['name'] for row in self.db.execute('PRAGMA table_info(feedback)')}
                if 'context_turn_count' not in fb_cols:
                    self.db.execute('ALTER TABLE feedback ADD COLUMN context_turn_count INTEGER')
                fj_cols = {row['name'] for row in self.db.execute('PRAGMA table_info(feature_jobs)')}
                if 'diagnostic_log' not in fj_cols:
                    self.db.execute("ALTER TABLE feature_jobs ADD COLUMN diagnostic_log TEXT NOT NULL DEFAULT ''")
                moa_cols = {row['name'] for row in self.db.execute('PRAGMA table_info(moa_jobs)')}
                if 'engine' not in moa_cols:
                    self.db.execute("ALTER TABLE moa_jobs ADD COLUMN engine TEXT NOT NULL DEFAULT 'antigravity'")
                if 'claim_token' not in moa_cols:
                    self.db.execute("ALTER TABLE moa_jobs ADD COLUMN claim_token TEXT NOT NULL DEFAULT ''")
        except Exception:
            self.db.close()
            raise
        try:
            path.chmod(0o600)
        except OSError:
            pass

    @contextmanager
    def transaction(self):
        with self.lock:
            outer = self.depth == 0
            if outer:
                self.db.execute('BEGIN IMMEDIATE')
            self.depth += 1
            try:
                yield
                if outer:
                    self.db.execute('COMMIT')
            except Exception:
                if outer:
                    self.db.execute('ROLLBACK')
                raise
            finally:
                self.depth -= 1

    @contextmanager
    def acquire_dispatch_lock(self, scope, dispatch_key):
        """Serialize same-key dispatches across threads AND independent backend instances without holding SQLite locks."""
        key = (str(scope), str(dispatch_key))
        if self.path is None or os.name == 'nt':
            with self._mem_locks_guard:
                entry = self._mem_locks.get(key)
                if entry is None:
                    entry = [threading.Lock(), 0]
                    self._mem_locks[key] = entry
                entry[1] += 1
            entry[0].acquire()
            try:
                yield
            finally:
                entry[0].release()
                with self._mem_locks_guard:
                    entry[1] -= 1
                    if entry[1] == 0:
                        self._mem_locks.pop(key, None)
            return
        import fcntl
        lock_dir = self.path.parent / '.dispatch-locks'
        lock_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        try:
            lock_dir.chmod(0o700)
        except OSError:
            pass
        digest = hashlib.sha256((key[0] + '\0' + key[1]).encode('utf-8')).hexdigest()[:32]
        lock_path = lock_dir / (digest + '.lock')
        flags = os.O_CREAT | os.O_RDWR
        if hasattr(os, 'O_NOFOLLOW'):
            flags |= os.O_NOFOLLOW
        fd = os.open(str(lock_path), flags, 0o600)
        try:
            os.fchmod(fd, 0o600)
        except OSError:
            pass
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            try:
                yield
            finally:
                fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)

    def get_dispatch(self, scope, dispatch_key):
        with self.lock:
            row = self.db.execute(
                'SELECT * FROM multimodal_dispatches WHERE scope=? AND dispatch_key=?',
                (scope, dispatch_key),
            ).fetchone()
            return dict(row) if row else None

    def claim_dispatch(self, scope, dispatch_key, fingerprint):
        """Atomically inspect or claim a durable dispatch row. Returns (action, row).
        action is one of: 'claimed', 'done', 'failed', 'dispatched_unknown'.
        Raises ValueError on fingerprint conflict.
        """
        with self.transaction():
            row = self.db.execute(
                'SELECT * FROM multimodal_dispatches WHERE scope=? AND dispatch_key=?',
                (scope, dispatch_key),
            ).fetchone()
            if row is not None:
                if row['fingerprint'] != fingerprint:
                    raise ValueError('同一标识对应的内容不同')
                status = row['status']
                if status == 'done':
                    return 'done', dict(row)
                if status == 'failed':
                    return 'failed', dict(row)
                return 'dispatched_unknown', dict(row)
            stamp = now_iso()
            self.db.execute(
                'INSERT INTO multimodal_dispatches(scope,dispatch_key,fingerprint,status,result_json,error,updated_at) VALUES (?,?,?,?,?,?,?)',
                (scope, dispatch_key, fingerprint, 'dispatched', None, None, stamp),
            )
            return 'claimed', {
                'scope': scope, 'dispatch_key': dispatch_key, 'fingerprint': fingerprint,
                'status': 'dispatched', 'result_json': None, 'error': None, 'updated_at': stamp,
            }

    def finish_dispatch(self, scope, dispatch_key, status, *, result=None, error=None):
        with self.transaction():
            payload = json.dumps(result, ensure_ascii=False) if result is not None else None
            self.db.execute(
                'UPDATE multimodal_dispatches SET status=?, result_json=?, error=?, updated_at=? WHERE scope=? AND dispatch_key=?',
                (status, payload, error, now_iso(), scope, dispatch_key),
            )

    def register_channel_object(self, *, channel, parent_message_id, seq, kind, object_ref,
                                message_id=None, filename=None, parse_status=None,
                                extracted_chars=None, preview=None, summary=None):
        with self.transaction():
            existing = self.db.execute(
                'SELECT * FROM channel_objects WHERE channel=? AND parent_message_id=? AND seq=? AND kind=?',
                (channel, parent_message_id, int(seq), kind),
            ).fetchone()
            summary_json = json.dumps(summary or {}, ensure_ascii=False)
            if existing:
                if message_id and not existing['message_id']:
                    self.db.execute(
                        'UPDATE channel_objects SET message_id=?, summary_json=? WHERE id=?',
                        (message_id, summary_json, existing['id']),
                    )
                return existing['id']
            obj_id = 'obj-' + uid()
            self.db.execute(
                '''INSERT INTO channel_objects(
                     id, channel, parent_message_id, seq, kind, object_ref, message_id,
                     filename, parse_status, extracted_chars, preview, summary_json, created_at
                   ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)''',
                (obj_id, channel, parent_message_id, int(seq), kind, object_ref, message_id,
                 filename, parse_status, extracted_chars, preview, summary_json, now_iso()),
            )
            return obj_id

    def list_channel_objects(self, channel, before_message_id, *, kind=None, limit=20):
        """Return registered objects in the same channel after memory_context_floor and strictly before before_message_id."""
        with self.lock:
            cur = self.db.execute('SELECT rowid FROM messages WHERE id=?', (before_message_id,)).fetchone()
            if cur is None:
                return []
            floor_row = self.db.execute("SELECT CAST(value AS INTEGER) AS v FROM meta WHERE key='memory_context_floor'").fetchone()
            floor = int(floor_row['v']) if floor_row and floor_row['v'] is not None else 0
            params = [channel, floor, cur['rowid']]
            kind_sql = ''
            if kind is not None:
                kind_sql = ' AND co.kind = ?'
                params.append(kind)
            params.append(int(limit))
            rows = self.db.execute(
                f'''SELECT co.*, m.rowid AS msg_rowid, m.created_at AS msg_created_at
                    FROM channel_objects co
                    JOIN messages m ON (co.message_id = m.id OR (co.message_id IS NULL AND m.channel = co.channel AND m.external_id = co.parent_message_id))
                    WHERE co.channel = ? AND m.rowid > ? AND m.rowid < ?{kind_sql}
                    ORDER BY m.rowid DESC, co.seq DESC
                    LIMIT ?''',
                params,
            ).fetchall()
            out = []
            for row in rows:
                item = dict(row)
                try:
                    item['summary'] = json.loads(item['summary_json'])
                except (ValueError, TypeError):
                    item['summary'] = {}
                out.append(item)
            return out

    def memory_context_version(self):
        with self.lock:
            row = self.db.execute("SELECT value FROM meta WHERE key='memory_context_version'").fetchone()
            try:
                return int(row['value']) if row else 0
            except (TypeError, ValueError):
                return 0

    def _bump_memory_context_version(self):
        row = self.db.execute("SELECT value FROM meta WHERE key='memory_context_version'").fetchone()
        cur = int(row['value']) if row and str(row['value']).isdigit() else 0
        self.db.execute("INSERT OR REPLACE INTO meta VALUES ('memory_context_version', ?)", (str(cur + 1),))

    def close(self):
        with self.lock:
            self.db.close()

    def assert_owner(self, owner):
        with self.lock:
            if owner != self.db.execute("SELECT value FROM meta WHERE key='owner'").fetchone()['value']:
                raise PermissionError('数据库归属与当前用户不一致')

    def ingest(self, channel, message_id, text):
        channel = string(channel, 'channel', 100)
        message_id = string(message_id, 'message_id', 200)
        text = string(text, 'text', 12000)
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
        with self.lock:
            row = self.db.execute('SELECT result FROM messages WHERE id=?', (message_id,)).fetchone()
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
        with self.lock:
            item = self._item(self.db.execute('SELECT * FROM items WHERE id=?', (item_id,)).fetchone())
            source = self.db.execute('SELECT text,channel,external_id FROM messages WHERE id=?', (item['source_message_id'],)).fetchone()
            item['original_text'] = source['text']
            item['source_channel'] = source['channel']
            if history:
                item['history'] = [dict(r) for r in self.db.execute('SELECT * FROM events WHERE item_id=? ORDER BY created_at,rowid', (item_id,))]
                for event in item['history']:
                    event['snapshot'] = json.loads(event['snapshot'])
            return item

    def list_items(self, history=False, limit=None):
        with self.lock:
            sql = '''SELECT i.*, m.text AS original_text, m.channel AS source_channel
                FROM items i JOIN messages m ON m.id=i.source_message_id
                ORDER BY i.created_at DESC, i.rowid DESC'''
            params = ()
            if limit is not None:
                sql += ' LIMIT ?'
                params = (int(limit),)
            items = [self._item(r) for r in self.db.execute(sql, params).fetchall()]
            if history and items:
                by_item = {item['id']: [] for item in items}
                placeholders = ','.join('?' for _ in by_item)
                for row in self.db.execute(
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

    def _migrate_memory(self):
        columns = {row['name'] for row in self.db.execute('PRAGMA table_info(memories)')}
        for column, default in [('kind', 'explicit'), ('topic', 'other'), ('slot', ''), ('updated_at', ''), ('superseded', '0')]:
            if column not in columns:
                self.db.execute(f"ALTER TABLE memories ADD COLUMN {column} TEXT NOT NULL DEFAULT '{default}'")
        if 'importance' not in columns:
            self.db.execute('ALTER TABLE memories ADD COLUMN importance INTEGER NOT NULL DEFAULT 3')
        if 'tags' not in columns:
            self.db.execute("ALTER TABLE memories ADD COLUMN tags TEXT NOT NULL DEFAULT '[]'")
        if 'access_count' not in columns:
            self.db.execute('ALTER TABLE memories ADD COLUMN access_count INTEGER NOT NULL DEFAULT 0')
        if 'last_accessed_at' not in columns:
            self.db.execute("ALTER TABLE memories ADD COLUMN last_accessed_at TEXT NOT NULL DEFAULT ''")
        self.db.execute("""CREATE TABLE IF NOT EXISTS memory_turns(
            message_id TEXT PRIMARY KEY REFERENCES messages(id), conversational INTEGER NOT NULL)""")
        self.db.execute("""CREATE TABLE IF NOT EXISTS memory_exclusions(
            slot TEXT PRIMARY KEY, through_rowid INTEGER NOT NULL)""")
        self.db.execute("""CREATE TABLE IF NOT EXISTS memory_versions(
            id TEXT PRIMARY KEY,
            memory_id TEXT NOT NULL,
            slot TEXT NOT NULL,
            topic TEXT NOT NULL,
            text TEXT NOT NULL,
            source_message_id TEXT NOT NULL DEFAULT '',
            valid_from TEXT NOT NULL,
            valid_until TEXT NOT NULL,
            reason TEXT NOT NULL DEFAULT 'superseded')""")
        self.db.execute('CREATE INDEX IF NOT EXISTS idx_memory_versions_mem ON memory_versions(memory_id, valid_until)')
        self.db.execute('CREATE INDEX IF NOT EXISTS idx_memory_versions_slot ON memory_versions(slot, valid_until)')
        self.db.execute("""CREATE TABLE IF NOT EXISTS memory_forgotten_terms(
            id TEXT PRIMARY KEY,
            slot TEXT NOT NULL,
            term TEXT NOT NULL DEFAULT '',
            source_message_id TEXT NOT NULL DEFAULT '',
            through_rowid INTEGER NOT NULL,
            created_at TEXT NOT NULL)""")
        self.db.execute('CREATE INDEX IF NOT EXISTS idx_memory_forgotten_rowid ON memory_forgotten_terms(through_rowid)')
        legacy = self.db.execute("""SELECT p.id,p.text FROM memories p JOIN messages m ON m.id=p.source_message_id
            WHERE p.slot='' ORDER BY m.rowid,p.rowid""").fetchall()
        last_by_slot = {}
        for row in legacy:
            fact = personal.classify(row['text'])
            older_id = last_by_slot.get(fact.slot)
            if older_id:
                self.db.execute("UPDATE memories SET superseded='1' WHERE id=?", (older_id,))
            last_by_slot[fact.slot] = row['id']
            self.db.execute('UPDATE memories SET slot=?,topic=?,updated_at=created_at WHERE id=?',
                            (fact.slot, fact.topic, row['id']))
        to_backfill = self.db.execute(
            "SELECT id, text, topic, kind FROM memories WHERE superseded='0' AND (tags='' OR tags='[]')"
        ).fetchall()
        for row in to_backfill:
            imp = personal.compute_importance(row['text'], row['topic'], row['kind'])
            tags_json = json.dumps(personal.extract_keywords(row['text'], row['topic']), ensure_ascii=False)
            self.db.execute('UPDATE memories SET importance=?, tags=? WHERE id=?', (imp, tags_json, row['id']))

    @staticmethod
    def _memory_row(row):
        if row is None:
            return None
        d = dict(row)
        d.pop('source_order', None)
        raw_tags = d.get('tags')
        if isinstance(raw_tags, str):
            try:
                parsed = json.loads(raw_tags)
                d['tags'] = parsed if isinstance(parsed, list) else []
            except ValueError:
                d['tags'] = []
        elif not isinstance(raw_tags, list):
            d['tags'] = []
        try:
            d['importance'] = int(d.get('importance') if d.get('importance') is not None else 3)
        except (TypeError, ValueError):
            d['importance'] = 3
        try:
            d['access_count'] = int(d.get('access_count') if d.get('access_count') is not None else 0)
        except (TypeError, ValueError):
            d['access_count'] = 0
        d['last_accessed_at'] = str(d.get('last_accessed_at') or '')
        return d

    def memory_enabled(self):
        with self.lock:
            row = self.db.execute("SELECT value FROM meta WHERE key='memory_enabled'").fetchone()
            return not row or row[0] == '1'

    def _reset_conversation_context(self):
        # Prior replies can paraphrase an old fact. Keep chat history for the owner,
        # but start model context fresh when a fact changes or personalization pauses.
        self.db.execute("INSERT OR REPLACE INTO meta VALUES ('memory_context_floor', (SELECT COALESCE(MAX(rowid),0) FROM messages))")
        self._bump_memory_context_version()

    def set_memory_enabled(self, enabled):
        if type(enabled) is not bool:
            raise ValueError('记忆开关必须为布尔值')
        with self.transaction():
            if self.memory_enabled() != enabled:
                self._reset_conversation_context()
            self.db.execute("INSERT OR REPLACE INTO meta VALUES ('memory_enabled', ?)", ('1' if enabled else '0',))
        return enabled

    def _exclude_past(self, slot):
        self.db.execute("""INSERT OR REPLACE INTO memory_exclusions VALUES
            (?,(SELECT COALESCE(MAX(rowid),0) FROM messages))""", (slot,))

    def _record_memory_version(self, row, valid_until, reason='superseded'):
        self.db.execute(
            """INSERT INTO memory_versions(id,memory_id,slot,topic,text,source_message_id,valid_from,valid_until,reason)
               VALUES (?,?,?,?,?,?,?,?,?)""",
            (
                uid(),
                row['id'],
                row['slot'],
                row['topic'],
                row['text'],
                row['source_message_id'] or '',
                row['updated_at'] or row['created_at'] or valid_until,
                valid_until,
                reason,
            ),
        )

    def add_memory(self, source_message_id, text, kind='explicit', topic=None, historical=False):
        text = string(text, 'memory', 2000)
        fact = personal.make_fact(text, topic or 'other')
        with self.transaction():
            self._source(source_message_id)
            if not self.memory_enabled():
                return None
            # Old turns must never resurrect a superseded or forgotten preference.
            if historical and self.db.execute("""SELECT 1 FROM memory_exclusions e, messages m
                WHERE e.slot=? AND m.id=? AND m.rowid<=e.through_rowid""",
                (fact.slot, source_message_id)).fetchone():
                return None
            existing = self.db.execute("""SELECT memories.*, m.rowid AS source_order FROM memories
                JOIN messages m ON m.id=source_message_id WHERE superseded='0' AND (slot=? OR memories.text=?)
                ORDER BY m.rowid DESC LIMIT 1""", (fact.slot, text)).fetchone()
            consolidated = False
            if not existing and not historical and fact.topic not in personal.SINGLETON_TOPICS:
                candidates = self.db.execute("""SELECT memories.*, m.rowid AS source_order FROM memories
                    JOIN messages m ON m.id=source_message_id WHERE superseded='0' AND topic=?
                    ORDER BY memories.updated_at DESC, memories.rowid DESC""", (fact.topic,)).fetchall()
                norm_new = personal.normalized(text)
                for cand in candidates:
                    if personal.is_near_duplicate(cand['text'], text, fact.topic):
                        norm_old = personal.normalized(cand['text'])
                        # Keep the richer existing fact if the incoming statement is merely a shorter restatement.
                        if norm_new in norm_old and len(norm_new) < len(norm_old):
                            return self._memory_row(cand)
                        existing = cand
                        consolidated = True
                        break
            if existing:
                if historical:
                    source_order = self.db.execute('SELECT rowid FROM messages WHERE id=?', (source_message_id,)).fetchone()[0]
                    if existing['kind'] == 'edited' or source_order <= existing['source_order']:
                        return None
                if personal.normalized(existing['text']) == personal.normalized(text):
                    return None if historical else self._memory_row(existing)
                stamp = now_iso()
                self._record_memory_version(existing, stamp, reason='consolidated' if consolidated else 'superseded')
                self._reset_conversation_context()
                self._exclude_past(existing['slot'])
                imp = personal.compute_importance(text, fact.topic, kind)
                tags_json = json.dumps(personal.extract_keywords(text, fact.topic), ensure_ascii=False)
                self.db.execute(
                    """UPDATE memories SET text=?,source_message_id=?,kind=?,topic=?,slot=?,updated_at=?,
                       importance=?,tags=? WHERE id=?""",
                    (text, source_message_id, kind, fact.topic, fact.slot, stamp, imp, tags_json, existing['id']),
                )
                memory_id = existing['id']
            else:
                memory_id, stamp = uid(), now_iso()
                imp = personal.compute_importance(text, fact.topic, kind)
                tags_json = json.dumps(personal.extract_keywords(text, fact.topic), ensure_ascii=False)
                self.db.execute(
                    """INSERT INTO memories(id,text,source_message_id,created_at,kind,topic,slot,updated_at,importance,tags)
                       VALUES (?,?,?,?,?,?,?,?,?,?)""",
                    (memory_id, text, source_message_id, stamp, kind, fact.topic, fact.slot, stamp, imp, tags_json),
                )
                self._bump_memory_context_version()
            return self._memory_row(self.db.execute('SELECT * FROM memories WHERE id=?', (memory_id,)).fetchone())

    def list_memories(self):
        with self.lock:
            return [self._memory_row(r) for r in self.db.execute("SELECT * FROM memories WHERE superseded='0' ORDER BY updated_at,rowid")]

    def update_memory(self, memory_id, text, topic=None):
        text = string(text, 'memory', 2000)
        if personal.SECRET.search(text):
            raise ValueError('凭据和个人号码不适合保存为长期记忆')
        with self.transaction():
            old = self.db.execute('SELECT * FROM memories WHERE id=?', (memory_id,)).fetchone()
            if not old:
                raise KeyError('记忆不存在')
            fact = personal.make_fact(text, topic or old['topic'] or 'other')
            clash = self.db.execute("SELECT 1 FROM memories WHERE superseded='0' AND id<>? AND (text=? OR slot=?)",
                                    (memory_id, text, fact.slot)).fetchone()
            if clash:
                raise ValueError('记忆中已有同一项内容，请编辑对应条目')
            stamp = now_iso()
            if personal.normalized(old['text']) != personal.normalized(text):
                self._record_memory_version(old, stamp, reason='edited')
            self._exclude_past(old['slot'])
            self._exclude_past(fact.slot)
            self._reset_conversation_context()
            imp = personal.compute_importance(text, fact.topic, 'edited')
            tags_json = json.dumps(personal.extract_keywords(text, fact.topic), ensure_ascii=False)
            self.db.execute(
                "UPDATE memories SET text=?,topic=?,slot=?,kind='edited',updated_at=?,importance=?,tags=? WHERE id=?",
                (text, fact.topic, fact.slot, stamp, imp, tags_json, memory_id),
            )
            return self._memory_row(self.db.execute('SELECT * FROM memories WHERE id=?', (memory_id,)).fetchone())

    def delete_memory(self, memory_id):
        with self.transaction():
            row = self.db.execute('SELECT * FROM memories WHERE id=?', (memory_id,)).fetchone()
            if not row:
                raise KeyError('记忆不存在')
            versions = self.db.execute(
                'SELECT text, topic, source_message_id FROM memory_versions WHERE memory_id=? OR slot=?',
                (memory_id, row['slot']),
            ).fetchall()
            legacy_sup = self.db.execute(
                "SELECT text, topic, source_message_id FROM memories WHERE superseded='1' AND slot=?",
                (row['slot'],),
            ).fetchall()
            max_rowid = self.db.execute('SELECT COALESCE(MAX(rowid),0) FROM messages').fetchone()[0]
            stamp = now_iso()
            source_ids = set()
            terms = set()
            for item in [row, *versions, *legacy_sup]:
                sid = (item['source_message_id'] or '').strip()
                if sid:
                    source_ids.add(sid)
                for term in personal.extract_forgotten_terms(item['text'], item['topic']):
                    terms.add(term)
            for sid in sorted(source_ids):
                self.db.execute(
                    """INSERT INTO memory_forgotten_terms(id,slot,term,source_message_id,through_rowid,created_at)
                       VALUES (?,?,?,?,?,?)""",
                    (uid(), row['slot'], '', sid, max_rowid, stamp),
                )
            for term in sorted(terms):
                self.db.execute(
                    """INSERT INTO memory_forgotten_terms(id,slot,term,source_message_id,through_rowid,created_at)
                       VALUES (?,?,?,?,?,?)""",
                    (uid(), row['slot'], term, '', max_rowid, stamp),
                )
            self._exclude_past(row['slot'])
            self._reset_conversation_context()
            self.db.execute('DELETE FROM memory_versions WHERE memory_id=? OR slot=?', (memory_id, row['slot']))
            self.db.execute("DELETE FROM memories WHERE id=? OR (superseded='1' AND slot=?)", (memory_id, row['slot']))
            return {'deleted': memory_id}

    def clear_memories(self):
        with self.transaction():
            rows = self.db.execute("SELECT id, slot FROM memories WHERE superseded='0'").fetchall()
            for row in rows:
                self._exclude_past(row['slot'])
            max_rowid = self.db.execute('SELECT COALESCE(MAX(rowid),0) FROM messages').fetchone()[0]
            self.db.execute("INSERT OR REPLACE INTO meta VALUES ('memory_cleared_floor', ?)", (str(max_rowid),))
            self.db.execute('DELETE FROM memory_versions')
            self.db.execute('DELETE FROM memory_forgotten_terms')
            self.db.execute('DELETE FROM memories')
            self._reset_conversation_context()
            return {'cleared': len(rows)}

    def search_memory(self, query, *, channel, before_message_id=None, scope='all',
                      include_history=False, topic=None, limit=6):
        """Active hybrid recall over active memories, bi-temporal history, and cross-session episodes."""
        with self.lock:
            if not self.memory_enabled():
                return {
                    'ok': False,
                    'memory_enabled': False,
                    'memories': [],
                    'episodes': [],
                    'history': [],
                    'error': '长期记忆已暂停，未执行回忆检索。',
                }
            clean_query = str(query or '').strip()
            if not 1 <= len(clean_query) <= 400:
                return {
                    'ok': False,
                    'memory_enabled': True,
                    'memories': [],
                    'episodes': [],
                    'history': [],
                    'error': '检索词长度无效',
                }
            clean_scope = str(scope or 'all').strip().lower()
            if clean_scope not in {'all', 'memories', 'episodes'}:
                clean_scope = 'all'
            try:
                clean_limit = max(1, min(12, int(limit or 6)))
            except (TypeError, ValueError):
                clean_limit = 6
            clean_topic = topic if topic in personal.VALID_TOPICS else None
            q_feat = personal.analyze_query(clean_query)

            mem_hits = []
            matched_mem_ids = set()
            if clean_scope in {'all', 'memories'}:
                if clean_topic:
                    rows = self.db.execute(
                        "SELECT * FROM memories WHERE superseded='0' AND topic=? ORDER BY updated_at DESC, rowid DESC",
                        (clean_topic,),
                    ).fetchall()
                else:
                    rows = self.db.execute(
                        "SELECT * FROM memories WHERE superseded='0' ORDER BY updated_at DESC, rowid DESC"
                    ).fetchall()
                threshold = 0.5 if clean_topic else 2.0
                scored = []
                for row in rows:
                    m = self._memory_row(row)
                    sc = personal.score_memory(m, q_feat)
                    if sc >= threshold:
                        scored.append((sc, m['importance'], m['updated_at'], m))
                scored.sort(key=lambda item: (item[0], item[1], item[2]), reverse=True)
                for sc, _, _, m in scored[:clean_limit]:
                    matched_mem_ids.add(m['id'])
                    mem_hits.append({
                        'id': m['id'],
                        'text': m['text'],
                        'topic': m['topic'],
                        'importance': m['importance'],
                        'tags': m['tags'],
                        'created_at': m['created_at'],
                        'updated_at': m['updated_at'],
                        'score': round(sc, 2),
                    })

            hist_hits = []
            if include_history and clean_scope in {'all', 'memories'}:
                if clean_topic:
                    vrows = self.db.execute(
                        'SELECT * FROM memory_versions WHERE topic=? ORDER BY valid_from ASC, valid_until ASC, rowid ASC',
                        (clean_topic,),
                    ).fetchall()
                else:
                    vrows = self.db.execute(
                        'SELECT * FROM memory_versions ORDER BY valid_from ASC, valid_until ASC, rowid ASC'
                    ).fetchall()
                threshold = 0.5 if clean_topic else 2.0
                for v in vrows:
                    cand = {
                        'text': v['text'],
                        'topic': v['topic'],
                        'tags': personal.extract_keywords(v['text'], v['topic']),
                        'importance': 3,
                        'access_count': 0,
                    }
                    sc = personal.score_memory(cand, q_feat)
                    if v['memory_id'] in matched_mem_ids or sc >= threshold:
                        hist_hits.append({
                            'memory_id': v['memory_id'],
                            'topic': v['topic'],
                            'text': v['text'],
                            'valid_from': v['valid_from'],
                            'valid_until': v['valid_until'],
                            'reason': v['reason'],
                        })
                hist_hits = hist_hits[-min(12, clean_limit * 2):]

            ep_hits = []
            if clean_scope in {'all', 'episodes'}:
                cleared_row = self.db.execute("SELECT value FROM meta WHERE key='memory_cleared_floor'").fetchone()
                cleared_floor = int(cleared_row[0]) if cleared_row and str(cleared_row[0]).isdigit() else 0
                before_rowid = None
                if before_message_id:
                    b_row = self.db.execute('SELECT rowid FROM messages WHERE id=?', (before_message_id,)).fetchone()
                    if b_row is not None:
                        before_rowid = int(b_row[0])
                forgotten = self.db.execute(
                    'SELECT term, source_message_id, through_rowid FROM memory_forgotten_terms'
                ).fetchall()
                if before_rowid is not None:
                    msg_rows = self.db.execute(
                        """SELECT m.rowid AS row_ord, m.* FROM messages m
                           JOIN memory_turns t ON t.message_id=m.id
                           WHERE m.channel=? AND m.result IS NOT NULL AND t.conversational >= 1
                             AND m.rowid > ? AND m.rowid < ?
                           ORDER BY m.rowid DESC LIMIT 600""",
                        (channel, cleared_floor, before_rowid),
                    ).fetchall()
                else:
                    msg_rows = self.db.execute(
                        """SELECT m.rowid AS row_ord, m.* FROM messages m
                           JOIN memory_turns t ON t.message_id=m.id
                           WHERE m.channel=? AND m.result IS NOT NULL AND t.conversational >= 1
                             AND m.rowid > ?
                           ORDER BY m.rowid DESC LIMIT 600""",
                        (channel, cleared_floor),
                    ).fetchall()

                scored_eps = []
                for row in msg_rows:
                    if before_message_id and row['id'] == before_message_id:
                        continue
                    try:
                        res = json.loads(row['result'])
                    except ValueError:
                        continue
                    reply = str(res.get('reply') or '')
                    row_ord = int(row['row_ord'])
                    combined_norm = personal.normalized(f"{row['text']} {reply}")
                    blocked = False
                    for fg in forgotten:
                        if row_ord <= int(fg['through_rowid']):
                            if fg['source_message_id'] and row['id'] == fg['source_message_id']:
                                blocked = True
                                break
                            if fg['term'] and fg['term'] in combined_norm:
                                blocked = True
                                break
                    if blocked:
                        continue
                    sc = personal.score_episode(row['text'], reply, q_feat)
                    if sc >= 2.0:
                        u_clean, _, _ = personal.redact_for_case(row['text'], max_bytes=500)
                        a_clean, _, _ = personal.redact_for_case(reply, max_bytes=500)
                        modality = res.get('modality') or 'text'
                        untrusted = bool(res.get('untrusted_object_used') or modality in ('image', 'file'))
                        ep = {
                            'message_id': row['id'],
                            'created_at': row['created_at'],
                            'user': u_clean,
                            'assistant': a_clean,
                            'score': round(sc, 2),
                        }
                        if untrusted:
                            ep['untrusted_material'] = True
                            ep['source_modality'] = modality
                        scored_eps.append((sc, row_ord, ep))
                scored_eps.sort(key=lambda item: (item[0], item[1]), reverse=True)
                ep_hits = [item[2] for item in scored_eps[:clean_limit]]

        # Update access tracking for matched active memories without bumping memory_context_version.
        if matched_mem_ids:
            stamp = now_iso()
            with self.transaction():
                for mid in matched_mem_ids:
                    self.db.execute(
                        'UPDATE memories SET access_count = access_count + 1, last_accessed_at = ? WHERE id = ?',
                        (stamp, mid),
                    )

        return {
            'ok': True,
            'memory_enabled': True,
            'scope': clean_scope,
            'memories': mem_hits,
            'episodes': ep_hits,
            'history': hist_hits,
        }

    def mark_memory_turn(self, message_id, conversational=False):
        with self.transaction():
            self.db.execute('INSERT OR REPLACE INTO memory_turns VALUES (?,?)', (message_id, int(conversational)))

    def memory_history(self, channel, continuation=False, limit=12):
        # Return recent conversational turns in this channel since the last memory context reset.
        with self.lock:
            rows = self.db.execute("""SELECT m.*,t.conversational FROM messages m JOIN memory_turns t ON t.message_id=m.id
                WHERE m.channel=? AND m.result IS NOT NULL AND t.conversational >= 1
                AND m.rowid>COALESCE((SELECT CAST(value AS INTEGER) FROM meta WHERE key='memory_context_floor'),0)
                ORDER BY m.rowid DESC LIMIT ?""", (channel, limit)).fetchall()
        output = []
        for row in reversed(rows):
            res = json.loads(row['result'])
            modality = res.get('modality')
            untrusted = bool(res.get('untrusted_object_used') or modality in ('image', 'file'))
            user_entry = {'role': 'user', 'text': row['text']}
            asst_entry = {'role': 'assistant', 'text': res.get('reply', '')}
            if modality in ('image', 'file'):
                user_entry['source_modality'] = modality
                asst_entry['source_modality'] = modality
            if untrusted:
                user_entry['untrusted_material'] = True
                asst_entry['untrusted_material'] = True
                if isinstance(res.get('objects'), list) and res['objects']:
                    user_entry['objects'] = res['objects']
            output.append(user_entry)
            output.append(asst_entry)
        return output

    def backfill_memories(self):
        return 0

    def history(self, limit=100):
        with self.lock:
            rows = self.db.execute('SELECT * FROM messages ORDER BY created_at DESC,rowid DESC LIMIT ?', (limit,)).fetchall()
            history = []
            for row in reversed(rows):
                history.append({'id': row['id'], 'role': 'user', 'text': row['text'], 'created_at': row['created_at'], 'channel': row['channel']})
                if row['result']:
                    result = json.loads(row['result'])
                    history.append({'id': row['id'] + '-reply', 'role': 'assistant', 'text': result.get('reply', ''),
                                    'mode': result.get('mode', 'demo'), 'created_at': row['created_at'], 'channel': row['channel']})
            return history

    def item_deliveries(self, item_id, limit=20):
        with self.lock:
            rows = self.db.execute(
                'SELECT * FROM outbox WHERE item_id=? ORDER BY scheduled_for DESC, rowid DESC LIMIT ?',
                (item_id, int(limit)),
            ).fetchall()
            return [dict(r) for r in rows]

    def recent_sent_reminder(self, within_seconds=1800, now=None):
        ref = now if now is not None else datetime.now(timezone.utc)
        if isinstance(ref, str):
            ref = datetime.fromisoformat(ref.replace('Z', '+00:00'))
        cutoff = (ref.astimezone(timezone.utc) - timedelta(seconds=within_seconds)).isoformat(timespec='seconds')
        with self.lock:
            row = self.db.execute('''SELECT i.*, m.text AS original_text, m.channel AS source_channel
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
        with self.lock:
            rows = self.db.execute('SELECT * FROM routines ORDER BY enabled DESC, time_hm ASC, created_at ASC').fetchall()
            return [self._routine(r) for r in rows]

    def get_routine(self, routine_id):
        with self.lock:
            return self._routine(self.db.execute('SELECT * FROM routines WHERE id=?', (routine_id,)).fetchone())

    def create_routine(self, source_message_id, kind, title, schedule, time_hm, weekday=None, day_of_month=None, enabled=True, now=None):
        if kind not in ROUTINE_KINDS:
            raise ValueError('例行类型仅支持 briefing 或 reminder')
        title = string(title, 'title', 160)
        enabled_flag = 1 if enabled else 0
        next_run = compute_next_routine_run(schedule, time_hm, weekday=weekday, day_of_month=day_of_month, after=now) if enabled_flag else None
        with self.transaction():
            self._source(source_message_id)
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
            next_run = (compute_next_routine_run(new_schedule, new_time, weekday=new_weekday, day_of_month=new_dom, after=now)
                        if new_enabled else None)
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
            self.get_routine(routine_id)
            self.db.execute('DELETE FROM routines WHERE id=?', (routine_id,))

    def get_message(self, message_id):
        with self.lock:
            row = self.db.execute('SELECT * FROM messages WHERE id=?', (message_id,)).fetchone()
            if row is None:
                return None
            return {**dict(row), 'result': json.loads(row['result']) if row['result'] else None}

    def recent_completed_turns(self, channel, before_message_id, *, limit=10, is_excluded=None):
        """Return up to `limit` most recent completed turns before `before_message_id` in chronological order."""
        limit = max(0, int(limit))
        if limit == 0:
            return []
        with self.lock:
            cur = self.db.execute('SELECT rowid FROM messages WHERE id=?', (before_message_id,)).fetchone()
            if cur is None:
                return []
            rows = self.db.execute(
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
        with self.lock:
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
            rows = self.db.execute(
                f'''SELECT f.id, f.note, f.harness, f.status, f.source_message_id, f.created_at, f.context_turn_count
                    FROM feedback f{join}{where}
                    ORDER BY f.created_at DESC, f.rowid DESC LIMIT ?''',
                params,
            ).fetchall()
            return [dict(r) for r in rows]

    def get_feedback(self, feedback_id):
        with self.lock:
            row = self.db.execute(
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
        with self.lock:
            rows = self.db.execute('''SELECT i.*, m.text AS original_text, m.channel AS source_channel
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
            due_routines = self.db.execute(
                'SELECT * FROM routines WHERE enabled=1 AND next_run_at IS NOT NULL AND next_run_at<=? ORDER BY next_run_at',
                (when_iso,),
            ).fetchall()
            for row in due_routines:
                routine = self._routine(row)
                scheduled_for = routine['next_run_at']
                next_after = max(scheduled_for, when_iso)
                next_run = compute_next_routine_run(
                    routine['schedule'], routine['time_hm'], weekday=routine['weekday'],
                    day_of_month=routine.get('day_of_month'), after=next_after,
                )
                self.db.execute(
                    'UPDATE routines SET last_run_at=?,next_run_at=?,updated_at=? WHERE id=?',
                    (scheduled_for, next_run, now_iso(), routine['id']),
                )
                existing = self.db.execute(
                    'SELECT 1 FROM routine_deliveries WHERE routine_id=? AND scheduled_for=?',
                    (routine['id'], scheduled_for),
                ).fetchone()
                if existing:
                    continue
                message = (self.briefing_text(when_iso) if routine['kind'] == 'briefing'
                           else '例行提醒「%s」：到时间处理或跟进一下。' % routine['title'])
                now_stamp = now_iso()
                self.db.execute(
                    'INSERT INTO routine_deliveries VALUES (?,?,?,?,?,?,?,?)',
                    ('rt-' + uid(), routine['id'], scheduled_for, message, 'queued', None, now_stamp, now_stamp),
                )
            return self.list_outbox()

    def list_outbox(self, status=None):
        with self.lock:
            if status is not None:
                if status not in {'queued', 'sent', 'failed', 'blocked', 'uncertain'}:
                    raise ValueError('发送状态不支持')
                rows = self.db.execute('SELECT * FROM outbox WHERE status=? ORDER BY scheduled_for,rowid', (status,))
            else:
                rows = self.db.execute('SELECT * FROM outbox ORDER BY created_at DESC,rowid DESC LIMIT 100')
            return [dict(r) for r in rows]

    def list_routine_deliveries(self, status=None):
        with self.lock:
            if status is not None:
                if status not in {'queued', 'sent', 'failed', 'blocked', 'uncertain'}:
                    raise ValueError('发送状态不支持')
                rows = self.db.execute('SELECT * FROM routine_deliveries WHERE status=? ORDER BY scheduled_for,rowid', (status,))
            else:
                rows = self.db.execute('SELECT * FROM routine_deliveries ORDER BY created_at DESC,rowid DESC LIMIT 50')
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
        with self.lock:
            cap = max(1, min(int(limit), 1000))
            if status is not None:
                if status not in {'queued', 'sent', 'failed', 'blocked', 'uncertain'}:
                    raise ValueError('发送状态不支持')
                rows = self.db.execute(
                    'SELECT * FROM system_notifications WHERE status=? ORDER BY scheduled_for,rowid LIMIT ?',
                    (status, cap),
                )
            else:
                rows = self.db.execute(
                    'SELECT * FROM system_notifications ORDER BY created_at DESC,rowid DESC LIMIT ?',
                    (cap,),
                )
            return [dict(r) for r in rows]

    def iter_queued_system_notifications(self):
        """Scan queued notices in stable pages so callers can apply their limit after routing."""
        with self.lock:
            last_rowid = self.db.execute('SELECT COALESCE(MAX(rowid),0) FROM system_notifications').fetchone()[0]
        after_time, after_rowid = '', 0
        while True:
            with self.lock:
                page = self.db.execute(
                    """SELECT *, rowid AS queue_rowid FROM system_notifications
                       WHERE status='queued' AND rowid<=? AND (scheduled_for,rowid)>(?,?)
                       ORDER BY scheduled_for,rowid LIMIT 128""",
                    (last_rowid, after_time, after_rowid),
                ).fetchall()
            if not page:
                return
            after_time, after_rowid = page[-1]['scheduled_for'], page[-1]['queue_rowid']
            for row in page:
                notice = dict(row)
                del notice['queue_rowid']
                yield notice

    def feature_dev_enabled(self):
        with self.lock:
            row = self.db.execute("SELECT value FROM meta WHERE key='feature_dev_enabled'").fetchone()
            return row is None or row['value'] != '0'

    def set_feature_dev_enabled(self, enabled):
        if not isinstance(enabled, bool):
            raise ValueError('请指定是否开启开发者高级功能')
        with self.transaction():
            self.db.execute(
                'INSERT OR REPLACE INTO meta VALUES (?,?)',
                ('feature_dev_enabled', '1' if enabled else '0'),
            )
            return enabled

    def feature_auto_log_check(self):
        with self.lock:
            row = self.db.execute("SELECT value FROM meta WHERE key='feature_auto_log_check'").fetchone()
            return row is None or row['value'] != '0'

    def set_feature_auto_log_check(self, enabled):
        if not isinstance(enabled, bool):
            raise ValueError('请指定是否开启部署与报错自动查日志')
        with self.transaction():
            self.db.execute(
                'INSERT OR REPLACE INTO meta VALUES (?,?)',
                ('feature_auto_log_check', '1' if enabled else '0'),
            )
            return enabled

    def feature_dev_config(self):
        with self.lock:
            return {
                'feature_dev_enabled': self.feature_dev_enabled(),
                'feature_auto_log_check': self.feature_auto_log_check(),
            }

    def create_diag_request(self, job_id=''):
        key = clean_optional_string(job_id, 'job_id', 40).upper()
        with self.transaction():
            existing = self.db.execute(
                "SELECT * FROM diag_requests WHERE status IN ('queued','running') AND job_id=? ORDER BY rowid DESC LIMIT 1",
                (key,),
            ).fetchone()
            if existing is not None:
                return dict(existing), True
            did = 'diag-' + uid()[:12]
            when = now_iso()
            self.db.execute(
                'INSERT INTO diag_requests VALUES (?,?,?,?,?,?)',
                (did, key, 'queued', '', when, when),
            )
            return dict(self.db.execute('SELECT * FROM diag_requests WHERE id=?', (did,)).fetchone()), False

    def claim_next_diag_request(self):
        with self.transaction():
            row = self.db.execute(
                "SELECT * FROM diag_requests WHERE status='queued' ORDER BY rowid ASC LIMIT 1"
            ).fetchone()
            if row is None:
                return None
            when = now_iso()
            self.db.execute(
                "UPDATE diag_requests SET status='running', updated_at=? WHERE id=?",
                (when, row['id']),
            )
            return dict(self.db.execute('SELECT * FROM diag_requests WHERE id=?', (row['id'],)).fetchone())

    def finish_diag_request(self, diag_id, result_text, *, notify_wechat=True):
        did = string(diag_id, 'diag_id', 60)
        text = string(result_text, '诊断日志', 3600)
        with self.transaction():
            row = self.db.execute('SELECT * FROM diag_requests WHERE id=?', (did,)).fetchone()
            if row is None:
                raise KeyError('日志巡检请求不存在')
            when = now_iso()
            self.db.execute(
                "UPDATE diag_requests SET status='done', result_text=?, updated_at=? WHERE id=?",
                (text, when, did),
            )
            if row['job_id']:
                self.db.execute(
                    'UPDATE feature_jobs SET diagnostic_log=?, updated_at=? WHERE id=?',
                    (text[:3000], when, row['job_id']),
                )
            if notify_wechat:
                prefix = f"🔍 {row['job_id']} 线上日志巡检结果：\n" if row['job_id'] else '🔍 AWS 线上实时日志巡检结果：\n'
                self.enqueue_system_notification(
                    'feature_diag', did, prefix + text[:1800], dedupe_key=f'diag:{did}',
                )
            return dict(self.db.execute('SELECT * FROM diag_requests WHERE id=?', (did,)).fetchone())

    def latest_diag_request(self):
        with self.lock:
            row = self.db.execute('SELECT * FROM diag_requests ORDER BY rowid DESC LIMIT 1').fetchone()
            return dict(row) if row is not None else None

    def _feature_job_row(self, row):
        if row is None:
            return None
        doc = dict(row)
        try:
            doc['changed_files'] = json.loads(doc.pop('changed_files_json') or '[]')
        except ValueError:
            doc['changed_files'] = []
        doc['cancel_requested'] = bool(doc.get('cancel_requested'))
        return doc

    def create_feature_job(self, message_id, channel, request_text):
        msg_id = string(message_id, 'message_id', 120)
        channel = string(channel, 'channel', 160)
        request_text = string(request_text, '需求描述', 2000)
        with self.transaction():
            existing = self.db.execute('SELECT * FROM feature_jobs WHERE message_id=?', (msg_id,)).fetchone()
            if existing is not None:
                return self._feature_job_row(existing), True
            active_cnt = self.db.execute(
                "SELECT COUNT(*) FROM feature_jobs WHERE status IN ('queued','running','awaiting_deploy','deploy_queued','deploying')"
            ).fetchone()[0]
            if active_cnt >= 5:
                raise ValueError('当前未结束的迭代任务已达上限（5 个），请先处理或取消已有任务后再提交。')
            next_seq = (self.db.execute('SELECT COALESCE(MAX(seq), 0) FROM feature_jobs').fetchone()[0] or 0) + 1
            job_id = f'F-{next_seq:03d}'
            when = now_iso()
            self.db.execute(
                '''INSERT INTO feature_jobs(
                     id, seq, message_id, channel, request_text, status, stage,
                     created_at, updated_at
                   ) VALUES (?,?,?,?,?,?,?,?,?)''',
                (job_id, next_seq, msg_id, channel, request_text, 'queued', 'queued', when, when),
            )
            row = self.db.execute('SELECT * FROM feature_jobs WHERE id=?', (job_id,)).fetchone()
            return self._feature_job_row(row), False

    def get_feature_job(self, job_id):
        key = string(job_id, 'job_id', 40).upper()
        with self.lock:
            row = self.db.execute('SELECT * FROM feature_jobs WHERE id=?', (key,)).fetchone()
            if row is None:
                raise KeyError(f'迭代任务 {key} 不存在')
            return self._feature_job_row(row)

    def list_feature_jobs(self, limit=20):
        cap = max(1, min(int(limit), 100))
        with self.lock:
            rows = self.db.execute('SELECT * FROM feature_jobs ORDER BY seq DESC LIMIT ?', (cap,)).fetchall()
            return [self._feature_job_row(r) for r in rows]

    def claim_next_feature_job(self):
        with self.transaction():
            if not self.feature_dev_enabled():
                return None
            busy = self.db.execute(
                "SELECT id FROM feature_jobs WHERE status IN ('running', 'deploying') LIMIT 1"
            ).fetchone()
            if busy is not None:
                return None
            when = now_iso()
            deploy_row = self.db.execute(
                "SELECT * FROM feature_jobs WHERE status='deploy_queued' ORDER BY seq ASC LIMIT 1"
            ).fetchone()
            if deploy_row is not None:
                self.db.execute(
                    "UPDATE feature_jobs SET status='deploying', stage='verifying_pr', updated_at=? WHERE id=?",
                    (when, deploy_row['id']),
                )
                return self._feature_job_row(self.db.execute('SELECT * FROM feature_jobs WHERE id=?', (deploy_row['id'],)).fetchone())
            queued_row = self.db.execute(
                "SELECT * FROM feature_jobs WHERE status='queued' ORDER BY seq ASC LIMIT 1"
            ).fetchone()
            if queued_row is not None:
                self.db.execute(
                    "UPDATE feature_jobs SET status='running', stage='preparing', started_at=?, updated_at=? WHERE id=?",
                    (when, when, queued_row['id']),
                )
                return self._feature_job_row(self.db.execute('SELECT * FROM feature_jobs WHERE id=?', (queued_row['id'],)).fetchone())
            return None

    def update_feature_job(self, job_id, *, status=UNSET, stage=UNSET, branch_name=UNSET, base_sha=UNSET,
                           head_sha=UNSET, pr_number=UNSET, pr_url=UNSET, summary=UNSET, changed_files=UNSET,
                           diff_stat=UNSET, regression_summary=UNSET, deploy_result=UNSET, error=UNSET,
                           diagnostic_log=UNSET, notify_text=None, notify_key=None):
        allowed_statuses = {
            'queued', 'running', 'awaiting_deploy', 'deploy_queued',
            'deploying', 'deployed', 'failed', 'deploy_failed', 'cancelled',
        }
        key = string(job_id, 'job_id', 40).upper()
        with self.transaction():
            row = self.db.execute('SELECT * FROM feature_jobs WHERE id=?', (key,)).fetchone()
            if row is None:
                raise KeyError(f'迭代任务 {key} 不存在')
            updates = []
            params = []
            when = now_iso()
            if status is not UNSET:
                if status not in allowed_statuses:
                    raise ValueError('无效的迭代任务状态')
                updates.append('status=?')
                params.append(status)
                if status in ('awaiting_deploy', 'failed', 'cancelled', 'deploy_failed'):
                    updates.append('finished_at=?')
                    params.append(when)
                if status == 'deployed':
                    updates.append('deployed_at=?')
                    params.append(when)
                    updates.append('finished_at=COALESCE(finished_at, ?)')
                    params.append(when)
            for col, val, maxlen in (
                ('stage', stage, 80),
                ('branch_name', branch_name, 160),
                ('base_sha', base_sha, 64),
                ('head_sha', head_sha, 64),
                ('pr_url', pr_url, 400),
                ('summary', summary, 2000),
                ('diff_stat', diff_stat, 400),
                ('regression_summary', regression_summary, 800),
                ('deploy_result', deploy_result, 1200),
                ('error', error, 2000),
                ('diagnostic_log', diagnostic_log, 3000),
            ):
                if val is not UNSET:
                    updates.append(f'{col}=?')
                    params.append(clean_optional_string(val, col, maxlen))
            if pr_number is not UNSET:
                if pr_number is not None and (isinstance(pr_number, bool) or not isinstance(pr_number, int) or pr_number <= 0):
                    raise ValueError('pr_number 必须是正整数')
                updates.append('pr_number=?')
                params.append(pr_number)
            if changed_files is not UNSET:
                if not isinstance(changed_files, list) or len(changed_files) > 200 or any(not isinstance(f, str) for f in changed_files):
                    raise ValueError('changed_files 必须是字符串列表')
                updates.append('changed_files_json=?')
                params.append(json.dumps([f[:260] for f in changed_files], ensure_ascii=False))
            updates.append('updated_at=?')
            params.append(when)
            params.append(key)
            self.db.execute(f"UPDATE feature_jobs SET {', '.join(updates)} WHERE id=?", params)
            if notify_text:
                self.enqueue_system_notification('feature_job', key, notify_text, dedupe_key=notify_key)
            return self._feature_job_row(self.db.execute('SELECT * FROM feature_jobs WHERE id=?', (key,)).fetchone())

    def request_deploy_feature_job(self, job_id):
        key = string(job_id, 'job_id', 40).upper()
        with self.transaction():
            row = self.db.execute('SELECT * FROM feature_jobs WHERE id=?', (key,)).fetchone()
            if row is None:
                raise KeyError(f'迭代任务 {key} 不存在')
            cur = row['status']
            if cur in ('deploy_queued', 'deploying'):
                return self._feature_job_row(row), 'already_deploying'
            if cur == 'deployed':
                return self._feature_job_row(row), 'already_deployed'
            if cur != 'awaiting_deploy':
                raise ValueError(f'任务 {key} 当前状态为「{cur}」，仅「待确认上线」状态可执行 deploy。')
            if not row['pr_number'] or not re.fullmatch(r'[0-9a-f]{40}', row['head_sha'] or ''):
                raise ValueError(f'任务 {key} 缺少有效的 GitHub PR 或提交指纹，禁止部署。')
            when = now_iso()
            self.db.execute(
                "UPDATE feature_jobs SET status='deploy_queued', stage='deploy_queued', cancel_requested=0, updated_at=? WHERE id=?",
                (when, key),
            )
            return self._feature_job_row(self.db.execute('SELECT * FROM feature_jobs WHERE id=?', (key,)).fetchone()), 'queued'

    def request_cancel_feature_job(self, job_id):
        key = string(job_id, 'job_id', 40).upper()
        with self.transaction():
            row = self.db.execute('SELECT * FROM feature_jobs WHERE id=?', (key,)).fetchone()
            if row is None:
                raise KeyError(f'迭代任务 {key} 不存在')
            cur = row['status']
            if cur == 'cancelled':
                return self._feature_job_row(row), 'already_cancelled'
            if cur in ('deployed', 'failed', 'deploy_failed'):
                raise ValueError(f'任务 {key} 已结束（{cur}），无需取消。')
            if cur == 'deploying':
                raise ValueError(f'任务 {key} 正在滚动部署中，无法中途取消；若部署异常会自动回滚。')
            when = now_iso()
            if cur == 'running':
                self.db.execute(
                    "UPDATE feature_jobs SET cancel_requested=1, stage='cancelling', updated_at=? WHERE id=?",
                    (when, key),
                )
                return self._feature_job_row(self.db.execute('SELECT * FROM feature_jobs WHERE id=?', (key,)).fetchone()), 'cancelling'
            self.db.execute(
                "UPDATE feature_jobs SET status='cancelled', stage='cancelled', cancel_requested=1, finished_at=?, updated_at=? WHERE id=?",
                (when, when, key),
            )
            return self._feature_job_row(self.db.execute('SELECT * FROM feature_jobs WHERE id=?', (key,)).fetchone()), 'cancelled'

    def recover_stale_feature_jobs(self, reason='云端迭代服务重启，中断任务已安全停止'):
        recovered = []
        with self.transaction():
            rows = self.db.execute(
                "SELECT * FROM feature_jobs WHERE status IN ('running', 'deploying') ORDER BY seq ASC"
            ).fetchall()
            when = now_iso()
            for row in rows:
                new_status = 'deploy_failed' if row['status'] == 'deploying' else 'failed'
                prev_stage = (row['stage'] or '').strip()
                detail_reason = reason
                if prev_stage and prev_stage not in ('interrupted', 'failed', 'deploy_failed') and prev_stage not in detail_reason:
                    detail_reason = f'{detail_reason}（中断前阶段：{prev_stage}）'
                stage_hint = f'（中断前阶段：{prev_stage}）' if prev_stage and prev_stage not in ('interrupted', 'failed', 'deploy_failed') else ''
                self.db.execute(
                    "UPDATE feature_jobs SET status=?, stage='interrupted', error=?, finished_at=?, updated_at=? WHERE id=?",
                    (new_status, detail_reason[:2000], when, when, row['id']),
                )
                self.enqueue_system_notification(
                    'feature_job',
                    row['id'],
                    f"⚠️ 迭代任务 {row['id']} 因后台服务重启中断{stage_hint}，已标记为失败（未自动上线）。如需重试请重新发送 /feature 需求。",
                    dedupe_key=f"recover:{row['id']}:{row['updated_at']}",
                )
                recovered.append(row['id'])
        return recovered

    def moa_enabled(self):
        with self.lock:
            row = self.db.execute("SELECT value FROM meta WHERE key='moa_enabled'").fetchone()
            return row is None or row['value'] != '0'

    def set_moa_enabled(self, enabled):
        if not isinstance(enabled, bool):
            raise ValueError('请指定是否开启 MOA 多代理委派')
        with self.transaction():
            self.db.execute(
                'INSERT OR REPLACE INTO meta VALUES (?,?)',
                ('moa_enabled', '1' if enabled else '0'),
            )
            return enabled

    def moa_auto_route(self):
        with self.lock:
            row = self.db.execute("SELECT value FROM meta WHERE key='moa_auto_route'").fetchone()
            # Default off on fresh OpenPersonalAgent installs so ordinary complex chat is never
            # swallowed into an unconsumed queue when the optional MOA daemon profile is not running.
            return row is not None and row['value'] == '1'

    def set_moa_auto_route(self, enabled):
        if not isinstance(enabled, bool):
            raise ValueError('请指定是否开启复杂任务自动委派')
        with self.transaction():
            self.db.execute(
                'INSERT OR REPLACE INTO meta VALUES (?,?)',
                ('moa_auto_route', '1' if enabled else '0'),
            )
            return enabled

    def moa_mode(self):
        with self.lock:
            row = self.db.execute("SELECT value FROM meta WHERE key='moa_mode'").fetchone()
            val = (row['value'] if row else 'subagents').strip().lower()
            return val if val in ('subagents', 'workflow', 'swarm') else 'subagents'

    def set_moa_mode(self, mode):
        val = (mode or '').strip().lower() if isinstance(mode, str) else ''
        if val not in ('subagents', 'workflow', 'swarm'):
            raise ValueError('MOA 多代理模式仅支持 subagents、workflow 或 swarm')
        with self.transaction():
            self.db.execute('INSERT OR REPLACE INTO meta VALUES (?,?)', ('moa_mode', val))
            return val

    def moa_engine(self):
        with self.lock:
            row = self.db.execute("SELECT value FROM meta WHERE key='moa_engine'").fetchone()
            val = (row['value'] if row else 'auto').strip().lower()
            return val if val in ('auto', 'antigravity', 'codex', 'deepseekharness') else 'auto'

    def set_moa_engine(self, engine):
        val = (engine or '').strip().lower() if isinstance(engine, str) else ''
        if val not in ('auto', 'antigravity', 'codex', 'deepseekharness'):
            raise ValueError('MOA 执行引擎仅支持 auto、antigravity、codex 或 deepseekharness')
        with self.transaction():
            self.db.execute('INSERT OR REPLACE INTO meta VALUES (?,?)', ('moa_engine', val))
            return val

    def update_moa_config(self, *, enabled=UNSET, auto_route=UNSET, mode=UNSET, engine=UNSET):
        """Validate ALL provided MOA settings before committing atomically."""
        if enabled is not UNSET and not isinstance(enabled, bool):
            raise ValueError('请指定是否开启 MOA 多代理委派')
        if auto_route is not UNSET and not isinstance(auto_route, bool):
            raise ValueError('请指定是否开启复杂任务自动委派')
        clean_mode = UNSET
        if mode is not UNSET:
            val = (mode or '').strip().lower() if isinstance(mode, str) else ''
            if val not in ('subagents', 'workflow', 'swarm'):
                raise ValueError('MOA 多代理模式仅支持 subagents、workflow 或 swarm')
            clean_mode = val
        clean_engine = UNSET
        if engine is not UNSET:
            val = (engine or '').strip().lower() if isinstance(engine, str) else ''
            if val not in ('auto', 'antigravity', 'codex', 'deepseekharness'):
                raise ValueError('MOA 执行引擎仅支持 auto、antigravity、codex 或 deepseekharness')
            clean_engine = val
        with self.transaction():
            if enabled is not UNSET:
                self.db.execute('INSERT OR REPLACE INTO meta VALUES (?,?)', ('moa_enabled', '1' if enabled else '0'))
            if auto_route is not UNSET:
                self.db.execute('INSERT OR REPLACE INTO meta VALUES (?,?)', ('moa_auto_route', '1' if auto_route else '0'))
            if clean_mode is not UNSET:
                self.db.execute('INSERT OR REPLACE INTO meta VALUES (?,?)', ('moa_mode', clean_mode))
            if clean_engine is not UNSET:
                self.db.execute('INSERT OR REPLACE INTO meta VALUES (?,?)', ('moa_engine', clean_engine))
            return self.moa_config()

    def moa_config(self):
        with self.lock:
            return {
                'moa_enabled': self.moa_enabled(),
                'moa_auto_route': self.moa_auto_route(),
                'moa_mode': self.moa_mode(),
                'moa_engine': self.moa_engine(),
            }

    def has_active_runner_work(self):
        with self.lock:
            f_busy = self.db.execute(
                "SELECT 1 FROM feature_jobs WHERE status IN ('running', 'deploying') LIMIT 1"
            ).fetchone()
            if f_busy is not None:
                return True
            m_busy = self.db.execute(
                "SELECT 1 FROM moa_jobs WHERE status IN ('queued', 'running') LIMIT 1"
            ).fetchone()
            return m_busy is not None

    def _moa_job_row(self, row, *, include_claim_token=False):
        if row is None:
            return None
        doc = dict(row)
        try:
            parsed = json.loads(doc.pop('delegated_agents_json') or '[]')
            doc['delegated_agents'] = parsed if isinstance(parsed, list) else []
        except ValueError:
            doc['delegated_agents'] = []
        doc['cancel_requested'] = bool(doc.get('cancel_requested'))
        doc['engine'] = (doc.get('engine') or 'antigravity').strip().lower()
        tok = doc.pop('claim_token', '') or ''
        if include_claim_token:
            doc['claim_token'] = tok
        return doc

    def create_moa_job(self, message_id, channel, request_text, *, trigger_source='command', mode='subagents',
                       engine='antigravity', fast_reply=''):
        msg_id = string(message_id, 'message_id', 120)
        channel = string(channel, 'channel', 160)
        request_text = string(request_text, '任务描述', 2000)
        trig = trigger_source if trigger_source in ('command', 'auto') else 'command'
        moa_mode = mode if mode in ('subagents', 'workflow', 'swarm') else 'subagents'
        moa_eng = (engine or 'antigravity').strip().lower()
        if moa_eng not in ('antigravity', 'codex', 'deepseekharness'):
            moa_eng = 'antigravity'
        fast = clean_optional_string(fast_reply, 'fast_reply', 1000)
        with self.transaction():
            existing = self.db.execute('SELECT * FROM moa_jobs WHERE message_id=?', (msg_id,)).fetchone()
            if existing is not None:
                return self._moa_job_row(existing), True
            active_cnt = self.db.execute(
                "SELECT COUNT(*) FROM moa_jobs WHERE status IN ('queued', 'running')"
            ).fetchone()[0]
            if active_cnt >= 5:
                raise ValueError('当前排队或执行中的 MOA 多代理任务已达上限（5 个），请等待完成或取消后再提交。')
            next_seq = (self.db.execute('SELECT COALESCE(MAX(seq), 0) FROM moa_jobs').fetchone()[0] or 0) + 1
            job_id = f'M-{next_seq:03d}'
            when = now_iso()
            self.db.execute(
                '''INSERT INTO moa_jobs(
                     id, seq, message_id, channel, request_text, trigger_source, mode, engine, claim_token,
                     status, stage, fast_reply, created_at, updated_at
                   ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)''',
                (job_id, next_seq, msg_id, channel, request_text, trig, moa_mode, moa_eng, '',
                 'queued', 'queued', fast, when, when),
            )
            row = self.db.execute('SELECT * FROM moa_jobs WHERE id=?', (job_id,)).fetchone()
            return self._moa_job_row(row), False

    def get_moa_job(self, job_id):
        key = string(job_id, 'job_id', 40).upper()
        with self.lock:
            row = self.db.execute('SELECT * FROM moa_jobs WHERE id=?', (key,)).fetchone()
            if row is None:
                raise KeyError(f'多代理任务 {key} 不存在')
            return self._moa_job_row(row)

    def list_moa_jobs(self, limit=20):
        cap = max(1, min(int(limit), 100))
        with self.lock:
            rows = self.db.execute('SELECT * FROM moa_jobs ORDER BY seq DESC LIMIT ?', (cap,)).fetchall()
            return [self._moa_job_row(r) for r in rows]

    def claim_next_moa_job(self):
        with self.transaction():
            if not self.moa_enabled():
                return None
            busy = self.db.execute("SELECT id FROM moa_jobs WHERE status='running' LIMIT 1").fetchone()
            if busy is not None:
                return None
            row = self.db.execute(
                "SELECT * FROM moa_jobs WHERE status='queued' ORDER BY seq ASC LIMIT 1"
            ).fetchone()
            if row is None:
                return None
            when = now_iso()
            claim_token = uid()
            self.db.execute(
                "UPDATE moa_jobs SET status='running', stage='preparing', claim_token=?, started_at=?, updated_at=? WHERE id=?",
                (claim_token, when, when, row['id']),
            )
            claimed = self.db.execute('SELECT * FROM moa_jobs WHERE id=?', (row['id'],)).fetchone()
            return self._moa_job_row(claimed, include_claim_token=True)

    def update_moa_job(self, job_id, *, status=UNSET, stage=UNSET, fast_reply=UNSET,
                       delegated_agents=UNSET, final_reply=UNSET, duration_seconds=UNSET,
                       error=UNSET, notify_text=None, notify_key=None, record_history=False,
                       claim_token=None):
        allowed_statuses = {'queued', 'running', 'done', 'failed', 'cancelled'}
        terminal_statuses = {'done', 'failed', 'cancelled'}
        key = string(job_id, 'job_id', 40).upper()
        with self.transaction():
            row = self.db.execute('SELECT * FROM moa_jobs WHERE id=?', (key,)).fetchone()
            if row is None:
                raise KeyError(f'多代理任务 {key} 不存在')
            cur_status = row['status']
            cur_token = row['claim_token'] or ''
            # Enforce single terminal state: once done/failed/cancelled, never overwrite or emit duplicate notifications.
            if cur_status in terminal_statuses:
                return self._moa_job_row(row)
            # Fencing guard: while running with an active claim_token, reject stale/mismatched runner updates.
            if cur_status == 'running' and cur_token and claim_token != cur_token:
                return self._moa_job_row(row)
            # The runner must acknowledge an accepted cancellation before releasing its claim.
            if row['cancel_requested'] and status in ('done', 'failed'):
                return self._moa_job_row(row)
            updates = []
            params = []
            when = now_iso()
            becoming_terminal = False
            if status is not UNSET:
                if status not in allowed_statuses:
                    raise ValueError('无效的 MOA 任务状态')
                updates.append('status=?')
                params.append(status)
                if status in terminal_statuses:
                    becoming_terminal = True
                    updates.append('finished_at=?')
                    params.append(when)
                    updates.append("claim_token=''")
            for col, val, maxlen in (
                ('stage', stage, 80),
                ('fast_reply', fast_reply, 1000),
                ('final_reply', final_reply, 12000),
                ('error', error, 2000),
            ):
                if val is not UNSET:
                    updates.append(f'{col}=?')
                    params.append(clean_optional_string(val, col, maxlen))
            if duration_seconds is not UNSET:
                if duration_seconds is not None:
                    if isinstance(duration_seconds, bool) or not isinstance(duration_seconds, (int, float)) or duration_seconds < 0:
                        raise ValueError('duration_seconds 必须为非负数字')
                    updates.append('duration_seconds=?')
                    params.append(round(float(duration_seconds), 2))
                else:
                    updates.append('duration_seconds=?')
                    params.append(None)
            if delegated_agents is not UNSET:
                if not isinstance(delegated_agents, list) or len(delegated_agents) > 20:
                    raise ValueError('delegated_agents 必须是最多 20 项的列表')
                cleaned_agents = []
                for item in delegated_agents:
                    if isinstance(item, dict):
                        cleaned_agents.append({
                            'role': str(item.get('role') or '')[:80],
                            'type_name': str(item.get('type_name') or '')[:40],
                            'status': str(item.get('status') or '')[:24],
                        })
                updates.append('delegated_agents_json=?')
                params.append(json.dumps(cleaned_agents, ensure_ascii=False))
            updates.append('updated_at=?')
            params.append(when)
            params.append(key)
            self.db.execute(f"UPDATE moa_jobs SET {', '.join(updates)} WHERE id=?", params)
            updated_row = self.db.execute('SELECT * FROM moa_jobs WHERE id=?', (key,)).fetchone()
            if notify_text:
                effective_key = f'moa_terminal:{key}' if becoming_terminal else notify_key
                self.enqueue_system_notification('moa_job', key, notify_text, dedupe_key=effective_key)
            if (record_history and updated_row['status'] == 'done'
                    and updated_row['final_reply'] and updated_row['channel']):
                ext_id = f'moa-result:{key}'
                exists = self.db.execute(
                    'SELECT id FROM messages WHERE channel=? AND external_id=?',
                    (updated_row['channel'], ext_id),
                ).fetchone()
                if exists is None:
                    hist_mid = uid()
                    hist_text = f"[MOA {key}] {updated_row['request_text'][:260]}"
                    hist_result = {
                        'reply': updated_row['final_reply'][:5800],
                        'mode': 'model',
                        'items': [],
                        'replayed': False,
                        'modality': 'text',
                    }
                    self.db.execute(
                        'INSERT INTO messages VALUES (?,?,?,?,?,?)',
                        (hist_mid, updated_row['channel'], ext_id, hist_text, when, json.dumps(hist_result, ensure_ascii=False)),
                    )
                    self.db.execute('INSERT OR REPLACE INTO memory_turns VALUES (?,?)', (hist_mid, 1))
            return self._moa_job_row(updated_row)

    def request_cancel_moa_job(self, job_id):
        key = string(job_id, 'job_id', 40).upper()
        with self.transaction():
            row = self.db.execute('SELECT * FROM moa_jobs WHERE id=?', (key,)).fetchone()
            if row is None:
                raise KeyError(f'多代理任务 {key} 不存在')
            cur = row['status']
            if cur == 'cancelled':
                return self._moa_job_row(row), 'already_cancelled'
            if cur in ('done', 'failed'):
                raise ValueError(f'多代理任务 {key} 已结束（{cur}），无需取消。')
            when = now_iso()
            if cur == 'running':
                self.db.execute(
                    "UPDATE moa_jobs SET cancel_requested=1, stage='cancelling', updated_at=? WHERE id=?",
                    (when, key),
                )
                return self._moa_job_row(self.db.execute('SELECT * FROM moa_jobs WHERE id=?', (key,)).fetchone()), 'cancelling'
            self.db.execute(
                "UPDATE moa_jobs SET status='cancelled', stage='cancelled', cancel_requested=1, claim_token='', finished_at=?, updated_at=? WHERE id=?",
                (when, when, key),
            )
            return self._moa_job_row(self.db.execute('SELECT * FROM moa_jobs WHERE id=?', (key,)).fetchone()), 'cancelled'

    def recover_stale_moa_jobs(self, reason='后台多代理执行服务重启，中断任务已安全停止'):
        recovered = []
        with self.transaction():
            rows = self.db.execute(
                "SELECT * FROM moa_jobs WHERE status='running' ORDER BY seq ASC"
            ).fetchall()
            for row in rows:
                job_id = row['id']
                if row['cancel_requested']:
                    status, stage = 'cancelled', 'cancelled'
                    detail = '用户已取消任务'
                    notice = f'已停止并取消多代理任务 {job_id}。'
                else:
                    status, stage = 'failed', 'interrupted'
                    prev_stage = (row['stage'] or '').strip()
                    detail = reason
                    if prev_stage and prev_stage not in ('interrupted', 'failed'):
                        detail = f'{detail}（中断前阶段：{prev_stage}）'
                    notice = f'⚠️ 多代理任务 {job_id} 因后台服务重启中断，已标记为失败。如需继续请重新发送 /moa 任务。'
                self.update_moa_job(
                    job_id, claim_token=row['claim_token'], status=status, stage=stage,
                    error=detail[:2000], notify_text=notice,
                )
                recovered.append(job_id)
        return recovered

    def _delivery_event(self, delivery_id, status, error):
        when = now_iso()
        self.db.execute('UPDATE outbox SET status=?,error=?,updated_at=? WHERE id=?', (status, error, when, delivery_id))
        self.db.execute('INSERT INTO delivery_events VALUES (?,?,?,?,?)', (uid(), delivery_id, status, error, when))

    def mark_delivery(self, delivery_id, status, error=None):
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
                raise ValueError('仅待发送记录可以标记发送结果')
            self.db.execute(
                'UPDATE system_notifications SET status=?,error=?,updated_at=? WHERE id=?',
                (status, None if status == 'sent' else error, now_iso(), delivery_id),
            )
            return dict(self.db.execute('SELECT * FROM system_notifications WHERE id=?', (delivery_id,)).fetchone())

    # ── Universal IM Connectors (/api/v1/im/*) ─────────────────────────────

    @staticmethod
    def _im_connector_row(row):
        if row is None:
            return None
        d = dict(row)
        try:
            caps = json.loads(d.pop('capabilities_json', '[]'))
        except ValueError:
            caps = []
        try:
            meta = json.loads(d.pop('metadata_json', '{}'))
        except ValueError:
            meta = {}
        d['capabilities'] = caps if isinstance(caps, list) else []
        d['metadata'] = meta if isinstance(meta, dict) else {}
        return d

    def register_im_connector(
        self,
        connector_id,
        *,
        platform,
        display_name,
        capabilities=None,
        webhook_url='',
        webhook_secret='',
        metadata=None,
    ):
        cid = string(connector_id, 'connector_id', 48).lower()
        plat = string(platform, 'platform', 32).lower()
        name = string(display_name, 'display_name', 80)
        caps = list(capabilities) if capabilities is not None else ['text', 'push_outbox']
        meta = metadata if isinstance(metadata, dict) else {}
        when = now_iso()
        with self.transaction():
            existing = self.db.execute('SELECT * FROM im_connectors WHERE connector_id=?', (cid,)).fetchone()
            if existing is None:
                self.db.execute(
                    'INSERT INTO im_connectors VALUES (?,?,?,?,?,?,?,?,?,?,?,?)',
                    (
                        cid, plat, name,
                        json.dumps(caps, ensure_ascii=False),
                        '', webhook_url or '', webhook_secret or '',
                        json.dumps(meta, ensure_ascii=False),
                        when, when, when, None,
                    ),
                )
            else:
                next_secret = webhook_secret if webhook_secret else (existing['webhook_secret'] if webhook_url else '')
                self.db.execute(
                    '''UPDATE im_connectors
                       SET platform=?, display_name=?, capabilities_json=?,
                           webhook_url=?, webhook_secret=?, metadata_json=?,
                           updated_at=?, last_seen_at=?
                       WHERE connector_id=?''',
                    (
                        plat, name,
                        json.dumps(caps, ensure_ascii=False),
                        webhook_url or '', next_secret,
                        json.dumps(meta, ensure_ascii=False),
                        when, when, cid,
                    ),
                )
            return self._im_connector_row(
                self.db.execute('SELECT * FROM im_connectors WHERE connector_id=?', (cid,)).fetchone()
            )

    def get_im_connector(self, connector_id, *, required=True):
        cid = string(connector_id, 'connector_id', 48).lower()
        with self.lock:
            row = self.db.execute('SELECT * FROM im_connectors WHERE connector_id=?', (cid,)).fetchone()
            if row is None:
                if required:
                    raise KeyError(f'IM 连接器 {cid} 不存在')
                return None
            return self._im_connector_row(row)

    def list_im_connectors(self):
        with self.lock:
            rows = self.db.execute(
                'SELECT * FROM im_connectors ORDER BY CASE WHEN connector_id="wechat" THEN 0 ELSE 1 END, created_at ASC'
            ).fetchall()
            return [self._im_connector_row(r) for r in rows]

    def delete_im_connector(self, connector_id):
        cid = string(connector_id, 'connector_id', 48).lower()
        with self.transaction():
            cur = self.db.execute('DELETE FROM im_connectors WHERE connector_id=?', (cid,))
            if cur.rowcount == 0:
                raise KeyError(f'IM 连接器 {cid} 不存在')
            row = self.db.execute("SELECT value FROM meta WHERE key='im_primary_connector'").fetchone()
            if row and row['value'] == cid:
                self.db.execute("DELETE FROM meta WHERE key='im_primary_connector'")

    def bind_im_connector_sender(self, connector_id, sender_id, *, touch_message=True):
        cid = string(connector_id, 'connector_id', 48).lower()
        sender = string(sender_id, 'sender_id', 200)
        when = now_iso()
        with self.transaction():
            row = self.db.execute('SELECT * FROM im_connectors WHERE connector_id=?', (cid,)).fetchone()
            if row is None:
                raise KeyError(f'IM 连接器 {cid} 不存在')
            if row['bound_sender_id'] and row['bound_sender_id'] != sender:
                raise PermissionError(f'IM 连接器 {cid} 已绑定其他主人身份')
            if touch_message:
                self.db.execute(
                    '''UPDATE im_connectors
                       SET bound_sender_id=?, updated_at=?, last_seen_at=?, last_message_at=?
                       WHERE connector_id=?''',
                    (sender, when, when, when, cid),
                )
            else:
                self.db.execute(
                    '''UPDATE im_connectors
                       SET bound_sender_id=?, updated_at=?, last_seen_at=?
                       WHERE connector_id=?''',
                    (sender, when, when, cid),
                )
            return self._im_connector_row(
                self.db.execute('SELECT * FROM im_connectors WHERE connector_id=?', (cid,)).fetchone()
            )

    def im_primary_connector(self):
        with self.lock:
            row = self.db.execute("SELECT value FROM meta WHERE key='im_primary_connector'").fetchone()
            return row['value'] if row else ''

    def set_im_primary_connector(self, connector_id):
        val = '' if not connector_id else string(connector_id, 'connector_id', 48).lower()
        with self.transaction():
            if not val:
                self.db.execute("DELETE FROM meta WHERE key='im_primary_connector'")
            else:
                self.db.execute(
                    "INSERT INTO meta VALUES ('im_primary_connector',?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                    (val,),
                )
        return val
