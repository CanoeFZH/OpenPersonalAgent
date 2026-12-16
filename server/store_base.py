"""Shared SQLite base, bounded WAL read-only connection pool, and value validators."""
from __future__ import annotations

import calendar
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import re
import sqlite3
import sys
import threading
import time
import urllib.parse
import uuid
from zoneinfo import ZoneInfo

from . import help_commands, proactive_policy

UNSET = object()
STATUSES = {'open', 'waiting', 'paused', 'done'}
KINDS = {'task', 'note', 'idea'}
ROUTINE_KINDS = {'briefing', 'reminder'}
ROUTINE_SCHEDULES = {'daily', 'weekdays', 'weekly', 'monthly'}
TURN_MODALITIES = {'text', 'voice', 'image', 'file'}
LOCAL_ZONE = ZoneInfo('Asia/Shanghai')
MAX_READ_POOL = 8
_CLOSE_TIMEOUT = 10.0

# Store.finish writes JSON keys verbatim. Parse only candidate control receipts,
# and tolerate unfinished or malformed historical result values.
_MESSAGE_CONTROL_KIND = """CASE WHEN instr(result, '"control_turn"') AND json_valid(result)
    THEN json_extract(result, '$.control_turn') END"""

# Shared by candidate selection and the final check inside the write transaction.
_STUCK_TASK_AGE = timedelta(hours=72)
_STUCK_TASK = """i.type='task' AND i.status IN ('open','waiting')
    AND proactive_after(i.updated_at, :stale_before)=0
    AND (NULLIF(i.next_followup,'') IS NULL OR proactive_after(i.next_followup, :now)=0)
    AND NOT EXISTS (SELECT 1 FROM outbox o WHERE o.item_id=i.id AND o.status='queued')"""

_FOLLOWUP_ANCHOR = """CASE a.status
    WHEN 'surfaced' THEN COALESCE(a.surfaced_at, a.created_at)
    WHEN 'consumed' THEN COALESCE(a.engaged_at, a.updated_at, a.created_at)
    WHEN 'dismissed' THEN a.updated_at
    ELSE a.created_at END"""


def _blocking_followup_sql(topic_column, item_column):
    """Probe the topic and item indexes separately. Both expressions are internal SQL."""
    query = f"""SELECT 1 FROM proactive_actions a
        WHERE a.kind='followup_draft' AND a.status NOT IN ('invalidated','undone')
          AND ((a.status IN ('ready','pending_delivery') AND COALESCE(proactive_after(a.expires_at, :now), 1))
               OR COALESCE(proactive_after({_FOLLOWUP_ANCHOR}, :cooldown_start), 1))"""
    return (f"{query} AND a.topic_key={topic_column} UNION ALL "
            f"{query} AND {item_column} != '' AND a.source_item_id={item_column}")


def _proactive_after(value, boundary):
    """Keep offset and subsecond comparisons identical to the Python policy clock."""
    if not value:
        return None
    try:
        return proactive_policy.to_shanghai(value) > proactive_policy.to_shanghai(boundary)
    except (ValueError, OverflowError):
        return None


def now_iso():
    return datetime.now(timezone.utc).isoformat(timespec='seconds')


def current_now_iso():
    """Resolve `server.store.now_iso` dynamically so test clock patches on the facade remain honored."""
    mod = sys.modules.get('server.store')
    fn = getattr(mod, 'now_iso', None) if mod is not None else None
    if callable(fn):
        return fn()
    return now_iso()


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
        ref = datetime.fromisoformat(current_now_iso()).astimezone(LOCAL_ZONE)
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


def chat_text(value):
    """Validate the original message before normalizing its command delimiters."""
    string(value, 'text', 12000)
    return help_commands.normalize_chat_text(value)


def _register_query_functions(conn):
    conn.create_function('proactive_topic_key', 1, proactive_policy.canonical_topic_key, deterministic=True)
    conn.create_function('proactive_after', 2, _proactive_after, deterministic=True)
    conn.create_function('is_help_text', 1, lambda text: help_commands.parse_help_command(text) is not None,
                         deterministic=True)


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


class _TrackedConnection(sqlite3.Connection):
    """Native sqlite3.Connection subclass capturing set_trace_callback for reader-pool parity."""

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._trace_cb = None

    def set_trace_callback(self, trace_callback):
        self._trace_cb = trace_callback
        super().set_trace_callback(trace_callback)


class StoreBase:
    """Core writer connection, bounded read-only WAL reader pool, transactions, and dispatch locks."""

    def __init__(self, path, owner='local-owner', *, max_read_pool=MAX_READ_POOL,
                 before_version_stamp=None, expected_tenant_id=None, allow_tenant_bootstrap=False,
                 tenant_mode=None):
        from . import store_migrations
        from .tenant_boundary import preflight_state_dir_tenant, validate_tenant_id

        self.owner = string(owner, 'owner', 200)
        self.expected_tenant_id = validate_tenant_id(expected_tenant_id) if expected_tenant_id is not None else None
        self.tenant_mode = self.expected_tenant_id is not None or bool(tenant_mode)
        is_memory = str(path) == ':memory:'
        path_obj = Path(path)
        self.path = None if is_memory else path_obj.resolve()
        if not is_memory:
            # Verify tenant DB identity read-only BEFORE mkdir/connect/WAL creation.
            if path_obj.name == 'state.sqlite3':
                preflight_state_dir_tenant(
                    path_obj.parent, self.expected_tenant_id, allow_bootstrap=allow_tenant_bootstrap,
                )
            elif self.expected_tenant_id is not None and not path_obj.exists() and not allow_tenant_bootstrap:
                raise ValueError(f'租户 {self.expected_tenant_id} 数据库不存在，拒绝自动建库')
            path_obj.parent.mkdir(parents=True, exist_ok=True)
        self.lock = threading.RLock()
        self.depth = 0
        self._tx_owner = None
        self._mem_locks_guard = threading.Lock()
        self._mem_locks = {}

        # Bounded WAL read-only connection pool with reentrant per-thread snapshot reuse
        self._max_read_pool = max(1, int(max_read_pool))
        self._pool_cond = threading.Condition()
        self._idle_readers = []
        self._total_readers = 0
        self._active_readers = 0
        self._closing = False
        self._closed = False
        self._read_local = threading.local()

        self.db = sqlite3.connect(
            str(path_obj),
            check_same_thread=False,
            isolation_level=None,
            factory=_TrackedConnection,
        )
        self.db.row_factory = sqlite3.Row
        _register_query_functions(self.db)
        self.db.execute('PRAGMA foreign_keys=ON')
        self.db.execute('PRAGMA busy_timeout=5000')
        try:
            with self.lock:
                store_migrations.preflight_check(
                    self.db,
                    self.owner,
                    expected_tenant_id=self.expected_tenant_id,
                    allow_tenant_bootstrap=allow_tenant_bootstrap,
                )
                if hasattr(self, '_check_rsi_schema'):
                    self._check_rsi_schema()
                if not is_memory:
                    self._ensure_wal_mode()
                self.schema_version = store_migrations.run_migrations(
                    self.db,
                    self.owner,
                    before_version_stamp=before_version_stamp,
                    expected_tenant_id=self.expected_tenant_id,
                    allow_tenant_bootstrap=allow_tenant_bootstrap,
                )
            with self.transaction():
                self._seed_default_watch_topics()
                self._reconcile_watch_lifecycle()
                self._reconcile_delivery_engagement()
                if not self.tenant_mode and hasattr(self, '_init_rsi_schema'):
                    self._init_rsi_schema()
        except BaseException:
            self.db.close()
            self._closed = True
            raise
        if not is_memory:
            try:
                path_obj.chmod(0o600)
            except OSError:
                pass

    def _ensure_wal_mode(self):
        """Enable WAL mode safely under concurrent openers without spurious SQLITE_BUSY."""
        for attempt in range(50):
            try:
                cur = str(self.db.execute('PRAGMA journal_mode').fetchone()[0]).lower()
                if cur == 'wal':
                    return
                res = str(self.db.execute('PRAGMA journal_mode=WAL').fetchone()[0]).lower()
                if res == 'wal':
                    return
            except sqlite3.OperationalError as exc:
                msg = str(exc).lower()
                if ('locked' in msg or 'busy' in msg) and attempt < 49:
                    time.sleep(0.05)
                    continue
                raise
            if attempt < 49:
                time.sleep(0.05)
        raise sqlite3.OperationalError(f'Cannot enable SQLite WAL mode (journal_mode={res})')

    def _build_ro_uri(self):
        quoted = urllib.parse.quote(str(self.path), safe='/')
        return f'file:{quoted}?mode=ro'

    def _open_reader(self):
        conn = sqlite3.connect(
            self._build_ro_uri(),
            uri=True,
            check_same_thread=False,
            isolation_level=None,
        )
        conn.row_factory = sqlite3.Row
        _register_query_functions(conn)
        conn.execute('PRAGMA query_only=ON')
        conn.execute('PRAGMA foreign_keys=ON')
        conn.execute('PRAGMA busy_timeout=5000')
        return conn

    def _check_open(self, *, reentrant=False):
        if self._closed or (self._closing and not reentrant):
            raise sqlite3.ProgrammingError('Cannot operate on a closed Store')

    @contextmanager
    def read_connection(self, *, blocking=True):
        """Yield a consistent read connection.

        - Inside a same-thread write transaction or on `:memory:`, reuses `self.db` under `self.lock`.
        - Reentrant within the same thread: shares one pooled WAL reader and one `BEGIN DEFERRED` snapshot.
        - Never holds `self.lock` on file-backed WAL reads, eliminating foreground/background contention.
        - If blocking is false, yields None when the memory writer or all file readers are busy.
        """
        writer = self._tx_owner == threading.get_ident()
        current = getattr(self._read_local, 'conn', None)
        self._check_open(reentrant=writer or current is not None)
        if writer or current is not None:
            yield self.db if writer else current
            return

        if self.path is None:
            if not self.lock.acquire(blocking=blocking):
                yield None
                return
            try:
                self._check_open()
                self._read_local.conn = self.db
                yield self.db
            finally:
                self._read_local.conn = None
                self.lock.release()
            return

        conn = None
        broken = False
        with self._pool_cond:
            available = self._pool_cond.wait_for(
                lambda: self._closing or self._active_readers < self._max_read_pool,
                timeout=None if blocking else 0,
            )
            self._check_open()
            if available:
                self._active_readers += 1
                if self._idle_readers:
                    conn = self._idle_readers.pop()
                else:
                    self._total_readers += 1
        if not available:
            yield None
            return

        if conn is None:
            try:
                conn = self._open_reader()
            except BaseException:
                with self._pool_cond:
                    self._total_readers -= 1
                    self._active_readers -= 1
                    self._pool_cond.notify_all()
                raise

        try:
            conn.execute('BEGIN DEFERRED')
            # Attach facade trace callback AFTER BEGIN DEFERRED so internal transaction
            # control SQL never skews application query count assertions.
            trace_cb = getattr(self.db, '_trace_cb', None)
            if trace_cb is not None:
                conn.set_trace_callback(trace_cb)
            self._read_local.conn = conn
            yield conn
        except sqlite3.DatabaseError:
            broken = True
            raise
        finally:
            self._read_local.conn = None
            try:
                conn.set_trace_callback(None)
            except Exception:
                broken = True
            try:
                if conn.in_transaction:
                    conn.execute('ROLLBACK')
            except Exception:
                broken = True
            with self._pool_cond:
                self._active_readers -= 1
                if broken or self._closing or self._closed:
                    self._total_readers -= 1
                    try:
                        conn.close()
                    except Exception:
                        pass
                else:
                    self._idle_readers.append(conn)
                self._pool_cond.notify_all()

    def reader_pool_stats(self):
        with self._pool_cond:
            return {
                'total': self._total_readers,
                'idle': len(self._idle_readers),
                'active': self._active_readers,
                'max_pool': self._max_read_pool,
            }

    @contextmanager
    def transaction(self):
        self._check_open(reentrant=self._tx_owner == threading.get_ident())
        with self.lock:
            outer = self.depth == 0
            self._check_open(reentrant=not outer)
            if outer:
                self.db.execute('BEGIN IMMEDIATE')
                self._tx_owner = threading.get_ident()
            self.depth += 1
            try:
                yield
                if outer:
                    self.db.execute('COMMIT')
            except BaseException:
                if outer:
                    try:
                        self.db.execute('ROLLBACK')
                    except sqlite3.Error:
                        pass
                raise
            finally:
                self.depth -= 1
                if self.depth == 0:
                    self._tx_owner = None

    def close(self):
        if self._tx_owner == threading.get_ident() or getattr(self._read_local, 'conn', None) is not None:
            raise sqlite3.ProgrammingError('Cannot close Store from an active transaction or read connection')
        deadline = time.monotonic() + _CLOSE_TIMEOUT
        with self._pool_cond:
            self._closing = True
            self._pool_cond.notify_all()
            while self._idle_readers:
                conn = self._idle_readers.pop()
                self._total_readers -= 1
                conn.close()
            while self._active_readers > 0:
                rem = deadline - time.monotonic()
                if rem <= 0:
                    raise TimeoutError('Timed out waiting for Store readers to finish')
                self._pool_cond.wait(timeout=rem)
        if not self.lock.acquire(timeout=max(0.0, deadline - time.monotonic())):
            raise TimeoutError('Timed out waiting for Store writer to finish')
        try:
            if not self._closed:
                self.db.close()
                self._closed = True
        finally:
            self.lock.release()

    def assert_owner(self, owner):
        with self.read_connection() as conn:
            row = conn.execute("SELECT value FROM meta WHERE key='owner'").fetchone()
            if row is None:
                raise RuntimeError('数据库架构损坏：缺少 owner 记录')
            if row['value'] != owner:
                raise PermissionError('数据目录属于其他账号')

    @contextmanager
    def acquire_dispatch_lock(self, scope, dispatch_key):
        """Serialize same-key dispatches across threads AND independent backend instances without holding SQLite locks."""
        import hashlib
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
        with self.read_connection() as conn:
            row = conn.execute(
                'SELECT * FROM multimodal_dispatches WHERE scope=? AND dispatch_key=?',
                (scope, dispatch_key),
            ).fetchone()
            return dict(row) if row is not None else None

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
            stamp = current_now_iso()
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
                (status, payload, error, current_now_iso(), scope, dispatch_key),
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
                 filename, parse_status, extracted_chars, preview, summary_json, current_now_iso()),
            )
            return obj_id

    def list_channel_objects(self, channel, before_message_id, *, kind=None, limit=20):
        """Return registered objects in the same channel after memory_context_floor and strictly before before_message_id."""
        with self.read_connection() as conn:
            cur = conn.execute('SELECT rowid FROM messages WHERE id=? AND channel=?', (before_message_id, channel)).fetchone()
            if cur is None:
                return []
            floor_row = conn.execute("SELECT CAST(value AS INTEGER) AS v FROM meta WHERE key='memory_context_floor'").fetchone()
            floor = int(floor_row['v']) if floor_row and floor_row['v'] is not None else 0
            params = [channel, floor, cur['rowid']]
            kind_sql = ''
            if kind is not None:
                kind_sql = ' AND co.kind = ?'
                params.append(kind)
            params.append(int(limit))
            rows = conn.execute(
                f'''SELECT co.*, m.rowid AS msg_rowid, m.created_at AS msg_created_at
                    FROM channel_objects co
                    JOIN messages m ON m.channel = co.channel AND (co.message_id = m.id OR (co.message_id IS NULL AND m.external_id = co.parent_message_id))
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
