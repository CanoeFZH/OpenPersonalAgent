"""Host-only persistence, privacy-epoch revocation, and atomic revision management for PA-151 RSI.

Strict invariants:
- NEVER creates tables, schema markers, or writes when `self.tenant_mode` is True; rejects
  contaminated tenant DBs that contain RSI tables or `meta.rsi_schema_version`.
- Keeps core `PRAGMA user_version` untouched (additive tables + `meta.rsi_schema_version='1'`)
  for rollback compatibility.
- Privacy revocation (`delete_memory`, `clear_memories`) atomically increments `meta.rsi_privacy_epoch`
  and invalidates prior-epoch active/pending revisions, synthetic candidates, and pending RSI reviews.
- `collect_rsi_signals()` performs all privacy filtering inside the store and returns ONLY
  aggregate counts and Shanghai hour buckets (zero raw chat text, filenames, or PII).
"""
from __future__ import annotations

from collections import Counter
from datetime import datetime, timedelta, timezone
import hashlib
import json

from . import case_review_policy
from . import memory as personal
from . import proactive_policy
from . import rsi_policy
from .store_base import _MESSAGE_CONTROL_KIND, current_now_iso as now_iso, string, uid

RSI_SCHEMA_VERSION = '1'
RSI_HOST_TABLES = frozenset({'rsi_revisions', 'rsi_synthetic_cases'})
MAX_SYNTHETIC_CASE_SEQ = 9999
# Fixed identifiers for behavior tables ordered by SQLite insertion rowid.
_RSI_FLOORS = {
    'rsi_floor_actions': ('proactive_actions', 'created_at'),
    'rsi_floor_deliveries': ('proactive_deliveries', 'created_at'),
    'rsi_floor_watch_events': ('watch_events', 'first_seen_at'),
    'rsi_floor_watch_topics': ('watch_topics', 'created_at'),
}


def memory_paused_result() -> dict:
    return {'ok': True, 'status': 'memory_paused', 'revision': None, 'cases': [], 'created_reviews': []}


def _parse_iso(ts: str | None) -> datetime | None:
    if not ts:
        return None
    try:
        dt = datetime.fromisoformat(str(ts).strip().replace('Z', '+00:00'))
        return dt if dt.tzinfo is not None else dt.replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def _utc_iso(dt: datetime) -> str:
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).isoformat(timespec='seconds')


def _shanghai_iso_week(dt: datetime) -> str:
    sh = rsi_policy.to_shanghai(dt)
    iso_cal = sh.isocalendar()
    return f'{iso_cal.year}-W{iso_cal.week:02d}'


class RsiRepository:
    """Host-only repository mixin attached to Store."""

    def _check_rsi_schema(self):
        """Validate RSI additive schema pre-WAL in ONE atomic read snapshot for BOTH host and tenant DBs."""
        if not self.db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='meta'").fetchone():
            return
        rows = self.db.execute(
            """SELECT 'table' AS kind, name AS val FROM sqlite_master
               WHERE type='table' AND name IN ('rsi_revisions', 'rsi_synthetic_cases')
               UNION ALL
               SELECT 'marker' AS kind, COALESCE(value, '') AS val FROM meta
               WHERE key='rsi_schema_version'"""
        ).fetchall()
        present_tables = {r[1] for r in rows if r[0] == 'table'}
        markers = [r[1] for r in rows if r[0] == 'marker']
        marker = markers[0] if markers else None

        if getattr(self, 'tenant_mode', False):
            if marker is not None or present_tables:
                raise RuntimeError('隔离租户数据库禁止包含宿主机 RSI 表或架构标记')
            return

        if marker is None and not present_tables:
            # Clean legacy host DB without RSI tables or marker -> allowed!
            return
        if marker is None and present_tables:
            raise RuntimeError(f'数据库架构损坏：缺少 rsi_schema_version 标记但存在残余 RSI 表 {sorted(present_tables)}')
        if str(marker or '') != RSI_SCHEMA_VERSION:
            raise RuntimeError('不支持的 RSI 架构版本')
        missing = RSI_HOST_TABLES - present_tables
        if missing:
            raise RuntimeError(f'数据库架构损坏：缺少 RSI 表 {sorted(missing)}')

    def _init_rsi_schema(self):
        """Create host-only RSI tables and schema marker (NEVER runs on tenants)."""
        if getattr(self, 'tenant_mode', False):
            return
        for stmt in (
            '''CREATE TABLE IF NOT EXISTS rsi_revisions(
                id TEXT PRIMARY KEY,
                seq INTEGER NOT NULL UNIQUE,
                mode TEXT NOT NULL,
                status TEXT NOT NULL,
                parent_revision_id TEXT NOT NULL DEFAULT '',
                privacy_epoch INTEGER NOT NULL DEFAULT 0,
                memory_cleared_floor INTEGER NOT NULL DEFAULT 0,
                memory_context_floor INTEGER NOT NULL DEFAULT 0,
                fingerprint TEXT NOT NULL DEFAULT '',
                signal_digest TEXT NOT NULL DEFAULT '',
                profile_json TEXT NOT NULL,
                diff_json TEXT NOT NULL,
                signals_json TEXT NOT NULL,
                reason_summary TEXT NOT NULL DEFAULT '',
                created_at TEXT NOT NULL,
                applied_at TEXT NOT NULL DEFAULT '',
                rolled_back_at TEXT NOT NULL DEFAULT ''
            )''',
            'CREATE INDEX IF NOT EXISTS idx_rsi_revisions_status_seq ON rsi_revisions(status, seq DESC)',
            'CREATE INDEX IF NOT EXISTS idx_rsi_revisions_epoch ON rsi_revisions(privacy_epoch, seq DESC)',
            '''CREATE TABLE IF NOT EXISTS rsi_synthetic_cases(
                id TEXT PRIMARY KEY,
                seq INTEGER NOT NULL UNIQUE,
                cluster_key TEXT NOT NULL,
                template_id TEXT NOT NULL,
                template_version INTEGER NOT NULL DEFAULT 1,
                issue_code TEXT NOT NULL,
                privacy_epoch INTEGER NOT NULL DEFAULT 0,
                evidence_count INTEGER NOT NULL DEFAULT 0,
                distinct_days INTEGER NOT NULL DEFAULT 0,
                status TEXT NOT NULL DEFAULT 'candidate',
                revision_id TEXT NOT NULL DEFAULT '',
                review_id TEXT NOT NULL DEFAULT '',
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            )''',
            'CREATE INDEX IF NOT EXISTS idx_rsi_cases_cluster_epoch ON rsi_synthetic_cases(cluster_key, privacy_epoch, status)',
        ):
            self.db.execute(stmt)
        self.db.execute(
            "INSERT OR IGNORE INTO meta(key, value) VALUES ('rsi_schema_version', ?)",
            (RSI_SCHEMA_VERSION,),
        )

        # Older RSI stores recorded only seconds. Treat ties in that epoch as private.
        since = self._rsi_meta_conn(self.db, 'rsi_privacy_epoch_since')
        if since:
            for key, (table, created) in _RSI_FLOORS.items():
                if not self._rsi_meta_conn(self.db, key):
                    floor = self.db.execute(
                        f'SELECT COALESCE(MAX(rowid), 0) FROM {table} WHERE {created} <= ?', (since,),
                    ).fetchone()[0]
                    self._rsi_set_meta(key, floor)

    def _require_host_rsi(self):
        if getattr(self, 'tenant_mode', False):
            raise PermissionError('隔离租户永久禁用宿主机 RSI 自进化能力')

    def _rsi_meta_conn(self, conn, key: str, default: str = '') -> str:
        row = conn.execute('SELECT value FROM meta WHERE key=?', (key,)).fetchone()
        return str(row['value']) if (row is not None and row['value'] is not None) else default

    def _rsi_set_meta(self, key: str, value: str | int) -> None:
        self.db.execute('INSERT OR REPLACE INTO meta(key, value) VALUES (?, ?)', (key, str(value)))

    def rsi_privacy_epoch(self) -> int:
        if getattr(self, 'tenant_mode', False):
            return 0
        with self.read_connection() as conn:
            raw = self._rsi_meta_conn(conn, 'rsi_privacy_epoch', '0').strip()
            return int(raw) if raw.isdecimal() else 0

    def _rsi_privacy_epoch_in_tx(self) -> int:
        row = self.db.execute("SELECT value FROM meta WHERE key='rsi_privacy_epoch'").fetchone()
        raw = str(row[0]).strip() if (row is not None and row[0] is not None) else '0'
        return int(raw) if raw.isdecimal() else 0

    def _on_rsi_privacy_revocation_in_tx(self, reason: str, *, now: str | None = None) -> int:
        """Atomically advance privacy epoch and revoke all derived RSI state inside caller's write tx."""
        if getattr(self, 'tenant_mode', False):
            return 0
        tables = {r[0] for r in self.db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        when = now or now_iso()
        new_epoch = self._rsi_privacy_epoch_in_tx() + 1
        self._rsi_set_meta('rsi_privacy_epoch', str(new_epoch))
        self._rsi_set_meta('rsi_privacy_epoch_since', when)
        for key, (table, _) in _RSI_FLOORS.items():
            floor = self.db.execute(f'SELECT COALESCE(MAX(rowid), 0) FROM {table}').fetchone()[0]
            self._rsi_set_meta(key, floor)
        self._rsi_set_meta('rsi_active_revision_id', '')
        self._rsi_set_meta('rsi_last_rollback_fingerprint', '')
        self._rsi_set_meta('rsi_last_rollback_signal_digest', '')
        if 'rsi_revisions' in tables:
            self.db.execute(
                """UPDATE rsi_revisions
                   SET status='invalidated_privacy', rolled_back_at=?
                   WHERE privacy_epoch < ? AND status IN ('applied', 'pending', 'shadow')""",
                (when, new_epoch),
            )
        if 'rsi_synthetic_cases' in tables:
            self.db.execute(
                """UPDATE rsi_synthetic_cases
                   SET status='invalidated_privacy', updated_at=?
                   WHERE privacy_epoch < ? AND status IN ('candidate', 'verified', 'exported')""",
                (when, new_epoch),
            )
        return new_epoch

    def rsi_config(self) -> dict:
        if getattr(self, 'tenant_mode', False):
            return {
                'mode': 'off',
                'active_revision_id': '',
                'privacy_epoch': 0,
                'last_auto_apply_at': '',
                'auto_escalate_l3': False,
                'l3_auto_pr_available': False,
            }
        with self.read_connection() as conn:
            raw_mode = self._rsi_meta_conn(conn, 'rsi_mode', rsi_policy.DEFAULT_RSI_MODE).strip().lower()
            mode = raw_mode if raw_mode in rsi_policy.RSI_MODES else 'off'  # Fail closed on corruption
            active_id = self._rsi_meta_conn(conn, 'rsi_active_revision_id', '').strip()
            raw_ep = self._rsi_meta_conn(conn, 'rsi_privacy_epoch', '0').strip()
            epoch = int(raw_ep) if raw_ep.isdecimal() else 0
            last_apply = self._rsi_meta_conn(conn, 'rsi_last_auto_apply_at', '').strip()
        return {
            'mode': mode,
            'active_revision_id': active_id,
            'privacy_epoch': epoch,
            'last_auto_apply_at': last_apply,
            'auto_escalate_l3': False,
            'l3_auto_pr_available': False,
        }

    def update_rsi_config(self, *, mode=None, auto_escalate_l3=None) -> dict:
        self._require_host_rsi()
        with self.transaction():
            if mode is not None:
                m = str(mode or '').strip().lower()
                if m not in rsi_policy.RSI_MODES:
                    raise ValueError('mode 仅支持 auto、confirm、shadow 或 off')
                self._rsi_set_meta('rsi_mode', m)
            if auto_escalate_l3 is not None:
                if not isinstance(auto_escalate_l3, bool):
                    raise ValueError('auto_escalate_l3 必须是布尔值')
                if auto_escalate_l3:
                    raise ValueError('开源版未启用自动 L3 PR 升级；请使用离线 Proactive Base-vs-Head 指标门禁')
                self._rsi_set_meta('rsi_auto_escalate_l3', '0')
        return self.rsi_config()

    def _active_rsi_profile_conn(self, conn) -> dict:
        if getattr(self, 'tenant_mode', False) or not self._memory_enabled(conn):
            return rsi_policy.baseline_profile()
        raw_mode = self._rsi_meta_conn(conn, 'rsi_mode', rsi_policy.DEFAULT_RSI_MODE).strip().lower()
        if raw_mode not in ('auto', 'confirm'):
            return rsi_policy.baseline_profile()
        active_id = self._rsi_meta_conn(conn, 'rsi_active_revision_id', '').strip()
        if not active_id:
            return rsi_policy.baseline_profile()
        raw_ep = self._rsi_meta_conn(conn, 'rsi_privacy_epoch', '0').strip()
        cur_epoch = int(raw_ep) if raw_ep.isdecimal() else 0
        row = conn.execute(
            "SELECT profile_json, status, privacy_epoch FROM rsi_revisions WHERE id=?",
            (active_id,),
        ).fetchone()
        if row is None or row['status'] != 'applied' or int(row['privacy_epoch'] or 0) != cur_epoch:
            return rsi_policy.baseline_profile()
        try:
            parsed = json.loads(row['profile_json'])
        except ValueError:
            return rsi_policy.baseline_profile()
        return rsi_policy.clamp_policy_profile(parsed)

    def active_rsi_profile(self) -> dict:
        if getattr(self, 'tenant_mode', False):
            return rsi_policy.baseline_profile()
        with self.read_connection() as conn:
            return self._active_rsi_profile_conn(conn)

    def _row_to_revision(self, row) -> dict:
        def _jload(raw, fallback):
            try:
                return json.loads(raw) if raw else fallback
            except ValueError:
                return fallback

        return {
            'id': row['id'],
            'seq': row['seq'],
            'mode': row['mode'],
            'status': row['status'],
            'parent_revision_id': row['parent_revision_id'],
            'privacy_epoch': int(row['privacy_epoch'] or 0),
            'fingerprint': row['fingerprint'],
            'profile': rsi_policy.clamp_policy_profile(_jload(row['profile_json'], {})),
            'diff': _jload(row['diff_json'], {}),
            'signals': _jload(row['signals_json'], {}),
            'reason_summary': row['reason_summary'],
            'created_at': row['created_at'],
            'applied_at': row['applied_at'],
            'rolled_back_at': row['rolled_back_at'],
        }

    def _row_to_synthetic_case(self, row, *, include_case_obj: bool = True) -> dict:
        out = {
            'id': row['id'],
            'seq': row['seq'],
            'cluster_key': row['cluster_key'],
            'template_id': row['template_id'],
            'template_version': int(row['template_version'] or 1),
            'issue_code': row['issue_code'],
            'privacy_epoch': int(row['privacy_epoch'] or 0),
            'evidence_count': int(row['evidence_count'] or 0),
            'distinct_days': int(row['distinct_days'] or 0),
            'status': row['status'],
            'revision_id': row['revision_id'],
            'review_id': row['review_id'],
            'created_at': row['created_at'],
            'updated_at': row['updated_at'],
        }
        if include_case_obj and row['status'] != 'invalidated_privacy':
            out['case'] = rsi_policy.render_synthetic_case(
                row['id'], row['template_id'], template_version=int(row['template_version'] or 1),
            )
        return out

    def _is_message_excluded_conn(self, conn, msg_row, forgotten_rows, excluded_slots) -> bool:
        """Apply strict privacy/secret/forget/exclusion check inside store before emitting any bucket."""
        text = str(msg_row['text'] or '')
        if not text or personal.contains_secret(text) or case_review_policy.contains_sensitive_preview(text):
            return True
        raw_res = msg_row['result']
        if not raw_res:
            return True
        try:
            res_obj = json.loads(raw_res)
        except ValueError:
            return True
        if not isinstance(res_obj, dict) or not res_obj or res_obj.get('control_turn'):
            return True
        reply_text = str(res_obj.get('reply') or '')
        if reply_text and (personal.contains_secret(reply_text) or case_review_policy.contains_sensitive_preview(reply_text)):
            return True
        mid = str(msg_row['id'] or '')
        rowid = int(msg_row['rowid'] or 0)
        texts = {text, reply_text} - {''}
        for frow in forgotten_rows:
            if int(frow['through_rowid'] or 0) < rowid:
                continue
            if frow['source_message_id'] and frow['source_message_id'] == mid:
                return True
            if frow['term']:
                for t in texts:
                    if frow['term'] in personal.normalized(t):
                        return True
        for slot, through_rowid in excluded_slots:
            if through_rowid < rowid:
                continue
            for t in texts:
                if slot in personal.memory_exclusion_slots(t):
                    return True
        return False

    def collect_rsi_signals(self, *, now: str | None = None, window_days: int = 30) -> dict:
        """Aggregate host-only behavioral signals with strict pre-aggregation privacy filtering.

        Returns ONLY aggregate counts, ratios, and Shanghai hour buckets (zero raw user prose).
        """
        self._require_host_rsi()
        now_dt = _parse_iso(now or now_iso()) or datetime.now(timezone.utc)
        cutoff_dt = now_dt - timedelta(days=max(1, min(90, int(window_days))))
        cutoff_iso = _utc_iso(cutoff_dt)

        with self.read_connection() as conn:
            if not self._memory_enabled(conn):
                return {'status': 'memory_paused', 'clean_message_samples': 0, 'active_hour_histogram': {}}
            floors = dict(conn.execute("SELECT key, value FROM meta WHERE key GLOB 'rsi_floor_*'"))
            mem_floor_s = self._rsi_meta_conn(conn, 'memory_cleared_floor', '0').strip()
            ctx_floor_s = self._rsi_meta_conn(conn, 'memory_context_floor', '0').strip()
            mem_floor = int(mem_floor_s) if mem_floor_s.isdecimal() else 0
            ctx_floor = int(ctx_floor_s) if ctx_floor_s.isdecimal() else 0
            eff_floor = max(mem_floor, ctx_floor)

            raw_ep = self._rsi_meta_conn(conn, 'rsi_privacy_epoch', '0').strip()
            privacy_epoch = int(raw_ep) if raw_ep.isdecimal() else 0
            epoch_since_raw = self._rsi_meta_conn(conn, 'rsi_privacy_epoch_since', '').strip()
            epoch_since_dt = _parse_iso(epoch_since_raw)
            eff_since_dt = max(cutoff_dt, epoch_since_dt) if epoch_since_dt is not None else cutoff_dt
            eff_since_iso = _utc_iso(eff_since_dt)

            forgotten_rows = conn.execute(
                'SELECT source_message_id, term, through_rowid FROM memory_forgotten_terms'
            ).fetchall()
            excluded_slots = [
                (str(r['slot']), int(r['through_rowid'] or 0))
                for r in conn.execute('SELECT slot, through_rowid FROM memory_exclusions').fetchall()
            ]
            forgotten_msg_ids = {str(r['source_message_id']) for r in forgotten_rows if r['source_message_id']}

            # 1) Verified owner clean active-hour histogram (Shanghai 0..23) — NEVER returns text!
            hour_counts: Counter[int] = Counter()
            msg_rows = conn.execute(
                f"""SELECT m.rowid, m.id, m.channel, m.text, m.result, m.created_at
                    FROM messages m
                    INNER JOIN message_provenance p ON p.message_id = m.id
                    WHERE m.rowid > ?
                      AND m.created_at >= ?
                      AND m.result IS NOT NULL AND m.result != ''
                      AND p.channel = m.channel
                      AND (m.channel GLOB 'wechat:*' OR m.channel GLOB 'im:*' OR m.channel = 'debug')
                      AND p.verified_owner = 1
                      AND p.is_standalone = 1
                      AND p.is_synthetic = 0
                      AND p.memory_eligible = 1
                      AND COALESCE(({_MESSAGE_CONTROL_KIND}), '') = ''
                    ORDER BY m.rowid DESC LIMIT 500""",
                (eff_floor, eff_since_iso),
            ).fetchall()
            clean_msg_samples = 0
            for mrow in msg_rows:
                mdt = _parse_iso(mrow['created_at'])
                if mdt is None or mdt < eff_since_dt or mdt > now_dt + timedelta(minutes=5):
                    continue
                if self._is_message_excluded_conn(conn, mrow, forgotten_rows, excluded_slots):
                    continue
                hour_counts[rsi_policy.to_shanghai(mdt).hour] += 1
                clean_msg_samples += 1

            # 2) L2 deliveries (30d, >= eff_since_dt): sent, engaged, 48h ignored, engaged hours
            deliv_rows = conn.execute(
                """SELECT status, sent_at, engaged_at, created_at
                   FROM proactive_deliveries
                   WHERE status='sent' AND sent_at IS NOT NULL AND created_at >= ? AND rowid > ?""",
                (eff_since_iso, int(floors.get('rsi_floor_deliveries', 0))),
            ).fetchall()
            sent_l2 = 0
            engaged_l2 = 0
            ignored_48h = 0
            engaged_hours: Counter[int] = Counter()
            cluster_days: dict[str, set[str]] = {
                'proactive_over_interrupt': set(),
                'proactive_missed_cancellation': set(),
                'memory_false_capture': set(),
                'watch_noisy_alert': set(),
            }
            for drow in deliv_rows:
                sdt = _parse_iso(drow['sent_at'])
                if sdt is None or sdt < eff_since_dt or sdt > now_dt + timedelta(minutes=5):
                    continue
                sent_l2 += 1
                edt = _parse_iso(drow['engaged_at'])
                if edt is not None:
                    engaged_l2 += 1
                    engaged_hours[rsi_policy.to_shanghai(edt).hour] += 1
                elif now_dt >= sdt + timedelta(seconds=proactive_policy.NON_RESPONSE_WINDOW_SECONDS):
                    ignored_48h += 1
                    cluster_days['proactive_over_interrupt'].add(proactive_policy.shanghai_day_key(sdt))

            # 3) Proactive actions by kind (30d, >= eff_since_dt, excluding forgotten sources)
            act_rows = conn.execute(
                """SELECT kind, status, evidence_json, created_at, updated_at
                   FROM proactive_actions
                   WHERE created_at >= ? AND rowid > ?""",
                (eff_since_iso, int(floors.get('rsi_floor_actions', 0))),
            ).fetchall()
            actions_by_kind: dict[str, dict[str, int]] = {}
            for arow in act_rows:
                cdt = _parse_iso(arow['created_at'])
                if cdt is None or cdt < eff_since_dt or cdt > now_dt + timedelta(minutes=5):
                    continue
                try:
                    ev_ids = json.loads(arow['evidence_json'] or '[]')
                except ValueError:
                    ev_ids = []
                if any(str(eid) in forgotten_msg_ids for eid in (ev_ids if isinstance(ev_ids, list) else [])):
                    continue
                kind = str(arow['kind'] or '').strip().lower()
                st = str(arow['status'] or '').strip().lower()
                bucket = actions_by_kind.setdefault(kind, {
                    'total': 0, 'consumed': 0, 'dismissed': 0, 'undone': 0, 'expired': 0, 'surfaced': 0,
                })
                bucket['total'] += 1
                if st in bucket:
                    bucket[st] += 1
                day_key = proactive_policy.shanghai_day_key(_parse_iso(arow['updated_at']) or cdt)
                if kind == 'research' and st in ('dismissed', 'undone'):
                    cluster_days['proactive_over_interrupt'].add(day_key)
                elif kind == 'followup_draft' and st in ('dismissed', 'undone'):
                    cluster_days['proactive_missed_cancellation'].add(day_key)
                elif kind == 'remember_auto' and st == 'undone':
                    cluster_days['memory_false_capture'].add(day_key)
                elif kind == 'watch_alert' and st in ('dismissed', 'undone'):
                    cluster_days['watch_noisy_alert'].add(day_key)

            # 4) Watch pushed_l2 & muted topics (>= eff_since_dt)
            watch_pushed = conn.execute(
                "SELECT COUNT(*) FROM watch_events WHERE status='pushed_l2' AND updated_at >= ? AND rowid > ?",
                (eff_since_iso, int(floors.get('rsi_floor_watch_events', 0))),
            ).fetchone()[0]
            muted_rows = conn.execute(
                "SELECT updated_at FROM watch_topics WHERE muted_until IS NOT NULL AND muted_until > ? AND updated_at >= ? AND rowid > ?",
                (_utc_iso(now_dt), eff_since_iso, int(floors.get('rsi_floor_watch_topics', 0))),
            ).fetchall()
            for mr in muted_rows:
                mdt = _parse_iso(mr['updated_at']) or now_dt
                cluster_days['watch_noisy_alert'].add(proactive_policy.shanghai_day_key(mdt))

            # 5) Open-source build has no private case_reviews runtime table; keep deterministic empty bucket.
            review_counts: Counter[str] = Counter()

        signals = {
            'window_days': int(window_days),
            'privacy_epoch': privacy_epoch,
            'memory_cleared_floor': mem_floor,
            'memory_context_floor': ctx_floor,
            'clean_message_samples': clean_msg_samples,
            'active_hour_histogram': {str(h): int(c) for h, c in sorted(hour_counts.items())},
            'deliveries': {
                'sent_l2': sent_l2,
                'engaged_l2': engaged_l2,
                'ignored_48h': ignored_48h,
                'engaged_hour_histogram': {str(h): int(c) for h, c in sorted(engaged_hours.items())},
            },
            'actions_by_kind': actions_by_kind,
            'watch': {
                'pushed_l2': int(watch_pushed or 0),
                'muted_topics': len(muted_rows),
            },
            'case_reviews_by_code': dict(sorted(review_counts.items())),
            'cluster_distinct_days': {k: len(v) for k, v in sorted(cluster_days.items())},
        }
        digest_raw = json.dumps(signals, sort_keys=True, separators=(',', ':'), ensure_ascii=False)
        signals['signal_digest'] = hashlib.sha256(digest_raw.encode('utf-8')).hexdigest()[:20]
        return signals

    def commit_rsi_cycle_result(
        self,
        *,
        signals: dict,
        proposal: dict,
        trigger: str = 'scheduler',
        force: bool = False,
        now: str | None = None,
    ) -> dict:
        """Atomically persist L1 revision, L2 synthetic cases, and eligible L3 case_review escalations."""
        self._require_host_rsi()
        when_dt = _parse_iso(now or now_iso()) or datetime.now(timezone.utc)
        when = _utc_iso(when_dt)
        week_key = _shanghai_iso_week(when_dt)

        with self.transaction():
            cur_epoch = self._rsi_privacy_epoch_in_tx()
            if not self._memory_enabled(self.db) or signals.get('status') == 'memory_paused':
                return memory_paused_result()
            if int(signals.get('privacy_epoch') or 0) != cur_epoch:
                return {'ok': True, 'status': 'aborted_privacy_epoch', 'revision': None, 'cases': [], 'created_reviews': []}

            # A pause and resume may both complete after collection but before this transaction.
            # Recheck the message boundary even when the privacy epoch itself did not change.
            context_floor = int(self._rsi_meta_conn(self.db, 'memory_context_floor', '0'))
            if int(signals.get('memory_context_floor') or 0) != context_floor:
                return {'ok': True, 'status': 'aborted_memory_context', 'revision': None, 'cases': [], 'created_reviews': []}

            cfg = self.rsi_config()
            mode = cfg['mode']
            if mode == 'off':
                return {'ok': True, 'status': 'disabled', 'revision': None, 'cases': [], 'created_reviews': []}

            cur_profile = self._active_rsi_profile_conn(self.db)
            proposed_profile = rsi_policy.clamp_policy_profile(proposal.get('proposed_profile'))
            diff = rsi_policy.profile_diff(cur_profile, proposed_profile)
            fp = rsi_policy.proposal_fingerprint(proposed_profile)
            sig_digest = str(signals.get('signal_digest') or '')

            rev_out = None
            rev_action = 'no_change'

            if diff:
                # Cross-process 6h auto-apply throttle (exact boundary: < 21600s throttled; >= 21600s allowed)
                throttled = False
                if mode == 'auto' and not force:
                    last_at = _parse_iso(cfg.get('last_auto_apply_at'))
                    if last_at is not None:
                        elapsed = (when_dt - last_at).total_seconds()
                        if 0 <= elapsed < rsi_policy.AUTO_CYCLE_COOLDOWN_SECONDS:
                            throttled = True
                # Anti-re-override right after explicit /rsi rollback on identical signals
                rb_fp = self._rsi_meta_conn(self.db, 'rsi_last_rollback_fingerprint', '').strip()
                rb_sig = self._rsi_meta_conn(self.db, 'rsi_last_rollback_signal_digest', '').strip()
                if not force and rb_fp and rb_fp == fp and rb_sig == sig_digest:
                    throttled = True
                    rev_action = 'skipped_after_rollback'

                if not throttled:
                    # Avoid duplicating an identical pending/shadow revision for the same fingerprint & epoch
                    existing_same = None
                    if mode in ('confirm', 'shadow'):
                        existing_same = self.db.execute(
                            """SELECT * FROM rsi_revisions
                               WHERE status=? AND privacy_epoch=? AND fingerprint=?
                               ORDER BY seq DESC LIMIT 1""",
                            ('pending' if mode == 'confirm' else 'shadow', cur_epoch, fp),
                        ).fetchone()
                    if existing_same is not None:
                        rev_out = self._row_to_revision(existing_same)
                        rev_action = f'existing_{existing_same["status"]}'
                    else:
                        next_seq = (self.db.execute('SELECT COALESCE(MAX(seq), 0) FROM rsi_revisions').fetchone()[0] or 0) + 1
                        rev_id = f'V-{next_seq:03d}'
                        parent_id = cfg['active_revision_id']
                        status = 'applied' if mode == 'auto' else ('pending' if mode == 'confirm' else 'shadow')
                        applied_at = when if status == 'applied' else ''
                        if status == 'applied':
                            self.db.execute(
                                "UPDATE rsi_revisions SET status='superseded' WHERE status='applied'"
                            )
                        self.db.execute(
                            '''INSERT INTO rsi_revisions(
                                 id, seq, mode, status, parent_revision_id,
                                 privacy_epoch, memory_cleared_floor, memory_context_floor,
                                 fingerprint, signal_digest, profile_json, diff_json, signals_json,
                                 reason_summary, created_at, applied_at, rolled_back_at
                               ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)''',
                            (
                                rev_id, next_seq, mode, status, parent_id,
                                cur_epoch,
                                int(signals.get('memory_cleared_floor') or 0),
                                int(signals.get('memory_context_floor') or 0),
                                fp, sig_digest,
                                json.dumps(proposed_profile, ensure_ascii=False, sort_keys=True),
                                json.dumps(diff, ensure_ascii=False, sort_keys=True),
                                json.dumps(signals, ensure_ascii=False, sort_keys=True),
                                str(proposal.get('reason_summary') or '')[:360],
                                when, applied_at, '',
                            ),
                        )
                        if status == 'applied':
                            self._rsi_set_meta('rsi_active_revision_id', rev_id)
                            self._rsi_set_meta('rsi_last_auto_apply_at', when)
                            self._rsi_set_meta('rsi_last_rollback_fingerprint', '')
                            self._rsi_set_meta('rsi_last_rollback_signal_digest', '')
                            note = (
                                f"🧬 自进化策略已自动更新为 {rev_id}（均在安全红线内）：\n"
                                f"{str(proposal.get('reason_summary') or '')[:220]}\n"
                                f"查看详情发 /rsi report；如需一键回退发 /rsi rollback"
                            )
                            if hasattr(self, 'enqueue_system_notification'):
                                self.enqueue_system_notification(
                                    'rsi_revision', rev_id, note, dedupe_key=f'rsi:applied:{rev_id}',
                                )
                        rev_row = self.db.execute('SELECT * FROM rsi_revisions WHERE id=?', (rev_id,)).fetchone()
                        rev_out = self._row_to_revision(rev_row)
                        rev_action = status
                elif rev_action == 'no_change':
                    rev_action = 'throttled_cooldown'

            # L2: Upsert zero-PII synthetic candidate cases (allowed in auto, confirm, shadow; never off)
            saved_cases = []
            created_reviews = []
            for cl in proposal.get('clusters') or ():
                ckey = str(cl.get('cluster_key') or '').strip()
                tid = str(cl.get('template_id') or '').strip()
                icode = str(cl.get('issue_code') or '').strip()
                ev_cnt = max(0, int(cl.get('evidence_count') or 0))
                dist_days = max(0, int(cl.get('distinct_days') or 0))
                if tid not in rsi_policy.SYNTHETIC_CASE_TEMPLATES or icode not in rsi_policy.RSI_ESCALATION_ISSUE_CODES:
                    continue
                tpl = rsi_policy.SYNTHETIC_CASE_TEMPLATES[tid]
                existing_case = self.db.execute(
                    """SELECT * FROM rsi_synthetic_cases
                       WHERE cluster_key=? AND privacy_epoch=? AND status != 'invalidated_privacy'
                       ORDER BY seq DESC LIMIT 1""",
                    (ckey, cur_epoch),
                ).fetchone()
                if existing_case is not None:
                    rs_id = existing_case['id']
                    # Validate reconstructed template is zero-PII before updating
                    rsi_policy.render_synthetic_case(rs_id, tid, template_version=tpl['template_version'])
                    self.db.execute(
                        """UPDATE rsi_synthetic_cases
                           SET evidence_count=?, distinct_days=?, revision_id=CASE WHEN ? != '' THEN ? ELSE revision_id END,
                               updated_at=?
                           WHERE id=?""",
                        (ev_cnt, dist_days, rev_out['id'] if rev_out else '', rev_out['id'] if rev_out else '', when, rs_id),
                    )
                else:
                    next_cseq = (self.db.execute('SELECT COALESCE(MAX(seq), 0) FROM rsi_synthetic_cases').fetchone()[0] or 0) + 1
                    if next_cseq > MAX_SYNTHETIC_CASE_SEQ:
                        continue  # Fail closed cleanly if 9999 synthetic IDs exhausted
                    rs_id = f'RS-{next_cseq:03d}'
                    rsi_policy.render_synthetic_case(rs_id, tid, template_version=tpl['template_version'])
                    self.db.execute(
                        '''INSERT INTO rsi_synthetic_cases(
                             id, seq, cluster_key, template_id, template_version, issue_code,
                             privacy_epoch, evidence_count, distinct_days, status,
                             revision_id, review_id, created_at, updated_at
                           ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)''',
                        (
                            rs_id, next_cseq, ckey, tid, tpl['template_version'], icode,
                            cur_epoch, ev_cnt, dist_days, 'candidate',
                            rev_out['id'] if rev_out else '', '', when, when,
                        ),
                    )

                # L3 (OpenPersonalAgent): record offline metric-gate candidates without private auto-PR DB writes.
                crow = self.db.execute('SELECT * FROM rsi_synthetic_cases WHERE id=?', (rs_id,)).fetchone()
                saved_cases.append(self._row_to_synthetic_case(crow))

        return {
            'ok': True,
            'status': rev_action,
            'mode': mode,
            'revision': rev_out,
            'cases': saved_cases,
            'created_reviews': created_reviews,
            'l3_auto_pr_available': False,
            'active_profile': self.active_rsi_profile(),
        }

    def apply_rsi_revision(self, revision_id: str | None = None, *, now: str | None = None) -> dict:
        """Atomically apply a pending (or specified) same-epoch revision."""
        self._require_host_rsi()
        when = now or now_iso()
        with self.transaction():
            cur_epoch = self._rsi_privacy_epoch_in_tx()
            mode = self._rsi_meta_conn(self.db, 'rsi_mode', rsi_policy.DEFAULT_RSI_MODE).strip().lower()
            if mode not in ('confirm', 'auto'):
                raise ValueError('请先将 RSI 模式切换为 confirm 或 auto，再应用策略版本')
            if revision_id:
                rid = rsi_policy.validate_revision_id(revision_id)
                row = self.db.execute('SELECT * FROM rsi_revisions WHERE id=?', (rid,)).fetchone()
                if row is None:
                    raise KeyError(f'RSI 策略版本 {rid} 不存在')
            else:
                row = self.db.execute(
                    "SELECT * FROM rsi_revisions WHERE status='pending' AND privacy_epoch=? ORDER BY seq DESC LIMIT 1",
                    (cur_epoch,),
                ).fetchone()
                if row is None:
                    raise KeyError('当前没有待确认的 RSI 策略版本')
                rid = row['id']
            if int(row['privacy_epoch'] or 0) != cur_epoch or row['status'] == 'invalidated_privacy':
                raise PermissionError(f'版本 {rid} 所属数据代际已因遗忘/清空而失效，禁止应用')
            if row['status'] == 'applied':
                return self._row_to_revision(row)
            if row['status'] not in ('pending', 'shadow', 'rolled_back', 'superseded'):
                raise ValueError(f'版本 {rid} 当前状态（{row["status"]}）不可应用')
            self.db.execute("UPDATE rsi_revisions SET status='superseded' WHERE status='applied' AND id != ?", (rid,))
            self.db.execute(
                "UPDATE rsi_revisions SET status='applied', applied_at=?, rolled_back_at='' WHERE id=?",
                (when, rid),
            )
            self._rsi_set_meta('rsi_active_revision_id', rid)
            self._rsi_set_meta('rsi_last_rollback_fingerprint', '')
            self._rsi_set_meta('rsi_last_rollback_signal_digest', '')
            updated = self.db.execute('SELECT * FROM rsi_revisions WHERE id=?', (rid,)).fetchone()
            return self._row_to_revision(updated)

    def rollback_rsi_revision(self, target: str | None = None, *, now: str | None = None) -> dict:
        """Atomically roll back active revision to parent, baseline, or a valid same-epoch revision."""
        self._require_host_rsi()
        when = now or now_iso()
        with self.transaction():
            cur_epoch = self._rsi_privacy_epoch_in_tx()
            cur_active_id = self._rsi_meta_conn(self.db, 'rsi_active_revision_id', '').strip()
            cur_active = (
                self.db.execute('SELECT * FROM rsi_revisions WHERE id=?', (cur_active_id,)).fetchone()
                if cur_active_id else None
            )

            target_raw = str(target or '').strip().lower()
            if target_raw == 'baseline':
                if cur_active is not None:
                    self.db.execute(
                        "UPDATE rsi_revisions SET status='rolled_back', rolled_back_at=? WHERE id=?",
                        (when, cur_active['id']),
                    )
                    self._rsi_set_meta('rsi_last_rollback_fingerprint', str(cur_active['fingerprint'] or ''))
                    self._rsi_set_meta('rsi_last_rollback_signal_digest', str(cur_active['signal_digest'] or ''))
                self._rsi_set_meta('rsi_active_revision_id', '')
                return {
                    'rolled_back_from': cur_active['id'] if cur_active else '',
                    'active_revision_id': '',
                    'active_profile': rsi_policy.baseline_profile(),
                }

            if target_raw:
                tid = rsi_policy.validate_revision_id(target_raw)
                trow = self.db.execute('SELECT * FROM rsi_revisions WHERE id=?', (tid,)).fetchone()
                if trow is None:
                    raise KeyError(f'RSI 策略版本 {tid} 不存在')
                if int(trow['privacy_epoch'] or 0) != cur_epoch or trow['status'] == 'invalidated_privacy':
                    raise PermissionError(f'版本 {tid} 所属数据代际已因遗忘/清空而失效，禁止回滚恢复')
                if cur_active is not None and cur_active['id'] != tid:
                    self.db.execute(
                        "UPDATE rsi_revisions SET status='rolled_back', rolled_back_at=? WHERE id=?",
                        (when, cur_active['id']),
                    )
                    self._rsi_set_meta('rsi_last_rollback_fingerprint', str(cur_active['fingerprint'] or ''))
                    self._rsi_set_meta('rsi_last_rollback_signal_digest', str(cur_active['signal_digest'] or ''))
                self.db.execute("UPDATE rsi_revisions SET status='superseded' WHERE status='applied' AND id != ?", (tid,))
                self.db.execute(
                    "UPDATE rsi_revisions SET status='applied', applied_at=?, rolled_back_at='' WHERE id=?",
                    (when, tid),
                )
                self._rsi_set_meta('rsi_active_revision_id', tid)
                return {
                    'rolled_back_from': cur_active['id'] if cur_active else '',
                    'active_revision_id': tid,
                    'active_profile': self._active_rsi_profile_conn(self.db),
                }

            # Default rollback: revert current active revision to its valid same-epoch parent or baseline.
            if cur_active is None:
                return {
                    'rolled_back_from': '',
                    'active_revision_id': '',
                    'active_profile': rsi_policy.baseline_profile(),
                }
            self.db.execute(
                "UPDATE rsi_revisions SET status='rolled_back', rolled_back_at=? WHERE id=?",
                (when, cur_active['id']),
            )
            self._rsi_set_meta('rsi_last_rollback_fingerprint', str(cur_active['fingerprint'] or ''))
            self._rsi_set_meta('rsi_last_rollback_signal_digest', str(cur_active['signal_digest'] or ''))
            parent_id = str(cur_active['parent_revision_id'] or '').strip()
            restored_id = ''
            if parent_id:
                prow = self.db.execute('SELECT * FROM rsi_revisions WHERE id=?', (parent_id,)).fetchone()
                if (prow is not None and int(prow['privacy_epoch'] or 0) == cur_epoch
                        and prow['status'] != 'invalidated_privacy'):
                    self.db.execute(
                        "UPDATE rsi_revisions SET status='applied', applied_at=?, rolled_back_at='' WHERE id=?",
                        (when, parent_id),
                    )
                    restored_id = parent_id
            self._rsi_set_meta('rsi_active_revision_id', restored_id)
            return {
                'rolled_back_from': cur_active['id'],
                'active_revision_id': restored_id,
                'active_profile': self._active_rsi_profile_conn(self.db),
            }

    def list_rsi_revisions(self, limit: int = 20) -> list[dict]:
        self._require_host_rsi()
        cap = max(1, min(int(limit), 100))
        with self.read_connection() as conn:
            rows = conn.execute('SELECT * FROM rsi_revisions ORDER BY seq DESC LIMIT ?', (cap,)).fetchall()
            return [self._row_to_revision(r) for r in rows]

    def list_rsi_synthetic_cases(self, limit: int = 20, *, active_epoch_only: bool = True) -> list[dict]:
        self._require_host_rsi()
        cap = max(1, min(int(limit), 100))
        with self.read_connection() as conn:
            if active_epoch_only:
                raw_ep = self._rsi_meta_conn(conn, 'rsi_privacy_epoch', '0').strip()
                cur_epoch = int(raw_ep) if raw_ep.isdecimal() else 0
                rows = conn.execute(
                    """SELECT * FROM rsi_synthetic_cases
                       WHERE privacy_epoch=? AND status != 'invalidated_privacy'
                       ORDER BY seq DESC LIMIT ?""",
                    (cur_epoch, cap),
                ).fetchall()
            else:
                rows = conn.execute(
                    'SELECT * FROM rsi_synthetic_cases ORDER BY seq DESC LIMIT ?', (cap,),
                ).fetchall()
            return [self._row_to_synthetic_case(r) for r in rows]

    def export_rsi_synthetic_cases_jsonl(self, limit: int = 50) -> str:
        """Render current-epoch zero-PII synthetic candidate cases as verified JSONL."""
        self._require_host_rsi()
        items = self.list_rsi_synthetic_cases(limit=limit, active_epoch_only=True)
        lines = []
        for item in reversed(items):
            case_obj = item.get('case')
            if not case_obj:
                continue
            rsi_policy.validate_zero_pii_object(case_obj)
            lines.append(json.dumps(case_obj, ensure_ascii=False))
        return ('\n'.join(lines) + '\n') if lines else ''

    def rsi_status(self, *, now: str | None = None) -> dict:
        self._require_host_rsi()
        cfg = self.rsi_config()
        with self.read_connection() as conn:
            cur_epoch = int(cfg['privacy_epoch'])
            total_revs = conn.execute('SELECT COUNT(*) FROM rsi_revisions').fetchone()[0]
            pending_revs = conn.execute(
                "SELECT COUNT(*) FROM rsi_revisions WHERE status='pending' AND privacy_epoch=?",
                (cur_epoch,),
            ).fetchone()[0]
            active_cases = conn.execute(
                "SELECT COUNT(*) FROM rsi_synthetic_cases WHERE privacy_epoch=? AND status != 'invalidated_privacy'",
                (cur_epoch,),
            ).fetchone()[0]
            active_rev_row = (
                conn.execute('SELECT * FROM rsi_revisions WHERE id=?', (cfg['active_revision_id'],)).fetchone()
                if cfg['active_revision_id'] else None
            )
            latest_rev_row = conn.execute('SELECT * FROM rsi_revisions ORDER BY seq DESC LIMIT 1').fetchone()
        return {
            'config': cfg,
            'active_profile': self.active_rsi_profile(),
            'is_baseline': rsi_policy.is_baseline_profile(self.active_rsi_profile()),
            'active_revision': self._row_to_revision(active_rev_row) if active_rev_row is not None else None,
            'latest_revision': self._row_to_revision(latest_rev_row) if latest_rev_row is not None else None,
            'total_revisions': int(total_revs or 0),
            'pending_revisions': int(pending_revs or 0),
            'active_synthetic_cases': int(active_cases or 0),
        }
