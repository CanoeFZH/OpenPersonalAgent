"""Atomic PRAGMA user_version numbered SQLite migrations with legacy V0 & integrity verification."""
from __future__ import annotations

import json
import re
import sqlite3

from . import memory as personal

SCHEMA_VERSION = 4

_V1_CORE_TABLES = (
    'CREATE TABLE IF NOT EXISTS meta(key TEXT PRIMARY KEY,value TEXT NOT NULL)',
    '''CREATE TABLE IF NOT EXISTS messages(id TEXT PRIMARY KEY,channel TEXT NOT NULL,external_id TEXT NOT NULL,
       text TEXT NOT NULL,created_at TEXT NOT NULL,result TEXT,UNIQUE(channel,external_id))''',
    '''CREATE TABLE IF NOT EXISTS items(id TEXT PRIMARY KEY,type TEXT NOT NULL,title TEXT NOT NULL,status TEXT NOT NULL,
       facts TEXT NOT NULL,suggestions TEXT NOT NULL,next_action TEXT NOT NULL,due_at TEXT,next_followup TEXT,
       source_message_id TEXT NOT NULL REFERENCES messages(id),created_at TEXT NOT NULL,updated_at TEXT NOT NULL)''',
    '''CREATE TABLE IF NOT EXISTS events(id TEXT PRIMARY KEY,item_id TEXT NOT NULL REFERENCES items(id),
       source_message_id TEXT NOT NULL REFERENCES messages(id),text TEXT NOT NULL,snapshot TEXT NOT NULL,created_at TEXT NOT NULL)''',
    '''CREATE TABLE IF NOT EXISTS memories(id TEXT PRIMARY KEY,text TEXT NOT NULL,
       source_message_id TEXT NOT NULL REFERENCES messages(id),created_at TEXT NOT NULL)''',
    '''CREATE TABLE IF NOT EXISTS outbox(id TEXT PRIMARY KEY,item_id TEXT NOT NULL REFERENCES items(id),
       scheduled_for TEXT NOT NULL,text TEXT NOT NULL,status TEXT NOT NULL,error TEXT,created_at TEXT NOT NULL,updated_at TEXT NOT NULL,
       UNIQUE(item_id,scheduled_for))''',
    '''CREATE TABLE IF NOT EXISTS delivery_events(id TEXT PRIMARY KEY,outbox_id TEXT NOT NULL REFERENCES outbox(id),
       status TEXT NOT NULL,error TEXT,created_at TEXT NOT NULL)''',
    '''CREATE TABLE IF NOT EXISTS routines(id TEXT PRIMARY KEY,kind TEXT NOT NULL,title TEXT NOT NULL,
       schedule TEXT NOT NULL,weekday INTEGER,day_of_month INTEGER,time_hm TEXT NOT NULL,enabled INTEGER NOT NULL DEFAULT 1,
       next_run_at TEXT,last_run_at TEXT,source_message_id TEXT NOT NULL REFERENCES messages(id),
       created_at TEXT NOT NULL,updated_at TEXT NOT NULL)''',
    '''CREATE TABLE IF NOT EXISTS routine_deliveries(id TEXT PRIMARY KEY,
       routine_id TEXT NOT NULL REFERENCES routines(id) ON DELETE CASCADE,
       scheduled_for TEXT NOT NULL,text TEXT NOT NULL,status TEXT NOT NULL,error TEXT,
       created_at TEXT NOT NULL,updated_at TEXT NOT NULL,UNIQUE(routine_id,scheduled_for))''',
    '''CREATE TABLE IF NOT EXISTS feedback(id TEXT PRIMARY KEY,note TEXT NOT NULL,
       harness TEXT NOT NULL,status TEXT NOT NULL DEFAULT 'open',
       source_message_id TEXT NOT NULL REFERENCES messages(id),created_at TEXT NOT NULL,
       context_turn_count INTEGER)''',
    '''CREATE TABLE IF NOT EXISTS feedback_snapshots(
       feedback_id TEXT PRIMARY KEY REFERENCES feedback(id) ON DELETE CASCADE,
       version INTEGER NOT NULL DEFAULT 1,
       channel TEXT NOT NULL,
       turns TEXT NOT NULL,
       truncated INTEGER NOT NULL DEFAULT 0,
       redacted INTEGER NOT NULL DEFAULT 0,
       created_at TEXT NOT NULL)''',
    '''CREATE TABLE IF NOT EXISTS channel_objects(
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
       UNIQUE(channel, parent_message_id, seq, kind))''',
    '''CREATE TABLE IF NOT EXISTS multimodal_dispatches(
       scope TEXT NOT NULL,
       dispatch_key TEXT NOT NULL,
       fingerprint TEXT NOT NULL,
       status TEXT NOT NULL,
       result_json TEXT,
       error TEXT,
       updated_at TEXT NOT NULL,
       PRIMARY KEY(scope, dispatch_key))''',
    '''CREATE TABLE IF NOT EXISTS feature_jobs(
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
       deployed_at TEXT,
       claim_token TEXT NOT NULL DEFAULT '',
       proposal_frozen_at TEXT,
       deploy_grant_id TEXT NOT NULL DEFAULT '',
       approved_head_sha TEXT NOT NULL DEFAULT '',
       approved_pr_number INTEGER,
       approved_at TEXT,
       grant_consumed_at TEXT,
       merge_sha TEXT NOT NULL DEFAULT '')''',
    '''CREATE TABLE IF NOT EXISTS diag_requests(
       id TEXT PRIMARY KEY,
       job_id TEXT NOT NULL DEFAULT '',
       status TEXT NOT NULL,
       result_text TEXT NOT NULL DEFAULT '',
       created_at TEXT NOT NULL,
       updated_at TEXT NOT NULL,
       claim_token TEXT NOT NULL DEFAULT '')''',
    '''CREATE TABLE IF NOT EXISTS moa_jobs(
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
       finished_at TEXT)''',
    '''CREATE TABLE IF NOT EXISTS system_notifications(
       id TEXT PRIMARY KEY,
       source_type TEXT NOT NULL,
       source_id TEXT NOT NULL,
       dedupe_key TEXT UNIQUE,
       scheduled_for TEXT NOT NULL,
       text TEXT NOT NULL,
       status TEXT NOT NULL,
       error TEXT,
       created_at TEXT NOT NULL,
       updated_at TEXT NOT NULL)''',
    '''CREATE TABLE IF NOT EXISTS message_provenance(
       message_id TEXT PRIMARY KEY REFERENCES messages(id) ON DELETE CASCADE,
       channel TEXT NOT NULL,
       verified_owner INTEGER NOT NULL DEFAULT 0,
       modality TEXT NOT NULL DEFAULT 'text',
       is_standalone INTEGER NOT NULL DEFAULT 0,
       is_synthetic INTEGER NOT NULL DEFAULT 0,
       memory_eligible INTEGER NOT NULL DEFAULT 1,
       created_at TEXT NOT NULL)''',
    '''CREATE TABLE IF NOT EXISTS proactive_threads(
       topic_key TEXT PRIMARY KEY,
       topic TEXT NOT NULL,
       summary TEXT NOT NULL DEFAULT '',
       evidence_json TEXT NOT NULL DEFAULT '[]',
       heat_score REAL NOT NULL DEFAULT 0,
       last_seen_at TEXT NOT NULL,
       last_surfaced_at TEXT,
       muted_until TEXT,
       ignored_streak INTEGER NOT NULL DEFAULT 0,
       updated_at TEXT NOT NULL)''',
    '''CREATE TABLE IF NOT EXISTS proactive_actions(
       id TEXT PRIMARY KEY,
       seq INTEGER NOT NULL UNIQUE,
       topic_key TEXT NOT NULL,
       kind TEXT NOT NULL,
       tier TEXT NOT NULL,
       status TEXT NOT NULL,
       title TEXT NOT NULL,
       result_text TEXT NOT NULL,
       dedupe_key TEXT UNIQUE,
       evidence_json TEXT NOT NULL DEFAULT '[]',
       source_channel TEXT NOT NULL DEFAULT '',
       source_item_id TEXT NOT NULL DEFAULT '',
       payload_json TEXT NOT NULL DEFAULT '{}',
       memory_context_version INTEGER NOT NULL DEFAULT 0,
       expires_at TEXT,
       created_at TEXT NOT NULL,
       updated_at TEXT NOT NULL,
       surfaced_at TEXT,
       engaged_at TEXT)''',
    '''CREATE TABLE IF NOT EXISTS proactive_memory_effects(
       action_id TEXT PRIMARY KEY REFERENCES proactive_actions(id) ON DELETE CASCADE,
       memory_id TEXT NOT NULL,
       memory_text TEXT NOT NULL,
       memory_updated_at TEXT NOT NULL,
       undone INTEGER NOT NULL DEFAULT 0,
       undone_at TEXT,
       idempotency_key TEXT UNIQUE,
       created_at TEXT NOT NULL)''',
    '''CREATE TABLE IF NOT EXISTS proactive_deliveries(
       id TEXT PRIMARY KEY,
       action_id TEXT NOT NULL UNIQUE REFERENCES proactive_actions(id) ON DELETE CASCADE,
       topic_key TEXT NOT NULL,
       text TEXT NOT NULL,
       status TEXT NOT NULL,
       error TEXT,
       reserved_at TEXT,
       authorized_at TEXT,
       sent_at TEXT,
       engaged_at TEXT,
       dispatch_connector_id TEXT,
       dispatch_recipient_id TEXT,
       dispatch_attempt_id TEXT,
       created_at TEXT NOT NULL,
       updated_at TEXT NOT NULL)''',
    '''CREATE TABLE IF NOT EXISTS proactive_runs(
       id TEXT PRIMARY KEY,
       trigger TEXT NOT NULL,
       status TEXT NOT NULL,
       reason TEXT NOT NULL DEFAULT '',
       started_at TEXT NOT NULL,
       expires_at TEXT NOT NULL,
       completed_at TEXT)''',
    '''CREATE TABLE IF NOT EXISTS proactive_action_members(
       action_id TEXT NOT NULL REFERENCES proactive_actions(id) ON DELETE CASCADE,
       topic_key TEXT NOT NULL,
       event_id TEXT NOT NULL DEFAULT '',
       PRIMARY KEY(action_id, topic_key, event_id))''',
    '''CREATE TABLE IF NOT EXISTS watch_topics(
       topic_key TEXT PRIMARY KEY,
       display_name TEXT NOT NULL,
       kind TEXT NOT NULL,
       auth_origin TEXT NOT NULL DEFAULT 'preset',
       aliases_json TEXT NOT NULL DEFAULT '[]',
       status TEXT NOT NULL DEFAULT 'active',
       revision INTEGER NOT NULL DEFAULT 1,
       muted_until TEXT,
       last_engaged_at TEXT,
       created_at TEXT NOT NULL,
       updated_at TEXT NOT NULL)''',
    '''CREATE TABLE IF NOT EXISTS watch_sources(
       id TEXT PRIMARY KEY,
       topic_key TEXT NOT NULL REFERENCES watch_topics(topic_key) ON DELETE CASCADE,
       adapter TEXT NOT NULL,
       url TEXT NOT NULL DEFAULT '',
       query TEXT NOT NULL DEFAULT '',
       tier INTEGER NOT NULL DEFAULT 2,
       expected_owner TEXT NOT NULL DEFAULT '',
       etag TEXT NOT NULL DEFAULT '',
       last_modified TEXT NOT NULL DEFAULT '',
       baselined_at TEXT,
       last_attempt_at TEXT,
       last_success_at TEXT,
       last_status TEXT NOT NULL DEFAULT 'pending',
       last_error TEXT NOT NULL DEFAULT '',
       last_item_count INTEGER NOT NULL DEFAULT 0,
       consecutive_failures INTEGER NOT NULL DEFAULT 0,
       next_due_at TEXT,
       revision INTEGER NOT NULL DEFAULT 1,
       created_at TEXT NOT NULL,
       updated_at TEXT NOT NULL,
       UNIQUE(topic_key, adapter, url, query))''',
    '''CREATE TABLE IF NOT EXISTS watch_source_items(
       id TEXT PRIMARY KEY,
       source_id TEXT NOT NULL REFERENCES watch_sources(id) ON DELETE CASCADE,
       external_id TEXT NOT NULL,
       canonical_url TEXT NOT NULL DEFAULT '',
       event_key TEXT NOT NULL,
       title TEXT NOT NULL,
       summary TEXT NOT NULL DEFAULT '',
       published_at TEXT NOT NULL DEFAULT '',
       publisher TEXT NOT NULL DEFAULT '',
       first_seen_at TEXT NOT NULL,
       UNIQUE(source_id, external_id))''',
    '''CREATE TABLE IF NOT EXISTS watch_events(
       id TEXT PRIMARY KEY,
       event_key TEXT NOT NULL UNIQUE,
       primary_topic_key TEXT NOT NULL REFERENCES watch_topics(topic_key) ON DELETE CASCADE,
       entity_name TEXT NOT NULL,
       event_kind TEXT NOT NULL,
       version_key TEXT NOT NULL DEFAULT '',
       title TEXT NOT NULL,
       summary TEXT NOT NULL DEFAULT '',
       evidence_json TEXT NOT NULL DEFAULT '[]',
       tier INTEGER NOT NULL DEFAULT 2,
       materiality_score INTEGER NOT NULL DEFAULT 0,
       publishers_json TEXT NOT NULL DEFAULT '[]',
       status TEXT NOT NULL DEFAULT 'candidate',
       editorial_decision TEXT NOT NULL DEFAULT '',
       action_id TEXT NOT NULL DEFAULT '',
       published_at TEXT NOT NULL DEFAULT '',
       first_seen_at TEXT NOT NULL,
       updated_at TEXT NOT NULL)''',
    '''CREATE TABLE IF NOT EXISTS im_connectors(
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
       last_message_at TEXT)''',
)

_V4_INDEXES = (
    "CREATE INDEX IF NOT EXISTS system_notifications_queue ON system_notifications(scheduled_for) WHERE status='queued'",
    'CREATE INDEX IF NOT EXISTS idx_channel_objects_lookup ON channel_objects(channel, kind, parent_message_id, seq)',
    'CREATE INDEX IF NOT EXISTS idx_message_provenance_chan ON message_provenance(channel, verified_owner, created_at)',
    'CREATE INDEX IF NOT EXISTS idx_proactive_actions_lookup ON proactive_actions(status, tier, expires_at)',
    'CREATE INDEX IF NOT EXISTS idx_proactive_actions_topic ON proactive_actions(topic_key, status)',
    "CREATE INDEX IF NOT EXISTS idx_followup_action_item ON proactive_actions(source_item_id, topic_key) WHERE kind='followup_draft'",
    "CREATE INDEX IF NOT EXISTS idx_stuck_task_age ON items(COALESCE(julianday(updated_at),0)) WHERE type='task' AND status IN ('open','waiting')",
    'CREATE INDEX IF NOT EXISTS idx_proactive_deliveries_status ON proactive_deliveries(status, updated_at)',
    'CREATE INDEX IF NOT EXISTS idx_proactive_action_members_topic ON proactive_action_members(topic_key)',
    'CREATE INDEX IF NOT EXISTS idx_watch_sources_due ON watch_sources(topic_key, baselined_at, next_due_at)',
    'CREATE INDEX IF NOT EXISTS idx_watch_source_items_event ON watch_source_items(event_key)',
    'CREATE INDEX IF NOT EXISTS idx_watch_events_topic_status ON watch_events(primary_topic_key, status, first_seen_at)',
)

# Column order differs across supported legacy schemas. Extra application tables and
# columns are allowed. Each Store-owned field must still be usable after migration.
_REQUIRED_SCHEMA_COLUMNS = {
    'meta': 'key value',
    'messages': 'id channel external_id text created_at result',
    'items': (
        'id type title status facts suggestions next_action due_at next_followup source_message_id '
        'created_at updated_at'
    ),
    'events': 'id item_id source_message_id text snapshot created_at',
    'memories': (
        'id text source_message_id created_at kind topic slot updated_at superseded importance tags '
        'access_count last_accessed_at'
    ),
    'outbox': 'id item_id scheduled_for text status error created_at updated_at',
    'delivery_events': 'id outbox_id status error created_at',
    'routines': (
        'id kind title schedule weekday day_of_month time_hm enabled next_run_at last_run_at '
        'source_message_id created_at updated_at'
    ),
    'routine_deliveries': 'id routine_id scheduled_for text status error created_at updated_at',
    'feedback': 'id note harness status source_message_id created_at context_turn_count',
    'feedback_snapshots': 'feedback_id version channel turns truncated redacted created_at',
    'channel_objects': (
        'id channel parent_message_id seq kind object_ref message_id filename parse_status '
        'extracted_chars preview summary_json created_at'
    ),
    'multimodal_dispatches': 'scope dispatch_key fingerprint status result_json error updated_at',
    'feature_jobs': (
        'id seq message_id channel request_text status stage branch_name base_sha head_sha pr_number '
        'pr_url summary changed_files_json diff_stat regression_summary deploy_result error '
        'diagnostic_log cancel_requested created_at updated_at started_at finished_at deployed_at '
        'claim_token proposal_frozen_at deploy_grant_id approved_head_sha approved_pr_number '
        'approved_at grant_consumed_at merge_sha'
    ),
    'diag_requests': 'id job_id status result_text created_at updated_at claim_token',
    'moa_jobs': (
        'id seq message_id channel request_text trigger_source mode engine claim_token status stage '
        'fast_reply delegated_agents_json final_reply duration_seconds error cancel_requested '
        'created_at updated_at started_at finished_at'
    ),
    'system_notifications': (
        'id source_type source_id dedupe_key scheduled_for text status error created_at updated_at'
    ),
    'message_provenance': (
        'message_id channel verified_owner modality is_standalone is_synthetic memory_eligible '
        'created_at'
    ),
    'proactive_threads': (
        'topic_key topic summary evidence_json heat_score last_seen_at last_surfaced_at muted_until '
        'ignored_streak updated_at'
    ),
    'proactive_actions': (
        'id seq topic_key kind tier status title result_text dedupe_key evidence_json source_channel '
        'source_item_id payload_json memory_context_version expires_at created_at updated_at '
        'surfaced_at engaged_at'
    ),
    'proactive_memory_effects': (
        'action_id memory_id memory_text memory_updated_at undone undone_at idempotency_key created_at'
    ),
    'proactive_deliveries': (
        'id action_id topic_key text status error reserved_at authorized_at sent_at engaged_at '
        'dispatch_connector_id dispatch_recipient_id dispatch_attempt_id created_at updated_at'
    ),
    'proactive_runs': 'id trigger status reason started_at expires_at completed_at',
    'proactive_action_members': 'action_id topic_key event_id',
    'watch_topics': (
        'topic_key display_name kind auth_origin aliases_json status revision muted_until '
        'last_engaged_at created_at updated_at'
    ),
    'watch_sources': (
        'id topic_key adapter url query tier expected_owner etag last_modified baselined_at '
        'last_attempt_at last_success_at last_status last_error last_item_count consecutive_failures '
        'next_due_at revision created_at updated_at'
    ),
    'watch_source_items': (
        'id source_id external_id canonical_url event_key title summary published_at publisher '
        'first_seen_at'
    ),
    'watch_events': (
        'id event_key primary_topic_key entity_name event_kind version_key title summary evidence_json '
        'tier materiality_score publishers_json status editorial_decision action_id published_at '
        'first_seen_at updated_at'
    ),
    'memory_turns': 'message_id conversational',
    'memory_exclusions': 'slot through_rowid',
    'memory_versions': 'id memory_id slot topic text source_message_id valid_from valid_until reason',
    'memory_forgotten_terms': 'id slot term source_message_id through_rowid created_at',
    'im_connectors': (
        'connector_id platform display_name capabilities_json bound_sender_id '
        'webhook_url webhook_secret metadata_json created_at updated_at last_seen_at last_message_at'
    ),
}


def _table_exists(db, name):
    return db.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (name,)
    ).fetchone() is not None


def _table_columns(db, name):
    return {row['name'] for row in db.execute(f'PRAGMA table_info({name})')}


def _migrate_v1_core_tables(db, owner):
    for stmt in _V1_CORE_TABLES:
        db.execute(stmt)
    db.execute('INSERT OR IGNORE INTO meta VALUES (?,?)', ('owner', owner))
    row = db.execute("SELECT value FROM meta WHERE key='owner'").fetchone()
    if row and row['value'] != owner:
        raise PermissionError('数据目录属于其他账号')


def _migrate_v2_memory_schema(db, _owner):
    columns = _table_columns(db, 'memories')
    for column, default in [
        ('kind', 'explicit'), ('topic', 'other'), ('slot', ''),
        ('updated_at', ''), ('superseded', '0'),
    ]:
        if column not in columns:
            db.execute(f"ALTER TABLE memories ADD COLUMN {column} TEXT NOT NULL DEFAULT '{default}'")
    if 'importance' not in columns:
        db.execute('ALTER TABLE memories ADD COLUMN importance INTEGER NOT NULL DEFAULT 3')
    if 'tags' not in columns:
        db.execute("ALTER TABLE memories ADD COLUMN tags TEXT NOT NULL DEFAULT '[]'")
    if 'access_count' not in columns:
        db.execute('ALTER TABLE memories ADD COLUMN access_count INTEGER NOT NULL DEFAULT 0')
    if 'last_accessed_at' not in columns:
        db.execute("ALTER TABLE memories ADD COLUMN last_accessed_at TEXT NOT NULL DEFAULT ''")
    db.execute(
        """CREATE TABLE IF NOT EXISTS memory_turns(
           message_id TEXT PRIMARY KEY REFERENCES messages(id), conversational INTEGER NOT NULL)"""
    )
    db.execute(
        """CREATE TABLE IF NOT EXISTS memory_exclusions(
           slot TEXT PRIMARY KEY, through_rowid INTEGER NOT NULL)"""
    )
    db.execute(
        """CREATE TABLE IF NOT EXISTS memory_versions(
           id TEXT PRIMARY KEY,
           memory_id TEXT NOT NULL,
           slot TEXT NOT NULL,
           topic TEXT NOT NULL,
           text TEXT NOT NULL,
           source_message_id TEXT NOT NULL DEFAULT '',
           valid_from TEXT NOT NULL,
           valid_until TEXT NOT NULL,
           reason TEXT NOT NULL DEFAULT 'superseded')"""
    )
    db.execute('CREATE INDEX IF NOT EXISTS idx_memory_versions_mem ON memory_versions(memory_id, valid_until)')
    db.execute('CREATE INDEX IF NOT EXISTS idx_memory_versions_slot ON memory_versions(slot, valid_until)')
    db.execute(
        """CREATE TABLE IF NOT EXISTS memory_forgotten_terms(
           id TEXT PRIMARY KEY,
           slot TEXT NOT NULL,
           term TEXT NOT NULL DEFAULT '',
           source_message_id TEXT NOT NULL DEFAULT '',
           through_rowid INTEGER NOT NULL,
           created_at TEXT NOT NULL)"""
    )
    db.execute('CREATE INDEX IF NOT EXISTS idx_memory_forgotten_rowid ON memory_forgotten_terms(through_rowid)')
    legacy = db.execute(
        """SELECT p.id,p.text FROM memories p JOIN messages m ON m.id=p.source_message_id
           WHERE p.slot='' ORDER BY m.rowid,p.rowid"""
    ).fetchall()
    last_by_slot = {}
    for row in legacy:
        fact = personal.classify(row['text'])
        older_id = last_by_slot.get(fact.slot)
        if older_id:
            db.execute("UPDATE memories SET superseded='1' WHERE id=?", (older_id,))
        last_by_slot[fact.slot] = row['id']
        db.execute(
            'UPDATE memories SET slot=?,topic=?,updated_at=created_at WHERE id=?',
            (fact.slot, fact.topic, row['id']),
        )
    to_backfill = db.execute(
        "SELECT id, text, topic, kind FROM memories WHERE superseded='0' AND (tags='' OR tags='[]')"
    ).fetchall()
    for row in to_backfill:
        imp = personal.compute_importance(row['text'], row['topic'], row['kind'])
        tags_json = json.dumps(personal.extract_keywords(row['text'], row['topic']), ensure_ascii=False)
        db.execute('UPDATE memories SET importance=?, tags=? WHERE id=?', (imp, tags_json, row['id']))


def _migrate_v3_additive_columns(db, _owner):
    routine_cols = _table_columns(db, 'routines')
    if 'day_of_month' not in routine_cols:
        db.execute('ALTER TABLE routines ADD COLUMN day_of_month INTEGER')
    fb_cols = _table_columns(db, 'feedback')
    if 'context_turn_count' not in fb_cols:
        db.execute('ALTER TABLE feedback ADD COLUMN context_turn_count INTEGER')
    fj_cols = _table_columns(db, 'feature_jobs')
    if 'diagnostic_log' not in fj_cols:
        db.execute("ALTER TABLE feature_jobs ADD COLUMN diagnostic_log TEXT NOT NULL DEFAULT ''")
    for col_name, col_def in (
        ('claim_token', "TEXT NOT NULL DEFAULT ''"),
        ('proposal_frozen_at', 'TEXT'),
        ('deploy_grant_id', "TEXT NOT NULL DEFAULT ''"),
        ('approved_head_sha', "TEXT NOT NULL DEFAULT ''"),
        ('approved_pr_number', 'INTEGER'),
        ('approved_at', 'TEXT'),
        ('grant_consumed_at', 'TEXT'),
        ('merge_sha', "TEXT NOT NULL DEFAULT ''"),
    ):
        if col_name not in fj_cols:
            db.execute(f'ALTER TABLE feature_jobs ADD COLUMN {col_name} {col_def}')
    db.execute(
        "UPDATE feature_jobs SET status='awaiting_deploy', stage='awaiting_deploy' "
        "WHERE status='deploy_queued' AND (deploy_grant_id IS NULL OR TRIM(deploy_grant_id)='')"
    )
    dr_cols = _table_columns(db, 'diag_requests')
    if 'claim_token' not in dr_cols:
        db.execute("ALTER TABLE diag_requests ADD COLUMN claim_token TEXT NOT NULL DEFAULT ''")
    mj_cols = _table_columns(db, 'moa_jobs')
    if 'engine' not in mj_cols:
        db.execute("ALTER TABLE moa_jobs ADD COLUMN engine TEXT NOT NULL DEFAULT 'antigravity'")
    if 'claim_token' not in mj_cols:
        db.execute("ALTER TABLE moa_jobs ADD COLUMN claim_token TEXT NOT NULL DEFAULT ''")
    pd_cols = _table_columns(db, 'proactive_deliveries')
    for col_name in ('authorized_at', 'dispatch_connector_id', 'dispatch_recipient_id', 'dispatch_attempt_id'):
        if col_name not in pd_cols:
            db.execute(f'ALTER TABLE proactive_deliveries ADD COLUMN {col_name} TEXT')
    # Reconcile legacy meta.wechat_sender into im_connectors once during migration (zero DML on reads).
    deleted_row = db.execute("SELECT value FROM meta WHERE key='im_wechat_connector_deleted'").fetchone()
    if not (deleted_row and deleted_row['value'] == '1'):
        ws_row = db.execute("SELECT value FROM meta WHERE key='wechat_sender'").fetchone()
        ws = (ws_row['value'] or '').strip() if ws_row else ''
        if ws:
            ex = db.execute("SELECT bound_sender_id FROM im_connectors WHERE connector_id='wechat'").fetchone()
            lm_row = db.execute("SELECT value FROM meta WHERE key='wechat_last_message_at'").fetchone()
            lm = (lm_row['value'] or None) if lm_row else None
            stamp = lm or '1970-01-01T00:00:00+00:00'
            if ex is None:
                db.execute(
                    'INSERT INTO im_connectors VALUES (?,?,?,?,?,?,?,?,?,?,?,?)',
                    (
                        'wechat', 'wechat', 'WeChat',
                        '["text","voice","image","video","file","push_outbox"]',
                        ws, '', '', '{}', stamp, stamp, stamp, lm,
                    ),
                )
            elif not ex['bound_sender_id']:
                db.execute(
                    "UPDATE im_connectors SET bound_sender_id=?, last_message_at=COALESCE(last_message_at, ?) WHERE connector_id='wechat'",
                    (ws, lm),
                )


def _migrate_v4_indexes(db, _owner):
    for stmt in _V4_INDEXES:
        db.execute(stmt)


MIGRATIONS = (
    (1, 'core_tables', _migrate_v1_core_tables),
    (2, 'memory_schema', _migrate_v2_memory_schema),
    (3, 'additive_columns', _migrate_v3_additive_columns),
    (4, 'secondary_indexes', _migrate_v4_indexes),
)


def _has_populated_user_data(db):
    """An ownerless v0 database may only be adopted if all user tables are empty."""
    tables = db.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT GLOB 'sqlite_*'")
    for (name,) in tables:
        quoted_name = '"' + name.replace('"', '""') + '"'
        if db.execute(f'SELECT 1 FROM {quoted_name} LIMIT 1').fetchone() is not None:
            return True
    return False


def _verify_owner(db, owner, *, required):
    if not _table_exists(db, 'meta'):
        if required:
            raise RuntimeError('数据库架构损坏：缺少核心表 meta')
        return
    if not {'key', 'value'} <= _table_columns(db, 'meta'):
        raise RuntimeError('数据库架构损坏：meta 缺少 key 或 value 字段')
    row = db.execute("SELECT value FROM meta WHERE key='owner'").fetchone()
    if row is None:
        if required:
            raise RuntimeError('数据库架构损坏：缺少 owner 记录')
    elif row['value'] != owner:
        raise PermissionError('数据目录属于其他账号')


def verify_tenant_marker(db, expected_tenant_id, *, allow_bootstrap=False):
    """Fail-closed check binding SQLite meta.tenant_id against the expected deployment tenant."""
    from .tenant_boundary import validate_tenant_id

    if expected_tenant_id is not None:
        expected_tenant_id = validate_tenant_id(expected_tenant_id)
    has_meta = _table_exists(db, 'meta')
    row = None
    if has_meta:
        if not {'key', 'value'} <= _table_columns(db, 'meta'):
            raise RuntimeError('数据库架构损坏：meta 缺少 key 或 value 字段')
        markers = db.execute("SELECT value FROM meta WHERE key='tenant_id' LIMIT 2").fetchall()
        if len(markers) > 1:
            raise PermissionError('数据库的租户标识不唯一')
        row = markers[0] if markers else None
    if row is not None:
        try:
            actual_tid = validate_tenant_id(row['value'])
        except ValueError as exc:
            raise PermissionError('数据库的 tenant_id 标识无效') from exc
        if actual_tid != expected_tenant_id:
            raise PermissionError('数据库租户标识与运行实例不匹配')
        return

    if expected_tenant_id is None:
        return

    cur_ver = int(db.execute('PRAGMA user_version').fetchone()[0])
    if allow_bootstrap and cur_ver == 0 and not has_meta and not _has_populated_user_data(db):
        return
    raise PermissionError(f'拒绝在租户 {expected_tenant_id} 中挂载未标记租户身份的数据库')


def verify_current_schema_integrity(db, owner):
    """Require every Store-owned table, column, and partial queue index before accepting the current version."""
    _verify_owner(db, owner, required=True)
    tables = {row[0] for row in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    for table, columns in _REQUIRED_SCHEMA_COLUMNS.items():
        if table not in tables:
            raise RuntimeError(f'数据库架构损坏：缺少核心表 {table}')
        missing = set(columns.split()) - _table_columns(db, table)
        if missing:
            raise RuntimeError(f'数据库架构损坏：表 {table} 缺少字段 {sorted(missing)}')
    for table, required_keys in (
        ('im_connectors', {('connector_id',)}),
        ('messages', {('id',), ('channel', 'external_id')}),
        ('system_notifications', {('id',), ('dedupe_key',)}),
        ('proactive_actions', {('id',), ('seq',), ('dedupe_key',)}),
        ('proactive_deliveries', {('id',), ('action_id',)}),
    ):
        indexes = db.execute('SELECT name FROM pragma_index_list(?) WHERE "unique" AND NOT partial', (table,))
        keys = {tuple(r[0] for r in db.execute('SELECT name FROM pragma_index_info(?) ORDER BY seqno', (name,)))
                for (name,) in indexes}
        if not required_keys <= keys:
            raise RuntimeError(f'数据库架构损坏：表 {table} 缺少唯一约束 {sorted(required_keys - keys)}')
    idx_row = db.execute(
        "SELECT sql FROM sqlite_master WHERE type='index' AND tbl_name='system_notifications' "
        "AND name='system_notifications_queue'"
    ).fetchone()
    definition = idx_row['sql'] if idx_row and idx_row['sql'] else ''
    if not re.search(r"(?i:\bwhere\s+\(*\s*status)\s*=\s*'queued'\s*\)*\s*$", definition):
        raise RuntimeError('数据库架构损坏：缺少系统通知队列索引 system_notifications_queue')


def preflight_check(db, owner, *, expected_tenant_id=None, allow_tenant_bootstrap=False):
    """Read-only fail-closed check before enabling WAL or executing any writes."""
    cur_ver = int(db.execute('PRAGMA user_version').fetchone()[0])
    if cur_ver < 0:
        raise RuntimeError(f'数据库架构损坏：无效的 user_version {cur_ver}')
    if cur_ver > SCHEMA_VERSION:
        raise RuntimeError(f'数据库架构版本 v{cur_ver} 高于当前程序支持版本 v{SCHEMA_VERSION}，拒绝降级打开')
    verify_tenant_marker(db, expected_tenant_id, allow_bootstrap=allow_tenant_bootstrap)
    if cur_ver == SCHEMA_VERSION:
        verify_current_schema_integrity(db, owner)
    else:
        owner_required = (cur_ver != 0) or _has_populated_user_data(db)
        _verify_owner(db, owner, required=owner_required)
    return cur_ver


def run_migrations(db, owner, *, before_version_stamp=None, expected_tenant_id=None, allow_tenant_bootstrap=False):
    """Run all pending numbered migrations atomically, checking version, owner & tenant before any write."""
    cur_ver = preflight_check(
        db, owner,
        expected_tenant_id=expected_tenant_id,
        allow_tenant_bootstrap=allow_tenant_bootstrap,
    )

    for target_ver, _name, fn in MIGRATIONS:
        if cur_ver >= target_ver:
            continue
        db.execute('BEGIN IMMEDIATE')
        try:
            # A concurrent opener may have completed this step while we waited.
            cur_ver = preflight_check(
                db, owner,
                expected_tenant_id=expected_tenant_id,
                allow_tenant_bootstrap=allow_tenant_bootstrap,
            )
            if cur_ver >= target_ver:
                db.execute('ROLLBACK')
                continue
            fn(db, owner)
            if target_ver == 1 and expected_tenant_id is not None and allow_tenant_bootstrap:
                db.execute("INSERT OR IGNORE INTO meta(key, value) VALUES ('tenant_id', ?)", (expected_tenant_id,))
            if before_version_stamp is not None:
                before_version_stamp(target_ver, db)
            if target_ver == SCHEMA_VERSION:
                verify_current_schema_integrity(db, owner)
                verify_tenant_marker(db, expected_tenant_id, allow_bootstrap=False)
            db.execute(f'PRAGMA user_version = {int(target_ver)}')
            db.execute('COMMIT')
            cur_ver = target_ver
        except BaseException:
            if db.in_transaction:
                try:
                    db.execute('ROLLBACK')
                except sqlite3.Error:
                    pass
            raise
    return cur_ver
