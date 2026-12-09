"""Store facade, host and tenant schemas, WAL pool, migrations, zero-DML reads, and delivery FSM."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from datetime import datetime
import hashlib
from itertools import product
import json
from pathlib import Path
import sqlite3
import tempfile
import threading
import unittest
from zoneinfo import ZoneInfo

from server import store_delivery_fsm as delivery_fsm
from server import store_migrations
from server.http_server import Application
from server.store import Store
from server.store_base import StoreBase
from server.store_im import ImConnectorsRepository
from server.store_rsi import RsiRepository
from server.store_items import ItemsRepository
from server.store_jobs import JobsRepository
from server.store_memory import MemoryRepository
from server.store_proactive import ProactiveRepository
from server.store_watch import WatchRepository

SHANGHAI = ZoneInfo('Asia/Shanghai')
OWNER = 'single-local-owner'

EXPECTED_TENANT_APP_TABLES = {
    'channel_objects', 'delivery_events', 'devices', 'diag_requests', 'events',
    'feature_jobs', 'feedback', 'feedback_snapshots', 'im_connectors',
    'inbox_bridge_links', 'inbox_conversions', 'inbox_entries',
    'inbox_pdf_meta', 'inbox_pdf_pages', 'items',
    'memories', 'memory_exclusions', 'memory_forgotten_terms', 'memory_turns',
    'memory_versions', 'message_provenance', 'messages', 'meta', 'moa_jobs',
    'multimodal_dispatches', 'outbox', 'proactive_action_members',
    'proactive_actions', 'proactive_deliveries', 'proactive_memory_effects',
    'proactive_runs', 'proactive_threads', 'routine_deliveries', 'routines',
    'system_notifications', 'watch_events', 'watch_source_items',
    'watch_sources', 'watch_topics', 'download_jobs',
}
EXPECTED_HOST_APP_TABLES = EXPECTED_TENANT_APP_TABLES | {
    'wechat_media_objects', 'wechat_media_receipts', 'rsi_revisions', 'rsi_synthetic_cases',
}


def _create_v0_opa_fixture(db_path: Path, *, explicit_moa_auto_route=None):
    """Build a populated e0e6233-era v0 OpenPersonalAgent SQLite database."""
    conn = sqlite3.connect(str(db_path))
    conn.executescript('''
        CREATE TABLE meta(key TEXT PRIMARY KEY, value TEXT NOT NULL);
        CREATE TABLE messages(id TEXT PRIMARY KEY, channel TEXT NOT NULL, external_id TEXT NOT NULL,
            text TEXT NOT NULL, created_at TEXT NOT NULL, result TEXT, UNIQUE(channel, external_id));
        CREATE TABLE items(id TEXT PRIMARY KEY, type TEXT NOT NULL, title TEXT NOT NULL, status TEXT NOT NULL,
            facts TEXT NOT NULL, suggestions TEXT NOT NULL, next_action TEXT NOT NULL, due_at TEXT,
            next_followup TEXT, source_message_id TEXT NOT NULL, created_at TEXT NOT NULL, updated_at TEXT NOT NULL);
        CREATE TABLE events(id TEXT PRIMARY KEY, item_id TEXT NOT NULL, kind TEXT NOT NULL, text TEXT NOT NULL,
            snapshot TEXT NOT NULL DEFAULT '{}', source_message_id TEXT NOT NULL, created_at TEXT NOT NULL);
        CREATE TABLE outbox(id TEXT PRIMARY KEY, item_id TEXT NOT NULL, scheduled_for TEXT NOT NULL,
            text TEXT NOT NULL, status TEXT NOT NULL, error TEXT, created_at TEXT NOT NULL, updated_at TEXT NOT NULL,
            UNIQUE(item_id, scheduled_for));
        CREATE TABLE memories(id TEXT PRIMARY KEY, text TEXT NOT NULL, source_message_id TEXT NOT NULL,
            superseded TEXT NOT NULL DEFAULT '0', created_at TEXT NOT NULL, kind TEXT DEFAULT 'inferred',
            topic TEXT DEFAULT 'other', importance INTEGER DEFAULT 3, tags TEXT DEFAULT '[]',
            access_count INTEGER DEFAULT 0, updated_at TEXT);
        CREATE TABLE memory_turns(message_id TEXT PRIMARY KEY, conversational INTEGER NOT NULL DEFAULT 0);
        CREATE TABLE memory_versions(id TEXT PRIMARY KEY, memory_id TEXT NOT NULL, slot TEXT NOT NULL,
            topic TEXT NOT NULL, text TEXT NOT NULL, source_message_id TEXT NOT NULL DEFAULT '',
            valid_from TEXT NOT NULL, valid_until TEXT NOT NULL, reason TEXT NOT NULL DEFAULT 'superseded');
        CREATE TABLE routines(id TEXT PRIMARY KEY, kind TEXT NOT NULL, title TEXT NOT NULL, schedule TEXT NOT NULL,
            time_hm TEXT NOT NULL, weekday INTEGER, day_of_month INTEGER, enabled INTEGER NOT NULL DEFAULT 1,
            next_run_at TEXT NOT NULL, last_run_at TEXT, source_message_id TEXT NOT NULL,
            created_at TEXT NOT NULL, updated_at TEXT NOT NULL);
        CREATE TABLE routine_deliveries(id TEXT PRIMARY KEY, routine_id TEXT NOT NULL, scheduled_for TEXT NOT NULL,
            text TEXT NOT NULL, status TEXT NOT NULL, error TEXT, created_at TEXT NOT NULL, updated_at TEXT NOT NULL,
            UNIQUE(routine_id, scheduled_for));
        CREATE TABLE feedback(id TEXT PRIMARY KEY, note TEXT NOT NULL, harness TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'open', source_message_id TEXT NOT NULL, created_at TEXT NOT NULL,
            context_turn_count INTEGER);
        CREATE TABLE feedback_snapshots(feedback_id TEXT PRIMARY KEY, version INTEGER NOT NULL DEFAULT 1,
            channel TEXT NOT NULL, turns TEXT NOT NULL, truncated INTEGER NOT NULL DEFAULT 0,
            redacted INTEGER NOT NULL DEFAULT 0, created_at TEXT NOT NULL);
        CREATE TABLE multimodal_dispatches(scope TEXT NOT NULL, dispatch_key TEXT NOT NULL, fingerprint TEXT NOT NULL,
            status TEXT NOT NULL, result_json TEXT, error TEXT, updated_at TEXT NOT NULL,
            PRIMARY KEY (scope, dispatch_key));
        CREATE TABLE channel_objects(id TEXT PRIMARY KEY, channel TEXT NOT NULL, parent_message_id TEXT NOT NULL,
            seq INTEGER NOT NULL, kind TEXT NOT NULL, object_ref TEXT NOT NULL, message_id TEXT,
            filename TEXT, parse_status TEXT, extracted_chars INTEGER, preview TEXT,
            summary_json TEXT NOT NULL, created_at TEXT NOT NULL, UNIQUE(channel, parent_message_id, seq, kind));
        CREATE TABLE feature_jobs(id TEXT PRIMARY KEY, seq INTEGER NOT NULL UNIQUE, message_id TEXT NOT NULL,
            channel TEXT NOT NULL, request_text TEXT NOT NULL, status TEXT NOT NULL, stage TEXT NOT NULL,
            cancel_requested INTEGER NOT NULL DEFAULT 0, branch_name TEXT, base_sha TEXT, head_sha TEXT,
            pr_number INTEGER, pr_url TEXT, summary TEXT, changed_files_json TEXT, diff_stat TEXT,
            regression_summary TEXT, deploy_result TEXT, error TEXT, diagnostic_log TEXT,
            created_at TEXT NOT NULL, updated_at TEXT NOT NULL, started_at TEXT, finished_at TEXT, deployed_at TEXT);
        CREATE TABLE diag_requests(id TEXT PRIMARY KEY, job_id TEXT, status TEXT NOT NULL, result_text TEXT,
            created_at TEXT NOT NULL, updated_at TEXT NOT NULL);
        CREATE TABLE moa_jobs(id TEXT PRIMARY KEY, seq INTEGER NOT NULL UNIQUE, message_id TEXT NOT NULL,
            channel TEXT NOT NULL, request_text TEXT NOT NULL, trigger_source TEXT NOT NULL DEFAULT 'explicit',
            mode TEXT NOT NULL DEFAULT 'general', status TEXT NOT NULL, stage TEXT NOT NULL,
            cancel_requested INTEGER NOT NULL DEFAULT 0, fast_reply TEXT, delegated_agents_json TEXT,
            final_reply TEXT, duration_seconds REAL, error TEXT, created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL, started_at TEXT, finished_at TEXT,
            engine TEXT NOT NULL DEFAULT 'antigravity', claim_token TEXT NOT NULL DEFAULT '');
        CREATE TABLE system_notifications(id TEXT PRIMARY KEY, source_type TEXT NOT NULL, source_id TEXT NOT NULL,
            dedupe_key TEXT NOT NULL UNIQUE, text TEXT NOT NULL, status TEXT NOT NULL, error TEXT,
            scheduled_for TEXT NOT NULL, created_at TEXT NOT NULL, updated_at TEXT NOT NULL);
        CREATE INDEX system_notifications_queue ON system_notifications(created_at, id) WHERE status='queued';
        CREATE TABLE im_connectors(connector_id TEXT PRIMARY KEY, platform TEXT NOT NULL, display_name TEXT NOT NULL,
            capabilities_json TEXT NOT NULL, bound_sender_id TEXT NOT NULL DEFAULT '',
            webhook_url TEXT NOT NULL DEFAULT '', webhook_secret TEXT NOT NULL DEFAULT '',
            metadata_json TEXT NOT NULL DEFAULT '{}', created_at TEXT NOT NULL, updated_at TEXT NOT NULL,
            last_seen_at TEXT NOT NULL, last_message_at TEXT);
        CREATE TABLE devices(token_hash TEXT PRIMARY KEY, created_at TEXT NOT NULL);
        CREATE TABLE inbox_entries(id TEXT PRIMARY KEY, request_id TEXT NOT NULL UNIQUE, fingerprint TEXT NOT NULL,
            source TEXT NOT NULL, title TEXT NOT NULL, filename TEXT NOT NULL, content_type TEXT NOT NULL,
            size INTEGER NOT NULL, status TEXT NOT NULL, parse_status TEXT NOT NULL DEFAULT 'ok',
            extracted_text TEXT NOT NULL, extraction_feedback TEXT NOT NULL DEFAULT '',
            summary TEXT, private_file TEXT, created_at TEXT NOT NULL, updated_at TEXT NOT NULL);
        CREATE TABLE inbox_conversions(id TEXT PRIMARY KEY, entry_id TEXT NOT NULL, kind TEXT NOT NULL,
            target_id TEXT NOT NULL, created_at TEXT NOT NULL);
        CREATE TABLE inbox_bridge_links(entry_id TEXT PRIMARY KEY, channel TEXT NOT NULL, message_id TEXT NOT NULL,
            created_at TEXT NOT NULL);
        CREATE TABLE wechat_media_objects(request_id TEXT PRIMARY KEY, kind TEXT NOT NULL, fingerprint TEXT NOT NULL,
            extract_json TEXT NOT NULL, analysis TEXT NOT NULL, route_target TEXT NOT NULL DEFAULT '',
            created_at TEXT NOT NULL);
        CREATE TABLE wechat_media_receipts(request_id TEXT PRIMARY KEY, kind TEXT NOT NULL, mode TEXT NOT NULL,
            fingerprint TEXT NOT NULL, status TEXT NOT NULL, result_json TEXT, error TEXT,
            created_at TEXT NOT NULL, updated_at TEXT NOT NULL);
    ''')
    now = '2026-04-20T08:00:00+00:00'
    conn.execute("INSERT INTO meta VALUES ('owner', ?)", (OWNER,))
    conn.execute("INSERT INTO meta VALUES ('wechat_sender', 'wx-legacy-owner')")
    conn.execute("INSERT INTO meta VALUES ('im_primary_connector', 'telegram')")
    if explicit_moa_auto_route is not None:
        conn.execute("INSERT INTO meta VALUES ('moa_auto_route', ?)", ('1' if explicit_moa_auto_route else '0'))
    conn.execute(
        "INSERT INTO im_connectors VALUES ('telegram','telegram','Telegram','[\"text\",\"push_outbox\"]','tg-owner-99',"
        "'https://example.com/hook','secret-xyz','{}',?,?,?,?)",
        (now, now, now, now),
    )
    conn.execute("INSERT INTO devices VALUES (?, ?)", (hashlib.sha256(b'paired-dev-tok-12345').hexdigest(), now))
    conn.execute(
        "INSERT INTO messages VALUES ('msg-1', 'im:telegram:abc', 'ext-1', 'hello world', ?, NULL)",
        (now,),
    )
    conn.execute(
        "INSERT INTO items VALUES ('item-1','task','Review Q3','open','[\"fact1\"]','[]','check',NULL,NULL,'msg-1',?,?)",
        (now, now),
    )
    conn.execute(
        "INSERT INTO memories VALUES ('mem-1','Likes concise replies','msg-1','0',?,'explicit','preference',4,'[]',0,?)",
        (now, now),
    )
    conn.execute(
        "INSERT INTO inbox_entries VALUES ('inb-1','im-telegram-doc1','fp1','im_file','Spec','spec.txt','text/plain',"
        "12,'ready','ok','hello','','',NULL,?,?)",
        (now, now),
    )
    conn.execute(
        "INSERT INTO wechat_media_objects VALUES ('wechat-media-01','image','mfp1','{\"description\":\"img\"}','desc','local',?)",
        (now,),
    )
    conn.execute(
        "INSERT INTO moa_jobs(id,seq,message_id,channel,request_text,status,stage,created_at,updated_at,engine,claim_token) "
        "VALUES ('M-001',1,'msg-1','im:telegram:abc','analyze architecture','queued','queued',?,?,'codex','')",
        (now, now),
    )
    conn.execute(
        "INSERT INTO system_notifications VALUES ('sys-1','moa_job','M-001','dk-1','done','queued',NULL,?,?,?)",
        (now, now, now),
    )
    conn.execute('PRAGMA user_version=0')
    conn.commit()
    conn.close()


class TestStoreArchitecture(unittest.TestCase):
    def test_seven_domain_facade_and_fresh_host_schema(self):
        for repository in (
            ItemsRepository, MemoryRepository, ProactiveRepository,
            WatchRepository, JobsRepository, ImConnectorsRepository, RsiRepository, StoreBase,
        ):
            self.assertTrue(issubclass(Store, repository), repository.__name__)
        with tempfile.TemporaryDirectory() as tmp:
            app = Application(tmp, demo=True)
            try:
                with app.store.read_connection() as conn:
                    uv = conn.execute('PRAGMA user_version').fetchone()[0]
                    tables = {
                        r[0] for r in conn.execute(
                            "SELECT name FROM sqlite_master WHERE type='table' AND name NOT GLOB 'sqlite_*'"
                        ).fetchall()
                    }
                    idx_row = conn.execute(
                        "SELECT sql FROM sqlite_master WHERE type='index' AND name='system_notifications_queue'"
                    ).fetchone()
                    pd_cols = {r['name'] for r in conn.execute('PRAGMA table_info(proactive_deliveries)').fetchall()}
                self.assertEqual(uv, 4)
                self.assertEqual(tables, EXPECTED_HOST_APP_TABLES)
                self.assertIsNotNone(idx_row)
                self.assertIn("WHERE status='queued'", idx_row[0])
                self.assertTrue({'dispatch_connector_id', 'dispatch_recipient_id', 'dispatch_attempt_id'}.issubset(pd_cols))
                # Fresh OPA keeps conservative moa_auto_route=False
                self.assertFalse(app.store.moa_auto_route())
            finally:
                app.close()

    def test_isolated_tenant_application_schema(self):
        with tempfile.TemporaryDirectory() as tmp:
            policy = Path(tmp) / 'mcp_policy.json'
            policy.write_text(json.dumps({
                'grants': ['chat'], 'allowed_origins': [], 'allow_admin_access': False,
                'external_model_target': 'default', 'max_concurrency': 1,
            }), encoding='utf-8')
            policy.chmod(0o600)
            with closing(Application(tmp, demo=True, tenant_mode=True, tenant_id='schema-test',
                                     allow_tenant_bootstrap=True)) as app, app.store.read_connection() as conn:
                tables = {row[0] for row in conn.execute(
                    "SELECT name FROM sqlite_master WHERE type='table' AND name NOT GLOB 'sqlite_*'"
                )}
                self.assertEqual(tables, EXPECTED_TENANT_APP_TABLES)
                self.assertEqual(conn.execute("SELECT key FROM meta WHERE key GLOB 'rsi_*'").fetchall(), [])

    def test_delivery_transition_matrix(self):
        terminal = {'sent', 'failed', 'blocked', 'uncertain'}
        states = terminal | {'cancelled'}
        edges = {op: set() for op in ('reserve', 'release', 'authorize', 'cancel', 'settle')}
        for prefix in ('', 'watch_'):
            pending, reserved, dispatched = (prefix + s for s in ('pending', 'reserved', 'dispatched'))
            states.update((pending, reserved, dispatched))
            edges['reserve'].update(((pending, reserved), (reserved, reserved)))
            edges['release'].add((reserved, pending))
            edges['authorize'].update(((pending, dispatched), (reserved, dispatched)))
            edges['cancel'].update(((pending, 'cancelled'), (reserved, 'cancelled')))
        edges['settle'] = set(product(states - terminal, terminal)) | {(s, s) for s in terminal}
        self.assertEqual(delivery_fsm.DELIVERY_STATES, states)
        self.assertEqual(set(delivery_fsm.ALLOWED_TRANSITIONS_BY_OP), set(edges))
        edges[None] = set.union(*edges.values())
        for operation, allowed in edges.items():
            for source, target in product(sorted(states), repeat=2):
                with self.subTest(operation=operation, source=source, target=target):
                    if (source, target) in allowed:
                        delivery_fsm.validate_delivery_transition(source, target, operation=operation)
                    else:
                        with self.assertRaises(delivery_fsm.InvalidDeliveryTransitionError):
                            delivery_fsm.validate_delivery_transition(source, target, operation=operation)

    def test_v0_opa_migration_preserves_all_data_and_defaults(self):
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / 'state.sqlite3'
            _create_v0_opa_fixture(db_path, explicit_moa_auto_route=None)
            app = Application(tmp, demo=True)
            try:
                with app.store.read_connection() as conn:
                    self.assertEqual(conn.execute('PRAGMA user_version').fetchone()[0], 4)
                    tables = {
                        r[0] for r in conn.execute(
                            "SELECT name FROM sqlite_master WHERE type='table' AND name NOT GLOB 'sqlite_*'"
                        ).fetchall()
                    }
                    self.assertEqual(tables, EXPECTED_HOST_APP_TABLES)
                    # Preserved devices, inbox, media, items, memories, jobs, notifications
                    self.assertEqual(conn.execute('SELECT COUNT(*) FROM devices').fetchone()[0], 1)
                    self.assertEqual(conn.execute('SELECT COUNT(*) FROM inbox_entries').fetchone()[0], 1)
                    self.assertEqual(conn.execute('SELECT COUNT(*) FROM wechat_media_objects').fetchone()[0], 1)
                    self.assertEqual(conn.execute('SELECT COUNT(*) FROM items').fetchone()[0], 1)
                    self.assertEqual(conn.execute('SELECT COUNT(*) FROM memories').fetchone()[0], 1)
                    self.assertEqual(conn.execute('SELECT COUNT(*) FROM moa_jobs').fetchone()[0], 1)
                    self.assertEqual(conn.execute('SELECT COUNT(*) FROM system_notifications').fetchone()[0], 1)
                # Preserved Telegram binding + secret + primary, AND migrated legacy wechat_sender once
                tg = app.store.get_im_connector('telegram')
                self.assertEqual(tg['bound_sender_id'], 'tg-owner-99')
                self.assertEqual(tg['webhook_secret'], 'secret-xyz')
                wx = app.store.get_im_connector('wechat')
                self.assertEqual(wx['bound_sender_id'], 'wx-legacy-owner')
                self.assertEqual(app.store.im_primary_connector(), 'telegram')
                # Absent moa_auto_route stays False!
                self.assertFalse(app.store.moa_auto_route())
            finally:
                app.close()

            # Second reopen is clean & idempotent
            app2 = Application(tmp, demo=True)
            try:
                self.assertEqual(app2.store.get_im_connector('telegram')['bound_sender_id'], 'tg-owner-99')
                self.assertFalse(app2.store.moa_auto_route())
            finally:
                app2.close()

            # Explicit moa_auto_route=True preserved across migration
            db_path2 = Path(tmp) / 'explicit.sqlite3'
            _create_v0_opa_fixture(db_path2, explicit_moa_auto_route=True)
            s2 = Store(db_path2, OWNER)
            try:
                self.assertTrue(s2.moa_auto_route())
            finally:
                s2.close()

    def test_populated_missing_or_foreign_owner_fails_closed_zero_mutation(self):
        with tempfile.TemporaryDirectory() as tmp:
            # 1) Populated DB missing meta.owner -> fail BEFORE WAL or schema mutation
            db_missing = Path(tmp) / 'missing_owner.sqlite3'
            conn = sqlite3.connect(str(db_missing))
            conn.execute('CREATE TABLE meta(key TEXT PRIMARY KEY, value TEXT NOT NULL)')
            conn.execute('CREATE TABLE items(id TEXT PRIMARY KEY)')
            conn.execute("INSERT INTO items VALUES ('x1')")
            conn.commit()
            conn.close()
            before_sha = hashlib.sha256(db_missing.read_bytes()).hexdigest()
            with self.assertRaises((RuntimeError, PermissionError)):
                Store(db_missing, OWNER)
            self.assertEqual(hashlib.sha256(db_missing.read_bytes()).hexdigest(), before_sha)
            self.assertFalse((Path(tmp) / 'missing_owner.sqlite3-wal').exists())

            # 2) Foreign owner -> fail BEFORE mutation
            db_foreign = Path(tmp) / 'foreign.sqlite3'
            conn = sqlite3.connect(str(db_foreign))
            conn.execute('CREATE TABLE meta(key TEXT PRIMARY KEY, value TEXT NOT NULL)')
            conn.execute("INSERT INTO meta VALUES ('owner', 'other-owner')")
            conn.commit()
            conn.close()
            before_foreign = hashlib.sha256(db_foreign.read_bytes()).hexdigest()
            with self.assertRaises(PermissionError):
                Store(db_foreign, OWNER)
            self.assertEqual(hashlib.sha256(db_foreign.read_bytes()).hexdigest(), before_foreign)

            # 3) Recognized empty legacy MOA fixture (meta without owner + empty pre-engine moa_jobs) still migrates
            db_legacy_moa = Path(tmp) / 'legacy_moa.sqlite3'
            conn = sqlite3.connect(str(db_legacy_moa))
            conn.execute('CREATE TABLE meta(key TEXT PRIMARY KEY, value TEXT NOT NULL)')
            conn.execute(
                'CREATE TABLE moa_jobs(id TEXT PRIMARY KEY, seq INTEGER NOT NULL UNIQUE, '
                'message_id TEXT NOT NULL, channel TEXT NOT NULL, request_text TEXT NOT NULL, '
                "trigger_source TEXT NOT NULL DEFAULT 'explicit', mode TEXT NOT NULL DEFAULT 'general', "
                'status TEXT NOT NULL, stage TEXT NOT NULL, cancel_requested INTEGER NOT NULL DEFAULT 0, '
                'fast_reply TEXT, delegated_agents_json TEXT, final_reply TEXT, duration_seconds REAL, '
                'error TEXT, created_at TEXT NOT NULL, updated_at TEXT NOT NULL, started_at TEXT, finished_at TEXT)'
            )
            conn.commit()
            conn.close()
            st = Store(db_legacy_moa, OWNER)
            try:
                self.assertEqual(st.db.execute('PRAGMA user_version').fetchone()[0], 4)
                self.assertEqual(st.db.execute("SELECT value FROM meta WHERE key='owner'").fetchone()[0], OWNER)
            finally:
                st.close()

            # 4) Foreign/donor v4 missing im_connectors fails stamped-schema preflight
            db_donor_v4 = Path(tmp) / 'donor_v4.sqlite3'
            s_ok = Store(db_donor_v4, OWNER)
            s_ok.db.execute('DROP TABLE im_connectors')
            s_ok.db.commit()
            s_ok.close()
            with self.assertRaises(RuntimeError):
                Store(db_donor_v4, OWNER)

    def test_device_only_database_requires_owner_before_migration(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'state.sqlite3'
            db = sqlite3.connect(path)
            with db:
                db.execute('CREATE TABLE devices(token_hash TEXT PRIMARY KEY)')
                db.execute("INSERT INTO devices VALUES ('paired-device-digest')")
            db.close()
            original = path.read_bytes()
            with self.assertRaisesRegex(RuntimeError, 'meta'):
                Store(path, OWNER)
            self.assertEqual(path.read_bytes(), original)

    def test_current_schema_requires_connector_identity_and_dedupe_constraints(self):
        for table in ('im_connectors', 'proactive_actions', 'system_notifications'):
            with self.subTest(table=table), tempfile.TemporaryDirectory() as tmp:
                path = Path(tmp) / 'state.sqlite3'
                store = Store(path, OWNER)
                store.close()
                db = sqlite3.connect(path)
                with db:
                    db.execute(f'CREATE TABLE unkeyed AS SELECT * FROM {table}')
                    db.execute(f'DROP TABLE {table}')
                    db.execute(f'ALTER TABLE unkeyed RENAME TO {table}')
                    if table == 'system_notifications':
                        db.execute("CREATE INDEX system_notifications_queue ON system_notifications(scheduled_for) "
                                   "WHERE status='queued'")
                db.close()
                with self.assertRaisesRegex(RuntimeError, table):
                    Store(path, OWNER)

    def test_step_atomicity_retry_and_concurrent_openers(self):
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / 'atomic.sqlite3'
            _create_v0_opa_fixture(db_path)

            def _boom(target_ver, _db):
                if target_ver == 4:
                    raise RuntimeError('simulated crash in v4')

            conn = sqlite3.connect(str(db_path), isolation_level=None)
            conn.row_factory = sqlite3.Row
            try:
                with self.assertRaisesRegex(RuntimeError, 'simulated crash in v4'):
                    store_migrations.run_migrations(conn, OWNER, before_version_stamp=_boom)
                # V3 remained cleanly committed, V4 rolled back
                self.assertEqual(conn.execute('PRAGMA user_version').fetchone()[0], 3)
            finally:
                conn.close()

            # Retry reaches V4 cleanly; two concurrent openers succeed without error
            def _open_and_read():
                s = Store(db_path, OWNER)
                try:
                    return s.db.execute('PRAGMA user_version').fetchone()[0]
                finally:
                    s.close()

            with ThreadPoolExecutor(max_workers=2) as pool:
                futs = [pool.submit(_open_and_read), pool.submit(_open_and_read)]
                self.assertEqual([f.result() for f in futs], [4, 4])

    def test_wal_concurrent_reads_and_zero_dml_gateway_reads(self):
        with tempfile.TemporaryDirectory() as tmp:
            app = Application(tmp, demo=True)
            try:
                # Write legacy meta.wechat_sender via explicit write path
                app.meta_set('wechat_sender', 'wx-owner-1')
                app.store.register_im_connector('telegram', platform='telegram', display_name='TG')
                app.store.bind_im_connector_sender('telegram', 'tg-owner-1')
                app.store.set_im_primary_connector('telegram')

                # Queue a delivery on Telegram (so wechat lookup is genuinely mismatched!)
                raw, _ = app.store.ingest('im:telegram:' + hashlib.sha256(b'tg-owner-1').hexdigest(), 'm1', 'hi')
                notif = app.store.enqueue_system_notification('feature_job', 'F-001', 'notice', dedupe_key='d1')

                # Hold write lock in main thread, run concurrent WAL read from worker thread!
                read_done = threading.Event()
                read_result = {}

                def _reader():
                    read_result['connectors'] = app.im_gateway.list_connectors()
                    read_result['routing'] = app.im_gateway.routing_status()
                    read_result['primary'] = app.im_gateway.resolve_primary_connector()
                    read_result['mismatched'] = app.im_gateway.outbox_item(notif['id'], connector_id='wechat')
                    read_done.set()

                changes_before = app.store.db.total_changes
                with app.store.lock:
                    t = threading.Thread(target=_reader)
                    t.start()
                    self.assertTrue(read_done.wait(timeout=3.0), 'WAL read blocked on write lock!')
                    t.join(timeout=2.0)
                changes_after = app.store.db.total_changes
                self.assertEqual(changes_before, changes_after, 'Gateway reads must issue ZERO DML!')
                self.assertFalse(read_result['mismatched']['active'])
                self.assertEqual(read_result['mismatched']['text'], '')

                # Deleting canonical wechat connector records tombstone; reads never resurrect it
                app.im_gateway.delete_connector('wechat')
                self.assertIsNone(app.store.get_im_connector('wechat', required=False))
                self.assertNotIn('wechat', [c['connector_id'] for c in app.im_gateway.list_connectors()['connectors']])
                # Explicit new WeChat write clears tombstone and re-binds
                app.store.sync_legacy_wechat_connector('wx-owner-1')
                self.assertEqual(app.store.get_im_connector('wechat')['bound_sender_id'], 'wx-owner-1')

                # Bounded keyset pagination over >250 system notifications
                for i in range(260):
                    app.store.enqueue_system_notification('notice', f'N-{i}', f'msg-{i}', dedupe_key=f'batch-{i}')
                listed = list(app.store.iter_queued_system_notifications(page_size=50))
                self.assertGreaterEqual(len(listed), 260)
            finally:
                app.close()

        # :memory: Store works cleanly
        mem_store = Store(':memory:', OWNER)
        try:
            with mem_store.read_connection() as conn:
                self.assertEqual(conn.execute('PRAGMA user_version').fetchone()[0], 4)
        finally:
            mem_store.close()

    def test_delivery_fsm_illegal_transitions_and_confirm_before_ack_parity(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = Store(Path(tmp) / 'fsm.sqlite3', OWNER)
            try:
                now_utc = '2026-04-20T09:00:00+00:00'
                store.update_proactive_config(level='balanced', max_l2_per_day=2)
                act = store.create_proactive_action(
                    topic_key='watch:entity:deepseek', kind='watch_alert', tier='L2',
                    status='pending_delivery', title='DeepSeek R2', result_text='Big release',
                    dedupe_key='watch:fsm-1', evidence_ids=['ev-1'], source_channel='watch',
                    now_iso=now_utc,
                )
                store.record_watch_action_members(
                    act['id'], [('watch:entity:deepseek', 'ev-1'), ('watch:entity:qwen', 'ev-2')],
                )
                store.upsert_proactive_thread(
                    topic_key='watch:entity:deepseek', topic='DeepSeek', summary='s',
                    evidence_ids=['ev-1'], heat_score=2.0, now_iso=now_utc,
                )
                store.upsert_proactive_thread(
                    topic_key='watch:entity:qwen', topic='Qwen', summary='s',
                    evidence_ids=['ev-2'], heat_score=2.0, now_iso=now_utc,
                )
                store.db.execute(
                    "UPDATE proactive_threads SET ignored_streak=2 WHERE topic_key IN ('watch:entity:deepseek','watch:entity:qwen')"
                )
                store.db.commit()

                # Wrong initial lane raises InvalidDeliveryTransitionError
                with self.assertRaises(delivery_fsm.InvalidDeliveryTransitionError):
                    store.create_proactive_delivery(
                        action_id=act['id'], topic_key='watch:entity:deepseek', text='Big release',
                        now_iso=now_utc, initial_status='pending',
                    )
                d = store.create_proactive_delivery(
                    action_id=act['id'], topic_key='watch:entity:deepseek', text='Big release',
                    now_iso=now_utc, initial_status='watch_pending',
                )
                # Authorize -> watch_dispatched
                auth = store.authorize_proactive_delivery(
                    d['id'], now=datetime(2026, 4, 20, 17, 0, tzinfo=SHANGHAI),
                    connector_id='telegram', recipient_id='tg-1',
                )
                self.assertTrue(auth['active'])
                self.assertEqual(auth['delivery']['status'], 'watch_dispatched')

                # Confirm BEFORE sent ACK!
                store.confirm_proactive_action(act['id'], now_iso='2026-04-20T09:01:00+00:00')
                # Both member topics reset ignored_streak to 0
                self.assertEqual(store.get_proactive_thread('watch:entity:deepseek')['ignored_streak'], 0)
                self.assertEqual(store.get_proactive_thread('watch:entity:qwen')['ignored_streak'], 0)

                # Now settle sent ACK -> reconciles engaged_at so backoff stays zero!
                settled = store.mark_proactive_delivery(
                    d['id'], 'sent', now_iso_val='2026-04-20T09:02:00+00:00',
                    connector_id='telegram', attempt_id=auth['attempt_id'], require_dispatched=True,
                )
                self.assertTrue(bool(settled['engaged_at']))

                # Terminal state cannot flip to another terminal state
                with self.assertRaises(delivery_fsm.InvalidDeliveryTransitionError):
                    store.mark_proactive_delivery(
                        d['id'], 'failed', 'late err', now_iso_val='2026-04-20T09:03:00+00:00',
                        connector_id='telegram', attempt_id=auth['attempt_id'], require_dispatched=True,
                    )
            finally:
                store.close()


if __name__ == '__main__':
    unittest.main()
