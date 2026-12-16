"""PA-156 offline regression suite: MOA live progress FSM, atomic suppression, strict lease fencing, role cleanup, and Runner streams."""
from __future__ import annotations

import json
from pathlib import Path
import stat
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch

from ops import moa_runner
from server import moa_commands
from server.http_server import Application
from server.im_gateway import channel_for
from server.store import SCHEMA_VERSION, Store


def _seed_running_job(app, *, msg_id='m-1', request_text='深度对比 AMD 与 NVIDIA', engine='antigravity', owner_id='wx-owner'):
    app.meta_set('wechat_sender', owner_id)
    app.store.register_im_connector('wechat', platform='wechat', display_name='WeChat')
    app.store.bind_im_connector_sender('wechat', owner_id)
    channel = channel_for('wechat', owner_id)
    raw, _ = app.store.ingest(channel, msg_id, request_text)
    app.store.create_moa_job(raw['id'], channel, request_text, engine=engine)
    return app.store.claim_next_moa_job()


class TestPA156MoaProgress(unittest.TestCase):
    def test_empty_delegation_does_not_notify(self):
        with tempfile.TemporaryDirectory() as tmp:
            app = Application(Path(tmp), demo=True)
            self.addCleanup(app.close)
            job = _seed_running_job(app)
            app.store.update_moa_job(job['id'], stage='delegating', delegated_agents=[], claim_token=job['claim_token'], caller_role='runner')
            app.store.update_moa_job(job['id'], stage='delegating', delegated_agents=[{}, {'role': '   '}], claim_token=job['claim_token'], caller_role='runner')
            self.assertEqual(app.store.list_system_notifications('queued'), [])

    def test_first_valid_delegation_notifies_once(self):
        with tempfile.TemporaryDirectory() as tmp:
            app = Application(Path(tmp), demo=True)
            self.addCleanup(app.close)
            job = _seed_running_job(app)
            app.store.update_moa_job(
                job['id'],
                stage='delegating',
                delegated_agents=[
                    {'role': '技术护城河分析', 'type_name': 'research', 'status': 'running'},
                    {'role': '财务估值分析', 'type_name': 'research', 'status': 'running'},
                ],
                claim_token=job['claim_token'],
                caller_role='runner',
            )
            queued = app.store.list_system_notifications('queued')
            self.assertEqual(len(queued), 1)
            self.assertEqual(queued[0]['dedupe_key'], f'moa_progress:{job["id"]}:delegating')
            self.assertIn('专家分工已就绪', queued[0]['text'])
            self.assertIn('技术护城河分析', queued[0]['text'])
            self.assertIn('财务估值分析', queued[0]['text'])

    def test_repeated_agent_updates_are_idempotent(self):
        with tempfile.TemporaryDirectory() as tmp:
            app = Application(Path(tmp), demo=True)
            self.addCleanup(app.close)
            job = _seed_running_job(app)
            for i in range(50):
                app.store.update_moa_job(
                    job['id'],
                    stage='delegating',
                    delegated_agents=[
                        {'role': '性能专家', 'type_name': 'research', 'status': 'done' if i > 25 else 'running'},
                        {'role': '成本专家', 'type_name': 'research', 'status': 'running'},
                    ],
                    claim_token=job['claim_token'],
                    caller_role='runner',
                )
            rows = app.store.db.execute('SELECT * FROM system_notifications WHERE source_id=?', (job['id'],)).fetchall()
            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0]['dedupe_key'], f'moa_progress:{job["id"]}:delegating')

    def test_synthesis_replaces_queued_delegation(self):
        with tempfile.TemporaryDirectory() as tmp:
            app = Application(Path(tmp), demo=True)
            self.addCleanup(app.close)
            job = _seed_running_job(app)
            app.store.update_moa_job(
                job['id'], stage='delegating',
                delegated_agents=[{'role': '性能专家', 'type_name': 'research', 'status': 'running'}],
                claim_token=job['claim_token'], caller_role='runner',
            )
            app.store.update_moa_job(
                job['id'], stage='synthesizing',
                delegated_agents=[{'role': '性能专家', 'type_name': 'research', 'status': 'done'}],
                claim_token=job['claim_token'], caller_role='runner',
            )
            queued = app.store.list_system_notifications('queued')
            self.assertEqual(len(queued), 1)
            self.assertEqual(queued[0]['dedupe_key'], f'moa_progress:{job["id"]}:synthesizing')
            p1 = app.store.db.execute(
                'SELECT status, error FROM system_notifications WHERE dedupe_key=?',
                (f'moa_progress:{job["id"]}:delegating',),
            ).fetchone()
            self.assertEqual((p1['status'], p1['error']), ('blocked', 'moa_progress_superseded'))

    def test_sent_delegation_then_synthesis(self):
        with tempfile.TemporaryDirectory() as tmp:
            app = Application(Path(tmp), demo=True)
            self.addCleanup(app.close)
            job = _seed_running_job(app)
            app.store.update_moa_job(
                job['id'], stage='delegating',
                delegated_agents=[{'role': '性能专家', 'type_name': 'research', 'status': 'running'}],
                claim_token=job['claim_token'], caller_role='runner',
            )
            p1_id = app.store.list_system_notifications('queued')[0]['id']
            app.store.mark_delivery(p1_id, 'sent')
            app.store.update_moa_job(
                job['id'], stage='synthesizing',
                delegated_agents=[{'role': '性能专家', 'type_name': 'research', 'status': 'done'}],
                claim_token=job['claim_token'], caller_role='runner',
            )
            all_rows = app.store.db.execute(
                'SELECT dedupe_key, status FROM system_notifications WHERE source_id=? ORDER BY rowid',
                (job['id'],),
            ).fetchall()
            self.assertEqual(
                [(r['dedupe_key'], r['status']) for r in all_rows],
                [(f'moa_progress:{job["id"]}:delegating', 'sent'), (f'moa_progress:{job["id"]}:synthesizing', 'queued')],
            )

    def test_out_of_order_progress_cannot_regress(self):
        with tempfile.TemporaryDirectory() as tmp:
            app = Application(Path(tmp), demo=True)
            self.addCleanup(app.close)
            job = _seed_running_job(app)
            app.store.update_moa_job(job['id'], stage='synthesizing', claim_token=job['claim_token'], caller_role='runner')
            app.store.update_moa_job(
                job['id'], stage='delegating',
                delegated_agents=[{'role': '迟到专家', 'type_name': 'research', 'status': 'running'}],
                claim_token=job['claim_token'], caller_role='runner',
            )
            self.assertEqual(app.store.get_moa_job(job['id'])['stage'], 'synthesizing')
            keys = [r['dedupe_key'] for r in app.store.db.execute('SELECT dedupe_key FROM system_notifications WHERE source_id=?', (job['id'],)).fetchall()]
            self.assertEqual(keys, [f'moa_progress:{job["id"]}:synthesizing'])

    def test_stale_snapshots_invalid_stages_and_empty_done_rejected_for_runner_and_admin(self):
        # C07–C11: Stale snapshot discarded; invalid stage/duration/blank final_reply rejected for BOTH runner and admin!
        for role in ('runner', 'admin'):
            with self.subTest(role=role), tempfile.TemporaryDirectory() as tmp:
                app = Application(Path(tmp), demo=True)
                self.addCleanup(app.close)
                job = _seed_running_job(app)

                def update(**fields):
                    return app.store.update_moa_job(
                        job['id'], caller_role=role, claim_token=job['claim_token'], **fields,
                    )

                good = update(stage='synthesizing', delegated_agents=[{'role': '架构专家', 'status': 'done'}])
                late = update(stage='delegating', delegated_agents=[{'role': '迟到专家', 'status': 'running'}])
                self.assertEqual(late['delegated_agents'], good['delegated_agents'])
                for bad in (
                    {'stage': ''}, {'stage': 'unknown'}, {'stage': 'done'},
                    {'status': 'done', 'final_reply': '   '}, {'status': 'done'},
                    {'stage': 'synthesizing', 'final_reply': '提前写入'},
                    {'duration_seconds': float('nan')}, {'duration_seconds': float('inf')},
                    {'duration_seconds': -1.0}, {'duration_seconds': True},
                ):
                    with self.subTest(bad=bad), self.assertRaises(ValueError):
                        update(**bad)
                expected_requeue_err = PermissionError if role == 'runner' else ValueError
                with self.assertRaises(expected_requeue_err):
                    update(status='queued')
                self.assertEqual(app.store.get_moa_job(job['id']), good)
                self.assertEqual(len(app.store.list_system_notifications('queued')), 1)
                done = update(status='done', final_reply='有效终稿', notify_text='有效终稿')
                self.assertEqual((done['status'], done['stage']), ('done', 'done'))

    def test_failed_job_does_not_expose_unfinished_conclusion(self):
        with tempfile.TemporaryDirectory() as tmp:
            app = Application(Path(tmp), demo=True)
            self.addCleanup(app.close)
            job = _seed_running_job(app)
            failed = app.store.update_moa_job(
                job['id'], status='failed', error='执行异常', final_reply='未核实草稿',
                claim_token=job['claim_token'], caller_role='runner',
            )
            self.assertFalse(failed.get('final_reply'))
            legacy_detail = moa_commands.format_job_detail({**failed, 'final_reply': '旧草稿'})
            self.assertIn('执行异常', legacy_detail)
            self.assertNotIn('旧草稿', legacy_detail)
            self.assertNotIn('未核实草稿', app.store.list_system_notifications('queued')[0]['text'])

    def test_truncation_points_to_full_job_resource(self):
        job = {'id': 'M-123', 'engine': 'codex', 'status': 'done', 'final_reply': '长文' * 3000}
        for body in (moa_commands.format_job_detail(job), moa_commands.format_final_notification(job, job['final_reply'])):
            self.assertIn('GET /api/v1/im/moa/jobs/M-123', body)
            self.assertNotIn('或 /moa status M-123 查看', body)

    def test_late_agent_snapshots_cannot_undo_same_stage_progress(self):
        with tempfile.TemporaryDirectory() as tmp:
            app = Application(Path(tmp), demo=True)
            self.addCleanup(app.close)
            job = _seed_running_job(app)

            def progress(agents, **kw):
                return app.store.update_moa_job(
                    job['id'], delegated_agents=agents, caller_role='runner',
                    claim_token=job['claim_token'], **kw,
                )['delegated_agents']

            first = {'role': '架构专家', 'status': 'done'}
            second = {'role': '成本专家', 'status': 'running'}
            current = progress([first, second], stage='delegating')
            old = {**first, 'status': 'running'}
            self.assertEqual(progress([old], stage='delegating'), current)
            self.assertEqual(progress([old, second]), current)
            updated = progress([first, {**second, 'status': 'done'}])
            self.assertEqual([a['status'] for a in updated], ['done', 'done'])

    def test_fast_success_only_terminal_in_outbox(self):
        with tempfile.TemporaryDirectory() as tmp:
            app = Application(Path(tmp), demo=True)
            self.addCleanup(app.close)
            job = _seed_running_job(app)
            app.store.update_moa_job(
                job['id'], stage='delegating',
                delegated_agents=[{'role': '性能专家', 'type_name': 'research', 'status': 'running'}],
                claim_token=job['claim_token'], caller_role='runner',
            )
            app.store.update_moa_job(
                job['id'], stage='synthesizing',
                delegated_agents=[{'role': '性能专家', 'type_name': 'research', 'status': 'done'}],
                claim_token=job['claim_token'], caller_role='runner',
            )
            app.store.update_moa_job(
                job['id'], status='done', stage='done',
                delegated_agents=[{'role': '性能专家', 'type_name': 'research', 'status': 'done'}],
                final_reply='核心结论：优先选择 SQLite',
                duration_seconds=8.2,
                claim_token=job['claim_token'], caller_role='runner',
            )
            out = app.outbox()['items']
            self.assertEqual(len(out), 1)
            self.assertIn('已汇总完成', out[0]['text'])
            self.assertIn('优先选择 SQLite', out[0]['text'])
            self.assertIn('【协作过程】', out[0]['text'])
            self.assertIn('协作专家：性能专家', out[0]['text'])

    def test_cancel_requested_blocks_late_progress_and_discards_late_done(self):
        with tempfile.TemporaryDirectory() as tmp:
            app = Application(Path(tmp), demo=True)
            self.addCleanup(app.close)
            job = _seed_running_job(app)
            app.store.update_moa_job(
                job['id'], stage='delegating',
                delegated_agents=[{'role': '专家A', 'type_name': 'research', 'status': 'running'}],
                claim_token=job['claim_token'], caller_role='runner',
            )
            self.assertEqual(len(app.store.list_system_notifications('queued')), 1)
            app.store.request_cancel_moa_job(job['id'])
            self.assertEqual(app.store.list_system_notifications('queued'), [])
            app.store.update_moa_job(
                job['id'], stage='synthesizing',
                delegated_agents=[{'role': '专家A', 'type_name': 'research', 'status': 'done'}],
                claim_token=job['claim_token'], caller_role='runner',
            )
            self.assertEqual(app.store.get_moa_job(job['id'])['stage'], 'cancelling')
            self.assertEqual(app.store.list_system_notifications('queued'), [])

            # Late done after cancel_requested transitions to cancelled and discards final_reply/history!
            app.store.update_moa_job(
                job['id'], status='done', stage='done',
                final_reply='不该保存的迟到结论',
                duration_seconds=15.0,
                claim_token=job['claim_token'], caller_role='runner',
            )
            cur = app.store.get_moa_job(job['id'])
            self.assertEqual(cur['status'], 'cancelled')
            self.assertEqual(cur['final_reply'] or '', '')
            self.assertIsNone(cur['duration_seconds'])
            self.assertNotIn('不该保存的迟到结论', moa_commands.format_job_detail(cur))
            self.assertFalse(any('不该保存的迟到结论' in h['text'] for h in app.store.memory_history(job['channel'])))
            queued = app.store.list_system_notifications('queued')
            self.assertEqual(len(queued), 1)
            self.assertIn('已停止并取消', queued[0]['text'])

    def test_recover_suppresses_progress_clears_prewritten_and_respects_cancel_and_age_gate(self):
        # C16/C17/C18: Recovery suppresses P1/P2, clears pre-written final_reply, honors cancel, keeps 360s runner gate!
        with tempfile.TemporaryDirectory() as tmp:
            app = Application(Path(tmp), demo=True)
            self.addCleanup(app.close)
            job = _seed_running_job(app)
            store = app.store
            store.update_moa_job(job['id'], stage='synthesizing', claim_token=job['claim_token'])
            with store.transaction():
                store.db.execute("UPDATE moa_jobs SET final_reply='旧版预写',duration_seconds=8 WHERE id=?", (job['id'],))
            # Fresh job must NOT be recovered by runner caller_role (<360s age gate)!
            self.assertEqual(store.recover_stale_moa_jobs(caller_role='runner'), [])

            store.request_cancel_moa_job(job['id'])
            self.assertEqual(store.recover_stale_moa_jobs(caller_role='admin'), [job['id']])
            self.assertEqual(store.recover_stale_moa_jobs(caller_role='admin'), [])
            recovered = store.get_moa_job(job['id'])
            self.assertEqual((recovered['status'], recovered['stage']), ('cancelled', 'cancelled'))
            self.assertEqual(recovered['final_reply'], '')
            self.assertIsNone(recovered['duration_seconds'])
            with self.assertRaises(PermissionError):
                store.update_moa_job(
                    job['id'], status='done', final_reply='迟到结果',
                    caller_role='runner', claim_token=job['claim_token'],
                )
            queued = store.list_system_notifications('queued')
            self.assertEqual([r['dedupe_key'] for r in queued], [f'moa_terminal:{job["id"]}'])
            self.assertIn('取消', queued[0]['text'])
            self.assertNotIn('失败', queued[0]['text'])
            self.assertFalse(any('旧版预写' in r['text'] for r in store.memory_history(job['channel'])))

    def test_strict_tokenless_admin_fencing_and_spoofed_notifications_rejected(self):
        # R09 + C18/C19: Tokenless admin update on claimed running job performs ZERO writes!
        with tempfile.TemporaryDirectory() as tmp:
            app = Application(Path(tmp), demo=True)
            self.addCleanup(app.close)
            job = _seed_running_job(app)
            writes_before = app.store.db.total_changes
            res = app.store.update_moa_job(
                job['id'], stage='delegating',
                delegated_agents=[{'role': '分析专家', 'status': 'running'}],
                caller_role='admin',
            )
            self.assertEqual(res['stage'], 'preparing')
            self.assertEqual(app.store.db.total_changes, writes_before)
            self.assertEqual(app.store.list_system_notifications(), [])

            with self.assertRaises(PermissionError):
                app.store.update_moa_job(
                    job['id'], stage='synthesizing', claim_token='wrong-lease', caller_role='runner',
                )
            with self.assertRaises(ValueError):
                app.store.update_moa_job(
                    job['id'], stage='delegating',
                    notify_text='伪造进度', notify_key=f'moa_progress:{job["id"]}:delegating',
                    claim_token=job['claim_token'], caller_role='admin',
                )
            # Runner supplied custom notify_text is ignored; server derives canonical P2 text.
            app.store.update_moa_job(
                job['id'], stage='synthesizing',
                notify_text='恶意注入内容', notify_key='spoofed',
                claim_token=job['claim_token'], caller_role='runner',
            )
            queued = app.store.list_system_notifications('queued')
            self.assertEqual(len(queued), 1)
            self.assertNotIn('恶意注入内容', queued[0]['text'])
            self.assertEqual(queued[0]['dedupe_key'], f'moa_progress:{job["id"]}:synthesizing')

    def test_runner_and_tokened_admin_same_progress_semantics(self):
        for role in ('runner', 'admin'):
            with self.subTest(role=role), tempfile.TemporaryDirectory() as tmp:
                app = Application(Path(tmp), demo=True)
                self.addCleanup(app.close)
                job = _seed_running_job(app)
                app.store.update_moa_job(
                    job['id'], stage='delegating',
                    delegated_agents=[{'role': '性能专家', 'type_name': 'research', 'status': 'running'}],
                    claim_token=job['claim_token'], caller_role=role,
                )
                queued = app.store.list_system_notifications('queued')
                self.assertEqual(len(queued), 1)
                self.assertEqual(queued[0]['dedupe_key'], f'moa_progress:{job["id"]}:delegating')
                self.assertIn('性能专家', queued[0]['text'])

    def test_suppressed_progress_late_ack_is_idempotent(self):
        with tempfile.TemporaryDirectory() as tmp:
            app = Application(Path(tmp), demo=True)
            self.addCleanup(app.close)
            job = _seed_running_job(app)
            app.store.update_moa_job(
                job['id'], stage='delegating',
                delegated_agents=[{'role': '性能专家', 'type_name': 'research', 'status': 'running'}],
                claim_token=job['claim_token'], caller_role='runner',
            )
            p1_id = app.store.list_system_notifications('queued')[0]['id']
            app.store.update_moa_job(
                job['id'], status='done', stage='done', final_reply='完成',
                claim_token=job['claim_token'], caller_role='runner',
            )
            writes_before = app.store.db.total_changes
            for st_val, err in (('sent', None), ('failed', 'net'), ('uncertain', 'timeout'), ('blocked', 'inactive')):
                res = app.store.mark_delivery(p1_id, st_val, err)
                self.assertEqual(res['status'], 'blocked')
                self.assertEqual(res['error'], 'moa_progress_superseded')
            self.assertEqual(app.store.db.total_changes, writes_before)

            other = app.store.enqueue_system_notification('download_job', 'D-001', '其他通知')
            app.store.mark_delivery(other['id'], 'blocked', '尚未绑定微信接收者')
            with self.assertRaises(ValueError):
                app.store.mark_delivery(other['id'], 'sent')

    def test_atomic_rollback_and_two_jobs_isolated(self):
        with tempfile.TemporaryDirectory() as tmp:
            app = Application(Path(tmp), demo=True)
            self.addCleanup(app.close)
            job = _seed_running_job(app)
            app.store.update_moa_job(
                job['id'], stage='delegating',
                delegated_agents=[{'role': '专家A', 'type_name': 'research', 'status': 'running'}],
                claim_token=job['claim_token'], caller_role='runner',
            )
            with patch.object(app.store, 'enqueue_system_notification', side_effect=RuntimeError('disk full')):
                with self.assertRaisesRegex(RuntimeError, 'disk full'):
                    app.store.update_moa_job(
                        job['id'], status='done', stage='done', final_reply='结论',
                        claim_token=job['claim_token'], caller_role='runner',
                    )
            self.assertEqual(app.store.get_moa_job(job['id'])['status'], 'running')
            self.assertEqual(len(app.store.list_system_notifications('queued')), 1)

            # Second job's progress is NOT suppressed when job 1 finishes!
            r2, _ = app.store.ingest(job['channel'], 'j-2', '任务2')
            j2, _ = app.store.create_moa_job(r2['id'], job['channel'], '任务2')
            app.store.enqueue_system_notification('moa_job', j2['id'], '任务2分工', dedupe_key=f'moa_progress:{j2["id"]}:delegating')
            app.store.update_moa_job(
                job['id'], status='done', stage='done', final_reply='任务1完成',
                claim_token=job['claim_token'], caller_role='runner',
            )
            j2_prog = app.store.db.execute(
                'SELECT status FROM system_notifications WHERE dedupe_key=?',
                (f'moa_progress:{j2["id"]}:delegating',),
            ).fetchone()
            self.assertEqual(j2_prog['status'], 'queued')

    def test_concurrent_progress_done_cancel(self):
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / 'state.sqlite3'
            s1, s2, s3 = Store(db_path), Store(db_path), Store(db_path)
            self.addCleanup(s1.close)
            self.addCleanup(s2.close)
            self.addCleanup(s3.close)
            ch = channel_for('wechat', 'wx-owner')
            raw, _ = s1.ingest(ch, 'conc-1', '深度对比 A 和 B')
            s1.create_moa_job(raw['id'], ch, '深度对比 A 和 B')
            job = s1.claim_next_moa_job()
            barrier = threading.Barrier(3)
            errors = []

            def _prog():
                try:
                    barrier.wait(5)
                    s1.update_moa_job(
                        job['id'], stage='delegating',
                        delegated_agents=[{'role': '专家A', 'type_name': 'research', 'status': 'running'}],
                        claim_token=job['claim_token'], caller_role='runner',
                    )
                except PermissionError:
                    pass
                except BaseException as exc:
                    errors.append(exc)

            def _done():
                try:
                    barrier.wait(5)
                    s2.update_moa_job(
                        job['id'], status='done', stage='done', final_reply='最终结论',
                        claim_token=job['claim_token'], caller_role='runner',
                    )
                except PermissionError:
                    pass
                except BaseException as exc:
                    errors.append(exc)

            def _cancel():
                try:
                    barrier.wait(5)
                    s3.request_cancel_moa_job(job['id'])
                except ValueError:
                    pass
                except BaseException as exc:
                    errors.append(exc)

            threads = [threading.Thread(target=fn) for fn in (_prog, _done, _cancel)]
            for t in threads:
                t.start()
            for t in threads:
                t.join(10)
                self.assertFalse(t.is_alive())
            self.assertEqual(errors, [])
            final_job = s1.get_moa_job(job['id'])
            self.assertIn(final_job['status'], ('done', 'cancelled'))
            term_cnt = s1.db.execute(
                'SELECT COUNT(*) FROM system_notifications WHERE source_id=? AND dedupe_key=?',
                (job['id'], f'moa_terminal:{job["id"]}'),
            ).fetchone()[0]
            self.assertEqual(term_cnt, 1)
            queued = s1.list_system_notifications('queued')
            self.assertEqual([r['dedupe_key'] for r in queued], [f'moa_terminal:{job["id"]}'])
            completed = final_job['status'] == 'done'
            self.assertEqual(final_job['final_reply'], '最终结论' if completed else '')
            history = s1.db.execute(
                'SELECT COUNT(*) FROM messages WHERE external_id=?', (f'moa-result:{job["id"]}',)
            ).fetchone()[0]
            self.assertEqual(history, int(completed))

    def test_role_cleanup_legacy_read_zero_dml_and_sensitive_types(self):
        # C24/C25: Legacy dirty JSON is sanitized on read with ZERO DB writes; new writes sanitize full fields.
        dirty_role = '你是半导体与AI基础设施产业分析子代理。只做只读分析，不要修改任何文件。围绕“A'
        self.assertEqual(moa_commands.normalize_agent_role(dirty_role), '半导体与AI基础设施产业分析')
        self.assertEqual(moa_commands.normalize_agent_role('You are a financial analyst. Do not modify files.'), 'financial analyst')
        self.assertEqual(moa_commands.normalize_agent_role('角色: **财务分析师**，请只读'), '财务分析师')
        for raw in ('You are a /tmp/private.', '角色：C:\\private', '角色：请立即返回详细内容',
                    'Do not modify files.', 'You are an analyst. password=syntheticvalue',
                    'You are a financial analyst. Bearer synthetictoken123', 'sk-secret1234567890abcdef'):
            self.assertEqual(moa_commands.normalize_agent_role(raw, index=3), '协作专家3')

        dirty = [
            {'role': 'You are a financial analyst. Do not modify files.', 'type_name': 'x' * 26 + ' fake-person@example.org', 'status': 'done'},
            {'type_name': '请立即返回详细内容'},
            {'type_name': '/tmp/private'},
        ]
        with tempfile.TemporaryDirectory() as tmp:
            app = Application(Path(tmp), demo=True)
            self.addCleanup(app.close)
            job = _seed_running_job(app, engine='codex')
            with app.store.transaction():
                app.store.db.execute('UPDATE moa_jobs SET delegated_agents_json=? WHERE id=?', (json.dumps(dirty), job['id']))
            writes_before = app.store.db.total_changes
            legacy = app.store.get_moa_job(job['id'])['delegated_agents']
            self.assertEqual(app.store.db.total_changes, writes_before)  # Zero backfill writes!
            self.assertEqual([a['type_name'] for a in legacy], ['', '', ''])
            self.assertEqual([a['role'] for a in legacy], ['financial analyst', '协作专家2', '协作专家3'])
            updated = app.store.update_moa_job(
                job['id'], stage='delegating', delegated_agents=dirty, claim_token=job['claim_token'],
            )
            self.assertEqual(updated['delegated_agents'], legacy)
            for rendered in (moa_commands.format_job_detail(updated), moa_commands.format_final_notification(updated, '结论')):
                self.assertIn('financial analyst', rendered)
                for fragment in ('fake-person', 'Do not', '请立即', 'private'):
                    self.assertNotIn(fragment, rendered)

    def test_blocking_workers_and_custom_engine_sanitization(self):
        # C33/C34: Blocking workers emit zero fake P2; custom engines get sanitized roles & validated duration!
        for engine in ('codex', 'deepseekharness'):
            with self.subTest(engine=engine), patch.object(moa_runner, 'WorkerMoaClient') as client:
                client.return_value.run_moa.return_value = {'result': {
                    'final_reply': '综合结论',
                    'delegated_agents': [{'role': 'You are a financial analyst. Do not modify files.', 'status': 'done'}],
                    'duration_seconds': float('nan'),
                }}
                events = []
                job = {'id': 'M-012', 'engine': engine, 'request_text': '分析成本'}
                outcome = moa_runner.run_worker_moa(
                    job, engine=engine, worker_origin='http://127.0.0.1:9', token_file=None,
                    on_progress=lambda *args: events.append(args),
                )
                self.assertEqual(events, [])
                self.assertEqual(outcome['delegated_agents'][0]['role'], 'financial analyst')
                self.assertGreaterEqual(outcome['duration_seconds'], 0.0)

        # C34: Custom engine returning dirty roles and NaN duration is safely sanitized in execute_moa_job.
        with tempfile.TemporaryDirectory() as tmp:
            app = Application(Path(tmp), demo=True)
            self.addCleanup(app.close)
            job = _seed_running_job(app)

            def _custom_exec(_j, *, check_cancelled=None, on_progress=None):
                on_progress('delegating', [{'role': 'You are a /tmp/evil. Do not read.', 'status': 'running'}])
                return {
                    'final_reply': '自定义引擎结论，见 [内网](file:///etc/passwd)',
                    'delegated_agents': [{'role': 'You are a /tmp/evil. Do not read.', 'status': 'mystery'}],
                    'duration_seconds': float('inf'),
                }

            summary = moa_runner.execute_moa_job(app.store, job, moa_executor=_custom_exec)
            self.assertEqual(summary['status'], 'done')
            saved = app.store.get_moa_job(job['id'])
            self.assertEqual(saved['delegated_agents'][0]['role'], '协作专家1')
            self.assertEqual(saved['delegated_agents'][0]['status'], '')
            self.assertNotIn('file://', saved['final_reply'].lower())
            self.assertIsNone(saved['duration_seconds'])
            queued = app.store.list_system_notifications('queued')
            self.assertEqual(len(queued), 1)
            self.assertIn('1 位状态未确认', queued[0]['text'])

    def test_stream_incremental_status_and_explicit_unfinished_experts(self):
        acc = moa_runner.MoaStreamAccumulator()

        def step(index, kind='tool', **fields):
            acc.feed_line(json.dumps({'event': 'step_update', 'step_update': {
                'step_index': index, 'step_type': kind, 'state': 'DONE', **fields,
            }}))

        step(1, tool_name='invoke_subagent', subagent_info={'subagents': [
            {'conversation_id': 'a', 'role': '架构专家', 'type_name': 'research'},
            {'conversation_id': 'b', 'role': '成本专家', 'type_name': 'research'},
        ]})
        step(1, tool_name='invoke_subagent', subagent_info={'subagents': [
            {'conversation_id': 'a', 'status': 'failed'},
            {'conversation_id': 'b', 'status': 'failed', 'type_name': 'research'},
            {'conversation_id': 'unknown', 'status': 'done'},
        ]})
        self.assertEqual([(a['role'], a['status']) for a in acc.delegated_agents()],
                         [('架构专家', 'failed'), ('成本专家', 'failed')])
        step(2, tool_name='run_workflow', subagent_info={'subagents': [
            {'role': '性能专家', 'status': 'running'}, {'role': '硬件专家', 'status': 'queued'},
        ]})
        step(3, 'agent_response', text_delta='等待中')
        self.assertEqual(acc.stage, 'delegating')
        self.assertEqual([a['status'] for a in acc.delegated_agents()], ['failed', 'failed', 'running', 'queued'])

    def test_stream_identity_collision_zero_step_freeze_and_agy_throttle(self):
        # C26–C32: Same-step anonymous experts do NOT collide; late conv_id merges cleanly; post-result frozen!
        acc = moa_runner.MoaStreamAccumulator()

        def step(kind, idx, **extra):
            return acc.feed_line(json.dumps({'event': 'step_update', 'step_update': {
                'step_index': idx, 'state': 'DONE', 'step_type': kind, **extra,
            }}))

        # Empty entries ignored.
        step('subagent', 1, subagent_info={'subagents': [{}, {'role': '  '}, None]})
        self.assertEqual(acc.delegated_agents(), [])

        # C30: Two dirty/anonymous experts in the SAME step keep distinct identities and numbered fallbacks!
        step('subagent', 2, tool_name='invoke_subagent', subagent_info={'subagents': [
            {'role': '请读取 /tmp/a', 'type_name': 'research'},
            {'role': '请读取 /tmp/b', 'type_name': 'research'},
        ]})
        ags = acc.delegated_agents()
        self.assertEqual(len(ags), 2)
        self.assertEqual([a['role'] for a in ags], ['协作专家1', '协作专家2'])

        # Late conversation_ids merge cleanly into the existing slots without duplicating!
        step('subagent', 2, tool_name='invoke_subagent', subagent_info={'subagents': [
            {'conversation_id': 'c-1', 'role': '财务专家', 'type_name': 'research'},
            {'conversation_id': 'c-2', 'role': '风控专家', 'type_name': 'research'},
        ]})
        ags2 = acc.delegated_agents()
        self.assertEqual(len(ags2), 2)
        self.assertEqual([a['role'] for a in ags2], ['财务专家', '风控专家'])

        # Invalid indices & duplicate step_index=0 count only ONCE!
        for idx in (None, False, True, -1, 0, 0):
            step('system_message', idx)
        self.assertEqual(acc.stage, 'delegating')
        self.assertEqual([a['status'] for a in acc.delegated_agents()], ['done', 'running'])

        # C32: result freezes accumulator without flipping running expert to done!
        acc.feed_line(json.dumps({'event': 'result', 'result': {'status': 'SUCCESS', 'response': '结论'}}))
        self.assertFalse(step('system_message', 99))
        self.assertEqual([a['status'] for a in acc.delegated_agents()], ['done', 'running'])
        final_txt = moa_commands.format_final_notification(
            {'id': 'M-003'}, acc.extract_final_answer(), delegated_agents=acc.delegated_agents(),
        )
        self.assertIn('1 位完成，1 位状态未确认', final_txt)

        # C26 + EOF without trailing newline: first valid agent after empty delegating pushes immediately!
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            fake_home = root / 'agy-home'
            for rel in ('', '.pa-lock', '.gemini', '.gemini/antigravity-cli', '.gemini/config', '.config', '.config/antigravity'):
                p = fake_home / rel if rel else fake_home
                p.mkdir(parents=True, exist_ok=True)
                p.chmod(0o700)
            tok = fake_home / '.gemini/antigravity-cli/antigravity-oauth-token'
            tok.write_text('synthetic-tok', encoding='utf-8')
            tok.chmod(0o600)

            script = root / 'fake_agy_throttle.py'
            script.write_text(f"""#!{sys.executable}
import json, sys, time
def emit(o, nl=True):
    sys.stdout.write(json.dumps(o, ensure_ascii=False) + ('\\n' if nl else ''))
    sys.stdout.flush()
emit({{'event': 'step_update', 'step_update': {{'step_index': 1, 'state': 'ACTIVE', 'step_type': 'subagent', 'tool_name': 'invoke_subagent'}}}})
time.sleep(0.05)
emit({{'event': 'step_update', 'step_update': {{'step_index': 2, 'state': 'DONE', 'step_type': 'subagent', 'tool_name': 'invoke_subagent', 'subagent_info': {{'subagents': [{{'type_name': 'research', 'role': '架构专家', 'conversation_id': 's1'}}]}}}}}})
time.sleep(0.05)
emit({{'event': 'step_update', 'step_update': {{'step_index': 3, 'state': 'DONE', 'step_type': 'system_message'}}}})
emit({{'event': 'step_update', 'step_update': {{'step_index': 4, 'state': 'DONE', 'step_type': 'agent_response', 'text_delta': '最终结论：架构清晰可行。'}}}})
emit({{'event': 'result', 'result': {{'status': 'SUCCESS', 'response': '最终结论：架构清晰可行。', 'duration_seconds': 0.2}}}}, nl=False)
""", encoding='utf-8')
            script.chmod(stat.S_IRUSR | stat.S_IWUSR | stat.S_IXUSR)
            seen = []
            out = moa_runner.run_agy_moa(
                {'id': 'M-099', 'mode': 'subagents', 'request_text': '测试节流'},
                agy_bin=script,
                agy_home=fake_home,
                moa_home=root / 'moa-home',
                on_progress=lambda stg, ags: seen.append((stg, [a['role'] for a in ags])),
            )
            self.assertIn('架构清晰可行', out['final_reply'])
            self.assertTrue(any(stg == 'delegating' and '架构专家' in roles for stg, roles in seen), f'progress={seen}')
            self.assertTrue(any(stg == 'synthesizing' for stg, _ in seen), f'progress={seen}')

    def test_schema_v4_and_reopen(self):
        # C36: v4 DB close & reopen preserves dedupe keys, suppression, and moa_auto_route=False default.
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / 'reopen.sqlite3'
            s1 = Store(db)
            self.assertEqual((s1.db.execute('PRAGMA user_version').fetchone()[0], SCHEMA_VERSION), (4, 4))
            self.assertFalse(s1.moa_auto_route())
            ch = channel_for('wechat', 'wx-owner')
            raw, _ = s1.ingest(ch, 're-1', '任务')
            s1.create_moa_job(raw['id'], ch, '任务')
            c = s1.claim_next_moa_job()
            s1.update_moa_job(
                c['id'], stage='delegating',
                delegated_agents=[{'role': '专家1', 'type_name': 'research', 'status': 'running'}],
                claim_token=c['claim_token'], caller_role='runner',
            )
            s1.close()

            s2 = Store(db)
            self.addCleanup(s2.close)
            self.assertEqual(s2.db.execute('PRAGMA user_version').fetchone()[0], 4)
            self.assertEqual(s2.db.execute('PRAGMA integrity_check').fetchone()[0], 'ok')
            self.assertFalse(s2.db.execute('PRAGMA foreign_key_check').fetchall())
            s2.update_moa_job(
                c['id'], stage='delegating',
                delegated_agents=[{'role': '专家1', 'type_name': 'research', 'status': 'running'}],
                claim_token=c['claim_token'], caller_role='runner',
            )
            rows = s2.db.execute('SELECT * FROM system_notifications WHERE source_id=?', (c['id'],)).fetchall()
            self.assertEqual(len(rows), 1)


if __name__ == '__main__':
    unittest.main()
