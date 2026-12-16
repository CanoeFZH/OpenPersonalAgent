"""Domain repository: JobsRepository."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
import hashlib
from datetime import datetime, timedelta, timezone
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
    _STUCK_TASK,
    _STUCK_TASK_AGE,
    _blocking_followup_sql,
    clean_optional_string,
    compute_next_routine_run,
    current_now_iso as now_iso,
    iso,
    string,
    strings,
    uid,
)
from .wechat_format import safe_text_prefix


class JobsRepository:
    def feature_dev_enabled(self):
        with self.read_connection() as conn:
            row = conn.execute("SELECT value FROM meta WHERE key='feature_dev_enabled'").fetchone()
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
        with self.read_connection() as conn:
            row = conn.execute("SELECT value FROM meta WHERE key='feature_auto_log_check'").fetchone()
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
        with self.read_connection() as conn:
            return {
                'feature_dev_enabled': self.feature_dev_enabled(),
                'feature_auto_log_check': self.feature_auto_log_check(),
            }

    def _diag_row(self, row, *, include_claim_token=False):
        if row is None:
            return None
        doc = dict(row)
        if not include_claim_token:
            doc.pop('claim_token', None)
        else:
            doc['claim_token'] = doc.get('claim_token') or ''
        return doc

    def create_diag_request(self, job_id=''):
        key = clean_optional_string(job_id, 'job_id', 40).upper()
        with self.transaction():
            existing = self.db.execute(
                "SELECT * FROM diag_requests WHERE status IN ('queued','running') AND job_id=? ORDER BY rowid DESC LIMIT 1",
                (key,),
            ).fetchone()
            if existing is not None:
                return self._diag_row(existing), True
            did = 'diag-' + uid()[:12]
            when = now_iso()
            self.db.execute(
                "INSERT INTO diag_requests(id, job_id, status, result_text, created_at, updated_at, claim_token) VALUES (?,?,?,?,?,?,'')",
                (did, key, 'queued', '', when, when),
            )
            return self._diag_row(self.db.execute('SELECT * FROM diag_requests WHERE id=?', (did,)).fetchone()), False

    def claim_next_diag_request(self):
        with self.transaction():
            busy = self.db.execute("SELECT id FROM diag_requests WHERE status='running' LIMIT 1").fetchone()
            if busy is not None:
                return None
            row = self.db.execute(
                "SELECT * FROM diag_requests WHERE status='queued' ORDER BY rowid ASC LIMIT 1"
            ).fetchone()
            if row is None:
                return None
            when = now_iso()
            claim_tok = uid()
            self.db.execute(
                "UPDATE diag_requests SET status='running', claim_token=?, updated_at=? WHERE id=?",
                (claim_tok, when, row['id']),
            )
            return self._diag_row(
                self.db.execute('SELECT * FROM diag_requests WHERE id=?', (row['id'],)).fetchone(),
                include_claim_token=True,
            )

    def recover_stale_diag_requests(self, *, caller_role='admin'):
        with self.transaction():
            when = now_iso()
            rows = self.db.execute(
                """SELECT id FROM diag_requests WHERE status='running'
                   AND (? != 'runner' OR julianday(updated_at) <= julianday(?, '-15 minutes'))""",
                (caller_role, when),
            ).fetchall()
            self.db.executemany(
                "UPDATE diag_requests SET status='queued', claim_token='', updated_at=? WHERE id=?",
                ((when, r['id']) for r in rows),
            )
            return [r['id'] for r in rows]

    def finish_diag_request(self, diag_id, result_text, *, notify_wechat=True,
                            caller_role='admin', claim_token=None):
        did = string(diag_id, 'diag_id', 60)
        text = string(result_text, '诊断日志', 3600)
        with self.transaction():
            row = self.db.execute('SELECT * FROM diag_requests WHERE id=?', (did,)).fetchone()
            if row is None:
                raise KeyError('日志巡检请求不存在')
            if row['status'] == 'done':
                if caller_role == 'runner':
                    raise PermissionError('巡检任务已结束或租约已失效')
                return self._diag_row(row)
            if caller_role == 'runner':
                cur_tok = (row['claim_token'] or '').strip()
                if row['status'] != 'running' or not cur_tok or not claim_token or str(claim_token).strip() != cur_tok:
                    raise PermissionError('日志巡检租约无效或已过期')
            elif claim_token is not None:
                cur_tok = (row['claim_token'] or '').strip()
                if not cur_tok or str(claim_token).strip() != cur_tok:
                    return self._diag_row(row)
            when = now_iso()
            self.db.execute(
                "UPDATE diag_requests SET status='done', result_text=?, claim_token='', updated_at=? WHERE id=?",
                (text, when, did),
            )
            if row['job_id']:
                self.db.execute(
                    'UPDATE feature_jobs SET diagnostic_log=?, updated_at=? WHERE id=?',
                    (text[:3000], when, row['job_id']),
                )
            should_notify = True if caller_role == 'runner' else bool(notify_wechat)
            if should_notify:
                prefix = f"🔍 {row['job_id']} 线上日志巡检结果：\n" if row['job_id'] else '🔍 线上实时日志巡检结果：\n'
                self.enqueue_system_notification(
                    'feature_diag', did, prefix + text[:1800], dedupe_key=f'diag:{did}',
                )
            return self._diag_row(self.db.execute('SELECT * FROM diag_requests WHERE id=?', (did,)).fetchone())

    def latest_diag_request(self):
        with self.read_connection() as conn:
            row = conn.execute('SELECT * FROM diag_requests ORDER BY rowid DESC LIMIT 1').fetchone()
            return self._diag_row(row)

    def _feature_job_row(self, row, *, include_claim_token=False, include_grant=False):
        if row is None:
            return None
        doc = dict(row)
        try:
            doc['changed_files'] = json.loads(doc.pop('changed_files_json') or '[]')
        except ValueError:
            doc['changed_files'] = []
        doc['cancel_requested'] = bool(doc.get('cancel_requested'))
        if not include_claim_token:
            doc.pop('claim_token', None)
        else:
            doc['claim_token'] = doc.get('claim_token') or ''
        if not include_grant:
            doc.pop('deploy_grant_id', None)
        return doc

    def get_feature_job_for_runner(self, job_id, claim_token):
        """Return minimal active-lease view for runner; deny historical/unleased jobs."""
        key = string(job_id, 'job_id', 40).upper()
        tok = (str(claim_token).strip() if claim_token is not None else '')
        with self.read_connection() as conn:
            row = conn.execute('SELECT * FROM feature_jobs WHERE id=?', (key,)).fetchone()
            if row is None:
                raise KeyError(f'迭代任务 {key} 不存在')
            cur_tok = (row['claim_token'] or '').strip()
            if row['status'] != 'running' or not cur_tok or not tok or tok != cur_tok:
                raise PermissionError('仅可查询当前持有效租约的活跃迭代任务')
            return {
                'id': row['id'],
                'status': row['status'],
                'stage': row['stage'],
                'cancel_requested': bool(row['cancel_requested']),
                'updated_at': row['updated_at'],
            }

    def get_moa_job_for_runner(self, job_id, claim_token):
        """Return minimal active-lease view for runner; deny historical/unleased jobs."""
        key = string(job_id, 'job_id', 40).upper()
        tok = (str(claim_token).strip() if claim_token is not None else '')
        with self.read_connection() as conn:
            row = conn.execute('SELECT * FROM moa_jobs WHERE id=?', (key,)).fetchone()
            if row is None:
                raise KeyError(f'多代理任务 {key} 不存在')
            cur_tok = (row['claim_token'] or '').strip()
            if row['status'] != 'running' or not cur_tok or not tok or tok != cur_tok:
                raise PermissionError('仅可查询当前持有效租约的活跃多代理任务')
            return {
                'id': row['id'],
                'status': row['status'],
                'stage': row['stage'],
                'cancel_requested': bool(row['cancel_requested']),
                'updated_at': row['updated_at'],
            }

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
        with self.read_connection() as conn:
            row = conn.execute('SELECT * FROM feature_jobs WHERE id=?', (key,)).fetchone()
            if row is None:
                raise KeyError(f'迭代任务 {key} 不存在')
            return self._feature_job_row(row)

    def list_feature_jobs(self, limit=20):
        cap = max(1, min(int(limit), 100))
        with self.read_connection() as conn:
            rows = conn.execute('SELECT * FROM feature_jobs ORDER BY seq DESC LIMIT ?', (cap,)).fetchall()
            return [self._feature_job_row(r) for r in rows]

    def claim_next_feature_job(self, *, caller_role='admin'):
        with self.transaction():
            busy = self.db.execute(
                "SELECT id, status, grant_consumed_at, approved_pr_number, approved_head_sha "
                "FROM feature_jobs WHERE status IN ('running', 'deploying') ORDER BY seq LIMIT 1"
            ).fetchone()
            if busy is not None:
                if caller_role == 'runner' and busy['status'] == 'deploying' and busy['grant_consumed_at']:
                    # Only the privileged helper can reconcile its private journal. This
                    # cue keeps a dead helper from permanently blocking the feature queue.
                    return {'id': busy['id'], 'action': 'trigger_deploy',
                            'pr_number': busy['approved_pr_number'], 'head_sha': busy['approved_head_sha']}
                return None
            if not self.feature_dev_enabled():
                return None
            when = now_iso()
            deploy_row = self.db.execute(
                "SELECT * FROM feature_jobs WHERE status='deploy_queued' ORDER BY seq ASC LIMIT 1"
            ).fetchone()
            if deploy_row is not None:
                if caller_role == 'runner':
                    # Runner NEVER consumes the owner's deploy grant or sets status='deploying';
                    # it only receives a trigger cue for the operator's deployment coordinator.
                    return {
                        'id': deploy_row['id'],
                        'status': 'deploy_queued',
                        'action': 'trigger_deploy',
                        'pr_number': deploy_row['approved_pr_number'] or deploy_row['pr_number'],
                        'head_sha': deploy_row['approved_head_sha'] or deploy_row['head_sha'],
                    }
                claim_tok = uid()
                self.db.execute(
                    "UPDATE feature_jobs SET status='deploying', stage='verifying_pr', claim_token=?, updated_at=? WHERE id=?",
                    (claim_tok, when, deploy_row['id']),
                )
                return self._feature_job_row(
                    self.db.execute('SELECT * FROM feature_jobs WHERE id=?', (deploy_row['id'],)).fetchone(),
                    include_claim_token=True,
                )
            queued_row = self.db.execute(
                "SELECT * FROM feature_jobs WHERE status='queued' ORDER BY seq ASC LIMIT 1"
            ).fetchone()
            if queued_row is not None:
                claim_tok = uid()
                self.db.execute(
                    "UPDATE feature_jobs SET status='running', stage='preparing', claim_token=?, started_at=?, updated_at=? WHERE id=?",
                    (claim_tok, when, when, queued_row['id']),
                )
                return self._feature_job_row(
                    self.db.execute('SELECT * FROM feature_jobs WHERE id=?', (queued_row['id'],)).fetchone(),
                    include_claim_token=True,
                )
            return None

    def redeem_feature_deploy_grant(self, job_id, *, prepare_only=False, pending_grant_id=UNSET,
                                    resume_grant_id=UNSET, expected_pr=UNSET, expected_head_sha=UNSET):
        """Read a queued grant for journaling, consume it once, or reconcile its active deployment."""
        if pending_grant_id is not UNSET and resume_grant_id is not UNSET:
            raise ValueError('上线授权不可同时指定待兑现和恢复凭据')
        key = string(job_id, 'job_id', 40).upper()
        with self.transaction():
            row = self.db.execute('SELECT * FROM feature_jobs WHERE id=?', (key,)).fetchone()
            if row is None:
                raise KeyError(f'迭代任务 {key} 不存在')
            grant_id = (row['deploy_grant_id'] or '').strip()
            approved_sha = (row['approved_head_sha'] or '').strip()
            approved_pr = row['approved_pr_number']
            if (not grant_id or not approved_pr or approved_pr != row['pr_number']
                    or not re.fullmatch(r'[0-9a-f]{40}', approved_sha)
                    or approved_sha != (row['head_sha'] or '')):
                raise PermissionError(f'任务 {key} 缺少有效或已被篡改的单次上线授权')
            if expected_pr is not UNSET and (type(expected_pr) is not int or expected_pr != approved_pr):
                raise PermissionError('PR 编号与上线授权不匹配')
            if expected_head_sha is not UNSET and expected_head_sha != approved_sha:
                raise PermissionError('提交指纹与上线授权不匹配')
            if pending_grant_id is not UNSET and pending_grant_id != grant_id:
                raise PermissionError('待兑现授权与部署记录不匹配')
            if not prepare_only and row['status'] == 'deploying' and row['grant_consumed_at']:
                if resume_grant_id == grant_id or pending_grant_id == grant_id:
                    return self._feature_job_row(row, include_grant=True)
            if resume_grant_id is not UNSET or row['status'] != 'deploy_queued' or row['grant_consumed_at']:
                raise PermissionError(f'任务 {key} 当前状态为 {row["status"]}，无匹配的上线授权')
            if not prepare_only and pending_grant_id is UNSET:
                raise PermissionError('首次兑现前必须保存并提交待兑现授权')
            if not self.feature_dev_enabled():
                raise PermissionError('开发者高级功能已关闭')
            if self.db.execute("SELECT 1 FROM feature_jobs WHERE status IN ('running', 'deploying') LIMIT 1").fetchone():
                raise PermissionError('已有在途任务，请等待其结束后部署')
            if prepare_only:
                return self._feature_job_row(row, include_grant=True)
            when = now_iso()
            self.db.execute(
                "UPDATE feature_jobs SET status='deploying', stage='verifying_pr', grant_consumed_at=?, claim_token='', updated_at=? WHERE id=?",
                (when, when, key),
            )
            return self._feature_job_row(
                self.db.execute('SELECT * FROM feature_jobs WHERE id=?', (key,)).fetchone(),
                include_grant=True,
            )

    def finalize_feature_deploy(self, job_id, *, deploy_grant_id, status, merge_sha='',
                                deploy_result='', error='', diagnostic_log=''):
        """Coordinator-only idempotent finalization of a redeemed deploy grant with server-derived notification."""
        key = string(job_id, 'job_id', 40).upper()
        if status not in ('deployed', 'deploy_failed'):
            raise ValueError('部署终态仅支持 deployed 或 deploy_failed')
        gid = string(deploy_grant_id, 'deploy_grant_id', 80)
        clean_merge = clean_optional_string(merge_sha, 'merge_sha', 64)
        clean_res = clean_optional_string(deploy_result, 'deploy_result', 1200)
        clean_err = clean_optional_string(error, 'error', 2000)
        clean_diag = clean_optional_string(diagnostic_log, 'diagnostic_log', 3000)
        with self.transaction():
            row = self.db.execute('SELECT * FROM feature_jobs WHERE id=?', (key,)).fetchone()
            if row is None:
                raise KeyError(f'迭代任务 {key} 不存在')
            if (row['deploy_grant_id'] or '').strip() != gid or not row['grant_consumed_at']:
                raise PermissionError('部署终态提交缺少匹配的已兑现上线授权')
            if row['status'] in ('deployed', 'deploy_failed'):
                return self._feature_job_row(row)
            if row['status'] != 'deploying':
                raise PermissionError(f'任务 {key} 不处于 deploying 状态')
            when = now_iso()
            if status == 'deployed':
                self.db.execute(
                    '''UPDATE feature_jobs
                       SET status='deployed', stage='deployed', merge_sha=?, deploy_result=?,
                           diagnostic_log=?, error='', deployed_at=?, finished_at=COALESCE(finished_at, ?),
                           updated_at=?
                       WHERE id=?''',
                    (clean_merge, clean_res, clean_diag, when, when, when, key),
                )
                short_sha = clean_merge[:10] if clean_merge else (row['approved_head_sha'] or '')[:10]
                diag_block = f'\n\n自动巡检：\n{clean_diag[:420]}' if clean_diag else ''
                notify = (
                    f"🚀 {key} 已通过特权校验并成功上线！\n"
                    f"GitHub：PR #{row['approved_pr_number']} 已合并至 main（{short_sha}）\n"
                    f"部署：{clean_res or '已完成更新'}{diag_block}"
                )
                self.enqueue_system_notification(
                    'feature_job', key, notify, dedupe_key=f'deployed:{key}:{gid}',
                )
            else:
                self.db.execute(
                    '''UPDATE feature_jobs
                       SET status='deploy_failed', stage='deploy_failed', merge_sha=COALESCE(NULLIF(?, ''), merge_sha),
                           error=?, diagnostic_log=?, finished_at=?, updated_at=?
                       WHERE id=?''',
                    (clean_merge, clean_err, clean_diag, when, when, key),
                )
                diag_block = f'\n\n自动巡检：\n{clean_diag[:420]}' if clean_diag else ''
                notify = (
                    f"❌ {key} 上线未通过校验或回滚中止：\n{clean_err[:550]}{diag_block}"
                )
                self.enqueue_system_notification(
                    'feature_job', key, notify, dedupe_key=f'deploy_failed:{key}:{gid}',
                )
            return self._feature_job_row(self.db.execute('SELECT * FROM feature_jobs WHERE id=?', (key,)).fetchone())

    def update_feature_job(self, job_id, *, status=UNSET, stage=UNSET, branch_name=UNSET, base_sha=UNSET,
                           head_sha=UNSET, pr_number=UNSET, pr_url=UNSET, summary=UNSET, changed_files=UNSET,
                           diff_stat=UNSET, regression_summary=UNSET, deploy_result=UNSET, error=UNSET,
                           diagnostic_log=UNSET, notify_text=None, notify_key=None,
                           caller_role='admin', claim_token=None):
        allowed_statuses = {
            'queued', 'running', 'awaiting_deploy', 'deploy_queued',
            'deploying', 'deployed', 'failed', 'deploy_failed', 'cancelled',
        }
        runner_allowed_statuses = {'running', 'awaiting_deploy', 'failed', 'cancelled'}
        key = string(job_id, 'job_id', 40).upper()
        with self.transaction():
            row = self.db.execute('SELECT * FROM feature_jobs WHERE id=?', (key,)).fetchone()
            if row is None:
                raise KeyError(f'迭代任务 {key} 不存在')
            if row['grant_consumed_at']:
                raise PermissionError('已兑现上线授权的任务仅可由特权部署协调器提交结果')
            if caller_role == 'runner':
                cur_tok = (row['claim_token'] or '').strip()
                if row['status'] != 'running' or not cur_tok or not claim_token or str(claim_token).strip() != cur_tok:
                    raise PermissionError('迭代任务租约无效、已过期或任务不处于开发态')
                if row['proposal_frozen_at']:
                    raise PermissionError('该提案已冻结，runner 不可修改')
                if status is not UNSET and status not in runner_allowed_statuses:
                    raise PermissionError('runner 令牌无权设置部署或上线状态')
                if deploy_result is not UNSET:
                    raise PermissionError('runner 令牌无权写入部署结果')
            updates = []
            params = []
            when = now_iso()
            eff_status = status
            if caller_role == 'runner' and row['cancel_requested'] and eff_status in ('awaiting_deploy', 'failed'):
                eff_status, stage, error = 'cancelled', 'cancelled', '用户已取消任务'
            if eff_status is not UNSET:
                if eff_status not in allowed_statuses:
                    raise ValueError('无效的迭代任务状态')
                if caller_role == 'runner' and eff_status == 'awaiting_deploy':
                    # Freeze proposal atomically: PR number, 40-hex head SHA, and canonical PR URL required.
                    eff_pr = pr_number if pr_number is not UNSET else row['pr_number']
                    eff_head = clean_optional_string(head_sha, 'head_sha', 64) if head_sha is not UNSET else (row['head_sha'] or '')
                    eff_url = clean_optional_string(pr_url, 'pr_url', 400) if pr_url is not UNSET else (row['pr_url'] or '')
                    if (not eff_pr or isinstance(eff_pr, bool) or not isinstance(eff_pr, int) or eff_pr <= 0
                            or not re.fullmatch(r'[0-9a-f]{40}', eff_head)
                            or not re.fullmatch(rf'https://github\.com/[A-Za-z0-9-]+/[A-Za-z0-9_.-]+/pull/{eff_pr}', eff_url)):
                        raise ValueError('冻结提案需要有效的 PR 编号、40 位 head_sha 与 GitHub PR 链接')
                    updates.append('proposal_frozen_at=?')
                    params.append(when)
                    updates.append("claim_token=''")
                elif caller_role == 'runner' and eff_status in ('failed', 'cancelled'):
                    updates.append("claim_token=''")
                updates.append('status=?')
                params.append(eff_status)
                if eff_status in ('awaiting_deploy', 'failed', 'cancelled', 'deploy_failed'):
                    updates.append('finished_at=?')
                    params.append(when)
                if eff_status == 'deployed':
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
            updated = self.db.execute('SELECT * FROM feature_jobs WHERE id=?', (key,)).fetchone()
            if caller_role == 'runner':
                # Server-derived notifications ONLY on accepted state transitions (ignore arbitrary runner notify_text!)
                if eff_status == 'awaiting_deploy':
                    cfiles = json.loads(updated['changed_files_json'] or '[]')
                    server_msg = (
                        f"✅ {key} 开发与回归已完成（提案已冻结）！\n"
                        f"摘要：{(updated['summary'] or '')[:240]}\n"
                        f"改动：{len(cfiles)} 个文件（{updated['diff_stat'] or ''}）\n"
                        f"回归：{updated['regression_summary'] or '通过'}\n"
                        f"修订：PR #{updated['pr_number']} @ {(updated['head_sha'] or '')[:10]}\n"
                        f"PR：{updated['pr_url']}\n\n"
                        f"确认合并并发布请回复：/feature deploy {key}\n"
                        f"放弃本次改动请回复：/feature cancel {key}"
                    )
                    self.enqueue_system_notification(
                        'feature_job', key, server_msg,
                        dedupe_key=f"ready:{key}:{updated['head_sha']}",
                    )
                elif eff_status == 'cancelled':
                    self.enqueue_system_notification(
                        'feature_job', key,
                        f'已停止并取消迭代任务 {key}，本次迭代未获上线授权。',
                        dedupe_key=f'cancelled:{key}',
                    )
                elif eff_status == 'failed':
                    err_clean = (updated['error'] or '执行失败')[:600]
                    diag_hint = f'\n\n巡检状态已记录，发送 /feature logs {key} 可查看结构化摘要。' if updated['diagnostic_log'] else ''
                    self.enqueue_system_notification(
                        'feature_job', key,
                        f'❌ 迭代任务 {key} 未通过，已中止（线上服务未受影响）：\n{err_clean}{diag_hint}',
                        dedupe_key=f"failed:{key}:{hashlib.sha256(err_clean.encode()).hexdigest()[:12]}",
                    )
            elif notify_text:
                self.enqueue_system_notification('feature_job', key, notify_text, dedupe_key=notify_key)
            return self._feature_job_row(updated)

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
            grant_id = 'grant-' + uid()
            self.db.execute(
                '''UPDATE feature_jobs
                   SET status='deploy_queued', stage='deploy_queued', cancel_requested=0,
                       deploy_grant_id=?, approved_head_sha=?, approved_pr_number=?,
                       approved_at=?, grant_consumed_at=NULL,
                       proposal_frozen_at=COALESCE(proposal_frozen_at, ?),
                       claim_token='', updated_at=?
                   WHERE id=?''',
                (grant_id, row['head_sha'], row['pr_number'], when, when, when, key),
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
                "UPDATE feature_jobs SET status='cancelled', stage='cancelled', cancel_requested=1, deploy_grant_id='', claim_token='', finished_at=?, updated_at=? WHERE id=?",
                (when, when, key),
            )
            return self._feature_job_row(self.db.execute('SELECT * FROM feature_jobs WHERE id=?', (key,)).fetchone()), 'cancelled'

    def recover_stale_feature_jobs(self, reason='云端迭代服务重启，中断任务已安全停止', *,
                                   include_deploying=True, caller_role='admin', min_age_seconds=None):
        recovered = []
        if caller_role == 'runner':
            include_deploying = False
            if min_age_seconds is None:
                min_age_seconds = 900
        with self.transaction():
            if include_deploying:
                rows = self.db.execute(
                    "SELECT * FROM feature_jobs WHERE status='running' "
                    "OR (status='deploying' AND grant_consumed_at IS NULL) ORDER BY seq ASC"
                ).fetchall()
            else:
                rows = self.db.execute(
                    "SELECT * FROM feature_jobs WHERE status='running' ORDER BY seq ASC"
                ).fetchall()
            when = now_iso()
            now_dt = datetime.fromisoformat(when)
            for row in rows:
                if min_age_seconds is not None and min_age_seconds > 0:
                    stamp = row['updated_at'] or row['started_at'] or row['created_at']
                    if stamp:
                        try:
                            age = (now_dt - datetime.fromisoformat(stamp)).total_seconds()
                            if age < min_age_seconds:
                                continue
                        except ValueError:
                            pass
                if row['status'] == 'deploying':
                    new_status = 'deploy_failed'
                elif row['cancel_requested']:
                    new_status = 'cancelled'
                else:
                    new_status = 'failed'
                prev_stage = (row['stage'] or '').strip()
                detail_reason = reason
                if prev_stage and prev_stage not in ('interrupted', 'failed', 'deploy_failed') and prev_stage not in detail_reason:
                    detail_reason = f'{detail_reason}（中断前阶段：{prev_stage}）'
                stage_hint = f'（中断前阶段：{prev_stage}）' if prev_stage and prev_stage not in ('interrupted', 'failed', 'deploy_failed') else ''
                next_stage = 'cancelled' if new_status == 'cancelled' else 'interrupted'
                self.db.execute(
                    "UPDATE feature_jobs SET status=?, stage=?, claim_token='', error=?, finished_at=?, updated_at=? WHERE id=?",
                    (new_status, next_stage, '' if new_status == 'cancelled' else detail_reason[:2000], when, when, row['id']),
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
        with self.read_connection() as conn:
            row = conn.execute("SELECT value FROM meta WHERE key='moa_enabled'").fetchone()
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
        with self.read_connection() as conn:
            row = conn.execute("SELECT value FROM meta WHERE key='moa_auto_route'").fetchone()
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
        with self.read_connection() as conn:
            row = conn.execute("SELECT value FROM meta WHERE key='moa_mode'").fetchone()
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
        with self.read_connection() as conn:
            row = conn.execute("SELECT value FROM meta WHERE key='moa_engine'").fetchone()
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
        """Validate all supplied MOA config fields first, then commit atomically."""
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
        with self.read_connection() as conn:
            return {
                'moa_enabled': self.moa_enabled(),
                'moa_auto_route': self.moa_auto_route(),
                'moa_mode': self.moa_mode(),
                'moa_engine': self.moa_engine(),
            }

    def has_active_runner_work(self):
        with self.read_connection() as conn:
            f_busy = conn.execute(
                "SELECT 1 FROM feature_jobs WHERE status IN ('running', 'deploying') LIMIT 1"
            ).fetchone()
            if f_busy is not None:
                return True
            m_busy = conn.execute(
                "SELECT 1 FROM moa_jobs WHERE status IN ('queued', 'running') LIMIT 1"
            ).fetchone()
            return m_busy is not None

    def _moa_job_row(self, row, *, include_claim_token=False):
        if row is None:
            return None
        from . import moa_commands as _moa_cmd
        doc = dict(row)
        doc['engine'] = doc.get('engine') or 'antigravity'
        try:
            parsed = json.loads(doc.pop('delegated_agents_json') or '[]')
            doc['delegated_agents'] = (
                _moa_cmd.sanitize_delegated_agents(parsed, engine=doc['engine'])
                if isinstance(parsed, list) else []
            )
        except ValueError:
            doc['delegated_agents'] = []
        doc['cancel_requested'] = bool(doc.get('cancel_requested'))
        if include_claim_token:
            doc['claim_token'] = doc.get('claim_token') or ''
        else:
            doc.pop('claim_token', None)
        return doc

    def _suppress_queued_moa_progress_in_tx(self, job_id, *, when, keys=None):
        """Atomically suppress still-queued intermediate progress notifications for one MOA job."""
        target_keys = tuple(keys) if keys is not None else (
            f'moa_progress:{job_id}:delegating',
            f'moa_progress:{job_id}:synthesizing',
        )
        if not target_keys:
            return
        placeholders = ','.join('?' for _ in target_keys)
        self.db.execute(
            f"""UPDATE system_notifications
                SET status='blocked', error='moa_progress_superseded', updated_at=?
                WHERE source_type='moa_job' AND source_id=? AND status='queued'
                  AND dedupe_key IN ({placeholders})""",
            (when, job_id, *target_keys),
        )

    def create_moa_job(self, message_id, channel, request_text, *, trigger_source='command',
                       mode='subagents', engine='antigravity', fast_reply=''):
        msg_id = string(message_id, 'message_id', 120)
        channel = string(channel, 'channel', 160)
        request_text = string(request_text, '任务描述', 2000)
        trig = trigger_source if trigger_source in ('command', 'auto') else 'command'
        moa_mode = mode if mode in ('subagents', 'workflow', 'swarm') else 'subagents'
        moa_eng = engine if engine in ('antigravity', 'codex', 'deepseekharness') else 'antigravity'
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
                     id, seq, message_id, channel, request_text, trigger_source, mode, engine,
                     status, stage, fast_reply, created_at, updated_at
                   ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)''',
                (job_id, next_seq, msg_id, channel, request_text, trig, moa_mode, moa_eng,
                 'queued', 'queued', fast, when, when),
            )
            row = self.db.execute('SELECT * FROM moa_jobs WHERE id=?', (job_id,)).fetchone()
            return self._moa_job_row(row), False

    def get_moa_job(self, job_id):
        key = string(job_id, 'job_id', 40).upper()
        with self.read_connection() as conn:
            row = conn.execute('SELECT * FROM moa_jobs WHERE id=?', (key,)).fetchone()
            if row is None:
                raise KeyError(f'多代理任务 {key} 不存在')
            return self._moa_job_row(row)

    def list_moa_jobs(self, limit=20):
        cap = max(1, min(int(limit), 100))
        with self.read_connection() as conn:
            rows = conn.execute('SELECT * FROM moa_jobs ORDER BY seq DESC LIMIT ?', (cap,)).fetchall()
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
            claim_tok = uid()
            self.db.execute(
                "UPDATE moa_jobs SET status='running', stage='preparing', claim_token=?, started_at=?, updated_at=? WHERE id=?",
                (claim_tok, when, when, row['id']),
            )
            return self._moa_job_row(
                self.db.execute('SELECT * FROM moa_jobs WHERE id=?', (row['id'],)).fetchone(),
                include_claim_token=True,
            )

    def update_moa_job(self, job_id, *, status=UNSET, stage=UNSET, fast_reply=UNSET,
                       delegated_agents=UNSET, final_reply=UNSET, duration_seconds=UNSET,
                       error=UNSET, notify_text=None, notify_key=None, record_history=False,
                       claim_token=None, caller_role='admin'):
        from . import moa_commands as _moa_cmd
        allowed_statuses = {'queued', 'running', 'done', 'failed', 'cancelled'}
        terminal_statuses = {'done', 'failed', 'cancelled'}
        stage_ranks = {'queued': 0, 'preparing': 1, 'delegating': 2, 'synthesizing': 3}
        key = string(job_id, 'job_id', 40).upper()
        if caller_role != 'runner' and isinstance(notify_key, str) and notify_key.strip().startswith('moa_progress:'):
            raise ValueError('保留的 MOA 进度通知键不可手工指定')
        with self.transaction():
            row = self.db.execute('SELECT * FROM moa_jobs WHERE id=?', (key,)).fetchone()
            if row is None:
                raise KeyError(f'多代理任务 {key} 不存在')
            # Single-terminal-state & strict claim-token fencing: once terminal or superseded by
            # recover/cancel, stale late writes NEVER overwrite status or emit duplicate notifications.
            if row['status'] in terminal_statuses:
                if caller_role == 'runner':
                    raise PermissionError('多代理任务已结束或租约已失效')
                return self._moa_job_row(row)
            cur_tok = (row['claim_token'] or '').strip()
            if caller_role == 'runner':
                if row['status'] != 'running' or not cur_tok or not claim_token or str(claim_token).strip() != cur_tok:
                    raise PermissionError('多代理任务租约无效或已过期')
                if status is not UNSET and status not in ('running', 'done', 'failed', 'cancelled'):
                    raise PermissionError('runner 令牌无权设置该 MOA 状态')
            elif row['status'] == 'running' and cur_tok:
                if not claim_token or str(claim_token).strip() != cur_tok:
                    return self._moa_job_row(row)

            when = now_iso()
            eff_status = status
            eff_stage = stage
            eff_fast_reply = fast_reply
            eff_delegated_agents = delegated_agents
            eff_final_reply = final_reply
            eff_duration = duration_seconds
            eff_error = error
            eff_notify = notify_text
            eff_notify_key = notify_key
            eff_record_history = record_history

            if row['cancel_requested']:
                if eff_status in ('done', 'failed', 'cancelled'):
                    eff_status = 'cancelled'
                    eff_stage = 'cancelled'
                    eff_error = '用户已取消任务'
                    eff_delegated_agents = UNSET
                    eff_fast_reply = UNSET
                    eff_final_reply = ''
                    eff_duration = None
                    eff_notify = f'已停止并取消多代理任务 {key}。'
                    eff_notify_key = f'moa_terminal:{key}'
                    eff_record_history = False
                else:
                    # Late non-terminal progress updates while cancelling must never regress stage
                    # or re-emit intermediate notifications.
                    self._suppress_queued_moa_progress_in_tx(key, when=when)
                    return self._moa_job_row(row)
            elif caller_role == 'runner':
                # Server derives MOA notification text, dedupe key, and history policy from accepted transitions.
                eff_notify = None
                eff_notify_key = f'moa_terminal:{key}'
                eff_record_history = (eff_status == 'done')

            if eff_status is not UNSET and (not isinstance(eff_status, str) or eff_status not in allowed_statuses):
                raise ValueError('无效的 MOA 任务状态')
            if eff_status in terminal_statuses:
                eff_stage = eff_status
                if eff_status == 'cancelled':
                    eff_final_reply, eff_duration = '', None
                elif eff_status == 'failed':
                    eff_final_reply = ''
                elif eff_status == 'done':
                    eff_final_reply = string(eff_final_reply, 'final_reply', 12000)
            else:
                if eff_final_reply is not UNSET:
                    raise ValueError('执行中不能预写 MOA 终稿')
                if row['status'] == 'running' and eff_status == 'queued':
                    raise ValueError('执行中的 MOA 任务不能重新排队')
                if eff_stage is not UNSET:
                    eff_stage = string(eff_stage, 'stage', 80)
                    if eff_stage not in stage_ranks:
                        raise ValueError('无效的 MOA 进度阶段')
                    if stage_ranks[eff_stage] < stage_ranks.get(row['stage'], 0):
                        # Discard the whole stale snapshot, including its agent statuses.
                        return self._moa_job_row(row)

            updates = []
            params = []
            if eff_status is not UNSET:
                updates.append('status=?')
                params.append(eff_status)
                if eff_status in terminal_statuses:
                    updates.append('finished_at=?')
                    params.append(when)
                    updates.append("claim_token=''")
                    if eff_notify:
                        eff_notify_key = f'moa_terminal:{key}'
            for col, val, maxlen in (
                ('stage', eff_stage, 80),
                ('fast_reply', eff_fast_reply, 1000),
                ('final_reply', eff_final_reply, 12000),
                ('error', eff_error, 2000),
            ):
                if val is not UNSET:
                    updates.append(f'{col}=?')
                    params.append(clean_optional_string(val, col, maxlen))
            if eff_duration is not UNSET:
                if eff_duration is not None:
                    if (isinstance(eff_duration, bool) or not isinstance(eff_duration, (int, float))
                            or not 0 <= eff_duration < float('inf')):
                        raise ValueError('duration_seconds 必须为非负数字')
                    updates.append('duration_seconds=?')
                    params.append(round(float(eff_duration), 2))
                else:
                    updates.append('duration_seconds=?')
                    params.append(None)
            if eff_delegated_agents is not UNSET:
                if not isinstance(eff_delegated_agents, list) or len(eff_delegated_agents) > 20:
                    raise ValueError('delegated_agents 必须是最多 20 项的列表')
                cleaned_agents = _moa_cmd.sanitize_delegated_agents(
                    eff_delegated_agents, engine=row['engine'] or 'antigravity',
                )
                if eff_status not in terminal_statuses and eff_stage in (UNSET, row['stage']):
                    # The runner publishes ordered snapshots. A delayed prefix of the same
                    # roster must neither remove later experts nor reopen settled slots.
                    previous = self._moa_job_row(row)['delegated_agents']
                    if all(old['role'] == new['role'] for old, new in zip(previous, cleaned_agents)):
                        for old, new in zip(previous, cleaned_agents):
                            if old['status'] in terminal_statuses and new['status'] not in terminal_statuses:
                                new['status'] = old['status']
                        cleaned_agents.extend(previous[len(cleaned_agents):])
                updates.append('delegated_agents_json=?')
                params.append(json.dumps(cleaned_agents, ensure_ascii=False))
            updates.append('updated_at=?')
            params.append(when)
            params.append(key)
            self.db.execute(f"UPDATE moa_jobs SET {', '.join(updates)} WHERE id=?", params)
            updated_row = self.db.execute('SELECT * FROM moa_jobs WHERE id=?', (key,)).fetchone()
            final_status = updated_row['status']
            upd_doc = self._moa_job_row(updated_row)

            if final_status in terminal_statuses:
                # Atomically supersede any still-queued intermediate progress rows before enqueueing terminal notice.
                self._suppress_queued_moa_progress_in_tx(key, when=when)
                if caller_role == 'runner':
                    if final_status == 'done' and updated_row['final_reply']:
                        eff_notify = _moa_cmd.format_final_notification(
                            upd_doc,
                            updated_row['final_reply'],
                            delegated_agents=upd_doc.get('delegated_agents') or [],
                            duration_seconds=updated_row['duration_seconds'],
                        )
                    elif final_status == 'cancelled':
                        eff_notify = f'已停止并取消多代理任务 {key}。'
                    elif final_status == 'failed':
                        err_clean = (updated_row['error'] or '执行失败')[:320]
                        eff_notify = f'❌ 多代理任务 {key} 未完成：\n{err_clean}\n你可以稍后重新发送 /moa 需求，或直接普通对话提问。'
                if eff_notify:
                    self.enqueue_system_notification(
                        'moa_job', key, eff_notify, dedupe_key=eff_notify_key or f'moa_terminal:{key}',
                    )
                if (eff_record_history and final_status == 'done'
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
                            'reply': safe_text_prefix(updated_row['final_reply'], 5800),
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
                        self.record_message_provenance(
                            hist_mid, updated_row['channel'],
                            verified_owner=False, modality='text', is_standalone=False,
                            is_synthetic=True, memory_eligible=False, created_at=when,
                        )
            elif final_status == 'running' and not updated_row['cancel_requested']:
                # Monotonic progress notification FSM (max 2 milestones: P1 delegating, P2 synthesizing).
                p1_key = f'moa_progress:{key}:delegating'
                p2_key = f'moa_progress:{key}:synthesizing'
                prog_rows = self.db.execute(
                    """SELECT dedupe_key, status FROM system_notifications
                       WHERE source_type='moa_job' AND source_id=? AND dedupe_key IN (?, ?)""",
                    (key, p1_key, p2_key),
                ).fetchall()
                existing_prog = {r['dedupe_key']: r['status'] for r in prog_rows}
                cur_stage = (updated_row['stage'] or '').strip()
                valid_agents = upd_doc.get('delegated_agents') or []
                if cur_stage == 'synthesizing':
                    if p2_key not in existing_prog:
                        self._suppress_queued_moa_progress_in_tx(key, when=when, keys=(p1_key,))
                        p2_text = _moa_cmd.format_progress_notification(
                            upd_doc, 'synthesizing', delegated_agents=valid_agents,
                        )
                        if p2_text:
                            self.enqueue_system_notification('moa_job', key, p2_text, dedupe_key=p2_key)
                elif cur_stage == 'delegating' and valid_agents:
                    if p1_key not in existing_prog and p2_key not in existing_prog:
                        p1_text = _moa_cmd.format_progress_notification(
                            upd_doc, 'delegating', delegated_agents=valid_agents,
                        )
                        if p1_text:
                            self.enqueue_system_notification('moa_job', key, p1_text, dedupe_key=p1_key)
            return upd_doc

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
            self._suppress_queued_moa_progress_in_tx(key, when=when)
            if cur == 'running':
                self.db.execute(
                    "UPDATE moa_jobs SET cancel_requested=1, stage='cancelling', final_reply='', "
                    "duration_seconds=NULL, updated_at=? WHERE id=?",
                    (when, key),
                )
                return self._moa_job_row(self.db.execute('SELECT * FROM moa_jobs WHERE id=?', (key,)).fetchone()), 'cancelling'
            self.db.execute(
                "UPDATE moa_jobs SET status='cancelled', stage='cancelled', cancel_requested=1, claim_token='', "
                "final_reply='', duration_seconds=NULL, finished_at=?, updated_at=? WHERE id=?",
                (when, when, key),
            )
            return self._moa_job_row(self.db.execute('SELECT * FROM moa_jobs WHERE id=?', (key,)).fetchone()), 'cancelled'

    def recover_stale_moa_jobs(self, reason='后台多代理执行服务重启，中断任务已安全停止', *,
                               caller_role='admin', min_age_seconds=None, now_iso_val=None):
        """Recover stale running MOA jobs while honouring cancellation precedence and runner lease fencing."""
        recovered = []
        if min_age_seconds is None:
            # Runners cannot bulk-kill a freshly claimed active job owned by another runner.
            age_gate = 360.0 if caller_role == 'runner' else 0.0
        else:
            age_gate = max(0.0, float(min_age_seconds))
            if caller_role == 'runner':
                age_gate = max(age_gate, 360.0)
        now_dt = datetime.fromisoformat((now_iso_val or now_iso()).replace('Z', '+00:00'))
        with self.transaction():
            rows = self.db.execute(
                "SELECT * FROM moa_jobs WHERE status='running' ORDER BY seq ASC"
            ).fetchall()
            when = now_dt.astimezone(timezone.utc).isoformat(timespec='seconds')
            for row in rows:
                if age_gate > 0:
                    anchor_raw = row['updated_at'] or row['started_at'] or row['created_at']
                    try:
                        anchor_dt = datetime.fromisoformat(anchor_raw.replace('Z', '+00:00'))
                        if (now_dt - anchor_dt).total_seconds() < age_gate:
                            continue
                    except (ValueError, TypeError):
                        pass
                job_id = row['id']
                self._suppress_queued_moa_progress_in_tx(job_id, when=when)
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
                self.db.execute(
                    "UPDATE moa_jobs SET status=?, stage=?, claim_token='', final_reply='', "
                    "duration_seconds=NULL, error=?, finished_at=?, updated_at=? WHERE id=?",
                    (status, stage, detail[:2000], when, when, job_id),
                )
                self.enqueue_system_notification(
                    'moa_job',
                    job_id,
                    notice,
                    dedupe_key=f'moa_terminal:{job_id}',
                )
                recovered.append(job_id)
        return recovered
