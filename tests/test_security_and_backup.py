"""Security boundary, 5-role RBAC, runner isolation, deploy coordinator recovery, and IM-agnostic encrypted backup tests."""
import base64
from contextlib import closing
from datetime import datetime, timedelta, timezone
import hashlib
import http.client
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
from pathlib import Path
import secrets
import shutil
import socket
import sqlite3
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from zoneinfo import ZoneInfo

from ops import cloud_backup
from ops import feature_guard
from ops import moa_runner
from ops import pa_diag_wrapper
from server.http_server import Application, MetricsServer, Server, provision_runner_token

SHANGHAI = ZoneInfo('Asia/Shanghai')
REPO_ROOT = Path(__file__).resolve().parents[1]


def _http_req(port, method, raw_target, body=None, headers=None):
    conn = http.client.HTTPConnection('127.0.0.1', port, timeout=10)
    hdrs = dict(headers or {})
    data = None
    if body is not None:
        data = json.dumps(body).encode('utf-8')
        hdrs['Content-Type'] = 'application/json'
    try:
        conn.request(method, raw_target, body=data, headers=hdrs)
        resp = conn.getresponse()
        raw = resp.read()
        try:
            doc = json.loads(raw.decode('utf-8')) if raw else {}
        except ValueError:
            doc = raw.decode('utf-8', errors='replace')
        return resp.status, doc
    finally:
        conn.close()


class TestSecurityRBACAndRunnerBoundary(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.now_dt = datetime(2026, 4, 20, 14, 0, tzinfo=SHANGHAI)
        self.app = Application(self.tmp.name, demo=True, now=lambda: self.now_dt)
        self.runner_tok = self.app.ensure_runner_token()
        self.metrics_tok = self.app.ensure_metrics_token()
        code = self.app.issue_pair()
        self.device_tok = self.app.pair(code)['token']
        self.admin_tok = self.app.admin_token

        self.server = Server(('127.0.0.1', 0), self.app)
        self.port = self.server.server_address[1]
        self.metrics_server = MetricsServer(('127.0.0.1', 0), self.app)
        self.mport = self.metrics_server.server_address[1]
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        threading.Thread(target=self.metrics_server.serve_forever, daemon=True).start()

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.metrics_server.shutdown()
        self.metrics_server.server_close()
        self.app.close()
        self.tmp.cleanup()

    def _hdr(self, tok, extra=None):
        h = {}
        if tok:
            h['Authorization'] = 'Bearer ' + tok
        if extra:
            h.update(extra)
        return h

    def test_five_role_rbac_matrix_noncanonical_targets_and_caddy(self):
        # Create a watch_suggest action to test role-scoped confirm
        now_utc = self.now_dt.astimezone(timezone.utc).isoformat(timespec='seconds')
        ws_act = self.app.store.create_proactive_action(
            topic_key='watch:repo:example/release', kind='watch_suggest', tier='L1', status='ready',
            title='Suggest DeepSeek', result_text='Suggest', dedupe_key='ws-rbac-1',
            evidence_ids=['e1'], source_channel='proactive', now_iso=now_utc,
            payload={'raw_spec': 'example/release'},
        )

        # 1) Main listener route matrix
        cases = [
            # (method, path, body, expected_status_by_role)
            ('GET', '/health', None, {'anon': 200, 'device': 200, 'admin': 200, 'runner': 200, 'metrics': 200}),
            ('GET', '/api/state', None, {'anon': 401, 'device': 200, 'admin': 200, 'runner': 403, 'metrics': 401}),
            ('GET', '/api/settings/feature-dev', None, {'anon': 401, 'device': 200, 'admin': 200, 'runner': 200, 'metrics': 401}),
            ('POST', '/api/settings/feature-dev', {'enabled': True}, {'anon': 401, 'device': 200, 'admin': 200, 'runner': 403, 'metrics': 401}),
            ('GET', '/api/v1/im/schema', None, {'anon': 401, 'device': 200, 'admin': 200, 'runner': 403, 'metrics': 401}),
            ('GET', '/api/v1/im/outbox', None, {'anon': 401, 'device': 403, 'admin': 200, 'runner': 403, 'metrics': 401}),
            ('POST', '/api/v1/im/messages', {}, {'anon': 401, 'device': 403, 'admin': 400, 'runner': 403, 'metrics': 401}),
            ('GET', '/api/v1/im/proactive/state', None, {'anon': 401, 'device': 200, 'admin': 200, 'runner': 403, 'metrics': 401}),
            ('GET', '/api/v1/im/watch/state', None, {'anon': 401, 'device': 200, 'admin': 200, 'runner': 403, 'metrics': 401}),
            ('GET', '/api/v1/im/watch/digest', None, {'anon': 401, 'device': 200, 'admin': 200, 'runner': 403, 'metrics': 401}),
            ('POST', '/api/proactive/run', {}, {'anon': 401, 'device': 403, 'admin': 200, 'runner': 403, 'metrics': 401}),
            ('POST', '/api/v1/im/proactive/run', {}, {'anon': 401, 'device': 403, 'admin': 200, 'runner': 403, 'metrics': 401}),
            ('POST', '/api/watch/topics', {'spec': 'deepseek'}, {'anon': 401, 'device': 403, 'admin': 200, 'runner': 403, 'metrics': 401}),
            ('POST', '/api/v1/im/watch/topics', {'spec': 'deepseek'}, {'anon': 401, 'device': 403, 'admin': 200, 'runner': 403, 'metrics': 401}),
            ('DELETE', '/api/watch/topics/watch%3Aamd', None, {'anon': 401, 'device': 403, 'runner': 403, 'metrics': 401}),
            ('POST', '/api/watch/bootstrap', {'sync': False}, {'anon': 401, 'device': 403, 'runner': 403, 'metrics': 401}),
            ('POST', '/api/v1/im/watch/run', {'sync': False}, {'anon': 401, 'device': 403, 'runner': 403, 'metrics': 401}),
            ('POST', f'/api/proactive/actions/{ws_act["id"]}/confirm', {}, {'device': 403, 'admin': 200, 'anon': 401, 'runner': 403, 'metrics': 401}),
            ('POST', '/api/watch/topics/watch%3Arepo%3Aexample%2Frelease/mute', {'days': 3}, {'device': 403, 'admin': 200}),
            ('POST', '/api/watch/topics/watch%3Arepo%3Aexample%2Frelease/unmute', {}, {'device': 403, 'admin': 200}),
            ('POST', '/api/moa-runner/claim', {}, {'anon': 401, 'device': 403, 'admin': 200, 'runner': 200, 'metrics': 401}),
            ('POST', '/api/feature-runner/claim', {}, {'anon': 401, 'device': 403, 'admin': 200, 'runner': 200, 'metrics': 401}),
            ('POST', '/api/feature-coordinator/prepare-deploy', {'job_id': 'F-001'}, {'anon': 401, 'device': 403, 'runner': 403, 'metrics': 401}),
        ]
        tokens = {
            'anon': None, 'device': self.device_tok, 'admin': self.admin_tok,
            'runner': self.runner_tok, 'metrics': self.metrics_tok,
        }
        for method, path, body, expected_map in cases:
            for rname, exp_code in expected_map.items():
                st, _ = _http_req(self.port, method, path, body, self._hdr(tokens[rname]))
                self.assertEqual(st, exp_code, f'{method} {path} as {rname}: expected {exp_code}, got {st}')

        # Noncanonical raw targets & unsupported verbs with runner token -> 403 BEFORE dispatch!
        for method, raw_target in (
            ('GET', '//health'),
            ('GET', '/api/settings/feature-dev;param=1'),
            ('PUT', '/api/moa-runner/claim'),
            ('DELETE', '/api/moa-runner/claim'),
            ('GET', '/'),
            ('POST', '/api/pair'),
        ):
            st, _ = _http_req(self.port, method, raw_target, None, self._hdr(self.runner_tok))
            self.assertEqual(st, 403, f'Runner must get 403 on {method} {raw_target}, got {st}')

        # 2) Metrics listener 5-role RBAC
        for method, path, expected_map in (
            ('GET', '/metrics', {'anon': 401, 'device': 403, 'runner': 403, 'metrics': 200, 'admin': 200}),
            ('GET', '/api/metrics', {'anon': 401, 'device': 403, 'runner': 403, 'metrics': 200, 'admin': 200}),
            ('POST', '/api/metrics/bridge', {'anon': 401, 'device': 403, 'runner': 403, 'metrics': 403}),
        ):
            for rname, exp_code in expected_map.items():
                st, _ = _http_req(self.mport, method, path, {} if method == 'POST' else None, self._hdr(tokens[rname]))
                self.assertEqual(st, exp_code, f'Metrics {method} {path} as {rname}: expected {exp_code}, got {st}')

        # 3) Caddyfile shields runner & coordinator roots + descendants while allowing /api/v1/im/*
        caddy = (REPO_ROOT / 'ops/Caddyfile').read_text(encoding='utf-8')
        for blocked in (
            '/api/feature-runner', '/api/feature-runner/*',
            '/api/moa-runner', '/api/moa-runner/*',
            '/api/feature-coordinator', '/api/feature-coordinator/*',
        ):
            self.assertIn(blocked, caddy)
        self.assertIn('path /health /api/*', caddy)

    def test_p0_2_compose_moa_runner_isolation_fail_closed_token_and_shared_lock(self):
        # 1) Verify compose.yaml moa-runner does NOT mount /data/runtime!
        compose_txt = (REPO_ROOT / 'compose.yaml').read_text(encoding='utf-8')
        moa_section = compose_txt.split('  moa-runner:', 1)[1].split('\nnetworks:', 1)[0]
        self.assertIn('runner.token', moa_section)
        self.assertIn('moa-runner-lock', moa_section)
        self.assertNotIn('/data/runtime', moa_section)
        self.assertNotIn('admin.token', moa_section)

        # 2) MoaBackendClient fails closed when explicit token_file is missing (even if state_dir has admin.token!)
        missing_tok = Path(self.tmp.name) / 'nonexistent-runner.token'
        cli_fail = moa_runner.MoaBackendClient(
            f'http://127.0.0.1:{self.port}', token_file=missing_tok, state_dir=self.tmp.name,
        )
        with self.assertRaises(RuntimeError):
            cli_fail._resolve_token()

        # In state_dir mode, prefers runner.token over admin.token
        cli_sd = moa_runner.MoaBackendClient(f'http://127.0.0.1:{self.port}', state_dir=self.tmp.name)
        self.assertEqual(cli_sd._resolve_token(), self.runner_tok)

        # 3) Two runner instances sharing the same --lock-file contend on the same inode!
        lock_file = Path(self.tmp.name) / 'shared.lock'
        entered = threading.Event()
        release = threading.Event()

        def _hold_lock():
            with moa_runner.acquire_runner_lock(lock_file):
                entered.set()
                release.wait(timeout=5.0)

        t = threading.Thread(target=_hold_lock, daemon=True)
        t.start()
        self.assertTrue(entered.wait(timeout=3.0))
        try:
            daemon = moa_runner.MoaRunnerDaemon(cli_sd, lock_file=lock_file)
            res = daemon.run_once(recover=False)
            self.assertFalse(res['locked'])
            self.assertFalse(res['claimed'])
        finally:
            release.set()
            t.join(timeout=3.0)

    def test_p1_11_runner_lease_fencing_stale_age_recovery_and_revocation_abort(self):
        # Queue a MOA job and claim it using runner.token
        self.app.store.register_im_connector('telegram', platform='telegram', display_name='TG')
        self.app.store.bind_im_connector_sender('telegram', 'tg-u1')
        ch = 'im:telegram:' + hashlib.sha256(b'tg-u1').hexdigest()
        raw, _ = self.app.store.ingest(ch, 'm-moa-1', '/moa deep research')
        created, _ = self.app.store.create_moa_job(raw['id'], ch, 'deep research')

        # Public job list & detail NEVER expose claim_token
        st_pub, pub_doc = _http_req(self.port, 'GET', f'/api/v1/im/moa/jobs/{created["id"]}', None, self._hdr(self.admin_tok))
        self.assertEqual(st_pub, 200)
        self.assertNotIn('claim_token', pub_doc['job'])

        # Claim as runner
        st_cl, cl_doc = _http_req(self.port, 'POST', '/api/moa-runner/claim', {}, self._hdr(self.runner_tok))
        self.assertEqual(st_cl, 200)
        job = cl_doc['job']
        lease = job['claim_token']
        self.assertTrue(len(lease) >= 16)

        # Second runner calling /recover CANNOT interrupt this fresh active job (<360s old)!
        st_rec, rec_doc = _http_req(self.port, 'POST', '/api/moa-runner/recover', {}, self._hdr(self.runner_tok))
        self.assertEqual(st_rec, 200)
        self.assertEqual(rec_doc['recovered'], [])
        self.assertEqual(self.app.store.get_moa_job(job['id'])['status'], 'running')

        # Reject claim_token in URL query string (400) and conflicting header/body (403)
        st_qs, _ = _http_req(
            self.port, 'GET', f'/api/moa-runner/jobs/{job["id"]}?claim_token={lease}', None, self._hdr(self.runner_tok),
        )
        self.assertEqual(st_qs, 400)
        st_conf, _ = _http_req(
            self.port, 'POST', f'/api/moa-runner/jobs/{job["id"]}/update',
            {'stage': 'synthesizing', 'claim_token': 'wrong-body-tok'},
            self._hdr(self.runner_tok, {'X-Runner-Lease': lease}),
        )
        self.assertEqual(st_conf, 403)

        # Valid X-Runner-Lease header works cleanly for GET & POST
        st_get, _ = _http_req(
            self.port, 'GET', f'/api/moa-runner/jobs/{job["id"]}', None,
            self._hdr(self.runner_tok, {'X-Runner-Lease': lease}),
        )
        self.assertEqual(st_get, 200)

        # Revoke lease mid-execution (after executor starts) -> cancellation probe aborts worker cleanly
        # without writing history or sending a duplicate notification!
        runner_cli = moa_runner.MoaBackendClient(f'http://127.0.0.1:{self.port}', token=self.runner_tok)
        aborted_in_executor = []

        def _fake_executor(_job, *, check_cancelled, on_progress):
            # Admin revokes lease while worker is executing
            self.app.store.recover_stale_moa_jobs('admin forced reset')
            try:
                check_cancelled()
            except moa_runner.MoaLeaseRevokedError:
                aborted_in_executor.append(True)
                raise
            return {'final_reply': 'should never reach'}

        res = moa_runner.execute_moa_job(runner_cli, job, moa_executor=_fake_executor)
        self.assertEqual(res['status'], 'lease_revoked')
        self.assertEqual(aborted_in_executor, [True])
        # Job stays failed from admin recovery (no done overwrite, no extra history!)
        self.assertEqual(self.app.store.get_moa_job(job['id'])['status'], 'failed')

    def test_p1_12_crash_safe_deploy_coordinator_prepare_redeem_finalize(self):
        self.app.store.set_feature_dev_enabled(True)
        raw, _ = self.app.store.ingest('debug', 'feat-m1', '/feature add dark mode')
        fj, _ = self.app.store.create_feature_job(raw['id'], 'debug', 'add dark mode')

        # Runner claims & freezes proposal into awaiting_deploy
        st_c, cdoc = _http_req(self.port, 'POST', '/api/feature-runner/claim', {}, self._hdr(self.runner_tok))
        self.assertEqual(st_c, 200)
        lease = cdoc['job']['claim_token']
        self.assertNotIn('deploy_grant_id', cdoc['job'])

        head_sha = 'a' * 40
        st_u, _ = _http_req(
            self.port, 'POST', f'/api/feature-runner/jobs/{fj["id"]}/update',
            {
                'status': 'awaiting_deploy', 'stage': 'awaiting_deploy',
                'branch_name': 'feature/dark-mode', 'head_sha': head_sha,
                'pr_number': 42, 'pr_url': 'https://github.com/example/repo/pull/42',
                'summary': 'Dark mode', 'changed_files': ['web/app.css'], 'diff_stat': '1 file',
                'regression_summary': 'all passed',
            },
            self._hdr(self.runner_tok, {'X-Runner-Lease': lease}),
        )
        self.assertEqual(st_u, 200)

        # Owner approves deploy -> issues single-use deploy_grant_id
        st_dep, _ = _http_req(self.port, 'POST', f'/api/feature-jobs/{fj["id"]}/deploy', {}, self._hdr(self.admin_tok))
        self.assertEqual(st_dep, 200)

        # Runner claiming during deploy_queued receives only a read-only trigger signal (NEVER grant or claim_token)
        # and does NOT transition status out of deploy_queued!
        st_c2, cdoc2 = _http_req(self.port, 'POST', '/api/feature-runner/claim', {}, self._hdr(self.runner_tok))
        self.assertEqual(st_c2, 200)
        self.assertEqual(cdoc2['job']['action'], 'trigger_deploy')
        self.assertEqual(cdoc2['job']['status'], 'deploy_queued')
        self.assertNotIn('deploy_grant_id', cdoc2['job'])
        self.assertNotIn('claim_token', cdoc2['job'])
        self.assertEqual(self.app.store.get_feature_job(fj['id'])['status'], 'deploy_queued')

        # 1) Prepare-deploy (journaling) reads grant without consuming
        st_prep, prep = _http_req(
            self.port, 'POST', '/api/feature-coordinator/prepare-deploy',
            {'job_id': fj['id'], 'expected_pr': 42, 'expected_head_sha': head_sha},
            self._hdr(self.admin_tok),
        )
        self.assertEqual(st_prep, 200)
        gid = prep['job']['deploy_grant_id']
        self.assertTrue(gid.startswith('grant-'))

        # 2) Redeem with pending_grant_id transitions to deploying
        st_red, red = _http_req(
            self.port, 'POST', '/api/feature-coordinator/redeem-deploy',
            {'job_id': fj['id'], 'pending_grant_id': gid, 'expected_pr': 42, 'expected_head_sha': head_sha},
            self._hdr(self.admin_tok),
        )
        self.assertEqual(st_red, 200)
        self.assertEqual(red['job']['status'], 'deploying')

        # 3) Simulated crash right after redeem -> resume with resume_grant_id succeeds idempotently!
        st_res, res = _http_req(
            self.port, 'POST', '/api/feature-coordinator/redeem-deploy',
            {'job_id': fj['id'], 'resume_grant_id': gid, 'expected_pr': 42, 'expected_head_sha': head_sha},
            self._hdr(self.admin_tok),
        )
        self.assertEqual(st_res, 200)
        self.assertEqual(res['job']['deploy_grant_id'], gid)

        # Wrong SHA is rejected (403)
        st_bad, _ = _http_req(
            self.port, 'POST', '/api/feature-coordinator/redeem-deploy',
            {'job_id': fj['id'], 'resume_grant_id': gid, 'expected_head_sha': 'b' * 40},
            self._hdr(self.admin_tok),
        )
        self.assertEqual(st_bad, 403)

        # 4) Finalize-deploy is idempotent & produces exactly ONE terminal notification
        fin_payload = {
            'job_id': fj['id'], 'deploy_grant_id': gid, 'status': 'deployed',
            'merge_sha': 'c' * 40, 'deploy_result': 'ok',
        }
        st_f1, f1 = _http_req(self.port, 'POST', '/api/feature-coordinator/finalize-deploy', fin_payload, self._hdr(self.admin_tok))
        st_f2, f2 = _http_req(self.port, 'POST', '/api/feature-coordinator/finalize-deploy', fin_payload, self._hdr(self.admin_tok))
        self.assertEqual(st_f1, 200)
        self.assertEqual(st_f2, 200)
        self.assertEqual(f1['job']['status'], 'deployed')
        self.assertEqual(f2['job']['status'], 'deployed')
        with self.app.store.read_connection() as conn:
            cnt = conn.execute(
                "SELECT COUNT(*) FROM system_notifications WHERE dedupe_key=?", (f'deployed:{fj["id"]}:{gid}',)
            ).fetchone()[0]
        self.assertEqual(cnt, 1)

        # 5) Legacy grantless deploy_queued row is rejected at prepare/redeem
        raw2, _ = self.app.store.ingest('debug', 'feat-m2', '/feature legacy')
        fj2, _ = self.app.store.create_feature_job(raw2['id'], 'debug', 'legacy')
        self.app.store.db.execute(
            "UPDATE feature_jobs SET status='deploy_queued', pr_number=99, head_sha=? WHERE id=?",
            (head_sha, fj2['id']),
        )
        self.app.store.db.commit()
        st_leg, _ = _http_req(
            self.port, 'POST', '/api/feature-coordinator/prepare-deploy', {'job_id': fj2['id']}, self._hdr(self.admin_tok),
        )
        self.assertEqual(st_leg, 403)

    def test_diag_wrapper_and_feature_guard_hardening(self):
        # Strict arg parser rejects unknown flags, oversized values, and out-of-range minutes
        self.assertEqual(pa_diag_wrapper.parse_strict_args(['--since-minutes', '15', '--json']), {'since_minutes': 15, 'json': True})
        for bad in (['--since-minutes', '99'], ['--since-minutes', '0'], ['--exec', 'id'], ['--json', '--json']):
            with self.assertRaises(ValueError):
                pa_diag_wrapper.parse_strict_args(bad)
        # Feature guard protects security-critical files
        for protected in ('compose.yaml', 'ops/Caddyfile', 'ops/cloud_backup.py', 'ops/moa_runner.py', 'ops/pa_diag_wrapper.py'):
            ok, _ = feature_guard.is_path_allowed(protected)
            self.assertFalse(ok, f'{protected} must remain protected')


class TestIMAgnosticEncryptedBackup(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.state_dir = self.root / 'state'
        self.runtime_dir = self.state_dir / 'runtime'
        self.backup_dir = self.root / 'backups'
        self.meta_dir = self.root / 'meta'
        self.key_file = self.meta_dir / 'backup.key'
        cloud_backup.generate_key_file(self.key_file, forbidden_roots=(self.state_dir,))

    def tearDown(self):
        self.tmp.cleanup()

    def _init_app_with_blob(self, *, bind_telegram=True, bind_wechat=False):
        app = Application(self.runtime_dir, demo=True)
        app.ensure_runner_token()
        app.ensure_metrics_token()
        if bind_telegram:
            app.store.register_im_connector('telegram', platform='telegram', display_name='TG')
            app.store.bind_im_connector_sender('telegram', 'tg-owner-1')
        if bind_wechat:
            app.meta_set('wechat_sender', 'wx-owner-1')
        # Upload a real inbox file so runtime/inbox-files/<32hex>.bin + SHA-256 fingerprint exist!
        upload_res = app.im_gateway.upload_file({
            'connector_id': 'wechat' if bind_wechat else 'telegram',
            'request_id': 'doc-42',
            'file': {
                'name': 'plan.txt',
                'content_type': 'text/plain',
                'data_base64': base64.b64encode(b'OpenPersonalAgent backup test payload 12345').decode('ascii'),
            },
        })
        entry_id = upload_res['entry']['id']
        return app, entry_id

    def _write_wechat_state(self, wechat_dir: Path, *, owner_id='wx-owner-1', imported_entry_id=None, imported_req_id=None):
        wechat_dir.mkdir(parents=True, mode=0o700, exist_ok=True)
        inbox = {}
        if imported_entry_id and imported_req_id:
            inbox['rec-1'] = {
                'files': [{'status': 'imported', 'request_id': imported_req_id, 'entry': {'id': imported_entry_id}}],
            }
        state = {
            'version': 1,
            'account': {
                'bot_token': 'wx-bot-tok-12345',
                'bot_id': 'bot-1',
                'owner_id': owner_id,
                'baseurl': 'https://ilinkai.weixin.qq.com',
            },
            'cursor': 'cur-1',
            'inbox': inbox,
            'outbox': {},
            'contexts': {},
        }
        p = wechat_dir / 'state.json'
        p.write_text(json.dumps(state), encoding='utf-8')
        p.chmod(0o600)

    def test_telegram_only_backup_drill_custom_service_token_and_restore(self):
        app, entry_id = self._init_app_with_blob(bind_telegram=True, bind_wechat=False)
        app.add_memory({'text': 'I prefer morning reports.'})
        topic = app.store.add_watch_topic('example/releases')['topic']
        app.store.mute_watch_topic(topic['topic_key'], days=5)
        # Add valid custom operator-named service token + unrelated stray token (must NOT be archived!)
        custom_tok = self.runtime_dir / 'my-codex-prod.token'
        custom_tok.write_text('custom-service-secret-token-1234567890\n', encoding='utf-8')
        custom_tok.chmod(0o600)
        (self.runtime_dir / 'stray-unrelated.token').write_text('stray-token-should-not-be-captured-9999999\n', encoding='utf-8')
        (self.runtime_dir / 'codex-cloud.token').write_text('unused-service-token-for-a-removed-target\n')
        hcfg = {'targets': {'codex-local': {'origin': 'http://127.0.0.1:8781', 'token_file': 'my-codex-prod.token'}}}
        (self.runtime_dir / 'harnesses.json').write_text(json.dumps(hcfg), encoding='utf-8')
        (self.runtime_dir / 'harnesses.json').chmod(0o600)
        try:
            res = cloud_backup.run_backup(
                state_dir=self.state_dir,
                backup_dir=self.backup_dir,
                meta_dir=self.meta_dir,
                key_file=self.key_file,
                update_lock_path=None,
            )
            self.assertTrue(res['ok'])
            drill = res['drill']
            self.assertIs(drill['wechat_present'], False)
            self.assertEqual(drill['wechat_scope'], 'absent')
            self.assertEqual(drill['table_count'], 44)
            self.assertEqual(drill['mandatory_inbox_files'], 1)
            self.assertIn('runtime/my-codex-prod.token', drill['referenced_service_tokens'])
            self.assertIn('TELEGRAM_BOT_TOKEN', drill['env_secrets_to_reprovision'])

            # Restore exclusively into a new private dir and verify stray.token was excluded
            restored = self.root / 'restored-tg'
            ring = cloud_backup.load_key_ring(self.key_file)
            r_res = cloud_backup.restore_archive(
                Path(res['archive_path']), restored, ring, active_state_dir=self.state_dir,
            )
            self.assertTrue(r_res['ok'])
            self.assertTrue((restored / 'runtime/my-codex-prod.token').is_file())
            self.assertFalse((restored / 'runtime/stray-unrelated.token').exists())
            self.assertFalse((restored / 'runtime/codex-cloud.token').exists())
            self.assertFalse((restored / 'wechat').exists())
            with closing(Application(restored / 'runtime', demo=True)) as restored_app:
                self.assertIs(restored_app.health()['ok'], True)
                self.assertEqual(restored_app.store.schema_version, 4)
                self.assertEqual(restored_app.store.list_im_connectors(), app.store.list_im_connectors())
                self.assertEqual(restored_app.inbox.get(entry_id), app.inbox.get(entry_id))
                self.assertEqual(restored_app.store.list_memories(), app.store.list_memories())
                self.assertEqual([m['text'] for m in restored_app.store.list_memories()], ['I prefer morning reports.'])
                self.assertEqual(restored_app.store.get_watch_topic(topic['topic_key']),
                                 app.store.get_watch_topic(topic['topic_key']))
            # Restoring again to existing destination fails closed!
            with self.assertRaises(cloud_backup.BackupError):
                cloud_backup.restore_archive(Path(res['archive_path']), restored, ring, active_state_dir=self.state_dir)
        finally:
            app.close()

    def test_wechat_scope_reconciliation_missing_mount_and_receipt_mapping(self):
        app, entry_id = self._init_app_with_blob(bind_telegram=True, bind_wechat=True)
        try:
            # 1) DB has active WeChat binding, but wechat/ mount is missing -> FAILS CLOSED!
            with self.assertRaisesRegex(cloud_backup.BackupError, 'allow-remote-wechat'):
                cloud_backup.run_backup(
                    state_dir=self.state_dir, backup_dir=self.backup_dir, meta_dir=self.meta_dir,
                    key_file=self.key_file, update_lock_path=None,
                )

            # 2) Explicit --allow-remote-wechat succeeds with wechat_scope='remote_excluded'
            res_rem = cloud_backup.run_backup(
                state_dir=self.state_dir, backup_dir=self.backup_dir, meta_dir=self.meta_dir,
                key_file=self.key_file, allow_remote_wechat=True, update_lock_path=None,
            )
            self.assertIs(res_rem['drill']['wechat_present'], False)
            self.assertEqual(res_rem['drill']['wechat_scope'], 'remote_excluded')

            # 3) Orphan cache without state.json -> FAILS CLOSED!
            att_dir = self.state_dir / 'wechat' / 'attachments'
            att_dir.mkdir(parents=True, mode=0o700, exist_ok=True)
            (att_dir / ('a' * 64 + '.bin')).write_bytes(b'orphan')
            with self.assertRaisesRegex(cloud_backup.BackupError, '孤立缓存'):
                cloud_backup.run_backup(
                    state_dir=self.state_dir, backup_dir=self.backup_dir, meta_dir=self.meta_dir,
                    key_file=self.key_file, allow_remote_wechat=True, update_lock_path=None,
                )

            # 4) Full two-profile WeChat + IM backup verifies OPA's `im-wechat-<req_id>` receipt mapping!
            self._write_wechat_state(
                self.state_dir / 'wechat', owner_id='wx-owner-1',
                imported_entry_id=entry_id, imported_req_id='doc-42',
            )
            res_wx = cloud_backup.run_backup(
                state_dir=self.state_dir, backup_dir=self.backup_dir, meta_dir=self.meta_dir,
                key_file=self.key_file, update_lock_path=None,
            )
            self.assertIs(res_wx['drill']['wechat_present'], True)
            self.assertEqual(res_wx['drill']['wechat_scope'], 'included')
            self.assertEqual(res_wx['drill']['imported_receipts_verified'], 1)
        finally:
            app.close()

    def test_custom_wechat_connector_binding_and_receipt(self):
        app = Application(self.runtime_dir, demo=True)
        self.addCleanup(app.close)
        cid = 'wechat-work'
        app.store.register_im_connector(cid, platform='wechat', display_name='WeChat')
        app.store.bind_im_connector_sender(cid, 'wx-owner-1')
        options = dict(state_dir=self.state_dir, backup_dir=self.backup_dir, meta_dir=self.meta_dir,
                       key_file=self.key_file, update_lock_path=None)
        with self.assertRaisesRegex(cloud_backup.BackupError, 'allow-remote-wechat'):
            cloud_backup.run_backup(**options)

        rid = 'wechat-file-test'
        entry = app.im_gateway.upload_file({
            'connector_id': cid, 'request_id': rid,
            'file': {'name': 'test.txt', 'content_type': 'text/plain', 'data_base64': base64.b64encode(b'hello').decode()},
        })['entry']
        self._write_wechat_state(self.state_dir / 'wechat', imported_entry_id=entry['id'], imported_req_id=rid)
        drill = cloud_backup.run_backup(**options)['drill']
        self.assertEqual(drill['wechat_scope'], 'included')
        self.assertEqual(drill['imported_receipts_verified'], 1)

        app.store.register_im_connector('wechat-two', platform='wechat', display_name='WeChat 2')
        app.store.bind_im_connector_sender('wechat-two', 'wx-owner-2')
        with self.assertRaisesRegex(cloud_backup.BackupError, '多个'):
            cloud_backup.run_backup(**options)

    def test_wechat_state_appearing_during_capture_is_included_on_retry(self):
        app, _ = self._init_app_with_blob()
        self.addCleanup(app.close)

        def add_wechat(attempt):
            if attempt == 1:
                self._write_wechat_state(self.state_dir / 'wechat')

        result = cloud_backup.run_backup(
            state_dir=self.state_dir, backup_dir=self.backup_dir, meta_dir=self.meta_dir,
            key_file=self.key_file, update_lock_path=None, _on_after_pin_hook=add_wechat,
        )
        self.assertEqual(result['drill']['wechat_scope'], 'included')

    def test_model_url_drill_and_reserved_service_tokens(self):
        config = dict(model='test-model', api_key='example-test-key')
        cloud_backup._validate_model_json(dict(config, base_url='http://127.0.0.2:1234/v1'))
        for url in ('https://example.org:wrong/v1', 'https://example.org:90000/v1'):
            with self.subTest(url=url), self.assertRaises(cloud_backup.BackupError):
                cloud_backup._validate_model_json(dict(config, base_url=url))
        with self.assertRaises(cloud_backup.BackupError):
            cloud_backup._validate_service_token_ref('RUNNER.TOKEN')

    def test_service_token_cannot_capture_hard_link_to_external_key(self):
        app, _ = self._init_app_with_blob()
        self.addCleanup(app.close)
        os.link(self.key_file, self.runtime_dir / 'custom.token')
        (self.runtime_dir / 'harnesses.json').write_text(json.dumps({
            'targets': {'codex-local': {'origin': 'http://127.0.0.1:8781', 'token_file': 'custom.token'}},
        }))
        with self.assertRaisesRegex(cloud_backup.BackupError, '硬链接'):
            cloud_backup.run_backup(state_dir=self.state_dir, backup_dir=self.backup_dir, meta_dir=self.meta_dir,
                                    key_file=self.key_file, update_lock_path=None)
        (self.runtime_dir / 'custom.token').unlink()
        (self.runtime_dir / 'custom.token').write_text(app.admin_token)
        with self.assertRaisesRegex(cloud_backup.BackupError, '角色令牌冲突'):
            cloud_backup.run_backup(state_dir=self.state_dir, backup_dir=self.backup_dir, meta_dir=self.meta_dir,
                                    key_file=self.key_file, update_lock_path=None)
        self.assertFalse(list(self.backup_dir.glob('*.pabak')))

    def test_offline_drill_requires_schema_that_the_application_can_open(self):
        app, _ = self._init_app_with_blob()
        self.addCleanup(app.close)
        for ddl, missing in (
            ('ALTER TABLE memories RENAME COLUMN text TO lost', 'memories'),
            ('ALTER TABLE inbox_entries RENAME COLUMN extracted_text TO lost', 'inbox_entries'),
            ('ALTER TABLE im_connectors RENAME TO old; CREATE TABLE im_connectors AS SELECT * FROM old; DROP TABLE old',
             'im_connectors'),
            ("DROP INDEX system_notifications_queue; CREATE INDEX system_notifications_queue "
             "ON system_notifications(scheduled_for) WHERE status='queued' AND 0", 'system_notifications_queue'),
        ):
            with self.subTest(schema_change=ddl):
                stage, _, manifest, _ = cloud_backup.capture_hot_consistent_stage(
                    self.runtime_dir, None, self.meta_dir, update_lock_path=None)
                try:
                    with closing(sqlite3.connect(stage / cloud_backup.DB_RELPATH)) as db:
                        db.executescript(ddl)
                    manifest['files'][cloud_backup.DB_RELPATH], _ = cloud_backup.sha256_and_size(stage / cloud_backup.DB_RELPATH)
                    (stage / cloud_backup.MANIFEST_NAME).write_text(json.dumps(manifest))
                    with self.assertRaisesRegex(cloud_backup.BackupError, missing):
                        cloud_backup.verify_staged_state(stage)
                finally:
                    shutil.rmtree(stage)

    def test_tamper_prohibited_role_token_ref_same_length_blob_and_s3_verify_before_prune(self):
        app, _ = self._init_app_with_blob(bind_telegram=True, bind_wechat=False)
        try:
            # 1) Prohibited runner.token referenced in harnesses.json -> REJECTED!
            bad_hcfg = {'targets': {'codex-local': {'origin': 'http://127.0.0.1:8781', 'token_file': 'runner.token'}}}
            (self.runtime_dir / 'harnesses.json').write_text(json.dumps(bad_hcfg), encoding='utf-8')
            (self.runtime_dir / 'harnesses.json').chmod(0o600)
            with self.assertRaisesRegex(cloud_backup.BackupError, '禁止引用'):
                cloud_backup.run_backup(
                    state_dir=self.state_dir, backup_dir=self.backup_dir, meta_dir=self.meta_dir,
                    key_file=self.key_file, update_lock_path=None,
                )
            (self.runtime_dir / 'harnesses.json').unlink()

            # 2) Same-length inbox blob corruption -> REJECTED by application SHA-256 fingerprint!
            blob = next((self.runtime_dir / 'inbox-files').glob('*.bin'))
            orig_bytes = blob.read_bytes()
            corrupted = bytes([orig_bytes[0] ^ 0xFF]) + orig_bytes[1:]
            self.assertEqual(len(corrupted), len(orig_bytes))
            blob.write_bytes(corrupted)
            with self.assertRaisesRegex(cloud_backup.BackupError, '同长度损坏'):
                cloud_backup.run_backup(
                    state_dir=self.state_dir, backup_dir=self.backup_dir, meta_dir=self.meta_dir,
                    key_file=self.key_file, update_lock_path=None,
                )
            blob.write_bytes(orig_bytes)

            # 3) verify_staged_state rejects wechat_present=False when wechat/state.json is present
            stage, _, manifest, _ = cloud_backup.capture_hot_consistent_stage(
                self.runtime_dir, None, self.meta_dir, update_lock_path=None,
            )
            try:
                self._write_wechat_state(stage / 'wechat')
                wsha, _ = cloud_backup.sha256_and_size(stage / 'wechat/state.json')
                manifest['files']['wechat/state.json'] = wsha
                (stage / cloud_backup.MANIFEST_NAME).write_text(json.dumps(manifest), encoding='utf-8')
                with self.assertRaisesRegex(cloud_backup.BackupError, 'wechat_present=false'):
                    cloud_backup.verify_staged_state(stage)
            finally:
                shutil.rmtree(stage, ignore_errors=True)

            # 4) Loopback S3 SigV4 upload + full GET readback verification!
            objects = {}

            class _FakeS3(BaseHTTPRequestHandler):
                def log_message(self, *a):
                    pass

                def do_HEAD(self):
                    key = self.path.lstrip('/').split('?', 1)[0]
                    if key in objects:
                        self.send_response(200)
                        self.send_header('Content-Length', str(len(objects[key])))
                        self.end_headers()
                    else:
                        self.send_response(404)
                        self.end_headers()

                def do_PUT(self):
                    key = self.path.lstrip('/').split('?', 1)[0]
                    n = int(self.headers.get('Content-Length', '0'))
                    objects[key] = self.rfile.read(n)
                    self.send_response(200)
                    self.end_headers()

                def do_GET(self):
                    path, _, qs = self.path.partition('?')
                    if 'list-type=2' in qs:
                        items_xml = ''.join(
                            f'<Contents><Key>{k.split("/", 1)[1]}</Key><Size>{len(v)}</Size><LastModified>2026-04-20T00:00:00Z</LastModified></Contents>'
                            for k, v in objects.items()
                        )
                        xml = (
                            '<?xml version="1.0" encoding="UTF-8"?>'
                            '<ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">'
                            f'<IsTruncated>false</IsTruncated>{items_xml}</ListBucketResult>'
                        ).encode('utf-8')
                        self.send_response(200)
                        self.send_header('Content-Length', str(len(xml)))
                        self.end_headers()
                        self.wfile.write(xml)
                        return
                    key = path.lstrip('/')
                    if key in objects:
                        self.send_response(200)
                        self.send_header('Content-Length', str(len(objects[key])))
                        self.end_headers()
                        self.wfile.write(objects[key])
                    else:
                        self.send_response(404)
                        self.end_headers()

                def do_DELETE(self):
                    key = self.path.lstrip('/').split('?', 1)[0]
                    objects.pop(key, None)
                    self.send_response(204)
                    self.end_headers()

            s3_srv = HTTPServer(('127.0.0.1', 0), _FakeS3)
            s3_port = s3_srv.server_address[1]
            threading.Thread(target=s3_srv.serve_forever, daemon=True).start()
            try:
                s3_cfg_path = self.meta_dir / 's3_config.json'
                s3_cfg_path.write_text(json.dumps({
                    'endpoint': f'http://127.0.0.1:{s3_port}',
                    'region': 'us-east-1',
                    'bucket': 'opa-backups',
                    'prefix': 'prod/',
                    'access_key_id': 'AKIAEXAMPLE123456789',
                    'secret_access_key': 'secret-example-key-for-loopback-test',
                    'path_style': True,
                }), encoding='utf-8')
                s3_cfg_path.chmod(0o600)
                s3_res = cloud_backup.run_backup(
                    state_dir=self.state_dir, backup_dir=self.backup_dir, meta_dir=self.meta_dir,
                    key_file=self.key_file, s3_config_file=s3_cfg_path, require_s3=True,
                    allow_insecure_loopback_for_test=True, update_lock_path=None,
                )
                self.assertEqual(s3_res['s3']['status'], 'ok')
                self.assertEqual(len(objects), 1)
            finally:
                s3_srv.shutdown()
                s3_srv.server_close()
        finally:
            app.close()

    def test_tenant_backup_excludes_wechat_bind_artifacts_and_requires_reverify(self):
        from ops import tenants
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            troot = base / 'tenants-root'
            owner = base / 'owner'
            (owner / 'runtime').mkdir(parents=True)
            tenants.create_tenant(troot, 'alice', grants=['chat'], owner_state_dir=owner, offline_bootstrap=True)
            tdir = troot / 'tenants' / 'alice'
            rt = tdir / 'runtime'
            cfg = tdir / 'config'
            self.assertTrue(cfg.is_dir())
            (cfg / 'billing.key').write_text('pa-vk-' + 'x' * 40 + '\n', encoding='utf-8')
            os.chmod(cfg / 'billing.key', 0o600)
            wdir = tdir / 'wechat'
            wdir.mkdir(mode=0o700)
            (wdir / 'state.json').write_text('{"version":1,"account":{"bot_token":"secret-wx-tok"}}', encoding='utf-8')
            os.chmod(wdir / 'state.json', 0o600)
            stage = tdir / '.wechat-login-deadbeefdeadbeefdeadbeef'
            stage.mkdir(mode=0o700)
            (stage / 'state.json').write_text('{"version":1,"login":{"qrcode":"secret-qr-tok","pin":"654321"}}', encoding='utf-8')
            (tdir / '.wechat-commit-intent.json').write_text('{"version":1,"session_id":"wb' + '1' * 24 + '"}', encoding='utf-8')
            bdir = troot / 'billing'
            bdir.mkdir(mode=0o700)
            (bdir / 'billing.sqlite3').write_text('fake-billing-db', encoding='utf-8')
            (bdir / 'claim_seal.key').write_text('fake-seal-key', encoding='utf-8')
            bpriv = troot / 'billing-private'
            bpriv.mkdir(mode=0o700)
            (bpriv / 'upstream.json').write_text('{"api_key":"secret-upstream"}\n', encoding='utf-8')
            os.chmod(bpriv / 'upstream.json', 0o600)

            # Seed an unfinished download job in SQLite to verify quarantine on tenant restore.
            now_s = '2026-12-01T00:00:00+00:00'
            with sqlite3.connect(rt / 'state.sqlite3') as db:
                db.execute(
                    """INSERT INTO download_jobs(
                         id, seq, request_key, channel, url, url_hash, status, max_bytes,
                         deadline_at, next_retry_at, created_at, updated_at
                       ) VALUES ('dl-1', 1, 'rk-dl-1', 'wechat:owner', 'https://example.org/a.pdf', 'hash-a',
                                 'queued', 16777216, ?, ?, ?, ?)""",
                    (now_s, now_s, now_s, now_s),
                )
                db.commit()

            key = base / 'tenant-backup.key'
            cloud_backup.generate_key_file(key)
            # Billing-private directory MUST be rejected as backup destination!
            with self.assertRaises(cloud_backup.BackupError):
                cloud_backup.run_backup(
                    runtime_dir=rt, tenant_id='alice',
                    backup_dir=bpriv / 'archives', meta_dir=base / 'meta-priv',
                    key_file=key, update_lock_path=None,
                )
            bk = cloud_backup.run_backup(
                runtime_dir=rt, tenant_id='alice',
                backup_dir=base / 'archives', meta_dir=base / 'meta',
                key_file=key, update_lock_path=None,
            )
            ring = cloud_backup.load_key_ring(key)
            dest = base / 'restored'
            res = cloud_backup.restore_archive(
                Path(bk['archive_path']), dest, ring,
                active_state_dir=rt, expected_tenant_id='alice', revoked_token_hashes=[],
            )
            self.assertTrue(res['wechat_channel_disabled_until_reverified'])
            self.assertEqual(res['quarantined_deliveries'].get('download_jobs'), 1)
            # Restored tenant lands in split config/ + runtime/ layout with zero excluded secrets!
            self.assertTrue((dest / 'config' / 'admin.token').is_file())
            self.assertTrue((dest / 'config' / 'mcp.token').is_file())
            self.assertTrue((dest / 'config' / 'mcp_policy.json').is_file())
            self.assertFalse((dest / 'runtime' / 'mcp.token').exists())
            with sqlite3.connect(dest / 'runtime' / 'state.sqlite3') as rdb:
                self.assertEqual(rdb.execute("SELECT status FROM download_jobs WHERE id='dl-1'").fetchone()[0], 'cancelled')
            restored_files = [str(p.relative_to(dest)) for p in dest.rglob('*')]
            for forbidden in (
                'wechat', '.wechat-login', '.wechat-commit-intent', 'billing.sqlite3',
                'claim_seal.key', 'bridge.token', 'billing.key', 'wechat_bind.token', 'upstream.json',
            ):
                self.assertFalse(any(forbidden in f for f in restored_files), f'unexpected {forbidden} in {restored_files}')

            # Rotating mcp.token invalidates restoring the older archive with stale revoked token hash!
            tenants.rotate_tenant_mcp_token(troot, 'alice', owner_state_dir=owner, restart_if_running=False)
            revoked = list(tenants.load_registry(troot)['tenants']['alice'].get('revoked_token_hashes') or ())
            self.assertTrue(revoked)
            with self.assertRaises(cloud_backup.BackupError):
                cloud_backup.restore_archive(
                    Path(bk['archive_path']), base / 'restored-stale', ring,
                    active_state_dir=rt, expected_tenant_id='alice', revoked_token_hashes=revoked,
                )


if __name__ == '__main__':
    unittest.main()
