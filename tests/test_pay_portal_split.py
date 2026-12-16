"""Pay-portal split, config migration, CLI reuse, WeChat reconnect and rolling upgrades through PA-202."""
from __future__ import annotations

from contextlib import closing, nullcontext
import json
import os
from pathlib import Path
import shutil
import sqlite3
import stat
from subprocess import CompletedProcess, TimeoutExpired
import tempfile
import threading
import unittest
from unittest import mock

from ops import cloud_backup, feature_guard, https_setup, tenants
from tests.test_billing_gateway import _BillingApplyDocker
from tests.test_multi_tenant import _ApplyDocker, _configure_tenant_wechat_binding, _write_wechat_state_file
from server import alipay_client as alipay
from server import billing_gateway as bg
from server import payment_store as pstore_mod
from server.http_server import Application


def _write_private(path: Path, text: str, mode: int = 0o600) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding='utf-8')
    os.chmod(path, mode)
    return path


def _setup_owner(base: Path) -> tuple[Path, Path]:
    _, https_env = https_setup.configure('agent.example.org', base / 'owner')
    owner_dir = https_env.parent
    owner_rt = owner_dir / 'runtime'
    owner_rt.mkdir(parents=True, exist_ok=True)
    with closing(Application(owner_rt, demo=True)) as app:
        app.ensure_mcp_token()
    _write_private(
        owner_rt / 'model.json',
        json.dumps({'base_url': 'https://api.deepseek.com/v1', 'model': 'deepseek-chat', 'api_key': 'sk-owner-synth-123456'}) + '\n',
    )
    _write_wechat_state_file(
        owner_dir / 'wechat',
        owner_id='wx-owner-host', bot_id='bot-owner-host', bot_token='btok-owner-host',
    )
    return owner_dir, https_env


def _create_legacy_v1_friend(root: Path, owner_dir: Path) -> dict[str, str]:
    """Synthesize a pre-overhaul legacy v1 tenant (`friend`) with control files in runtime/ and billing/upstream.json."""
    created = tenants.create_tenant(
        root, 'friend', grants=['chat', 'memory:read'], image='personal-agent:old',
        owner_state_dir=owner_dir, offline_bootstrap=True,
    )
    tenants.billing_init(
        root, base_url='https://api.deepseek.com/v1', model='deepseek-flash',
        api_key='sk-billing-master-deepseek-flash-synth',
        currency='CNY', input_price=1.5, output_price=2.5,
        image='personal-agent:old', offline=True,
    )
    tenants.billing_enable(
        root, 'friend', amount=12.5, rpm=20, daily_tokens=300_000, days=30,
        owner_state_dir=owner_dir, offline=True,
    )
    tenants.pay_init(
        root, mode='manual_qr', public_domain='agent.example.org',
        manual_qr_payload='https://qr.alipay.com/fkx-legacy-friend', max_active_tenants=4, offline=True,
    )
    _configure_tenant_wechat_binding(
        root, 'friend', owner_id='wx-friend-legacy', bot_id='bot-friend-legacy', bot_token='btok-friend-legacy-1',
    )
    # Revert friend on disk + registry to genuine v1 layout (files in runtime/, no config/, upstream.json in billing/)
    rt = tenants.tenant_runtime_dir(root, 'friend')
    cfg = tenants.tenant_config_dir(root, 'friend')
    saved_tokens: dict[str, str] = {}
    for fname in ('admin.token', 'mcp.token', 'mcp_policy.json', 'billing.key', 'bridge.token'):
        src = cfg / fname
        if src.exists():
            saved_tokens[fname] = src.read_text(encoding='utf-8')
            _write_private(rt / fname, saved_tokens[fname], mode=0o600)
    shutil.rmtree(cfg)
    # Move upstream.json back to legacy billing/upstream.json
    bdir = tenants.billing_state_dir(root)
    bpdir = tenants.billing_private_dir(root)
    if (bpdir / 'upstream.json').is_file():
        shutil.copy2(bpdir / 'upstream.json', bdir / 'upstream.json')
        os.chmod(bdir / 'upstream.json', 0o600)
        shutil.rmtree(bpdir)
    reg = tenants.load_registry(root)
    reg['tenants']['friend']['config_layout_version'] = 1
    reg['tenants']['friend']['legacy_mcp_bind_allowed'] = True
    reg['tenants']['friend']['wechat_bind_token_revision'] = 0
    tenants.save_registry(root, reg)
    return saved_tokens


class TestFirewallAndConfigMigration(unittest.TestCase):
    """PA-158, PA-159, PA-160, PA-161: Unconditional firewall + IPv6 off, RO config migration, corruption & archive compat."""

    def test_pa158_unconditional_firewall_gate_and_ipv6_disabled_on_all_bridges(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            owner_dir, https_env = _setup_owner(base)
            root = base / 'tenants'
            tenants.create_tenant(
                root, 'alice', grants=['chat'], image='personal-agent:local',
                owner_state_dir=owner_dir, offline_bootstrap=True,
            )
            docker = _BillingApplyDocker(self, root, owner_dir)

            # 1) Non-Linux without --skip-firewall-check MUST fail closed even for BYOK (non-payment) tenant!
            with mock.patch.object(tenants.sys, 'platform', 'darwin'), \
                 mock.patch.object(tenants, '_run_cmd', side_effect=docker):
                with self.assertRaisesRegex(tenants.TenantError, '防火墙'):
                    tenants.apply_tenants(root, https_env_file=https_env, owner_state_dir=owner_dir, skip_admission_check=True)

            # 2) Linux with missing PA_TENANT_EGRESS fails closed for BYOK tenant AND zero-tenant pay mode!
            def broken_iptables(cmd, **kw):
                if Path(cmd[0]).name == 'iptables' and cmd[-1] == 'PA_TENANT_EGRESS':
                    return CompletedProcess(cmd, 1, '', 'No chain')
                return docker(cmd, **kw)

            with mock.patch.object(tenants.sys, 'platform', 'linux'), \
                 mock.patch.object(tenants, '_run_cmd', side_effect=broken_iptables):
                with self.assertRaisesRegex(tenants.TenantError, '防火墙'):
                    tenants.apply_tenants(root, https_env_file=https_env, owner_state_dir=owner_dir, skip_admission_check=True)

            # 3) Valid Linux firewall passes and ALL rendered networks explicitly set enable_ipv6: False!
            tenants.billing_init(root, from_owner_model=True, owner_state_dir=owner_dir, offline=True)
            tenants.billing_enable(root, 'alice', amount=5.0, owner_state_dir=owner_dir, offline=True)
            tenants.pay_init(
                root, mode='manual_qr', public_domain='agent.example.org',
                manual_qr_payload='https://qr.alipay.com/fkx-pa158', max_active_tenants=4, offline=True,
            )
            with mock.patch.object(tenants.sys, 'platform', 'linux'), \
                 mock.patch.object(tenants, '_run_cmd', side_effect=docker):
                tenants.apply_tenants(root, https_env_file=https_env, owner_state_dir=owner_dir, skip_admission_check=True)
            comp = json.loads((root / 'generated' / 'compose.tenants.yaml').read_text(encoding='utf-8'))
            self.assertTrue(comp['networks'])
            for nkey, nspec in comp['networks'].items():
                self.assertIs(nspec.get('enable_ipv6'), False, f'network {nkey} must disable IPv6')
            # Tenant container mounts config/ :ro at /run/personal-agent!
            t_mounts = docker.containers['pa-tenant-alice']['Mounts']
            cfg_mounts = [m for m in t_mounts if m['Destination'] == '/run/personal-agent']
            self.assertEqual(len(cfg_mounts), 1)
            self.assertFalse(cfg_mounts[0]['RW'])

    def test_pa159_pa160_pa161_legacy_ro_migration_idempotency_contamination_and_archive_compat(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            owner_dir, _ = _setup_owner(base)
            root = base / 'tenants'
            orig_tokens = _create_legacy_v1_friend(root, owner_dir)
            rt = tenants.tenant_runtime_dir(root, 'friend')
            cfg = tenants.tenant_config_dir(root, 'friend')

            # 1) Create a legacy v1 tenant backup BEFORE migration (archive whitelist remains strictly runtime/*!)
            key = base / 'bk.key'
            cloud_backup.generate_key_file(key)
            bk_v1 = cloud_backup.run_backup(
                runtime_dir=rt, tenant_id='friend', backup_dir=base / 'arch-v1',
                meta_dir=base / 'meta-v1', key_file=key, update_lock_path=None,
            )
            self.assertTrue(Path(bk_v1['archive_path']).is_file())

            # 2) Run migrate_tenant_config -> moves control files to RO config/ preserving exact original credentials & legacy_mcp_bind_allowed=True!
            res1 = tenants.migrate_tenant_config(root, 'friend', owner_state_dir=owner_dir)
            self.assertTrue(res1['migrated'])
            self.assertEqual(res1['config_layout_version'], 2)
            self.assertTrue(res1['legacy_mcp_bind_allowed'])
            for fname, orig_val in orig_tokens.items():
                self.assertEqual((cfg / fname).read_text(encoding='utf-8'), orig_val)
                self.assertFalse((rt / fname).exists(), f'legacy {fname} must be removed from RW runtime/')
            self.assertTrue((cfg / 'wechat_bind.token').is_file())

            # Re-running migration is strictly idempotent (ZERO credential churn)!
            wb_before = (cfg / 'wechat_bind.token').read_text(encoding='utf-8')
            res2 = tenants.migrate_tenant_config(root, 'friend', owner_state_dir=owner_dir)
            self.assertFalse(res2['migrated'])
            self.assertEqual((cfg / 'wechat_bind.token').read_text(encoding='utf-8'), wb_before)

            # 3) Contamination checks: shadow file in RW runtime/ fails BOTH Application startup AND backup!
            _write_private(rt / 'mcp.token', 'shadow-forged-token-' + 'x' * 32 + '\n')
            with self.assertRaisesRegex(ValueError, '控制面'):
                Application(rt, config_dir=cfg, demo=True, tenant_id='friend', tenant_mode=True)
            with self.assertRaisesRegex(cloud_backup.BackupError, '不一致|控制面'):
                cloud_backup.run_backup(
                    runtime_dir=rt, tenant_id='friend', backup_dir=base / 'arch-bad',
                    meta_dir=base / 'meta-bad', key_file=key, update_lock_path=None,
                )
            (rt / 'mcp.token').unlink()

            # Symlink inside config/ fails closed!
            (cfg / 'admin.token').unlink()
            (cfg / 'admin.token').symlink_to(rt / 'state.sqlite3')
            with self.assertRaises(ValueError):
                Application(rt, config_dir=cfg, demo=True, tenant_id='friend', tenant_mode=True)
            (cfg / 'admin.token').unlink()
            _write_private(cfg / 'admin.token', orig_tokens['admin.token'])

            # 4) V2 tenant backup succeeds cleanly, EXCLUDES wechat_bind.token/bridge.token/billing.key, AND restores v1 & v2 archives!
            bk_v2 = cloud_backup.run_backup(
                runtime_dir=rt, tenant_id='friend', backup_dir=base / 'arch-v2',
                meta_dir=base / 'meta-v2', key_file=key, update_lock_path=None,
            )
            ring = cloud_backup.load_key_ring(key)
            for label, arch_path in (('v1', Path(bk_v1['archive_path'])), ('v2', Path(bk_v2['archive_path']))):
                dest = base / f'restored-{label}'
                rest = cloud_backup.restore_archive(
                    arch_path, dest, ring, active_state_dir=rt,
                    expected_tenant_id='friend', revoked_token_hashes=[],
                )
                self.assertEqual(rest['tenant_id'], 'friend')
                self.assertFalse((dest / 'runtime' / 'wechat_bind.token').exists())
                self.assertFalse((dest / 'runtime' / 'billing.key').exists())
                self.assertFalse((dest / 'runtime' / 'bridge.token').exists())

            # 5) Rollback layout reconstructs v1 runtime/ preserving current post-migration credentials!
            rb = tenants.rollback_tenant_config_layout(root, 'friend')
            self.assertEqual(rb['config_layout_version'], 1)
            self.assertEqual((rt / 'admin.token').read_text(encoding='utf-8'), orig_tokens['admin.token'])
            self.assertEqual((rt / 'mcp.token').read_text(encoding='utf-8'), orig_tokens['mcp.token'])


    def test_pa190_preflight_failure_preserves_live_legacy_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            owner, env = _setup_owner(base)
            root = base / 'tenants'
            controls = _create_legacy_v1_friend(root, owner)
            rt = tenants.tenant_runtime_dir(root, 'friend')
            up = tenants.billing_state_dir(root) / 'upstream.json'
            paths = [up, *(rt / name for name in controls)]
            self.assertEqual(len(paths), 6)
            before = {p: (p.read_bytes(), p.stat().st_ino, p.stat().st_mode) for p in paths}
            docker = _BillingApplyDocker(self, root, owner)
            with mock.patch.object(tenants.sys, 'platform', 'linux'), \
                 mock.patch.object(tenants, '_run_cmd', side_effect=docker):
                for stage in ('check_admission_headroom', 'probe', '_validate_caddyfile_in_docker',
                              '_validate_tenants_compose_model', 'save_applied'):
                    docker.fail_billing_image_probe = stage == 'probe'
                    fault = nullcontext() if stage == 'probe' else mock.patch.object(
                        tenants, stage, side_effect=tenants.TenantError(stage),
                    )
                    with self.subTest(stage=stage), fault:
                        with self.assertRaisesRegex(tenants.TenantError, '分角色模式' if stage == 'probe' else stage):
                            tenants.apply_tenants(root, https_env_file=env, owner_state_dir=owner,
                                                  skip_admission_check=stage != 'check_admission_headroom')
                        self.assertTrue(all(p.is_file() for p in paths))
                        self.assertEqual(before, {p: (p.read_bytes(), p.stat().st_ino, p.stat().st_mode) for p in paths})
                        self.assertEqual(tenants.load_registry(root)['tenants']['friend']['config_layout_version'], 1)
                        self.assertFalse(tenants.tenant_config_dir(root, 'friend').exists())
                        self.assertFalse(any(e.startswith('up ') for e in docker.events))
            self.assertEqual((tenants.billing_private_dir(root) / 'upstream.json').read_bytes(), before[up][0])

    def test_pa197_migration_preserves_explicit_mcp_opt_out_and_rejects_collision(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            root = base / 'tenants'
            owner, _ = _setup_owner(base)
            tenants.create_tenant(root, 'alice', grants=['chat'], owner_state_dir=owner, offline_bootstrap=True)
            tenants.rollback_tenant_config_layout(root, 'alice')
            self.assertFalse(tenants.migrate_tenant_config(root, 'alice', owner_state_dir=owner)['legacy_mcp_bind_allowed'])
            tenants.rollback_tenant_config_layout(root, 'alice')
            rt = tenants.tenant_runtime_dir(root, 'alice')
            cfg = tenants.tenant_config_dir(root, 'alice')
            # Both copies match one another but collide with a host credential.
            for directory in (rt, cfg):
                _write_private(directory / 'mcp.token', (owner / 'runtime/mcp.token').read_text())
            with self.assertRaisesRegex(tenants.TenantError, '冲突'):
                tenants.migrate_tenant_config(root, 'alice', owner_state_dir=owner)
            self.assertTrue((rt / 'admin.token').is_file())

    def test_rollback_preserves_reconnect_and_v1_rotations_through_backup_and_migration(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            root = base / 'tenants'
            owner, _ = _setup_owner(base)
            created = tenants.create_tenant(root, 'alice', grants=['chat'], owner_state_dir=owner, offline_bootstrap=True)
            rt, cfg = Path(created['runtime_dir']), Path(created['config_dir'])
            bind = (cfg / 'wechat_bind.token').read_bytes()
            (cfg / 'wechat_bind.token').chmod(0o644)
            with self.assertRaises(tenants.TenantError):
                tenants.rollback_tenant_config_layout(root, 'alice')
            self.assertFalse((rt / 'admin.token').exists())
            (cfg / 'wechat_bind.token').chmod(0o600)
            unlink = Path.unlink

            def interrupt(path, *args, **kwargs):
                if path == cfg / 'mcp.token':
                    raise OSError('interrupted rollback cleanup')
                return unlink(path, *args, **kwargs)

            with mock.patch.object(Path, 'unlink', interrupt), self.assertRaisesRegex(OSError, 'interrupted rollback'):
                tenants.rollback_tenant_config_layout(root, 'alice')
            self.assertTrue((cfg / 'mcp.token').exists())
            self.assertFalse((cfg / 'admin.token').exists())
            (rt / 'wechat_bind.token').unlink()
            with self.assertRaises(tenants.TenantError):
                tenants.rollback_tenant_config_layout(root, 'alice')
            self.assertEqual((cfg / 'wechat_bind.token').read_bytes(), bind)
            tenants.atomic_write_private(rt / 'wechat_bind.token', bind, mode=0o600)
            self.assertFalse(tenants.rollback_tenant_config_layout(root, 'alice')['rolled_back'])
            self.assertFalse(cfg.exists())
            self.assertEqual((rt / 'wechat_bind.token').read_bytes(), bind)
            tenants.set_tenant_policy(root, 'alice', max_concurrency=8, restart_if_running=False)
            tenants.rotate_tenant_mcp_token(root, 'alice', owner_state_dir=owner, offline=True, restart_if_running=False)
            rotated = (rt / 'mcp.token').read_bytes()
            self.assertFalse(tenants.rollback_tenant_config_layout(root, 'alice')['rolled_back'])
            key = base / 'backup.key'
            cloud_backup.generate_key_file(key)
            cloud_backup.run_backup(runtime_dir=rt, tenant_id='alice', backup_dir=base / 'backup',
                                    meta_dir=base / 'meta', key_file=key, update_lock_path=None)
            tenants.migrate_tenant_config(root, 'alice', owner_state_dir=owner)
            self.assertEqual((cfg / 'wechat_bind.token').read_bytes(), bind)
            self.assertEqual((cfg / 'mcp.token').read_bytes(), rotated)
            self.assertEqual(json.loads((cfg / 'mcp_policy.json').read_text())['max_concurrency'], 8)

    def test_pa199_apply_recovers_after_partial_legacy_unlink(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            root = base / 'operator $tenant'
            owner, env = _setup_owner(base)
            controls = _create_legacy_v1_friend(root, owner)
            rt = tenants.tenant_runtime_dir(root, 'friend')
            cfg = tenants.tenant_config_dir(root, 'friend')
            docker = _ApplyDocker(self, root, owner)
            real_unlink = Path.unlink

            def interrupt(path, *args, **kwargs):
                if path == rt.resolve() / 'billing.key':
                    raise OSError('simulated interruption')
                return real_unlink(path, *args, **kwargs)

            opts = dict(https_env_file=env, owner_state_dir=owner, skip_admission_check=True)
            with mock.patch.object(tenants.sys, 'platform', 'linux'), \
                 mock.patch.object(tenants, '_run_cmd', side_effect=docker):
                with mock.patch.object(Path, 'unlink', interrupt), self.assertRaisesRegex(OSError, 'interruption'):
                    tenants.apply_tenants(root, **opts)
                self.assertTrue((tenants.billing_state_dir(root) / 'upstream.json').is_file())
                self.assertIsNotNone(tenants.load_applied(root)['in_progress_generation'])
                self.assertFalse((rt / 'admin.token').exists())
                self.assertTrue(tenants.apply_tenants(root, **opts)['ok'])
            self.assertIsNone(tenants.load_applied(root)['in_progress_generation'])
            self.assertEqual(tenants.load_registry(root)['tenants']['friend']['wechat_bind_token_revision'], 1)
            for name, original in controls.items():
                self.assertEqual((cfg / name).read_text(), original)
                self.assertFalse((rt / name).exists())
            with closing(sqlite3.connect(rt / 'state.sqlite3')) as conn:
                self.assertEqual(conn.execute('PRAGMA user_version').fetchone()[0], 4)

    def test_pa196_backup_retries_on_control_rotation_across_wal_pin(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            root = base / 'tenants'
            owner, _ = _setup_owner(base)
            tenants.create_tenant(root, 'alice', grants=['chat'], owner_state_dir=owner, offline_bootstrap=True)
            cfg = tenants.tenant_config_dir(root, 'alice')
            attempts = []

            def rotate(attempt):
                attempts.append(attempt)
                if attempt == 1:
                    tenants.atomic_write_private(cfg / 'mcp.token', 'synthetic-' + 'q' * 40 + '\n', mode=0o600)

            key = base / 'bk.key'
            cloud_backup.generate_key_file(key)
            cloud_backup.run_backup(
                runtime_dir=tenants.tenant_runtime_dir(root, 'alice'), tenant_id='alice',
                backup_dir=base / 'archive', meta_dir=base / 'meta', key_file=key,
                update_lock_path=None, _on_after_pin_hook=rotate,
            )
            self.assertEqual(attempts, [1, 2])


class TestPortalSplitCliReuseAndRollingUpgrade(unittest.TestCase):
    """PA-178..PA-185, PA-188..PA-189: CLI exec reuse, fast/slow loop, portal split, .10->.11 cutover, WeChat token, rolling upgrade."""

    def test_pa178_pa179_billing_cli_exec_reuse_fallback_and_fast_slow_loop(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            owner_dir, https_env = _setup_owner(base)
            root = base / 'tenants'
            tenants.billing_init(root, from_owner_model=True, owner_state_dir=owner_dir, offline=True)
            tenants.pay_init(
                root, mode='manual_qr', public_domain='agent.example.org',
                manual_qr_payload='https://qr.alipay.com/fkx-pa178', max_active_tenants=4, offline=True,
            )
            docker = _BillingApplyDocker(self, root, owner_dir)
            with mock.patch.object(tenants.sys, 'platform', 'linux'), \
                 mock.patch.object(tenants, '_run_cmd', side_effect=docker):
                tenants.apply_tenants(root, https_env_file=https_env, owner_state_dir=owner_dir, skip_admission_check=True)

            gw_cid = docker.containers[tenants.BILLING_CONTAINER_NAME]['Id']
            bdir = tenants.billing_state_dir(root)
            calls: list[list[str]] = []

            def exec_fake(cmd, **kw):
                calls.append(list(cmd))
                if cmd[1:3] == ['container', 'inspect']:
                    return docker(cmd, **kw)
                if cmd[1] == 'exec':
                    # Verify it executes inside the EXACT verified CID (NOT container name, NOT docker run!)
                    self.assertIn(gw_cid, cmd)
                    return CompletedProcess(cmd, 0, '{"ok": true, "via": "exec"}\n', '')
                if cmd[1] == 'run':
                    return CompletedProcess(cmd, 0, '{"ok": true, "via": "run"}\n', '')
                return docker(cmd, **kw)

            # 1) When verified pa-billing-gateway is running with matching pinned image, _run_billing_cli reuses `docker exec -i <CID>` (ZERO docker run!)
            gw_img = docker.containers[tenants.BILLING_CONTAINER_NAME]['Config']['Image']
            with mock.patch.object(tenants, '_run_cmd', side_effect=exec_fake):
                out = tenants._run_billing_cli(
                    bdir, ['usage'], uid=os.geteuid(), gid=os.getegid(), image=gw_img,
                )
            self.assertEqual(out['via'], 'exec')
            self.assertTrue(any(c[1] == 'exec' for c in calls))
            self.assertFalse(any(c[1] == 'run' for c in calls))

            # 1b) Mismatched image refuses exec and safely falls back to ephemeral docker run!
            calls.clear()
            with mock.patch.object(tenants, '_run_cmd', side_effect=exec_fake):
                out_mm = tenants._run_billing_cli(
                    bdir, ['usage'], uid=os.geteuid(), gid=os.getegid(), image='sha256:' + 'f' * 64,
                )
            self.assertEqual(out_mm['via'], 'run')
            self.assertFalse(any(c[1] == 'exec' for c in calls))

            # 2) Uncertain exec failure (e.g., timeout) NEVER blindly replays a write command via `docker run`!
            calls.clear()
            def exec_timeout(cmd, **kw):
                calls.append(list(cmd))
                if cmd[1:3] == ['container', 'inspect']:
                    return docker(cmd, **kw)
                if cmd[1] == 'exec':
                    raise tenants.subprocess.TimeoutExpired(cmd, 15)
                raise AssertionError(f'must not replay via {cmd}')

            with mock.patch.object(tenants, '_run_cmd', side_effect=exec_timeout):
                with self.assertRaises(tenants.TenantError):
                    tenants._run_billing_cli(
                        bdir, ['pay-claim-provision', '--worker-id', 'w1'],
                        uid=os.geteuid(), gid=os.getegid(), image=gw_img,
                    )
            self.assertFalse(any(c[1] == 'run' for c in calls))

            # 3) Fallback to `docker run` ONLY when container is NOT running (or wrong labels)!
            docker.containers.pop(tenants.BILLING_CONTAINER_NAME)
            calls.clear()
            with mock.patch.object(tenants, '_run_cmd', side_effect=exec_fake):
                out_fb = tenants._run_billing_cli(
                    bdir, ['usage'], uid=os.geteuid(), gid=os.getegid(), image=gw_img,
                )
            self.assertEqual(out_fb['via'], 'run')
            self.assertTrue(any(c[1] == 'run' for c in calls))

            # 4) Fast/slow loop separation: fast ticks run every 1-2s while slow capacity/auth sync runs on slow cadence!
            sync_auth_flags: list[bool] = []
            orig_sync = tenants.pay_sync_capacity
            def count_sync(*a, **kw):
                sync_auth_flags.append(bool(kw.get('sync_auth', True)))
                return orig_sync(*a, **kw)
            stop_ev = threading.Event()
            with mock.patch.object(tenants, 'pay_sync_capacity', side_effect=count_sync), \
                 mock.patch.object(tenants, '_available_host_ram_mib', return_value=2048), \
                 mock.patch.object(stop_ev, 'wait', return_value=False):
                lres = tenants.provision_loop(
                    root, interval_seconds=1.0, capacity_sync_interval=60.0, auth_sync_interval=60.0,
                    max_iterations=4, stop_event=stop_ev, https_env_file=https_env, owner_state_dir=owner_dir,
                    skip_admission_check=True, skip_firewall_check=True, offline=True,
                )
            self.assertEqual(lres['iterations'], 4)
            # Slow cadence ran only ONCE (with sync_auth=True) across 4 fast ticks!
            self.assertEqual(sync_auth_flags, [True])

    def test_pa198_billing_exec_rejects_unexpected_mount_network_command_or_port(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            owner, env = _setup_owner(base)
            root = base / 'tenants'
            tenants.billing_init(root, from_owner_model=True, owner_state_dir=owner, offline=True)
            tenants.pay_init(root, mode='manual_qr', public_domain='agent.example.org',
                             manual_qr_payload='https://qr.alipay.com/fkx-pa198', offline=True)
            docker = _BillingApplyDocker(self, root, owner)
            with mock.patch.object(tenants.sys, 'platform', 'linux'), \
                 mock.patch.object(tenants, '_run_cmd', side_effect=docker):
                tenants.apply_tenants(root, https_env_file=env, owner_state_dir=owner, skip_admission_check=True)
                info = docker.containers[tenants.BILLING_CONTAINER_NAME]
                def verified():
                    return tenants._find_verified_billing_gateway_cid(
                        tenants.billing_state_dir(root), upstream_dir=tenants.billing_private_dir(root),
                        uid=os.geteuid(), gid=os.getegid(), image=docker.image_id,
                    )
                self.assertEqual(verified(), info['Id'])
                for record, change in (
                    (info, {'Mounts': info['Mounts'] + [{'Type': 'bind', 'Destination': '/extra'}]}),
                    (info['NetworkSettings']['Networks'], {'unrelated': {}}),
                    (info['Config'], {'Cmd': ['unrelated']}),
                    (info['HostConfig'], {'PublishAllPorts': True}),
                ):
                    with self.subTest(change=next(iter(change))), mock.patch.dict(record, change):
                        self.assertIsNone(verified())

    def test_pa180_pa181_pa182_portal_split_zero_downtime_cutover_and_stable_portal_cid(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            owner_dir, https_env = _setup_owner(base)
            root = base / 'tenants'
            tenants.billing_init(root, from_owner_model=True, owner_state_dir=owner_dir, offline=True)
            tenants.pay_init(
                root, mode='manual_qr', public_domain='agent.example.org',
                manual_qr_payload='https://qr.alipay.com/fkx-pa180', max_active_tenants=4, offline=True,
            )
            docker = _BillingApplyDocker(self, root, owner_dir)

            # Simulate LEGACY single-container pa-billing-gateway already holding static .10 on pa-billing-ingress!
            docker.networks[tenants.BILLING_INGRESS_NETWORK_NAME] = {
                'Name': tenants.BILLING_INGRESS_NETWORK_NAME,
                'Id': 'c' * 64,
                'Labels': {
                    'pa.managed_by': 'pa-tenants',
                    'pa.tenant_role': 'billing-ingress',
                    'pa.tenant_network': 'true',
                    'com.docker.compose.project': tenants.DEFAULT_TENANTS_PROJECT,
                    'com.docker.compose.network': 'billing_ingress',
                    'com.docker.compose.config-hash': 'legacy-pre-ipv6-hash-ingress',
                },
                'IPAM': {'Config': [{'Subnet': tenants.DEFAULT_BILLING_INGRESS_SUBNET}]},
                'Driver': 'bridge', 'EnableIPv4': True, 'EnableIPv6': False, 'Internal': False,
                'Containers': {tenants.BILLING_CONTAINER_NAME: {'Name': tenants.BILLING_CONTAINER_NAME}},
            }
            docker.containers[tenants.BILLING_CONTAINER_NAME] = {
                'Id': '1' * 64,
                'Config': {
                    'Labels': {'pa.managed_by': 'pa-tenants', 'pa.tenant_role': 'billing', 'com.docker.compose.project': tenants.DEFAULT_TENANTS_PROJECT},
                    'User': f'{os.geteuid()}:{os.getegid()}',
                    'Image': 'sha256:' + 'a' * 64,
                    'Cmd': ['python', '-m', 'server.billing_gateway', '--pay-port', '8791'],
                },
                'State': {'Running': True},
                'HostConfig': {'ReadonlyRootfs': True, 'Privileged': False, 'CapDrop': ['ALL'], 'SecurityOpt': ['no-new-privileges:true']},
                'NetworkSettings': {'Networks': {
                    tenants.BILLING_INGRESS_NETWORK_NAME: {'Aliases': ['pa-billing-pay'], 'IPAddress': '172.29.250.10'},
                }},
                'Mounts': [{'Type': 'bind', 'RW': True, 'Destination': '/billing', 'Source': str(tenants.billing_state_dir(root))}],
            }

            # Apply executes zero-downtime .10 -> .11 cutover: starts pa-pay-portal on .11 -> switches Caddy -> upgrades billing-gateway!
            with mock.patch.object(tenants.sys, 'platform', 'linux'), \
                 mock.patch.object(tenants, '_run_cmd', side_effect=docker):
                tenants.apply_tenants(root, https_env_file=https_env, owner_state_dir=owner_dir, skip_admission_check=True)

            # Verify strict isolation between pa-pay-portal and pa-billing-gateway!
            portal_rec = docker.containers[tenants.PAY_PORTAL_CONTAINER_NAME]
            gw_rec = docker.containers[tenants.BILLING_CONTAINER_NAME]
            portal_cid_0 = portal_rec['Id']

            # Portal has ZERO upstream mount & ZERO tenant networks, sits on .11!
            portal_mount_dsts = {m['Destination'] for m in portal_rec['Mounts']}
            self.assertNotIn('/run/billing-upstream', portal_mount_dsts)
            self.assertEqual(portal_rec['NetworkSettings']['Networks'][tenants.BILLING_INGRESS_NETWORK_NAME]['IPAddress'], '172.29.250.11')
            # Billing gateway has /run/billing-upstream:ro and is NOT on pa-billing-ingress!
            gw_up = [m for m in gw_rec['Mounts'] if m['Destination'] == '/run/billing-upstream']
            self.assertEqual(len(gw_up), 1)
            self.assertFalse(gw_up[0]['RW'])
            self.assertNotIn(tenants.BILLING_INGRESS_NETWORK_NAME, gw_rec['NetworkSettings']['Networks'])

            # Adding, suspending, and deleting tenants MUST NEVER recreate pa-pay-portal (portal CID stays identical)!
            for tid in ('alice', 'bob'):
                tenants.create_tenant(root, tid, grants=['chat'], owner_state_dir=owner_dir, offline_bootstrap=True)
                tenants.billing_enable(root, tid, amount=5.0, owner_state_dir=owner_dir, offline=True)
                with mock.patch.object(tenants.sys, 'platform', 'linux'), \
                     mock.patch.object(tenants, '_run_cmd', side_effect=docker):
                    tenants.apply_tenants(root, https_env_file=https_env, owner_state_dir=owner_dir, skip_admission_check=True)
                self.assertEqual(docker.containers[tenants.PAY_PORTAL_CONTAINER_NAME]['Id'], portal_cid_0)
                self.assertNotIn(tenants.tenant_network_name(tid), docker.containers[tenants.PAY_PORTAL_CONTAINER_NAME]['NetworkSettings']['Networks'])

            orig_bcli = tenants._run_billing_cli
            with mock.patch.object(tenants, '_run_billing_cli', side_effect=lambda *a, **kw: orig_bcli(*a, **{**kw, 'offline': True})):
                tenants.set_tenant_status(root, 'bob', 'suspended')
            with mock.patch.object(tenants.sys, 'platform', 'linux'), \
                 mock.patch.object(tenants, '_run_cmd', side_effect=docker):
                tenants.apply_tenants(root, https_env_file=https_env, owner_state_dir=owner_dir, skip_admission_check=True)
            self.assertEqual(docker.containers[tenants.PAY_PORTAL_CONTAINER_NAME]['Id'], portal_cid_0)

            tenants.delete_tenant(root, 'alice', offline=True)
            with mock.patch.object(tenants.sys, 'platform', 'linux'), \
                 mock.patch.object(tenants, '_run_cmd', side_effect=docker):
                tenants.apply_tenants(root, https_env_file=https_env, owner_state_dir=owner_dir, skip_admission_check=True)
            self.assertEqual(docker.containers[tenants.PAY_PORTAL_CONTAINER_NAME]['Id'], portal_cid_0)
            self.assertEqual(docker.events.count('up pay-portal'), 1)

    def test_pa191_targeted_sidecar_ownership_before_start_and_cleanup(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            owner, env = _setup_owner(base)
            root = base / 'operator $tenant'
            tenants.create_tenant(root, 'alice', grants=['chat'], owner_state_dir=owner, offline_bootstrap=True)
            docker = _ApplyDocker(self, root, owner)
            opts = dict(https_env_file=env, owner_state_dir=owner, skip_admission_check=True)
            wname = tenants.tenant_wechat_container_name('alice')
            snapshots = []
            fail_cleanup = False

            def observe(cmd, **kw):
                if cmd[1:3] == ['rm', '-f'] and fail_cleanup:
                    raise tenants.TenantError('cleanup unavailable')
                if 'up' in cmd and tenants.tenant_wechat_service_name('alice') in cmd:
                    snapshots.append(tenants.load_applied(root))
                    if len(snapshots) == 1:
                        docker(cmd, **kw)
                        raise tenants.TenantError('lost compose reply')
                return docker(cmd, **kw)

            with mock.patch.object(tenants.sys, 'platform', 'linux'), \
                 mock.patch.object(tenants, '_run_cmd', side_effect=observe):
                tenants.apply_tenants(root, **opts)
                _configure_tenant_wechat_binding(root, 'alice', owner_id='wx-1', bot_id='bot-1', bot_token='btok-1')
                before = tenants.load_applied(root)
                bridge = tenants.tenant_config_dir(root, 'alice') / 'bridge.token'
                original = bridge.read_text()
                _write_private(bridge, (owner / 'runtime/mcp.token').read_text())
                with self.assertRaisesRegex(tenants.TenantError, '冲突'):
                    tenants.apply_single_tenant_wechat(root, 'alice', **opts)
                self.assertFalse(snapshots)
                _write_private(bridge, original)
                for fail in ('lost compose reply', 'auth'):
                    docker.bridge_auth_ok = False
                    with self.assertRaises(tenants.TenantError):
                        tenants.apply_single_tenant_wechat(root, 'alice', **opts)
                    self.assertIn(wname, snapshots[-1]['managed_containers'], fail)
                    self.assertEqual(snapshots[-1]['active_wechat_tenants'], [])
                    self.assertEqual(snapshots[-1]['wechat_bind_revisions'], {})
                    self.assertNotIn(wname, docker.containers)
                    self.assertEqual(tenants.load_applied(root), before)
                fail_cleanup = True
                with self.assertRaisesRegex(tenants.TenantError, '回环鉴权'):
                    tenants.apply_single_tenant_wechat(root, 'alice', **opts)
                self.assertIn(wname, docker.containers)
                self.assertIn(wname, tenants.load_applied(root)['managed_containers'])
                self.assertEqual(tenants.load_applied(root)['active_wechat_tenants'], [])
                fail_cleanup = False
                docker.bridge_auth_ok = True
                tenants.apply_single_tenant_wechat(root, 'alice', **opts)
                self.assertIn('alice', tenants.load_applied(root)['wechat_bind_revisions'])
                docker.bridge_auth_ok = False
                with self.assertRaises(tenants.TenantError):
                    tenants.apply_single_tenant_wechat(root, 'alice', **opts)
                self.assertEqual(tenants.load_applied(root), before)

    def test_pa193_portal_upgrade_mode_and_wap_preserve_internal_gateway(self):
        from tests.test_alipay_payment import _gen_rsa_pair
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            owner, env = _setup_owner(base)
            root = base / 'tenants'
            tenants.billing_init(root, from_owner_model=True, owner_state_dir=owner, offline=True)
            tenants.pay_init(root, mode='manual_qr', public_domain='agent.example.org',
                             manual_qr_payload='https://qr.alipay.com/fkx-pa193', offline=True)
            docker = _BillingApplyDocker(self, root, owner)

            def apply():
                docker.events.clear()
                tenants.apply_tenants(root, https_env_file=env, owner_state_dir=owner, skip_admission_check=True)
                return (docker.containers[tenants.BILLING_CONTAINER_NAME]['Id'],
                        docker.containers[tenants.PAY_PORTAL_CONTAINER_NAME]['Id'])

            priv, pub = _gen_rsa_pair()
            with mock.patch.object(tenants.sys, 'platform', 'linux'), \
                 mock.patch.object(tenants, '_run_cmd', side_effect=docker):
                billing, portal = apply()
                docker.image_id = 'sha256:' + 'e' * 64
                for change in ('upgrade', 'mode', 'wap'):
                    if change == 'upgrade':
                        tenants.pay_upgrade(root, image='personal-agent:portal')
                    else:
                        tenants.pay_init(root, mode='alipay_sandbox', public_domain='agent.example.org',
                                         app_id='2021000123456789', app_private_key_pem=priv,
                                         alipay_public_key_pem=pub, wap_enabled=change == 'wap', offline=True)
                    current, new_portal = apply()
                    self.assertNotEqual(new_portal, portal, change)
                    self.assertEqual(docker.containers[tenants.PAY_PORTAL_CONTAINER_NAME]['Config']['Image'], docker.image_id)
                    self.assertEqual(current, billing, change)
                    self.assertNotIn('up billing', docker.events)
                    self.assertIn('health billing', docker.events)
                    portal = new_portal
                self.assertEqual(apply(), (billing, portal))

    def test_pa183_pa184_pa185_dedicated_wechat_bind_token_restart_and_targeted_single_tenant_apply(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            owner_dir, https_env = _setup_owner(base)
            root = base / 'tenants'
            tenants.billing_init(root, from_owner_model=True, owner_state_dir=owner_dir, offline=True)
            tenants.pay_init(
                root, mode='manual_qr', public_domain='agent.example.org',
                manual_qr_payload='https://qr.alipay.com/fkx-pa183', max_active_tenants=4, offline=True,
            )
            tenants.create_tenant(root, 'alice', grants=['chat'], owner_state_dir=owner_dir, offline_bootstrap=True)
            tenants.create_tenant(root, 'neighbor', grants=['chat'], owner_state_dir=owner_dir, offline_bootstrap=True)
            tenants.billing_enable(root, 'alice', amount=10.0, owner_state_dir=owner_dir, offline=True)
            tenants.billing_enable(root, 'neighbor', amount=10.0, owner_state_dir=owner_dir, offline=True)

            docker = _BillingApplyDocker(self, root, owner_dir)
            with mock.patch.object(tenants.sys, 'platform', 'linux'), \
                 mock.patch.object(tenants, '_run_cmd', side_effect=docker), \
                 mock.patch.object(tenants, '_available_host_ram_mib', return_value=2048):
                tenants.apply_tenants(root, https_env_file=https_env, owner_state_dir=owner_dir, skip_admission_check=True)
                tenants.pay_sync_capacity(root, provisioner_enabled=True, wechat_worker_enabled=True, offline=True)

            bstore = bg.BillingStore(tenants.billing_state_dir(root))
            pstore = pstore_mod.PaymentStore(bstore)
            cfg_a = tenants.tenant_config_dir(root, 'alice')
            mcp_a = (cfg_a / 'mcp.token').read_text().strip()
            wb_a = (cfg_a / 'wechat_bind.token').read_text().strip()
            self.assertNotEqual(mcp_a, wb_a)

            # 1) New v2 tenant rejects mcp.token for WeChat reconnect by default (legacy_mcp_bind_allowed=False) and accepts wechat_bind.token!
            with self.assertRaises(pstore_mod.PaymentError) as e_mcp:
                pstore.create_wechat_bind_session(auth_mode='tenant', tenant_id='alice', tenant_token=mcp_a, client_ip='192.0.2.30')
            self.assertEqual(e_mcp.exception.status, 403)
            s1, sec1 = pstore.create_wechat_bind_session(auth_mode='tenant', tenant_id='alice', tenant_token=wb_a, client_ip='192.0.2.30')
            self.assertEqual(s1['status'], 'requested')

            # 2) Same authenticated principal can safely restart pre-commit session (`restart=True`), cancelling s1!
            s2, sec2 = pstore.create_wechat_bind_session(
                auth_mode='tenant', tenant_id='alice', tenant_token=wb_a, client_ip='192.0.2.30', restart=True,
            )
            self.assertNotEqual(s2['session_id'], s1['session_id'])
            self.assertEqual(pstore.get_wechat_bind_session(s1['session_id'], bind_secret=sec1)['status'], 'cancelled')
            # Once committing, restart=True MUST be rejected with 409 bind_committing!
            c2 = pstore.claim_wechat_bind_session_lease('w-1', lease_seconds=90)
            pstore.begin_wechat_bind_commit(s2['session_id'], worker_id='w-1', lease_gen=c2['session']['lease_gen'])
            with self.assertRaises(pstore_mod.PaymentConflictError) as e_com:
                pstore.create_wechat_bind_session(
                    auth_mode='tenant', tenant_id='alice', tenant_token=wb_a, client_ip='192.0.2.30', restart=True,
                )
            self.assertEqual(e_com.exception.code, 'bind_committing')
            pstore.finish_wechat_bind_session(s2['session_id'], worker_id='w-1', lease_gen=c2['session']['lease_gen'], outcome='failed')

            # Rotating wechat_bind.token revokes old token immediately without restarting tenant container!
            rot = tenants.rotate_tenant_wechat_bind_token(root, 'alice', owner_state_dir=owner_dir, offline=True)
            self.assertFalse(rot['apply_required'])
            with self.assertRaises(pstore_mod.PaymentError):
                pstore.create_wechat_bind_session(auth_mode='tenant', tenant_id='alice', tenant_token=wb_a, client_ip='192.0.2.31')
            wb_a_new = (cfg_a / 'wechat_bind.token').read_text().strip()
            s3, sec3 = pstore.create_wechat_bind_session(auth_mode='tenant', tenant_id='alice', tenant_token=wb_a_new, client_ip='192.0.2.31')
            pstore.cancel_wechat_bind_session(s3['session_id'], bind_secret=sec3)

            # 3) Targeted apply_single_tenant_wechat touches ONLY alice — neighbor, Caddy, billing, portal stay UNTOUCHED!
            _configure_tenant_wechat_binding(root, 'alice', owner_id='wx-alice-t', bot_id='bot-alice-t', bot_token='btok-alice-t')
            neighbor_cid = docker.containers['pa-tenant-neighbor']['Id']
            portal_cid = docker.containers[tenants.PAY_PORTAL_CONTAINER_NAME]['Id']
            billing_cid = docker.containers[tenants.BILLING_CONTAINER_NAME]['Id']
            caddy_cid = docker.gateway['Id']
            docker.events.clear()

            # Add sidecar exec support to _BillingApplyDocker for targeted apply
            orig_call = docker.__call__
            def wx_docker(cmd, **kw):
                if cmd[1] == 'exec' and '/api/outbox' in str(cmd[-1]):
                    docker.events.append('bridge-auth')
                    return CompletedProcess(cmd, 0, '', '')
                if cmd[1] == 'compose' and 'up' in cmd and any(a.startswith('wechat-tenant-') for a in cmd):
                    doc = json.loads(Path(cmd[cmd.index('-f') + 1]).read_text())
                    up_idx = cmd.index('up')
                    for svc_name in [a for a in cmd[up_idx + 1:] if not a.startswith('-')]:
                        svc = doc['services'][svc_name]
                        cname = svc['container_name']
                        tid = svc['labels']['pa.tenant_id']
                        bcid = docker.containers[tenants.tenant_container_name(tid)]['Id']
                        docker.containers[cname] = {
                            'Id': docker._next_cid(cname),
                            'Config': {'Labels': {**svc['labels'], 'com.docker.compose.project': doc['name']}, 'User': svc['user'], 'Image': svc['image']},
                            'State': {'Running': True},
                            'HostConfig': {'ReadonlyRootfs': True, 'Privileged': False, 'CapDrop': ['ALL'], 'SecurityOpt': ['no-new-privileges:true'], 'NetworkMode': f'container:{bcid}'},
                            'Mounts': [{'Type': 'bind', 'RW': not v.get('read_only', False), 'Destination': v['target'], 'Source': v['source'].replace('$$', '$')} for v in svc['volumes']],
                            'NetworkSettings': {'Networks': {}},
                        }
                    docker.events.append('up wechat-targeted')
                    return CompletedProcess(cmd, 0, '', '')
                return orig_call(cmd, **kw)

            with mock.patch.object(tenants.sys, 'platform', 'linux'), \
                 mock.patch.object(tenants, '_run_cmd', side_effect=wx_docker):
                tres = tenants.apply_single_tenant_wechat(
                    root, 'alice', https_env_file=https_env, owner_state_dir=owner_dir, skip_admission_check=True,
                )
            self.assertTrue(tres['ok'])
            self.assertIn('pa-wechat-tenant-alice', docker.containers)
            self.assertEqual(docker.containers['pa-tenant-neighbor']['Id'], neighbor_cid)
            self.assertEqual(docker.containers[tenants.PAY_PORTAL_CONTAINER_NAME]['Id'], portal_cid)
            self.assertEqual(docker.containers[tenants.BILLING_CONTAINER_NAME]['Id'], billing_cid)
            self.assertEqual(docker.gateway['Id'], caddy_cid)
            self.assertNotIn('reload', docker.events)
            self.assertNotIn('up billing', docker.events)
            self.assertNotIn('up pay-portal', docker.events)

    def test_pa188_pa189_legacy_friend_rolling_upgrade_backup_rollback_and_packaging_guards(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            owner_dir, https_env = _setup_owner(base)
            root = base / 'tenants'
            orig_tokens = _create_legacy_v1_friend(root, owner_dir)

            # Seed real ledger history + orders before rolling upgrade!
            bstore = bg.BillingStore(tenants.billing_state_dir(root))
            pstore = pstore_mod.PaymentStore(bstore)
            pstore.sync_capacity(current_tenant_ids=['friend'], max_active_tenants=4, ram_available_mib=2048, provisioner_enabled=True)
            o_hist, _ = pstore.create_order(order_type='topup', plan_id='starter-30d', target_tenant_id='friend', client_ip='192.0.2.40')
            pstore.approve_manual_order(o_hist['order_id'], receipt_ref='HIST-PRE-UPGRADE-1', amount_cents=1490)
            bal_before = bstore.usage_report('friend')['accounts'][0]['balance_microcredits']
            self.assertEqual(bal_before, 22_500_000)

            # 1) Take SQLite online backup via billing_backup BEFORE upgrade!
            bk_dir = base / 'billing-backup-pre'
            bk_res = tenants.billing_backup(root, bk_dir, offline=True)
            self.assertTrue(bk_res['ok'])
            self.assertEqual(bk_res['manifest']['integrity_check'], 'ok')
            self.assertTrue((bk_dir / 'billing' / 'billing.sqlite3').is_file())
            self.assertTrue((bk_dir / 'billing-private' / 'upstream.json').is_file())
            self.assertTrue((bk_dir / 'billing' / 'alipay.json').is_file())
            self.assertTrue((bk_dir / 'registry.json').is_file())

            # 2) Independent billing upgrade + pay upgrade + friend upgrade preserve deepseek-flash, manual_qr, balance & tokens!
            docker = _BillingApplyDocker(self, root, owner_dir)
            docker.image_id = 'sha256:' + 'c' * 64
            with mock.patch.object(tenants.sys, 'platform', 'linux'), \
                 mock.patch.object(tenants, '_run_cmd', side_effect=docker):
                bu = tenants.billing_upgrade(root, image='personal-agent:local')
                pu = tenants.pay_upgrade(root, image='personal-agent:local')
                fu = tenants.upgrade_tenant(root, 'friend', image='personal-agent:local')
                self.assertEqual(bu['image'], 'sha256:' + 'c' * 64)
                self.assertEqual(pu['image'], 'sha256:' + 'c' * 64)
                self.assertEqual(fu['image'], 'sha256:' + 'c' * 64)

                # Apply auto-migrates legacy billing/upstream.json -> billing-private/upstream.json AND friend v1 -> v2 RO config/!
                orig_call = docker.__call__
                def full_docker(cmd, **kw):
                    if cmd[1] == 'exec' and '/api/outbox' in str(cmd[-1]):
                        return CompletedProcess(cmd, 0, '', '')
                    if cmd[1] == 'compose' and 'up' in cmd and any(a.startswith('wechat-tenant-') for a in cmd):
                        doc = json.loads(Path(cmd[cmd.index('-f') + 1]).read_text())
                        for svc_name in [a for a in cmd[cmd.index('up') + 1:] if not a.startswith('-')]:
                            svc = doc['services'][svc_name]
                            bcid = docker.containers[tenants.tenant_container_name(svc['labels']['pa.tenant_id'])]['Id']
                            docker.containers[svc['container_name']] = {
                                'Id': docker._next_cid(svc['container_name']),
                                'Config': {'Labels': {**svc['labels'], 'com.docker.compose.project': doc['name']}, 'User': svc['user'], 'Image': svc['image']},
                                'State': {'Running': True},
                                'HostConfig': {'ReadonlyRootfs': True, 'Privileged': False, 'CapDrop': ['ALL'], 'SecurityOpt': ['no-new-privileges:true'], 'NetworkMode': f'container:{bcid}'},
                                'Mounts': [{'Type': 'bind', 'RW': not v.get('read_only', False), 'Destination': v['target'], 'Source': v['source'].replace('$$', '$')} for v in svc['volumes']],
                                'NetworkSettings': {'Networks': {}},
                            }
                        return CompletedProcess(cmd, 0, '', '')
                    return orig_call(cmd, **kw)

                with mock.patch.object(tenants, '_run_cmd', side_effect=full_docker):
                    ap = tenants.apply_tenants(root, https_env_file=https_env, owner_state_dir=owner_dir, skip_admission_check=True)

            self.assertIn('friend', ap['active_tenants'])
            self.assertIn('friend', ap['active_wechat_tenants'])
            # Upstream preserved exact deepseek-flash + moved to billing-private/ (NOT billing/!)
            up_doc = json.loads((tenants.billing_private_dir(root) / 'upstream.json').read_text(encoding='utf-8'))
            self.assertEqual(up_doc['model'], 'deepseek-flash')
            self.assertFalse((tenants.billing_state_dir(root) / 'upstream.json').exists())
            # Manual QR mode preserved!
            self.assertEqual(alipay.load_alipay_config(tenants.billing_state_dir(root))['mode'], 'manual_qr')
            # Balance, orders, original tokens, and WeChat state 100% preserved!
            self.assertEqual(bstore.usage_report('friend')['accounts'][0]['balance_microcredits'], bal_before)
            cfg_f = tenants.tenant_config_dir(root, 'friend')
            for fn, val in orig_tokens.items():
                self.assertEqual((cfg_f / fn).read_text(encoding='utf-8'), val)
            wx_st = json.loads((tenants.tenant_wechat_dir(root, 'friend') / 'state.json').read_text(encoding='utf-8'))
            self.assertEqual(wx_st['account']['bot_token'], 'btok-friend-legacy-1')

            # Post-upgrade business record survives rollback of billing/pay image!
            bstore.topup('friend', delta_microcredits=5_000_000, note='post-upgrade topup')
            bu_rb = tenants.billing_upgrade(root, rollback=True)
            pu_rb = tenants.pay_upgrade(root, rollback=True)
            self.assertTrue(bu_rb['rollback'])
            self.assertTrue(pu_rb['rollback'])
            self.assertEqual(bstore.usage_report('friend')['accounts'][0]['balance_microcredits'], bal_before + 5_000_000)

        # 3) PA-189: Public packaging, feature_guard, systemd, health-probe & CLI contracts!
        for protected in (
            'server/bounded_http.py',
            'server/managed_billing.py',
            'server/privacy_policy.py',
            'tests/test_billing_hardening.py',
            'tests/test_pay_portal_split.py',
            'tests/test_im_managed_billing.py',
        ):
            self.assertIn(protected, feature_guard.FORBIDDEN_EXACT_FILES)
            self.assertFalse(feature_guard.is_path_allowed(protected)[0], protected)
        dockerfile_txt = (tenants.REPO_ROOT / 'Dockerfile').read_text(encoding='utf-8')
        dockerignore_txt = (tenants.REPO_ROOT / '.dockerignore').read_text(encoding='utf-8')
        self.assertIn('ops/billing_health.sh', dockerfile_txt)
        self.assertIn('!ops/billing_health.sh', dockerignore_txt)
        self.assertIn('!server/*.py', dockerignore_txt)
        health_sh = (tenants.REPO_ROOT / 'ops' / 'billing_health.sh').read_text(encoding='utf-8')
        self.assertIn('--supports-role', health_sh)
        self.assertIn('billing-gateway', health_sh)
        self.assertIn('billing-pay-portal', health_sh)
        unit = (tenants.REPO_ROOT / 'ops' / 'pa-tenant-provisioner.service').read_text(encoding='utf-8')
        self.assertIn('--interval 2', unit)
        self.assertNotIn('--skip-firewall-check', unit)
        with mock.patch.object(tenants, 'pay_upgrade', return_value={'ok': True, 'rollback': True}) as pu_mock, \
                mock.patch('builtins.print'):
            self.assertEqual(tenants.main(['pay', 'upgrade', '--rollback']), 0)
            self.assertTrue(pu_mock.call_args.kwargs['rollback'])

    def test_pa202_legacy_live_bridges_reused_without_compose_recreation(self):
        """PA-202 (T1/T2/T9/T13): Legacy live bridges with stale config-hash + active endpoints upgrade without network rm."""
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            owner_dir, https_env = _setup_owner(base)
            root = base / 'tenants'
            tenants.billing_init(root, from_owner_model=True, owner_state_dir=owner_dir, offline=True)
            tenants.pay_init(
                root, mode='manual_qr', public_domain='agent.example.org',
                manual_qr_payload='https://qr.alipay.com/fkx-pa202', max_active_tenants=4, offline=True,
            )
            tenants.create_tenant(root, 'friend', grants=['chat'], owner_state_dir=owner_dir, offline_bootstrap=True)
            tenants.billing_enable(root, 'friend', amount=5.0, owner_state_dir=owner_dir, offline=True)
            # Seed both directions of the live Caddy and tenant attachments, then model the
            # legacy single listener, v1 mounts and pre-enable_ipv6 Compose hashes.
            docker = _BillingApplyDocker(self, root, owner_dir)
            with mock.patch.object(tenants.sys, 'platform', 'linux'), \
                 mock.patch.object(tenants, '_run_cmd', side_effect=docker):
                tenants.apply_tenants(root, https_env_file=https_env, owner_state_dir=owner_dir, skip_admission_check=True)
            gateway_id = docker.gateway['Id']
            docker.events.clear()
            # Revert friend to v1 layout so T13 (existing live networks + v1->v2 config migration) is also exercised!
            reg = tenants.load_registry(root)
            reg['tenants']['friend']['config_layout_version'] = 1
            tenants.save_registry(root, reg)
            cfg_f = tenants.tenant_config_dir(root, 'friend')
            rt_f = tenants.tenant_runtime_dir(root, 'friend')
            for fn in ('admin.token', 'mcp.token', 'mcp_policy.json', 'billing.key', 'wechat_bind.token'):
                if (cfg_f / fn).exists():
                    (rt_f / fn).write_bytes((cfg_f / fn).read_bytes())
                    os.chmod(rt_f / fn, 0o600)
                    (cfg_f / fn).unlink()
            cfg_f.rmdir()
            # Stage legacy billing/upstream.json as on live Lightsail pre-upgrade
            up_src = tenants.billing_private_dir(root) / 'upstream.json'
            legacy_up = tenants.billing_state_dir(root) / 'upstream.json'
            legacy_up.write_bytes(up_src.read_bytes())
            os.chmod(legacy_up, 0o600)
            up_src.unlink()
            tenants.billing_private_dir(root).rmdir()

            docker.emit_empty_external_ipam = True
            egress = tenants.BILLING_EGRESS_NETWORK_NAME
            ingress = tenants.BILLING_INGRESS_NETWORK_NAME
            friend = tenants.tenant_network_name('friend')
            del docker.containers[tenants.PAY_PORTAL_CONTAINER_NAME]
            docker.containers['pa-tenant-friend']['Mounts'] = [
                {'Type': 'bind', 'RW': True, 'Destination': '/data/runtime', 'Source': str(rt_f)},
                {'Type': 'bind', 'RW': False, 'Destination': '/run/personal-agent/billing.key',
                 'Source': str(rt_f / 'billing.key')},
            ]
            network_ids = {name: rec['Id'] for name, rec in docker.networks.items()}
            self.assertEqual(set(network_ids), {egress, ingress, friend})
            for name, net in docker.networks.items():
                net['Labels']['com.docker.compose.config-hash'] = 'legacy-' + name
                net['Containers'].pop(tenants.PAY_PORTAL_CONTAINER_NAME, None)
            docker.networks[ingress]['Containers'][tenants.BILLING_CONTAINER_NAME] = {'Name': tenants.BILLING_CONTAINER_NAME}
            # Negative control: an unmodified managed declaration would try to remove a busy bridge.
            control = _BillingApplyDocker(self, root, owner_dir)
            control.networks = json.loads(json.dumps(docker.networks))
            with self.assertRaisesRegex(tenants.TenantError, 'active endpoints'):
                control(['docker', 'compose', '-f', str(root / 'generated' / 'compose.tenants.yaml'),
                         'up', '-d', '--no-deps', tenants.PAY_PORTAL_SERVICE_NAME])
            self.assertTrue(control.network_recreate_attempts)
            docker.containers[tenants.BILLING_CONTAINER_NAME] = {
                'Id': '1' * 64,
                'Config': {
                    'Labels': {'pa.managed_by': 'pa-tenants', 'pa.tenant_role': 'billing', 'com.docker.compose.project': tenants.DEFAULT_TENANTS_PROJECT},
                    'User': f'{os.geteuid()}:{os.getegid()}',
                    'Image': 'sha256:' + 'a' * 64,
                    'Cmd': ['python', '-m', 'server.billing_gateway', '--pay-port', '8791'],
                },
                'State': {'Running': True},
                'HostConfig': {'ReadonlyRootfs': True, 'Privileged': False, 'CapDrop': ['ALL'], 'SecurityOpt': ['no-new-privileges:true']},
                'NetworkSettings': {'Networks': {
                    tenants.BILLING_EGRESS_NETWORK_NAME: {'IPAddress': '172.19.0.2'},
                    tenants.BILLING_INGRESS_NETWORK_NAME: {'Aliases': ['pa-billing-pay'], 'IPAddress': '172.29.250.10'},
                    'pa-tenant-net-friend': {'Aliases': [tenants.BILLING_CONTAINER_NAME], 'IPAddress': '172.30.1.4'},
                }},
                'Mounts': [{'Type': 'bind', 'RW': True, 'Destination': '/data/billing', 'Source': str(tenants.billing_state_dir(root))}],
            }

            with mock.patch.object(tenants.sys, 'platform', 'linux'), \
                 mock.patch.object(tenants, '_run_cmd', side_effect=docker):
                tenants.apply_tenants(root, https_env_file=https_env, owner_state_dir=owner_dir, skip_admission_check=True)

            self.assertEqual(docker.network_recreate_attempts, [])
            self.assertEqual({name: rec['Id'] for name, rec in docker.networks.items()}, network_ids)
            self.assertEqual(docker.gateway['Id'], gateway_id)
            self.assertFalse(any(e.startswith(('handover', 'disconnect ', 'rm net ')) for e in docker.events))
            self.assertLess(docker.events.index('health pay-portal'), docker.events.index('reload'))
            self.assertLess(docker.events.index('reload'), docker.events.index('up billing'))
            for name in (ingress, friend):
                self.assertIn(docker.gateway_name, docker.networks[name]['Containers'])
            self.assertEqual(set(docker.networks[egress]['Containers']),
                             {tenants.BILLING_CONTAINER_NAME, tenants.PAY_PORTAL_CONTAINER_NAME})
            portal = docker.containers[tenants.PAY_PORTAL_CONTAINER_NAME]['NetworkSettings']['Networks'][ingress]
            self.assertCountEqual(portal['Aliases'], [tenants.PAY_PORTAL_CONTAINER_NAME, tenants.BILLING_PAY_ALIAS])
            self.assertEqual(tenants.load_registry(root)['tenants']['friend']['config_layout_version'], 2)
            self.assertTrue(up_src.is_file())
            self.assertFalse(legacy_up.exists())
            live_doc = json.loads((root / 'generated' / 'compose.tenants.yaml').read_text(encoding='utf-8'))
            for key in ('billing_egress', 'billing_ingress', 'net_friend'):
                self.assertTrue(live_doc['networks'][key]['external'])
                self.assertEqual(set(live_doc['networks'][key]), {'name', 'external'})
            self.assertEqual(
                docker.containers[tenants.PAY_PORTAL_CONTAINER_NAME]['NetworkSettings']['Networks'][tenants.BILLING_INGRESS_NETWORK_NAME]['IPAddress'],
                '172.29.250.11',
            )
            self.assertNotIn(
                tenants.BILLING_INGRESS_NETWORK_NAME,
                docker.containers[tenants.BILLING_CONTAINER_NAME]['NetworkSettings']['Networks'],
            )
            # Friend migrated cleanly to v2 RO config!
            self.assertTrue((tenants.tenant_config_dir(root, 'friend') / 'billing.key').is_file())
            self.assertFalse((tenants.tenant_runtime_dir(root, 'friend') / 'billing.key').exists())

    def test_pa202_managed_network_inspection_fails_closed(self):
        """PA-202 (T5/T6/T7): Unsafe existing bridges and inspect errors fail closed before mutating legacy files."""
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            owner_dir, https_env = _setup_owner(base)
            root = base / 'tenants'
            controls = _create_legacy_v1_friend(root, owner_dir)
            rt = tenants.tenant_runtime_dir(root, 'friend')
            paths = [tenants.billing_state_dir(root) / 'upstream.json', *(rt / name for name in controls)]
            before = {p: (p.read_bytes(), p.stat().st_ino) for p in paths}
            def assert_blocked(docker, command=None):
                with mock.patch.object(tenants.sys, 'platform', 'linux'), \
                     mock.patch.object(tenants, '_run_cmd', side_effect=command or docker), \
                     mock.patch.object(tenants, 'save_applied', wraps=tenants.save_applied) as save:
                    with self.assertRaisesRegex(tenants.TenantError, 'Docker|隔离配置'):
                        tenants.apply_tenants(root, https_env_file=https_env, owner_state_dir=owner_dir, skip_admission_check=True)
                save.assert_not_called()
                self.assertEqual(before, {p: (p.read_bytes(), p.stat().st_ino) for p in paths})
                self.assertEqual(tenants.load_registry(root)['tenants']['friend']['config_layout_version'], 1)
                self.assertFalse(tenants.tenant_config_dir(root, 'friend').exists())
                self.assertEqual(docker.containers, {})
                self.assertFalse(any(e.startswith(('up ', 'rm ')) for e in docker.events))

            reg = tenants.load_registry(root)
            friend_subnet = tenants.tenant_subnet(reg['tenants']['friend']['subnet_index'])

            base_friend_net = {
                'Name': 'pa-tenant-net-friend',
                'Id': 'f' * 64,
                'Driver': 'bridge', 'EnableIPv4': True, 'EnableIPv6': False, 'Internal': False,
                'Labels': {
                    'pa.managed_by': 'pa-tenants', 'pa.tenant_network': 'true', 'pa.tenant_id': 'friend',
                    'com.docker.compose.project': tenants.DEFAULT_TENANTS_PROJECT,
                    'com.docker.compose.network': 'net_friend',
                },
                'IPAM': {'Config': [{'Subnet': friend_subnet}]},
                'Containers': {},
            }
            bad_mutations = [
                ('ipv6_true', {'EnableIPv6': True}),
                ('ipv6_missing', {'EnableIPv6': None}),
                ('internal_true', {'Internal': True}),
                ('ipv4_false', {'EnableIPv4': False}),
                ('driver_overlay', {'Driver': 'overlay'}),
                ('wrong_name', {'Name': 'pa-tenant-net-other'}),
                ('wrong_subnet', {'IPAM': {'Config': [{'Subnet': '172.30.99.0/24'}]}}),
                ('extra_subnet', {'IPAM': {'Config': [{'Subnet': friend_subnet}, {'Subnet': '172.30.99.0/24'}]}}),
                ('wrong_project', {'Labels': {**base_friend_net['Labels'], 'com.docker.compose.project': 'evil-proj'}}),
                ('missing_pa_label', {'Labels': {'com.docker.compose.project': tenants.DEFAULT_TENANTS_PROJECT}}),
                ('wrong_logical_key', {'Labels': {**base_friend_net['Labels'], 'com.docker.compose.network': 'net_other'}}),
            ]
            for label, patch in bad_mutations:
                with self.subTest(case=label):
                    docker = _BillingApplyDocker(self, root, owner_dir)
                    rec = json.loads(json.dumps(base_friend_net))
                    rec.update(patch)
                    if patch.get('EnableIPv6') is None and 'EnableIPv6' in patch:
                        del rec['EnableIPv6']
                    docker.networks['pa-tenant-net-friend'] = rec
                    assert_blocked(docker)

            for key, name, role, changes in (
                ('billing_ingress', tenants.BILLING_INGRESS_NETWORK_NAME, 'billing-ingress', [
                    {'Internal': True}, {'IPAM': {'Config': [{'Subnet': '172.25.2.0/24'}]}},
                ]),
                ('billing_egress', tenants.BILLING_EGRESS_NETWORK_NAME, 'billing', [
                    {'IPAM': {'Config': cfg}} for cfg in (
                        [], [None], [{'Subnet': 'not-cidr'}], [{'Subnet': '2001:db8::/64'}],
                        [{'Subnet': '172.19.0.0/16'}, {'Subnet': 'fd00::/64'}],
                    )
                ] + [{'Containers': {'other': {'Name': 'pa-tenant-other'}}}, {'Containers': None}]),
            ):
                subnet = tenants.DEFAULT_BILLING_INGRESS_SUBNET if key == 'billing_ingress' else '172.19.0.0/16'
                for change in changes:
                    with self.subTest(bridge=key, change=change):
                        docker = _BillingApplyDocker(self, root, owner_dir)
                        docker.networks[name] = {
                            **base_friend_net, 'Name': name, 'IPAM': {'Config': [{'Subnet': subnet}]},
                            'Labels': {'pa.managed_by': 'pa-tenants', 'pa.tenant_network': 'true', 'pa.tenant_role': role,
                                       'com.docker.compose.project': tenants.DEFAULT_TENANTS_PROJECT,
                                       'com.docker.compose.network': key},
                            **change,
                        }
                        assert_blocked(docker)

            # Replacing, deleting or creating a bridge during config invalidates the inspected plan.
            for action in ('replace', 'delete', 'create'):
                with self.subTest(action=action):
                    docker = _BillingApplyDocker(self, root, owner_dir)
                    name = base_friend_net['Name']
                    if action != 'create':
                        docker.networks[name] = dict(base_friend_net)
                    def change_network(_):
                        if action == 'delete':
                            del docker.networks[name]
                        else:
                            docker.networks[name] = dict(base_friend_net, Id='a' * 64)
                    docker.edit_tenants_model = change_network
                    assert_blocked(docker)

            # Only a single, exact missing-resource diagnostic may authorize creation.
            for err in (
                'permission denied while trying to connect to the Docker daemon socket',
                'Error: No such network: some-other-network',
                'Error: No such network: pa-tenant-net-Friend',
                'permission denied\nNo such network: pa-tenant-net-friend',
                'No such network: pa-tenant-net-friend\nconnection failed',
                TimeoutExpired(['docker', 'network', 'inspect'], 15),
            ):
                with self.subTest(inspect_err=err):
                    docker = _BillingApplyDocker(self, root, owner_dir)
                    def inspect_error(cmd, **kwargs):
                        if cmd[1:4] == ['network', 'inspect', 'pa-tenant-net-friend']:
                            if isinstance(err, TimeoutExpired):
                                raise err
                            return CompletedProcess(cmd, 1, '[]', err)
                        return docker(cmd, **kwargs)
                    assert_blocked(docker, inspect_error)
            for msg in ('Error: No such network: pa-tenant-net-friend',
                        'Error response from daemon: network pa-tenant-net-friend not found'):
                with mock.patch.object(tenants, '_run_cmd', return_value=CompletedProcess(['docker'], 1, '[]', msg)):
                    self.assertIsNone(tenants._inspect_resource('network', 'pa-tenant-net-friend', docker_bin='docker'))

    def test_pa202_external_compose_model_and_attachment_contract(self):
        """PA-202 (T8): Validator accepts normalized external JSON (with/without empty ipam) and rejects unauthorized mutations."""
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            owner_dir, _ = _setup_owner(base)
            root = base / 'tenants'
            tenants.billing_init(root, from_owner_model=True, owner_state_dir=owner_dir, offline=True)
            tenants.pay_init(
                root, mode='manual_qr', public_domain='agent.example.org',
                manual_qr_payload='https://qr.alipay.com/fkx-pa202-v', max_active_tenants=4, offline=True,
            )
            tenants.create_tenant(root, 'alice', grants=['chat'], owner_state_dir=owner_dir, offline_bootstrap=True)
            tenants.billing_enable(root, 'alice', amount=5.0, owner_state_dir=owner_dir, offline=True)
            reg = tenants.load_registry(root)
            active = [reg['tenants']['alice']]
            bcfg = reg['billing']
            ext_set = frozenset({
                'pa-tenant-net-alice', tenants.BILLING_EGRESS_NETWORK_NAME, tenants.BILLING_INGRESS_NETWORK_NAME,
            })

            # Valid external forms: without ipam AND with empty normalized ipam: {}
            raw_ext = tenants.render_tenants_compose(root, active, billing_cfg=bcfg, external_networks=ext_set)
            tenants._validate_tenants_compose_model(
                raw_ext, tenants_root=root, active_tenants=active, billing_cfg=bcfg, external_networks=ext_set,
            )
            doc_ipam = json.loads(raw_ext)
            for n in doc_ipam['networks'].values():
                n['ipam'] = {}
            tenants._validate_tenants_compose_model(
                json.dumps(doc_ipam), tenants_root=root, active_tenants=active, billing_cfg=bcfg, external_networks=ext_set,
            )

            # Reject unauthorized external network when NOT in trusted external_networks!
            with self.assertRaises(tenants.TenantError):
                tenants._validate_tenants_compose_model(
                    raw_ext, tenants_root=root, active_tenants=active, billing_cfg=bcfg, external_networks=frozenset(),
                )

            for change in (
                {'ipam': {'config': [{'subnet': '10.9.0.0/24'}]}}, {'driver': 'bridge'}, {'labels': {}},
                {'external': False}, {'name': 'pa-tenant-net-alice'}, {'enable_ipv6': False},
            ):
                with self.subTest(external=change), self.assertRaises(tenants.TenantError):
                    bad_ext = json.loads(raw_ext)
                    bad_ext['networks']['billing_egress'].update(change)
                    tenants._validate_tenants_compose_model(
                        json.dumps(bad_ext), tenants_root=root, active_tenants=active, billing_cfg=bcfg, external_networks=ext_set,
                    )

            raw_managed = tenants.render_tenants_compose(root, active, billing_cfg=bcfg)
            for service in (tenants.BILLING_SERVICE_NAME, tenants.PAY_PORTAL_SERVICE_NAME):
                for field, value in (('privileged', True), ('cap_add', ['NET_ADMIN']), ('security_opt', []),
                                     ('volumes_from', ['other']), ('network_mode', 'host')):
                    with self.subTest(service=service, field=field), self.assertRaises(tenants.TenantError):
                        bad_doc = json.loads(raw_managed)
                        bad_doc['services'][service][field] = value
                        tenants._validate_tenants_compose_model(
                            json.dumps(bad_doc), tenants_root=root, active_tenants=active, billing_cfg=bcfg,
                        )
            for label, mutate in (
                ('overlay', lambda n, s: n['billing_egress'].update(driver='overlay')),
                ('ipv4', lambda n, s: n['billing_egress'].update(enable_ipv4=False)),
                ('ipv6', lambda n, s: n['billing_egress'].update(ipam={'config': [{'subnet': 'fd00::/64'}]})),
                ('malformed', lambda n, s: n['net_alice']['ipam']['config'].append(None)),
                ('internal', lambda n, s: n['net_alice'].update(internal=True)),
                ('label', lambda n, s: n['net_alice']['labels'].update({'pa.tenant_id': 'bob'})),
                ('extra_net', lambda n, s: s['tenant-alice'].update(networks=['net_alice', 'billing_egress'])),
                ('billing_alias', lambda n, s: s[tenants.BILLING_SERVICE_NAME]['networks']['net_alice'].update(aliases=[])),
                ('portal_alias', lambda n, s: s[tenants.PAY_PORTAL_SERVICE_NAME]['networks']['billing_ingress'].update(
                    aliases=[tenants.BILLING_PAY_ALIAS])),
            ):
                with self.subTest(mutation=label), self.assertRaises(tenants.TenantError):
                    bad_doc = json.loads(raw_managed)
                    mutate(bad_doc['networks'], bad_doc['services'])
                    tenants._validate_tenants_compose_model(
                        json.dumps(bad_doc), tenants_root=root, active_tenants=active, billing_cfg=bcfg,
                    )

    def test_pa202_mixed_creation_digest_and_retirement(self):
        """PA-202 (T3/T4/T12): Mixed creation, stable digest/generation, and verified retirement."""
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            owner_dir, https_env = _setup_owner(base)
            root = base / 'tenants'
            tenants.billing_init(root, from_owner_model=True, owner_state_dir=owner_dir, offline=True)
            tenants.pay_init(
                root, mode='manual_qr', public_domain='agent.example.org',
                manual_qr_payload='https://qr.alipay.com/fkx-pa202-m', max_active_tenants=4, offline=True,
            )
            tenants.create_tenant(root, 'alice', grants=['chat'], owner_state_dir=owner_dir, offline_bootstrap=True)
            tenants.billing_enable(root, 'alice', amount=5.0, owner_state_dir=owner_dir, offline=True)
            docker = _BillingApplyDocker(self, root, owner_dir)

            # First apply creates all three bridges with explicit enable_ipv6: false.
            with mock.patch.object(tenants.sys, 'platform', 'linux'), \
                 mock.patch.object(tenants, '_run_cmd', side_effect=docker):
                res1 = tenants.apply_tenants(root, https_env_file=https_env, owner_state_dir=owner_dir, skip_admission_check=True)
            doc1 = json.loads((root / 'generated' / 'compose.tenants.yaml').read_text(encoding='utf-8'))
            for key in ('net_alice', 'billing_egress', 'billing_ingress'):
                self.assertIs(doc1['networks'][key]['enable_ipv6'], False)
            alice_nid = docker.networks['pa-tenant-net-alice']['Id']
            egress_nid = docker.networks[tenants.BILLING_EGRESS_NETWORK_NAME]['Id']
            ingress_nid = docker.networks[tenants.BILLING_INGRESS_NETWORK_NAME]['Id']
            portal_cid = docker.containers[tenants.PAY_PORTAL_CONTAINER_NAME]['Id']
            app1 = tenants.load_applied(root)

            # T4: Second unchanged apply reuses bridges externally AND keeps identical config_digest & generation!
            with mock.patch.object(tenants.sys, 'platform', 'linux'), \
                 mock.patch.object(tenants, '_run_cmd', side_effect=docker):
                res2 = tenants.apply_tenants(root, https_env_file=https_env, owner_state_dir=owner_dir, skip_admission_check=True)
            app2 = tenants.load_applied(root)
            doc2 = json.loads((root / 'generated' / 'compose.tenants.yaml').read_text(encoding='utf-8'))
            self.assertEqual(doc2['networks'], {
                key: {'name': spec['name'], 'external': True} for key, spec in doc1['networks'].items()
            })
            self.assertEqual(app2['config_digest'], app1['config_digest'])
            self.assertEqual(app2['generation'], app1['generation'])
            self.assertEqual(docker.containers[tenants.PAY_PORTAL_CONTAINER_NAME]['Id'], portal_cid)
            self.assertEqual(docker.network_recreate_attempts, [])

            # T3: Add bob -> existing 3 bridges external, ONLY new net_bob managed with enable_ipv6: false!
            tenants.create_tenant(root, 'bob', grants=['chat'], owner_state_dir=owner_dir, offline_bootstrap=True)
            tenants.billing_enable(root, 'bob', amount=5.0, owner_state_dir=owner_dir, offline=True)
            with mock.patch.object(tenants.sys, 'platform', 'linux'), \
                 mock.patch.object(tenants, '_run_cmd', side_effect=docker):
                tenants.apply_tenants(root, https_env_file=https_env, owner_state_dir=owner_dir, skip_admission_check=True)
            doc3 = json.loads((root / 'generated' / 'compose.tenants.yaml').read_text(encoding='utf-8'))
            self.assertTrue(doc3['networks']['net_alice']['external'])
            self.assertTrue(doc3['networks']['billing_egress']['external'])
            self.assertTrue(doc3['networks']['billing_ingress']['external'])
            self.assertNotIn('external', doc3['networks']['net_bob'])
            self.assertIs(doc3['networks']['net_bob']['enable_ipv6'], False)
            self.assertEqual(docker.networks['pa-tenant-net-alice']['Id'], alice_nid)
            self.assertEqual(docker.networks[tenants.BILLING_EGRESS_NETWORK_NAME]['Id'], egress_nid)
            self.assertEqual(docker.networks[tenants.BILLING_INGRESS_NETWORK_NAME]['Id'], ingress_nid)

            # T12: prune only the retired bridge, using the inspected ID.
            bob_id = docker.networks['pa-tenant-net-bob']['Id']
            tenants.set_tenant_status(root, 'bob', 'suspended', offline=True)
            with mock.patch.object(tenants.sys, 'platform', 'linux'), \
                 mock.patch.object(tenants, '_run_cmd', side_effect=docker) as run:
                tenants.apply_tenants(root, https_env_file=https_env, owner_state_dir=owner_dir, skip_admission_check=True)
            self.assertEqual([c.args[0][3] for c in run.call_args_list if c.args[0][1:3] == ['network', 'rm']], [bob_id])
            self.assertEqual(docker.networks[tenants.BILLING_EGRESS_NETWORK_NAME]['Id'], egress_nid)
            self.assertEqual(docker.networks[tenants.BILLING_INGRESS_NETWORK_NAME]['Id'], ingress_nid)
            self.assertNotIn('pa-tenant-net-bob', docker.networks)
            self.assertEqual(docker.networks['pa-tenant-net-alice']['Id'], alice_nid)

            alice = docker.networks['pa-tenant-net-alice']
            clean = dict(alice, Containers={})
            for change in (
                {'Labels': {**alice['Labels'], 'com.docker.compose.project': 'other-project'}},
                {'Labels': {**alice['Labels'], 'com.docker.compose.network': 'net_other'}},
                {'Id': ''}, {'Containers': None}, {'Containers': alice['Containers']}, {'Name': 'pa-tenant-net-bob'},
            ):
                with self.subTest(retirement=change), mock.patch.dict(docker.networks, {alice['Name']: {**clean, **change}}), \
                     mock.patch.object(tenants, '_run_cmd', side_effect=docker) as run:
                    with self.assertRaises(tenants.TenantError):
                        tenants._cleanup_owned_network(alice['Name'])
                    self.assertFalse(any(c.args[0][1:3] == ['network', 'rm'] for c in run.call_args_list))
                    self.assertIn(alice['Name'], docker.networks)
            self.assertEqual(res1['generation'], res2['generation'])

    def test_pa202_targeted_wechat_preserves_verified_bridge(self):
        """PA-202 (T10/T11): Targeted WeChat apply externalizes verified target bridge and fails closed on drift or absence."""
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            owner_dir, https_env = _setup_owner(base)
            root = base / 'operator $tenant'
            tenants.create_tenant(root, 'alice', grants=['chat'], owner_state_dir=owner_dir, offline_bootstrap=True)
            tenants.create_tenant(root, 'bob', grants=['chat'], owner_state_dir=owner_dir, offline_bootstrap=True)
            docker = _ApplyDocker(self, root, owner_dir)
            with mock.patch.object(tenants.sys, 'platform', 'linux'), \
                 mock.patch.object(tenants, '_run_cmd', side_effect=docker):
                tenants.apply_tenants(root, https_env_file=https_env, owner_state_dir=owner_dir, skip_admission_check=True)

            # The peer's invalid bridge must be completely out of scope for targeted apply.
            docker.networks['pa-tenant-net-bob']['Internal'] = True
            alice_nid = docker.networks['pa-tenant-net-alice']['Id']
            docker.networks['pa-tenant-net-alice']['Labels']['com.docker.compose.config-hash'] = 'legacy-hash-alice'
            _configure_tenant_wechat_binding(root, 'alice', owner_id='wx-alice-pa202', bot_id='bot-alice-pa202', bot_token='btok-alice-pa202')

            def check_target(model):
                self.assertEqual(set(model['services']), {'tenant-alice', 'wechat-tenant-alice'})
                self.assertEqual(model['networks'], {'net_alice': {'name': 'pa-tenant-net-alice', 'external': True}})
                model['networks']['net_alice']['ipam'] = {}
                model['services']['tenant-alice']['networks'] = {'net_alice': None}

            docker.edit_tenants_model = check_target
            with mock.patch.object(tenants.sys, 'platform', 'linux'), \
                 mock.patch.object(tenants, '_run_cmd', side_effect=docker) as run:
                res = tenants.apply_single_tenant_wechat(root, 'alice', owner_state_dir=owner_dir, skip_admission_check=True)
            self.assertTrue(res['ok'])
            self.assertEqual({c.args[0][3] for c in run.call_args_list if c.args[0][1:3] == ['network', 'inspect']},
                             {'pa-tenant-net-alice'})
            self.assertEqual(docker.network_recreate_attempts, [])
            self.assertEqual(docker.networks['pa-tenant-net-alice']['Id'], alice_nid)
            sidecar_cid = docker.containers['pa-wechat-tenant-alice']['Id']
            applied = (root / 'applied.json').read_bytes()

            def assert_preserved():
                docker.events.clear()
                with mock.patch.object(tenants.sys, 'platform', 'linux'), \
                     mock.patch.object(tenants, '_run_cmd', side_effect=docker), \
                     mock.patch.object(tenants, 'save_applied', wraps=tenants.save_applied) as save:
                    with self.assertRaises(tenants.TenantError):
                        tenants.apply_single_tenant_wechat(root, 'alice', owner_state_dir=owner_dir, skip_admission_check=True)
                save.assert_not_called()
                self.assertFalse(any(e.startswith(('up ', 'rm ')) for e in docker.events))
                self.assertEqual(docker.containers['pa-wechat-tenant-alice']['Id'], sidecar_cid)
                self.assertEqual((root / 'applied.json').read_bytes(), applied)
                self.assertFalse((root / 'generated' / 'compose.wechat-alice.yaml').exists())

            for service in ('tenant-alice', 'wechat-tenant-alice'):
                for field, value in (
                    ('container_name', 'unrelated'), ('image', 'other:latest'), ('user', '0:0'),
                    ('read_only', False), ('cap_drop', []), ('cap_add', ['NET_ADMIN']),
                    ('privileged', True), ('security_opt', []), ('ports', [{'target': 80}]),
                    ('network_mode', 'host'), ('networks', {'net_bob': None}),
                ):
                    with self.subTest(service=service, field=field):
                        docker.edit_tenants_model = lambda doc: doc['services'][service].update({field: value})
                        assert_preserved()
                for index, change in ((0, {'type': 'volume'}), (0, {'source': str(owner_dir)}),
                                      (1, {'read_only': False}), (1, {'source': str(owner_dir)})):
                    with self.subTest(service=service, mount=index, change=change):
                        docker.edit_tenants_model = lambda doc: doc['services'][service]['volumes'][index].update(change)
                        assert_preserved()

            bridge = docker.networks['pa-tenant-net-alice']
            docker.edit_tenants_model = lambda doc: doc['networks']['net_alice'].update(external=False)
            assert_preserved()
            docker.edit_tenants_model = lambda doc: doc['services'].update(extra={})
            assert_preserved()
            docker.edit_tenants_model = None
            docker.fail_event = 'config tenants'
            assert_preserved()
            backend_net = docker.containers['pa-tenant-alice']['NetworkSettings']['Networks'][bridge['Name']]
            with mock.patch.dict(backend_net, NetworkID='8' * 64):
                assert_preserved()
            with mock.patch.dict(bridge):
                docker.edit_tenants_model = lambda _: bridge.update(Id='1' * 64)
                assert_preserved()
            docker.edit_tenants_model = None
            with mock.patch.dict(bridge['Containers'], peer={'Name': 'pa-tenant-bob'}):
                assert_preserved()
            with mock.patch.dict(bridge, EnableIPv6=True):
                assert_preserved()
            del docker.networks['pa-tenant-net-alice']
            assert_preserved()
            self.assertIn('alice', tenants.load_applied(root)['active_wechat_tenants'])

    def test_pa202_new_tenant_network_verified_before_routing(self):
        """T14: first creation must verify the resulting Docker bridge before Caddy or WeChat starts."""
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            owner, env = _setup_owner(base)
            root = base / 'operator $tenant'
            tenants.create_tenant(root, 'alice', grants=['chat'], owner_state_dir=owner, offline_bootstrap=True)
            _configure_tenant_wechat_binding(root, 'alice', owner_id='wx-alice', bot_id='bot-alice', bot_token='btok-alice')
            for field, change in (
                ('internal', lambda n: n.update(Internal=True)),
                ('project', lambda n: n['Labels'].update({'com.docker.compose.project': 'foreign'})),
                ('missing_key', lambda n: n['Labels'].pop('com.docker.compose.network')),
                ('ipv4', lambda n: n.update(EnableIPv4=False)),
                ('ipv6', lambda n: n.pop('EnableIPv6')),
                ('endpoint', lambda n: n['Containers']['pa-tenant-alice'].update(IPv6Address='fd00::2/64')),
                ('id', lambda n: n.update(Id='7' * 64)),
            ):
                docker = _ApplyDocker(self, root, owner)
                docker.edit_inspection = lambda kind, name, record: change(record) if kind == 'network' else None
                with self.subTest(field=field), mock.patch.object(tenants.sys, 'platform', 'linux'), \
                     mock.patch.object(tenants, '_run_cmd', side_effect=docker):
                    with self.assertRaisesRegex(tenants.TenantError, '隔离配置'):
                        tenants.apply_tenants(root, https_env_file=env, owner_state_dir=owner, skip_admission_check=True)
                    self.assertIn('up tenants', docker.events)
                    self.assertNotIn('up wechat', docker.events)
                    self.assertIsNone(docker.gateway)

            root = base / 'pay-only'
            tenants.billing_init(root, from_owner_model=True, owner_state_dir=owner, offline=True)
            tenants.pay_init(
                root, mode='manual_qr', public_domain='agent.example.org',
                manual_qr_payload='https://qr.alipay.com/fkx-pa202-egress', max_active_tenants=4, offline=True,
            )
            # A newly created egress bridge without a Docker allocation must not reach Caddy.
            broken = _BillingApplyDocker(self, root, owner)

            def missing_allocation(cmd, **kwargs):
                result = broken(cmd, **kwargs)
                if 'up' in cmd and tenants.BILLING_EGRESS_NETWORK_NAME in broken.networks:
                    broken.networks[tenants.BILLING_EGRESS_NETWORK_NAME]['IPAM']['Config'] = []
                return result

            with mock.patch.object(tenants.sys, 'platform', 'linux'), \
                 mock.patch.object(tenants, '_run_cmd', side_effect=missing_allocation):
                with self.assertRaisesRegex(tenants.TenantError, r'IPAM\.Config'):
                    tenants.apply_tenants(root, https_env_file=env, owner_state_dir=owner, skip_admission_check=True)
            self.assertIsNone(broken.gateway)
            self.assertIsNotNone(tenants.load_applied(root)['in_progress_generation'])


    def test_legacy_billing_upgrade_preserves_effective_portal_image(self):
        """P0-4: Legacy billing_upgrade on pay-enabled registry materializes portal_image BEFORE updating billing image."""
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            owner_dir, https_env = _setup_owner(base)
            root = base / 'tenants'
            tenants.billing_init(root, from_owner_model=True, owner_state_dir=owner_dir, offline=True)
            tenants.pay_init(
                root, mode='manual_qr', public_domain='agent.example.org',
                manual_qr_payload='https://qr.alipay.com/fkx-p04', max_active_tenants=4, offline=True,
            )
            # Simulate legacy registry where billing.image is pinned old digest and portal_image was NOT yet set!
            old_digest = 'sha256:' + '1' * 64
            new_digest = 'sha256:' + '2' * 64
            reg = tenants.load_registry(root)
            reg['billing']['image'] = old_digest
            reg['billing'].pop('portal_image', None)
            reg['billing'].pop('portal_previous_image', None)
            tenants.save_registry(root, reg)

            docker = _BillingApplyDocker(self, root, owner_dir)
            docker.image_id = new_digest
            with mock.patch.object(tenants.sys, 'platform', 'linux'),                  mock.patch.object(tenants, '_run_cmd', side_effect=docker):
                res = tenants.billing_upgrade(root, image='open-personal-agent:local')
            self.assertEqual(res['image'], new_digest)
            self.assertEqual(res['previous_image'], old_digest)
            after = tenants.load_registry(root)['billing']
            # Gateway moved to new_digest while portal stayed pinned at old_digest!
            self.assertEqual(after['image'], new_digest)
            self.assertEqual(after['portal_image'], old_digest)
            self.assertEqual(tenants._effective_portal_image(after), old_digest)

    def test_billing_backup_requires_consistent_restorable_config(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            owner, _ = _setup_owner(base)
            root, dest = base / 'tenants', base / 'backup'
            tenants.billing_init(root, from_owner_model=True, owner_state_dir=owner, offline=True)
            tenants.pay_init(root, mode='manual_qr', public_domain='agent.example.org',
                             manual_qr_payload='https://qr.alipay.com/fkx-backup', max_active_tenants=4, offline=True)
            bdir = tenants.billing_state_dir(root)
            upstream = tenants.billing_private_dir(root) / 'upstream.json'
            for path in (upstream, bdir / 'claim_seal.key', bdir / 'alipay.json', bdir / 'plans.json'):
                with self.subTest(missing=path.name):
                    saved = path.rename(base / 'saved')
                    with self.assertRaises(tenants.TenantError):
                        tenants.billing_backup(root, dest, offline=True)
                    self.assertFalse(dest.exists())
                    saved.rename(path)
            _write_private(bdir / 'upstream.json', '{}')
            with self.assertRaisesRegex(tenants.TenantError, '冲突'):
                tenants.billing_backup(root, dest, offline=True)
            self.assertFalse(dest.exists())
            upstream.replace(bdir / 'upstream.json')
            tenants.billing_backup(root, dest, offline=True)
            self.assertEqual((dest / 'billing-private/upstream.json').read_bytes(), (bdir / 'upstream.json').read_bytes())

    def test_legacy_billing_reinit_and_same_image_portal_upgrade(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            owner_dir, _ = _setup_owner(base)
            root = base / 'tenants'
            v1, v2, prior = ('sha256:' + c * 64 for c in '123')
            tenants.billing_init(root, from_owner_model=True, owner_state_dir=owner_dir, image=v1, offline=True)
            tenants.pay_init(
                root, mode='manual_qr', public_domain='agent.example.org',
                manual_qr_payload='https://qr.alipay.com/fkx-reinit', max_active_tenants=4, offline=True,
            )
            legacy = tenants.load_registry(root)
            legacy['billing'].pop('portal_image')
            legacy['billing'].pop('portal_previous_image')
            with self.subTest(action='billing-init'):
                tenants.save_registry(root, legacy)
                tenants.billing_init(root, from_owner_model=True, owner_state_dir=owner_dir, image=v2, offline=True)
                cfg = tenants.load_registry(root)['billing']
                self.assertEqual((cfg['image'], cfg['previous_image']), (v2, v1))
                self.assertEqual((cfg['portal_image'], cfg['portal_previous_image']), (v1, ''))
            for previous in ('', prior):
                with self.subTest(action='pay-upgrade', previous=previous):
                    legacy['billing']['portal_previous_image'] = previous
                    tenants.save_registry(root, legacy)
                    result = tenants.pay_upgrade(root, image=v1, offline=True)
                    cfg = tenants.load_registry(root)['billing']
                    self.assertEqual((cfg['portal_image'], cfg['portal_previous_image']), (v1, previous))
                    self.assertFalse(result['changed'])
                    self.assertFalse(result['apply_required'])
                    if previous:
                        self.assertEqual(tenants.pay_upgrade(root, rollback=True)['image'], previous)
                    else:
                        with self.assertRaises(tenants.TenantError):
                            tenants.pay_upgrade(root, rollback=True)

    def test_portal_rollback_restores_previous_digest_and_post_upgrade_orders(self):
        """Portal upgrade + rollback restores the exact previous portal digest while retaining post-upgrade orders."""
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            owner_dir, https_env = _setup_owner(base)
            root = base / 'tenants'
            tenants.billing_init(root, from_owner_model=True, owner_state_dir=owner_dir, offline=True)
            tenants.pay_init(
                root, mode='manual_qr', public_domain='agent.example.org',
                manual_qr_payload='https://qr.alipay.com/fkx-rb', max_active_tenants=4, offline=True,
            )
            docker = _BillingApplyDocker(self, root, owner_dir)
            digest_v1 = 'sha256:' + 'a' * 64
            digest_v2 = 'sha256:' + 'b' * 64
            digest_v3 = 'sha256:' + 'c' * 64
            docker.image_id = digest_v1
            with mock.patch.object(tenants.sys, 'platform', 'linux'),                  mock.patch.object(tenants, '_run_cmd', side_effect=docker):
                tenants.apply_tenants(root, https_env_file=https_env, owner_state_dir=owner_dir, skip_admission_check=True)
                # Upgrade gateway to v2 (portal stays v1!), then upgrade portal to v3
                docker.image_id = digest_v2
                tenants.billing_upgrade(root, image='open-personal-agent:gw-v2')
                docker.image_id = digest_v3
                tenants.pay_upgrade(root, image='open-personal-agent:portal-v3')
                tenants.apply_tenants(root, https_env_file=https_env, owner_state_dir=owner_dir, skip_admission_check=True)
                self.assertEqual(docker.containers[tenants.PAY_PORTAL_CONTAINER_NAME]['Config']['Image'], digest_v3)
                self.assertEqual(docker.containers[tenants.BILLING_CONTAINER_NAME]['Config']['Image'], digest_v2)

                # Record a post-upgrade payment order in billing.sqlite3
                bstore = bg.BillingStore(tenants.billing_state_dir(root))
                pstore = pstore_mod.PaymentStore(bstore)
                pstore.sync_capacity(current_tenant_ids=[], max_active_tenants=4, ram_available_mib=2048, provisioner_enabled=True)
                ord_post, sec_post = pstore.create_order(order_type='new_tenant', plan_id='starter-30d', client_ip='192.0.2.88')

                # Roll back portal ONLY -> restores digest_v1 (NOT digest_v2!) and preserves post-upgrade order!
                rb = tenants.pay_upgrade(root, rollback=True)
                self.assertTrue(rb['rollback'])
                self.assertEqual(rb['image'], digest_v1)
                tenants.apply_tenants(root, https_env_file=https_env, owner_state_dir=owner_dir, skip_admission_check=True)
                self.assertEqual(docker.containers[tenants.PAY_PORTAL_CONTAINER_NAME]['Config']['Image'], digest_v1)
                self.assertEqual(docker.containers[tenants.BILLING_CONTAINER_NAME]['Config']['Image'], digest_v2)
                self.assertEqual(pstore.get_order_for_client(ord_post['order_id'], order_secret=sec_post)['order_id'], ord_post['order_id'])

    def test_legacy_payment_cutover_does_not_route_unverified_new_tenant(self):
        """During intermediate legacy .10 -> .11 Caddy cutover, new unstarted/unverified tenants MUST NOT be routed."""
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            owner_dir, https_env = _setup_owner(base)
            root = base / 'tenants'
            tenants.billing_init(root, from_owner_model=True, owner_state_dir=owner_dir, offline=True)
            tenants.pay_init(
                root, mode='manual_qr', public_domain='agent.example.org',
                manual_qr_payload='https://qr.alipay.com/fkx-cutover', max_active_tenants=4, offline=True,
            )
            tenants.create_tenant(root, 'alice', grants=['chat'], owner_state_dir=owner_dir, offline_bootstrap=True)
            tenants.billing_enable(root, 'alice', amount=5.0, owner_state_dir=owner_dir, offline=True)
            docker = _BillingApplyDocker(self, root, owner_dir)
            with mock.patch.object(tenants.sys, 'platform', 'linux'),                  mock.patch.object(tenants, '_run_cmd', side_effect=docker):
                tenants.apply_tenants(root, https_env_file=https_env, owner_state_dir=owner_dir, skip_admission_check=True)

            # Simulate legacy .10 billing container AND add a brand-new tenant bob that has NOT started yet!
            del docker.containers[tenants.PAY_PORTAL_CONTAINER_NAME]
            docker.networks[tenants.BILLING_INGRESS_NETWORK_NAME]['Containers'].pop(tenants.PAY_PORTAL_CONTAINER_NAME, None)
            docker.networks[tenants.BILLING_INGRESS_NETWORK_NAME]['Containers'][tenants.BILLING_CONTAINER_NAME] = {'Name': tenants.BILLING_CONTAINER_NAME}
            docker.containers[tenants.BILLING_CONTAINER_NAME]['NetworkSettings']['Networks'][tenants.BILLING_INGRESS_NETWORK_NAME] = {
                'Aliases': [tenants.BILLING_PAY_ALIAS], 'IPAddress': '172.29.250.10',
            }
            tenants.create_tenant(root, 'bob', grants=['chat'], owner_state_dir=owner_dir, offline_bootstrap=True)
            tenants.billing_enable(root, 'bob', amount=5.0, owner_state_dir=owner_dir, offline=True)

            reload_caddy_snapshots: list[str] = []
            orig_call = docker.__call__
            def spy_docker(cmd, **kw):
                if cmd[1:3] == ['exec', docker.gateway_name] and '--config' in cmd:
                    cfg_file = Path(cmd[cmd.index('--config') + 1]).name
                    reload_caddy_snapshots.append((root / 'generated' / cfg_file).read_text(encoding='utf-8'))
                return orig_call(cmd, **kw)

            with mock.patch.object(tenants.sys, 'platform', 'linux'),                  mock.patch.object(tenants, '_run_cmd', side_effect=spy_docker):
                tenants.apply_tenants(root, https_env_file=https_env, owner_state_dir=owner_dir, skip_admission_check=True)

            # First Caddy reload is the intermediate portal cutover -> MUST route alice ONLY, NEVER unstarted bob!
            self.assertGreaterEqual(len(reload_caddy_snapshots), 2)
            self.assertIn('reverse_proxy tenant-alice:8765', reload_caddy_snapshots[0])
            self.assertNotIn('tenant-bob', reload_caddy_snapshots[0])
            # Final Caddy reload AFTER bob is healthy routes BOTH alice and bob!
            self.assertIn('reverse_proxy tenant-alice:8765', reload_caddy_snapshots[-1])
            self.assertIn('reverse_proxy tenant-bob:8765', reload_caddy_snapshots[-1])

    def test_public_owner_project_and_legacy_owner_project_identity(self):
        """Public defaults use open-personal-agent while owner IPC accepts both open-personal-agent and legacy personal-agent and rejects ambiguity/spoofing."""
        self.assertEqual(tenants.DEFAULT_OWNER_PROJECT, 'open-personal-agent')
        self.assertEqual(tenants.DEFAULT_OWNER_NETWORK, 'open-personal-agent_default')
        self.assertEqual(tenants.DEFAULT_BACKEND_IMAGE, 'open-personal-agent:local')
        self.assertEqual(tenants.ALLOWED_OWNER_PROJECTS, frozenset({'open-personal-agent', 'personal-agent'}))
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            owner_dir, _ = _setup_owner(base)
            owner_rt = str((owner_dir / 'runtime').resolve())
            cid_pub = '1' * 64
            cid_leg = '2' * 64

            def _make_inspect(cid: str, proj: str) -> str:
                return json.dumps([{
                    'Id': cid,
                    'State': {'Running': True},
                    'Config': {'Labels': {'com.docker.compose.project': proj, 'com.docker.compose.service': 'backend'}},
                    'Mounts': [{'Type': 'bind', 'Source': owner_rt, 'Destination': '/data/runtime', 'RW': True}],
                }])

            # 1) Public project container alone succeeds
            def only_public(cmd, **kw):
                if cmd[-1] == 'open-personal-agent-backend-1':
                    return CompletedProcess(cmd, 0, _make_inspect(cid_pub, 'open-personal-agent'), '')
                return CompletedProcess(cmd, 1, '', 'No such container')

            with mock.patch.object(tenants, '_run_cmd', side_effect=only_public):
                self.assertEqual(tenants._resolve_verified_owner_backend_cid(owner_dir), cid_pub)

            # 2) Legacy project container alone succeeds
            def only_legacy(cmd, **kw):
                if cmd[-1] == 'personal-agent-backend-1':
                    return CompletedProcess(cmd, 0, _make_inspect(cid_leg, 'personal-agent'), '')
                return CompletedProcess(cmd, 1, '', 'No such container')

            with mock.patch.object(tenants, '_run_cmd', side_effect=only_legacy):
                self.assertEqual(tenants._resolve_verified_owner_backend_cid(owner_dir), cid_leg)

            # 3) Ambiguous (BOTH running simultaneously) fails closed!
            def both_running(cmd, **kw):
                if cmd[-1] == 'open-personal-agent-backend-1':
                    return CompletedProcess(cmd, 0, _make_inspect(cid_pub, 'open-personal-agent'), '')
                return CompletedProcess(cmd, 0, _make_inspect(cid_leg, 'personal-agent'), '')

            with mock.patch.object(tenants, '_run_cmd', side_effect=both_running):
                with self.assertRaisesRegex(tenants.TenantError, '多个'):
                    tenants._resolve_verified_owner_backend_cid(owner_dir)

            # 4) Cross-project spoof (open-personal-agent container claiming personal-agent label) fails closed!
            def cross_spoof(cmd, **kw):
                if cmd[-1] == 'open-personal-agent-backend-1':
                    return CompletedProcess(cmd, 0, _make_inspect(cid_pub, 'personal-agent'), '')
                return CompletedProcess(cmd, 1, '', 'No such container')

            with mock.patch.object(tenants, '_run_cmd', side_effect=cross_spoof):
                with self.assertRaises(tenants.TenantError):
                    tenants._resolve_verified_owner_backend_cid(owner_dir)

if __name__ == '__main__':
    unittest.main()
