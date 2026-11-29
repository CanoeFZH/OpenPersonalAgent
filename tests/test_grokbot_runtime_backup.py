"""Credential discovery and restore checks for the optional GrokBot integration."""
import io
import json
import os
from pathlib import Path
import secrets
import tempfile
import unittest

from ops import cloud_backup, cloud_state, harness_services
from server.http_server import Application, provision_mcp_token
from server.mcp_server import ALL_GRANTS, load_mcp_policy


class GrokbotRuntimeBackupTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.runtime = self.root / 'runtime'
        self.runtime.mkdir()

    def test_token_provision_and_boot_reject_unreadable_config(self):
        for name, limit in [('harnesses.json', 256 * 1024), ('gemini_api.json', 64 * 1024)]:
            config = self.runtime / name
            # Pad valid JSON so this case exercises the byte limit independently of syntax.
            spec = {'token_file': 'service.token'}
            valid = json.dumps({'targets': {'grokbot-local': spec}} if name == 'harnesses.json' else spec)
            target = self.root / 'valid-config'
            target.write_text(valid)
            for condition in ('malformed', 'oversize', 'symlink', 'dangling', 'directory', 'fifo'):
                with self.subTest(config=name, condition=condition):
                    if condition == 'malformed':
                        config.write_bytes(b'{')
                    elif condition == 'oversize':
                        config.write_bytes(valid.encode().ljust(limit + 1))
                    elif condition in ('symlink', 'dangling'):
                        config.symlink_to(target if condition == 'symlink' else self.root / 'absent')
                    elif condition == 'directory':
                        config.mkdir()
                    else:
                        os.mkfifo(config)
                    with self.assertRaisesRegex(ValueError, name):
                        provision_mcp_token(self.runtime)
                    token_path = self.runtime / 'mcp.token'
                    self.assertFalse(token_path.exists())
                    token_path.write_text(secrets.token_urlsafe(32))
                    token_path.chmod(0o600)
                    with self.assertRaisesRegex(ValueError, name):
                        Application(self.runtime, demo=True)
                    self.assertFalse((self.runtime / 'state.sqlite3').exists())
                    token_path.unlink()
                    if condition == 'directory':
                        config.rmdir()
                    else:
                        config.unlink()

    def test_ambiguous_and_nonstandard_config_json_is_rejected(self):
        app = Application(self.runtime, demo=True)
        app.close()
        (self.runtime / 'service.token').write_text(secrets.token_urlsafe(32))
        for name in ('harnesses.json', 'gemini_api.json'):
            config = self.runtime / name
            for field in ('"unused": NaN', '"unused": Infinity', '"unused": -Infinity', '"token_file": "mcp.token"'):
                with self.subTest(name=name, field=field):
                    spec = '{' + field + ', "token_file": "service.token"}'
                    config.write_text('{"targets": {"grokbot-local": ' + spec + '}}' if name == 'harnesses.json' else spec)
                    with self.assertRaisesRegex(ValueError, name):
                        provision_mcp_token(self.runtime)
                    with self.assertRaisesRegex(ValueError, name):
                        Application(self.runtime, mcp_token=secrets.token_urlsafe(32))
                    with self.assertRaisesRegex(cloud_backup.BackupError, name):
                        self._capture()
            config.unlink()
        (self.runtime / 'mcp_policy.json').write_text('{"grants": [], "grants": ["chat"]}')
        with self.assertRaisesRegex(ValueError, 'mcp_policy'):
            load_mcp_policy(self.runtime, env={})
        with self.assertRaisesRegex(cloud_backup.BackupError, 'mcp_policy'):
            self._capture()

    def test_nested_service_token_is_checked_when_mcp_token_is_explicit(self):
        creds = self.runtime / 'credentials'
        creds.mkdir()
        token = secrets.token_urlsafe(32)
        (creds / 'custom.token').write_text(token)
        (self.runtime / 'gemini_api.json').write_text(json.dumps({'token_file': 'credentials/custom.token'}))
        with self.assertRaisesRegex(ValueError, 'mcp.token'):
            Application(self.runtime, mcp_token=token)

    def _capture(self):
        return cloud_backup.capture_hot_consistent_stage(
            self.runtime, None, self.root / 'stages', update_lock_path=None, min_free_bytes=1024,
        )

    def test_manifest_and_drill_use_staged_harness_and_db_secrets(self):
        app = Application(self.runtime, demo=True)
        try:
            app.store.register_im_connector('telegram', platform='telegram', display_name='Telegram')
        finally:
            app.close()
        expected = ['TELEGRAM_BOT_TOKEN']
        for has_harness in (False, True):
            with self.subTest(has_harness=has_harness):
                if has_harness:
                    (self.runtime / 'service.token').write_text(secrets.token_urlsafe(32))
                    (self.runtime / 'harnesses.json').write_text(json.dumps({
                        'targets': {'grokbot-local': {'token_file': 'service.token'}},
                    }))
                    expected = ['GROKBOT_API_KEY', 'TELEGRAM_BOT_TOKEN']
                _, _, manifest, report = self._capture()
                self.assertEqual(manifest['env_secrets_to_reprovision'], expected)
                self.assertEqual(report['env_secrets_to_reprovision'], expected)

    def test_offline_migration_preserves_registered_service_tokens(self):
        creds = self.root / 'credentials'
        creds.mkdir()
        wechat = self.root / 'wechat'
        wechat.mkdir()
        (wechat / 'state.json').write_text(json.dumps({
            'version': 1, 'account': {'bot_id': 'bot', 'owner_id': 'owner',
                                      'bot_token': secrets.token_urlsafe(32), 'baseurl': 'https://example.org'},
            'inbox': {}, 'outbox': {}, 'contexts': {}, 'cursor': '',
        }))
        harness_services.initialize('local', self.runtime, creds)
        harness_services.enable_gemini_api_client('local', self.runtime, creds)
        _, mcp_token, _ = provision_mcp_token(self.runtime)
        app = Application(self.runtime)
        app.close()
        snapshot = self.root / 'snapshot'
        cloud_state.snapshot(self.runtime, wechat, snapshot)
        archive = io.BytesIO()
        cloud_state.emit(snapshot, archive)
        archive.seek(0)
        restored = self.root / 'received'
        cloud_state.receive(archive, restored)
        migrated = Application(restored / 'runtime')
        try:
            self.assertEqual(migrated.mcp_token, mcp_token)
            _, token = migrated.gemini_api._endpoint()
            self.assertEqual(token, (creds / 'gemini.token').read_text().strip())
            _, grok_token = migrated.harnesses.endpoint('grokbot-local')
            self.assertEqual(grok_token, (self.runtime / 'grokbot-local.token').read_text().strip())
        finally:
            migrated.close()

        # Match file hashes after removing the credential so the verifier must
        # discover the broken registration from gemini_api.json itself.
        (snapshot / 'runtime/gemini-api.token').unlink()
        manifest_path = snapshot / cloud_state.MANIFEST
        manifest = json.loads(manifest_path.read_text())
        del manifest['files']['runtime/gemini-api.token']
        manifest_path.write_text(json.dumps(manifest))
        with self.assertRaisesRegex(ValueError, '缺少配置引用'):
            cloud_state.verify(snapshot)

        token_path = self.runtime / 'gemini-api.token'
        hard_link = self.root / 'another-credential'
        os.link(token_path, hard_link)
        with self.assertRaisesRegex(ValueError, '硬链接'):
            cloud_state.snapshot(self.runtime, wechat, self.root / 'linked')
        hard_link.unlink()

        custom = 'operator-custom.token'
        (self.runtime / custom).write_text(secrets.token_urlsafe(32))
        (self.runtime / 'gemini_api.json').write_text(json.dumps({'token_file': custom}))
        rejected = self.root / 'unsupported'
        with self.assertRaisesRegex(ValueError, '迁移白名单'):
            cloud_state.snapshot(self.runtime, wechat, rejected)
        self.assertFalse(rejected.exists())

    def test_restore_drill_and_runtime_enforce_same_policy(self):
        good = {
            'grants': sorted(ALL_GRANTS),
            'allowed_origins': ['https://EXAMPLE.org:443', 'http://[::1]:8080/', 'https://localhost'],
            'max_concurrency': 16,
            'allow_admin_access': False,
            'external_model_target': 'default',
        }
        policy_name = 'mcp_policy.json'
        (self.runtime / policy_name).write_text(json.dumps(good))
        app = Application(self.runtime, demo=True)
        app.close()
        stage, _, manifest, report = self._capture()
        self.assertTrue(report['ok'])
        staged_file = stage / 'runtime' / policy_name
        for broken in (
            {'grants': 'chat'}, {'grants': ['unknown']}, {'grants': [None]},
            {'allowed_origins': 'https://example.org'}, {'allowed_origins': [1]},
            {'allowed_origins': ['https://example.org/path']}, {'allowed_origins': ['https://example.org:65536']},
            {'allowed_origins': ['https://[::1]suffix.example']},
            {'allow_admin_access': 1}, {'max_concurrency': 0}, {'max_concurrency': 17},
            {'max_concurrency': True}, {'external_model_target': 7}, {'external_model_target': None},
            {'external_model_target': ''}, {'external_model_target': 'two targets'}, {'unknown': 'field'},
        ):
            with self.subTest(policy=broken):
                staged_file.write_text(json.dumps(dict(good, **broken)))
                manifest['files']['runtime/' + policy_name], _ = cloud_backup.sha256_and_size(staged_file)
                (stage / cloud_backup.MANIFEST_NAME).write_text(json.dumps(manifest))
                with self.assertRaisesRegex(cloud_backup.BackupError, policy_name):
                    cloud_backup.verify_staged_state(stage)
                with self.assertRaises(ValueError):
                    load_mcp_policy(staged_file.parent, env={})
