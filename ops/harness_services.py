"""Configure private harness services on this host. All cloud operations run on the cloud host."""
import argparse
from datetime import datetime, timezone
import fcntl
import getpass
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from ops import agy_cli_adapter
from server.harnesses import TARGETS, HarnessError, validate_origin
from server.gemini_proxy import GEMINI_MODEL_RE, private_bytes, private_text
from server.bedrock_protocol import (
    DEFAULT_MODEL as BEDROCK_DEFAULT_MODEL,
    DEFAULT_REGION as BEDROCK_DEFAULT_REGION,
    valid_model as valid_bedrock_model,
    valid_region as valid_bedrock_region,
)

PORTS = {'codex': 8781, 'deepseekharness': 8782, 'cc': 8783, 'antigravity': 8785, 'grokbot': 8786}
KEYS = {
    'codex': 'CODEX_API_KEY',
    'deepseekharness': 'DEEPSEEK_API_KEY',
    'cc': 'ANTHROPIC_API_KEY',
    'antigravity': 'GEMINI_API_KEY',
    'grokbot': 'GROKBOT_API_KEY',
}
GROKBOT_ENV_KEYS = (
    'GROKBOT_API_KEY',
    'PA_GROKBOT_BASE_URL',
    'PA_GROKBOT_API_BACKEND',
    'PA_GROKBOT_MODEL',
    'PA_GROKBOT_AUTH_HEADER',
    'PA_GROKBOT_ALLOW_LOOPBACK_HTTP',
    'PA_GROKBOT_CONFIG',
    'PA_GROKBOT_EXTRA_HEADERS',
    'PA_GROKBOT_MAX_TOKENS',
)
PROVIDERS = ('native', 'gemini', 'deepseek', 'bedrock')
ANTIGRAVITY_MODES = ('sdk', 'oauth')


def _read_compose_env(path):
    values = {}
    if not path.exists() and not path.is_symlink():
        return values
    if path.is_symlink() or not path.is_file():
        raise ValueError('compose.env 中的模式配置无效。')
    # Read raw bytes without Python universal-newline translation so bare '\r'
    # inside a value (e.g. `PA_AGY_BIN=/usr/bin/true\rarchived`) is NEVER split into '\n',
    # while stripping a single '\r' immediately preceding '\n' so valid CRLF files round-trip cleanly.
    try:
        raw = path.read_bytes().decode('utf-8')
    except UnicodeDecodeError as exc:
        raise ValueError('compose.env 编码无效。') from exc
    parts = raw.split('\n')
    for idx, line in enumerate(parts):
        if idx < len(parts) - 1 and line.endswith('\r'):
            line = line[:-1]
        # Fail closed on ANY remaining bare '\r', ASCII control chars, or Unicode line separators.
        if any(ord(ch) < 32 or ord(ch) == 127 or ch in '\x85\u2028\u2029' for ch in line):
            raise ValueError('compose.env 包含非法控制或换行字符。')
        if '=' in line:
            k, v = line.split('=', 1)
            # Preserve exact raw value (no `.strip()`), so trailing whitespace in saved config is never truncated.
            values[k.strip(' \t')] = v
    mode = values.get('PA_ANTIGRAVITY_MODE')
    if mode and mode not in ANTIGRAVITY_MODES:
        raise ValueError('compose.env 中的模式配置无效。')
    saved_bin = values.get('PA_AGY_BIN')
    if saved_bin and not agy_cli_adapter.SAFE_BIN_PATH_RE.fullmatch(saved_bin):
        raise ValueError(agy_cli_adapter.HEALTH_ERR_NO_BIN)
    saved_model = values.get('PA_AGY_MODEL')
    if saved_model and not agy_cli_adapter.MODEL_ID_RE.fullmatch(saved_model):
        raise ValueError('Antigravity 模型标识格式无效。')
    saved_effort = values.get('PA_AGY_EFFORT')
    if saved_effort and not agy_cli_adapter.EFFORT_RE.fullmatch(saved_effort):
        raise ValueError('Antigravity 推理档位格式无效。')
    return values


def _render_cloud_compose_env(runtime, credentials, *, mode=None, agy_bin=None, model=None, effort=None, clear_model=False, clear_effort=False):
    env_path = credentials / 'compose.env'
    existing = _read_compose_env(env_path)
    eff_runtime = str(runtime) if runtime is not None else existing.get('PA_RUNTIME_DIR', '')
    eff_mode = mode if mode is not None else (existing.get('PA_ANTIGRAVITY_MODE') or 'sdk')
    if eff_mode not in ANTIGRAVITY_MODES:
        eff_mode = 'sdk'
    eff_bin = agy_bin if agy_bin is not None else existing.get('PA_AGY_BIN', '')
    eff_model = '' if clear_model else (model if model is not None else existing.get('PA_AGY_MODEL', ''))
    eff_effort = '' if clear_effort else (effort if effort is not None else existing.get('PA_AGY_EFFORT', ''))
    lines = []
    if eff_runtime:
        lines.append(f'PA_RUNTIME_DIR={eff_runtime}')
    lines.extend([
        f'PA_HARNESS_DIR={credentials}',
        f'PA_UID={os.getuid()}',
        f'PA_GID={os.getgid()}',
        f'PA_ANTIGRAVITY_MODE={eff_mode}',
    ])
    if eff_bin:
        lines.append(f'PA_AGY_BIN={eff_bin}')
    if eff_model:
        lines.append(f'PA_AGY_MODEL={eff_model}')
    if eff_effort:
        lines.append(f'PA_AGY_EFFORT={eff_effort}')
    return '\n'.join(lines) + '\n'


def _write_cloud_compose_env(runtime, credentials, *, agy_bin=None):
    env_path = credentials / 'compose.env'
    rendered = _render_cloud_compose_env(runtime, credentials, agy_bin=agy_bin)
    if env_path.is_file() and not env_path.is_symlink():
        try:
            if env_path.read_bytes().decode('utf-8') == rendered:
                return
        except (OSError, UnicodeDecodeError):
            pass
    private_write(env_path, rendered)


def configured_antigravity_mode(credentials):
    """Read Antigravity mode, binary, model, and effort from the single atomic `compose.env` file."""
    env_path = credentials / 'compose.env'
    if not env_path.exists() and not env_path.is_symlink():
        return {'mode': 'sdk'}
    if env_path.is_symlink() or not env_path.is_file():
        raise ValueError('compose.env 中的模式配置无效。')
    vals = _read_compose_env(env_path)
    mode = vals.get('PA_ANTIGRAVITY_MODE') or 'sdk'
    if mode not in ANTIGRAVITY_MODES:
        raise ValueError('compose.env 中的模式配置无效。')
    result = {'mode': mode}
    if vals.get('PA_AGY_BIN'):
        result['agy_bin'] = vals['PA_AGY_BIN']
    if mode == 'oauth':
        if vals.get('PA_AGY_MODEL'):
            result['model'] = vals['PA_AGY_MODEL']
        if vals.get('PA_AGY_EFFORT'):
            result['effort'] = vals['PA_AGY_EFFORT']
    return result


def _ensure_agy_home_layout(credentials):
    agy_home = credentials / 'agy-home'
    for directory in (
        agy_home,
        agy_home / '.gemini',
        agy_home / '.gemini/antigravity-cli',
        agy_home / '.gemini/config',
        agy_home / '.config',
        agy_home / '.pa-lock',
    ):
        if directory.is_symlink():
            raise ValueError('Antigravity OAuth 目录不能经过符号链接。')
        directory.mkdir(mode=0o700, exist_ok=True)
        os.chmod(directory, 0o700)
    settings_dst = agy_home / '.gemini/antigravity-cli/settings.json'
    if settings_dst.is_symlink():
        raise ValueError('Antigravity OAuth 策略路径不能经过符号链接。')
    template = ROOT / 'ops/agy_oauth_settings.json'
    if not settings_dst.exists():
        data = template.read_bytes()
        with tempfile.NamedTemporaryFile(mode='wb', dir=settings_dst.parent, delete=False) as stream:
            try:
                stream.write(data)
                stream.flush()
                os.chmod(stream.name, 0o444)
                os.replace(stream.name, settings_dst)
            finally:
                Path(stream.name).unlink(missing_ok=True)
    return agy_home


def _validate_antigravity_mode_inputs(credentials, mode, *, location='cloud', agy_bin=None, model=None, effort=None):
    if mode not in ANTIGRAVITY_MODES:
        raise ValueError('Antigravity 模式仅支持 sdk 或 oauth。')
    if mode == 'oauth' and location != 'cloud':
        raise ValueError('Antigravity OAuth 模式需要容器只读策略挂载隔离，请使用 --location cloud 部署。')
    if mode == 'sdk' and any(v is not None for v in (agy_bin, model, effort)):
        raise ValueError('sdk 模式不接受 --agy-bin、--model 或 --effort 参数。')
    if mode == 'oauth':
        if agy_bin is not None:
            bin_err = agy_cli_adapter.validate_agy_binary(agy_bin)
            if bin_err:
                raise ValueError(bin_err)
        if model is not None and model != '' and not agy_cli_adapter.MODEL_ID_RE.fullmatch(model):
            raise ValueError('Antigravity 模型标识格式无效。')
        if effort is not None and effort != '' and not agy_cli_adapter.EFFORT_RE.fullmatch(effort):
            raise ValueError('Antigravity 推理档位格式无效。')
        if credentials is not None:
            previous = configured_antigravity_mode(credentials)
            existing = _read_compose_env(credentials / 'compose.env')
            chosen_bin = agy_bin or previous.get('agy_bin')
            if not chosen_bin:
                raise ValueError('启用 Antigravity OAuth 模式需要通过 --agy-bin 指定受信任的 agy 绝对路径。')
            bin_err = agy_cli_adapter.validate_agy_binary(chosen_bin)
            if bin_err:
                raise ValueError(bin_err)
            eff_model = '' if model == '' else (model if model is not None else existing.get('PA_AGY_MODEL', ''))
            if eff_model and not agy_cli_adapter.MODEL_ID_RE.fullmatch(eff_model):
                raise ValueError('Antigravity 模型标识格式无效。')
            eff_effort = '' if effort == '' else (effort if effort is not None else existing.get('PA_AGY_EFFORT', ''))
            if eff_effort and not agy_cli_adapter.EFFORT_RE.fullmatch(eff_effort):
                raise ValueError('Antigravity 推理档位格式无效。')


def select_antigravity_mode(credentials, mode, *, runtime=None, location='cloud', agy_bin=None, model=None, effort=None):
    _validate_antigravity_mode_inputs(
        credentials, mode, location=location, agy_bin=agy_bin, model=model, effort=effort,
    )
    with (credentials / '.antigravity-mode.lock').open('a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        previous = configured_antigravity_mode(credentials)
        existing = _read_compose_env(credentials / 'compose.env')
        record = {'mode': mode}
        if previous.get('agy_bin'):
            record['agy_bin'] = previous['agy_bin']
        if mode == 'oauth':
            chosen_bin = agy_bin or previous.get('agy_bin')
            if not chosen_bin:
                raise ValueError('启用 Antigravity OAuth 模式需要通过 --agy-bin 指定受信任的 agy 绝对路径。')
            bin_err = agy_cli_adapter.validate_agy_binary(chosen_bin)
            if bin_err:
                raise ValueError(bin_err)
            eff_model = '' if model == '' else (model if model is not None else existing.get('PA_AGY_MODEL', ''))
            if eff_model and not agy_cli_adapter.MODEL_ID_RE.fullmatch(eff_model):
                raise ValueError('Antigravity 模型标识格式无效。')
            eff_effort = '' if effort == '' else (effort if effort is not None else existing.get('PA_AGY_EFFORT', ''))
            if eff_effort and not agy_cli_adapter.EFFORT_RE.fullmatch(eff_effort):
                raise ValueError('Antigravity 推理档位格式无效。')
            _ensure_agy_home_layout(credentials)
            record['agy_bin'] = chosen_bin
            if eff_model:
                record['model'] = eff_model
            if eff_effort:
                record['effort'] = eff_effort
            env_text = _render_cloud_compose_env(
                runtime, credentials,
                mode='oauth',
                agy_bin=record['agy_bin'],
                model=eff_model,
                effort=eff_effort,
                clear_model=(not eff_model),
                clear_effort=(not eff_effort),
            )
        else:
            env_text = _render_cloud_compose_env(
                runtime, credentials,
                mode='sdk',
                agy_bin=record.get('agy_bin'),
                clear_model=True,
                clear_effort=True,
            )
        # Single-file kernel-atomic commit: mode, binary, model, and effort ALL live in
        # `compose.env` and publish via ONE `os.replace()` (impossible to split on ENOSPC/SIGINT!).
        private_write(credentials / 'compose.env', env_text)
    return record


def _snapshot_agy_files(agy_home):
    snapshot = {}
    for root_rel in agy_cli_adapter.CRED_SCAN_ROOTS:
        root_dir = agy_home / root_rel
        if not root_dir.is_dir() or root_dir.is_symlink():
            continue
        try:
            with os.scandir(root_dir) as it:
                for item in it:
                    name = item.name
                    rel = root_rel + '/' + name
                    if not agy_cli_adapter.is_recognized_cred_relpath(rel):
                        continue
                    full = Path(item.path)
                    try:
                        st = os.lstat(full)
                    except OSError:
                        continue
                    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode) or st.st_size <= 0:
                        continue
                    if rel.endswith('/plugin-secrets.json') and st.st_size <= 8:
                        continue
                    snapshot[rel] = (st.st_ino, st.st_mtime_ns, st.st_size)
        except OSError:
            continue
    return snapshot


def antigravity_login(credentials, *, agy_bin=None, runner=subprocess.run):
    """Verify binary & pinned version BEFORE touching agy-home and AGAIN under HOME lock, then run `agy acp --login`."""
    cfg = configured_antigravity_mode(credentials)
    chosen_bin = agy_bin or cfg.get('agy_bin')
    if not chosen_bin:
        raise ValueError('请先配置 --agy-bin 或先执行 antigravity-mode oauth。')

    def _bin_sig(st):
        return (st.st_ino, st.st_mtime_ns, st.st_size, st.st_mode, st.st_uid)

    def _verify_bin_and_stat():
        bin_err = agy_cli_adapter.validate_agy_binary(chosen_bin)
        if bin_err:
            raise ValueError(bin_err)
        st_before = os.lstat(chosen_bin)
        try:
            ver = agy_cli_adapter.check_cli(chosen_bin)
        except Exception as exc:
            raise ValueError(str(exc)) from None
        bin_err_after = agy_cli_adapter.validate_agy_binary(chosen_bin)
        if bin_err_after:
            raise ValueError(bin_err_after)
        st_after = os.lstat(chosen_bin)
        if _bin_sig(st_before) != _bin_sig(st_after):
            raise ValueError('Antigravity CLI 在校验期间发生变化，请重试。')
        return ver, _bin_sig(st_after)

    # Pre-check BEFORE creating/touching agy-home so invalid binaries never touch HOME.
    _verify_bin_and_stat()
    agy_home = _ensure_agy_home_layout(credentials)
    with agy_cli_adapter.acquire_agy_home_lock(agy_home, timeout=30.0) as lock_fd:
        # Snapshot existing credentials BEFORE final binary verification so ZERO filesystem work
        # separates binary/permission/version validation from launching `runner(...)`.
        before = _snapshot_agy_files(agy_home)
        verified_version, bin_sig = _verify_bin_and_stat()
        env = {
            'HOME': str(agy_home),
            'XDG_CONFIG_HOME': str(agy_home / '.config'),
            'PATH': '/usr/bin:/bin',
            'LANG': 'C.UTF-8',
        }
        pre_run_err = agy_cli_adapter.validate_agy_binary(chosen_bin)
        if pre_run_err or _bin_sig(os.lstat(chosen_bin)) != bin_sig:
            raise ValueError('Antigravity CLI 在启动登录前发生变化，请重试。')
        proc = runner(
            [str(chosen_bin), 'acp', '--login', '--disable-telemetry'],
            env=env, cwd=str(agy_home), pass_fds=(lock_fd,),
        )
        if proc.returncode in (130, -signal.SIGINT):
            raise KeyboardInterrupt
        if proc.returncode != 0:
            raise RuntimeError('Antigravity 官方 OAuth 登录未完成，请核对授权码后重试。')
        post_err = agy_cli_adapter.validate_agy_binary(chosen_bin)
        st_post = os.lstat(chosen_bin)
        if post_err or _bin_sig(st_post) != bin_sig:
            raise RuntimeError('登录期间 Antigravity CLI 二进制或权限发生变化，已放弃登记版本清单。')
        after = _snapshot_agy_files(agy_home)
        changed = sorted(rel for rel, sig in after.items() if before.get(rel) != sig)
        cred_files = changed or sorted(after)
        if not cred_files:
            raise RuntimeError('Antigravity 登录进程已退出，但未在隔离目录检测到可识别的 OAuth 凭据文件；请确认已完成账号授权。')
        for rel in cred_files:
            full = agy_home / rel
            st = os.lstat(full)
            if not stat.S_ISLNK(st.st_mode) and stat.S_ISREG(st.st_mode) and (st.st_mode & 0o077):
                os.chmod(full, 0o600)
        meta = {
            'cred_files': cred_files,
            'logged_in_at': datetime.now(timezone.utc).isoformat(timespec='seconds'),
            'agy_version': verified_version,
        }
        private_write(
            agy_home / agy_cli_adapter.SESSION_MANIFEST_RELPATH,
            json.dumps(meta, separators=(',', ':')) + '\n',
        )
        return cred_files


def private_write(path, text):
    with tempfile.NamedTemporaryFile(mode='w', dir=path.parent, delete=False) as stream:
        try:
            stream.write(text)
            stream.flush()
            os.fsync(stream.fileno())
            os.replace(stream.name, path)
        finally:
            Path(stream.name).unlink(missing_ok=True)


def create_private(path, text):
    # Publish complete contents once, including if two initializers race.
    with tempfile.NamedTemporaryFile(mode='w', dir=path.parent) as stream:
        stream.write(text)
        stream.flush()
        try:
            os.link(stream.name, path)
        except FileExistsError:
            pass


def register(runtime, targets):
    path = runtime / 'harnesses.json'
    with (runtime / '.harness-registry.lock').open('a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        config = json.loads(path.read_text()) if path.exists() else {'targets': {}}
        for target, settings in targets.items():
            config['targets'].setdefault(target, settings)
        private_write(path, json.dumps(config, indent=2) + '\n')


def directories(location):
    if location == 'local':
        root = ROOT / '.dev'
    else:
        root = Path.home() / 'personal-agent-state'
        if not (root / 'runtime/admin.token').is_file():
            raise ValueError('请在已部署助手的云主机上初始化云端服务。')
    runtime, credentials = root / 'runtime', root / 'harness-services'
    for directory in (runtime, credentials):
        if directory.resolve() != directory:
            raise ValueError('运行目录不能经过符号链接。')
        directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    return runtime, credentials


def initialize(location, runtime, credentials):
    if location == 'cloud':
        # Validate any existing `compose.env` BEFORE creating temp files or mutating state
        # so corrupt configs (bare CR, control chars, invalid mode/bin/model/effort) fail with 0 writes.
        _read_compose_env(credentials / 'compose.env')
    gemini = credentials / 'gemini'
    if gemini.is_symlink():
        raise ValueError('Gemini 凭据目录不能经过符号链接。')
    gemini.mkdir(mode=0o700, exist_ok=True)
    create_private(gemini / 'key', '')
    create_private(gemini / 'bedrock.key', '')
    create_private(credentials / 'gemini.token', secrets.token_urlsafe(40) + '\n')
    create_private(credentials / 'provider.env', 'PA_HARNESS_PROVIDER=native\n')
    targets = {}
    for kind, port in PORTS.items():
        name = f'{kind}-{location}'
        token_file = runtime / (name + '.token')
        create_private(token_file, secrets.token_urlsafe(40) + '\n')
        env_file = credentials / (kind + '.env')
        create_private(env_file, KEYS[kind] + '=\n')
        host = '127.0.0.1' if location == 'local' else 'pa-harness-' + kind
        targets[name] = {'origin': f'http://{host}:{port}', 'token_file': token_file.name}
    register(runtime, targets)
    if location == 'cloud':
        with (credentials / '.antigravity-mode.lock').open('a') as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            _write_cloud_compose_env(runtime, credentials)


def configured_provider(credentials):
    setting = private_text(credentials / 'provider.env', 128)
    variable, sep, name = setting.partition('=')
    if variable != 'PA_HARNESS_PROVIDER' or not sep or name not in PROVIDERS:
        raise ValueError('provider.env 中的供应商无效。')
    return name


def select_provider(credentials, name, *, region=None, model=None, fallback_model=None, cc_model=None, codex_model=None):
    if name not in PROVIDERS:
        raise ValueError('未知的模型供应商。')
    if name == 'gemini':
        if any(v is not None for v in (region, cc_model, codex_model)):
            raise ValueError('gemini 供应商仅支持指定 --model 和 --fallback-model。')
        if model is not None and not GEMINI_MODEL_RE.fullmatch(model):
            raise ValueError('Gemini 模型标识无效。')
        if fallback_model is not None and fallback_model != '' and not GEMINI_MODEL_RE.fullmatch(fallback_model):
            raise ValueError('Gemini 备用模型标识无效。')
    elif name == 'bedrock':
        if fallback_model is not None:
            raise ValueError('仅 gemini 供应商支持指定 --fallback-model。')
    elif any(v is not None for v in (region, model, fallback_model, cc_model, codex_model)):
        raise ValueError('仅 bedrock 和 gemini 供应商支持指定模型参数。')
    with (credentials / '.provider.lock').open('a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        previous = configured_provider(credentials)
        route_file = credentials / 'provider.env'
        backend = credentials / 'gemini/backend.json'
        override = None
        if name == 'deepseek':
            try:
                entry = private_text(credentials / 'deepseekharness.env', 8192)
            except (ValueError, OSError):
                raise ValueError('无法读取此主机的 DeepSeek 专用密钥配置。') from None
            match = re.fullmatch(r'DEEPSEEK_API_KEY=([A-Za-z0-9._-]{12,4096})', entry)
            if not match:
                raise ValueError('请先检查此主机 deepseekharness.env 中的 DEEPSEEK_API_KEY。')
            override = {'provider': 'deepseek', 'model': 'deepseek-flash', 'api_key': match[1]}
        elif name == 'bedrock':
            try:
                bedrock_key = private_text(credentials / 'gemini/bedrock.key', 4096)
            except (ValueError, OSError):
                bedrock_key = ''
            if not bedrock_key:
                raise ValueError('请先配置 AWS Bedrock 密钥，再切换供应商。')
            chosen_region = region or BEDROCK_DEFAULT_REGION
            chosen_model = model or BEDROCK_DEFAULT_MODEL
            if not valid_bedrock_region(chosen_region):
                raise ValueError('AWS Bedrock 区域格式无效（示例：us-east-1）。')
            if not valid_bedrock_model(chosen_model):
                raise ValueError('AWS Bedrock 默认模型 ID 格式无效。')
            models = {}
            for key_name, value in (('cc', cc_model), ('codex', codex_model)):
                if value is not None:
                    if not valid_bedrock_model(value):
                        raise ValueError(f'AWS Bedrock {key_name} 模型 ID 格式无效。')
                    models[key_name] = value
            override = {'provider': 'bedrock', 'region': chosen_region, 'model': chosen_model, 'api_key': bedrock_key}
            if models:
                override['models'] = models
        elif name == 'gemini':
            if not private_text(credentials / 'gemini/key', 4096):
                raise ValueError('请先配置 Gemini 密钥，再切换供应商。')

        # Compose and the local supervisor read the desired route at startup.
        # The running proxy sees the actual provider/key as one atomic change.
        if name != previous:
            private_write(route_file, f'PA_HARNESS_PROVIDER={name}\n')
        try:
            if override is None:
                backend.unlink(missing_ok=True)
            else:
                private_write(backend, json.dumps(override, separators=(',', ':')) + '\n')
            if name == 'gemini':
                if model is not None:
                    private_write(credentials / 'gemini/model', model + '\n')
                if fallback_model is not None:
                    fallback_path = credentials / 'gemini/fallback_model'
                    if fallback_model == '':
                        fallback_path.unlink(missing_ok=True)
                    else:
                        private_write(fallback_path, fallback_model + '\n')
        except OSError:
            if name != previous:
                private_write(route_file, f'PA_HARNESS_PROVIDER={previous}\n')
            raise


def update_bedrock_key(credentials, value):
    with (credentials / '.provider.lock').open('a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        private_write(credentials / 'gemini/bedrock.key', value + '\n')
        backend = credentials / 'gemini/backend.json'
        if backend.is_file():
            try:
                config = json.loads(private_bytes(backend, 8192))
            except (ValueError, OSError):
                config = None
            if isinstance(config, dict) and config.get('provider') == 'bedrock':
                config['api_key'] = value
                private_write(backend, json.dumps(config, separators=(',', ':')) + '\n')


def serve(runtime, credentials):
    processes = []
    try:
        base_env = {key: os.environ[key] for key in ('PATH', 'HOME', 'LANG', 'TMPDIR') if key in os.environ}
        provider = configured_provider(credentials)
        ag_cfg = configured_antigravity_mode(credentials)
        proxy_args = [sys.executable, '-m', 'server.gemini_proxy', '--host', '127.0.0.1', '--port', '8784',
                      '--token-file', str(credentials / 'gemini.token'), '--key-file', str(credentials / 'gemini/key')]
        processes.append(subprocess.Popen(proxy_args, cwd=ROOT, env=base_env))
        for kind, port in PORTS.items():
            args = [sys.executable, '-m', 'server.harness_worker', '--kind', kind, '--port', str(port),
                    '--token-file', str(runtime / (kind + '-local.token'))]
            if kind in ('codex', 'cc'):
                name = 'codex' if kind == 'codex' else 'claude'
                private_bin = ROOT / '.dev/tools/bin' / name
                binary = str(private_bin) if private_bin.is_file() else shutil.which(name)
                if binary:
                    args += ['--bin', binary]
            env = base_env.copy()
            if kind == 'antigravity' and ag_cfg.get('mode') == 'oauth':
                env['PA_ANTIGRAVITY_AUTH'] = 'oauth'
                if ag_cfg.get('model'):
                    env['PA_AGY_MODEL'] = ag_cfg['model']
                if ag_cfg.get('effort'):
                    env['PA_AGY_EFFORT'] = ag_cfg['effort']
                args += ['--agy-bin', ag_cfg['agy_bin'], '--agy-home', str(credentials / 'agy-home')]
            elif (kind == 'antigravity') or (kind in ('codex', 'cc') and provider in ('gemini', 'deepseek', 'bedrock')):
                if kind in ('codex', 'cc'):
                    env['PA_HARNESS_PROVIDER'] = provider
                args += ['--gemini-origin', 'http://127.0.0.1:8784',
                         '--gemini-token-file', str(credentials / 'gemini.token')]
            elif kind == 'grokbot':
                env.update(_read_grokbot_env(credentials / 'grokbot.env'))
            else:
                key = KEYS[kind]
                entry = (credentials / (kind + '.env')).read_text().strip()
                if not entry.startswith(key + '=') or '\n' in entry:
                    raise ValueError(f'{kind}.env 需要一行 {key}=…')
                env[key] = entry[len(key)+1:]
            processes.append(subprocess.Popen(args, cwd=ROOT, env=env))
        def stop(*_):
            raise KeyboardInterrupt
        signal.signal(signal.SIGTERM, stop)
        while all(process.poll() is None for process in processes):
            time.sleep(0.5)
        raise RuntimeError('服务进程退出，请查看上方启动信息。')
    finally:
        for process in processes:
            if process.poll() is None:
                process.terminate()
        for process in processes:
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()


def _read_grokbot_env(path):
    values = {}
    try:
        raw = private_bytes(path, 64 * 1024).decode('utf-8')
    except FileNotFoundError:
        return values
    except (OSError, ValueError):
        raise ValueError('grokbot.env 需要仅属主可读且不超过 64 KiB 的普通 UTF-8 文件。') from None
    for line in raw.replace('\r\n', '\n').split('\n'):
        if _invalid_grokbot_env_value(line):
            raise ValueError('grokbot.env 包含非法控制字符。')
        if '=' in line:
            k, v = line.split('=', 1)
            k = k.strip()
            if k in GROKBOT_ENV_KEYS:
                values[k] = v
    return values


def _invalid_grokbot_env_value(value):
    return any(ord(ch) < 32 or ord(ch) == 127 or ch in '\x85\u2028\u2029' for ch in value)


def _write_grokbot_env(path, updates, *, validate_backend=False):
    with (path.parent / '.provider.lock').open('a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        current = _read_grokbot_env(path)
        for k, v in updates.items():
            if k not in GROKBOT_ENV_KEYS:
                raise ValueError(f'不支持的 grokbot 配置键：{k}')
            if v is None:
                current.pop(k, None)
            else:
                if _invalid_grokbot_env_value(str(v)):
                    raise ValueError(f'{k} 包含非法控制字符。')
                current[k] = str(v)
        current.setdefault('GROKBOT_API_KEY', '')
        if validate_backend:
            from ops import grokbot_adapter
            grokbot_adapter.resolve_config(current)
        lines = [f'{k}={current[k]}' for k in GROKBOT_ENV_KEYS if k in current]
        rendered = '\n'.join(lines) + '\n'
        if len(rendered.encode('utf-8')) > 64 * 1024:
            raise ValueError('grokbot.env 不能超过 64 KiB。')
        private_write(path, rendered)


def enable_gemini_api_client(location, runtime, credentials):
    """Register backend access to `gemini-proxy`'s private `/v1/gemini-api/*` endpoints."""
    token_src = credentials / 'gemini.token'
    if not token_src.is_file() or token_src.is_symlink():
        raise ValueError('请先执行 init 创建 gemini.token。')
    token = token_src.read_text(encoding='utf-8').strip()
    if not token:
        raise ValueError('gemini.token 为空。')
    origin = 'http://pa-gemini-proxy:8784' if location == 'cloud' else 'http://127.0.0.1:8784'
    token_dst = runtime / 'gemini-api.token'
    private_write(token_dst, token + '\n')
    cfg = {'origin': origin, 'token_file': token_dst.name}
    private_write(runtime / 'gemini_api.json', json.dumps(cfg, indent=2) + '\n')
    return cfg


def disable_gemini_api_client(runtime):
    """Remove backend registration for `/v1/gemini-api/*`."""
    for name in ('gemini_api.json', 'gemini-api.token'):
        p = runtime / name
        if p.exists() or p.is_symlink():
            p.unlink()


def main(argv=None):
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest='command', required=True)
    init = commands.add_parser('init', help='创建此部署的服务令牌、注册表和凭据目录')
    key = commands.add_parser('key', help='在当前终端隐藏输入一个服务的 API Key')
    provider = commands.add_parser('provider', help='设置 Codex 和 Claude Code 共同使用的模型供应商')
    ag_mode = commands.add_parser('antigravity-mode', help='设置 Antigravity 使用 SDK 代理或个人账号 OAuth CLI 模式')
    ag_login = commands.add_parser('antigravity-login', help='在隔离 HOME 锁保护下执行官方 agy acp --login')
    en_gapi = commands.add_parser('enable-gemini-api', help='为当前后端启用 gemini-api CLI 工具与二级容灾接入')
    dis_gapi = commands.add_parser('disable-gemini-api', help='停用当前后端的 gemini-api CLI 接入')
    gb_backend = commands.add_parser('grokbot-backend', help='配置 GrokBot Harness 的自定义后端地址、协议与模型')
    link = commands.add_parser('link', help='给当前后端登记一个可达的异地 worker')
    commands.add_parser('serve', help='在本机运行独立的开发 worker')
    for sub in (init, key, link, provider, ag_mode, ag_login, en_gapi, dis_gapi, gb_backend):
        sub.add_argument('--location', choices=('local', 'cloud'), default='local', help='当前后端的位置')
    gb_backend.add_argument('--base-url', help='自定义后端 API 根地址（默认 https://api.x.ai/v1）')
    gb_backend.add_argument('--api-backend', choices=('chat_completions', 'responses', 'messages'), help='接口协议')
    gb_backend.add_argument('--model', help='模型 ID（例如 grok-4 或自定义模型名）')
    gb_backend.add_argument('--auth-header', choices=('bearer', 'x-api-key'), help='认证请求头类型')
    gb_backend.add_argument('--allow-loopback-http', choices=('0', '1'), help='是否允许本机回环 HTTP 自定义后端')
    key.add_argument('kind', choices=(*PORTS, 'gemini', 'bedrock'))
    provider.add_argument('name', choices=PROVIDERS)
    provider.add_argument('--region', help='Bedrock 区域（默认 us-east-1）')
    provider.add_argument('--model', help='默认模型 ID（Bedrock 或 Gemini）')
    provider.add_argument('--fallback-model', help='Gemini 主模型 503/超时时的备用模型 ID（留空则清除）')
    provider.add_argument('--cc-model', help='Bedrock 供 Claude Code 使用的模型 ID（可选）')
    provider.add_argument('--codex-model', help='Bedrock 供 Codex 使用的模型 ID（可选）')
    ag_mode.add_argument('mode', choices=ANTIGRAVITY_MODES)
    ag_mode.add_argument('--agy-bin', help='受信任的官方 agy 可执行文件绝对路径（oauth 模式必填）')
    ag_mode.add_argument('--model', help='可选，显式指定 OAuth 会话模型 ID（留空清除）')
    ag_mode.add_argument('--effort', help='可选，显式指定 OAuth 推理档位（留空清除）')
    ag_login.add_argument('--agy-bin', help='受信任的官方 agy 可执行文件绝对路径（默认读取已保存配置）')
    link.add_argument('target', choices=TARGETS)
    link.add_argument('origin')
    args = parser.parse_args(argv)
    where = getattr(args, 'location', 'local')
    if args.command == 'antigravity-mode':
        _validate_antigravity_mode_inputs(
            None, args.mode, location=where,
            agy_bin=args.agy_bin, model=args.model, effort=args.effort,
        )
    elif args.command == 'antigravity-login' and args.agy_bin is not None:
        bin_err = agy_cli_adapter.validate_agy_binary(args.agy_bin)
        if bin_err:
            raise ValueError(bin_err)
    runtime, credentials = directories(where)
    if args.command == 'link':
        origin = validate_origin(args.origin, args.target)
        token_file = runtime / (args.target + '.token')
        token = getpass.getpass('目标服务专用通信令牌：')
        if not token.isascii() or not 32 <= len(token) <= 512 or not all(33 <= ord(c) <= 126 for c in token):
            raise ValueError('通信令牌格式无效。')
        path = runtime / 'harnesses.json'
        with (runtime / '.harness-registry.lock').open('a') as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            config = json.loads(path.read_text()) if path.exists() else {'targets': {}}
            if args.target in config['targets'] and config['targets'][args.target]['origin'] != origin:
                raise ValueError('此目标已登记其他地址，请先在注册表核对原地址。')
            private_write(token_file, token + '\n')
            config['targets'][args.target] = {'origin': origin, 'token_file': token_file.name}
            private_write(path, json.dumps(config, indent=2) + '\n')
        return
    if args.command == 'antigravity-mode':
        _validate_antigravity_mode_inputs(
            credentials, args.mode, location=where,
            agy_bin=args.agy_bin, model=args.model, effort=args.effort,
        )
    elif args.command == 'antigravity-login':
        files = antigravity_login(credentials, agy_bin=args.agy_bin)
        print(f'官方 OAuth 登录完成，已登记 {len(files)} 项私有凭据元数据（凭据正文留在本地隔离目录）。')
        return
    elif args.command == 'disable-gemini-api':
        disable_gemini_api_client(runtime)
        print('已停用当前后端的 gemini-api CLI 接入。')
        return
    initialize(where, runtime, credentials)
    if args.command == 'enable-gemini-api':
        cfg = enable_gemini_api_client(where, runtime, credentials)
        print(f'已为{("本地" if where == "local" else "云端")}后端启用 gemini-api CLI（{cfg["origin"]}）。')
        return
    if args.command == 'provider':
        select_provider(credentials, args.name, region=args.region, model=args.model,
                        fallback_model=args.fallback_model, cc_model=args.cc_model, codex_model=args.codex_model)
        print('已保存供应商选择，本地请重启服务，云端请重新执行 Compose up -d。')
    elif args.command == 'antigravity-mode':
        record = select_antigravity_mode(
            credentials, args.mode, runtime=runtime, location=where,
            agy_bin=args.agy_bin, model=args.model, effort=args.effort,
        )
        if record['mode'] == 'oauth':
            print('已保存 Antigravity 个人 OAuth 模式；云端请先完成 antigravity-login，再用 ops/compose.harnesses.oauth.yaml 启动 antigravity。')
        else:
            print('已切换回 Antigravity SDK 代理模式；云端请用 ops/compose.harnesses.yaml 重建 antigravity。')
    elif args.command == 'key':
        key_name = ('GEMINI_API_KEY' if args.kind == 'gemini'
                    else 'AWS_BEARER_TOKEN_BEDROCK' if args.kind == 'bedrock'
                    else KEYS[args.kind])
        value = getpass.getpass(f'{args.kind} 的 {key_name}：')
        if not value or not all(33 <= ord(c) <= 126 for c in value):
            raise ValueError('需要不含空格或换行的 API Key。')
        if args.kind == 'gemini':
            private_write(credentials / 'gemini/key', value + '\n')
            print('Gemini 凭据已保存，代理从下一次请求起读取新密钥。')
        elif args.kind == 'bedrock':
            update_bedrock_key(credentials, value)
            print('AWS Bedrock 凭据已保存；若当前上游已是 bedrock，代理将从下一次请求起读取新密钥。')
        elif args.kind == 'grokbot':
            _write_grokbot_env(credentials / 'grokbot.env', {'GROKBOT_API_KEY': value})
            print('GrokBot 凭据已保存（保留已有自定义后端配置），重启该服务后生效。')
        else:
            private_write(credentials / (args.kind + '.env'), key_name + '=' + value + '\n')
            print('凭据已保存，重启该服务后生效。')
    elif args.command == 'grokbot-backend':
        env_path = credentials / 'grokbot.env'
        updates = {}
        if args.base_url is not None:
            updates['PA_GROKBOT_BASE_URL'] = args.base_url.strip() or None
        if args.api_backend is not None:
            updates['PA_GROKBOT_API_BACKEND'] = args.api_backend
        if args.model is not None:
            updates['PA_GROKBOT_MODEL'] = args.model.strip() or None
        if args.auth_header is not None:
            updates['PA_GROKBOT_AUTH_HEADER'] = args.auth_header
        if args.allow_loopback_http is not None:
            updates['PA_GROKBOT_ALLOW_LOOPBACK_HTTP'] = args.allow_loopback_http
        _write_grokbot_env(env_path, updates, validate_backend=True)
        print('已保存 GrokBot 自定义后端配置，重启 grokbot worker 后生效。')
    elif args.command == 'serve':
        serve(runtime, credentials)
    else:
        print(f'已登记三个{("本地" if where == "local" else "云端")}服务，凭据目录 {credentials}')


if __name__ == '__main__':
    try:
        main()
    except KeyboardInterrupt:
        subcmd = next((arg for arg in sys.argv[1:] if not arg.startswith('-')), None)
        sys.exit(0 if subcmd == 'serve' else 130)
    except (OSError, ValueError, HarnessError, RuntimeError) as exc:
        sys.exit(str(exc))
