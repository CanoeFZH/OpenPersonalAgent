"""Private runner for one Personal Agent harness. Run with --help."""
import argparse
import hmac
from http.client import HTTPConnection, HTTPException
from http.server import BaseHTTPRequestHandler, HTTPServer, ThreadingHTTPServer
import json
import math
import os
from pathlib import Path
import random
import selectors
import shutil
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import time
from urllib.parse import urlsplit
from .grokbot_env import GROKBOT_ENV_KEYS, GROKBOT_OPTIONS, read_grokbot_env
from .media_payload import (
    MAX_MEDIA_BODY,
    decode_media,
    media_mode,
    supports_media,
    validate_image_extract,
    validate_media_analysis,
    validate_media_transcript,
    voice_transcript_messages,
)
from .sse import DEFAULT_HEARTBEAT_SECONDS, accepts_sse, stream_sse_response
from .telemetry import MetricsRegistry, parse_retry_after, sanitize_label
from .moa_protocol import validate_codex_moa_tools


ROOT = Path(__file__).resolve().parents[1]
CREDENTIALS = {
    'cc': 'ANTHROPIC_API_KEY',
    'codex': 'CODEX_API_KEY',
    'deepseekharness': 'DEEPSEEK_API_KEY',
    'antigravity': 'GEMINI_API_KEY',
    'grokbot': 'GROKBOT_API_KEY',
}
ADAPTER_KINDS = {
    'deepseekharness': 'ops/dsh_adapter.py',
    'antigravity': 'ops/antigravity_adapter.py',
    'grokbot': 'ops/grokbot_adapter.py',
}
GROKBOT_ENV_ALLOWLIST = GROKBOT_OPTIONS
MAX_BODY = 512 * 1024
MAX_OUTPUT = 512 * 1024
MAX_MOA_OUTPUT = 2 * 1024 * 1024
RUN_TIMEOUT = 180
MAX_FOREGROUND_RUN_TIMEOUT = 3600
BACKGROUND_RUN_TIMEOUT = 60
MEDIA_RUN_TIMEOUT = 100
MOA_RUN_TIMEOUT = 300
OFFLINE_CHECK_TIMEOUT = 30
OFFLINE_RETRY_BACKOFF = (30.0, 60.0, 120.0, 300.0)
OFFLINE_RETRY_MAX_BACKOFF = 300.0
CODEX_MOA_NAMESPACES = {'subagents': 'multi_agent_v1', 'swarm': 'collaboration'}
SYSTEM_PATH = os.pathsep.join(('/usr/local/bin', '/opt/homebrew/bin', '/usr/bin', '/bin'))
PROMPT = 'Read this conversation in role order. Return the JSON object requested by its instructions. Do not call tools.\n'
CODEX_OFF = (
    'apps shell_tool plugins image_generation view_image skill_search multi_agent code_mode_host '
    'computer_use browser_use hooks shell_snapshot remote_plugin skill_mcp_dependency_install '
    'workspace_dependencies goals sleep_tool tool_suggest enable_request_compression api_key_model_discovery '
    'system_proxy_fallback'
).split()


def _default_run_timeout(*, media=False, is_background=False):
    if media:
        return MEDIA_RUN_TIMEOUT
    if is_background:
        return BACKGROUND_RUN_TIMEOUT
    return RUN_TIMEOUT


def _max_run_timeout(*, media=False, is_background=False):
    if media:
        return MEDIA_RUN_TIMEOUT
    if is_background:
        return BACKGROUND_RUN_TIMEOUT
    return MAX_FOREGROUND_RUN_TIMEOUT


def _run_timeout_override(raw, *, cap=RUN_TIMEOUT):
    try:
        seconds = float(raw)
        return max(0.0, min(seconds, cap)) if math.isfinite(seconds) else None
    except (TypeError, ValueError, OverflowError):
        return None


def _adapter_cli_timeout(remaining, *, cap):
    return min(cap, remaining - min(5.0, remaining * 0.05))


class WorkerError(Exception):
    """Only fixed, non-sensitive error messages may reach the client."""
    def __init__(self, message, *, stage='worker', kind='unknown', upstream_status='none',
                 retry_after_seconds=None, provider=None):
        super().__init__(message)
        self.stage = sanitize_label('stage', stage)
        self.kind = sanitize_label('kind', kind)
        self.upstream_status = sanitize_label('status', upstream_status)
        self.retry_after_seconds = retry_after_seconds
        self.provider = sanitize_label('provider', provider) if provider else None


def _remaining_run_budget(deadline):
    seconds = deadline - time.monotonic()
    if seconds <= 0:
        raise WorkerError('Harness 执行超时', stage='worker', kind='worker_timeout', upstream_status='none')
    return seconds


def read_token(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as f:
        info = os.fstat(f.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_mode & 0o077 or info.st_size > 1026:
            raise ValueError('服务令牌需要仅属主可读的普通文件')
        token = f.read().rstrip(b'\r\n')
    if not 32 <= len(token) <= 1024 or not all(33 <= n <= 126 for n in token):
        raise ValueError('服务令牌需要 32 至 1024 个可见 ASCII 字符')
    return token


def messages_from(payload):
    if not isinstance(payload, dict) or set(payload) != {'messages'}:
        raise ValueError()
    messages = payload['messages']
    if not isinstance(messages, list) or not 1 <= len(messages) <= 128:
        raise ValueError()
    for message in messages:
        if (not isinstance(message, dict) or set(message) != {'role', 'content'}
                or message['role'] not in ('system', 'assistant', 'user')
                or not isinstance(message['content'], str) or not message['content'].strip()):
            raise ValueError()
    return messages


ADAPTER_EXIT_BAD_JSON = 42
ADAPTER_EXIT_PROVIDER_AUTH = 43
ADAPTER_EXIT_PROVIDER_QUOTA = 44
ADAPTER_EXIT_PROVIDER_OVERLOADED = 45
ADAPTER_EXIT_PROVIDER_TIMEOUT = 46
ADAPTER_EXIT_CONFIG_ERROR = 47
ADAPTER_EXIT_HOME_BUSY = 48
ADAPTER_EXIT_WORKER_TIMEOUT = 49
ADAPTER_EXIT_VERSION_MISMATCH = 50
ADAPTER_EXIT_SECURITY_GUARD = 51

# Translate the GrokBot subprocess contract before using the shared worker
# classifications. The other controlled adapters keep their existing codes.
GROKBOT_EXIT_TO_WORKER = {
    42: ADAPTER_EXIT_PROVIDER_AUTH,
    43: ADAPTER_EXIT_PROVIDER_QUOTA,
    44: ADAPTER_EXIT_PROVIDER_OVERLOADED,
    45: ADAPTER_EXIT_PROVIDER_TIMEOUT,
    46: ADAPTER_EXIT_BAD_JSON,
}


def _agy_oauth_module():
    from ops import agy_cli_adapter
    return agy_cli_adapter


def _read_error_meta(path):
    if not path:
        return None, None
    try:
        p = Path(path)
        if p.is_symlink() or not p.is_file() or p.stat().st_size > 512:
            return None, None
        doc = json.loads(p.read_text(encoding='utf-8'))
        if not isinstance(doc, dict):
            return None, None
        status = sanitize_label('status', doc.get('upstream_status')) if 'upstream_status' in doc else None
        if status in ('other', 'none'):
            status = None
        retry_after = parse_retry_after(doc.get('retry_after_seconds'))
        return status, retry_after
    except (OSError, ValueError, TypeError):
        return None, None


def _reap_process_group(pid, *, deadline=None):
    if not isinstance(pid, int) or pid <= 0:
        return
    try:
        os.killpg(pid, signal.SIGKILL)
    except (ProcessLookupError, PermissionError, OSError):
        return
    reap_deadline = time.monotonic() + 2.0
    if deadline is not None:
        reap_deadline = min(reap_deadline, deadline)
    while time.monotonic() < reap_deadline:
        try:
            os.killpg(pid, 0)
        except (ProcessLookupError, PermissionError, OSError):
            break
        try:
            os.killpg(pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError, OSError):
            break
        time.sleep(0.02)


def run_process(args, cwd, env, payload=b'', timeout=RUN_TIMEOUT, *, controlled_adapter=False,
                error_meta_path=None, cancel_event=None, on_start=None,
                kill_pgrp_on_exit=False, provider=None, pass_fds=(), max_output=MAX_OUTPUT):
    # Read the child's output incrementally: communicate() has no output cap.
    if cancel_event is not None and cancel_event.is_set():
        raise WorkerError('后台任务已让位给前台请求', stage='worker', kind='worker_busy',
                          upstream_status='none', provider=provider)
    deadline = time.monotonic() + timeout
    with tempfile.TemporaryFile(dir=cwd) as input_file:
        input_file.write(payload)
        input_file.seek(0)
        popen_kwargs = dict(cwd=cwd, env=env, stdin=input_file, stdout=subprocess.PIPE,
                            stderr=subprocess.DEVNULL, start_new_session=True)
        if pass_fds:
            popen_kwargs['pass_fds'] = tuple(pass_fds)
        _remaining_run_budget(deadline)
        proc = subprocess.Popen(args, **popen_kwargs)
        if on_start is not None:
            on_start(proc.pid)
        try:
            output = bytearray()
            with selectors.DefaultSelector() as selector:
                selector.register(proc.stdout, selectors.EVENT_READ)
                while True:
                    if cancel_event is not None and cancel_event.is_set():
                        try:
                            os.killpg(proc.pid, signal.SIGTERM)
                        except (ProcessLookupError, PermissionError, OSError):
                            pass
                        try:
                            proc.wait(timeout=1.5)
                        except subprocess.TimeoutExpired:
                            pass
                        raise WorkerError('后台任务已让位给前台请求', stage='worker', kind='worker_busy',
                                          upstream_status='none', provider=provider)
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        raise WorkerError('Harness 执行超时', stage='worker', kind='worker_timeout',
                                          upstream_status='none', provider=provider)
                    poll_wait = min(remaining, 0.05) if cancel_event is not None else remaining
                    ready_events = selector.select(poll_wait)
                    if not ready_events:
                        if cancel_event is not None and time.monotonic() < deadline:
                            continue
                        raise WorkerError('Harness 执行超时', stage='worker', kind='worker_timeout',
                                          upstream_status='none', provider=provider)
                    chunk = os.read(proc.stdout.fileno(), 65536)
                    if not chunk:
                        break
                    output.extend(chunk)
                    if len(output) > max_output:
                        raise WorkerError('Harness 输出超过限制', stage='worker', kind='bad_json',
                                          upstream_status='none', provider=provider)
            rc = proc.wait(timeout=max(0, deadline - time.monotonic()))
            if cancel_event is not None and cancel_event.is_set():
                raise WorkerError('后台任务已让位给前台请求', stage='worker', kind='worker_busy',
                                  upstream_status='none', provider=provider)
            if rc:
                is_oauth = (provider == 'agy-oauth')
                is_grokbot = (provider == 'grokbot')
                if controlled_adapter and is_grokbot:
                    rc = GROKBOT_EXIT_TO_WORKER.get(rc, rc)
                meta_status, meta_ra = (
                    _read_error_meta(error_meta_path)
                    if (controlled_adapter and (is_oauth or is_grokbot))
                    else (None, None)
                )
                if controlled_adapter and rc == ADAPTER_EXIT_BAD_JSON:
                    bad_json_status = (meta_status or 'none') if (is_oauth or is_grokbot) else '200'
                    raise WorkerError('Harness 未返回所需的 JSON 对象',
                                      stage='worker', kind='bad_json',
                                      upstream_status=bad_json_status, provider=provider)
                if controlled_adapter and rc == ADAPTER_EXIT_PROVIDER_AUTH:
                    raise WorkerError('模型服务认证失败，请检查服务密钥',
                                      stage='provider', kind='provider_auth',
                                      upstream_status=meta_status or '401', provider=provider)
                # Extended exit codes 44..47 apply to controlled `agy-oauth` and `grokbot` adapters;
                # OAuth-only exit codes 48..51 stay strictly scoped to `agy-oauth`.
                if controlled_adapter and (is_oauth or is_grokbot):
                    if rc == ADAPTER_EXIT_PROVIDER_QUOTA:
                        raise WorkerError('模型服务额度或速率受限，请稍后重试',
                                          stage='provider', kind='provider_quota',
                                          upstream_status=meta_status or '429',
                                          retry_after_seconds=meta_ra, provider=provider)
                    if rc == ADAPTER_EXIT_PROVIDER_OVERLOADED:
                        raise WorkerError('模型服务当前过载，请稍后重试',
                                          stage='provider', kind='provider_overloaded',
                                          upstream_status=meta_status or '503',
                                          retry_after_seconds=meta_ra, provider=provider)
                    if rc == ADAPTER_EXIT_PROVIDER_TIMEOUT:
                        raise WorkerError('模型上游响应超时，请稍后重试',
                                          stage='provider', kind='provider_timeout',
                                          upstream_status=meta_status or '504',
                                          retry_after_seconds=meta_ra, provider=provider)
                    if rc == ADAPTER_EXIT_CONFIG_ERROR:
                        msg = (
                            'GrokBot 自定义后端配置无效，请检查地址、协议与参数'
                            if is_grokbot
                            else '模型或档位配置与当前账号可用选项不匹配'
                        )
                        raise WorkerError(msg, stage='worker', kind='proxy_config',
                                          upstream_status=(meta_status or 'none') if is_grokbot else 'none',
                                          provider=provider)
                if controlled_adapter and not is_grokbot and rc == ADAPTER_EXIT_WORKER_TIMEOUT:
                    raise WorkerError('Harness 执行超时', stage='worker', kind='worker_timeout',
                                      upstream_status='none', provider=provider)
                if controlled_adapter and is_oauth:
                    if rc == ADAPTER_EXIT_HOME_BUSY:
                        raise WorkerError('Antigravity OAuth 凭据目录正被其他进程占用，请稍后重试',
                                          stage='worker', kind='home_busy',
                                          upstream_status='none',
                                          retry_after_seconds=meta_ra or 3, provider=provider)
                    if rc == ADAPTER_EXIT_VERSION_MISMATCH:
                        raise WorkerError('Antigravity CLI 版本与已审计版本不一致',
                                          stage='worker', kind='proxy_config',
                                          upstream_status='none', provider=provider)
                    if rc == ADAPTER_EXIT_SECURITY_GUARD:
                        raise WorkerError('Antigravity OAuth 安全或协议校验未通过，已中止请求',
                                          stage='worker', kind='security_guard',
                                          upstream_status='none', provider=provider)
                raise WorkerError('Harness 执行失败，请检查服务凭据、额度和安装版本',
                                  stage='worker', kind='cli_exit', upstream_status='unknown', provider=provider)
            return bytes(output)
        except subprocess.TimeoutExpired:
            raise WorkerError('Harness 执行超时', stage='worker', kind='worker_timeout',
                              upstream_status='none', provider=provider) from None
        finally:
            if proc.returncode is None:
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except (ProcessLookupError, PermissionError, OSError):
                    pass
                proc.wait()
            if kill_pgrp_on_exit:
                _reap_process_group(proc.pid)
            proc.stdout.close()


def private_env(directory):
    home = directory / 'home'
    home.mkdir(mode=0o700)
    cwd = directory / 'work'
    cwd.mkdir(mode=0o700)
    return cwd, {'HOME': str(home), 'CODEX_HOME': str(home), 'CLAUDE_CONFIG_DIR': str(home),
                 'TMPDIR': str(directory), 'PATH': SYSTEM_PATH, 'LANG': 'C.UTF-8',
                 'PYTHONNOUSERSITE': '1', 'PYTHONDONTWRITEBYTECODE': '1'}


def codex_args(binary, model, base, *, proxy_provider=None):
    binary = str(Path(binary).resolve())
    args = [binary, '--no-daemon', '-a', 'never', 'exec', '--strict-config', '--ignore-user-config',
            '--ignore-rules', '--skip-git-repo-check', '--ephemeral', '--color', 'never', '-m', model]
    for feature in CODEX_OFF:
        args.extend(('--disable', feature))
    # Newer CLIs launch the same binary as a filesystem helper. Grant it alone,
    # keeping the repository, service secrets and the rest of the host private.
    filesystem = 'permissions.chat.filesystem={ ":workspace_roots"="read", ' + json.dumps(binary) + '="read" }'
    for setting in ('web_search="disabled"', 'default_permissions="chat"', 'project_doc_max_bytes=0', filesystem,
                    'permissions.chat.network.enabled=false', 'model_provider="personal_agent"',
                    'model_providers.personal_agent.name="Personal Agent"',
                    'model_providers.personal_agent.env_key="CODEX_API_KEY"',
                    'model_providers.personal_agent.wire_api="responses"',
                    'model_providers.personal_agent.request_max_retries=0',
                    'model_providers.personal_agent.stream_max_retries=0',
                    'model_providers.personal_agent.base_url=' + json.dumps(base)):
        args.extend(('-c', setting))
    if proxy_provider:
        args.extend(('-c', 'model_providers.personal_agent.http_headers={"X-Personal-Agent-Upstream"='
                     + json.dumps(proxy_provider) + '}'))
    return [*args, '-']


def codex_moa_args(binary, model, base, *, proxy_provider=None, mode='subagents'):
    """Build strictly sandboxed Codex CLI args enabling ONLY native multi-agent tools."""
    binary = str(Path(binary).resolve())
    args = [binary, '--no-daemon', '-a', 'never', 'exec', '--strict-config', '--ignore-user-config',
            '--ignore-rules', '--skip-git-repo-check', '--ephemeral', '--color', 'never', '--json', '-m', model]
    for feature in CODEX_OFF:
        if feature != 'multi_agent':
            args.extend(('--disable', feature))
    if mode == 'swarm':
        args.extend(('--disable', 'multi_agent', '--enable', 'multi_agent_v2'))
    else:
        args.extend(('--enable', 'multi_agent', '--disable', 'multi_agent_v2'))
    filesystem = 'permissions.chat.filesystem={ ":workspace_roots"="read", ' + json.dumps(binary) + '="read" }'
    for setting in ('web_search="disabled"', 'default_permissions="chat"', 'project_doc_max_bytes=0', filesystem,
                    'permissions.chat.network.enabled=false', 'model_provider="personal_agent"',
                    'model_providers.personal_agent.name="Personal Agent"',
                    'model_providers.personal_agent.env_key="CODEX_API_KEY"',
                    'model_providers.personal_agent.wire_api="responses"',
                    'model_providers.personal_agent.request_max_retries=2',
                    'model_providers.personal_agent.stream_max_retries=1',
                    'model_providers.personal_agent.base_url=' + json.dumps(base)):
        args.extend(('-c', setting))
    headers = {'X-Personal-Agent-Client': 'codex'}
    if proxy_provider:
        headers['X-Personal-Agent-Upstream'] = proxy_provider
    hdr_toml = ', '.join(f'{json.dumps(k)}={json.dumps(v)}' for k, v in headers.items())
    args.extend(('-c', 'model_providers.personal_agent.http_headers={' + hdr_toml + '}'))
    return [*args, '-']


def build_codex_moa_prompt(request_text, mode='subagents'):
    req = (request_text or '').strip()
    if mode == 'swarm':
        return (
            '你是用户的 MOA（多代理协作）主协调专家。请严格按以下流程完成用户任务：\n'
            '1. 使用 `spawn_agent` 并行启动 2～3 位互补视角的只读分析子代理'
            '（为每位子代理设置清晰的 `task_name` 与独立分析维度，例如方案对比、成本与风险、关键约束；严禁传入 `fork_turns`）。\n'
            '2. 使用 `wait_agent` 等待全部子代理回报完成。\n'
            '3. 汇总所有子代理的观点、消除矛盾并提炼可执行建议，'
            '在最后一条回复中仅输出清晰、结构化、适合聊天阅读的中文统一结论（不超过 1600 字，不要包含 file:// 路径、内部工具名或过程等待废话）。\n\n'
            f'【用户任务】\n{req}'
        )
    return (
        '你是用户的 MOA（多代理协作）主协调专家。请严格按以下流程完成用户任务：\n'
        '1. 使用 `spawn_agent` 并行启动 2～3 位互补视角的只读分析子代理'
        '（各自负责一个独立维度，例如技术/方案对比、成本与风险评估、关键边界核查；不要设置 `fork_context=true`）。\n'
        '2. 使用 `wait_agent` 等待全部子代理返回结果，完成后调用 `close_agent` 清理已结束子代理。\n'
        '3. 对所有子代理结果进行交叉核验与去重纠偏，并在你的最后一条回复中给出完整、清晰、适合聊天阅读的中文统一结论'
        '（直接给核心结论、分点依据与可执行建议，不超过 1600 字，不要包含 file:// 路径、内部工具名或“正在等待子代理”等过程废话）。\n\n'
        f'【用户任务】\n{req}'
    )


def parse_codex_moa_jsonl(raw_bytes, elapsed_seconds):
    """Parse `codex exec --json` JSONL output into structured MOA result with native subagent evidence."""
    text = raw_bytes.decode('utf-8', errors='replace')
    agents_order = []
    agents_by_id = {}
    agent_messages = []
    native_spawn_calls = 0
    turn_completed = False
    fatal_error = ''

    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or not line.startswith('{'):
            continue
        try:
            ev = json.loads(line)
        except ValueError:
            continue
        if not isinstance(ev, dict):
            continue
        etype = ev.get('type')
        if etype == 'turn.completed':
            turn_completed = True
        elif etype in ('item.started', 'item.updated', 'item.completed'):
            item = ev.get('item')
            if not isinstance(item, dict):
                continue
            itype = item.get('type')
            if itype == 'collab_tool_call':
                tool = str(item.get('tool') or '')
                receivers = item.get('receiver_thread_ids') or []
                states = item.get('agents_states') if isinstance(item.get('agents_states'), dict) else {}
                prompt_text = str(item.get('prompt') or '').strip()
                if tool == 'spawn_agent' and etype == 'item.completed' and item.get('status') == 'completed':
                    native_spawn_calls += max(1, len(receivers))
                for rid in receivers:
                    if not isinstance(rid, str) or not rid:
                        continue
                    if rid not in agents_by_id:
                        agents_order.append(rid)
                        label = prompt_text.splitlines()[0][:40].strip() if prompt_text else f'Codex专家{len(agents_order)}'
                        agents_by_id[rid] = {'role': label or f'Codex专家{len(agents_order)}', 'type_name': 'codex-subagent', 'status': 'running'}
                    st_obj = states.get(rid)
                    if isinstance(st_obj, dict):
                        st_val = str(st_obj.get('status') or '').lower()
                        if st_val in ('completed', 'done', 'closed', 'idle'):
                            agents_by_id[rid]['status'] = 'done'
                        elif st_val in ('errored', 'failed'):
                            agents_by_id[rid]['status'] = 'failed'
                if tool in ('wait', 'wait_agent', 'close_agent') and etype == 'item.completed' and item.get('status') == 'completed':
                    for rid in receivers:
                        if rid not in agents_by_id or agents_by_id[rid]['status'] != 'running':
                            continue
                        st_obj = states.get(rid)
                        explicit_st = str(st_obj.get('status') or '').lower() if isinstance(st_obj, dict) else ''
                        if tool == 'close_agent' or not explicit_st:
                            agents_by_id[rid]['status'] = 'done'
            elif itype == 'agent_message' and etype == 'item.completed':
                msg_text = str(item.get('text') or '').strip()
                if msg_text:
                    agent_messages.append(msg_text)
        elif etype == 'error':
            msg = str(ev.get('message') or '').strip()
            if msg and 'fallback metadata' not in msg.lower():
                fatal_error = msg[:240]

    if not agent_messages:
        raise WorkerError('Codex 多代理未返回有效文本结论', stage='worker', kind='bad_json', upstream_status='none')
    if not turn_completed and fatal_error:
        raise WorkerError('Codex 多代理执行未完成', stage='worker', kind='cli_exit', upstream_status='none')

    final_reply = agent_messages[-1]
    if len(final_reply) < 12 and len(agent_messages) > 1:
        for cand in reversed(agent_messages[:-1]):
            if len(cand) >= 12:
                final_reply = cand
                break

    delegated = []
    for rid in agents_order[:12]:
        entry = dict(agents_by_id[rid])
        if turn_completed and entry['status'] == 'running':
            entry['status'] = 'done'
        delegated.append(entry)
    return {
        'final_reply': final_reply[:11500],
        'delegated_agents': delegated,
        'duration_seconds': round(float(elapsed_seconds), 2),
        'native_subagent_calls': native_spawn_calls,
    }


class MoaToolProbe(BaseHTTPRequestHandler):
    """Receive an offline Codex MOA request and verify path + strictly allowlisted collab tools."""
    timeout = 3

    def log_message(self, *args):
        pass

    def do_POST(self):
        try:
            size = int(self.headers.get('Content-Length', '0'))
            path = self.path.split('?')[0]
            if path == '/v1/moa/responses' and 0 < size <= MAX_BODY:
                payload = json.loads(self.rfile.read(size))
                _, declared_map, _ = validate_codex_moa_tools(payload.get('tools', []))
                self.server.safe = any(ns == self.server.expected_namespace for ns, _ in declared_map.values())
        except (ValueError, KeyError, AttributeError, TypeError):
            self.server.safe = False
        self.send_error(400)


def check_codex_moa_toolset(binary, model, cwd, env, *, mode='subagents'):
    with HTTPServer(('127.0.0.1', 0), MoaToolProbe) as probe:
        probe.expected_namespace = CODEX_MOA_NAMESPACES[mode]
        probe.safe = False
        thread = threading.Thread(target=probe.serve_forever, kwargs={'poll_interval': 0.02}, daemon=True)
        thread.start()
        try:
            base = 'http://127.0.0.1:%d/v1/moa' % probe.server_port
            args = codex_moa_args(binary, model, base, mode=mode)
            probe_env = dict(env, CODEX_API_KEY='offline-probe')
            try:
                run_process(args, cwd, probe_env, b'Probe MOA toolset.', timeout=15)
            except WorkerError:
                pass
            return probe.safe
        finally:
            probe.shutdown()
            thread.join()


class ToolProbe(BaseHTTPRequestHandler):
    """Receive an offline CLI request and verify its effective model-facing tools."""
    timeout = 3

    def log_message(self, *args):
        pass

    @staticmethod
    def _unique_fields(pairs):
        fields = dict(pairs)
        if len(fields) != len(pairs):
            raise ValueError('ambiguous probe payload')
        return fields

    @staticmethod
    def _reject_constant(value):
        raise ValueError('invalid JSON constant')

    def do_POST(self):
        if self.path.split('?')[0] == self.server.api_path:
            observed_valid = False
            observed_unsafe = False
            observed_invalid = False
            try:
                lengths = self.headers.get_all('Content-Length', [])
                size = int(lengths[0]) if len(lengths) == 1 else 0
                if not (0 < size <= MAX_BODY) or self.headers.get('Transfer-Encoding') is not None:
                    observed_invalid = True
                else:
                    raw = self.rfile.read(size)
                    if len(raw) != size:
                        raise ValueError('incomplete probe payload')
                    payload = json.loads(raw, object_pairs_hook=self._unique_fields,
                                         parse_constant=self._reject_constant)
                    if not isinstance(payload, dict) or 'tools' not in payload:
                        observed_invalid = True
                    else:
                        tools = payload['tools']
                        if not isinstance(tools, list) or not all(isinstance(tool, dict) for tool in tools):
                            observed_invalid = True
                        else:
                            # Some Codex versions expose a non-executing clarification function.
                            allowed = all(
                                self.server.api_path == '/v1/responses'
                                and tool.get('type') == 'function'
                                and tool.get('name') == 'request_user_input'
                                for tool in tools
                            )
                            if allowed:
                                observed_valid = True
                            else:
                                observed_unsafe = True
            except (ValueError, RecursionError, OSError):
                observed_invalid = True
            with self.server.lock:
                self.server.seen_request = True
                if observed_unsafe:
                    self.server.unsafe_observed = True
                if observed_invalid:
                    self.server.invalid_payload = True
                if observed_valid and not self.server.unsafe_observed and not self.server.invalid_payload:
                    self.server.safe_observed = True
                self.server.safe = bool(
                    self.server.safe_observed
                    and not self.server.unsafe_observed
                    and not self.server.invalid_payload
                )
        self.send_error(400)


def check_toolset(kind, binary, model, cwd, env, *, timeout=None, outcome=None):
    probe_timeout = OFFLINE_CHECK_TIMEOUT if (timeout is None and kind == 'cc') else (15 if timeout is None else timeout)
    with HTTPServer(('127.0.0.1', 0), ToolProbe) as probe:
        probe.lock = threading.Lock()
        probe.safe = False
        probe.seen_request = False
        probe.safe_observed = False
        probe.unsafe_observed = False
        probe.invalid_payload = False
        probe.api_path = '/v1/responses' if kind == 'codex' else '/v1/messages'
        thread = threading.Thread(target=probe.serve_forever, kwargs={'poll_interval': 0.02}, daemon=True)
        thread.start()
        timed_out = False
        try:
            base = 'http://127.0.0.1:%d' % probe.server_port
            if kind == 'codex':
                args = codex_args(binary, model, base + '/v1')
                env = dict(env, CODEX_API_KEY='offline-probe')
            else:
                args = [binary, *CC_FLAGS]
                env = dict(env, ANTHROPIC_BASE_URL=base, ANTHROPIC_API_KEY='sk-ant-offline-probe',
                           CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC='1', DISABLE_AUTOUPDATER='1')
            try:
                run_process(args, cwd, env, b'Return an empty JSON object.', timeout=probe_timeout)
            except WorkerError as exc:
                # The local endpoint deliberately rejects the synthetic request; preserve timeout signal.
                timed_out = (exc.kind == 'worker_timeout')
        finally:
            probe.shutdown()
            thread.join()
        with probe.lock:
            unsafe = probe.unsafe_observed or probe.invalid_payload
            safe = bool(probe.safe)
            seen = bool(probe.seen_request)
        if unsafe:
            status = 'definitive_failure'
        elif safe:
            status = 'passed'
        elif timed_out and not seen:
            status = 'retryable_timeout'
        else:
            status = 'definitive_failure'
        if isinstance(outcome, dict):
            outcome['status'] = status
            outcome['seen_request'] = seen
            outcome['unsafe_observed'] = probe.unsafe_observed
            outcome['invalid_payload'] = probe.invalid_payload
            outcome['timed_out'] = timed_out
        return status == 'passed'


CC_FLAGS = ['--print', '--safe-mode', '--tools', '', '--strict-mcp-config', '--mcp-config',
            '{"mcpServers":{}}', '--disallowedTools', 'mcp__*', '--disable-slash-commands',
            '--no-session-persistence', '--max-turns', '1', '--output-format', 'json']


def proxy_address(origin):
    url = urlsplit(origin)
    if (not url.port or origin != f'http://{url.hostname}:{url.port}' or
            (url.hostname != '127.0.0.1' and origin != 'http://pa-gemini-proxy:8784')):
        raise ValueError('模型代理需要本机回环地址或专用 Compose 服务。')
    return url.hostname, url.port


class Harness:
    def __init__(self, kind, binary=None, adapter=None, *, proxy_origin=None, proxy_token=None, proxy_provider=None,
                 agy_bin=None, agy_home=None):
        self.kind = kind
        self.proxy_origin = proxy_origin
        self.proxy_address = None
        self.agy_bin = None
        self.agy_home = None
        self.agy_model = None
        self.agy_effort = None
        self.agy_lock_timeout = 15.0
        self.agy_auth_cooldown = 300.0
        self.offline_check_timeout = OFFLINE_CHECK_TIMEOUT
        self._retry_backoff_schedule = OFFLINE_RETRY_BACKOFF
        self._retry_jitter_ratio = 0.1
        self._check_lock = threading.Lock()
        self._install_lock = threading.Lock()
        self._install_state = 'definitive_failure'
        self._install_retry_in_flight = False
        self._install_retry_attempts = 0
        self._install_next_retry_at = 0.0
        self._install_retry_thread = None
        self._bin_stat = None
        self._auth_lock = threading.Lock()
        self._auth_failed_until = 0.0
        self._auth_failed_fingerprint = None
        self._bg_state_lock = threading.Lock()
        self._bg_cancel = None
        self._bg_pgid = None
        self._bg_done = None
        self._fg_waiters = 0

        has_proxy = any(value is not None for value in (proxy_origin, proxy_token, proxy_provider))
        has_oauth = any(value is not None for value in (agy_bin, agy_home))
        if has_oauth:
            if kind != 'antigravity':
                raise ValueError('仅 Antigravity 服务支持个人 OAuth CLI 模式。')
            if has_proxy:
                raise ValueError('Antigravity OAuth 模式与模型代理参数互斥。')
            if not agy_bin or not agy_home:
                raise ValueError('Antigravity OAuth 模式需要同时指定 CLI 路径与隔离目录。')
            self.agy_bin = Path(agy_bin)
            self.agy_home = Path(agy_home)
            self.provider = 'agy-oauth'
            self.secret = ''
            self.agy_model = (os.environ.get('PA_AGY_MODEL') or '').strip() or None
            self.agy_effort = (os.environ.get('PA_AGY_EFFORT') or '').strip() or None
            raw_lock_to = (os.environ.get('PA_AGY_HOME_LOCK_TIMEOUT') or '').strip()
            if raw_lock_to:
                try:
                    self.agy_lock_timeout = max(0.1, min(60.0, float(raw_lock_to)))
                except ValueError:
                    pass
            raw_cooldown = (os.environ.get('PA_AGY_AUTH_COOLDOWN_SECONDS') or '').strip()
            if raw_cooldown:
                try:
                    self.agy_auth_cooldown = max(1.0, min(3600.0, float(raw_cooldown)))
                except ValueError:
                    pass
            self.executable = Path(adapter or ROOT / 'ops/agy_cli_adapter.py')
        else:
            if has_proxy:
                if kind not in ('cc', 'codex', 'antigravity') or not proxy_origin or not proxy_token:
                    raise ValueError('模型代理需要指定服务地址和专用通信令牌。')
                if not 32 <= len(proxy_token) <= 1024 or not all(33 <= ord(c) <= 126 for c in proxy_token):
                    raise ValueError('模型代理通信令牌格式无效。')
                # Existing Gemini-only service configurations omit this argument.
                proxy_provider = 'gemini' if proxy_provider is None else proxy_provider
                allowed_providers = ('gemini',) if kind == 'antigravity' else ('gemini', 'deepseek', 'bedrock')
                if proxy_provider not in allowed_providers:
                    raise ValueError('模型代理的上游无效。')
                self.proxy_address = proxy_address(proxy_origin)
            self.provider = proxy_provider or 'native'
            self.secret = proxy_token if proxy_origin else os.environ.get(CREDENTIALS[kind], '').strip()
            self.model = os.environ.get('PA_CODEX_MODEL', 'gpt-5.4')
            if kind in ADAPTER_KINDS:
                self.executable = Path(adapter or ROOT / ADAPTER_KINDS[kind])
            else:
                resolved = binary or shutil.which('claude' if kind == 'cc' else 'codex')
                self.executable = Path(resolved) if resolved else None
        self.install_error = self.prepare()
        self.moa_mode_errors = {}
        self.moa_install_error = self._prepare_moa()

    def _prepare_moa(self):
        if self.kind == 'deepseekharness':
            return self.install_error
        if self.kind != 'codex':
            return '此 Harness 不支持 Worker 原生 MOA'
        if self.install_error:
            return self.install_error
        for mode in CODEX_MOA_NAMESPACES:
            error = None
            try:
                with tempfile.TemporaryDirectory(prefix='pa-moa-check-') as directory:
                    cwd, env = private_env(Path(directory))
                    if not check_codex_moa_toolset(str(self.executable), self.model, cwd, env, mode=mode):
                        error = f'Codex MOA {mode} 工具隔离检查未通过'
            except (OSError, WorkerError, UnicodeError):
                error = f'Codex MOA {mode} 离线检查未通过'
            self.moa_mode_errors[mode] = error
        if all(self.moa_mode_errors.values()):
            return self.moa_mode_errors['subagents']
        return None

    def _stat_agy_bin(self):
        try:
            st = os.lstat(self.agy_bin)
            return (st.st_ino, st.st_mtime_ns, st.st_size)
        except OSError:
            return None

    def _check_agy_cli(self):
        agy_mod = _agy_oauth_module()
        path = self.executable
        if not path or not path.is_absolute() or not path.is_file():
            return '尚未安装或指定此 Harness 的执行程序'
        bin_err = agy_mod.validate_agy_binary(self.agy_bin)
        if bin_err:
            self._bin_stat = None
            return bin_err
        bin_sig = self._stat_agy_bin()
        try:
            with tempfile.TemporaryDirectory(prefix='pa-agy-check-') as directory:
                cwd, env = private_env(Path(directory))
                run_process(
                    [sys.executable, str(path), '--check', '--agy-bin', str(self.agy_bin)],
                    cwd, env, timeout=15, controlled_adapter=True,
                    kill_pgrp_on_exit=True, provider='agy-oauth',
                )
        except WorkerError as exc:
            self._bin_stat = None
            if str(exc) == agy_mod.HEALTH_ERR_BAD_VERSION:
                return agy_mod.HEALTH_ERR_BAD_VERSION
            return '此 Harness 的离线安装检查未通过'
        except (OSError, UnicodeError):
            self._bin_stat = None
            return '此 Harness 的离线安装检查未通过'
        self._bin_stat = bin_sig
        return None

    def _compute_retry_backoff(self, attempt_idx):
        schedule = self._retry_backoff_schedule or OFFLINE_RETRY_BACKOFF
        idx = min(max(0, int(attempt_idx)), len(schedule) - 1)
        base = float(schedule[idx])
        jitter_ratio = max(0.0, float(self._retry_jitter_ratio))
        jitter = random.uniform(0.0, min(3.0, base * jitter_ratio)) if jitter_ratio > 0 else 0.0
        return min(OFFLINE_RETRY_MAX_BACKOFF, base + jitter)

    def _probe_install_status(self):
        """Return (state, error) where state is 'passed', 'retryable_timeout', or 'definitive_failure'."""
        if self.provider == 'agy-oauth':
            with self._check_lock:
                err = self._check_agy_cli()
            return ('passed', None) if err is None else ('definitive_failure', err)
        path = self.executable
        if not path or not path.is_absolute() or not path.is_file():
            return 'definitive_failure', '尚未安装或指定此 Harness 的执行程序'
        if self.kind in ('cc', 'deepseekharness') and not self.secret:
            return 'definitive_failure', '服务未配置独立的 ' + CREDENTIALS[self.kind]
        try:
            with tempfile.TemporaryDirectory(prefix='pa-check-') as directory:
                cwd, env = private_env(Path(directory))
                if self.kind == 'cc':
                    outcome = {}
                    ok = check_toolset(
                        self.kind, str(path), self.model, cwd, env,
                        timeout=self.offline_check_timeout, outcome=outcome,
                    )
                    status = outcome.get('status') or ('passed' if ok else 'definitive_failure')
                    if status == 'retryable_timeout':
                        return 'retryable_timeout', 'CLI 的工具隔离检查未通过'
                    if status != 'passed':
                        return 'definitive_failure', 'CLI 的工具隔离检查未通过'
                elif self.kind == 'codex':
                    if not check_toolset(self.kind, str(path), self.model, cwd, env):
                        return 'definitive_failure', 'CLI 的工具隔离检查未通过'
                elif self.kind == 'grokbot':
                    for key_name in GROKBOT_ENV_ALLOWLIST:
                        if key_name in os.environ:
                            env[key_name] = os.environ[key_name]
                    try:
                        run_process(
                            [sys.executable, str(path), '--check'],
                            cwd, env, timeout=12, controlled_adapter=True,
                            kill_pgrp_on_exit=True, provider='grokbot',
                        )
                    except WorkerError as exc:
                        if exc.kind == 'proxy_config':
                            return 'definitive_failure', str(exc)
                        return 'definitive_failure', '此 Harness 的离线安装检查未通过'
                elif self.kind == 'deepseekharness':
                    try:
                        run_process([sys.executable, str(path), '--check'], cwd, env, timeout=self.offline_check_timeout)
                    except WorkerError as exc:
                        if exc.kind == 'worker_timeout':
                            return 'retryable_timeout', '此 Harness 的离线安装检查未通过'
                        return 'definitive_failure', '此 Harness 的离线安装检查未通过'
                else:
                    run_process([sys.executable, str(path), '--check'], cwd, env, timeout=12)
        except (OSError, WorkerError, UnicodeError, TypeError):
            return 'definitive_failure', '此 Harness 的离线安装检查未通过'
        if not self.secret:
            return 'definitive_failure', '服务未配置独立的 ' + CREDENTIALS[self.kind]
        return 'passed', None

    def prepare(self):
        state, err = self._probe_install_status()
        done_at = time.monotonic()
        with self._install_lock:
            self._install_state = state
            if self.kind in ('deepseekharness', 'cc') and state == 'retryable_timeout':
                self._install_next_retry_at = done_at + self._compute_retry_backoff(0)
                self._install_retry_attempts = 1
            else:
                self._install_next_retry_at = 0.0
                self._install_retry_attempts = 0
        return err

    def _run_install_retry_worker(self):
        default_err = 'CLI 的工具隔离检查未通过' if self.kind == 'cc' else '此 Harness 的离线安装检查未通过'
        state, err = 'definitive_failure', default_err
        try:
            state, err = self._probe_install_status()
        except Exception:
            state, err = 'definitive_failure', default_err
        finally:
            done_at = time.monotonic()
            with self._install_lock:
                self._install_retry_in_flight = False
                self._install_state = state
                self.install_error = err
                if self.kind == 'deepseekharness':
                    self.moa_install_error = err
                if state == 'passed':
                    self._install_retry_attempts = 0
                    self._install_next_retry_at = 0.0
                elif state == 'retryable_timeout':
                    delay = self._compute_retry_backoff(self._install_retry_attempts)
                    self._install_retry_attempts += 1
                    self._install_next_retry_at = done_at + delay
                else:
                    self._install_next_retry_at = 0.0

    def _maybe_schedule_install_retry(self):
        """Trigger at most one non-blocking background re-check after backoff for retryable timeouts."""
        if self.kind not in ('deepseekharness', 'cc'):
            return
        now = time.monotonic()
        with self._install_lock:
            if (self._install_state != 'retryable_timeout'
                    or self._install_retry_in_flight
                    or now < self._install_next_retry_at):
                return
            self._install_retry_in_flight = True
        try:
            t = threading.Thread(
                target=self._run_install_retry_worker,
                name=f'pa-install-retry-{self.kind}',
                daemon=True,
            )
            self._install_retry_thread = t
            t.start()
        except Exception:
            with self._install_lock:
                self._install_retry_in_flight = False
                delay = self._compute_retry_backoff(self._install_retry_attempts)
                self._install_retry_attempts += 1
                self._install_next_retry_at = time.monotonic() + delay

    def _record_agy_auth_failure(self):
        if self.provider != 'agy-oauth':
            return
        agy_mod = _agy_oauth_module()
        _, cred_fp = agy_mod.inspect_oauth_credentials(self.agy_home)
        with self._auth_lock:
            self._auth_failed_until = time.monotonic() + self.agy_auth_cooldown
            self._auth_failed_fingerprint = cred_fp

    def _oauth_health(self):
        agy_mod = _agy_oauth_module()
        bin_err = agy_mod.validate_agy_binary(self.agy_bin)
        if bin_err:
            return {'kind': self.kind, 'provider': self.provider, 'ready': False, 'reason': bin_err}
        current_sig = self._stat_agy_bin()
        if self.install_error is not None or current_sig != self._bin_stat:
            with self._check_lock:
                if self.install_error is not None or self._stat_agy_bin() != self._bin_stat:
                    self.install_error = self._check_agy_cli()
        if self.install_error:
            return {'kind': self.kind, 'provider': self.provider, 'ready': False, 'reason': self.install_error}
        home_err = agy_mod.validate_agy_home(self.agy_home)
        if home_err:
            return {'kind': self.kind, 'provider': self.provider, 'ready': False, 'reason': home_err}
        policy_err = agy_mod.validate_agy_policy(self.agy_home)
        if policy_err:
            return {'kind': self.kind, 'provider': self.provider, 'ready': False, 'reason': policy_err}
        cred_err, cred_fp = agy_mod.inspect_oauth_credentials(self.agy_home)
        if cred_err:
            return {'kind': self.kind, 'provider': self.provider, 'ready': False, 'reason': cred_err}
        with self._auth_lock:
            if self._auth_failed_until > 0:
                if cred_fp != self._auth_failed_fingerprint or time.monotonic() >= self._auth_failed_until:
                    self._auth_failed_until = 0.0
                    self._auth_failed_fingerprint = None
                else:
                    return {'kind': self.kind, 'provider': self.provider, 'ready': False,
                            'reason': agy_mod.HEALTH_ERR_AUTH_EXPIRED}
        return {'kind': self.kind, 'provider': self.provider, 'ready': True, 'reason': agy_mod.HEALTH_OK_OAUTH}

    def proxy_health_error(self):
        connection = HTTPConnection(*self.proxy_address, timeout=2)
        try:
            connection.request('GET', '/health', headers={'Authorization': 'Bearer ' + self.secret})
            reply = connection.getresponse()
            if reply.status == 200:
                raw = reply.read(4097)
                if len(raw) <= 4096:
                    status = json.loads(raw)
                    if self.kind == 'antigravity':
                        if 'gemini_ready' in status:
                            ready = status['gemini_ready']
                        elif status.get('provider', 'gemini') == 'gemini':
                            ready = status.get('ready')
                        else:
                            ready = False
                        if ready is True:
                            return None
                        if ready is False:
                            return 'Gemini 代理尚未配置 GEMINI_API_KEY'
                    else:
                        ready = status['ready']
                        if status.get('provider', 'gemini') != self.provider:
                            return '模型代理的当前上游与服务设置不一致'
                        if ready is True:
                            return None
                        if ready is False:
                            if self.provider == 'deepseek':
                                return 'DeepSeek 代理尚未配置 DEEPSEEK_API_KEY'
                            if self.provider == 'bedrock':
                                return 'AWS Bedrock 代理尚未配置 AWS_BEARER_TOKEN_BEDROCK'
                            return 'Gemini 代理尚未配置 GEMINI_API_KEY'
        except (OSError, HTTPException, ValueError, KeyError, TypeError):
            pass
        finally:
            connection.close()
        return '无法验证模型代理连接'

    def health(self):
        if self.provider == 'agy-oauth':
            return self._oauth_health()
        self._maybe_schedule_install_retry()
        with self._install_lock:
            error = self.install_error
        if not error and self.proxy_address:
            error = self.proxy_health_error()
        reason = {'gemini': 'Gemini 代理已配置', 'deepseek': 'DeepSeek 代理已配置',
                  'bedrock': 'AWS Bedrock 代理已配置',
                  'native': '本机执行程序和凭据已配置，凭据有效性以实际请求为准'}[self.provider]
        return {'kind': self.kind, 'provider': self.provider, 'ready': error is None, 'reason': error or reason}

    def moa_health(self):
        base = self.health()
        if self.kind not in ('codex', 'deepseekharness'):
            return {**base, 'moa_ready': False, 'moa_reason': '此 Harness 不支持 Worker 原生 MOA', 'moa_modes': {}}
        with self._install_lock:
            moa_install_error = self.moa_install_error
        moa_err = None if base.get('ready') else base.get('reason')
        if not moa_err and moa_install_error:
            moa_err = moa_install_error
        ready_flag = moa_err is None
        if self.kind == 'codex':
            sub_ok = ready_flag and self.moa_mode_errors.get('subagents') is None
            swarm_ok = ready_flag and self.moa_mode_errors.get('swarm') is None
            modes = {'subagents': sub_ok, 'workflow': sub_ok, 'swarm': swarm_ok}
        else:
            modes = {'subagents': ready_flag, 'workflow': ready_flag, 'swarm': ready_flag}
        return {
            **base,
            'moa_ready': ready_flag,
            'moa_reason': moa_err or 'MOA 原生多代理已就绪',
            'moa_modes': modes,
        }

    @property
    def ready(self):
        return self.health()['ready']

    @property
    def reason(self):
        return self.health()['reason']

    def _preempt_background_oauth(self, *, deadline=None):
        with self._bg_state_lock:
            cancel_ev = self._bg_cancel
            pgid = self._bg_pgid
            done_ev = self._bg_done
        if cancel_ev is None:
            return
        cancel_ev.set()
        if isinstance(pgid, int) and pgid > 0:
            try:
                os.killpg(pgid, signal.SIGTERM)
            except (ProcessLookupError, PermissionError, OSError):
                pass
        if done_ev is not None:
            grace = 1.6 if deadline is None else min(1.6, max(0.0, deadline - time.monotonic()))
            if done_ev.wait(timeout=grace):
                return
            with self._bg_state_lock:
                pgid = self._bg_pgid
            if isinstance(pgid, int) and pgid > 0:
                _reap_process_group(pgid, deadline=deadline)
            remaining = 2.0 if deadline is None else min(2.0, max(0.0, deadline - time.monotonic()))
            done_ev.wait(timeout=remaining)

    def run(self, messages, *, skip_health=False, is_background=False, timeout_override=None):
        return self._execute(
            {'messages': messages},
            skip_health=skip_health,
            is_background=is_background,
            timeout_override=timeout_override,
        )

    def run_moa(self, payload, *, cancel_event=None, on_start=None, skip_health=False):
        """Execute one isolated native multi-agent MOA job (Codex or DeepSeekHarness)."""
        if self.kind not in ('codex', 'deepseekharness'):
            raise ValueError('当前 Harness 不支持 Worker 原生 MOA')
        if not isinstance(payload, dict):
            raise ValueError('MOA 请求格式无效')
        allowed_keys = {'job_id', 'claim_token', 'request_text', 'mode', 'timeout_seconds'}
        if set(payload) - allowed_keys:
            raise ValueError('MOA 请求包含不支持的字段')
        req_text = payload.get('request_text')
        if not isinstance(req_text, str) or not req_text.strip() or len(req_text) > 4000:
            raise ValueError('MOA 任务描述无效')
        mode = str(payload.get('mode') or 'subagents').strip().lower()
        if mode not in ('subagents', 'workflow', 'swarm'):
            raise ValueError('MOA 模式无效')
        raw_to = payload.get('timeout_seconds', MOA_RUN_TIMEOUT)
        try:
            timeout_s = max(20.0, min(float(raw_to), float(MOA_RUN_TIMEOUT)))
        except (TypeError, ValueError):
            raise ValueError('MOA timeout_seconds 无效') from None

        if not skip_health:
            health = self.moa_health()
            if not health.get('ready') or not health.get('moa_ready'):
                raise WorkerError(
                    health.get('moa_reason') or health.get('reason') or 'MOA 服务尚未就绪',
                    stage='worker', kind='worker_not_ready', upstream_status='none',
                )

        if self.kind == 'codex':
            # Codex workflow uses the same v1 toolset as subagents.
            probe_mode = 'subagents' if mode == 'workflow' else mode
            error = self.moa_mode_errors.get(probe_mode, f'Codex MOA {probe_mode} 尚未完成工具隔离检查')
            if error:
                raise WorkerError(error, stage='worker', kind='worker_not_ready', upstream_status='none')

        t0 = time.monotonic()
        with tempfile.TemporaryDirectory(prefix='pa-moa-') as directory:
            cwd, env = private_env(Path(directory))
            env[CREDENTIALS[self.kind]] = self.secret
            if self.kind == 'deepseekharness':
                args = [sys.executable, str(self.executable), '--moa']
                body = json.dumps({
                    'request_text': req_text.strip(),
                    'mode': mode,
                    'timeout_seconds': max(20.0, timeout_s - 10.0),
                }, ensure_ascii=False, separators=(',', ':')).encode('utf-8')
                raw = run_process(
                    args, cwd, env, body,
                    timeout=timeout_s,
                    controlled_adapter=True,
                    cancel_event=cancel_event,
                    on_start=on_start,
                    kill_pgrp_on_exit=True,
                    max_output=MAX_MOA_OUTPUT,
                )
                try:
                    doc = json.loads(raw.decode('utf-8').strip())
                    if (not isinstance(doc, dict)
                            or not isinstance(doc.get('final_reply'), str)
                            or not doc['final_reply'].strip()):
                        raise ValueError()
                    return {
                        'final_reply': doc['final_reply'].strip()[:11500],
                        'delegated_agents': doc.get('delegated_agents') if isinstance(doc.get('delegated_agents'), list) else [],
                        'duration_seconds': round(float(doc.get('duration_seconds') or (time.monotonic() - t0)), 2),
                        'native_subagent_calls': int(doc.get('native_subagent_calls') or 0),
                    }
                except (ValueError, TypeError):
                    raise WorkerError('DeepSeek Harness MOA 返回格式无效', stage='worker', kind='bad_json',
                                      upstream_status='none') from None
            else:
                base = (self.proxy_origin + '/v1/moa') if self.proxy_origin else 'https://api.openai.com/v1'
                args = codex_moa_args(
                    str(self.executable), self.model, base,
                    proxy_provider=self.provider if self.proxy_origin else None,
                    mode=mode,
                )
                prompt_bytes = build_codex_moa_prompt(req_text.strip(), mode=mode).encode('utf-8')
                raw = run_process(
                    args, cwd, env, prompt_bytes,
                    timeout=timeout_s,
                    controlled_adapter=False,
                    cancel_event=cancel_event,
                    on_start=on_start,
                    kill_pgrp_on_exit=True,
                    max_output=MAX_MOA_OUTPUT,
                )
                return parse_codex_moa_jsonl(raw, time.monotonic() - t0)

    def run_media(self, payload, *, skip_health=False, timeout_override=None):
        requested = _run_timeout_override(timeout_override, cap=MEDIA_RUN_TIMEOUT)
        media_deadline = time.monotonic() + (MEDIA_RUN_TIMEOUT if requested is None else requested)
        _remaining_run_budget(media_deadline)
        mode = media_mode(payload)
        media_kind, raw_bytes, _ = decode_media(payload)
        if not supports_media(self.kind, self.provider, media_kind):
            raise ValueError('此服务不支持此媒体类型')
        if mode == 'transcribe' and not self.proxy_address:
            raise ValueError('此服务不支持语音听写模式')
        if self.proxy_address:
            if not skip_health:
                health = self.health()
                if not health['ready']:
                    raise WorkerError(health['reason'], stage='worker', kind='worker_not_ready', upstream_status='none')
            body = json.dumps(payload, ensure_ascii=(self.provider != 'agy-oauth'), separators=(',', ':')).encode('utf-8')
            remaining = _remaining_run_budget(media_deadline)
            connection = HTTPConnection(*self.proxy_address, timeout=remaining)
            try:
                connection.request(
                    'POST', '/v1/media', body=body,
                    headers={
                        'Authorization': 'Bearer ' + self.secret,
                        'Content-Type': 'application/json',
                        'X-Personal-Agent-Upstream': self.provider,
                        'X-Personal-Agent-Client': self.kind,
                        'X-Personal-Agent-Timeout': str(remaining),
                    },
                )
                reply = connection.getresponse()
                raw = reply.read(MAX_OUTPUT + 1)
                if reply.status != 200 or len(raw) > MAX_OUTPUT:
                    stage, kind, up_status, retry_after = 'proxy', 'provider_http', str(reply.status), None
                    try:
                        err_doc = json.loads(raw[:4096]) if raw else {}
                        err_obj = err_doc.get('error') if isinstance(err_doc, dict) else None
                        if isinstance(err_obj, dict):
                            stage = err_obj.get('stage', stage)
                            kind = err_obj.get('kind', kind)
                            up_status = err_obj.get('upstream_status', up_status)
                            retry_after = parse_retry_after(err_obj.get('retry_after_seconds'))
                    except (ValueError, TypeError):
                        pass
                    raise WorkerError('媒体分析服务未能完成请求', stage=stage, kind=kind,
                                      upstream_status=up_status, retry_after_seconds=retry_after)
                parsed = json.loads(raw)
                try:
                    if mode == 'transcribe':
                        return validate_media_transcript(parsed.get('result'))
                    if mode == 'extract':
                        return validate_image_extract(parsed.get('result'))
                    return validate_media_analysis(parsed.get('result'))
                except ValueError:
                    raise WorkerError('媒体分析服务返回格式无效', stage='provider', kind='bad_json',
                                      upstream_status='200') from None
            except WorkerError:
                raise
            except TimeoutError:
                raise WorkerError('媒体分析服务暂时不可用', stage='proxy', kind='provider_timeout',
                                  upstream_status='none') from None
            except (OSError, HTTPException, ValueError, TypeError, RecursionError):
                raise WorkerError('媒体分析服务暂时不可用', stage='proxy', kind='network',
                                  upstream_status='none') from None
            finally:
                connection.close()
        if self.kind == 'antigravity' and self.provider != 'agy-oauth':
            raise WorkerError('Antigravity 媒体分析需要已配置的 Gemini 私有代理',
                              stage='worker', kind='worker_not_ready', upstream_status='none')
        if self.kind in ('deepseekharness', 'grokbot') or (self.kind == 'antigravity' and self.provider == 'agy-oauth'):
            if requested is not None:
                result = self._execute(
                    payload, media=True, skip_health=skip_health,
                    timeout_override=_remaining_run_budget(media_deadline),
                )
            else:
                result = self._execute(payload, media=True, skip_health=skip_health)
        else:
            result = self._execute(
                {'messages': voice_transcript_messages(raw_bytes)},
                skip_health=skip_health,
                timeout_override=_remaining_run_budget(media_deadline),
            )
        try:
            return validate_image_extract(result) if mode == 'extract' else validate_media_analysis(result)
        except ValueError:
            raise WorkerError('媒体分析服务返回格式无效', stage='worker', kind='bad_json',
                              upstream_status='none',
                              provider='agy-oauth' if self.provider == 'agy-oauth' else None) from None

    def _execute_agy_oauth(self, body, *, media=False, is_background=False, timeout_override=None):
        default_cap = _default_run_timeout(media=media, is_background=is_background)
        max_cap = _max_run_timeout(media=media, is_background=is_background)
        requested = _run_timeout_override(timeout_override, cap=max_cap)
        deadline = time.monotonic() + (default_cap if requested is None else requested)
        agy_mod = _agy_oauth_module()
        cancel_ev = None
        done_ev = None
        fg_registered = False
        bg_registered = False
        try:
            if not is_background:
                with self._bg_state_lock:
                    self._fg_waiters += 1
                    fg_registered = True
                if timeout_override is None:
                    self._preempt_background_oauth()
                else:
                    self._preempt_background_oauth(deadline=deadline)
            else:
                cancel_ev = threading.Event()
                done_ev = threading.Event()
                with self._bg_state_lock:
                    if self._fg_waiters > 0:
                        raise WorkerError('后台任务已让位给前台请求', stage='worker', kind='worker_busy',
                                          upstream_status='none', provider='agy-oauth')
                    self._bg_cancel = cancel_ev
                    self._bg_pgid = None
                    self._bg_done = done_ev
                    bg_registered = True

            def _on_start(pid):
                if not is_background:
                    return
                with self._bg_state_lock:
                    self._bg_pgid = pid
                    should_stop = (self._fg_waiters > 0 or (cancel_ev is not None and cancel_ev.is_set()))
                if should_stop:
                    try:
                        os.killpg(pid, signal.SIGTERM)
                    except (ProcessLookupError, PermissionError, OSError):
                        pass

            try:
                eff_lock_timeout = min(float(self.agy_lock_timeout), _remaining_run_budget(deadline))
                with agy_mod.acquire_agy_home_lock(
                    self.agy_home, timeout=eff_lock_timeout, cancel_event=cancel_ev,
                ) as lock_fd:
                    if is_background:
                        with self._bg_state_lock:
                            if self._fg_waiters > 0 or (cancel_ev is not None and cancel_ev.is_set()):
                                raise agy_mod.HomeLockPreempted()
                    # Re-check policy, binary, home, credentials, and cooldown AFTER acquiring HOME lock.
                    _remaining_run_budget(deadline)
                    live_health = self._oauth_health()
                    if not live_health['ready']:
                        reason = live_health['reason']
                        err_kind = ('proxy_config' if reason in agy_mod.SECURITY_CONFIG_HEALTH_REASONS
                                    else 'worker_not_ready')
                        raise WorkerError(reason, stage='worker', kind=err_kind,
                                          upstream_status='none', provider='agy-oauth')
                    _remaining_run_budget(deadline)
                    with tempfile.TemporaryDirectory(prefix='pa-harness-') as directory:
                        tmp_dir = Path(directory)
                        cwd, env = private_env(tmp_dir)
                        # Strict allowlist: never inject GEMINI_API_KEY, proxy token, or other provider keys.
                        env.pop('GEMINI_API_KEY', None)
                        if self.agy_model:
                            env['PA_AGY_MODEL'] = self.agy_model
                        if self.agy_effort:
                            env['PA_AGY_EFFORT'] = self.agy_effort
                        rem_proc = _remaining_run_budget(deadline)
                        fg_cli_cap = (MAX_FOREGROUND_RUN_TIMEOUT - 5.0) if requested is not None else 165.0
                        cli_cap = 85.0 if media else (55.0 if is_background else fg_cli_cap)
                        cli_timeout = _adapter_cli_timeout(rem_proc, cap=cli_cap)
                        err_meta = tmp_dir / 'err-meta.json'
                        args = [
                            sys.executable, str(self.executable),
                            '--agy-bin', str(self.agy_bin),
                            '--agy-home', str(self.agy_home),
                            '--lock-fd', str(lock_fd),
                            '--parent-pid', str(os.getpid()),
                            '--error-meta', str(err_meta),
                            '--timeout', str(cli_timeout),
                        ]
                        if media:
                            args.append('--media')
                        try:
                            return run_process(
                                args, cwd, env, body,
                                timeout=_remaining_run_budget(deadline),
                                controlled_adapter=True,
                                error_meta_path=err_meta,
                                cancel_event=cancel_ev,
                                on_start=_on_start if is_background else None,
                                kill_pgrp_on_exit=True,
                                provider='agy-oauth',
                                pass_fds=(lock_fd,),
                            )
                        except WorkerError as exc:
                            if exc.kind == 'provider_auth':
                                self._record_agy_auth_failure()
                            raise
            except agy_mod.HomeLockPreempted:
                raise WorkerError('后台任务已让位给前台请求', stage='worker', kind='worker_busy',
                                  upstream_status='none', provider='agy-oauth') from None
            except agy_mod.HomeLockBusy:
                raise WorkerError('Antigravity OAuth 凭据目录正被其他进程占用，请稍后重试',
                                  stage='worker', kind='home_busy', upstream_status='none',
                                  retry_after_seconds=3, provider='agy-oauth') from None
            except RuntimeError as exc:
                reason = str(exc)
                err_kind = 'proxy_config' if reason in agy_mod.SECURITY_CONFIG_HEALTH_REASONS else 'worker_not_ready'
                raise WorkerError(reason, stage='worker', kind=err_kind,
                                  upstream_status='none', provider='agy-oauth') from None
        finally:
            if fg_registered:
                with self._bg_state_lock:
                    self._fg_waiters = max(0, self._fg_waiters - 1)
            if bg_registered:
                with self._bg_state_lock:
                    if self._bg_done is done_ev:
                        self._bg_cancel = None
                        self._bg_pgid = None
                        self._bg_done = None
                if done_ev is not None:
                    done_ev.set()

    def _execute(self, payload, *, media=False, skip_health=False, is_background=False, timeout_override=None):
        default_cap = _default_run_timeout(media=media, is_background=is_background)
        max_cap = _max_run_timeout(media=media, is_background=is_background)
        requested = _run_timeout_override(timeout_override, cap=max_cap)
        deadline = time.monotonic() + (default_cap if requested is None else requested)
        _remaining_run_budget(deadline)
        if not skip_health:
            health = self.health()
            if not health['ready']:
                is_sec_cfg = (self.provider == 'agy-oauth'
                              and health['reason'] in _agy_oauth_module().SECURITY_CONFIG_HEALTH_REASONS)
                raise WorkerError(health['reason'], stage='worker',
                                  kind='proxy_config' if is_sec_cfg else 'worker_not_ready',
                                  upstream_status='none',
                                  provider='agy-oauth' if self.provider == 'agy-oauth' else None)
        body = json.dumps(payload, ensure_ascii=(self.kind not in ADAPTER_KINDS), separators=(',', ':')).encode('utf-8')
        if self.provider == 'agy-oauth':
            if timeout_override is not None:
                raw = self._execute_agy_oauth(body, media=media, is_background=is_background, timeout_override=_remaining_run_budget(deadline))
            else:
                raw = self._execute_agy_oauth(body, media=media, is_background=is_background)
        else:
            with tempfile.TemporaryDirectory(prefix='pa-harness-') as directory:
                cwd, env = private_env(Path(directory))
                env[CREDENTIALS[self.kind]] = self.secret
                if self.kind == 'codex':
                    args = codex_args(str(self.executable), self.model, (self.proxy_origin or 'https://api.openai.com') + '/v1',
                                      proxy_provider=self.provider if self.proxy_origin else None)
                elif self.kind == 'cc':
                    args = [str(self.executable), *CC_FLAGS]
                    env['CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC'] = '1'
                    if self.proxy_origin:
                        env['ANTHROPIC_BASE_URL'] = self.proxy_origin
                        env['ANTHROPIC_CUSTOM_HEADERS'] = 'X-Personal-Agent-Upstream: ' + self.provider
                        env['DISABLE_AUTOUPDATER'] = '1'
                elif self.kind == 'antigravity':
                    rem_proc = _remaining_run_budget(deadline)
                    fg_agy_cap = (MAX_FOREGROUND_RUN_TIMEOUT - 5.0) if requested is not None else 165.0
                    agy_cap = 55.0 if is_background else fg_agy_cap
                    args = [
                        sys.executable, str(self.executable),
                        '--timeout', str(_adapter_cli_timeout(rem_proc, cap=agy_cap)),
                    ]
                    if self.proxy_origin:
                        env['PA_GEMINI_PROXY_ORIGIN'] = self.proxy_origin
                elif self.kind == 'grokbot':
                    for key_name in GROKBOT_ENV_ALLOWLIST:
                        if key_name in os.environ:
                            env[key_name] = os.environ[key_name]
                    err_meta = Path(directory) / 'err-meta.json'
                    rem_proc = _remaining_run_budget(deadline)
                    fg_grok_cap = (MAX_FOREGROUND_RUN_TIMEOUT - 5.0) if requested is not None else 85.0
                    grok_cap = 85.0 if media else (55.0 if is_background else fg_grok_cap)
                    args = [
                        sys.executable, str(self.executable),
                        '--error-meta', str(err_meta),
                        '--timeout', str(_adapter_cli_timeout(rem_proc, cap=grok_cap)),
                    ]
                    if media:
                        args.append('--media')
                    raw = run_process(
                        args, cwd, env, body,
                        timeout=_remaining_run_budget(deadline),
                        controlled_adapter=True,
                        error_meta_path=err_meta,
                        kill_pgrp_on_exit=True,
                        provider='grokbot',
                    )
                else:
                    args = [sys.executable, str(self.executable)]
                    if media:
                        args.append('--media')
                    if self.kind == 'deepseekharness':
                        rem_proc = _remaining_run_budget(deadline)
                        fg_dsh_cap = (MAX_FOREGROUND_RUN_TIMEOUT - 5.0) if requested is not None else 165.0
                        dsh_cap = 95.0 if media else (55.0 if is_background else fg_dsh_cap)
                        args.extend(['--timeout', str(_adapter_cli_timeout(rem_proc, cap=dsh_cap))])
                if self.kind != 'grokbot':
                    if self.kind not in ADAPTER_KINDS:
                        body = PROMPT.encode() + body
                    raw = run_process(
                        args, cwd, env, body,
                        timeout=_remaining_run_budget(deadline),
                        controlled_adapter=(self.kind in ADAPTER_KINDS),
                    )
        try:
            content = raw.decode('utf-8').strip()
            if self.kind == 'cc':
                envelope = json.loads(content)
                if envelope.get('is_error') or envelope.get('subtype') != 'success':
                    raise ValueError()
                content = envelope['result'].strip()
            if content.startswith('```json\n') and content.endswith('\n```'):
                content = content[8:-4]
            result = json.loads(content)
            if not isinstance(result, dict):
                raise ValueError()
            return result
        except (ValueError, TypeError, KeyError, AttributeError, RecursionError):
            raise WorkerError('Harness 未返回所需的 JSON 对象', stage='worker', kind='bad_json',
                              upstream_status='none',
                              provider='agy-oauth' if self.provider == 'agy-oauth' else None) from None


class Handler(BaseHTTPRequestHandler):
    timeout = 10

    def log_message(self, *args):
        pass

    def reply(self, status, value, *, extra_headers=None, half_close=False):
        if getattr(self, '_response_started', False):
            return
        self._response_started = True
        data = json.dumps(value).encode()
        try:
            self.send_response(status)
            self.send_header('Content-Type', 'application/json')
            self.send_header('Cache-Control', 'no-store')
            if extra_headers:
                for key, val in extra_headers.items():
                    self.send_header(key, val)
            self.send_header('Content-Length', str(len(data)))
            self.end_headers()
            self.wfile.write(data)
            self.wfile.flush()
            if half_close:
                self.close_connection = True
                try:
                    self.connection.shutdown(socket.SHUT_WR)
                except OSError:
                    pass
        except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError):
            self.close_connection = True
            return

    def authorized(self):
        if hmac.compare_digest(self.headers.get('Authorization', '').encode('latin1'), self.server.auth):
            return True
        self.reply(401, {'error': '需要服务令牌'})
        return False

    def _harness_health(self):
        harness = self.server.harness
        if hasattr(harness, 'health'):
            return harness.health()
        return {'ready': bool(getattr(harness, 'ready', False)), 'reason': str(getattr(harness, 'reason', ''))}

    def do_GET(self):
        if self.authorized():
            route_path = self.path.partition('?')[0]
            if route_path == '/metrics':
                self.reply(200, self.server.metrics.snapshot())
            elif route_path == '/health':
                health = self._harness_health()
                self.server.metrics.set_gauge('pa_worker_ready', 1 if health.get('ready') else 0)
                self.reply(200, health, extra_headers={'X-Personal-Agent-Expect-Continue': '1'})
            elif route_path == '/v1/moa/health':
                harness = self.server.harness
                health = harness.moa_health() if hasattr(harness, 'moa_health') else self._harness_health()
                self.reply(200, health)
            else:
                self.reply(404, {'error': '接口不存在'})

    def _handle_moa_cancel(self):
        try:
            sizes = self.headers.get_all('Content-Length', [])
            size = int(sizes[0]) if len(sizes) == 1 else 0
            if size < 0 or size > 4096 or self.headers.get('Transfer-Encoding'):
                raise ValueError()
            raw = self.rfile.read(size) if size else b'{}'
            payload = json.loads(raw) if raw.strip() else {}
            if not isinstance(payload, dict):
                raise ValueError()
            target_id = payload.get('job_id')
            target_token = payload.get('claim_token')
        except (ValueError, TypeError):
            self.reply(400, {'error': '取消请求格式无效'})
            return
        cancelled = self.server.cancel_active_moa(target_id, claim_token=target_token)
        self.reply(200, {'ok': True, 'cancelled': cancelled})

    def _handle_moa(self):
        if not hasattr(self.server.harness, 'run_moa') or getattr(self.server.harness, 'kind', '') not in ('codex', 'deepseekharness'):
            self.reply(404, {'error': '当前 Harness 不支持原生 MOA'})
            return
        if not self.server.moa_slot.acquire(blocking=False):
            self.server.metrics.inc('pa_worker_busy_rejected_total')
            self.server.metrics.inc('pa_worker_runs_total', {'kind': 'worker_busy', 'result': 'rejected', 'status': '429'})
            self.reply(429, {'error': 'MOA 后台通道正忙，请稍后重试', 'stage': 'worker', 'kind': 'worker_busy', 'upstream_status': 'none'})
            return
        t0 = time.monotonic()
        cancel_ev = threading.Event()
        done_ev = threading.Event()
        try:
            harness = self.server.harness
            health = harness.moa_health() if hasattr(harness, 'moa_health') else self._harness_health()
            if not health.get('ready') or not health.get('moa_ready'):
                self.reply(503, {
                    'error': health.get('moa_reason') or health.get('reason') or 'MOA 服务尚未就绪',
                    'stage': 'worker', 'kind': 'worker_not_ready', 'upstream_status': 'none',
                })
                return
            sizes = self.headers.get_all('Content-Length', [])
            if len(sizes) != 1 or self.headers.get('Transfer-Encoding'):
                raise ValueError()
            size = int(sizes[0])
            if not 1 <= size <= MAX_BODY:
                self.reply(413 if size > MAX_BODY else 400, {'error': '请求大小无效'})
                return
            raw = self.rfile.read(size)
            if len(raw) != size:
                raise ValueError()
            payload = json.loads(raw)
            if not isinstance(payload, dict):
                raise ValueError()
            job_id = payload.get('job_id')
            claim_token = payload.get('claim_token')
            self.server.register_active_moa(job_id, cancel_ev, done_ev, claim_token=claim_token)

            def _on_start(pid):
                self.server.set_active_moa_pid(cancel_ev, pid)

            result = self.server.harness.run_moa(
                payload, cancel_event=cancel_ev, on_start=_on_start, skip_health=True,
            )
            self.server.metrics.inc('pa_worker_runs_total', {'kind': 'ok', 'result': 'ok', 'status': '200'})
            self.server.metrics.observe('pa_worker_run_duration_seconds', time.monotonic() - t0, {'stage': 'worker'})
            self.reply(200, {'result': result})
        except (ValueError, TypeError, RecursionError):
            self.reply(400, {'error': 'MOA 请求格式无效', 'stage': 'worker', 'kind': 'invalid_input', 'upstream_status': 'none'})
        except WorkerError as exc:
            status_code = 499 if cancel_ev.is_set() else 502
            self.server.metrics.inc('pa_worker_runs_total', {'kind': exc.kind, 'result': 'error', 'status': str(status_code)})
            self.reply(status_code, {
                'error': '任务已取消' if cancel_ev.is_set() else str(exc),
                'stage': exc.stage, 'kind': 'cancelled' if cancel_ev.is_set() else exc.kind,
                'upstream_status': exc.upstream_status,
            })
        except OSError:
            self.reply(502, {'error': 'MOA 执行暂时不可用', 'stage': 'worker', 'kind': 'network', 'upstream_status': 'none'})
        finally:
            self.server.clear_active_moa(cancel_ev, done_ev)
            self.server.moa_slot.release()

    def do_POST(self):
        if not self.authorized():
            return
        if self.path == '/v1/moa/cancel':
            self._handle_moa_cancel()
            return
        if self.path == '/v1/moa':
            self._handle_moa()
            return
        media = self.path == '/v1/media' and hasattr(self.server.harness, 'run_media')
        if self.path != '/v1/run' and not media:
            self.reply(404, {'error': '接口不存在'})
            return
        is_background = (not media and self.headers.get('X-Personal-Agent-Priority') == 'background')
        limits = self.headers.get_all('X-Personal-Agent-Timeout', [])
        if len(limits) > 1 or (limits and ',' in limits[0]):
            self.reply(400, {'error': 'Harness 请求只能指定一个时限', 'stage': 'worker',
                             'kind': 'invalid_input', 'upstream_status': 'none'})
            return
        hdr_cap = _max_run_timeout(media=media, is_background=is_background)
        run_budget = _run_timeout_override(limits[0], cap=hdr_cap) if limits else None
        deadline = time.monotonic() + run_budget if run_budget is not None else None
        if run_budget == 0:
            self.reply(502, {'error': 'Harness 请求时间已用尽', 'stage': 'worker',
                             'kind': 'worker_timeout', 'upstream_status': 'none'})
            return
        # For OAuth Antigravity workers, inspect lock-free OAuth security/config health AND pre-body
        # mode/media checks BEFORE slot acquisition so a busy slot NEVER turns a tampered OAuth
        # policy (`proxy_config`) into `429 worker_busy` that could fall over to DeepSeek, while
        # keeping non-OAuth SDK workers at the exact baseline proxy health probe count (1 idle / 0 busy).
        if getattr(self.server.harness, 'provider', None) == 'agy-oauth':
            pre_health = self._harness_health()
            pre_is_oauth = True
            if pre_is_oauth:
                self.server.metrics.set_gauge('pa_worker_ready', 1 if pre_health.get('ready') else 0)
                pre_sec_cfg = (not pre_health.get('ready')
                               and pre_health.get('reason') in _agy_oauth_module().SECURITY_CONFIG_HEALTH_REASONS)
                if media:
                    harness = self.server.harness
                    actual_provider = pre_health.get('provider') or getattr(harness, 'provider', None)
                    actual_kind = pre_health.get('kind') or getattr(harness, 'kind', None)
                    expected_provider = (self.headers.get('X-Personal-Agent-Expected-Provider') or '').strip()
                    declared_media_kind = (self.headers.get('X-Personal-Agent-Media-Kind') or '').strip()
                    unsupported_kind = bool(declared_media_kind and actual_kind and actual_provider
                                            and not supports_media(actual_kind, actual_provider, declared_media_kind))
                    if pre_sec_cfg and not unsupported_kind:
                        self.server.metrics.inc('pa_worker_runs_total', {'kind': 'proxy_config', 'result': 'rejected', 'status': '503'})
                        self.reply(503, {'error': pre_health['reason'], 'stage': 'worker', 'kind': 'proxy_config',
                                         'upstream_status': 'none', 'provider': 'agy-oauth'}, half_close=True)
                        return
                    if expected_provider and actual_provider and expected_provider != actual_provider:
                        self.server.metrics.inc('pa_worker_runs_total', {'kind': 'proxy_upstream_mismatch', 'result': 'rejected', 'status': '409'})
                        self.reply(409, {'error': '服务认证模式已变化，已拒绝接收此媒体请求',
                                         'stage': 'worker', 'kind': 'proxy_upstream_mismatch', 'upstream_status': 'none'}, half_close=True)
                        return
                    if unsupported_kind:
                        self.server.metrics.inc('pa_worker_runs_total', {'kind': 'invalid_input', 'result': 'rejected', 'status': '400'})
                        self.reply(400, {'error': '此服务不支持此媒体类型',
                                         'stage': 'worker', 'kind': 'invalid_input', 'upstream_status': 'none'}, half_close=True)
                        return
                elif pre_sec_cfg:
                    self.server.metrics.inc('pa_worker_runs_total', {'kind': 'proxy_config', 'result': 'rejected', 'status': '503'})
                    self.reply(503, {'error': pre_health['reason'], 'stage': 'worker', 'kind': 'proxy_config',
                                     'upstream_status': 'none', 'provider': 'agy-oauth'}, half_close=True)
                    return
        active_slot = self.server.bg_slot if is_background else self.server.slot
        acquired = active_slot.acquire(blocking=False)
        # Check foreground occupancy while holding the background slot. A foreground
        # request arriving after this check can still start immediately.
        if acquired and is_background and self.server.slot.locked():
            active_slot.release()
            acquired = False
        if not acquired:
            self.server.metrics.inc('pa_worker_busy_rejected_total')
            self.server.metrics.inc('pa_worker_runs_total', {'kind': 'worker_busy', 'result': 'rejected', 'status': '429'})
            self.reply(429, {'error': 'Harness 正在处理其他请求', 'stage': 'worker', 'kind': 'worker_busy', 'upstream_status': 'none'})
            return
        if not is_background:
            self.server.metrics.set_gauge('pa_worker_slot_in_use', 1)
        t0 = time.monotonic()
        stage_label = 'media' if media else 'worker'
        slot_owned_by_sse = False
        try:
            if deadline is not None:
                _remaining_run_budget(deadline)
            health = self._harness_health()
            self.server.metrics.set_gauge('pa_worker_ready', 1 if health.get('ready') else 0)
            is_oauth_worker = (getattr(self.server.harness, 'provider', None) == 'agy-oauth')
            is_sec_cfg = (is_oauth_worker and not health.get('ready')
                          and health.get('reason') in _agy_oauth_module().SECURITY_CONFIG_HEALTH_REASONS)
            if media:
                harness = self.server.harness
                actual_provider = getattr(harness, 'provider', None) or health.get('provider')
                actual_kind = getattr(harness, 'kind', None) or health.get('kind')
                expected_provider = (self.headers.get('X-Personal-Agent-Expected-Provider') or '').strip()
                declared_media_kind = (self.headers.get('X-Personal-Agent-Media-Kind') or '').strip()
                unsupported_kind = bool(declared_media_kind and actual_kind and actual_provider
                                        and not supports_media(actual_kind, actual_provider, declared_media_kind))
                # If OAuth security/config is broken AND this worker WOULD support the declared media kind
                # (e.g. image/voice_transcript), fail closed with 503 proxy_config BEFORE 409 so
                # WechatMedia NEVER falls over to DeepSeek even across an SDK->OAuth hot-swap!
                if is_sec_cfg and not unsupported_kind:
                    self.server.metrics.inc('pa_worker_runs_total', {'kind': 'proxy_config', 'result': 'rejected', 'status': '503'})
                    self.reply(503, {'error': health['reason'], 'stage': 'worker', 'kind': 'proxy_config',
                                     'upstream_status': 'none', 'provider': 'agy-oauth'})
                    return
                if expected_provider and actual_provider and expected_provider != actual_provider:
                    self.server.metrics.inc('pa_worker_runs_total', {'kind': 'proxy_upstream_mismatch', 'result': 'rejected', 'status': '409'})
                    self.reply(409, {'error': '服务认证模式已变化，已拒绝接收此媒体请求',
                                     'stage': 'worker', 'kind': 'proxy_upstream_mismatch', 'upstream_status': 'none'})
                    return
                if unsupported_kind:
                    self.server.metrics.inc('pa_worker_runs_total', {'kind': 'invalid_input', 'result': 'rejected', 'status': '400'})
                    self.reply(400, {'error': '此服务不支持此媒体类型',
                                     'stage': 'worker', 'kind': 'invalid_input', 'upstream_status': 'none'})
                    return
            if not health.get('ready'):
                err_kind = 'proxy_config' if is_sec_cfg else 'worker_not_ready'
                self.server.metrics.inc('pa_worker_runs_total', {'kind': err_kind, 'result': 'rejected', 'status': '503'})
                resp_body = {'error': health['reason'], 'stage': 'worker', 'kind': err_kind, 'upstream_status': 'none'}
                if is_oauth_worker:
                    resp_body['provider'] = 'agy-oauth'
                self.reply(503, resp_body)
                return
            sizes = self.headers.get_all('Content-Length', [])
            if len(sizes) != 1 or self.headers.get('Transfer-Encoding'):
                raise ValueError()
            size = int(sizes[0])
            if size > (MAX_MEDIA_BODY if media else MAX_BODY):
                self.reply(413, {'error': '请求超过大小限制'})
                return
            if size < 1:
                raise ValueError()
            if (self.headers.get('Expect') or '').strip().lower() == '100-continue':
                self.wfile.write(b'HTTP/1.1 100 Continue\r\n\r\n')
                self.wfile.flush()
            raw = self.rfile.read(size)
            if len(raw) != size:
                raise ValueError()
            payload = json.loads(raw)
            if media:
                if isinstance(self.server.harness, Harness):
                    if deadline is not None:
                        result = self.server.harness.run_media(
                            payload, skip_health=True, timeout_override=_remaining_run_budget(deadline),
                        )
                    else:
                        result = self.server.harness.run_media(payload, skip_health=True)
                else:
                    result = self.server.harness.run_media(payload)
            else:
                msgs = messages_from(payload)
                wants_sse = (not is_background) and accepts_sse(self.headers.get('Accept'))
                if wants_sse:
                    def _release_slot():
                        if not is_background:
                            self.server.metrics.set_gauge('pa_worker_slot_in_use', 0)
                        active_slot.release()

                    def _sse_worker(_progress):
                        try:
                            if isinstance(self.server.harness, Harness):
                                if deadline is not None:
                                    res = self.server.harness.run(
                                        msgs, skip_health=True, is_background=is_background,
                                        timeout_override=_remaining_run_budget(deadline),
                                    )
                                else:
                                    res = self.server.harness.run(msgs, skip_health=True, is_background=is_background)
                            else:
                                res = self.server.harness.run(msgs)
                            self.server.metrics.inc('pa_worker_runs_total', {'kind': 'ok', 'result': 'ok', 'status': '200'})
                            self.server.metrics.observe('pa_worker_run_duration_seconds', time.monotonic() - t0, {'stage': stage_label})
                            return ('result', {'result': res})
                        except WorkerError as exc:
                            self.server.metrics.inc('pa_worker_runs_total', {'kind': exc.kind, 'result': 'error', 'status': '502'})
                            self.server.metrics.observe('pa_worker_run_duration_seconds', time.monotonic() - t0, {'stage': stage_label})
                            err_body = {
                                'status': 502, 'error': str(exc), 'stage': exc.stage,
                                'kind': exc.kind, 'upstream_status': exc.upstream_status,
                            }
                            if exc.retry_after_seconds is not None:
                                err_body['retry_after_seconds'] = exc.retry_after_seconds
                            if exc.provider == 'agy-oauth' and getattr(self.server.harness, 'provider', None) == 'agy-oauth':
                                err_body['provider'] = 'agy-oauth'
                            return ('error', err_body)
                        except OSError:
                            self.server.metrics.inc('pa_worker_runs_total', {'kind': 'network', 'result': 'error', 'status': '502'})
                            self.server.metrics.observe('pa_worker_run_duration_seconds', time.monotonic() - t0, {'stage': stage_label})
                            return ('error', {
                                'status': 502, 'error': 'Harness 暂时无法执行',
                                'stage': 'worker', 'kind': 'network', 'upstream_status': 'none',
                            })

                    self._response_started = True
                    slot_owned_by_sse = True
                    hb = getattr(self.server, 'sse_heartbeat_interval', DEFAULT_HEARTBEAT_SECONDS)
                    stream_sse_response(
                        self, _sse_worker, heartbeat_interval=hb, initial_stage='model',
                        on_complete=_release_slot, thread_name='pa-worker-sse',
                    )
                    return
                if isinstance(self.server.harness, Harness):
                    if deadline is not None:
                        result = self.server.harness.run(
                            msgs, skip_health=True, is_background=is_background,
                            timeout_override=_remaining_run_budget(deadline),
                        )
                    else:
                        result = self.server.harness.run(msgs, skip_health=True, is_background=is_background)
                else:
                    result = self.server.harness.run(msgs)
            self.server.metrics.inc('pa_worker_runs_total', {'kind': 'ok', 'result': 'ok', 'status': '200'})
            self.server.metrics.observe('pa_worker_run_duration_seconds', time.monotonic() - t0, {'stage': stage_label})
            self.reply(200, {'result': result})
        except (ValueError, TypeError, RecursionError):
            self.server.metrics.inc('pa_worker_runs_total', {'kind': 'invalid_input', 'result': 'error', 'status': '400'})
            self.reply(400, {'error': '媒体请求格式无效' if media else 'messages 请求格式无效',
                             'stage': 'worker', 'kind': 'invalid_input', 'upstream_status': 'none'})
        except WorkerError as exc:
            self.server.metrics.inc('pa_worker_runs_total', {'kind': exc.kind, 'result': 'error', 'status': '502'})
            self.server.metrics.observe('pa_worker_run_duration_seconds', time.monotonic() - t0, {'stage': stage_label})
            body = {'error': str(exc), 'stage': exc.stage, 'kind': exc.kind, 'upstream_status': exc.upstream_status}
            if exc.retry_after_seconds is not None:
                body['retry_after_seconds'] = exc.retry_after_seconds
            if exc.provider == 'agy-oauth' and getattr(self.server.harness, 'provider', None) == 'agy-oauth':
                body['provider'] = 'agy-oauth'
            self.reply(502, body)
        except OSError:
            if not getattr(self, '_response_started', False):
                self.server.metrics.inc('pa_worker_runs_total', {'kind': 'network', 'result': 'error', 'status': '502'})
                self.server.metrics.observe('pa_worker_run_duration_seconds', time.monotonic() - t0, {'stage': stage_label})
                self.reply(502, {'error': 'Harness 暂时无法执行', 'stage': 'worker', 'kind': 'network', 'upstream_status': 'none'})
        finally:
            if not slot_owned_by_sse:
                if not is_background:
                    self.server.metrics.set_gauge('pa_worker_slot_in_use', 0)
                active_slot.release()


class Server(ThreadingHTTPServer):
    request_queue_size = 64

    def __init__(self, address, harness, token):
        self.harness = harness
        self.auth = b'Bearer ' + token
        self.metrics = MetricsRegistry(getattr(harness, 'kind', 'worker'))
        self.metrics.set_gauge('pa_worker_slot_in_use', 0)
        self.metrics.set_gauge('pa_worker_ready', 1 if getattr(harness, 'install_error', None) is None else 0)
        self.slot = threading.Lock()
        self.bg_slot = threading.BoundedSemaphore(1)
        self.moa_slot = threading.Lock()
        self._moa_state_lock = threading.Lock()
        self._moa_active = None
        self.connections = threading.BoundedSemaphore(16)
        super().__init__(address, Handler)

    def register_active_moa(self, job_id, cancel_ev, done_ev, *, claim_token):
        if (not isinstance(job_id, str) or not job_id.strip()
                or not isinstance(claim_token, str) or not claim_token.strip()):
            raise ValueError('MOA 请求缺少任务编号或认领令牌')
        with self._moa_state_lock:
            self._moa_active = {
                'job_id': job_id,
                'claim_token': claim_token,
                'cancel': cancel_ev,
                'pgid': None,
                'done': done_ev,
            }

    def set_active_moa_pid(self, cancel_ev, pid):
        should_kill = False
        with self._moa_state_lock:
            if self._moa_active and self._moa_active['cancel'] is cancel_ev:
                self._moa_active['pgid'] = pid
                should_kill = cancel_ev.is_set()
        if should_kill:
            _reap_process_group(pid)

    def cancel_active_moa(self, job_id=None, *, claim_token=None):
        with self._moa_state_lock:
            active = self._moa_active
            if not active:
                return False
            if active['job_id'] != job_id or active['claim_token'] != claim_token:
                return False
            cancel_ev = active['cancel']
            pgid = active['pgid']
            done_ev = active['done']
        cancel_ev.set()
        if isinstance(pgid, int) and pgid > 0:
            try:
                os.killpg(pgid, signal.SIGTERM)
            except (ProcessLookupError, PermissionError, OSError):
                pass
        if done_ev is not None and not done_ev.wait(timeout=2.0):
            with self._moa_state_lock:
                cur_pgid = self._moa_active['pgid'] if (self._moa_active and self._moa_active['cancel'] is cancel_ev) else pgid
            if isinstance(cur_pgid, int) and cur_pgid > 0:
                _reap_process_group(cur_pgid)
            done_ev.wait(timeout=2.0)
        return True

    def clear_active_moa(self, cancel_ev, done_ev):
        with self._moa_state_lock:
            if self._moa_active and self._moa_active['cancel'] is cancel_ev:
                self._moa_active = None
        done_ev.set()

    def process_request(self, request, client_address):
        if not self.connections.acquire(blocking=False):
            self.metrics.inc('pa_worker_conn_rejected_total')
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except Exception:
            self.connections.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self.connections.release()


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--kind', choices=tuple(CREDENTIALS), required=True)
    parser.add_argument('--grokbot-env-file', type=Path, help='GrokBot 专用的只读配置文件')
    parser.add_argument('--token-file', required=True, type=Path)
    parser.add_argument('--host', choices=('127.0.0.1', '0.0.0.0'), default='127.0.0.1')
    parser.add_argument('--port', type=int, required=True)
    parser.add_argument('--bin', help='绝对路径，指向受信任的 Codex 或 Claude Code CLI')
    parser.add_argument('--adapter', help='绝对路径，指向受信任的 Python Harness 适配器')
    parser.add_argument('--proxy-origin', '--gemini-origin', dest='gemini_origin', help='本机或 Compose 私网模型代理')
    parser.add_argument('--proxy-token-file', '--gemini-token-file', dest='gemini_token_file', type=Path, help='代理专用通信令牌文件')
    parser.add_argument('--agy-bin', help='绝对路径，指向受信任的 Antigravity CLI（仅 OAuth 模式）')
    parser.add_argument('--agy-home', help='绝对路径，指向隔离的 Antigravity OAuth HOME 目录')
    args = parser.parse_args(argv)
    if not 1 <= args.port <= 65535 or any(p and not Path(p).is_absolute() for p in (args.bin, args.adapter, args.agy_bin, args.agy_home)):
        parser.error('请提供有效的端口和绝对程序路径')
    if (args.bin and args.kind in ADAPTER_KINDS) or (args.adapter and args.kind not in ADAPTER_KINDS):
        parser.error('程序选项与服务类型不匹配')
    if args.grokbot_env_file is not None:
        if args.kind != 'grokbot' or not args.grokbot_env_file.is_absolute():
            parser.error('--grokbot-env-file 仅适用于 GrokBot，且需要绝对路径')
        settings = read_grokbot_env(args.grokbot_env_file)
        for key in GROKBOT_ENV_KEYS:
            os.environ.pop(key, None)
        os.environ.update(settings)
    os.umask(0o077)
    token = read_token(args.token_file)
    auth_mode = os.environ.get('PA_ANTIGRAVITY_AUTH', '').strip().lower()
    if auth_mode and args.kind != 'antigravity':
        parser.error('PA_ANTIGRAVITY_AUTH 仅适用于 antigravity 服务。')
    if auth_mode not in ('', 'sdk', 'oauth'):
        parser.error('PA_ANTIGRAVITY_AUTH 仅支持 sdk 或 oauth。')
    wants_oauth = (auth_mode == 'oauth') or bool(args.agy_bin) or bool(args.agy_home)
    if wants_oauth:
        if args.kind != 'antigravity' or auth_mode != 'oauth' or not args.agy_bin or not args.agy_home:
            parser.error('Antigravity OAuth 模式需要显式设置 PA_ANTIGRAVITY_AUTH=oauth 及成对的 --agy-bin、--agy-home。')
        if args.gemini_origin or args.gemini_token_file:
            parser.error('Antigravity OAuth 模式不能同时配置模型代理参数。')
        harness = Harness(args.kind, args.bin, args.adapter, agy_bin=args.agy_bin, agy_home=args.agy_home)
    else:
        if args.kind == 'antigravity':
            provider = 'gemini' if args.gemini_origin else 'native'
        else:
            provider = os.environ.get('PA_HARNESS_PROVIDER', 'gemini' if args.gemini_origin else 'native')
        if provider not in ('native', 'gemini', 'deepseek', 'bedrock') or bool(args.gemini_origin) != bool(args.gemini_token_file):
            parser.error('运行服务的供应商或代理参数不完整。')
        proxy = {}
        if provider in ('gemini', 'deepseek', 'bedrock'):
            if not args.gemini_token_file or args.kind in ('deepseekharness', 'grokbot'):
                parser.error('仅 Codex、Claude Code 和 Antigravity 可使用已配置的模型代理。')
            proxy = {'proxy_origin': args.gemini_origin, 'proxy_token': read_token(args.gemini_token_file).decode('ascii'),
                     'proxy_provider': provider}
        harness = Harness(args.kind, args.bin, args.adapter, **proxy)
    with Server((args.host, args.port), harness, token) as server:
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass


if __name__ == '__main__':
    main()
