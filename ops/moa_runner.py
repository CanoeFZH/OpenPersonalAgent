#!/usr/bin/env python3
"""Standalone, pluggable Multi-Engine MOA (Mixture of Agents) runner & daemon.

Runs independently of any specific IM connector (`python3 -m ops.moa_runner`),
polling OpenPersonalAgent's `/api/moa-runner/*` control-plane endpoints and
dispatching claimed jobs to the appropriate isolated execution engine:

- `antigravity`: Native `agy -p --output-format stream-json` in a throwaway empty
  workspace with strict read-only permissions, `PR_SET_NO_NEW_PRIVS`, and OAuth
  auth-only sync into an isolated HOME (never mutating the main AGY HOME).
- `codex`: Native OpenAI Codex CLI multi-agent worker (`POST /v1/moa` with
  dedicated `/v1/moa/responses` protocol translation for Gemini / DeepSeek / Bedrock).
- `deepseekharness`: Native DeepSeekHarness multi-agent worker (`POST /v1/moa`
  under isolated `sdk` profile with dangerous plugins blocked).
- Custom engines: Plug in any custom engine runner via `register_moa_engine()`.

Safety invariants:
- Single-instance exclusive flock (`fcntl.LOCK_EX | LOCK_NB`) so overlapping
  `--once` cron runs or duplicate daemons never trigger `recover_stale_moa_jobs()`
  against an active job.
- `claim_token` fencing forwarded on every backend status update and worker
  `/v1/moa` + `/v1/moa/cancel` request.
- Always sends `SIGTERM` -> `SIGKILL` to the full process group on timeout, error,
  or cancellation so no orphaned subagent descendants survive.
- Sanitizes all user-facing error summaries so raw CLI stderr tails or host paths
  never leak into IM notifications.
"""
from __future__ import annotations

import argparse
from contextlib import contextmanager
import ctypes
import errno
import fcntl
import json
import os
from pathlib import Path
import re
import selectors
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from server import moa_commands
from server.wechat_format import safe_text_prefix, scrub_file_links

MOA_TIMEOUT_SECONDS = 300
LEASE_REFRESH_INTERVAL = 60
PR_SET_NO_NEW_PRIVS = 38

DEFAULT_WORKER_ENDPOINTS = {
    'codex': ('http://127.0.0.1:8781', 'codex-cloud.token'),
    'deepseekharness': ('http://127.0.0.1:8782', 'deepseekharness-cloud.token'),
}

# Explicit internal Docker Compose service aliases permitted for worker HTTP calls
# in addition to loopback (`127.0.0.1`, `localhost`).
TRUSTED_COMPOSE_WORKER_HOSTS = frozenset({
    'pa-harness-codex',
    'pa-harness-deepseekharness',
})

LOOPBACK_HOSTS = frozenset({'127.0.0.1', 'localhost', '::1'})

MOA_SETTINGS = json.dumps({
    'allowNonWorkspaceAccess': False,
    'permissions': {
        'allow': [],
        'ask': [],
        'deny': [
            'command(*)',
            'write_file(*)',
            'read_file(*)',
            'execute_url(*)',
            'mcp(*)',
        ],
    },
}, separators=(',', ':'))

_FILE_LINK_RE = re.compile(r'\[([^\]]+)\]\(file://[^)]+\)')


class MoaCancelledError(RuntimeError):
    """Raised when the user cancels a running MOA task."""


class RunnerAlreadyActiveError(RuntimeError):
    """Raised when another MOA runner instance already holds the exclusive lock."""


# ── Pluggable Engine Registry ──────────────────────────────────────────────

class MoaEngineRunner:
    """Base interface for pluggable MOA execution engines."""

    engine: str = 'custom'

    def execute(
        self,
        job: dict,
        *,
        check_cancelled=None,
        on_progress=None,
        timeout_seconds: float = MOA_TIMEOUT_SECONDS,
        context: dict | None = None,
    ) -> dict:
        raise NotImplementedError


_CUSTOM_ENGINE_REGISTRY: dict[str, object] = {}
_REGISTRY_LOCK = threading.Lock()


def register_moa_engine(name: str, runner) -> None:
    """Register a custom MOA engine runner (callable or `MoaEngineRunner` instance)."""
    key = (name or '').strip().lower()
    if not key or not re.fullmatch(r'[a-z0-9][a-z0-9._-]{0,31}', key):
        raise ValueError(f'无效的 MOA 引擎名称：{name!r}')
    if not (isinstance(runner, MoaEngineRunner) or callable(runner)):
        raise TypeError('MOA 引擎必须为 MoaEngineRunner 实例或可调用对象')
    with _REGISTRY_LOCK:
        _CUSTOM_ENGINE_REGISTRY[key] = runner


def unregister_moa_engine(name: str) -> bool:
    """Remove a previously registered custom MOA engine."""
    key = (name or '').strip().lower()
    with _REGISTRY_LOCK:
        return _CUSTOM_ENGINE_REGISTRY.pop(key, None) is not None


def get_moa_engine(name: str):
    """Return the registered custom runner for `name`, or None if using built-in dispatch."""
    key = (name or '').strip().lower()
    with _REGISTRY_LOCK:
        return _CUSTOM_ENGINE_REGISTRY.get(key)


def list_moa_engines() -> list[str]:
    """List all built-in and custom-registered MOA engine names."""
    with _REGISTRY_LOCK:
        custom = sorted(k for k in _CUSTOM_ENGINE_REGISTRY if k not in ('antigravity', 'codex', 'deepseekharness'))
    return ['antigravity', 'codex', 'deepseekharness', *custom]


# ── Process Isolation & Text Sanitization Helpers ──────────────────────────

def _make_no_new_privs_preexec():
    def _preexec():
        os.setsid()
        if sys.platform == 'linux':
            try:
                libc = ctypes.CDLL('libc.so.6', use_errno=True)
                rc = libc.prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)
                if rc != 0:
                    raise OSError(ctypes.get_errno(), 'prctl(PR_SET_NO_NEW_PRIVS) failed')
            except Exception as exc:
                raise RuntimeError('Failed to enforce PR_SET_NO_NEW_PRIVS') from exc
    return _preexec


def _kill_pgrp(proc):
    if proc is None:
        return
    pgid = getattr(proc, 'pid', None)
    if isinstance(pgid, int) and pgid > 0:
        try:
            os.killpg(pgid, signal.SIGTERM)
        except OSError:
            if proc.poll() is None:
                try:
                    proc.terminate()
                except OSError:
                    pass
    deadline = time.monotonic() + 4.0
    while proc.poll() is None and time.monotonic() < deadline:
        time.sleep(0.12)
    if isinstance(pgid, int) and pgid > 0:
        # Always send SIGKILL to the process group even if the parent exited early,
        # ensuring no surviving descendant process leaks after cancellation or exit.
        try:
            os.killpg(pgid, signal.SIGKILL)
        except OSError:
            if proc.poll() is None:
                try:
                    proc.kill()
                except OSError:
                    pass
    try:
        proc.wait(timeout=5)
    except Exception:
        pass


def sanitize_final_text(text):
    cleaned = scrub_file_links((text or '').strip())
    cleaned = re.sub(r'\n{3,}', '\n\n', cleaned)
    return safe_text_prefix(cleaned, 11500)


def build_moa_prompt(job):
    """Build the native AGY multi-agent delegation prompt according to job mode."""
    mode = (job.get('mode') or 'subagents').strip().lower()
    req = (job.get('request_text') or '').strip()
    format_rule = (
        '请输出清晰易读的中文纯文本（分段用【模块标题】，要点用“· ”开头，段落间空一行；'
        '不要使用 Markdown 标题 ###、加粗 **、反引号 `、分割线 --- 或表格；不超过 1600 字，'
        '不要包含 file:// 路径、内部工具名或“正在等待子代理”等过程废话）。'
    )
    if mode == 'workflow':
        return (
            '你是用户的 MOA（多代理协作）主协调专家。请按以下流程完成用户任务：\n'
            '1. 使用 `run_workflow` 编写简洁 Python 工作流，通过 `parallel()` 并行启动 2～3 位互补视角的专家代理'
            '（`type_name="research"`, `model="flash"`, `schema={"type":"string"}`，按任务自动拆分维度，如事实核查/方案对比/成本风险）。\n'
            '2. 严禁读写本地文件、执行系统命令或调用 MCP 工具；需要最新事实时可让专家调用 `search_web` 核实。\n'
            f'3. 等待 `parallel()` 全部返回后，由你交叉核验、消除矛盾、提炼重点，最终只输出一份统一结论。{format_rule}\n\n'
            f'【用户任务】\n{req}'
        )
    if mode == 'swarm':
        return (
            '/swarm 请作为协调者拆分下面任务，拉起 2～3 位只读研究视角专家与 1 位核验者并行分析'
            '（仅做分析与联网核查，严禁读写文件或执行终端命令），等全部汇报完毕后，输出一份统一中文结论。'
            f'{format_rule}\n\n'
            f'【用户任务】\n{req}'
        )
    return (
        '你是用户的 MOA（多代理协作）主协调专家。请严格按以下流程完成用户任务：\n'
        '1. 先使用 `invoke_subagent` 并行启动 2～3 位互补视角的专家子代理'
        '（优先 `TypeName="research"`、`Model="flash"`，各自负责一个独立维度，例如技术/方案对比、成本与风险评估、事实调研等）。'
        '如果涉及时效性事实、行情或公开产品信息，请让子代理使用 `search_web` 核实。\n'
        '2. 严禁读写本地文件、执行终端命令或调用 MCP 工具。\n'
        '3. 等待全部子代理完成回报后，由你作为统一综合专家进行交叉比对、去重纠偏，'
        f'并在你的最后一轮回复中直接给核心结论、分点依据与可执行建议。{format_rule}\n\n'
        f'【用户任务】\n{req}'
    )


class MoaStreamAccumulator:
    """Parse `agy --output-format stream-json` NDJSON lines and extract live progress + clean synthesis."""

    def __init__(self):
        self.stage = 'preparing'
        self.subagents_order = []
        self.subagents_by_key = {}
        self._slot_to_key = {}
        self.agent_steps = {}
        self.result_event = None
        self.saw_delegation = False
        self._seen_system_steps = set()
        self._anon_seq = 0

    def delegated_agents(self):
        return [dict(self.subagents_by_key[k]) for k in self.subagents_order]

    def _record_subagent(self, step_index, item_idx, item, state, *, is_invoke_launch=False, has_index=True):
        if not isinstance(item, dict):
            return False
        raw_role = item.get('role')
        raw_type = item.get('type_name')
        raw_status = item.get('status')
        has_role = isinstance(raw_role, str) and bool(raw_role.strip())
        has_type = isinstance(raw_type, str) and bool(raw_type.strip())
        conv_id = str(item.get('conversation_id') or '').strip()
        st = raw_status.strip().lower() if isinstance(raw_status, str) else ''
        if not (has_role or has_type):
            # Status-only deltas may update a known conversation but cannot invent an expert.
            if not conv_id or conv_id not in self.subagents_by_key or st not in ('running', 'queued', 'done', 'failed', 'cancelled'):
                return False
        slot_key = f'step:{step_index}:{item_idx}' if has_index else f'anon:{self._anon_seq}:{item_idx}'
        if conv_id:
            key = conv_id
            if slot_key in self.subagents_by_key and key not in self.subagents_by_key:
                idx = self.subagents_order.index(slot_key)
                self.subagents_order[idx] = key
                self.subagents_by_key[key] = self.subagents_by_key.pop(slot_key)
            self._slot_to_key[slot_key] = key
        else:
            key = self._slot_to_key.get(slot_key, slot_key)

        entry = self.subagents_by_key.get(key)
        agent_idx = (self.subagents_order.index(key) + 1) if entry is not None else (len(self.subagents_order) + 1)
        clean_role = moa_commands.normalize_agent_role(
            raw_role if has_role else '', raw_type if has_type else '', index=agent_idx, engine='antigravity',
        )
        clean_type = moa_commands._safe_agent_type(raw_type)
        # For `invoke_subagent`, the tool step transitions to DONE upon launch while the
        # subagent executes asynchronously until a `system_message` wakeup arrives.
        if st in ('done', 'failed', 'cancelled', 'running', 'queued'):
            status = st
        elif str(state or '').upper() in ('FAILED', 'CANCELLED'):
            status = str(state).lower()
        elif is_invoke_launch:
            status = 'running'
        else:
            status = 'done' if str(state or '').upper() == 'DONE' else 'running'

        if entry is None:
            self.subagents_order.append(key)
            self.subagents_by_key[key] = {'role': clean_role, 'type_name': clean_type, 'status': status}
            return True
        prev = dict(entry)
        if has_role:
            entry['role'] = clean_role
        entry['type_name'] = clean_type or entry['type_name']
        if entry['status'] == 'queued' or (entry['status'] == 'running' and status != 'queued'):
            entry['status'] = status
        return entry != prev

    def _all_settled(self):
        return bool(self.subagents_by_key) and all(
            v['status'] in ('done', 'failed', 'cancelled') for v in self.subagents_by_key.values()
        )

    def feed_line(self, raw_line):
        """Process one NDJSON line. Returns True if visible progress/stage changed."""
        if self.result_event is not None:
            return False
        line = (raw_line or '').strip()
        if not line or not line.startswith('{'):
            return False
        try:
            ev = json.loads(line)
        except ValueError:
            return False
        if not isinstance(ev, dict):
            return False
        etype = ev.get('event')
        changed = False
        if etype == 'step_update':
            su = ev.get('step_update')
            if not isinstance(su, dict):
                return False
            stype = str(su.get('step_type') or '')
            state = str(su.get('state') or '')
            tool_name = str(su.get('tool_name') or '')
            step_idx = su.get('step_index')
            has_index = type(step_idx) is int and step_idx >= 0
            if not has_index:
                step_idx = 0
            sub_info = su.get('subagent_info')
            if stype == 'subagent' or isinstance(sub_info, dict) or tool_name in ('invoke_subagent', 'run_workflow', 'swarm'):
                self.saw_delegation = True
                if self.stage == 'preparing':
                    self.stage = 'delegating'
                    changed = True
                subs = sub_info.get('subagents') if isinstance(sub_info, dict) else None
                is_invoke = (tool_name == 'invoke_subagent' or stype == 'subagent')
                if isinstance(subs, list) and subs:
                    if not has_index:
                        self._anon_seq += 1
                    for item_idx, item in enumerate(subs):
                        if self._record_subagent(
                            step_idx, item_idx, item, state,
                            is_invoke_launch=is_invoke, has_index=has_index,
                        ):
                            changed = True
                elif tool_name in ('run_workflow', 'swarm'):
                    if not has_index:
                        self._anon_seq += 1
                    label = '动态工作流编排' if tool_name == 'run_workflow' else '蜂群协作看板'
                    if self._record_subagent(
                        step_idx, 0, {'role': label, 'type_name': tool_name}, state,
                        is_invoke_launch=False, has_index=has_index,
                    ):
                        changed = True
            elif stype == 'system_message' and self.saw_delegation and self.subagents_order:
                # Index zero is valid. Unidentified, negative, boolean, or non-DONE events
                # do not establish that another expert finished.
                if state.upper() != 'DONE' or not has_index or step_idx in self._seen_system_steps:
                    return False
                self._seen_system_steps.add(step_idx)
                for key in self.subagents_order:
                    if self.subagents_by_key[key]['status'] == 'running':
                        self.subagents_by_key[key]['status'] = 'done'
                        changed = True
                        break
                if self._all_settled() and self.stage != 'synthesizing':
                    self.stage = 'synthesizing'
                    changed = True
            elif stype == 'agent_response':
                delta = su.get('text_delta')
                if isinstance(delta, str) and delta:
                    self.agent_steps.setdefault(step_idx, []).append(delta)
                if self.saw_delegation and self.subagents_by_key:
                    if self._all_settled() and self.stage != 'synthesizing':
                        self.stage = 'synthesizing'
                        changed = True
        elif etype == 'result':
            res = ev.get('result')
            if isinstance(res, dict):
                # Parent success provides no evidence about unfinished experts; freeze further progress.
                self.result_event = res
                return False
        return changed

    def extract_final_answer(self):
        """Return only the clean final synthesized agent response, stripping intermediate status chatter."""
        non_empty = []
        for idx in sorted(self.agent_steps):
            text = sanitize_final_text(''.join(self.agent_steps[idx]))
            if text:
                non_empty.append((idx, text))
        if non_empty:
            # Prefer the last substantial agent_response step so intermediate
            # waiting updates never pollute the unified IM reply.
            last_text = non_empty[-1][1]
            if len(last_text) >= 12 or len(non_empty) == 1:
                return last_text
            for _, candidate in reversed(non_empty[:-1]):
                if len(candidate) >= 12:
                    return candidate
            return last_text
        if isinstance(self.result_event, dict) and isinstance(self.result_event.get('response'), str):
            return sanitize_final_text(self.result_event['response'])
        return ''


def _path_overlaps(a: Path, b: Path) -> bool:
    if a == b:
        return True
    try:
        a.relative_to(b)
        return True
    except ValueError:
        pass
    try:
        b.relative_to(a)
        return True
    except ValueError:
        return False


def prepare_isolated_moa_home(agy_home, moa_home):
    """Sync only OAuth auth files under a <50ms flock into an isolated MOA HOME.

    Refuses symlinks, identical paths, or nested parent/child directories BEFORE
    creating or unlinking anything so a misconfigured `moa_home` can never touch
    the primary `agy_home` policy (`settings.json`) or credentials.
    """
    from ops import agy_cli_adapter

    if not agy_home or not moa_home:
        raise ValueError('MOA 隔离目录与主 Antigravity 目录均不能为空')
    src = Path(agy_home)
    dst = Path(moa_home)
    if src.is_symlink() or dst.is_symlink():
        raise ValueError('MOA 隔离目录不能与主 Antigravity 目录相同、重叠或为符号链接')
    src_real = src.resolve(strict=False)
    dst_real = dst.resolve(strict=False)
    if _path_overlaps(src_real, dst_real):
        raise ValueError('MOA 隔离目录不能与主 Antigravity 目录相同、重叠或为符号链接')
    if not src_real.is_dir():
        raise RuntimeError('缺少主 Antigravity OAuth 目录')

    for rel in ('', '.gemini', '.gemini/antigravity-cli', '.gemini/config', '.config', '.config/antigravity'):
        p = dst_real / rel if rel else dst_real
        if p.is_symlink():
            raise ValueError('MOA 隔离目录包含非法符号链接')
        p.mkdir(parents=True, exist_ok=True)
        p.chmod(0o700)
    stale_settings = dst_real / '.gemini/antigravity-cli/settings.json'
    if stale_settings.is_symlink() or stale_settings.exists():
        stale_settings.unlink()
    files_to_sync = (
        ('.gemini/antigravity-cli/antigravity-oauth-token', True),
        ('.gemini/antigravity-cli/installation_id', False),
        ('.config/antigravity/credential-user-scope', False),
        ('.gemini/config/config.json', False),
        ('.gemini/config/.migrated', False),
    )
    with agy_cli_adapter.acquire_agy_home_lock(src_real, timeout=15.0):
        for rel, required in files_to_sync:
            src_file = src_real / rel
            if src_file.is_symlink() or not src_file.is_file():
                if required:
                    raise RuntimeError('缺少 Antigravity OAuth 凭据文件')
                continue
            target_file = dst_real / rel
            if target_file.is_symlink():
                target_file.unlink()
            data = src_file.read_bytes()
            fd = os.open(str(target_file), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            try:
                os.write(fd, data)
            finally:
                os.close(fd)
            target_file.chmod(0o600)
    brain_dir = dst_real / '.gemini/antigravity-cli/brain'
    if brain_dir.is_dir() and not brain_dir.is_symlink():
        entries = sorted(
            (p for p in brain_dir.iterdir() if p.is_dir() and not p.is_symlink()),
            key=lambda p: p.stat().st_mtime,
            reverse=True,
        )
        for old in entries[12:]:
            shutil.rmtree(old, ignore_errors=True)
    return dst_real


def _format_moa_error(returncode, acc, stderr_text, *, timeout_seconds=MOA_TIMEOUT_SECONDS):
    """Return a sanitized user-facing error summary without leaking raw stderr or host paths."""
    timeout_mins = max(1, int(timeout_seconds) // 60)
    combined = ''
    if isinstance(acc.result_event, dict):
        status = str(acc.result_event.get('status') or '')
        err = str(acc.result_event.get('error') or acc.result_event.get('reason') or '').strip()
        combined = f'{status} {err}'.lower()
        if status == 'DEADLINE_EXCEEDED' or 'print_timeout' in combined or 'timeout' in combined:
            return f'AGY 多代理执行超时（超过 {timeout_mins} 分钟上限）'
    tail_lower = (stderr_text or '').lower()
    if returncode == 3 or 'deadline_exceeded' in tail_lower or 'print_timeout' in tail_lower:
        return f'AGY 多代理执行超时（超过 {timeout_mins} 分钟上限）'
    if any(k in combined or k in tail_lower for k in ('unauthenticated', 'unauthorized', 'invalid_grant', 'oauth', '401')):
        return 'AGY 多代理认证校验失败，请检查 OAuth 登录状态'
    if any(k in combined or k in tail_lower for k in ('resource_exhausted', 'quota', 'rate limit', '429')):
        return 'AGY 多代理模型额度或速率受限，请稍后重试'
    return f'AGY 多代理进程异常退出（code={returncode}），请稍后重试或检查运行日志'


def run_agy_moa(
    job,
    *,
    agy_bin,
    agy_home,
    moa_home,
    check_cancelled=None,
    on_progress=None,
    timeout_seconds=MOA_TIMEOUT_SECONDS,
):
    """Execute one MOA job via native `agy -p --output-format stream-json` in an empty isolated workspace."""
    if not agy_bin:
        raise RuntimeError('未配置 Antigravity CLI 可执行路径')
    agy_bin_path = Path(agy_bin)
    if agy_bin_path.is_symlink() or not agy_bin_path.is_file():
        raise RuntimeError('主机缺少 Antigravity CLI 可执行程序')
    isolated_home = prepare_isolated_moa_home(agy_home, moa_home)
    prompt = build_moa_prompt(job)
    mode = (job.get('mode') or 'subagents').strip().lower()
    work_dir = Path(tempfile.mkdtemp(prefix='pa-moa-wd-'))
    t0 = time.monotonic()
    acc = MoaStreamAccumulator()
    proc = None
    stderr_chunks = []
    try:
        work_dir.chmod(0o700)
        env = {
            'HOME': str(isolated_home),
            'XDG_CONFIG_HOME': str(isolated_home / '.config'),
            'TMPDIR': str(work_dir),
            'PATH': '/usr/local/bin:/usr/bin:/bin',
            'LANG': 'C.UTF-8',
            'LC_ALL': 'C.UTF-8',
            'TERM': 'dumb',
        }
        cmd = [str(agy_bin_path)]
        if mode != 'swarm':
            cmd.append('--disable-slash-commands')
        cmd.extend([
            '--new-project',
            '--print-timeout', f'{int(timeout_seconds)}s',
            '--output-format', 'stream-json',
            '--settings', MOA_SETTINGS,
            '--print', prompt,
        ])
        proc = subprocess.Popen(
            cmd,
            cwd=str(work_dir),
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            preexec_fn=_make_no_new_privs_preexec(),
        )
        os.set_blocking(proc.stdout.fileno(), False)
        os.set_blocking(proc.stderr.fileno(), False)
        sel = selectors.DefaultSelector()
        sel.register(proc.stdout, selectors.EVENT_READ, 'stdout')
        sel.register(proc.stderr, selectors.EVENT_READ, 'stderr')
        out_buf = bytearray()
        deadline = t0 + float(timeout_seconds) + 25.0
        next_cancel_check = t0 + 3.0
        last_progress_push = 0.0
        last_pushed_stage = ''
        last_pushed_agents = None
        last_pushed_had_agents = False
        pending_progress = False

        def _maybe_push_progress(force=False):
            nonlocal last_progress_push, last_pushed_stage, last_pushed_agents
            nonlocal last_pushed_had_agents, pending_progress
            if on_progress is None or acc.result_event is not None:
                return
            now_m = time.monotonic()
            agents_snap = moa_commands.sanitize_delegated_agents(acc.delegated_agents(), engine='antigravity')
            has_agents = bool(agents_snap)
            if not force and acc.stage == last_pushed_stage and agents_snap == last_pushed_agents:
                pending_progress = False
                return
            first_agents_ready = has_agents and not last_pushed_had_agents
            stage_changed = acc.stage != last_pushed_stage
            if not force and not stage_changed and not first_agents_ready and (now_m - last_progress_push) < 2.0:
                pending_progress = True
                return
            last_progress_push = now_m
            last_pushed_stage = acc.stage
            last_pushed_agents = agents_snap
            last_pushed_had_agents = last_pushed_had_agents or has_agents
            pending_progress = False
            try:
                on_progress(acc.stage, agents_snap)
            except Exception:
                pass

        try:
            open_streams = 2
            while open_streams > 0:
                now_m = time.monotonic()
                if now_m >= deadline:
                    _kill_pgrp(proc)
                    raise TimeoutError(f'AGY 多代理执行超过 {max(1, int(timeout_seconds) // 60)} 分钟硬时限，已中止')
                if check_cancelled is not None and now_m >= next_cancel_check:
                    next_cancel_check = now_m + 3.0
                    check_cancelled()
                if pending_progress and (now_m - last_progress_push) >= 2.0:
                    _maybe_push_progress(force=True)
                events = sel.select(timeout=0.35)
                for key, _ in events:
                    stream = key.fileobj
                    tag = key.data
                    try:
                        chunk = os.read(stream.fileno(), 65536)
                    except BlockingIOError:
                        continue
                    if not chunk:
                        sel.unregister(stream)
                        open_streams -= 1
                        continue
                    if tag == 'stderr':
                        if sum(len(c) for c in stderr_chunks) < 65536:
                            stderr_chunks.append(chunk)
                    else:
                        out_buf.extend(chunk)
                        while True:
                            nl = out_buf.find(b'\n')
                            if nl == -1:
                                break
                            raw_line = bytes(out_buf[:nl]).decode('utf-8', errors='replace')
                            del out_buf[:nl + 1]
                            if acc.feed_line(raw_line):
                                _maybe_push_progress()
            if out_buf:
                acc.feed_line(bytes(out_buf).decode('utf-8', errors='replace'))
                out_buf.clear()
            proc.wait(timeout=10)
        finally:
            sel.close()
            for stream in (proc.stdout, proc.stderr):
                if stream is not None:
                    try:
                        stream.close()
                    except OSError:
                        pass
        stderr_text = b''.join(stderr_chunks).decode('utf-8', errors='replace')
        elapsed = round(time.monotonic() - t0, 2)
        if proc.returncode != 0:
            raise RuntimeError(_format_moa_error(proc.returncode, acc, stderr_text, timeout_seconds=timeout_seconds))
        final_answer = acc.extract_final_answer()
        if not final_answer:
            raise RuntimeError('AGY 多代理未返回有效文本结论，请稍后重试')
        duration = elapsed
        raw_dur = acc.result_event.get('duration_seconds') if isinstance(acc.result_event, dict) else None
        if isinstance(raw_dur, (int, float)) and not isinstance(raw_dur, bool) and 0 <= raw_dur < float('inf'):
            duration = round(float(raw_dur), 2)
        return {
            'final_reply': final_answer,
            'delegated_agents': moa_commands.sanitize_delegated_agents(acc.delegated_agents(), engine='antigravity'),
            'duration_seconds': duration,
        }
    except MoaCancelledError:
        _kill_pgrp(proc)
        raise
    except Exception:
        _kill_pgrp(proc)
        raise
    finally:
        shutil.rmtree(work_dir, ignore_errors=True)


# ── Worker HTTP Client (Codex / DeepSeekHarness) ───────────────────────────

class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _validate_worker_origin(origin: str, *, allowed_hosts=None) -> str:
    origin = (origin or '').strip()
    parsed = urllib.parse.urlsplit(origin)
    allowed = {'127.0.0.1', 'localhost'} | TRUSTED_COMPOSE_WORKER_HOSTS
    if allowed_hosts:
        allowed |= {str(h).strip().lower() for h in allowed_hosts if str(h).strip()}
    host = (parsed.hostname or '').lower()
    if (
        parsed.scheme != 'http'
        or host not in allowed
        or not parsed.port
        or parsed.path not in ('', '/')
        or '?' in origin
        or '#' in origin
        or parsed.username is not None
    ):
        raise ValueError(
            'MOA Worker 地址必须为本机回环 http://127.0.0.1:<port> 或受信任的内部 Compose 服务地址'
        )
    return f'http://{host}:{parsed.port}'


class WorkerMoaClient:
    """Zero-retry HTTP client for isolated Codex / DeepSeekHarness `/v1/moa` workers."""

    def __init__(self, origin, token_file, *, allowed_hosts=None):
        self.origin = _validate_worker_origin(origin, allowed_hosts=allowed_hosts)
        self.token_file = Path(token_file)
        self._opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect())

    def _token(self):
        if self.token_file.is_symlink() or not self.token_file.is_file():
            raise RuntimeError('缺少对应 Harness 的通信令牌文件')
        tok = self.token_file.read_text(encoding='utf-8').strip()
        if not tok:
            raise RuntimeError('Harness 通信令牌为空')
        return tok

    def _post(self, path, payload, *, timeout):
        data = json.dumps(payload, ensure_ascii=False, separators=(',', ':')).encode('utf-8')
        headers = {
            'Authorization': 'Bearer ' + self._token(),
            'Content-Type': 'application/json; charset=utf-8',
            'Accept': 'application/json',
        }
        req = urllib.request.Request(self.origin + path, data=data, headers=headers, method='POST')
        try:
            with self._opener.open(req, timeout=timeout) as resp:
                raw = resp.read(2 * 1024 * 1024 + 1)
                if len(raw) > 2 * 1024 * 1024:
                    raise RuntimeError('MOA Worker 响应体积超限')
                return resp.status, json.loads(raw.decode('utf-8')) if raw.strip() else {}
        except urllib.error.HTTPError as exc:
            code = exc.code
            err_kind = ''
            err_msg = ''
            try:
                raw_err = exc.read(4096)
                doc = json.loads(raw_err.decode('utf-8')) if raw_err else {}
                if isinstance(doc, dict):
                    err_kind = str(doc.get('kind') or '')
                    err_msg = str(doc.get('error') or '')
            except (OSError, ValueError, UnicodeDecodeError):
                pass
            finally:
                exc.close()
            raise _WorkerHttpError(code, err_kind, err_msg) from None

    def run_moa(self, payload, *, timeout):
        _, doc = self._post('/v1/moa', payload, timeout=timeout)
        return doc

    def cancel_moa(self, job_id, *, claim_token=None):
        body = {'job_id': job_id}
        if claim_token:
            body['claim_token'] = claim_token
        try:
            self._post('/v1/moa/cancel', body, timeout=6.0)
        except Exception:
            pass


class _WorkerHttpError(RuntimeError):
    def __init__(self, status, kind, message):
        super().__init__(message or f'HTTP {status}')
        self.status = status
        self.kind = kind
        self.safe_message = _safe_worker_error_message(status, kind)


def _safe_worker_error_message(status, kind):
    if kind == 'cancelled' or status == 499:
        return '用户已取消该多代理任务'
    if status == 429 or kind == 'worker_busy':
        return '对应引擎的 MOA 后台通道正忙，请稍后重试'
    if status == 503 or kind in ('worker_not_ready', 'proxy_config'):
        return '对应引擎的 MOA 服务尚未就绪，请检查容器健康状态与凭据'
    if kind in ('provider_auth', 'backend_auth'):
        return '对应引擎的认证校验失败，请检查模型密钥配置'
    if kind == 'provider_quota':
        return '对应引擎的模型额度或速率受限，请稍后重试'
    if kind == 'worker_timeout' or kind == 'provider_timeout':
        return f'多代理执行超时（超过 {MOA_TIMEOUT_SECONDS // 60} 分钟上限）'
    if kind == 'bad_json':
        return '多代理引擎返回格式异常，未取得有效汇总结论'
    return f'多代理引擎执行失败（HTTP {status}），请稍后重试或检查运行日志'


def run_worker_moa(
    job,
    *,
    engine,
    worker_origin,
    token_file,
    check_cancelled=None,
    on_progress=None,
    timeout_seconds=MOA_TIMEOUT_SECONDS,
    allowed_hosts=None,
):
    """Execute one native Codex or DeepSeekHarness MOA job via its isolated container worker."""
    client = WorkerMoaClient(worker_origin, token_file, allowed_hosts=allowed_hosts)
    t0 = time.monotonic()
    deadline = t0 + float(timeout_seconds) + 15.0
    job_id = job['id']
    claim_token = str(job.get('claim_token') or '').strip()
    payload = {
        'job_id': job_id,
        'claim_token': claim_token,
        'request_text': (job.get('request_text') or '').strip(),
        'mode': (job.get('mode') or 'subagents').strip().lower(),
        'timeout_seconds': float(timeout_seconds),
    }

    box = {'done': threading.Event(), 'doc': None, 'exc': None}

    def _call():
        try:
            box['doc'] = client.run_moa(payload, timeout=float(timeout_seconds) + 10.0)
        except Exception as exc:
            box['exc'] = exc
        finally:
            box['done'].set()

    worker_thread = threading.Thread(target=_call, daemon=True)
    worker_thread.start()
    next_cancel_check = t0 + 1.5
    while not box['done'].wait(timeout=0.35):
        now_m = time.monotonic()
        if now_m >= deadline:
            client.cancel_moa(job_id, claim_token=claim_token)
            raise TimeoutError(
                f'{moa_commands.MOA_ENGINE_SHORT.get(engine, engine)} 多代理执行超过 {max(1, int(timeout_seconds) // 60)} 分钟硬时限，已中止'
            )
        if check_cancelled is not None and now_m >= next_cancel_check:
            next_cancel_check = now_m + 1.5
            try:
                check_cancelled()
            except MoaCancelledError:
                client.cancel_moa(job_id, claim_token=claim_token)
                raise

    if box['exc'] is not None:
        exc = box['exc']
        if isinstance(exc, _WorkerHttpError):
            if exc.status == 499 or exc.kind == 'cancelled':
                raise MoaCancelledError('用户已取消该多代理任务')
            raise RuntimeError(exc.safe_message) from None
        raise RuntimeError(
            f'{moa_commands.MOA_ENGINE_SHORT.get(engine, engine)} 多代理服务连接失败，请检查对应容器状态'
        ) from None

    doc = box['doc'] or {}
    result = doc.get('result') if isinstance(doc, dict) else None
    if not isinstance(result, dict) or not isinstance(result.get('final_reply'), str) or not result['final_reply'].strip():
        raise RuntimeError('多代理引擎未返回有效文本结论，请稍后重试')
    raw_agents = result.get('delegated_agents') if isinstance(result.get('delegated_agents'), list) else []
    agents = moa_commands.sanitize_delegated_agents(raw_agents, engine=engine)
    duration = result.get('duration_seconds')
    if (isinstance(duration, bool) or not isinstance(duration, (int, float))
            or not 0 <= duration < float('inf')):
        duration = round(time.monotonic() - t0, 2)
    final_clean = sanitize_final_text(result['final_reply'])
    if not final_clean:
        raise RuntimeError('多代理引擎未返回有效文本结论，请稍后重试')
    # Blocking workers return after completion — do NOT emit a fake post-completion `synthesizing`
    # progress notification; surface sanitized experts & duration directly in the final summary.
    return {
        'final_reply': final_clean,
        'delegated_agents': agents,
        'duration_seconds': round(float(duration), 2),
        'native_subagent_calls': int(result.get('native_subagent_calls') or 0),
    }


def _find_token_file(base: Path, engine: str, default_name: str) -> Path:
    candidates = [
        base / 'runtime' / default_name,
        base / default_name,
        base / 'runtime' / f'{engine}-local.token',
        base / f'{engine}-local.token',
    ]
    for path in candidates:
        if path.is_file() and not path.is_symlink():
            return path
    return base / default_name


def _resolve_worker_endpoint(engine, *, state_dir=None, tokens_dir=None, worker_endpoints=None):
    if isinstance(worker_endpoints, dict) and engine in worker_endpoints:
        origin, token_path = worker_endpoints[engine]
        return origin, Path(token_path)
    default_entry = DEFAULT_WORKER_ENDPOINTS.get(engine)
    if not default_entry:
        raise RuntimeError(f'不支持的 MOA 执行引擎：{engine}')
    default_origin, token_name = default_entry
    env_prefix = 'OPA_MOA_CODEX' if engine == 'codex' else 'OPA_MOA_DEEPSEEK'
    origin = (os.environ.get(f'{env_prefix}_ORIGIN') or default_origin).strip()
    env_token = (os.environ.get(f'{env_prefix}_TOKEN_FILE') or '').strip()
    if env_token:
        return origin, Path(env_token)
    eff_tokens_dir = tokens_dir or (os.environ.get('OPA_MOA_TOKENS_DIR') or '').strip()
    if eff_tokens_dir:
        return origin, _find_token_file(Path(eff_tokens_dir), engine, token_name)
    base = Path(state_dir) if state_dir is not None else Path('./runtime')
    return origin, _find_token_file(base, engine, token_name)


class MoaLeaseRevokedError(MoaCancelledError):
    """Raised when the backend rejects the runner's job lease (HTTP 401/403)."""


class MoaBackendHttpError(RuntimeError):
    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status = int(status)


def _sanitize_public_moa_error(exc, engine):
    if isinstance(exc, TimeoutError):
        return str(exc)[:240]
    msg = str(exc or '').strip()
    if msg and any(msg.startswith(pfx) for pfx in (
        'AGY 多代理', 'Codex 多代理', 'DeepSeek 多代理', '对应引擎', '多代理',
        '缺少 Antigravity', '缺少主 Antigravity', '缺少对应 Harness',
        '未配置 Antigravity', '主机缺少', '不支持的 MOA', 'MOA 隔离目录',
    )):
        return msg[:260]
    short = moa_commands.MOA_ENGINE_SHORT.get(engine, engine)
    return f'{short} 多代理执行失败，请稍后重试或检查运行日志'


def execute_moa_job(
    backend,
    job,
    *,
    agy_bin=None,
    agy_home=None,
    moa_home=None,
    state_dir=None,
    tokens_dir=None,
    worker_endpoints=None,
    moa_executor=None,
    timeout_seconds=MOA_TIMEOUT_SECONDS,
):
    """Run one claimed MOA job end-to-end across AGY / Codex / DeepSeekHarness or custom engines."""
    job_id = job['id']
    engine = (job.get('engine') or 'antigravity').strip().lower()
    claim_token = job.get('claim_token') or None

    def _update(**kwargs):
        if claim_token:
            kwargs['claim_token'] = claim_token
        return backend.update_moa_job(job_id, **kwargs)

    next_refresh = time.monotonic() + LEASE_REFRESH_INTERVAL

    def _check_cancelled():
        nonlocal next_refresh
        try:
            try:
                latest = backend.get_moa_job(job_id, claim_token=claim_token)
            except TypeError:
                latest = backend.get_moa_job(job_id)
            if latest and (latest.get('cancel_requested') or latest.get('status') == 'cancelled'):
                raise MoaCancelledError('用户已取消该多代理任务')
            if not latest or latest.get('status') != 'running':
                raise MoaLeaseRevokedError('多代理任务租约已失效或被回收')
            if claim_token and time.monotonic() >= next_refresh:
                _update()
                next_refresh = time.monotonic() + LEASE_REFRESH_INTERVAL
        except MoaCancelledError:
            raise
        except MoaBackendHttpError as exc:
            if exc.status in (401, 403, 404):
                raise MoaLeaseRevokedError('多代理任务租约已失效或被回收') from None
        except Exception:
            pass

    def _on_progress(stage, agents):
        clean_agents = moa_commands.sanitize_delegated_agents(agents if isinstance(agents, list) else [], engine=engine)
        _update(stage=stage, delegated_agents=clean_agents)

    def _finish(status, **fields):
        key = f'moa_terminal:{job_id}'
        if status != 'cancelled':
            saved = _update(status=status, stage=status, notify_key=key, **fields)
            if saved['status'] == 'running' and saved.get('cancel_requested'):
                # Cancellation committed between the last check and the terminal write.
                status = 'cancelled'
        if status == 'cancelled':
            saved = _update(
                status='cancelled', stage='cancelled', error='用户已取消任务',
                notify_text=f'已停止并取消多代理任务 {job_id}。', notify_key=key,
            )
        summary = {'status': saved['status'], 'job_id': job_id, 'engine': engine}
        if saved['status'] == 'failed':
            summary['error'] = saved['error']
        return summary

    try:
        _check_cancelled()
        _update(stage='delegating')
        custom_runner = get_moa_engine(engine) if moa_executor is None else None
        if moa_executor is not None:
            outcome = moa_executor(job, check_cancelled=_check_cancelled, on_progress=_on_progress)
        elif custom_runner is not None:
            if isinstance(custom_runner, MoaEngineRunner):
                outcome = custom_runner.execute(
                    job,
                    check_cancelled=_check_cancelled,
                    on_progress=_on_progress,
                    timeout_seconds=timeout_seconds,
                    context={'state_dir': state_dir, 'tokens_dir': tokens_dir, 'worker_endpoints': worker_endpoints},
                )
            else:
                outcome = custom_runner(job, check_cancelled=_check_cancelled, on_progress=_on_progress)
        elif engine in ('codex', 'deepseekharness'):
            origin, token_path = _resolve_worker_endpoint(
                engine, state_dir=state_dir, tokens_dir=tokens_dir, worker_endpoints=worker_endpoints,
            )
            outcome = run_worker_moa(
                job,
                engine=engine,
                worker_origin=origin,
                token_file=token_path,
                check_cancelled=_check_cancelled,
                on_progress=_on_progress,
                timeout_seconds=timeout_seconds,
            )
        elif engine == 'antigravity':
            outcome = run_agy_moa(
                job,
                agy_bin=agy_bin,
                agy_home=agy_home,
                moa_home=moa_home,
                check_cancelled=_check_cancelled,
                on_progress=_on_progress,
                timeout_seconds=timeout_seconds,
            )
        else:
            raise RuntimeError(f'不支持的 MOA 执行引擎：{engine}')
        _check_cancelled()
        final_reply = sanitize_final_text((outcome or {}).get('final_reply') or '')
        if not final_reply:
            raise RuntimeError('多代理汇总结果为空')
        raw_agents = (outcome or {}).get('delegated_agents')
        agents = moa_commands.sanitize_delegated_agents(raw_agents if isinstance(raw_agents, list) else [], engine=engine)
        raw_dur = (outcome or {}).get('duration_seconds')
        duration = (
            round(float(raw_dur), 2)
            if isinstance(raw_dur, (int, float)) and not isinstance(raw_dur, bool) and 0 <= raw_dur < float('inf')
            else None
        )
        notify_text = moa_commands.format_final_notification(
            job, final_reply, delegated_agents=agents, duration_seconds=duration,
        )
        return _finish(
            'done',
            delegated_agents=agents,
            final_reply=final_reply,
            duration_seconds=duration,
            notify_text=notify_text,
            record_history=True,
        )
    except MoaLeaseRevokedError:
        return {'status': 'lease_revoked', 'job_id': job_id, 'engine': engine}
    except MoaCancelledError:
        return _finish('cancelled')
    except MoaBackendHttpError as exc:
        if exc.status in (401, 403):
            return {'status': 'lease_revoked', 'job_id': job_id, 'engine': engine}
        err_msg = _sanitize_public_moa_error(exc, engine)
        return _finish(
            'failed',
            error=err_msg,
            notify_text=f'❌ 多代理任务 {job_id} 未完成：\n{err_msg}\n你可以稍后重新发送 /moa 需求，或直接普通对话提问。',
        )
    except Exception as exc:
        err_msg = _sanitize_public_moa_error(exc, engine)
        return _finish(
            'failed',
            error=err_msg,
            notify_text=f'❌ 多代理任务 {job_id} 未完成：\n{err_msg}\n你可以稍后重新发送 /moa 需求，或直接普通对话提问。',
        )


# ── Standalone Backend Client & Single-Instance Daemon ─────────────────────

def _validate_backend_url(url: str) -> str:
    parsed = urllib.parse.urlsplit((url or '').strip().rstrip('/'))
    host = (parsed.hostname or '').lower()
    if parsed.scheme not in ('http', 'https') or not host or parsed.query or parsed.fragment:
        raise ValueError(f'无效的 OpenPersonalAgent 后端地址：{url!r}')
    if parsed.scheme == 'http' and host not in LOOPBACK_HOSTS:
        raise ValueError('远程后端地址必须使用 HTTPS；明文 HTTP 仅允许本机回环地址')
    return parsed.geturl().rstrip('/')


class MoaBackendClient:
    """Zero-dependency stdlib client for OpenPersonalAgent's `/api/moa-runner/*` control plane."""

    def __init__(self, base_url: str, *, token: str | None = None, token_file=None, state_dir=None, timeout: float = 15.0):
        self.base_url = _validate_backend_url(base_url)
        self._explicit_token = (token or '').strip() or None
        self.token_file = Path(token_file) if token_file else None
        self.state_dir = Path(state_dir) if state_dir else None
        self.timeout = float(timeout)
        parsed = urllib.parse.urlsplit(self.base_url)
        handlers = [_NoRedirect()]
        if (parsed.hostname or '').lower() in LOOPBACK_HOSTS:
            handlers.insert(0, urllib.request.ProxyHandler({}))
        self._opener = urllib.request.build_opener(*handlers)

    def _read_regular_token(self, path: Path, label: str) -> str:
        try:
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
            try:
                if not stat.S_ISREG(os.fstat(fd).st_mode):
                    raise ValueError
                with open(fd, encoding='utf-8', closefd=False) as stream:
                    tok = stream.read().strip()
            finally:
                os.close(fd)
        except (OSError, ValueError):
            raise RuntimeError(f'无法读取 {label} 令牌文件：{path}') from None
        if not tok:
            raise RuntimeError(f'{label} 令牌文件为空：{path}')
        return tok

    def _resolve_token(self) -> str:
        if self._explicit_token:
            return self._explicit_token
        if self.token_file is not None:
            # Fail closed when an explicit token file is configured: never silently fall back to admin.token!
            return self._read_regular_token(self.token_file, 'runner')
        if self.state_dir is not None:
            runner_candidates = [self.state_dir / 'runner.token', self.state_dir / 'runtime' / 'runner.token']
            for path in runner_candidates:
                if path.exists() or path.is_symlink():
                    return self._read_regular_token(path, 'runner')
            admin_candidates = [self.state_dir / 'admin.token', self.state_dir / 'runtime' / 'admin.token']
            for path in admin_candidates:
                if path.exists() or path.is_symlink():
                    return self._read_regular_token(path, 'admin')
        raise RuntimeError('未找到 OpenPersonalAgent 的 runner.token 或 admin.token 令牌文件')

    def _request(self, method: str, path: str, body: dict | None = None, *, extra_headers: dict | None = None):
        data = None
        headers = {
            'Authorization': 'Bearer ' + self._resolve_token(),
            'Accept': 'application/json',
        }
        if extra_headers:
            headers.update(extra_headers)
        if body is not None:
            data = json.dumps(body, ensure_ascii=False, separators=(',', ':')).encode('utf-8')
            headers['Content-Type'] = 'application/json; charset=utf-8'
        req = urllib.request.Request(self.base_url + path, data=data, headers=headers, method=method)
        try:
            with self._opener.open(req, timeout=self.timeout) as resp:
                raw = resp.read(2 * 1024 * 1024 + 1)
                if len(raw) > 2 * 1024 * 1024:
                    raise RuntimeError('后端控制面响应超限')
                return json.loads(raw.decode('utf-8')) if raw.strip() else {}
        except urllib.error.HTTPError as exc:
            detail = ''
            try:
                raw_err = exc.read(4096)
                doc = json.loads(raw_err.decode('utf-8')) if raw_err else {}
                if isinstance(doc, dict):
                    err = doc.get('error')
                    detail = err.get('message', '') if isinstance(err, dict) else str(err or '')
            except (OSError, ValueError, UnicodeDecodeError):
                pass
            finally:
                exc.close()
            raise MoaBackendHttpError(exc.code, f'控制面请求失败（HTTP {exc.code}）：{detail or exc.reason}') from None

    def recover_stale(self, *, stale_only=True) -> list[dict]:
        doc = self._request('POST', '/api/moa-runner/recover', {'stale_only': True} if stale_only else {})
        return doc.get('recovered') if isinstance(doc.get('recovered'), list) else []

    def claim_next(self) -> dict | None:
        doc = self._request('POST', '/api/moa-runner/claim', {})
        job = doc.get('job') if isinstance(doc, dict) else None
        return job if isinstance(job, dict) else None

    def get_moa_job(self, job_id: str, *, claim_token: str | None = None) -> dict | None:
        extra = {'X-Runner-Lease': str(claim_token)} if claim_token else None
        doc = self._request('GET', f'/api/moa-runner/jobs/{urllib.parse.quote(job_id, safe="")}', extra_headers=extra)
        job = doc.get('job') if isinstance(doc, dict) else None
        return job if isinstance(job, dict) else None

    def update_moa_job(self, job_id: str, **fields) -> dict | None:
        payload = {k: v for k, v in fields.items() if v is not None}
        claim_tok = payload.get('claim_token')
        extra = {'X-Runner-Lease': str(claim_tok)} if claim_tok else None
        doc = self._request(
            'POST', f'/api/moa-runner/jobs/{urllib.parse.quote(job_id, safe="")}/update', payload, extra_headers=extra,
        )
        job = doc.get('job') if isinstance(doc, dict) else None
        return job if isinstance(job, dict) else None


@contextmanager
def acquire_runner_lock(lock_path: Path | None, *, state_dir=None):
    """Acquire a non-blocking exclusive flock to guarantee single-instance MOA execution."""
    lock_directory = lock_path is None and state_dir is not None
    if lock_directory:
        # The bind-mounted directory has a shared inode even on read-only mounts.
        path = Path(state_dir)
        path.mkdir(parents=True, exist_ok=True)
        fd = os.open(path, os.O_DIRECTORY | os.O_RDONLY)
    else:
        path = Path(lock_path) if lock_path is not None else Path(tempfile.gettempdir()) / 'opa-moa-runner.lock'
        if path.is_symlink():
            raise ValueError('MOA Runner 锁文件路径不能为符号链接')
        path.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as exc:
            if exc.errno in (errno.EAGAIN, errno.EACCES, errno.EWOULDBLOCK):
                raise RunnerAlreadyActiveError('已有另一个 MOA Runner 实例正在运行') from None
            raise
        if not lock_directory:
            try:
                os.ftruncate(fd, 0)
                os.write(fd, f'{os.getpid()}\n'.encode('ascii'))
            except OSError:
                pass
        yield path
    finally:
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        except OSError:
            pass
        os.close(fd)


class MoaRunnerDaemon:
    """Single-instance, IM-agnostic MOA runner daemon (`--once` or continuous loop)."""

    def __init__(
        self,
        backend,
        *,
        state_dir=None,
        tokens_dir=None,
        lock_file=None,
        agy_bin=None,
        agy_home=None,
        moa_home=None,
        worker_endpoints=None,
        moa_executor=None,
        poll_interval: float = 2.0,
        timeout_seconds: float = MOA_TIMEOUT_SECONDS,
    ):
        self.backend = backend
        self.state_dir = Path(state_dir) if state_dir is not None else None
        self.tokens_dir = Path(tokens_dir) if tokens_dir is not None else None
        self.lock_file = Path(lock_file) if lock_file is not None else None
        self.agy_bin = agy_bin
        self.agy_home = agy_home
        self.moa_home = moa_home
        self.worker_endpoints = dict(worker_endpoints) if worker_endpoints else None
        self.moa_executor = moa_executor
        self.poll_interval = max(0.2, min(60.0, float(poll_interval)))
        self.timeout_seconds = float(timeout_seconds)

    def _run_claimed_job(self, job: dict) -> dict:
        return execute_moa_job(
            self.backend,
            job,
            agy_bin=self.agy_bin,
            agy_home=self.agy_home,
            moa_home=self.moa_home,
            state_dir=self.state_dir,
            tokens_dir=self.tokens_dir,
            worker_endpoints=self.worker_endpoints,
            moa_executor=self.moa_executor,
            timeout_seconds=self.timeout_seconds,
        )

    def run_once(self, *, recover: bool = True) -> dict:
        """Acquire exclusive lock, optionally recover stale jobs, and run at most one queued job."""
        try:
            with acquire_runner_lock(self.lock_file, state_dir=self.state_dir):
                recovered = self.backend.recover_stale() if recover else []
                job = self.backend.claim_next()
                if not job:
                    return {'locked': True, 'claimed': False, 'recovered': len(recovered)}
                result = self._run_claimed_job(job)
                return {
                    'locked': True,
                    'claimed': True,
                    'recovered': len(recovered),
                    'job_id': job['id'],
                    'engine': job.get('engine') or 'antigravity',
                    'status': result.get('status'),
                }
        except RunnerAlreadyActiveError:
            return {'locked': False, 'claimed': False, 'recovered': 0}

    def run_forever(self, *, stop_event: threading.Event | None = None, recover_on_start: bool = True) -> None:
        """Run continuously under a single exclusive lock until `stop_event` or SIGINT/SIGTERM."""
        stop = stop_event or threading.Event()
        if threading.current_thread() is threading.main_thread():
            def _handle_signal(_signum, _frame):
                stop.set()
            signal.signal(signal.SIGINT, _handle_signal)
            signal.signal(signal.SIGTERM, _handle_signal)

        with acquire_runner_lock(self.lock_file, state_dir=self.state_dir):
            next_recovery = None
            while not stop.is_set():
                if recover_on_start and (next_recovery is None or time.monotonic() >= next_recovery):
                    try:
                        # A previous process may have crashed with a lease still too fresh at startup.
                        self.backend.recover_stale()
                    except Exception as exc:
                        print(f'[moa-runner] recovery error: {exc}', file=sys.stderr, flush=True)
                        stop.wait(self.poll_interval)
                        continue
                    next_recovery = time.monotonic() + LEASE_REFRESH_INTERVAL
                try:
                    job = self.backend.claim_next()
                except Exception as exc:
                    print(f'[moa-runner] claim error: {exc}', file=sys.stderr, flush=True)
                    stop.wait(self.poll_interval)
                    continue
                if not job:
                    stop.wait(self.poll_interval)
                    continue
                try:
                    self._run_claimed_job(job)
                except Exception as exc:
                    print(f'[moa-runner] job {job.get("id")} unexpected error: {exc}', file=sys.stderr, flush=True)


def _build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog='python3 -m ops.moa_runner',
        description='Standalone multi-engine MOA runner daemon for OpenPersonalAgent.',
    )
    parser.add_argument(
        '--backend',
        default=os.environ.get('OPA_BACKEND_URL', 'http://127.0.0.1:8765'),
        help='OpenPersonalAgent backend URL (default: http://127.0.0.1:8765)',
    )
    parser.add_argument(
        '--state-dir',
        default=os.environ.get('OPA_STATE_DIR', ''),
        help='Optional local runtime directory for fallback token/worker lookup',
    )
    parser.add_argument(
        '--token-file',
        default=os.environ.get('OPA_RUNNER_TOKEN_FILE') or os.environ.get('OPA_ADMIN_TOKEN_FILE', ''),
        help='Explicit path to runner.token (fails closed if missing/invalid; overrides --state-dir)',
    )
    parser.add_argument(
        '--tokens-dir',
        default=os.environ.get('OPA_MOA_TOKENS_DIR', ''),
        help='Isolated directory holding optional worker tokens (codex/deepseekharness)',
    )
    parser.add_argument(
        '--lock-file',
        default=os.environ.get('OPA_MOA_LOCK_FILE', ''),
        help='Override the default state directory lock with a shared lock file',
    )
    parser.add_argument(
        '--poll-interval',
        type=float,
        default=float(os.environ.get('OPA_MOA_POLL_INTERVAL', '2.0')),
        help='Idle queue polling interval in seconds (default: 2.0)',
    )
    parser.add_argument(
        '--timeout-seconds',
        type=float,
        default=float(os.environ.get('OPA_MOA_TIMEOUT_SECONDS', str(MOA_TIMEOUT_SECONDS))),
        help='Hard timeout per MOA job in seconds (default: 300)',
    )
    parser.add_argument(
        '--once',
        action='store_true',
        help='Claim and execute at most one queued MOA job, then exit',
    )
    parser.add_argument(
        '--no-recover',
        action='store_true',
        help='Skip stale-job recovery on startup',
    )
    parser.add_argument('--codex-origin', default=os.environ.get('OPA_MOA_CODEX_ORIGIN', ''))
    parser.add_argument('--codex-token-file', default=os.environ.get('OPA_MOA_CODEX_TOKEN_FILE', ''))
    parser.add_argument('--deepseek-origin', default=os.environ.get('OPA_MOA_DEEPSEEK_ORIGIN', ''))
    parser.add_argument('--deepseek-token-file', default=os.environ.get('OPA_MOA_DEEPSEEK_TOKEN_FILE', ''))
    parser.add_argument('--agy-bin', default=os.environ.get('OPA_MOA_AGY_BIN', ''))
    parser.add_argument('--agy-home', default=os.environ.get('OPA_MOA_AGY_HOME', ''))
    parser.add_argument('--moa-home', default=os.environ.get('OPA_MOA_AGY_ISOLATED_HOME', ''))
    return parser


def main(argv=None) -> int:
    args = _build_arg_parser().parse_args(argv)
    explicit_token_file = (args.token_file or '').strip()
    raw_state_dir = (args.state_dir or '').strip()
    if not raw_state_dir and not explicit_token_file:
        raw_state_dir = './runtime'
    state_dir = Path(raw_state_dir) if raw_state_dir else None
    tokens_dir = Path(args.tokens_dir) if args.tokens_dir else None
    worker_token_base = tokens_dir or state_dir or Path('./runtime')
    worker_endpoints = {}
    if args.codex_origin or args.codex_token_file:
        origin = args.codex_origin or DEFAULT_WORKER_ENDPOINTS['codex'][0]
        tok = Path(args.codex_token_file) if args.codex_token_file else _find_token_file(
            worker_token_base, 'codex', DEFAULT_WORKER_ENDPOINTS['codex'][1],
        )
        worker_endpoints['codex'] = (origin, tok)
    if args.deepseek_origin or args.deepseek_token_file:
        origin = args.deepseek_origin or DEFAULT_WORKER_ENDPOINTS['deepseekharness'][0]
        tok = Path(args.deepseek_token_file) if args.deepseek_token_file else _find_token_file(
            worker_token_base, 'deepseekharness', DEFAULT_WORKER_ENDPOINTS['deepseekharness'][1],
        )
        worker_endpoints['deepseekharness'] = (origin, tok)

    backend = MoaBackendClient(
        args.backend,
        token_file=explicit_token_file or None,
        state_dir=state_dir,
    )
    daemon = MoaRunnerDaemon(
        backend,
        state_dir=state_dir,
        tokens_dir=tokens_dir,
        lock_file=args.lock_file or None,
        agy_bin=args.agy_bin or None,
        agy_home=args.agy_home or None,
        moa_home=args.moa_home or None,
        worker_endpoints=worker_endpoints or None,
        poll_interval=args.poll_interval,
        timeout_seconds=args.timeout_seconds,
    )
    if args.once:
        summary = daemon.run_once(recover=not args.no_recover)
        print(json.dumps(summary, ensure_ascii=False), flush=True)
        return 0
    try:
        daemon.run_forever(recover_on_start=not args.no_recover)
    except RunnerAlreadyActiveError as exc:
        print(f'[moa-runner] {exc}', file=sys.stderr, flush=True)
        return 1
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
