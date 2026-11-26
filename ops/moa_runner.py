#!/usr/bin/env python3
"""Host-side isolated AGY native multi-agent MOA runner (`agy -p --output-format stream-json`).

Executes delegated MOA jobs under strict read-only research isolation:
- Copies only OAuth auth metadata under a brief (<50ms) flock into `agy-moa-home`
  (never races `antigravity-cloud` or modifies `agy-home/settings.json`).
- Runs in a throwaway empty workspace with Linux `PR_SET_NO_NEW_PRIVS` and stripped env
  (zero secrets, zero GitHub PAT, zero admin.token).
- Denies `command(*)`, `write_file(*)`, `read_file(*)`, `execute_url(*)`, `mcp(*)` while
  preserving AGY's native `invoke_subagent`, `define_subagent`, `run_workflow`, and `search_web`.
- Streams NDJSON `step_update` events in real time to report delegated expert progress and
  extract only the clean final synthesized reply (stripping intermediate waiting chatter).
"""
import ctypes
import hashlib
import json
import os
from pathlib import Path
import re
import selectors
import shutil
import signal
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from ops import agy_cli_adapter
from server import moa_commands

MOA_TIMEOUT_SECONDS = 300
PR_SET_NO_NEW_PRIVS = 38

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
    if proc is None or proc.poll() is not None:
        return
    try:
        os.killpg(proc.pid, signal.SIGTERM)
    except OSError:
        try:
            proc.terminate()
        except OSError:
            pass
    deadline = time.monotonic() + 4.0
    while proc.poll() is None and time.monotonic() < deadline:
        time.sleep(0.12)
    if proc.poll() is None:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except OSError:
            try:
                proc.kill()
            except OSError:
                pass
    try:
        proc.wait(timeout=5)
    except Exception:
        pass


def sanitize_final_text(text):
    cleaned = _FILE_LINK_RE.sub(r'\1', (text or '').strip())
    cleaned = re.sub(r'\n{3,}', '\n\n', cleaned)
    return cleaned[:11500]


def build_moa_prompt(job):
    """Build the native AGY multi-agent delegation prompt according to job mode."""
    mode = (job.get('mode') or 'subagents').strip().lower()
    req = (job.get('request_text') or '').strip()
    if mode == 'workflow':
        return (
            '你是用户的 MOA（多代理协作）主协调专家。请按以下流程完成用户任务：\n'
            '1. 使用 `run_workflow` 编写简洁 Python 工作流，通过 `parallel()` 并行启动 2～3 位互补视角的专家代理'
            '（`type_name="research"`, `model="flash"`, `schema={"type":"string"}`，按任务自动拆分维度，如事实核查/方案对比/成本风险）。\n'
            '2. 严禁读写本地文件、执行系统命令或调用 MCP 工具；需要最新事实时可让专家调用 `search_web` 核实。\n'
            '3. 等待 `parallel()` 全部返回后，由你交叉核验、消除矛盾、提炼重点，最终只输出一段适合微信阅读的中文统一结论'
            '（结构清晰、要点分明、不超过 1600 字，不要包含 file:// 路径或内部工具名）。\n\n'
            f'【用户任务】\n{req}'
        )
    if mode == 'swarm':
        return (
            '/swarm 请作为协调者拆分下面任务，拉起 2～3 位只读研究视角专家与 1 位核验者并行分析'
            '（仅做分析与联网核查，严禁读写文件或执行终端命令），等全部汇报完毕后，输出一份适合微信阅读的统一中文结论'
            '（结构清晰、不超过 1600 字，不要包含 file:// 路径或内部看板提示）。\n\n'
            f'【用户任务】\n{req}'
        )
    return (
        '你是用户的 MOA（多代理协作）主协调专家。请严格按以下流程完成用户任务：\n'
        '1. 先使用 `invoke_subagent` 并行启动 2～3 位互补视角的专家子代理'
        '（优先 `TypeName="research"`、`Model="flash"`，各自负责一个独立维度，例如技术/方案对比、成本与风险评估、事实调研等）。'
        '如果涉及时效性事实、行情或公开产品信息，请让子代理使用 `search_web` 核实。\n'
        '2. 严禁读写本地文件、执行终端命令或调用 MCP 工具。\n'
        '3. 等待全部子代理完成回报后，由你作为统一综合专家进行交叉比对、去重纠偏，'
        '并在你的最后一轮回复中给出完整、清晰、适合微信阅读的中文统一结论'
        '（直接给核心结论、分点依据与可执行建议，不超过 1600 字，不要包含 file:// 链接、内部工具名或“正在等待子代理”等过程废话）。\n\n'
        f'【用户任务】\n{req}'
    )


class MoaStreamAccumulator:
    """Parse `agy --output-format stream-json` NDJSON lines and extract live progress + clean synthesis."""

    def __init__(self):
        self.stage = 'preparing'
        self.subagents_order = []
        self.subagents_by_key = {}
        self.agent_steps = {}
        self.result_event = None
        self.saw_delegation = False
        self._completed_signals = 0

    def delegated_agents(self):
        return [dict(self.subagents_by_key[k]) for k in self.subagents_order]

    def _record_subagent(self, step_index, item, state, *, is_invoke_launch=False):
        if not isinstance(item, dict):
            return
        role = str(item.get('role') or item.get('type_name') or f'专家{step_index}').strip()[:80]
        tname = str(item.get('type_name') or 'research').strip()[:40]
        conv_id = str(item.get('conversation_id') or '').strip()
        key = conv_id or f'step:{step_index}:{role}'
        step_key = f'step:{step_index}:{role}'
        if conv_id and step_key in self.subagents_by_key and key not in self.subagents_by_key:
            idx = self.subagents_order.index(step_key)
            self.subagents_order[idx] = key
            self.subagents_by_key[key] = self.subagents_by_key.pop(step_key)
        entry = self.subagents_by_key.get(key)
        # For `invoke_subagent`, the tool step transitions to DONE upon launch while the
        # subagent executes asynchronously until a `system_message` wakeup arrives.
        if is_invoke_launch:
            status = 'running'
        else:
            status = 'done' if str(state or '').upper() == 'DONE' else 'running'
        if entry is None:
            self.subagents_order.append(key)
            self.subagents_by_key[key] = {'role': role, 'type_name': tname, 'status': status}
        else:
            entry['role'] = role or entry['role']
            entry['type_name'] = tname or entry['type_name']
            if entry['status'] != 'done':
                entry['status'] = status

    def feed_line(self, raw_line):
        """Process one NDJSON line. Returns True if visible progress/stage changed."""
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
            if not isinstance(step_idx, int):
                step_idx = 0
            sub_info = su.get('subagent_info')
            if stype == 'subagent' or isinstance(sub_info, dict) or tool_name in ('invoke_subagent', 'run_workflow', 'swarm'):
                self.saw_delegation = True
                if self.stage != 'delegating':
                    self.stage = 'delegating'
                    changed = True
                subs = sub_info.get('subagents') if isinstance(sub_info, dict) else None
                is_invoke = (tool_name == 'invoke_subagent' or stype == 'subagent')
                if isinstance(subs, list) and subs:
                    for item in subs:
                        self._record_subagent(step_idx, item, state, is_invoke_launch=is_invoke)
                    changed = True
                elif tool_name in ('run_workflow', 'swarm'):
                    label = '动态工作流编排' if tool_name == 'run_workflow' else '蜂群协作看板'
                    self._record_subagent(step_idx, {'role': label, 'type_name': tool_name}, state, is_invoke_launch=False)
                    changed = True
            elif stype == 'system_message' and self.saw_delegation and self.subagents_order:
                self._completed_signals += 1
                for key in self.subagents_order:
                    if self.subagents_by_key[key]['status'] != 'done':
                        self.subagents_by_key[key]['status'] = 'done'
                        changed = True
                        break
                if self._completed_signals >= len(self.subagents_order) and self.stage != 'synthesizing':
                    self.stage = 'synthesizing'
                    changed = True
            elif stype == 'agent_response':
                delta = su.get('text_delta')
                if isinstance(delta, str) and delta:
                    self.agent_steps.setdefault(step_idx, []).append(delta)
                if self.saw_delegation and self.subagents_by_key:
                    all_done = all(v.get('status') == 'done' for v in self.subagents_by_key.values())
                    if all_done and self.stage != 'synthesizing':
                        self.stage = 'synthesizing'
                        changed = True
        elif etype == 'result':
            res = ev.get('result')
            if isinstance(res, dict):
                self.result_event = res
                for key in self.subagents_order:
                    self.subagents_by_key[key]['status'] = 'done'
                changed = True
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
            # "已并行启动子代理.../正在等待..." updates never pollute the unified WeChat reply.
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


def prepare_isolated_moa_home(agy_home, moa_home):
    """Sync only OAuth auth files under a <50ms flock into an isolated MOA HOME."""
    agy_home = Path(agy_home)
    dst = Path(moa_home)
    for rel in ('', '.gemini', '.gemini/antigravity-cli', '.gemini/config', '.config', '.config/antigravity'):
        p = dst / rel if rel else dst
        p.mkdir(parents=True, exist_ok=True)
        p.chmod(0o700)
    stale_settings = dst / '.gemini/antigravity-cli/settings.json'
    if stale_settings.exists():
        stale_settings.unlink()
    files_to_sync = (
        ('.gemini/antigravity-cli/antigravity-oauth-token', True),
        ('.gemini/antigravity-cli/installation_id', False),
        ('.config/antigravity/credential-user-scope', False),
        ('.gemini/config/config.json', False),
        ('.gemini/config/.migrated', False),
    )
    with agy_cli_adapter.acquire_agy_home_lock(agy_home, timeout=15.0):
        for rel, required in files_to_sync:
            src_file = agy_home / rel
            if not src_file.is_file():
                if required:
                    raise RuntimeError(f'缺少 Antigravity OAuth 凭据文件：{src_file}')
                continue
            target_file = dst / rel
            data = src_file.read_bytes()
            fd = os.open(str(target_file), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            try:
                os.write(fd, data)
            finally:
                os.close(fd)
            target_file.chmod(0o600)
    brain_dir = dst / '.gemini/antigravity-cli/brain'
    if brain_dir.is_dir():
        entries = sorted(
            (p for p in brain_dir.iterdir() if p.is_dir()),
            key=lambda p: p.stat().st_mtime,
            reverse=True,
        )
        for old in entries[12:]:
            shutil.rmtree(old, ignore_errors=True)
    return dst


def _format_moa_error(returncode, acc, stderr_text):
    if isinstance(acc.result_event, dict):
        status = str(acc.result_event.get('status') or '')
        err = str(acc.result_event.get('error') or acc.result_event.get('reason') or '').strip()
        if status == 'DEADLINE_EXCEEDED' or 'print_timeout' in err:
            return f'AGY 多代理执行超时（超过 {MOA_TIMEOUT_SECONDS // 60} 分钟上限）'
        if err:
            return f'AGY 多代理执行失败（code={returncode}）：{err[:280]}'
    tail = (stderr_text or '').strip()[-360:]
    if returncode == 3 or 'DEADLINE_EXCEEDED' in tail or 'print_timeout' in tail:
        return f'AGY 多代理执行超时（超过 {MOA_TIMEOUT_SECONDS // 60} 分钟上限）'
    return f'AGY 多代理进程异常退出（code={returncode}）：{tail or "无详细输出"}'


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
    agy_bin = Path(agy_bin)
    if not agy_bin.is_file():
        raise RuntimeError(f'主机缺少 agy 可执行文件：{agy_bin}')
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
        cmd = [str(agy_bin)]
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

        def _maybe_push_progress(force=False):
            nonlocal last_progress_push, last_pushed_stage, last_pushed_agents
            if on_progress is None:
                return
            now_m = time.monotonic()
            agents_snap = acc.delegated_agents()
            if not force and acc.stage == last_pushed_stage and agents_snap == last_pushed_agents:
                return
            if not force and (now_m - last_progress_push) < 2.0 and acc.stage == last_pushed_stage:
                return
            last_progress_push = now_m
            last_pushed_stage = acc.stage
            last_pushed_agents = agents_snap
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
                    raise TimeoutError(f'AGY 多代理执行超过 {int(timeout_seconds) // 60} 分钟硬时限，已中止')
                if check_cancelled is not None and now_m >= next_cancel_check:
                    next_cancel_check = now_m + 3.0
                    check_cancelled()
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
            raise RuntimeError(_format_moa_error(proc.returncode, acc, stderr_text))
        final_answer = acc.extract_final_answer()
        if not final_answer:
            raise RuntimeError('AGY 多代理未返回有效文本结论，请稍后重试')
        duration = elapsed
        if isinstance(acc.result_event, dict) and isinstance(acc.result_event.get('duration_seconds'), (int, float)):
            duration = round(float(acc.result_event['duration_seconds']), 2)
        return {
            'final_reply': final_answer,
            'delegated_agents': acc.delegated_agents(),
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


def execute_moa_job(
    backend,
    job,
    *,
    agy_bin,
    agy_home,
    moa_home,
    moa_executor=None,
):
    """Run one claimed MOA job end-to-end and report progress/completion to backend."""
    job_id = job['id']

    def _check_cancelled():
        try:
            latest = backend.get_moa_job(job_id)
            if latest and (latest.get('cancel_requested') or latest.get('status') == 'cancelled'):
                raise MoaCancelledError('用户已取消该多代理任务')
        except MoaCancelledError:
            raise
        except Exception:
            pass

    def _on_progress(stage, agents):
        backend.update_moa_job(job_id, stage=stage, delegated_agents=agents)

    try:
        _check_cancelled()
        backend.update_moa_job(job_id, stage='delegating')
        if moa_executor is not None:
            outcome = moa_executor(job, check_cancelled=_check_cancelled, on_progress=_on_progress)
        else:
            outcome = run_agy_moa(
                job,
                agy_bin=agy_bin,
                agy_home=agy_home,
                moa_home=moa_home,
                check_cancelled=_check_cancelled,
                on_progress=_on_progress,
            )
        _check_cancelled()
        final_reply = sanitize_final_text(outcome.get('final_reply') or '')
        if not final_reply:
            raise RuntimeError('多代理汇总结果为空')
        agents = outcome.get('delegated_agents') or []
        duration = outcome.get('duration_seconds')
        notify_text = moa_commands.format_final_notification(
            job, final_reply, delegated_agents=agents, duration_seconds=duration,
        )
        backend.update_moa_job(
            job_id,
            status='done',
            stage='done',
            delegated_agents=agents,
            final_reply=final_reply,
            duration_seconds=duration,
            notify_text=notify_text,
            notify_key=f'moa_done:{job_id}',
            record_history=True,
        )
    except MoaCancelledError:
        backend.update_moa_job(
            job_id,
            status='cancelled',
            stage='cancelled',
            error='用户已取消任务',
            notify_text=f'已停止并取消多代理任务 {job_id}。',
            notify_key=f'moa_cancelled:{job_id}',
        )
    except Exception as exc:
        err_msg = str(exc)[:1800]
        backend.update_moa_job(
            job_id,
            status='failed',
            stage='failed',
            error=err_msg,
            notify_text=f'❌ 多代理任务 {job_id} 未完成：\n{err_msg[:600]}\n你可以稍后重新发送 /moa 需求，或直接普通对话提问。',
            notify_key=f'moa_failed:{job_id}:{hashlib.sha256(err_msg.encode()).hexdigest()[:12]}',
        )
