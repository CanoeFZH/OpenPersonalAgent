#!/usr/bin/env python3
"""One isolated, conversation-only turn in the official DeepSeek Harness runtime."""
import argparse
from contextlib import contextmanager
import json
import math
import os
from pathlib import Path
import signal
import sys
import tempfile
import time
from importlib import metadata

VERSION = '0.2.2rc2'
DEFAULT_MODEL = 'deepseek-flash'
EXIT_BAD_JSON = 42
EXIT_PROVIDER_AUTH = 43
EXIT_WORKER_TIMEOUT = 49
ROOT = Path(__file__).resolve().parents[1]


# The worker launches this file by its absolute path with isolated Python.
if not __package__:
    sys.path.insert(0, str(ROOT))
from server.adapter_output import AdapterOutputError, build_repair_prompt, parse_plan
from server.media_payload import (
    IMAGE_EXTRACT_SYSTEM,
    MAX_MEDIA_BODY,
    MEDIA_SYSTEM,
    decode_media,
    media_mode,
    validate_image_extract,
    validate_media_analysis,
    voice_transcript_messages,
)


class AdapterAuthError(RuntimeError):
    """Raised when the SDK explicitly reports a 401/403 authentication failure."""


def _explicit_http_status(exc):
    seen = set()
    cur = exc
    while cur is not None and id(cur) not in seen:
        seen.add(id(cur))
        for attr in ('status_code', 'http_status', 'status', 'code'):
            val = getattr(cur, attr, None)
            if isinstance(val, int) and not isinstance(val, bool):
                return val
        resp = getattr(cur, 'response', None)
        if resp is not None:
            for attr in ('status_code', 'status'):
                val = getattr(resp, attr, None)
                if isinstance(val, int) and not isinstance(val, bool):
                    return val
        cur = getattr(cur, '__cause__', None) or getattr(cur, '__context__', None)
    return None


REPAIR_PROMPT = (
    '请把你刚才的答复严格改写为一个合法的裸 JSON 对象输出，'
    '不要包含 Markdown 代码块、解释说明或任何额外前后缀。'
)


# sdk-minimal is standalone. These are its tool providers; its agent and JSON-RPC
# services remain active. Never use the full workspace / coding profile here.
DISABLED_PLUGINS = ('tool-fs', 'persistent-bash', 'persistent-pwsh', 'mcp-resources',
                    'terminal-bash', 'terminal-pwsh', 'pty', 'subprocess', 'tool-working-directory')

# Strictly read-only native multi-agent blocklist for `profile='sdk'` in `--moa` mode.
# Disables ALL shell, filesystem, MCP, PTC/workflow code execution, web, office,
# plugin-manager, schedule, goal, skill, and user-question plugins while keeping
# in-process `subagent` (`tool-subagent`, `tool-subagent-control`, `subagent-spawn-in-process`).
MOA_DISABLED_PLUGINS = (
    'tool-bash', 'tool-pwsh', 'tool-jobs', 'tool-fs', 'tool-fs-search',
    'tool-working-directory', 'tool-plugin-manager', 'tool-office', 'tool-skill',
    'tool-schedule', 'tool-ask-user', 'tool-workflow', 'tool-web', 'tool-todo', 'tool-goal',
    'ptc-runtime', 'workflow-ptc', 'tool-executor-ptc',
    'subprocess', 'bash-sandbox', 'pwsh-sandbox', 'mcp-resources',
    'file-upload', 'office-kit', 'skill-office', 'workspace-dependencies',
    'deliverable-file-references', 'file-reference-local', 'present',
    'tool-subagent-fork', 'otel', 'session-telemetry-otel',
)
MOA_SWARM_ONLY_PLUGINS = ('agent-team', 'tool-agent-team')
MAX_INPUT = 4 * 1024 * 1024
MOA_DEFAULT_TIMEOUT = 240
MOA_MAX_TIMEOUT = 290


def select_runtime_interpreter():
    """Select the pinned SDK environment; never install anything at request time."""
    if all(installed(name) == VERSION for name in ('deepseek-harness-sdk', 'deepseek-harness-runtime-bin')):
        return
    for prefix in (ROOT / '.dev/tools/dsh', Path('/opt/personal-agent/dsh')):
        python = prefix / 'bin/python'
        if python.is_file():
            if Path(sys.prefix).resolve() != prefix.resolve():
                os.execv(str(python), [str(python), '-I', str(Path(__file__).resolve()), *sys.argv[1:]])
            break
    raise RuntimeError('请安装指定版本的 DeepSeek Harness SDK 和 runtime')


def ensure_runtime():
    from deepseek_harness import DeepSeekHarness
    from deepseek_harness_runtime import resolve_bundled_launch_args
    binary, *_ = resolve_bundled_launch_args()
    if not Path(binary).is_file() or not os.access(binary, os.X_OK):
        raise RuntimeError('DeepSeek Harness runtime 不可执行')
    return DeepSeekHarness


def installed(name):
    try:
        return metadata.version(name)
    except metadata.PackageNotFoundError:
        return None


def prompts(payload):
    if not isinstance(payload, dict) or set(payload) != {'messages'}:
        raise ValueError('需要 messages 数组')
    messages = payload['messages']
    if not isinstance(messages, list) or not messages:
        raise ValueError('需要 messages 数组')
    for message in messages:
        if (not isinstance(message, dict) or set(message) != {'role', 'content'}
                or message['role'] not in ('system', 'user', 'assistant')
                or not isinstance(message['content'], str) or not message['content'].strip()):
            raise ValueError('消息格式无效')
    if messages[-1]['role'] != 'user':
        raise ValueError('最后一条消息必须来自用户')
    system = []
    history = []
    for message in messages:
        if message['role'] == 'system':
            if history:
                raise ValueError('系统指令必须在消息列表开头')
            system.append(message['content'])
        else:
            history.append(message)
    # Always start with an ordinary text prefix. Session.run interprets leading
    # slash commands as interactive commands rather than model input.
    instruction = '\n\n'.join(system + [
        '请依据以下对话回应最后一条用户消息。只输出一个合法的裸 JSON 对象，不要包含 Markdown 代码块、解释文字或任何额外前后缀。',
    ])
    content = '对话记录：\n' + json.dumps(history, ensure_ascii=False, separators=(',', ':'))
    return instruction, content


def media_prompts(payload):
    mode = media_mode(payload)
    kind, raw, mime = decode_media(payload)
    if kind == 'voice_transcript':
        return MEDIA_SYSTEM, voice_transcript_messages(raw)[1]['content']
    if kind == 'voice_audio':
        raise ValueError('此服务不支持语音原声')
    if mode == 'extract':
        return IMAGE_EXTRACT_SYSTEM, [
            {'type': 'text', 'text': '请客观提取这张图片中的画面描述、清晰可见的文字、关键实体和不确定之处，按要求输出 JSON。'},
            {'type': 'image', 'mimeType': mime, 'data': payload['data_base64']},
        ]
    return MEDIA_SYSTEM, [
        {'type': 'text', 'text': '请描述图片中的主要内容，转录清晰可见的文字；无法辨认的部分请说明。'},
        {'type': 'image', 'mimeType': mime, 'data': payload['data_base64']},
    ]


media_result = validate_media_analysis


DEFAULT_REQUEST_TIMEOUT = 60.0
DEFAULT_MEDIA_TIMEOUT = 95.0
MAX_REQUEST_TIMEOUT = 3600.0
REPAIR_MIN_REMAINING_SECONDS = 5.0


def _request_timeout(timeout, *, media=False):
    seconds = float(timeout)
    if not math.isfinite(seconds) or seconds <= 0:
        raise ValueError('timeout 必须为正有限数值')
    cap = DEFAULT_MEDIA_TIMEOUT if media else MAX_REQUEST_TIMEOUT
    return min(seconds, cap)


@contextmanager
def _cli_deadline(timeout, *, media=False):
    # The standalone adapter owns this process. The synchronous SDK applies its
    # request timeout per RPC; this timer also bounds startup and the second RPC.
    if timeout is None:
        yield None
        return
    seconds = _request_timeout(timeout, media=media)

    def expired(*_):
        raise TimeoutError('DeepSeek Harness 执行超时')

    old_handler = signal.signal(signal.SIGALRM, expired)
    try:
        deadline = time.monotonic() + seconds
        signal.setitimer(signal.ITIMER_REAL, seconds)
        yield deadline
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, old_handler)


def _prepare_runtime_dirs(directory):
    """Pre-create isolated 0700 workspace/home/XDG/dsh-home dirs under the per-request temp root."""
    root = Path(directory)
    workspace = root / 'workspace'
    home = root / 'home'
    cache = home / '.cache'
    config_dir = home / '.config'
    dsh_home = root / 'dsh-home'
    for path in (workspace, home, cache, config_dir, dsh_home):
        path.mkdir(mode=0o700, exist_ok=True)
        os.chmod(path, 0o700)
    return workspace, home, cache, config_dir, dsh_home


def run_turn(harness, payload, key, directory, base_url=None, *, media=False, timeout=None):
    """base_url is an internal test seam, never taken from a request or CLI option."""
    if not key or not key.strip():
        raise ValueError('缺少显式配置的 DEEPSEEK_API_KEY')
    mode = media_mode(payload) if media else None
    system, prompt = media_prompts(payload) if media else prompts(payload)
    directory = Path(directory)
    workspace, home, cache, config_dir, dsh_home = _prepare_runtime_dirs(directory)
    patch = directory/'conversation.patch.yml'
    patch.write_text(''.join(f'- id: {name}\n  disabled: true\n' for name in DISABLED_PLUGINS))
    if timeout is None:
        req_timeout = DEFAULT_REQUEST_TIMEOUT
        init_timeout = 20
    else:
        req_timeout = _request_timeout(timeout, media=media)
        init_timeout = min(25.0 if req_timeout > DEFAULT_REQUEST_TIMEOUT else 20.0, req_timeout * 0.4)

    def finalize(raw_response):
        plan = parse_plan(raw_response)
        if media:
            try:
                return validate_image_extract(plan) if mode == 'extract' else media_result(plan)
            except ValueError as exc:
                raise AdapterOutputError(str(exc)) from exc
        return plan

    t_start = time.monotonic()
    try:
        with harness(profile='sdk-minimal', provider='deepseek-official', model=DEFAULT_MODEL,
                     api_key=key, base_url=base_url,
                     cwd=str(workspace), runtime_cwd=str(workspace), dsh_home=str(dsh_home),
                     patches=(str(patch),), initialize_timeout_seconds=init_timeout,
                     request_timeout_seconds=req_timeout,
                     env={
                         'HOME': str(home),
                         'XDG_CACHE_HOME': str(cache),
                         'XDG_CONFIG_HOME': str(config_dir),
                         'TMPDIR': str(directory),
                         'DSH_SYSTEM_PROMPT': system,
                         'DSH_TELEMETRY_DISABLED': '1',
                     }) as agent:
            if timeout is not None and time.monotonic() - t_start >= req_timeout:
                raise TimeoutError('DeepSeek Harness 初始化已用尽执行时间')
            output = agent.run(prompt)
            if output.finish_reason != 'completed':
                raise RuntimeError('DeepSeek Harness 未完成本轮对话')
            try:
                return finalize(output.final_response)
            except AdapterOutputError:
                remaining = req_timeout - (time.monotonic() - t_start)
                if remaining <= REPAIR_MIN_REMAINING_SECONDS:
                    raise
                repair_prompt = build_repair_prompt(output.final_response)
                session_id = getattr(output, 'session_id', None)
                if isinstance(session_id, str) and session_id.strip():
                    repair = agent.run(repair_prompt, session_id=session_id)
                else:
                    repair = agent.run(repair_prompt)
                if repair.finish_reason != 'completed':
                    raise RuntimeError('DeepSeek Harness 未完成本轮对话')
                return finalize(repair.final_response)
    except AdapterOutputError:
        raise
    except Exception as exc:
        if _explicit_http_status(exc) in (401, 403):
            raise AdapterAuthError('DeepSeek Harness 认证失败') from exc
        raise


def build_moa_prompt(request_text, mode='subagents'):
    req = (request_text or '').strip()
    if mode == 'swarm':
        return (
            '你是用户的 MOA（多代理协作）主协调专家。请按以下流程完成用户任务：\n'
            '1. 使用原生 `subagent` 或团队协作工具并行启动 2～3 位互补视角的只读分析子代理'
            '（各自负责一个独立维度，例如方案/技术对比、成本与落地风险、关键事实与边界条件；严禁读写文件或执行命令）。\n'
            '2. 使用 `wait_agent` 等待全部子代理完成返回结果。\n'
            '3. 汇总交叉核验所有子代理的观点、消除矛盾并提炼可执行建议，'
            '在最后一轮回复中仅输出适合微信阅读的清晰中文统一结论（不超过 1600 字，不要包含 file:// 路径或内部工具名）。\n\n'
            f'【用户任务】\n{req}'
        )
    if mode == 'workflow':
        return (
            '你是用户的 MOA（多代理协作）主协调专家。请采用“分阶段并行专家流水线”完成用户任务：\n'
            '1. 先使用原生 `subagent` 工具并行启动 2～3 位不同维度的只读专家子代理（如核心事实拆解、方案优劣对比、成本风险评估），'
            '再用 `wait_agent` 等待全部完成。\n'
            '2. 对所有子代理结果进行交叉核验与去重纠偏，形成统一框架。\n'
            '3. 最后只输出一段结构清晰、要点分明、适合聊天阅读的中文统一结论（不超过 1600 字，不要包含 file:// 路径或内部工具名）。\n\n'
            f'【用户任务】\n{req}'
        )
    return (
        '你是用户的 MOA（多代理协作）主协调专家。请严格按以下流程完成用户任务：\n'
        '1. 先使用原生 `subagent` 工具并行启动 2～3 位互补视角的只读分析子代理'
        '（各自负责一个独立维度，例如技术/方案对比、成本与风险评估、关键边界核查；严禁读写本地文件或执行任何命令）。\n'
        '2. 使用 `wait_agent` 等待所有子代理返回结果。\n'
        '3. 由你进行交叉核验与综合提炼，并在最终回复中给出完整、清晰、适合聊天阅读的中文统一结论'
        '（直接给核心结论、分点依据与可执行建议，不超过 1600 字，不要包含 file:// 路径、内部工具名或“正在等待子代理”等过程废话）。\n\n'
        f'【用户任务】\n{req}'
    )


def extract_dsh_moa_result(output, elapsed_seconds):
    """Extract verified native subagent execution metadata and final response from DSH RunResult."""
    events = getattr(output, 'events', None) or []
    catalog_by_name = {}
    delegated_order = []
    delegated_by_key = {}
    native_calls = 0

    for ev in events:
        if not isinstance(ev, dict):
            continue
        etype = ev.get('type')
        data = ev.get('data') if isinstance(ev.get('data'), dict) else {}
        if etype == 'subagent/catalog':
            name = str(data.get('name') or '').strip()
            label = str(data.get('label') or name).strip()[:80]
            child_id = str(data.get('childId') or '').strip()
            if name:
                catalog_by_name[name] = (label, child_id)
            key = child_id or name
            if key and key in delegated_by_key:
                delegated_by_key[key]['role'] = label or delegated_by_key[key]['role']
        elif etype == 'tool/call':
            tname = str(data.get('name') or '').strip()
            if tname in ('subagent', 'agent_team', 'create_team', 'spawn_teammate'):
                native_calls += 1
                args_raw = data.get('arguments')
                args_obj = {}
                if isinstance(args_raw, str) and args_raw.strip():
                    try:
                        parsed = json.loads(args_raw)
                        if isinstance(parsed, dict):
                            args_obj = parsed
                    except ValueError:
                        pass
                elif isinstance(args_raw, dict):
                    args_obj = args_raw
                sub_name = str(args_obj.get('name') or '').strip()
                desc = str(args_obj.get('description') or sub_name or f'子代理{native_calls}').strip()[:80]
                call_id = str(data.get('callId') or f'call-{native_calls}')
                key = sub_name or call_id
                if key not in delegated_by_key:
                    delegated_order.append(key)
                    delegated_by_key[key] = {
                        'role': desc,
                        'type_name': 'dsh-' + tname[:24],
                        'status': 'running',
                        'call_id': call_id,
                    }
        elif etype == 'tool/result':
            msg = data.get('message') if isinstance(data.get('message'), dict) else {}
            is_err = bool(msg.get('isError'))
            tc_id = str(msg.get('toolCallId') or '')
            if tc_id and is_err:
                for entry in delegated_by_key.values():
                    if entry.get('call_id') == tc_id:
                        entry['status'] = 'failed'

    for name, (label, _cid) in catalog_by_name.items():
        if name in delegated_by_key and label:
            delegated_by_key[name]['role'] = label

    finish = getattr(output, 'finish_reason', None)
    final_text = str(getattr(output, 'final_response', '') or '').strip()
    if finish != 'completed':
        raise RuntimeError(f'DeepSeek Harness MOA 未完成（finish_reason={finish}）')
    if not final_text:
        raise RuntimeError('DeepSeek Harness MOA 未返回有效文本结论')

    agents = []
    for key in delegated_order:
        entry = delegated_by_key[key]
        status = 'failed' if entry['status'] == 'failed' else 'done'
        agents.append({
            'role': entry['role'][:80],
            'type_name': entry['type_name'][:40],
            'status': status,
        })
    return {
        'final_reply': final_text[:11500],
        'delegated_agents': agents[:12],
        'duration_seconds': round(float(elapsed_seconds), 2),
        'native_subagent_calls': native_calls,
    }


def run_moa_turn(harness, payload, key, directory, base_url=None):
    """Run one isolated native multi-agent MOA job on DeepSeek Harness (`profile='sdk'`)."""
    if not key or not key.strip():
        raise ValueError('缺少显式配置的 DEEPSEEK_API_KEY')
    if not isinstance(payload, dict):
        raise ValueError('MOA 请求必须为 JSON 对象')
    request_text = payload.get('request_text')
    if not isinstance(request_text, str) or not request_text.strip() or len(request_text) > 4000:
        raise ValueError('MOA request_text 无效')
    mode = str(payload.get('mode') or 'subagents').strip().lower()
    if mode not in ('subagents', 'workflow', 'swarm'):
        mode = 'subagents'
    raw_timeout = payload.get('timeout_seconds', MOA_DEFAULT_TIMEOUT)
    try:
        timeout_s = max(30.0, min(float(raw_timeout), float(MOA_MAX_TIMEOUT)))
    except (TypeError, ValueError):
        timeout_s = float(MOA_DEFAULT_TIMEOUT)

    directory = Path(directory)
    workspace, home, cache, config_dir, dsh_home = _prepare_runtime_dirs(directory)

    disabled = list(MOA_DISABLED_PLUGINS)
    if mode != 'swarm':
        disabled.extend(MOA_SWARM_ONLY_PLUGINS)
    patch = directory / 'moa.patch.yml'
    patch.write_text(''.join(f'- id: {name}\n  disabled: true\n' for name in disabled), encoding='utf-8')
    prompt = build_moa_prompt(request_text, mode=mode)
    t0 = time.monotonic()
    try:
        with harness(
            profile='sdk',
            provider='deepseek-official',
            model=DEFAULT_MODEL,
            api_key=key,
            base_url=base_url,
            cwd=str(workspace),
            runtime_cwd=str(workspace),
            dsh_home=str(dsh_home),
            patches=(str(patch),),
            initialize_timeout_seconds=25,
            request_timeout_seconds=timeout_s,
            env={
                'HOME': str(home),
                'XDG_CACHE_HOME': str(cache),
                'XDG_CONFIG_HOME': str(config_dir),
                'TMPDIR': str(directory),
                'DSH_TELEMETRY_DISABLED': '1',
            },
        ) as agent:
            output = agent.run(prompt)
            return extract_dsh_moa_result(output, time.monotonic() - t0)
    except Exception as exc:
        if _explicit_http_status(exc) in (401, 403):
            raise AdapterAuthError('DeepSeek Harness 认证失败') from exc
        raise


def main(*, base_url=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--check', action='store_true')
    parser.add_argument('--media', action='store_true', help='分析单份媒体，不读取聊天历史')
    parser.add_argument('--moa', action='store_true', help='在隔离 sdk 环境中运行原生多代理 MOA 任务')
    parser.add_argument('--timeout', type=float, default=None, help='单次调用预算上限（秒）')
    args = parser.parse_args()
    try:
        _run(args, base_url)
    except SystemExit:
        # A library exit must never impersonate an adapter result.
        raise RuntimeError('DeepSeek Harness runtime 意外退出') from None


def _run(args, base_url):
    select_runtime_interpreter()
    key = os.environ.get('DEEPSEEK_API_KEY')
    limit = MAX_MEDIA_BODY if args.media else MAX_INPUT
    timeout = None if args.check or args.moa else args.timeout
    with tempfile.TemporaryDirectory(prefix='pa-dsh-') as tmp, _cli_deadline(timeout, media=args.media) as deadline:
        # The CLI is one process per call. SDK subprocesses inherit this private
        # environment, never the user's DSH_HOME, launch patches or provider URLs.
        _, home, cache, config_dir, _ = _prepare_runtime_dirs(tmp)
        os.environ.clear()
        os.environ.update(
            HOME=str(home),
            XDG_CACHE_HOME=str(cache),
            XDG_CONFIG_HOME=str(config_dir),
            PATH=os.defpath,
            TMPDIR=tmp,
            LANG='en_US.UTF-8',
        )
        if args.check:
            ensure_runtime()
            print('DeepSeek Harness SDK/runtime ' + VERSION)
            return
        raw = sys.stdin.buffer.read(limit + 1)
        if len(raw) > limit:
            raise ValueError('请求过长')
        payload = json.loads(raw)
        harness = ensure_runtime()
        if args.moa:
            result = run_moa_turn(harness, payload, key, tmp, base_url=base_url)
        else:
            remaining = None if deadline is None else deadline - time.monotonic()
            if remaining is not None and remaining <= 0:
                raise TimeoutError('DeepSeek Harness 执行超时')
            result = run_turn(
                harness, payload, key, tmp, base_url=base_url,
                media=args.media, timeout=remaining,
            )
        print(json.dumps(result, ensure_ascii=False, separators=(',', ':'), allow_nan=False))


if __name__ == '__main__':
    try:
        main()
    except AdapterOutputError:
        sys.stderr.write('DeepSeek Harness 输出格式无效。\n')
        sys.exit(EXIT_BAD_JSON)
    except AdapterAuthError:
        sys.stderr.write('DeepSeek Harness 认证失败。\n')
        sys.exit(EXIT_PROVIDER_AUTH)
    except TimeoutError:
        sys.exit(EXIT_WORKER_TIMEOUT)
    except Exception:
        # SDK exceptions can contain runtime diagnostics, user data or credentials.
        sys.exit('DeepSeek Harness 适配器未能完成请求。请检查运行时、服务密钥和模型响应。')
