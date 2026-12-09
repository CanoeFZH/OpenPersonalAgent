#!/usr/bin/env python3
"""One isolated, conversation-only turn in the official Google Antigravity SDK runtime."""
import argparse
import asyncio
from importlib import metadata
import json
import math
import os
from pathlib import Path
import re
import sys
import tempfile
import time
from urllib.parse import urlsplit

VERSION = '0.1.24'
DEFAULT_MODEL = 'gemini-4-hydrogen'
EXIT_BAD_JSON = 42
EXIT_PROVIDER_AUTH = 43
EXIT_WORKER_TIMEOUT = 49
GEMINI_MODEL_RE = re.compile(r'gemini-[a-z0-9.-]{1,90}')
ROOT = Path(__file__).resolve().parents[1]
MAX_INPUT = 4 * 1024 * 1024


# The worker launches this file by its absolute path with isolated Python.
if not __package__:
    sys.path.insert(0, str(ROOT))
from server.adapter_output import AdapterOutputError, build_repair_prompt, parse_plan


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


def installed(name):
    try:
        return metadata.version(name)
    except metadata.PackageNotFoundError:
        return None


def ensure_runtime():
    """Select the pinned SDK environment; never install anything at request time."""
    if installed('google-antigravity') == VERSION:
        from google.antigravity import Agent, LocalAgentConfig, types
        from google.antigravity.connections.local.local_connection import _get_default_binary_path
        from google.antigravity.hooks import policy
        binary = _get_default_binary_path({})
        if not binary or not Path(binary).is_file() or not os.access(binary, os.X_OK):
            raise RuntimeError('Google Antigravity runtime 不可执行')
        return Agent, LocalAgentConfig, types, policy
    for prefix in (ROOT / '.dev/tools/agy', Path('/opt/personal-agent/agy')):
        python = prefix / 'bin/python'
        if python.is_file():
            if Path(sys.prefix).resolve() != prefix.resolve():
                os.execv(str(python), [str(python), '-I', str(Path(__file__).resolve()), *sys.argv[1:]])
            break
    raise RuntimeError('请安装指定版本的 Google Antigravity SDK 和 runtime')


def validate_base_url(origin):
    if origin is None:
        return None
    if not isinstance(origin, str) or not origin:
        raise ValueError('代理地址无效')
    url = urlsplit(origin)
    if (not url.port or origin != f'http://{url.hostname}:{url.port}'
            or (url.hostname != '127.0.0.1' and origin != 'http://pa-gemini-proxy:8784')):
        raise ValueError('代理地址需要本机回环地址或专用 Compose 服务')
    return origin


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
    instruction = '\n\n'.join(system + [
        '请依据以下对话回应最后一条用户消息。只输出一个合法的裸 JSON 对象，不要包含 Markdown 代码块或任何额外说明，不要调用任何工具。',
    ])
    content = '对话记录：\n' + json.dumps(history, ensure_ascii=False, separators=(',', ':'))
    return instruction, content


REPAIR_PROMPT = (
    '请把你刚才的答复严格改写为一个合法的裸 JSON 对象输出，'
    '不要包含 Markdown 代码块、解释说明或任何额外前后缀。'
)


DEFAULT_TURN_TIMEOUT = 165.0
MAX_TURN_TIMEOUT = 3600.0


def _turn_deadline(timeout):
    timeout = float(timeout)
    if not math.isfinite(timeout) or timeout <= 0:
        raise ValueError('timeout 必须为正有限数值')
    return time.monotonic() + min(timeout, MAX_TURN_TIMEOUT)


def _remaining(deadline):
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise asyncio.TimeoutError('Antigravity 执行超时')
    return remaining


def run_turn(runtime, payload, key, directory, base_url=None, *, model=DEFAULT_MODEL, timeout=DEFAULT_TURN_TIMEOUT):
    """Run one zero-tool conversation turn. base_url is strictly restricted to loopback or Compose proxy."""
    deadline = _turn_deadline(timeout)
    if not key or not key.strip():
        raise ValueError('缺少显式配置的 GEMINI_API_KEY')
    if not isinstance(model, str) or not GEMINI_MODEL_RE.fullmatch(model):
        raise ValueError('Gemini 模型标识无效')
    origin = validate_base_url(base_url)
    system, prompt = prompts(payload)
    directory = Path(directory)
    workspace = directory / 'workspace'
    workspace.mkdir(mode=0o700)
    appdata = directory / 'appdata'
    appdata.mkdir(mode=0o700)
    savedir = directory / 'save'
    savedir.mkdir(mode=0o700)
    agent_cls, config_cls, types_mod, policy_mod = runtime
    config = config_cls(
        api_key=key,
        models=[
            types_mod.ModelTarget(
                name=model,
                types=[types_mod.ModelType.TEXT],
                endpoint=types_mod.GeminiAPIEndpoint(api_key=key, base_url=origin),
            ),
        ],
        capabilities=types_mod.CapabilitiesConfig(
            enable_subagents=False,
            agent_behavior=types_mod.AgentBehavior.MINIMAL,
            enabled_tools=[],
        ),
        policies=[policy_mod.deny_all()],
        system_instructions=types_mod.CustomSystemInstructions(text=system),
        workspaces=[str(workspace)],
        app_data_dir=str(appdata),
        save_dir=str(savedir),
    )

    async def response_text(agent, message):
        # Synchronous SDK setup can consume the budget without yielding to
        # wait_for. Check before issuing either paid request and after reading.
        _remaining(deadline)
        response = await agent.chat(message)
        _remaining(deadline)
        text = await response.text()
        _remaining(deadline)
        return text

    async def execute():
        try:
            async with agent_cls(config) as agent:
                text = await response_text(agent, prompt)
                try:
                    return parse_plan(text)
                except AdapterOutputError:
                    return parse_plan(await response_text(agent, build_repair_prompt(text)))
        except SystemExit:
            # Keep SDK process exits inside the task so asyncio cannot expose its traceback.
            raise RuntimeError('Antigravity runtime 意外退出') from None

    try:
        remaining = _remaining(deadline)
        result = asyncio.run(asyncio.wait_for(execute(), timeout=remaining))
        _remaining(deadline)
        return result
    except AdapterOutputError:
        raise
    except Exception as exc:
        if _explicit_http_status(exc) in (401, 403):
            raise AdapterAuthError('Antigravity 认证失败') from exc
        raise


def main(*, base_url=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--check', action='store_true')
    parser.add_argument('--timeout', type=float, default=DEFAULT_TURN_TIMEOUT)
    args = parser.parse_args()
    try:
        _run(args, base_url)
    except SystemExit:
        # Guard SDK imports/configuration as well as the chat coroutine.
        raise RuntimeError('Antigravity runtime 意外退出') from None


def _run(args, base_url):
    deadline = None if args.check else _turn_deadline(args.timeout)
    runtime = ensure_runtime()
    if args.check:
        print('Google Antigravity SDK/runtime ' + VERSION)
        return
    key = os.environ.get('GEMINI_API_KEY')
    proxy_origin = base_url if base_url is not None else os.environ.get('PA_GEMINI_PROXY_ORIGIN') or None
    model = os.environ.get('PA_GEMINI_MODEL') or DEFAULT_MODEL
    raw = sys.stdin.buffer.read(MAX_INPUT + 1)
    if len(raw) > MAX_INPUT:
        raise ValueError('请求过长')
    with tempfile.TemporaryDirectory(prefix='pa-agy-') as tmp:
        os.environ.clear()
        os.environ.update(
            HOME=tmp,
            PATH=os.defpath,
            TMPDIR=tmp,
            LANG='en_US.UTF-8',
            NO_PROXY='127.0.0.1,localhost,pa-gemini-proxy',
            no_proxy='127.0.0.1,localhost,pa-gemini-proxy',
        )
        result = run_turn(runtime, json.loads(raw), key, tmp, base_url=proxy_origin, model=model,
                          timeout=_remaining(deadline))
        print(json.dumps(result, ensure_ascii=False, separators=(',', ':'), allow_nan=False))


if __name__ == '__main__':
    try:
        main()
    except AdapterOutputError:
        sys.stderr.write('Antigravity 输出格式无效。\n')
        sys.exit(EXIT_BAD_JSON)
    except AdapterAuthError:
        sys.stderr.write('Antigravity 认证失败。\n')
        sys.exit(EXIT_PROVIDER_AUTH)
    except (asyncio.TimeoutError, TimeoutError):
        sys.exit(EXIT_WORKER_TIMEOUT)
    except Exception:
        # SDK exceptions can contain runtime diagnostics, user data or credentials.
        sys.exit('Antigravity 适配器未能完成请求。请检查运行时、服务密钥和模型响应。')
