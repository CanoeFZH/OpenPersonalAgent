#!/usr/bin/env python3
"""One isolated, conversation-only turn in the official DeepSeek Harness runtime."""
import argparse
import json
import os
from pathlib import Path
import sys
import tempfile
import time
from importlib import metadata

VERSION = '0.2.2rc2'
DEFAULT_MODEL = 'deepseek-flash'
EXIT_BAD_JSON = 42
EXIT_PROVIDER_AUTH = 43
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
MAX_INPUT = 256 * 1024


def ensure_runtime():
    """Select the pinned SDK environment; never install anything at request time."""
    if all(installed(name) == VERSION for name in ('deepseek-harness-sdk', 'deepseek-harness-runtime-bin')):
        from deepseek_harness import DeepSeekHarness
        from deepseek_harness_runtime import resolve_bundled_launch_args
        binary, *_ = resolve_bundled_launch_args()
        if not Path(binary).is_file() or not os.access(binary, os.X_OK):
            raise RuntimeError('DeepSeek Harness runtime 不可执行')
        return DeepSeekHarness
    for prefix in (ROOT / '.dev/tools/dsh', Path('/opt/personal-agent/dsh')):
        python = prefix / 'bin/python'
        if python.is_file():
            if Path(sys.prefix).resolve() != prefix.resolve():
                os.execv(str(python), [str(python), '-I', str(Path(__file__).resolve()), *sys.argv[1:]])
            break
    raise RuntimeError('请安装指定版本的 DeepSeek Harness SDK 和 runtime')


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


def run_turn(harness, payload, key, directory, base_url=None, *, media=False):
    """base_url is an internal test seam, never taken from a request or CLI option."""
    if not key or not key.strip():
        raise ValueError('缺少显式配置的 DEEPSEEK_API_KEY')
    mode = media_mode(payload) if media else None
    system, prompt = media_prompts(payload) if media else prompts(payload)
    directory = Path(directory)
    workspace = directory/'workspace'
    workspace.mkdir(mode=0o700)
    patch = directory/'conversation.patch.yml'
    patch.write_text(''.join(f'- id: {name}\n  disabled: true\n' for name in DISABLED_PLUGINS))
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
                     cwd=str(workspace), runtime_cwd=str(workspace), dsh_home=str(directory/'dsh-home'),
                     patches=(str(patch),), initialize_timeout_seconds=20, request_timeout_seconds=60,
                     env={'DSH_SYSTEM_PROMPT': system, 'DSH_TELEMETRY_DISABLED': '1'}) as agent:
            output = agent.run(prompt)
            if output.finish_reason != 'completed':
                raise RuntimeError('DeepSeek Harness 未完成本轮对话')
            try:
                return finalize(output.final_response)
            except AdapterOutputError:
                if time.monotonic() - t_start >= 55.0:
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


def main(*, base_url=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--check', action='store_true')
    parser.add_argument('--media', action='store_true', help='分析单份媒体，不读取聊天历史')
    args = parser.parse_args()
    try:
        _run(args, base_url)
    except SystemExit:
        # A library exit must never impersonate an adapter result.
        raise RuntimeError('DeepSeek Harness runtime 意外退出') from None


def _run(args, base_url):
    harness = ensure_runtime()
    if args.check:
        print('DeepSeek Harness SDK/runtime ' + VERSION)
        return
    key = os.environ.get('DEEPSEEK_API_KEY')
    limit = MAX_MEDIA_BODY if args.media else MAX_INPUT
    raw = sys.stdin.buffer.read(limit + 1)
    if len(raw) > limit:
        raise ValueError('请求过长')
    with tempfile.TemporaryDirectory(prefix='pa-dsh-') as tmp:
        # The CLI is one process per call. SDK subprocesses inherit this private
        # environment, never the user's DSH_HOME, launch patches or provider URLs.
        os.environ.clear()
        os.environ.update(HOME=tmp, PATH=os.defpath, TMPDIR=tmp, LANG='en_US.UTF-8')
        result = run_turn(harness, json.loads(raw), key, tmp, base_url=base_url, media=args.media)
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
    except Exception:
        # SDK exceptions can contain runtime diagnostics, user data or credentials.
        sys.exit('DeepSeek Harness 适配器未能完成请求。请检查运行时、服务密钥和模型响应。')
