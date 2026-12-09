"""Isolated runner for the official Google `gemini-api` CLI (google-gemini/gemini-api-cli).

Executes the stateless `gemini-api` Go binary inside a fresh per-request temporary
directory with stripped environment variables (`GEMINI_API_KEY`, `GEMINI_NO_KEYRING=true`),
bounded stdout/artifact caps, process-group cleanup on timeout, and structured error mapping.
"""
from __future__ import annotations

import base64
import json
import math
import mimetypes
import os
from pathlib import Path
import re
import selectors
import shutil
import signal
import subprocess
import tempfile
import threading
import time
from urllib.parse import urlsplit

from .adapter_output import AdapterOutputError, build_repair_prompt, parse_plan
from .media_payload import (
    IMAGE_EXTRACT_SYSTEM,
    MEDIA_SYSTEM,
    TRANSCRIBE_SYSTEM,
    decode_media,
    media_mode,
    validate_image_extract,
    validate_media_analysis,
    validate_media_transcript,
)
from .telemetry import sanitize_label


DEFAULT_BINARY = '/usr/local/bin/gemini-api'
DEFAULT_TEXT_MODEL = 'gemini-4-hydrogen'
BUILTIN_FALLBACK_MODELS = ('gemini-flash-latest', 'gemini-flash-lite-latest')
BUILTIN_IMAGE_MODELS = ('gemini-nano-banana-2.1', 'gemini-3.1-flash-image', 'gemini-3.1-flash-lite-image')
DEFAULT_DEEP_RESEARCH_AGENT = 'deep-research-preview-04-2026'
COOLDOWN_OVERLOADED_SECONDS = 60.0
COOLDOWN_QUOTA_SECONDS = 180.0
COOLDOWN_ZERO_QUOTA_SECONDS = 900.0
COOLDOWN_TIMEOUT_SECONDS = 45.0
MAX_STDOUT_BYTES = 2 * 1024 * 1024
MAX_STDERR_BYTES = 128 * 1024
MAX_ARTIFACT_BYTES = 8 * 1024 * 1024
MAX_MEDIA_INPUT_BYTES = 14 * 1024 * 1024
MAX_PROMPT_CHARS = 32000

MODEL_RE = re.compile(r'^[a-zA-Z0-9][a-zA-Z0-9._-]{1,95}$')
AGENT_RE = re.compile(r'^[a-zA-Z0-9][a-zA-Z0-9._-]{1,95}$')
INTERACTION_ID_RE = re.compile(r'^[a-zA-Z0-9._:/-]{4,200}$')
ASPECT_RATIO_RE = re.compile(r'^[1-9]\d?:[1-9]\d?$')
VOICE_RE = re.compile(r'^[a-zA-Z0-9_-]{1,64}$')
LANGUAGE_RE = re.compile(r'^[a-zA-Z]{2,8}(?:-[a-zA-Z0-9]{2,8}){0,2}$')
YOUTUBE_HOSTS = frozenset({'youtube.com', 'www.youtube.com', 'm.youtube.com', 'youtu.be'})
TIMEOUT_SOURCES = frozenset({'local_slice', 'cli_deadline', 'upstream_504'})
_UPSTREAM_504_RE = re.compile(
    r'\bgateway[ \t_-]+timeout\b|'
    r'(?:^[ \t]*|\b(?:http(?:/\d+(?:\.\d+)?)?|status|code|error|gateway)\b'
    r'["\']?[ \t]*[:=]?[ \t]*["\']?)504\b(?!-)',
    re.I | re.M,
)
SAFE_MEDIA_EXTS = frozenset({
    '.png', '.jpg', '.jpeg', '.webp', '.gif',
    '.wav', '.mp3', '.ogg', '.m4a', '.flac', '.aac',
    '.mp4', '.webm', '.mov',
    '.pdf', '.txt', '.md', '.csv', '.json', '.html', '.xml',
})

_VERSION_CACHE_LOCK = threading.Lock()
_VERSION_CACHE: dict[str, str] = {}
_COOLDOWN_LOCK = threading.Lock()
# Keyed by (resolved_binary_path, target_name) -> (expires_monotonic, kind, message, upstream_status, timeout_source)
_MODEL_COOLDOWNS: dict[tuple[str, str], tuple[float, str, str, str, str]] = {}


def reset_model_cooldowns() -> None:
    """Clear per-model cooldown state (primarily for tests or manual recovery)."""
    with _COOLDOWN_LOCK:
        _MODEL_COOLDOWNS.clear()


def _record_model_cooldown(binary: str, target: str, exc: 'GeminiCLIError') -> None:
    """Remember a throttled/overloaded model or managed agent so subsequent turns skip it fast."""
    tsrc = str(getattr(exc, 'timeout_source', '') or '')
    if exc.kind == 'provider_quota':
        duration = COOLDOWN_ZERO_QUOTA_SECONDS if getattr(exc, 'zero_quota', False) else COOLDOWN_QUOTA_SECONDS
    elif exc.kind == 'provider_overloaded':
        duration = COOLDOWN_OVERLOADED_SECONDS
    elif exc.kind == 'provider_timeout':
        # Local budget slices and unconfirmed CLI deadlines must not poison cross-turn shared cooldowns.
        if tsrc in ('local_slice', 'cli_deadline'):
            return
        duration = COOLDOWN_TIMEOUT_SECONDS
    else:
        return
    if exc.retry_after_seconds is not None:
        try:
            duration = max(15.0, min(COOLDOWN_ZERO_QUOTA_SECONDS, float(exc.retry_after_seconds)))
        except (TypeError, ValueError):
            pass
    default_up = '429' if exc.kind == 'provider_quota' else ('503' if exc.kind == 'provider_overloaded' else 'none')
    up_status = str(getattr(exc, 'upstream_status', '') or default_up)
    expires = time.monotonic() + duration
    with _COOLDOWN_LOCK:
        key = (binary, target)
        prev = _MODEL_COOLDOWNS.get(key)
        if prev is None or expires >= prev[0]:
            _MODEL_COOLDOWNS[key] = (expires, exc.kind, str(exc), up_status, tsrc)


def _clear_model_cooldown(binary: str, target: str) -> None:
    with _COOLDOWN_LOCK:
        _MODEL_COOLDOWNS.pop((binary, target), None)


def _select_healthy_models(binary: str, candidates: list[str]) -> tuple[list[str], tuple[float, str, str, str, str] | None]:
    """Return non-cooled candidates; if all are cooling down, return ([], earliest_expiry_info)."""
    now = time.monotonic()
    healthy: list[str] = []
    cooled: list[tuple[float, str, str, str, str]] = []
    with _COOLDOWN_LOCK:
        for cand in candidates:
            entry = _MODEL_COOLDOWNS.get((binary, cand))
            if entry is None or entry[0] <= now:
                _MODEL_COOLDOWNS.pop((binary, cand), None)
                healthy.append(cand)
            else:
                up = entry[3] if len(entry) >= 4 else ('429' if entry[1] == 'provider_quota' else ('503' if entry[1] == 'provider_overloaded' else 'none'))
                tsrc = entry[4] if len(entry) >= 5 else ''
                cooled.append((entry[0] - now, entry[1], entry[2], up, tsrc))
    if healthy:
        return healthy, None
    cooled.sort(key=lambda item: item[0])
    return [], (cooled[0] if cooled else None)


def _active_cooled_targets(binary: str) -> list[str]:
    now = time.monotonic()
    active: list[str] = []
    with _COOLDOWN_LOCK:
        stale = []
        for (b, target), entry in _MODEL_COOLDOWNS.items():
            if entry[0] <= now:
                stale.append((b, target))
            elif b == binary:
                active.append(target)
        for k in stale:
            _MODEL_COOLDOWNS.pop(k, None)
    return sorted(active)


def _raise_all_cooled(info: tuple | None, *, default_msg: str = 'Gemini API 处于限流冷却期，请稍后重试。') -> None:
    if info is None:
        raise GeminiCLIError(default_msg, status=503, stage='provider', kind='provider_overloaded', retryable=True)
    rem, kind, msg = info[0], info[1], info[2]
    status = 429 if kind == 'provider_quota' else (504 if kind == 'provider_timeout' else 502)
    default_up = '429' if kind == 'provider_quota' else ('none' if kind == 'provider_timeout' else '503')
    up = info[3] if len(info) >= 4 and info[3] else default_up
    tsrc = info[4] if len(info) >= 5 else ''
    raise GeminiCLIError(
        msg or default_msg,
        status=status, stage='provider', kind=kind, upstream_status=up,
        retryable=False, retry_after_seconds=round(max(1.0, rem), 1),
        timeout_source=tsrc,
    )


class GeminiCLIError(Exception):
    """Sanitized, structured error raised when a `gemini-api` CLI invocation fails."""

    def __init__(self, message, *, status=502, stage='provider', kind='unknown',
                 upstream_status='none', retryable=False, retry_after_seconds=None,
                 zero_quota=False, timeout_source=''):
        super().__init__(message)
        self.status = int(status)
        self.stage = sanitize_label('stage', stage)
        self.kind = sanitize_label('kind', kind)
        self.upstream_status = sanitize_label('status', upstream_status)
        self.retryable = bool(retryable)
        self.retry_after_seconds = retry_after_seconds
        self.zero_quota = bool(zero_quota)
        self.timeout_source = timeout_source if timeout_source in TIMEOUT_SOURCES else ''


def resolve_binary(explicit: str | None = None) -> str | None:
    """Locate an executable `gemini-api` binary without relying on untrusted PATH entries."""
    candidates = []
    if explicit:
        candidates.append(explicit)
    env_bin = os.environ.get('PA_GEMINI_API_BIN', '').strip()
    if env_bin:
        candidates.append(env_bin)
    candidates.append(DEFAULT_BINARY)
    found = shutil.which('gemini-api')
    if found:
        candidates.append(found)
    for cand in candidates:
        p = Path(cand)
        if p.is_file() and os.access(p, os.X_OK):
            return str(p)
    return None


def _remaining(deadline: float) -> float:
    budget = deadline - time.monotonic()
    if not math.isfinite(budget) or budget <= 0:
        raise GeminiCLIError('Gemini API CLI 执行超时。', status=504,
                             stage='provider', kind='provider_timeout',
                             upstream_status='none', retryable=True, timeout_source='local_slice')
    return budget


def _run_cli(binary: str, args: list[str], *, api_key: str, cwd: Path,
             timeout: float = 90.0, stdin_bytes: bytes = b'') -> tuple[int, bytes, bytes]:
    """Execute `gemini-api` in an isolated environment with bounded stdout/stderr."""
    env = {
        'PATH': '/usr/local/bin:/opt/homebrew/bin:/usr/bin:/bin',
        'HOME': str(cwd),
        'TMPDIR': str(cwd),
        'LANG': 'C.UTF-8',
        'GEMINI_API_KEY': api_key,
        'GEMINI_NO_KEYRING': 'true',
        'NO_COLOR': '1',
    }
    deadline = time.monotonic() + float(timeout)
    budget = _remaining(deadline)
    full_args = [
        binary,
        '--no-interactive',
        '--no-keyring',
        '--color', 'never',
        '--timeout', f'{max(1, int(budget * 1000))}ms',
        *args,
    ]
    with tempfile.TemporaryFile(dir=cwd) as stdin_file:
        if stdin_bytes:
            stdin_file.write(stdin_bytes)
            stdin_file.seek(0)
        proc = subprocess.Popen(
            full_args,
            cwd=str(cwd),
            env=env,
            stdin=stdin_file,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            start_new_session=True,
        )
        stdout = bytearray()
        stderr = bytearray()
        try:
            with selectors.DefaultSelector() as sel:
                sel.register(proc.stdout, selectors.EVENT_READ, data='out')
                sel.register(proc.stderr, selectors.EVENT_READ, data='err')
                open_streams = 2
                while open_streams > 0:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        raise GeminiCLIError(
                            'Gemini API CLI 执行超时。', status=504,
                            stage='provider', kind='provider_timeout',
                            upstream_status='none', retryable=True, timeout_source='local_slice',
                        )
                    events = sel.select(min(remaining, 0.25))
                    if not events:
                        continue
                    for key, _ in events:
                        chunk = os.read(key.fileobj.fileno(), 65536)
                        if not chunk:
                            sel.unregister(key.fileobj)
                            open_streams -= 1
                            continue
                        if key.data == 'out':
                            stdout.extend(chunk)
                            if len(stdout) > MAX_STDOUT_BYTES:
                                raise GeminiCLIError(
                                    'Gemini API CLI 输出超出限制。', status=502,
                                    stage='worker', kind='bad_json',
                                )
                        else:
                            if len(stderr) < MAX_STDERR_BYTES:
                                stderr.extend(chunk[:MAX_STDERR_BYTES - len(stderr)])
            rc = proc.wait(timeout=_remaining(deadline))
            return rc, bytes(stdout), bytes(stderr)
        except subprocess.TimeoutExpired:
            raise GeminiCLIError(
                'Gemini API CLI 执行超时。', status=504,
                stage='provider', kind='provider_timeout',
                upstream_status='none', retryable=True, timeout_source='local_slice',
            ) from None
        finally:
            # Kill descendants even if their leader exited with an inherited pipe still open.
            if proc.returncode is None:
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                proc.wait()
            try:
                proc.stdout.close()
                proc.stderr.close()
            except OSError:
                pass


def _classify_cli_failure(rc: int, stdout: bytes, stderr: bytes) -> GeminiCLIError:
    """Map `gemini-api` exit code and stderr diagnostics to a sanitized `GeminiCLIError`."""
    blob = (stderr.decode('utf-8', errors='replace') + '\n' + stdout.decode('utf-8', errors='replace')).lower()
    if rc == 3 or '401' in blob or '403' in blob or 'api key not valid' in blob or 'unauthenticated' in blob or 'permission_denied' in blob:
        code = '403' if '403' in blob or 'permission_denied' in blob else '401'
        return GeminiCLIError(
            'Gemini API 密钥认证失败或无权限访问该模型。',
            status=502, stage='provider', kind='provider_auth', upstream_status=code, retryable=False,
        )
    if ('429' in blob or 'too_many_requests' in blob or 'resource_exhausted' in blob
            or 'quota' in blob or 'rate limit' in blob):
        zero_quota = ('limit: 0' in blob or 'limit:0' in blob or 'free tier' in blob)
        msg = (
            '当前 Gemini API 免费层未开放该模型配额（limit: 0）。'
            if zero_quota else
            'Gemini API 请求达到额度或速率限制，请稍后重试。'
        )
        # Per-model quota buckets are independent on Google AI Studio, so mark retryable=True
        # to cascade across healthy fallback models while cooling down the throttled model.
        return GeminiCLIError(
            msg,
            status=429, stage='provider', kind='provider_quota', upstream_status='429',
            retryable=True,
            retry_after_seconds=COOLDOWN_ZERO_QUOTA_SECONDS if zero_quota else COOLDOWN_QUOTA_SECONDS,
            zero_quota=zero_quota,
        )
    if '503' in blob or 'unavailable' in blob or 'overloaded' in blob or 'high demand' in blob:
        return GeminiCLIError(
            'Gemini API 上游服务暂时高负载（503）。',
            status=502, stage='provider', kind='provider_overloaded', upstream_status='503',
            retryable=True, retry_after_seconds=COOLDOWN_OVERLOADED_SECONDS,
        )
    if _UPSTREAM_504_RE.search(blob):
        return GeminiCLIError(
            'Gemini API 上游请求超时（504）。',
            status=504, stage='provider', kind='provider_timeout', upstream_status='504',
            retryable=True, retry_after_seconds=COOLDOWN_TIMEOUT_SECONDS,
            timeout_source='upstream_504',
        )
    if 'deadline exceeded' in blob or 'context deadline' in blob or 'timeout' in blob:
        return GeminiCLIError(
            'Gemini API CLI 调用超时。',
            status=504, stage='provider', kind='provider_timeout', upstream_status='none',
            retryable=True, retry_after_seconds=COOLDOWN_TIMEOUT_SECONDS,
            timeout_source='cli_deadline',
        )
    if 'returned no text' in blob or 'no text' in blob and 'transcribing' in blob:
        return GeminiCLIError(
            '音频中未检测到清晰人声或可听写内容。',
            status=502, stage='worker', kind='bad_json', upstream_status='200', retryable=False,
        )
    if rc == 2 or '400' in blob or 'invalid_argument' in blob or 'invalid argument' in blob:
        return GeminiCLIError(
            'Gemini API 请求参数无效或不受支持。',
            status=400, stage='worker', kind='invalid_input', upstream_status='400', retryable=False,
        )
    return GeminiCLIError(
        'Gemini API CLI 调用失败，请稍后重试。',
        status=502, stage='provider', kind='provider_http', upstream_status='unknown', retryable=False,
    )


def extract_text_from_cli_json(raw: bytes) -> tuple[str, dict]:
    """Extract final text and metadata from `gemini-api ... --output-format json` stdout."""
    text = raw.decode('utf-8', errors='replace').strip()
    if not text:
        return '', {}
    # May be a single JSON object or NDJSON lines.
    parsed = None
    try:
        parsed = json.loads(text)
    except ValueError:
        objs = []
        for line in text.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                objs.append(json.loads(line))
            except ValueError:
                pass
        if objs:
            parsed = objs[-1]
            # Collect any delta text from NDJSON event stream if final object has no outputs.
            deltas = []
            for ev in objs:
                if isinstance(ev, dict):
                    delta = ev.get('delta')
                    if isinstance(delta, dict) and isinstance(delta.get('text'), str):
                        deltas.append(delta['text'])
                    elif isinstance(ev.get('text'), str) and ev.get('event_type') == 'content.delta':
                        deltas.append(ev['text'])
            if deltas and isinstance(parsed, dict) and not parsed.get('outputs'):
                return ''.join(deltas).strip(), parsed
    if not isinstance(parsed, dict):
        return text, {}

    meta = {}
    for k in ('id', 'response_id', 'status', 'model', 'agent', 'kind', 'mime_type', 'path', 'size_bytes'):
        if k in parsed:
            meta[k] = parsed[k]
    if not meta.get('id') and isinstance(meta.get('response_id'), str):
        meta['id'] = meta['response_id']

    # Interactions API v1beta response (`gemini-api v0.5.0`):
    # {"object": "interaction", "steps": [{"type": "thought", ...}, {"type": "model_output", "content": [{"type": "text", "text": "..."}]}]}
    steps = parsed.get('steps')
    if isinstance(steps, list):
        parts = []
        for step in steps:
            if not isinstance(step, dict):
                continue
            stype = step.get('type')
            if stype == 'thought':
                continue
            content = step.get('content')
            if isinstance(content, str) and content.strip():
                parts.append(content)
            elif isinstance(content, list):
                for blk in content:
                    if not isinstance(blk, dict):
                        continue
                    if blk.get('type') in (None, 'text') and isinstance(blk.get('text'), str):
                        parts.append(blk['text'])
            elif stype in (None, 'text', 'model_output') and isinstance(step.get('text'), str):
                parts.append(step['text'])
        if parts:
            return '\n'.join(p for p in parts if p).strip(), meta

    # Interactions API outputs fallback: {"outputs": [{"type": "text", "text": "..."}, ...]}
    outputs = parsed.get('outputs')
    if isinstance(outputs, list):
        parts = []
        for item in outputs:
            if not isinstance(item, dict):
                continue
            if item.get('type') in (None, 'text') and isinstance(item.get('text'), str):
                parts.append(item['text'])
            elif isinstance(item.get('content'), str):
                parts.append(item['content'])
        if parts:
            return '\n'.join(p for p in parts if p).strip(), meta

    # GenerateContent style fallback: {"candidates": [{"content": {"parts": [{"text": "..."}]}}]}
    candidates = parsed.get('candidates')
    if isinstance(candidates, list) and candidates:
        cand = candidates[0] if isinstance(candidates[0], dict) else {}
        parts = ((cand.get('content') or {}).get('parts') or [])
        texts = [p['text'] for p in parts if isinstance(p, dict) and isinstance(p.get('text'), str)]
        if texts:
            return '\n'.join(texts).strip(), meta

    for key in ('text', 'output', 'response', 'transcript', 'result'):
        val = parsed.get(key)
        if isinstance(val, str) and val.strip():
            return val.strip(), meta
    return '', meta


def health(*, binary: str | None = None, api_key: str = '', model: str = DEFAULT_TEXT_MODEL,
           fallback_model: str = '') -> dict:
    """Fast offline readiness probe for `gemini-api` binary and key presence."""
    resolved = resolve_binary(binary)
    if not resolved:
        return {
            'ready': False,
            'binary': None,
            'version': '',
            'has_key': bool(api_key),
            'reason': '未安装 gemini-api CLI 可执行文件',
        }
    version = ''
    with _VERSION_CACHE_LOCK:
        version = _VERSION_CACHE.get(resolved, '')
    if not version:
        try:
            out = subprocess.run(
                [resolved, 'version'],
                capture_output=True, text=True, timeout=5, check=False,
                env={'PATH': '/usr/local/bin:/usr/bin:/bin', 'NO_COLOR': '1'},
            )
            version = (out.stdout or out.stderr or '').strip().splitlines()[0][:80] if (out.stdout or out.stderr) else ''
            if out.returncode == 0 and version:
                with _VERSION_CACHE_LOCK:
                    _VERSION_CACHE[resolved] = version
        except (OSError, subprocess.SubprocessError):
            version = ''
    if not api_key:
        return {
            'ready': False,
            'binary': resolved,
            'version': version,
            'has_key': False,
            'model': model,
            'fallback_model': fallback_model,
            'reason': '未配置 GEMINI_API_KEY',
        }
    return {
        'ready': True,
        'binary': resolved,
        'version': version or 'installed',
        'has_key': True,
        'model': model,
        'fallback_model': fallback_model,
        'cooling_down_models': _active_cooled_targets(resolved),
        'reason': '已就绪',
    }


def _build_conversation_prompt(messages: list[dict]) -> tuple[str, str]:
    """Extract system instruction and ordered conversation prompt from backend messages."""
    sys_parts = []
    turns = []
    for msg in messages:
        role = msg.get('role')
        content = msg.get('content', '')
        if role == 'system':
            sys_parts.append(content)
        else:
            label = 'USER' if role == 'user' else 'ASSISTANT'
            turns.append(f'[{label}]\n{content}')
    system_text = '\n\n'.join(p for p in sys_parts if p).strip()
    if len(turns) == 1 and messages[-1].get('role') == 'user':
        user_prompt = messages[-1]['content']
    else:
        user_prompt = '\n\n'.join(turns)
    return system_text, user_prompt


def _validate_youtube_url(url: str) -> str:
    if not isinstance(url, str) or not url.strip() or len(url) > 500:
        raise GeminiCLIError('YouTube 链接无效。', status=400, stage='worker', kind='invalid_input')
    parsed = urlsplit(url.strip())
    host = (parsed.hostname or '').lower()
    if parsed.scheme != 'https' or host not in YOUTUBE_HOSTS or parsed.username or parsed.password:
        raise GeminiCLIError('仅支持公开 HTTPS YouTube 链接。', status=400, stage='worker', kind='invalid_input')
    return url.strip()


def _safe_filename(name: str, default_ext: str = '.bin') -> str:
    clean = Path(str(name or 'input')).name
    clean = re.sub(r'[^a-zA-Z0-9._-]', '_', clean).strip('._') or 'input'
    ext = Path(clean).suffix.lower()
    if ext not in SAFE_MEDIA_EXTS:
        clean = Path(clean).stem[:64] + default_ext
    return clean[:80]


def _model_candidates(model: str, fallback_model: str = '', *, allow_builtin_fallbacks: bool = True) -> list[str]:
    ordered: list[str] = []
    extras = BUILTIN_FALLBACK_MODELS if allow_builtin_fallbacks else ()
    for cand in (model or DEFAULT_TEXT_MODEL, fallback_model, *extras):
        name = str(cand or '').strip()
        if name and name not in ordered:
            ordered.append(name)
    return ordered or [DEFAULT_TEXT_MODEL]


MAX_FOREGROUND_ATTEMPT_TIMEOUT = 900.0


def _chat_fallback_reserve(remaining: float) -> float:
    if remaining <= 45.0:
        return 0.0
    if remaining <= 120.0:
        return min(20.0, max(12.0, remaining * 0.25))
    return min(120.0, max(30.0, remaining * 0.25))


def _attempt_timeout(remaining: float, *, has_more_candidates: bool, background: bool = False,
                     foreground_long: bool = False) -> float:
    if remaining <= 0:
        return 0.0
    if not foreground_long or background or remaining <= 45.0:
        cap = 25.0 if has_more_candidates else 45.0
        return min(remaining, cap)
    if remaining <= 120.0:
        if has_more_candidates:
            # Give the foreground primary model (e.g. gemini-4-hydrogen) >25s on generous budgets
            # while reserving a bounded slice for the configured fast fallback (e.g. gemini-3.5-flash).
            return min(90.0, remaining - _chat_fallback_reserve(remaining))
        return min(120.0, remaining)
    if has_more_candidates:
        return min(MAX_FOREGROUND_ATTEMPT_TIMEOUT, remaining - _chat_fallback_reserve(remaining))
    return min(MAX_FOREGROUND_ATTEMPT_TIMEOUT, remaining)


def _chat_generation(binary, body_file, *, api_key, model, background, timeout, deadline):
    """Both initial generation and JSON repair charge the same deadline and cooldown policy."""
    try:
        rc, stdout, stderr = _run_cli(
            binary, ['generate', '--output-format', 'json', '--body', '@' + str(body_file)],
            api_key=api_key, cwd=body_file.parent, timeout=timeout,
        )
        if rc != 0:
            raise _classify_cli_failure(rc, stdout, stderr)
        _remaining(deadline)
    except GeminiCLIError as exc:
        if not background or exc.kind in ('provider_quota', 'provider_overloaded'):
            _record_model_cooldown(binary, model, exc)
        raise
    if not background:
        _clear_model_cooldown(binary, model)
    return extract_text_from_cli_json(stdout)[0]


def chat_plan(messages: list[dict], *, api_key: str, model: str = DEFAULT_TEXT_MODEL,
              fallback_model: str = '', timeout: float = 90.0, binary: str | None = None,
              background: bool = False, no_fallback: bool = False) -> dict:
    """Run one backend chat/planning turn through `gemini-api generate` and return a parsed JSON object."""
    deadline = time.monotonic() + float(timeout)
    _remaining(deadline)
    resolved = resolve_binary(binary)
    if not resolved:
        raise GeminiCLIError('未安装 gemini-api CLI。', status=503, stage='worker', kind='proxy_config')
    if not api_key:
        raise GeminiCLIError('未配置 GEMINI_API_KEY。', status=503, stage='worker', kind='proxy_config')
    system_text, user_prompt = _build_conversation_prompt(messages)
    fixed_only = bool(background or no_fallback)
    all_candidates = _model_candidates(
        model, '' if fixed_only else fallback_model, allow_builtin_fallbacks=not fixed_only,
    )
    models_to_try, cooled_info = _select_healthy_models(resolved, all_candidates)
    if not models_to_try:
        _raise_all_cooled(cooled_info)
    last_err: GeminiCLIError | None = None
    with tempfile.TemporaryDirectory(prefix='pa-gapi-chat-') as td:
        tmp = Path(td)
        for idx, chosen_model in enumerate(models_to_try):
            remaining = deadline - time.monotonic()
            if remaining <= 1.0:
                last_err = last_err or GeminiCLIError(
                    'Gemini API CLI 剩余时间不足。', status=504, stage='provider', kind='provider_timeout',
                    upstream_status='none', timeout_source='local_slice',
                )
                break
            if idx > 0 and remaining < 3.0:
                break
            body = {
                'model': chosen_model,
                'input': user_prompt,
                'stream': False,
                'store': False,
            }
            if system_text:
                body['system_instruction'] = system_text
            body_file = tmp / f'req-{idx}.json'
            body_file.write_text(json.dumps(body, ensure_ascii=False), encoding='utf-8')
            # Do NOT also pass `--stream=false` when `stream` is set inside `--body`:
            # `gemini-api v0.5.0` rejects duplicate keys across flags and `--body` with exit code 2.
            remaining = _remaining(deadline)
            has_more = idx + 1 < len(models_to_try)
            fallback_reserve = _chat_fallback_reserve(remaining) if has_more and not background else 0.0
            per_try = _attempt_timeout(
                remaining, has_more_candidates=has_more,
                background=background,
                foreground_long=(not background),
            )
            try:
                reply_text = _chat_generation(
                    resolved, body_file, api_key=api_key, model=chosen_model,
                    background=background, timeout=per_try, deadline=deadline,
                )
            except GeminiCLIError as exc:
                last_err = exc
                if exc.retryable and idx + 1 < len(models_to_try):
                    continue
                raise
            try:
                return parse_plan(reply_text)
            except AdapterOutputError:
                # Bounded single repair turn into strict JSON object.
                if reply_text.strip():
                    repair_input = build_repair_prompt(reply_text, max_chars=12000)
                else:
                    repair_input = (
                        user_prompt
                        + '\n\n请严格只输出一个合法的裸 JSON 对象，不要包含 Markdown 代码块或任何额外说明。'
                    )
                repair_body = {
                    'model': chosen_model,
                    'input': repair_input,
                    'stream': False,
                    'store': False,
                }
                if system_text:
                    repair_body['system_instruction'] = system_text
                rep_file = tmp / f'repair-{idx}.json'
                rep_file.write_text(json.dumps(repair_body, ensure_ascii=False), encoding='utf-8')
                # A malformed primary reply shares its time with its repair. Keep the
                # foreground fallback window intact even if that repair times out.
                rem_repair = deadline - fallback_reserve - time.monotonic()
                if rem_repair <= (1.5 if background else 1.0):
                    last_err = GeminiCLIError(
                        'Gemini API CLI 剩余时间不足，未继续执行 JSON 修复。',
                        status=504, stage='provider', kind='provider_timeout',
                        upstream_status='none', timeout_source='local_slice',
                    )
                    if fallback_reserve:
                        continue
                    raise last_err
                try:
                    repaired_text = _chat_generation(
                        resolved, rep_file, api_key=api_key, model=chosen_model,
                        background=background, timeout=min(40.0, rem_repair), deadline=deadline,
                    )
                except GeminiCLIError as exc:
                    if fallback_reserve and exc.retryable:
                        last_err = exc
                        continue
                    raise
                try:
                    return parse_plan(repaired_text)
                except AdapterOutputError:
                    raise GeminiCLIError(
                        'Gemini API CLI 未返回有效的 JSON 对象。',
                        status=502, stage='worker', kind='bad_json', upstream_status='200',
                    ) from None
    raise last_err or GeminiCLIError('Gemini API CLI 调用失败。', status=502)


def media_analyze(media_payload: dict, *, api_key: str, model: str = DEFAULT_TEXT_MODEL,
                  fallback_model: str = '', timeout: float = 90.0, binary: str | None = None) -> dict:
    """Analyze/extract image or transcribe/analyze audio via `gemini-api` CLI."""
    deadline = time.monotonic() + float(timeout)
    _remaining(deadline)
    resolved = resolve_binary(binary)
    if not resolved:
        raise GeminiCLIError('未安装 gemini-api CLI。', status=503, stage='worker', kind='proxy_config')
    if not api_key:
        raise GeminiCLIError('未配置 GEMINI_API_KEY。', status=503, stage='worker', kind='proxy_config')
    try:
        mode = media_mode(media_payload)
        kind, raw_bytes, mime = decode_media(media_payload)
    except ValueError as exc:
        raise GeminiCLIError(str(exc), status=400, stage='worker', kind='invalid_input') from exc

    if kind == 'voice_transcript':
        quote = json.dumps(raw_bytes.decode('utf-8').strip(), ensure_ascii=False)
        parsed = chat_plan(
            [
                {'role': 'system', 'content': MEDIA_SYSTEM},
                {'role': 'user', 'content': '请概括这段微信提供的语音转写，仅依据以下引文。\n' + quote},
            ],
            api_key=api_key, model=model, fallback_model=fallback_model, timeout=_remaining(deadline), binary=resolved,
        )
        try:
            return validate_media_analysis(parsed)
        except ValueError as exc:
            raise GeminiCLIError(str(exc), status=502, stage='worker', kind='bad_json', upstream_status='200') from exc

    ext = mimetypes.guess_extension(mime) or ('.png' if kind == 'image' else '.mp4' if kind == 'video' else '.wav')
    if ext == '.jpe':
        ext = '.jpg'
    with tempfile.TemporaryDirectory(prefix='pa-gapi-media-') as td:
        tmp = Path(td)
        in_file = tmp / ('media' + ext)
        in_file.write_bytes(raw_bytes)

        if mode == 'transcribe' or (kind == 'voice_audio' and mode == 'analyze'):
            out_file = tmp / 'transcript.txt'
            tr_models, _ = _select_healthy_models(resolved, ['transcribe:default'])
            rc, stdout, stderr = (1, b'', b'')
            err = None
            if tr_models:
                args = [
                    'transcribe',
                    '-i', str(in_file),
                    '--format', 'text',
                    '--no-timestamps',
                    '--no-speakers',
                    '--out', str(out_file),
                ]
                try:
                    rc, stdout, stderr = _run_cli(resolved, args, api_key=api_key, cwd=tmp, timeout=min(30.0, _remaining(deadline)))
                except GeminiCLIError as exc:
                    _record_model_cooldown(resolved, 'transcribe:default', exc)
                    err = exc
                    rc = 1
                else:
                    if rc == 0:
                        _clear_model_cooldown(resolved, 'transcribe:default')
                    else:
                        err = _classify_cli_failure(rc, stdout, stderr)
                        _record_model_cooldown(resolved, 'transcribe:default', err)
            if rc == 0:
                transcript = out_file.read_text(encoding='utf-8', errors='replace').strip() if out_file.is_file() else ''
                if mode == 'transcribe':
                    try:
                        return validate_media_transcript({'transcript': transcript})
                    except ValueError as exc:
                        raise GeminiCLIError(str(exc), status=502, stage='worker', kind='bad_json', upstream_status='200') from exc
                # For voice_audio analyze mode: we already have a crisp transcript via independent `gemini-3.5-transcribe`!
                if transcript:
                    try:
                        parsed = chat_plan(
                            [
                                {'role': 'system', 'content': MEDIA_SYSTEM},
                                {'role': 'user', 'content': '请概括这段语音听写内容，仅依据以下引文。\n' + json.dumps(transcript[:8000], ensure_ascii=False)},
                            ],
                            api_key=api_key, model=model, fallback_model=fallback_model,
                            timeout=min(30.0, _remaining(deadline)), binary=resolved,
                        )
                        return validate_media_analysis(parsed)
                    except (GeminiCLIError, ValueError):
                        return validate_media_analysis({'analysis': '语音原文：' + transcript[:3900]})
            if mode == 'transcribe':
                # Fallback to `gemini-api analyze` with strict TRANSCRIBE_SYSTEM when transcribe model is unavailable/cooled.
                if err is not None and not err.retryable and err.kind not in ('provider_http', 'invalid_input'):
                    raise err
                all_cands = _model_candidates(model, fallback_model, allow_builtin_fallbacks=True)
                models_to_try, cooled_info = _select_healthy_models(resolved, all_cands)
                if not models_to_try:
                    _raise_all_cooled(cooled_info)
                for idx, chosen in enumerate(models_to_try):
                    rem = deadline - time.monotonic()
                    if idx > 0 and rem < 5.0:
                        break
                    a_args = [
                        'analyze', '-i', str(in_file),
                        '--model', chosen,
                        '--system', TRANSCRIBE_SYSTEM,
                        '--output-format', 'json',
                        '--',
                        '请将这段音频原封不动地逐字听写为 JSON 对象 {"transcript":"..."}。',
                    ]
                    per_try = _attempt_timeout(_remaining(deadline), has_more_candidates=(idx + 1 < len(models_to_try)))
                    try:
                        rc_a, out_a, err_a = _run_cli(resolved, a_args, api_key=api_key, cwd=tmp, timeout=per_try)
                    except GeminiCLIError as exc:
                        _record_model_cooldown(resolved, chosen, exc)
                        if exc.retryable and idx + 1 < len(models_to_try):
                            continue
                        raise
                    if rc_a == 0:
                        _clear_model_cooldown(resolved, chosen)
                        txt_a, _ = extract_text_from_cli_json(out_a)
                        try:
                            return validate_media_transcript(parse_plan(txt_a))
                        except (AdapterOutputError, ValueError) as exc:
                            raise GeminiCLIError(str(exc), status=502, stage='worker', kind='bad_json', upstream_status='200') from exc
                    a_exc = _classify_cli_failure(rc_a, out_a, err_a)
                    _record_model_cooldown(resolved, chosen, a_exc)
                    if a_exc.retryable and idx + 1 < len(models_to_try):
                        continue
                    raise a_exc
                if err is not None:
                    raise err
                raise GeminiCLIError('Gemini API CLI 语音转写失败。', status=502)

        # Image extract / analyze, video analyze, OR fallback voice_audio analyze via `gemini-api analyze`.
        system_prompt = IMAGE_EXTRACT_SYSTEM if mode == 'extract' else MEDIA_SYSTEM
        question = (
            '请客观提取这张图片中的画面描述、清晰可见文字、关键实体与不确定之处，严格输出规定 JSON。'
            if mode == 'extract'
            else '请综合分析这段视频的画面内容、出现的文字与对话语音要点，严格输出 JSON 对象 {"analysis":"..."}。'
            if kind == 'video'
            else '请用中文客观分析这份微信资料，严格输出 JSON 对象 {"analysis":"..."}。'
        )
        all_cands = _model_candidates(model, fallback_model, allow_builtin_fallbacks=True)
        models_to_try, cooled_info = _select_healthy_models(resolved, all_cands)
        if not models_to_try:
            _raise_all_cooled(cooled_info)
        last_err: GeminiCLIError | None = None
        for idx, chosen in enumerate(models_to_try):
            rem = deadline - time.monotonic()
            if idx > 0 and rem < 5.0:
                break
            args = [
                'analyze',
                '-i', str(in_file),
                '--model', chosen,
                '--system', system_prompt,
                '--output-format', 'json',
                '--',
                question,
            ]
            per_try = _attempt_timeout(_remaining(deadline), has_more_candidates=(idx + 1 < len(models_to_try)))
            try:
                rc, stdout, stderr = _run_cli(resolved, args, api_key=api_key, cwd=tmp, timeout=per_try)
            except GeminiCLIError as exc:
                _record_model_cooldown(resolved, chosen, exc)
                last_err = exc
                if exc.retryable and idx + 1 < len(models_to_try):
                    continue
                raise
            if rc != 0:
                err = _classify_cli_failure(rc, stdout, stderr)
                _record_model_cooldown(resolved, chosen, err)
                last_err = err
                if err.retryable and idx + 1 < len(models_to_try):
                    continue
                raise err
            _clear_model_cooldown(resolved, chosen)
            txt, _ = extract_text_from_cli_json(stdout)
            try:
                parsed = parse_plan(txt)
                if mode == 'extract':
                    return validate_image_extract(parsed)
                return validate_media_analysis(parsed)
            except (AdapterOutputError, ValueError) as exc:
                raise GeminiCLIError(str(exc), status=502, stage='worker', kind='bad_json', upstream_status='200') from exc
        raise last_err or GeminiCLIError('Gemini API CLI 媒体分析失败。', status=502)


def _read_generated_artifact(out_dir: Path, stdout_meta: dict, raw_stdout: bytes,
                             default_kind: str) -> dict:
    """Locate and read a single generated artifact file inside `out_dir` within size caps."""
    candidate_path = None
    if isinstance(stdout_meta.get('path'), str) and stdout_meta['path'].strip():
        p = Path(stdout_meta['path']).resolve()
        if out_dir.resolve() in p.parents and p.is_file():
            candidate_path = p
    if candidate_path is None:
        files = sorted(
            [p for p in out_dir.iterdir() if p.is_file() and not p.name.startswith('input-')],
            key=lambda p: p.stat().st_mtime,
            reverse=True,
        )
        if files:
            candidate_path = files[0]
    if candidate_path is None:
        text, _ = extract_text_from_cli_json(raw_stdout)
        return {
            'ok': True,
            'kind': default_kind,
            'status': stdout_meta.get('status') or 'completed',
            'interaction_id': stdout_meta.get('id') or '',
            'text': text[:4000],
        }
    size = candidate_path.stat().st_size
    if size <= 0 or size > MAX_ARTIFACT_BYTES:
        raise GeminiCLIError('生成的媒体文件为空或超过 8 MiB 上限。', status=502, stage='worker', kind='bad_json')
    raw_bytes = candidate_path.read_bytes()
    mime = stdout_meta.get('mime_type') or mimetypes.guess_type(candidate_path.name)[0] or 'application/octet-stream'
    return {
        'ok': True,
        'kind': stdout_meta.get('kind') or default_kind,
        'status': stdout_meta.get('status') or 'completed',
        'interaction_id': stdout_meta.get('id') or '',
        'filename': candidate_path.name,
        'mime_type': mime,
        'size_bytes': len(raw_bytes),
        'data_base64': base64.b64encode(raw_bytes).decode('ascii'),
    }


def run_tool(action: str, params: dict, *, api_key: str, model: str = DEFAULT_TEXT_MODEL,
             fallback_model: str = '', timeout: float = 90.0, binary: str | None = None) -> dict:
    """Execute one allow-listed AI-Native tool request via `gemini-api` CLI."""
    if not isinstance(params, dict):
        raise GeminiCLIError('工具参数必须为对象。', status=400, stage='worker', kind='invalid_input')
    deadline = time.monotonic() + float(timeout)
    _remaining(deadline)
    resolved = resolve_binary(binary)
    if not resolved:
        raise GeminiCLIError('未安装 gemini-api CLI。', status=503, stage='worker', kind='proxy_config')
    if not api_key:
        raise GeminiCLIError('未配置 GEMINI_API_KEY。', status=503, stage='worker', kind='proxy_config')

    with tempfile.TemporaryDirectory(prefix='pa-gapi-tool-') as td:
        tmp = Path(td)

        if action == 'generate':
            prompt = str(params.get('prompt') or '').strip()
            if not 1 <= len(prompt) <= MAX_PROMPT_CHARS:
                raise GeminiCLIError('prompt 长度无效。', status=400, stage='worker', kind='invalid_input')
            explicit_model = str(params.get('model') or '').strip()
            chosen_model = explicit_model or model or DEFAULT_TEXT_MODEL
            if not MODEL_RE.fullmatch(chosen_model):
                raise GeminiCLIError('模型名称格式无效。', status=400, stage='worker', kind='invalid_input')
            system = str(params.get('system') or '').strip()[:4000]
            all_cands = _model_candidates(
                chosen_model,
                '' if explicit_model else fallback_model,
                allow_builtin_fallbacks=not bool(explicit_model),
            )
            models_to_try, cooled_info = _select_healthy_models(resolved, all_cands)
            if not models_to_try:
                _raise_all_cooled(cooled_info)
            last_err: GeminiCLIError | None = None
            for idx, m in enumerate(models_to_try):
                rem = deadline - time.monotonic()
                if idx > 0 and rem < 5.0:
                    break
                body = {'model': m, 'input': prompt, 'stream': False, 'store': False}
                if system:
                    body['system_instruction'] = system
                req_file = tmp / f'gen-{idx}.json'
                req_file.write_text(json.dumps(body, ensure_ascii=False), encoding='utf-8')
                per_try = _attempt_timeout(_remaining(deadline), has_more_candidates=(idx + 1 < len(models_to_try)))
                try:
                    rc, stdout, stderr = _run_cli(
                        resolved, ['generate', '--output-format', 'json', '--body', '@' + str(req_file)],
                        api_key=api_key, cwd=tmp, timeout=per_try,
                    )
                except GeminiCLIError as exc:
                    _record_model_cooldown(resolved, m, exc)
                    last_err = exc
                    if exc.retryable and idx + 1 < len(models_to_try):
                        continue
                    raise
                if rc == 0:
                    _clear_model_cooldown(resolved, m)
                    text, meta = extract_text_from_cli_json(stdout)
                    return {
                        'ok': True, 'action': 'generate',
                        'model': meta.get('model') or m,
                        'text': text[:16000],
                        'interaction_id': meta.get('id', ''),
                    }
                err = _classify_cli_failure(rc, stdout, stderr)
                _record_model_cooldown(resolved, m, err)
                last_err = err
                if err.retryable and idx + 1 < len(models_to_try):
                    continue
                raise err
            raise last_err or GeminiCLIError('Gemini API CLI 生成失败。', status=502)

        if action == 'analyze':
            question = str(params.get('question') or '').strip() or '请总结这份资料的核心内容与关键要点。'
            if len(question) > 4000:
                raise GeminiCLIError('问题长度超出限制。', status=400, stage='worker', kind='invalid_input')
            explicit_model = str(params.get('model') or '').strip()
            chosen_model = explicit_model or model or DEFAULT_TEXT_MODEL
            if not MODEL_RE.fullmatch(chosen_model):
                raise GeminiCLIError('模型名称格式无效。', status=400, stage='worker', kind='invalid_input')
            inputs = []
            youtube_url = str(params.get('youtube_url') or '').strip()
            if youtube_url:
                inputs.append(_validate_youtube_url(youtube_url))
            if params.get('data_base64'):
                try:
                    raw_file = base64.b64decode(str(params['data_base64']), validate=True)
                except (ValueError, TypeError):
                    raise GeminiCLIError('文件编码无效。', status=400, stage='worker', kind='invalid_input') from None
                if not 0 < len(raw_file) <= MAX_MEDIA_INPUT_BYTES:
                    raise GeminiCLIError('文件大小超过 14 MiB 限制。', status=400, stage='worker', kind='invalid_input')
                fname = _safe_filename(params.get('filename') or 'document.txt', default_ext='.txt')
                fpath = tmp / ('input-' + fname)
                fpath.write_bytes(raw_file)
                inputs.append(str(fpath))
            if not inputs:
                raise GeminiCLIError('analyze 需要提供文件或 YouTube 链接。', status=400, stage='worker', kind='invalid_input')
            all_cands = _model_candidates(
                chosen_model,
                '' if explicit_model else fallback_model,
                allow_builtin_fallbacks=not bool(explicit_model),
            )
            models_to_try, cooled_info = _select_healthy_models(resolved, all_cands)
            if not models_to_try:
                _raise_all_cooled(cooled_info)
            last_err = None
            for idx, m in enumerate(models_to_try):
                rem = deadline - time.monotonic()
                if idx > 0 and rem < 5.0:
                    break
                args = ['analyze', '--model', m, '--output-format', 'json']
                for inp in inputs:
                    args.extend(['-i', inp])
                args.extend(['--', question])
                per_try = _attempt_timeout(
                    _remaining(deadline),
                    has_more_candidates=(idx + 1 < len(models_to_try)),
                    foreground_long=True,
                )
                try:
                    rc, stdout, stderr = _run_cli(resolved, args, api_key=api_key, cwd=tmp, timeout=per_try)
                except GeminiCLIError as exc:
                    _record_model_cooldown(resolved, m, exc)
                    last_err = exc
                    if exc.retryable and idx + 1 < len(models_to_try):
                        continue
                    raise
                if rc == 0:
                    _clear_model_cooldown(resolved, m)
                    text, meta = extract_text_from_cli_json(stdout)
                    return {'ok': True, 'action': 'analyze', 'model': meta.get('model') or m, 'text': text[:16000]}
                err = _classify_cli_failure(rc, stdout, stderr)
                _record_model_cooldown(resolved, m, err)
                last_err = err
                if err.retryable and idx + 1 < len(models_to_try):
                    continue
                raise err
            raise last_err or GeminiCLIError('Gemini API CLI 分析失败。', status=502)

        if action == 'transcribe':
            if not params.get('data_base64'):
                raise GeminiCLIError('transcribe 需要提供音频/视频文件。', status=400, stage='worker', kind='invalid_input')
            try:
                raw_file = base64.b64decode(str(params['data_base64']), validate=True)
            except (ValueError, TypeError):
                raise GeminiCLIError('媒体编码无效。', status=400, stage='worker', kind='invalid_input') from None
            if not 0 < len(raw_file) <= MAX_MEDIA_INPUT_BYTES:
                raise GeminiCLIError('媒体大小超过 14 MiB 限制。', status=400, stage='worker', kind='invalid_input')
            fmt = str(params.get('format') or 'text').strip().lower()
            if fmt not in ('text', 'md', 'srt', 'json'):
                fmt = 'text'
            fname = _safe_filename(params.get('filename') or 'audio.wav', default_ext='.wav')
            fpath = tmp / ('input-' + fname)
            fpath.write_bytes(raw_file)
            out_file = tmp / ('transcript.' + ('txt' if fmt == 'text' else fmt))
            args = ['transcribe', '-i', str(fpath), '--format', fmt, '--out', str(out_file)]
            rc, stdout, stderr = _run_cli(resolved, args, api_key=api_key, cwd=tmp, timeout=_remaining(deadline))
            if rc != 0:
                raise _classify_cli_failure(rc, stdout, stderr)
            text = out_file.read_text(encoding='utf-8', errors='replace').strip() if out_file.is_file() else ''
            return {'ok': True, 'action': 'transcribe', 'format': fmt, 'text': text[:16000]}

        if action == 'image':
            prompt = str(params.get('prompt') or '').strip()
            if not 1 <= len(prompt) <= 4000:
                raise GeminiCLIError('绘图提示词长度无效。', status=400, stage='worker', kind='invalid_input')
            ar = str(params.get('aspect_ratio') or '').strip()
            if ar and not ASPECT_RATIO_RE.fullmatch(ar):
                raise GeminiCLIError('aspect_ratio 格式无效（例如 16:9 或 1:1）。', status=400, stage='worker', kind='invalid_input')
            img_size = str(params.get('image_size') or '').strip().upper()
            if img_size and img_size not in ('512', '1K', '2K', '4K'):
                raise GeminiCLIError('image_size 仅支持 512/1K/2K/4K。', status=400, stage='worker', kind='invalid_input')
            explicit_img_model = str(params.get('model') or '').strip()
            if explicit_img_model and not MODEL_RE.fullmatch(explicit_img_model):
                raise GeminiCLIError('图片模型名称无效。', status=400, stage='worker', kind='invalid_input')
            ref_path = None
            if params.get('data_base64'):
                try:
                    raw_ref = base64.b64decode(str(params['data_base64']), validate=True)
                except (ValueError, TypeError):
                    raise GeminiCLIError('参考图编码无效。', status=400, stage='worker', kind='invalid_input') from None
                if not 0 < len(raw_ref) <= MAX_ARTIFACT_BYTES:
                    raise GeminiCLIError('参考图大小超过 8 MiB 限制。', status=400, stage='worker', kind='invalid_input')
                ref_path = tmp / ('input-' + _safe_filename(params.get('filename') or 'ref.png', default_ext='.png'))
                ref_path.write_bytes(raw_ref)
            all_img_models = [explicit_img_model] if explicit_img_model else list(BUILTIN_IMAGE_MODELS)
            img_models, cooled_info = _select_healthy_models(resolved, all_img_models)
            if not img_models:
                _raise_all_cooled(cooled_info, default_msg='当前 Gemini API 免费层未开放图片生成配额或处于冷却期。')
            out_dir = tmp / 'out'
            out_dir.mkdir(mode=0o700)
            last_err = None
            for idx, im in enumerate(img_models):
                rem = deadline - time.monotonic()
                if idx > 0 and rem < 5.0:
                    break
                args = ['image', '--out', str(out_dir), '--output-format', 'json', '--model', im]
                if ar:
                    args.extend(['--aspect-ratio', ar])
                if img_size:
                    args.extend(['--image-size', img_size])
                if ref_path is not None:
                    args.extend(['-i', str(ref_path)])
                args.extend(['--', prompt])
                per_try = _attempt_timeout(_remaining(deadline), has_more_candidates=(idx + 1 < len(img_models)))
                try:
                    rc, stdout, stderr = _run_cli(resolved, args, api_key=api_key, cwd=tmp, timeout=per_try)
                except GeminiCLIError as exc:
                    _record_model_cooldown(resolved, im, exc)
                    last_err = exc
                    if exc.retryable and idx + 1 < len(img_models):
                        continue
                    raise
                if rc == 0:
                    _clear_model_cooldown(resolved, im)
                    _, meta = extract_text_from_cli_json(stdout)
                    return _read_generated_artifact(out_dir, meta, stdout, 'image')
                err = _classify_cli_failure(rc, stdout, stderr)
                _record_model_cooldown(resolved, im, err)
                last_err = err
                if err.retryable and idx + 1 < len(img_models):
                    continue
                raise err
            raise last_err or GeminiCLIError('Gemini API 图片生成失败。', status=502)

        if action == 'tts':
            text = str(params.get('text') or params.get('prompt') or '').strip()
            if not 1 <= len(text) <= 4000:
                raise GeminiCLIError('语音合成文本长度无效。', status=400, stage='worker', kind='invalid_input')
            voice = str(params.get('voice') or '').strip()
            if voice and not VOICE_RE.fullmatch(voice):
                raise GeminiCLIError('音色名称无效。', status=400, stage='worker', kind='invalid_input')
            style = str(params.get('style') or '').strip()[:200]
            lang = str(params.get('language') or '').strip()
            if lang and not LANGUAGE_RE.fullmatch(lang):
                raise GeminiCLIError('语言代码无效。', status=400, stage='worker', kind='invalid_input')
            healthy, cooled_info = _select_healthy_models(resolved, ['tts:default'])
            if not healthy:
                _raise_all_cooled(cooled_info, default_msg='当前 Gemini API 语音合成处于限流冷却期。')
            out_dir = tmp / 'out'
            out_dir.mkdir(mode=0o700)
            args = ['tts', '--out', str(out_dir), '--output-format', 'json']
            if voice:
                args.extend(['--voice', voice])
            if style:
                args.extend(['--style', style])
            if lang:
                args.extend(['--language', lang])
            args.extend(['--', text])
            try:
                rc, stdout, stderr = _run_cli(resolved, args, api_key=api_key, cwd=tmp, timeout=_remaining(deadline))
            except GeminiCLIError as exc:
                _record_model_cooldown(resolved, 'tts:default', exc)
                raise
            if rc != 0:
                err = _classify_cli_failure(rc, stdout, stderr)
                _record_model_cooldown(resolved, 'tts:default', err)
                raise err
            _clear_model_cooldown(resolved, 'tts:default')
            _, meta = extract_text_from_cli_json(stdout)
            return _read_generated_artifact(out_dir, meta, stdout, 'audio')

        if action == 'music':
            prompt = str(params.get('prompt') or '').strip()
            if not 1 <= len(prompt) <= 2000:
                raise GeminiCLIError('音乐提示词长度无效。', status=400, stage='worker', kind='invalid_input')
            healthy, cooled_info = _select_healthy_models(resolved, ['music:default'])
            if not healthy:
                _raise_all_cooled(cooled_info, default_msg='当前 Gemini API 免费层未开放音乐生成配额或处于冷却期。')
            out_dir = tmp / 'out'
            out_dir.mkdir(mode=0o700)
            args = ['music', '--out', str(out_dir), '--output-format', 'json', '--', prompt]
            try:
                rc, stdout, stderr = _run_cli(resolved, args, api_key=api_key, cwd=tmp, timeout=_remaining(deadline))
            except GeminiCLIError as exc:
                _record_model_cooldown(resolved, 'music:default', exc)
                raise
            if rc != 0:
                err = _classify_cli_failure(rc, stdout, stderr)
                _record_model_cooldown(resolved, 'music:default', err)
                raise err
            _clear_model_cooldown(resolved, 'music:default')
            _, meta = extract_text_from_cli_json(stdout)
            return _read_generated_artifact(out_dir, meta, stdout, 'audio')

        if action == 'video':
            prompt = str(params.get('prompt') or '').strip()
            if not 1 <= len(prompt) <= 2000:
                raise GeminiCLIError('视频提示词长度无效。', status=400, stage='worker', kind='invalid_input')
            healthy, cooled_info = _select_healthy_models(resolved, ['video:default'])
            if not healthy:
                _raise_all_cooled(cooled_info, default_msg='当前 Gemini API 免费层未开放视频生成配额或处于冷却期。')
            out_dir = tmp / 'out'
            out_dir.mkdir(mode=0o700)
            args = ['video', '--async', '--out', str(out_dir), '--output-format', 'json', '--', prompt]
            try:
                rc, stdout, stderr = _run_cli(resolved, args, api_key=api_key, cwd=tmp, timeout=_remaining(deadline))
            except GeminiCLIError as exc:
                _record_model_cooldown(resolved, 'video:default', exc)
                raise
            if rc != 0:
                err = _classify_cli_failure(rc, stdout, stderr)
                _record_model_cooldown(resolved, 'video:default', err)
                raise err
            _clear_model_cooldown(resolved, 'video:default')
            text, meta = extract_text_from_cli_json(stdout)
            return {
                'ok': True,
                'action': 'video',
                'kind': 'video',
                'status': meta.get('status') or 'in_progress',
                'interaction_id': meta.get('id') or '',
                'text': text[:4000],
            }

        if action == 'deep_research':
            prompt = str(params.get('prompt') or '').strip()
            if not 1 <= len(prompt) <= 8000:
                raise GeminiCLIError('调研主题长度无效。', status=400, stage='worker', kind='invalid_input')
            agent_name = str(params.get('agent') or DEFAULT_DEEP_RESEARCH_AGENT).strip()
            if not AGENT_RE.fullmatch(agent_name):
                raise GeminiCLIError('托管 Agent 名称无效。', status=400, stage='worker', kind='invalid_input')
            cool_key = 'agent:' + agent_name
            healthy, cooled_info = _select_healthy_models(resolved, [cool_key])
            if not healthy:
                _raise_all_cooled(cooled_info, default_msg='当前 Gemini API 深度调研处于限流冷却期。')
            args = [
                'agent', 'run',
                '--agent', agent_name,
                '--background',
                '--stream=false',
                '--output-format', 'json',
                '--', prompt,
            ]
            try:
                rc, stdout, stderr = _run_cli(resolved, args, api_key=api_key, cwd=tmp, timeout=_remaining(deadline))
            except GeminiCLIError as exc:
                _record_model_cooldown(resolved, cool_key, exc)
                raise
            if rc != 0:
                err = _classify_cli_failure(rc, stdout, stderr)
                _record_model_cooldown(resolved, cool_key, err)
                raise err
            _clear_model_cooldown(resolved, cool_key)
            text, meta = extract_text_from_cli_json(stdout)
            return {
                'ok': True,
                'action': 'deep_research',
                'agent': agent_name,
                'interaction_id': meta.get('id') or '',
                'status': meta.get('status') or 'in_progress',
                'text': text[:12000],
            }

        if action == 'agent_status':
            interaction_id = str(params.get('interaction_id') or '').strip()
            if not INTERACTION_ID_RE.fullmatch(interaction_id):
                raise GeminiCLIError('interaction_id 格式无效。', status=400, stage='worker', kind='invalid_input')
            args = ['agent', 'status', interaction_id, '--stream=false', '--output-format', 'json']
            rc, stdout, stderr = _run_cli(resolved, args, api_key=api_key, cwd=tmp, timeout=_remaining(deadline))
            if rc != 0:
                raise _classify_cli_failure(rc, stdout, stderr)
            text, meta = extract_text_from_cli_json(stdout)
            return {
                'ok': True,
                'action': 'agent_status',
                'interaction_id': meta.get('id') or interaction_id,
                'status': meta.get('status') or 'unknown',
                'text': text[:16000],
            }

        if action == 'models':
            rc, stdout, stderr = _run_cli(
                resolved, ['models', '--output-format', 'json'],
                api_key=api_key, cwd=tmp, timeout=min(15.0, _remaining(deadline)),
            )
            if rc != 0:
                raise _classify_cli_failure(rc, stdout, stderr)
            text = stdout.decode('utf-8', errors='replace').strip()
            return {'ok': True, 'action': 'models', 'text': text[:8000]}

        raise GeminiCLIError(f'不支持的 Gemini API 工具动作：{action}', status=400, stage='worker', kind='invalid_input')
