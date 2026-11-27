"""Hardcoded security guardrails, diff policy, secret scanner, and deploy classifier for /feature."""
from pathlib import Path
import re

ALLOWED_PREFIXES = (
    'server/',
    'bridge/',
    'web/',
    'miniprogram/',
    'regression/',
)

ALLOWED_EXACT_FILES = frozenset({
    'README.md',
    'requirements.txt',
    'Dockerfile',
    'compose.yaml',
    'ops/dsh_adapter.py',
    'ops/antigravity_adapter.py',
    'ops/agy_cli_adapter.py',
    'ops/cloud_entry.py',
    'ops/cloud_cutover.py',
    'ops/cloud_update.py',
    'ops/cloud_state.py',
    'ops/harness_services.py',
    'ops/Dockerfile.harness',
    'ops/compose.harnesses.yaml',
    'ops/compose.harnesses.oauth.yaml',
})

FORBIDDEN_EXACT_FILES = frozenset({
    'ops/Caddyfile',
    'ops/compose.https.yaml',
    'ops/https_setup.py',
    'ops/feature_guard.py',
    'ops/feature_github.py',
    'ops/feature_diag.py',
    'ops/feature_runner.py',
    'ops/feature_setup.py',
    'ops/moa_runner.py',
    'ops/pa-feature-runner.service',
})

FORBIDDEN_PREFIXES = (
    '.github/',
    '.git/',
    '.venv/',
    '.dev/',
    '.runtime/',
    'regression/reports/',
)

FORBIDDEN_SUFFIXES = (
    '.token',
    '.key',
    '.pem',
    '.p12',
    '.sqlite3',
    '.db',
    '.env',
)

MAX_CHANGED_FILES = 60
MAX_FILE_BYTES = 512 * 1024
MAX_DIFF_BYTES = 450 * 1024

_SECRET_PATTERNS = (
    ('GitHub PAT', re.compile(r'\b(?:ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|gho_[A-Za-z0-9]{20,}|ghs_[A-Za-z0-9]{20,})\b')),
    ('OpenAI/DeepSeek/Anthropic Key', re.compile(r'\bsk-(?:proj-|ant-)?[A-Za-z0-9_-]{24,}\b')),
    ('Google API Key', re.compile(r'\bAIza[0-9A-Za-z_-]{30,}\b')),
    ('AWS Access Key', re.compile(r'\bAKIA[0-9A-Z]{16}\b')),
    ('Private Key Block', re.compile(r'-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----')),
    ('Hardcoded Bearer Token', re.compile(r'Bearer\s+[A-Za-z0-9._-]{32,}')),
)

_BENIGN_PLACEHOLDER_RE = re.compile(
    r'(?:fake|dummy|synthetic|example|placeholder|test[-_]?token|test[-_]?key|sample|xxxx|0000|aaaa)',
    re.IGNORECASE,
)

# Files that require backend/wechat container rollout via ops/cloud_update.py
APP_ROLLOUT_PREFIXES = ('server/', 'bridge/', 'web/')
APP_ROLLOUT_EXACT = frozenset({
    'Dockerfile', 'compose.yaml', 'requirements.txt', '.dockerignore',
    'ops/cloud_entry.py', 'ops/cloud_cutover.py', 'ops/cloud_update.py', 'ops/cloud_state.py',
    'ops/harness_services.py',
})

# Files mapped to specific harness Docker services on Tokyo Lightsail
HARNESS_REBUILD_MAP = {
    'ops/dsh_adapter.py': ('deepseekharness',),
    'ops/antigravity_adapter.py': ('antigravity',),
    'ops/agy_cli_adapter.py': ('antigravity',),
    'ops/agy_oauth_settings.json': ('antigravity',),
    'server/gemini_api_cli.py': ('gemini-proxy',),
    'server/gemini_proxy.py': ('gemini-proxy',),
    'server/gemini_protocol.py': ('gemini-proxy',),
    'server/deepseek_protocol.py': ('gemini-proxy',),
    'server/bedrock_protocol.py': ('gemini-proxy',),
    'server/moa_protocol.py': ('deepseekharness', 'antigravity', 'gemini-proxy', 'codex', 'cc'),
    'server/adapter_output.py': ('deepseekharness', 'antigravity', 'gemini-proxy'),
    'server/media_payload.py': ('deepseekharness', 'antigravity', 'gemini-proxy'),
    'server/harness_worker.py': ('deepseekharness', 'antigravity', 'gemini-proxy', 'codex', 'cc'),
    'server/telemetry.py': ('deepseekharness', 'antigravity', 'gemini-proxy', 'codex', 'cc'),
    'ops/Dockerfile.harness': ('deepseekharness', 'antigravity', 'gemini-proxy', 'codex', 'cc'),
}


class GuardViolation(ValueError):
    """Raised when generated changes violate path, size, symlink, or secret guardrails."""


def _normalize_relpath(raw):
    if not isinstance(raw, str) or not raw.strip():
        raise GuardViolation('检测到空文件路径')
    path = raw.strip().replace('\\', '/')
    if path.startswith('/') or path.startswith('./') or '//' in path:
        raise GuardViolation(f'路径格式非法：{path}')
    parts = path.split('/')
    if any(p in ('', '.', '..') for p in parts):
        raise GuardViolation(f'检测到越界路径：{path}')
    return path


def is_path_allowed(relpath):
    """Return (allowed: bool, reason: str) for a single repo-relative POSIX path."""
    path = _normalize_relpath(relpath)
    name = path.rsplit('/', 1)[-1]
    if path in FORBIDDEN_EXACT_FILES:
        return False, f'禁止自动修改受保护的安全/网关/运行器文件：{path}'
    if any(path.startswith(prefix) for prefix in FORBIDDEN_PREFIXES):
        return False, f'禁止自动修改受保护目录：{path}'
    if name == '.env' or name.startswith('.env.') or any(name.lower().endswith(sfx) for sfx in FORBIDDEN_SUFFIXES):
        return False, f'禁止提交凭据、数据库或环境文件：{path}'
    if path in ALLOWED_EXACT_FILES:
        return True, ''
    if any(path.startswith(prefix) for prefix in ALLOWED_PREFIXES):
        return True, ''
    return False, f'文件不在允许修改白名单内：{path}'


def validate_changed_paths(changed_files, *, worktree_root=None):
    """Validate every changed path against allowlist, denylist, symlink, count, and size caps."""
    if not changed_files:
        raise GuardViolation('本次迭代未产生任何代码改动')
    normalized = []
    seen = set()
    for raw in changed_files:
        rel = _normalize_relpath(raw)
        if rel in seen:
            continue
        seen.add(rel)
        ok, reason = is_path_allowed(rel)
        if not ok:
            raise GuardViolation(reason)
        normalized.append(rel)
    if len(normalized) > MAX_CHANGED_FILES:
        raise GuardViolation(f'单次迭代改动文件数过多（{len(normalized)} > {MAX_CHANGED_FILES}），已中止以防误改')
    if worktree_root is not None:
        root = Path(worktree_root).resolve()
        for rel in normalized:
            target = root / rel
            if target.is_symlink():
                raise GuardViolation(f'禁止创建或提交符号链接：{rel}')
            if target.exists():
                resolved = target.resolve()
                try:
                    resolved.relative_to(root)
                except ValueError:
                    raise GuardViolation(f'路径越出工作区：{rel}') from None
                if target.is_file() and target.stat().st_size > MAX_FILE_BYTES:
                    raise GuardViolation(f'文件体积超过 512 KiB 上限：{rel}')
    return sorted(normalized)


def scan_diff_for_secrets(diff_text):
    """Inspect unified git diff for size cap and accidentally leaked secrets in added lines."""
    if not isinstance(diff_text, str):
        raise GuardViolation('diff 内容无效')
    if len(diff_text.encode('utf-8', errors='replace')) > MAX_DIFF_BYTES:
        raise GuardViolation('单次迭代 diff 体积超过 450 KiB 上限，已中止以防误改')
    current_file = ''
    for line in diff_text.splitlines():
        if line.startswith('+++ b/'):
            current_file = line[6:].strip()
            continue
        if not line.startswith('+') or line.startswith('+++'):
            continue
        added = line[1:]
        for label, pat in _SECRET_PATTERNS:
            for match in pat.finditer(added):
                token_str = match.group(0)
                if _BENIGN_PLACEHOLDER_RE.search(added):
                    continue
                if current_file.startswith('regression/') and ('test_' in current_file) and len(set(token_str[-16:])) <= 4:
                    continue
                raise GuardViolation(f'改动中疑似包含敏感凭据（{label}，文件：{current_file or "未知"}），已拦截推送')


def classify_deploy_targets(changed_files):
    """Determine which AWS services must roll out for a validated set of changed paths."""
    needs_app = False
    harness_services = []
    miniprogram_changed = False
    for raw in changed_files:
        path = _normalize_relpath(raw)
        if path.startswith('miniprogram/'):
            miniprogram_changed = True
        if path in APP_ROLLOUT_EXACT or any(path.startswith(p) for p in APP_ROLLOUT_PREFIXES):
            needs_app = True
        for svc in HARNESS_REBUILD_MAP.get(path, ()):
            if svc not in harness_services:
                harness_services.append(svc)
    return {
        'needs_app_rollout': needs_app,
        'harness_services': harness_services,
        'miniprogram_changed': miniprogram_changed,
    }
