"""Hardcoded security guardrails, diff policy, secret scanner, and deploy classifier for /feature."""
from pathlib import Path
import re

ALLOWED_PREFIXES = (
    'server/',
    'bridge/',
    'connectors/',
    'web/',
    'tests/',
    'docs/',
)

ALLOWED_EXACT_FILES = frozenset({
    'README.md',
    'ops/agy_cli_adapter.py',
})

FORBIDDEN_EXACT_FILES = frozenset({
    '.dockerignore',
    'Dockerfile',
    'compose.yaml',
    'requirements.txt',
    'ops/cloud_entry.py',
    'ops/cloud_backup.py',
    'ops/Caddyfile',
    'ops/compose.https.yaml',
    'ops/https_setup.py',
    'ops/qr_render.py',
    'ops/billing_health.sh',
    'ops/tenants.py',
    'ops/feature_guard.py',
    'ops/feature_github.py',
    'ops/feature_diag.py',
    'ops/moa_runner.py',
    'ops/pa-tenant-provisioner.service',
    'ops/pa_diag_wrapper.py',
    'ops/runner_credentials.py',
    'server/net_security.py',
    'server/bounded_http.py',
    'server/managed_billing.py',
    'server/billing_gateway.py',
    'server/alipay_client.py',
    'server/payment_store.py',
    'server/pay_http.py',
    'server/tenant_boundary.py',
    'server/pdf_worker.py',
    'server/privacy_policy.py',
    'server/test_privacy_policy.py',
    'server/rsi_policy.py',
    'server/store_rsi.py',
    'server/rsi_engine.py',
    'server/rsi_commands.py',
    'tests/eval_proactive.py',
    'tests/test_proactive_eval.py',
    'tests/test_pa150_proactive_capability.py',
    'tests/test_pa151_rsi.py',
    'tests/test_pa151_rsi_security.py',
    'tests/test_security_and_backup.py',
    'tests/test_multi_tenant.py',
    'tests/test_qr_render.py',
    'tests/test_billing_gateway.py',
    'tests/test_billing_hardening.py',
    'tests/test_pay_portal_split.py',
    'tests/test_im_managed_billing.py',
    'tests/test_alipay_payment.py',
    'tests/test_wechat_bind_store.py',
    'tests/test_web_and_memory_hardening.py',
    'tests/test_memory_atomic_boundaries.py',
    'tests/test_owner_memory_boundaries.py',
    'tests/test_help_commands.py',
    'tests/test_help_http.py',
    'tests/test_help_envelopes.py',
})

FORBIDDEN_PREFIXES = (
    '.github/',
    '.git/',
    '.venv/',
    '.dev/',
    '.runtime/',
    'runtime/',
    'runtime-data/',
    'tests/proactive_eval/',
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

APP_ROLLOUT_PREFIXES = ('server/', 'bridge/', 'connectors/', 'web/')
APP_ROLLOUT_EXACT = frozenset({
    'Dockerfile', 'compose.yaml', 'requirements.txt', '.dockerignore',
    'ops/__init__.py', 'ops/cloud_entry.py', 'ops/cloud_backup.py', 'ops/moa_runner.py',
    'ops/https_setup.py', 'ops/tenants.py', 'ops/billing_health.sh',
    'ops/agy_cli_adapter.py', 'ops/runner_credentials.py', 'ops/feature_diag.py',
    'ops/feature_github.py', 'ops/feature_guard.py', 'ops/pa_diag_wrapper.py',
})

WORKER_IMAGES = ('deepseekharness', 'antigravity', 'grokbot', 'gemini-proxy', 'codex', 'cc')
HARNESS_REBUILD_MAP = {
    'ops/Dockerfile.harness': WORKER_IMAGES,
    'ops/dsh_adapter.py': ('deepseekharness',),
    'ops/antigravity_adapter.py': ('antigravity',),
    'ops/agy_cli_adapter.py': ('antigravity',),
    'ops/agy_oauth_settings.json': ('antigravity',),
    'ops/grokbot_adapter.py': ('grokbot',),
    'server/__init__.py': WORKER_IMAGES,
    'server/moa_protocol.py': WORKER_IMAGES,
    'server/sse.py': WORKER_IMAGES,
    'server/adapter_output.py': WORKER_IMAGES,
    'server/media_payload.py': WORKER_IMAGES,
    'server/harness_worker.py': WORKER_IMAGES,
    'server/grokbot_env.py': WORKER_IMAGES,
    'server/net_security.py': WORKER_IMAGES,
    'server/telemetry.py': WORKER_IMAGES,
    'server/gemini_api_cli.py': ('gemini-proxy',),
    'server/gemini_proxy.py': ('gemini-proxy',),
    'server/gemini_protocol.py': ('gemini-proxy',),
    'server/deepseek_protocol.py': ('gemini-proxy',),
    'server/bedrock_protocol.py': ('gemini-proxy',),
}


class GuardViolation(ValueError):
    """Raised when generated changes violate path, size, symlink, or secret guardrails."""


def _normalize_relpath(raw):
    if not isinstance(raw, str) or not raw.strip():
        raise GuardViolation('检测到空文件路径')
    if raw != raw.strip() or '\\' in raw or any(ord(ch) < 32 or ord(ch) == 127 for ch in raw):
        raise GuardViolation('Git 文件路径必须使用原始规范名称')
    path = raw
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
                if _BENIGN_PLACEHOLDER_RE.search(token_str):
                    continue
                if current_file.startswith('tests/') and ('test_' in current_file) and len(set(token_str[-16:])) <= 4:
                    continue
                raise GuardViolation(f'改动中疑似包含敏感凭据（{label}，文件：{current_file or "未知"}），已拦截推送')


ALLOWED_GIT_MODES = frozenset({'100644', '100755'})


def validate_tree_delta(old_entries, new_entries):
    """Validate raw git tree entries (path -> (mode, sha)) for renames, deletions, mode & type safety."""
    changed = []
    all_paths = sorted(set(old_entries) | set(new_entries))
    for path in all_paths:
        old_val = old_entries.get(path)
        new_val = new_entries.get(path)
        if old_val == new_val:
            continue
        if new_val is not None:
            mode = str(new_val[0])
            if mode not in ALLOWED_GIT_MODES:
                raise GuardViolation(f'检测到非法 Git 条目类型或权限模式（mode={mode}）：{path}')
        if old_val is not None:
            old_mode = str(old_val[0])
            if old_mode not in ALLOWED_GIT_MODES:
                raise GuardViolation(f'基线包含受限 Git 条目类型（mode={old_mode}）：{path}')
        changed.append(path)
    return validate_changed_paths(changed)


def classify_deploy_targets(changed_files):
    """Determine which services must roll out for a validated set of changed paths."""
    needs_app = False
    harness_services = []
    for raw in changed_files:
        path = _normalize_relpath(raw)
        if path in APP_ROLLOUT_EXACT or any(path.startswith(pfx) for pfx in APP_ROLLOUT_PREFIXES):
            needs_app = True
        for svc in HARNESS_REBUILD_MAP.get(path, ()):
            if svc not in harness_services:
                harness_services.append(svc)
    return {
        'needs_app': needs_app,
        'needs_app_rollout': needs_app,
        'harness_services': harness_services,
    }
