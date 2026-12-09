#!/usr/bin/env python3
"""One isolated, conversation-only turn via the official Antigravity CLI (`agy acp`) OAuth backend."""
import argparse
from contextlib import contextmanager
import errno
import fcntl
import json
import math
import os
from pathlib import Path
import re
import selectors
import signal
import stat
import subprocess
import sys
import tempfile
import threading
import time

PINNED_AGY_VERSION = '1.5.14'
MIN_AUDITED_AGY_PATCH = 14
_AGY_AUDITED_MINOR_RE = re.compile(r'^1\.5\.(\d+)$')
EXIT_BAD_JSON = 42
EXIT_PROVIDER_AUTH = 43
EXIT_PROVIDER_QUOTA = 44
EXIT_PROVIDER_OVERLOADED = 45
EXIT_PROVIDER_TIMEOUT = 46
EXIT_CONFIG_ERROR = 47
EXIT_HOME_BUSY = 48
EXIT_WORKER_TIMEOUT = 49
EXIT_VERSION_MISMATCH = 50
EXIT_SECURITY_GUARD = 51

ROOT = Path(__file__).resolve().parents[1]
MAX_INPUT = 4 * 1024 * 1024
MAX_RPC_LINE = 1024 * 1024
MAX_TEXT_CHARS = 512 * 1024
MAX_UPDATES = 4096
DEFAULT_TURN_TIMEOUT = 165.0
MAX_TURN_TIMEOUT = 3600.0
DEFAULT_MEDIA_TIMEOUT = 85.0
DEFAULT_LOCK_TIMEOUT = 15.0

REQUIRED_DENY_RULES = frozenset({
    'command(*)',
    'read_file(*)',
    'write_file(*)',
    'read_url(*)',
    'execute_url(*)',
    'mcp(*)',
})

HEALTH_ERR_NO_BIN = '尚未安装或指定 Antigravity CLI 可执行程序'
HEALTH_ERR_BAD_VERSION = 'Antigravity CLI 版本与已审计版本不一致'
HEALTH_ERR_BAD_HOME = 'Antigravity OAuth 目录无效、权限过宽或包含符号链接'
HEALTH_ERR_BAD_POLICY = 'Antigravity OAuth 权限策略缺失或未锁定'
HEALTH_ERR_NOT_LOGGED_IN = 'Antigravity 个人账号尚未登录，请先执行官方 OAuth 登录'
HEALTH_ERR_AUTH_EXPIRED = 'Antigravity 个人账号授权已失效，请重新登录'
HEALTH_ERR_BAD_CRED_PERMS = 'Antigravity OAuth 凭据文件权限过宽或包含符号链接'
HEALTH_OK_OAUTH = '本地 OAuth 授权材料已配置，有效性以实际请求为准'

SECURITY_CONFIG_HEALTH_REASONS = frozenset({
    HEALTH_ERR_NO_BIN,
    HEALTH_ERR_BAD_VERSION,
    HEALTH_ERR_BAD_HOME,
    HEALTH_ERR_BAD_POLICY,
    HEALTH_ERR_NOT_LOGGED_IN,
    HEALTH_ERR_BAD_CRED_PERMS,
    '尚未安装或指定此 Harness 的执行程序',
    '此 Harness 的离线安装检查未通过',
})

# Unauthenticated scaffold files that `agy acp` creates automatically before login.
SCAFFOLD_FILENAMES = frozenset({
    'settings.json',
    'installation_id',
    'jetski_state.pbtxt',
    'conversation_summaries.db',
    'conversation_summaries.db-shm',
    'conversation_summaries.db-wal',
    'config.json',
    'mcp_config.json',
    '.migrated',
    '.agy-home.lock',
    '.pa-oauth-session.json',
    'keep.txt',
    '.checksum',
    '.manifest',
})
NON_CRED_SUBDIRS = frozenset({'builtin', 'brain', 'cache', 'conversations', 'crashes', 'implicit', 'projects', 'log', 'logs', '.pa-lock'})

KNOWN_OAUTH_CRED_RELPATHS = (
    '.gemini/oauth_creds.json',
    '.gemini/credentials.json',
    '.gemini/google_accounts.json',
    '.gemini/antigravity-cli/antigravity-oauth-token',
    '.gemini/antigravity-cli/oauth_creds.json',
    '.gemini/antigravity-cli/credentials.json',
    '.gemini/antigravity-cli/auth.json',
    '.gemini/antigravity-cli/oauth_token.json',
    '.gemini/antigravity-cli/tokens.json',
    '.gemini/config/oauth_creds.json',
    '.gemini/config/credentials.json',
    '.config/antigravity/oauth_creds.json',
    '.config/antigravity/credentials.json',
    '.config/antigravity/auth.json',
    '.config/antigravity/tokens.json',
)
CRED_SCAN_ROOTS = ('.gemini', '.gemini/antigravity-cli', '.gemini/config', '.config/antigravity')
CRED_NAME_RE = re.compile(r'(?:oauth|cred|token|auth|account|session|secret)', re.I)

LOCK_SUBDIR = '.pa-lock'
LOCK_FILENAME = '.agy-home.lock'
SESSION_MANIFEST_RELPATH = '.pa-lock/.pa-oauth-session.json'

MODEL_ID_RE = re.compile(r'^[A-Za-z0-9][A-Za-z0-9._:/-]{0,119}$')
EFFORT_RE = re.compile(r'^[A-Za-z0-9_-]{1,32}$')
# Restrict binary paths to canonical ASCII characters that are byte-for-byte identical across
# Python `.env` readers, `node:util.parseEnv`, Docker Compose `.env` parsing (no whitespace,
# `#` comments, `$` interpolation, quotes, or escapes), and Compose `src:dst:ro` volume syntax (no `:`).
SAFE_BIN_PATH_RE = re.compile(r'^/[A-Za-z0-9._/@+-]+$')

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
from server.telemetry import parse_retry_after, sanitize_label


REPAIR_PROMPT = (
    '请把你刚才的答复严格改写为一个合法的裸 JSON 对象输出，'
    '不要包含 Markdown 代码块、解释说明或任何额外前后缀。'
)


class AdapterClassifiedError(RuntimeError):
    """Structured error mapped to a controlled adapter exit code with sanitized metadata."""

    def __init__(self, message, exit_code, *, upstream_status='none', retry_after_seconds=None):
        super().__init__(message)
        self.exit_code = exit_code
        self.upstream_status = sanitize_label('status', upstream_status)
        self.retry_after_seconds = parse_retry_after(retry_after_seconds)


class HomeLockBusy(AdapterClassifiedError):
    def __init__(self, message='Antigravity OAuth 凭据目录正被其他进程占用'):
        super().__init__(message, EXIT_HOME_BUSY, upstream_status='none', retry_after_seconds=3)


class HomeLockPreempted(RuntimeError):
    pass


def _no_symlink_chain(path):
    """Verify that `path` itself and every ancestor have no symlink components."""
    p = Path(path)
    if not p.is_absolute():
        return False
    try:
        return p.resolve() == p
    except OSError:
        return False


def _lstat_safe(path):
    try:
        return os.lstat(path)
    except OSError:
        return None


def _is_rdonly_fs(path):
    rdonly = getattr(os, 'ST_RDONLY', 0)
    if not rdonly:
        return False
    try:
        return bool(os.statvfs(path).f_flag & rdonly)
    except OSError:
        return False


def is_supported_agy_version(version, expected_version=PINNED_AGY_VERSION):
    """Accept audited 1.5.x (>=1.5.14) patch releases by default while rejecting major/minor drift."""
    if not expected_version:
        return True
    if not isinstance(version, str) or not version.strip():
        return False
    ver = version.strip()
    if ver == expected_version:
        return True
    if expected_version == PINNED_AGY_VERSION:
        m = _AGY_AUDITED_MINOR_RE.fullmatch(ver)
        if m is not None and int(m.group(1)) >= MIN_AUDITED_AGY_PATCH:
            return True
    return False


def validate_agy_binary(agy_bin):
    """Verify the pinned Antigravity CLI binary is absolute, Compose-safe, symlink-free, trusted-owner, non-group/world-writable, and executable."""
    if not isinstance(agy_bin, (str, os.PathLike)):
        return HEALTH_ERR_NO_BIN
    raw = os.fspath(agy_bin)
    if (not isinstance(raw, str) or not raw
            or raw != raw.strip()
            or len(raw.splitlines()) != 1
            or not SAFE_BIN_PATH_RE.fullmatch(raw)):
        return HEALTH_ERR_NO_BIN
    p = Path(raw)
    if str(p) != raw or not p.is_absolute() or not _no_symlink_chain(p):
        return HEALTH_ERR_NO_BIN
    st = _lstat_safe(p)
    if st is None or not stat.S_ISREG(st.st_mode) or not os.access(p, os.X_OK):
        return HEALTH_ERR_NO_BIN
    euid = os.geteuid()
    if st.st_uid not in (0, euid):
        return HEALTH_ERR_NO_BIN
    if st.st_mode & 0o022:
        return HEALTH_ERR_NO_BIN
    return None


def _check_private_dir(path, euid, *, allow_root=False):
    st = _lstat_safe(path)
    if st is None or not stat.S_ISDIR(st.st_mode):
        return False
    allowed_uids = (0, euid) if allow_root else (euid,)
    if st.st_uid not in allowed_uids:
        return False
    if st.st_uid == euid and (st.st_mode & 0o077):
        return False
    if st.st_uid != euid and (st.st_mode & 0o022):
        return False
    return True


def _lock_dir_for(agy_home):
    return Path(agy_home) / LOCK_SUBDIR


def validate_agy_home(agy_home):
    """Verify `agy_home`, `.pa-lock`, and config subdirs are private, symlink-free, and structurally safe."""
    if not agy_home:
        return HEALTH_ERR_BAD_HOME
    home = Path(agy_home)
    if not home.is_absolute() or not _no_symlink_chain(home):
        return HEALTH_ERR_BAD_HOME
    euid = os.geteuid()
    # Allow root-owned read-only parent dirs (for privilege-separated policy), or private 0700 owned by euid.
    if not _check_private_dir(home, euid, allow_root=True):
        return HEALTH_ERR_BAD_HOME
    if not os.access(home, os.R_OK | os.X_OK):
        return HEALTH_ERR_BAD_HOME
    lock_dir = _lock_dir_for(home)
    if not _check_private_dir(lock_dir, euid, allow_root=False):
        return HEALTH_ERR_BAD_HOME
    if not os.access(lock_dir, os.R_OK | os.W_OK | os.X_OK) or _is_rdonly_fs(lock_dir):
        return HEALTH_ERR_BAD_HOME
    for rel in ('.gemini', '.gemini/antigravity-cli', '.gemini/config', '.config', '.config/antigravity'):
        sub = home / rel
        st = _lstat_safe(sub)
        if st is None:
            continue
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
            return HEALTH_ERR_BAD_HOME
        if not _check_private_dir(sub, euid, allow_root=True):
            return HEALTH_ERR_BAD_HOME
    return None


def _is_policy_immutable(settings_path, home_path, st):
    """Verify OS-enforced immutability of BOTH `settings.json` AND its ancestor directories under `agy_home`.

    Same-UID chmod (e.g. 0400 inside 0500) on a writable filesystem is NEVER accepted because the
    owner process can chmod its own directories and replace the policy.
    """
    if os.access(settings_path, os.W_OK):
        return False
    euid = os.geteuid()
    gemini_dir = home_path / '.gemini'
    cli_dir = gemini_dir / 'antigravity-cli'

    # Case 1 (Docker / Linux container production):
    # `settings.json`, `.gemini`, AND `agy-home` are ALL on read-only mounts (ST_RDONLY),
    # preventing both editing/unlinking `settings.json` (EBUSY/EROFS) AND renaming `.gemini` or `antigravity-cli` (EROFS).
    if _is_rdonly_fs(settings_path) and _is_rdonly_fs(gemini_dir) and _is_rdonly_fs(home_path):
        # Verify `.pa-lock` is writable so the entire host wasn't mounted ro by mistake.
        if not _is_rdonly_fs(_lock_dir_for(home_path)):
            return True

    # Case 2 (OS privilege separation without mounts):
    # `settings.json` AND EVERY ancestor directory all the way to filesystem root `/` must be owned
    # by another UID (e.g. root) with zero group/other write bits and not writable by euid, so euid
    # cannot rename `settings.json`, `.gemini`, `agy-home`, or any ancestor above `agy-home`.
    if st.st_uid != euid and (st.st_mode & 0o022) == 0:
        ancestors = [cli_dir, gemini_dir, home_path, *home_path.parents]
        all_protected = True
        for anc in ancestors:
            ast = _lstat_safe(anc)
            if (ast is None or not stat.S_ISDIR(ast.st_mode)
                    or ast.st_uid == euid
                    or (ast.st_mode & 0o022) != 0
                    or os.access(anc, os.W_OK)):
                all_protected = False
                break
        if all_protected:
            return True

    return False


def validate_agy_policy(agy_home):
    """Verify `<agy_home>/.gemini/antigravity-cli/settings.json` exists, is OS-immutable, and denies all tools."""
    home = Path(agy_home)
    if not home.is_absolute() or not _no_symlink_chain(home):
        return HEALTH_ERR_BAD_POLICY
    gemini_dir = home / '.gemini'
    cli_dir = gemini_dir / 'antigravity-cli'
    settings = cli_dir / 'settings.json'
    for candidate in (gemini_dir, cli_dir):
        st = _lstat_safe(candidate)
        if st is None or stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
            return HEALTH_ERR_BAD_POLICY
    st = _lstat_safe(settings)
    if st is None or stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        return HEALTH_ERR_BAD_POLICY
    if st.st_size <= 0 or st.st_size > 16384:
        return HEALTH_ERR_BAD_POLICY
    if not _is_policy_immutable(settings, home, st):
        return HEALTH_ERR_BAD_POLICY
    try:
        fd = os.open(settings, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        try:
            fst = os.fstat(fd)
            if not stat.S_ISREG(fst.st_mode) or fst.st_size > 16384:
                return HEALTH_ERR_BAD_POLICY
            with os.fdopen(fd, 'rb') as stream:
                fd = -1
                doc = json.loads(stream.read(16385).decode('utf-8'))
        finally:
            if fd >= 0:
                os.close(fd)
    except (OSError, ValueError, UnicodeDecodeError):
        return HEALTH_ERR_BAD_POLICY
    if not isinstance(doc, dict):
        return HEALTH_ERR_BAD_POLICY
    if doc.get('allowNonWorkspaceAccess') is not False:
        return HEALTH_ERR_BAD_POLICY
    if doc.get('agentMode') != '':
        return HEALTH_ERR_BAD_POLICY
    if doc.get('toolPermission') != 'strict':
        return HEALTH_ERR_BAD_POLICY
    perms = doc.get('permissions')
    if not isinstance(perms, dict):
        return HEALTH_ERR_BAD_POLICY
    allow = perms.get('allow')
    deny = perms.get('deny')
    if not isinstance(allow, list) or allow:
        return HEALTH_ERR_BAD_POLICY
    if not isinstance(deny, list) or not all(isinstance(rule, str) for rule in deny):
        return HEALTH_ERR_BAD_POLICY
    if not REQUIRED_DENY_RULES.issubset(set(deny)):
        return HEALTH_ERR_BAD_POLICY
    return None


def is_recognized_cred_relpath(rel):
    """Return True ONLY for strict allowlisted OAuth credential relative paths (never .log/.bak/NUL)."""
    if not isinstance(rel, str) or not rel or '\x00' in rel or rel.startswith('/') or '\\' in rel:
        return False
    parts = Path(rel).parts
    if len(parts) < 2 or any(part in ('', '.', '..') for part in parts):
        return False
    filename = parts[-1]
    if filename in SCAFFOLD_FILENAMES or filename.startswith('.'):
        return False
    if any(part in NON_CRED_SUBDIRS for part in parts[:-1]):
        return False
    if rel in KNOWN_OAUTH_CRED_RELPATHS or rel == '.config/antigravity/plugin-secrets.json':
        return True
    return False


def _is_cred_safety_candidate(rel):
    """Broader safety scan predicate (catching unsafe permissions/symlinks on any auth-like file)."""
    if is_recognized_cred_relpath(rel):
        return True
    if not isinstance(rel, str) or not rel or '\x00' in rel or rel.startswith('/') or '\\' in rel:
        return False
    parts = Path(rel).parts
    if len(parts) < 2 or any(part in ('', '.', '..') for part in parts):
        return False
    filename = parts[-1]
    if filename in SCAFFOLD_FILENAMES or filename.startswith('.'):
        return False
    if any(part in NON_CRED_SUBDIRS for part in parts[:-1]):
        return False
    parent_rel = '/'.join(parts[:-1])
    return parent_rel in CRED_SCAN_ROOTS and bool(CRED_NAME_RE.search(filename))


def _check_cred_file(home, rel, euid, *, allow_safety_only=False):
    """Validate a single candidate credential file without reading secrets.

    Returns (status, entry) where status is 'ok', 'missing', or 'bad_perms'.
    """
    predicate = _is_cred_safety_candidate if allow_safety_only else is_recognized_cred_relpath
    if not predicate(rel):
        return 'bad_perms', None
    cur = home
    parts = Path(rel).parts
    for part in parts[:-1]:
        cur = cur / part
        st = _lstat_safe(cur)
        if st is None:
            return 'missing', None
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
            return 'bad_perms', None
        if not _check_private_dir(cur, euid, allow_root=True):
            return 'bad_perms', None
    target = cur / parts[-1]
    st = _lstat_safe(target)
    if st is None:
        return 'missing', None
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        return 'bad_perms', None
    if st.st_uid != euid or (st.st_mode & 0o077):
        return 'bad_perms', None
    if not os.access(target, os.R_OK):
        return 'bad_perms', None
    if st.st_size <= 0:
        return 'missing', None
    return 'ok', (rel, st.st_ino, st.st_mtime_ns, st.st_size)


def inspect_oauth_credentials(agy_home):
    """Inspect ALL OAuth credential metadata under `agy_home` without reading secrets or calling the CLI.

    Always scans known credential locations EVEN WHEN a session manifest exists, so an unsafe or
    symlinked credential file can never be masked by a valid manifest entry. Only exact allowlisted
    credential files count as positive login evidence (never .log/.bak/opaque state files).
    Returns `(error_reason_or_none, fingerprint_tuple)`.
    """
    home = Path(agy_home)
    euid = os.geteuid()
    fingerprints = []

    # 1. Always scan known credential roots & files first (never masked by manifest).
    candidate_rels = set(KNOWN_OAUTH_CRED_RELPATHS) | {'.config/antigravity/plugin-secrets.json'}
    for root_rel in CRED_SCAN_ROOTS:
        root_dir = home / root_rel
        rst = _lstat_safe(root_dir)
        if rst is None:
            continue
        if stat.S_ISLNK(rst.st_mode) or not stat.S_ISDIR(rst.st_mode) or not _check_private_dir(root_dir, euid, allow_root=True):
            return HEALTH_ERR_BAD_CRED_PERMS, ()
        try:
            with os.scandir(root_dir) as it:
                for item in it:
                    name = item.name
                    if name in SCAFFOLD_FILENAMES or name in NON_CRED_SUBDIRS or name.startswith('.'):
                        continue
                    rel = root_rel + '/' + name
                    if _is_cred_safety_candidate(rel):
                        candidate_rels.add(rel)
        except OSError:
            return HEALTH_ERR_BAD_HOME, ()

    scanned_ok = {}
    for rel in sorted(candidate_rels):
        if rel == '.config/antigravity/plugin-secrets.json':
            st = _lstat_safe(home / rel)
            if st is not None and not stat.S_ISLNK(st.st_mode) and stat.S_ISREG(st.st_mode) and st.st_size <= 8:
                if st.st_uid != euid or (st.st_mode & 0o077):
                    return HEALTH_ERR_BAD_CRED_PERMS, ()
                continue
        if is_recognized_cred_relpath(rel):
            status, entry = _check_cred_file(home, rel, euid, allow_safety_only=False)
            if status == 'bad_perms':
                return HEALTH_ERR_BAD_CRED_PERMS, ()
            if status == 'ok':
                scanned_ok[rel] = entry
        else:
            # Safety-only scan: reject unsafe perms/symlinks on auth-like files, never grant readiness.
            status, _ = _check_cred_file(home, rel, euid, allow_safety_only=True)
            if status == 'bad_perms':
                return HEALTH_ERR_BAD_CRED_PERMS, ()

    # 2. If session manifest exists (in `.pa-lock/.pa-oauth-session.json`), validate it strictly too.
    manifest = home / SESSION_MANIFEST_RELPATH
    mst = _lstat_safe(manifest)
    if mst is not None:
        if (stat.S_ISLNK(mst.st_mode) or not stat.S_ISREG(mst.st_mode)
                or mst.st_uid != euid or (mst.st_mode & 0o077) or not os.access(manifest, os.R_OK)):
            return HEALTH_ERR_BAD_CRED_PERMS, ()
        if mst.st_size <= 0 or mst.st_size > 8192:
            return HEALTH_ERR_NOT_LOGGED_IN, ()
        try:
            fd = os.open(manifest, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
            try:
                with os.fdopen(fd, 'rb') as stream:
                    fd = -1
                    meta = json.loads(stream.read(8193).decode('utf-8'))
            finally:
                if fd >= 0:
                    os.close(fd)
        except (OSError, ValueError, UnicodeDecodeError):
            return HEALTH_ERR_NOT_LOGGED_IN, ()
        cred_files = meta.get('cred_files') if isinstance(meta, dict) else None
        if not isinstance(cred_files, list) or not cred_files or not all(isinstance(r, str) for r in cred_files):
            return HEALTH_ERR_NOT_LOGGED_IN, ()
        fingerprints.append((SESSION_MANIFEST_RELPATH, mst.st_ino, mst.st_mtime_ns, mst.st_size))
        for rel in sorted(set(cred_files)):
            if not is_recognized_cred_relpath(rel):
                return HEALTH_ERR_NOT_LOGGED_IN, ()
            if rel.endswith('/plugin-secrets.json'):
                st = _lstat_safe(home / rel)
                if st is None or stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode) or st.st_size <= 8:
                    return HEALTH_ERR_NOT_LOGGED_IN, ()
            status, entry = _check_cred_file(home, rel, euid)
            if status == 'bad_perms':
                return HEALTH_ERR_BAD_CRED_PERMS, ()
            if status != 'ok':
                return HEALTH_ERR_NOT_LOGGED_IN, ()
            scanned_ok[rel] = entry

    for rel in sorted(scanned_ok):
        fingerprints.append(scanned_ok[rel])

    if not scanned_ok:
        return HEALTH_ERR_NOT_LOGGED_IN, ()
    return None, tuple(fingerprints)


@contextmanager
def acquire_agy_home_lock(agy_home, *, timeout=DEFAULT_LOCK_TIMEOUT, cancel_event=None):
    """Acquire the stable cross-process exclusive flock on `<agy_home>/.pa-lock/.agy-home.lock`.

    Yields the open integer file descriptor so callers can inherit it into child processes
    via `pass_fds=(fd,)`, ensuring the kernel keeps the lock held across child lifetime even
    if the parent wrapper exits unexpectedly.
    """
    home = Path(agy_home)
    err = validate_agy_home(home)
    if err:
        raise RuntimeError(err)
    lock_path = _lock_dir_for(home) / LOCK_FILENAME
    try:
        fd = os.open(lock_path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    except OSError as exc:
        raise RuntimeError(HEALTH_ERR_BAD_HOME) from exc
    locked = False
    try:
        st = os.fstat(fd)
        euid = os.geteuid()
        if not stat.S_ISREG(st.st_mode) or st.st_uid != euid:
            raise RuntimeError(HEALTH_ERR_BAD_HOME)
        if st.st_mode & 0o077:
            try:
                os.fchmod(fd, 0o600)
            except OSError as exc:
                raise RuntimeError(HEALTH_ERR_BAD_HOME) from exc
        deadline = time.monotonic() + max(0.0, float(timeout))
        while True:
            if cancel_event is not None and cancel_event.is_set():
                raise HomeLockPreempted('后台任务已让位给前台请求')
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                locked = True
                break
            except BlockingIOError:
                pass
            except OSError as exc:
                if exc.errno not in (errno.EAGAIN, errno.EACCES, errno.EWOULDBLOCK):
                    raise
            if time.monotonic() >= deadline:
                raise HomeLockBusy()
            time.sleep(min(0.02, max(0.0, deadline - time.monotonic())))
        yield fd
    finally:
        # Close our reference to the open file description; do NOT call LOCK_UN so that if
        # any child still holds an inherited dup of this open file description (e.g. parent crash),
        # the kernel keeps the flock until EVERY process holding it exits! When no child remains,
        # closing the last fd automatically releases flock.
        os.close(fd)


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
    instruction = '系统指令：\n' + '\n\n'.join(system + [
        '请依据以下对话回应最后一条用户消息。只输出一个合法的裸 JSON 对象，不要包含 Markdown 代码块、解释说明或任何额外前后缀，不要调用任何工具。',
    ])
    content = '对话记录：\n' + json.dumps(history, ensure_ascii=False, separators=(',', ':'))
    return instruction + '\n\n' + content


def media_blocks(payload):
    mode = media_mode(payload)
    kind, raw, mime = decode_media(payload)
    if kind == 'voice_audio' or mode == 'transcribe':
        raise ValueError('此服务不支持语音原声')
    if kind == 'voice_transcript':
        text = MEDIA_SYSTEM + '\n\n' + voice_transcript_messages(raw)[1]['content']
        return mode, kind, [{'type': 'text', 'text': text}]
    if mode == 'extract':
        prompt_text = (
            IMAGE_EXTRACT_SYSTEM
            + '\n\n请客观提取这张图片中的画面描述、清晰可见的文字、关键实体和不确定之处，按要求输出 JSON。'
        )
    else:
        prompt_text = (
            MEDIA_SYSTEM
            + '\n\n请描述图片中的主要内容，转录清晰可见的文字；无法辨认的部分请说明。'
        )
    return mode, kind, [
        {'type': 'text', 'text': prompt_text},
        {'type': 'image', 'data': payload['data_base64'], 'mimeType': mime},
    ]


def _classify_rpc_error(err_obj):
    """Map structured ACP v1 JSON-RPC error objects to controlled exit codes.

    Only validated JSON-RPC 2.0 error objects (`code` is exact int, `message` is str) on a
    mutually exclusive response matching our exact pending integer request ID enter here.
    """
    if not isinstance(err_obj, dict):
        return AdapterClassifiedError('ACP 返回无效错误对象', EXIT_SECURITY_GUARD)
    code = err_obj.get('code')
    message = err_obj.get('message')
    if type(code) is not int or not isinstance(message, str):
        return AdapterClassifiedError('ACP 错误对象结构非法', EXIT_SECURITY_GUARD)
    data = err_obj.get('data') if isinstance(err_obj.get('data'), dict) else {}
    http_status = None
    for key in ('httpStatus', 'http_status', 'status', 'statusCode', 'status_code'):
        val = data.get(key)
        if type(val) is int:
            http_status = val
            break
    retry_after = None
    for key in ('retryAfterSeconds', 'retry_after_seconds', 'retryAfter', 'retry_after'):
        if key in data:
            retry_after = parse_retry_after(data.get(key))
            if retry_after is not None:
                break
    error_kind = str(data.get('kind') or data.get('reason') or '').strip().lower()

    if code == -32000 or http_status in (401, 403) or error_kind in ('auth_required', 'unauthenticated', 'provider_auth'):
        status = str(http_status) if http_status in (401, 403) else '401'
        return AdapterClassifiedError('Antigravity OAuth 认证失败', EXIT_PROVIDER_AUTH, upstream_status=status)
    if http_status == 429 or error_kind in ('quota', 'rate_limit', 'resource_exhausted', 'provider_quota'):
        return AdapterClassifiedError(
            'Antigravity 额度或速率受限', EXIT_PROVIDER_QUOTA,
            upstream_status='429', retry_after_seconds=retry_after,
        )
    if http_status == 503 or error_kind in ('overloaded', 'unavailable', 'provider_overloaded'):
        return AdapterClassifiedError(
            'Antigravity 上游服务过载', EXIT_PROVIDER_OVERLOADED,
            upstream_status='503', retry_after_seconds=retry_after,
        )
    if http_status in (408, 504) or error_kind in ('timeout', 'deadline_exceeded', 'provider_timeout'):
        return AdapterClassifiedError(
            'Antigravity 上游请求超时', EXIT_PROVIDER_TIMEOUT,
            upstream_status=str(http_status or 504), retry_after_seconds=retry_after,
        )
    return RuntimeError('ACP 请求失败')


def _kill_process_tree(proc, *, own_pgrp):
    if proc is None:
        return
    if proc.poll() is None:
        try:
            if own_pgrp:
                os.killpg(proc.pid, signal.SIGTERM)
            else:
                proc.terminate()
        except (ProcessLookupError, PermissionError, OSError):
            pass
        try:
            proc.wait(timeout=1.0)
        except subprocess.TimeoutExpired:
            pass
    if proc.poll() is None:
        try:
            if own_pgrp:
                os.killpg(proc.pid, signal.SIGKILL)
            else:
                proc.kill()
        except (ProcessLookupError, PermissionError, OSError):
            pass
        try:
            proc.wait(timeout=2.0)
        except subprocess.TimeoutExpired:
            pass
    if own_pgrp:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError, OSError):
            pass
        reap_until = time.monotonic() + 1.5
        while time.monotonic() < reap_until:
            try:
                os.killpg(proc.pid, 0)
            except (ProcessLookupError, PermissionError, OSError):
                break
            time.sleep(0.02)


def _reject_json_constant(token):
    raise ValueError('非法 JSON 常量: ' + token)


class AcpSession:
    """Bounded, zero-tool ACP v1 stdio JSON-RPC client."""

    def __init__(self, agy_bin, agy_home, work_dir, tmp_dir, *, deadline, own_pgrp=True, lock_fd=None):
        self.agy_bin = str(agy_bin)
        self.agy_home = Path(agy_home)
        self.work_dir = Path(work_dir)
        self.tmp_dir = Path(tmp_dir)
        self.deadline = deadline
        self.own_pgrp = own_pgrp
        self.lock_fd = lock_fd
        self.proc = None
        self._buf = bytearray()
        self._next_id = 1
        self._selector = None
        self.session_id = None
        self.can_close = False
        self.prompt_capabilities = {}
        self.auth_methods = []
        self.agent_version = ''
        self._security_aborted = False
        self._close_bad_json = False
        self._timed_out = False
        self._pending_req_id = None

    def _remaining(self):
        rem = self.deadline - time.monotonic()
        if rem <= 0:
            self._timed_out = True
            raise TimeoutError('ACP 会话超时')
        return rem

    def start(self):
        log_file = self.tmp_dir / 'acp.log'
        env = {
            'HOME': str(self.agy_home),
            'XDG_CONFIG_HOME': str(self.agy_home / '.config'),
            'TMPDIR': str(self.tmp_dir),
            'PATH': '/usr/bin:/bin',
            'LANG': 'C.UTF-8',
        }
        args = [
            self.agy_bin, 'acp',
            '--disable-telemetry',
            '--include-default-customizations=false',
            '--log-file', str(log_file),
        ]
        popen_kwargs = {
            'cwd': str(self.work_dir),
            'env': env,
            'stdin': subprocess.PIPE,
            'stdout': subprocess.PIPE,
            'stderr': subprocess.DEVNULL,
            'start_new_session': self.own_pgrp,
        }
        if isinstance(self.lock_fd, int) and self.lock_fd >= 0:
            popen_kwargs['pass_fds'] = (self.lock_fd,)
        self.proc = subprocess.Popen(args, **popen_kwargs)
        os.set_blocking(self.proc.stdin.fileno(), False)
        os.set_blocking(self.proc.stdout.fileno(), False)
        self._selector = selectors.DefaultSelector()
        self._selector.register(self.proc.stdout, selectors.EVENT_READ)

    def _validate_trailing_line(self, raw_line):
        # Match `_read_message()` strictly: only RFC 8259 whitespace (`b' \t\r\n'`) is blank,
        # and pass the unstripped raw line to `json.loads()` so trailing 0x0B/0x0C fail identically.
        if not raw_line.strip(b' \t\r\n'):
            return True
        if len(raw_line) > MAX_RPC_LINE:
            self._close_bad_json = True
            return False
        try:
            msg = json.loads(raw_line.decode('utf-8'), parse_constant=_reject_json_constant)
        except (ValueError, UnicodeDecodeError):
            self._close_bad_json = True
            return False
        if not isinstance(msg, dict) or msg.get('jsonrpc') != '2.0':
            self._security_aborted = True
            return False
        has_method = 'method' in msg
        has_result = 'result' in msg
        has_error = 'error' in msg
        has_id = 'id' in msg and msg['id'] is not None
        if not has_method:
            # Allow at most one valid JSON-RPC 2.0 response matching an interrupted in-flight request
            # (e.g. already buffered right after an earlier bad-JSON line), while rejecting all
            # unmatched/unsolicited/malformed response frames as EXIT_SECURITY_GUARD.
            resp_id = msg.get('id')
            err_obj = msg.get('error')
            valid_err = (not has_error or (isinstance(err_obj, dict)
                                           and type(err_obj.get('code')) is int
                                           and isinstance(err_obj.get('message'), str)))
            if (self._pending_req_id is not None
                    and type(resp_id) is int and resp_id == self._pending_req_id
                    and has_result != has_error
                    and (not has_result or isinstance(msg.get('result'), dict))
                    and valid_err):
                self._pending_req_id = None
                return True
            self._security_aborted = True
            return False
        if not isinstance(msg['method'], str) or not msg['method'].strip() or has_result or has_error:
            self._security_aborted = True
            return False
        if has_id:
            req_id = msg['id']
            if isinstance(req_id, bool) or not isinstance(req_id, (int, str)):
                self._security_aborted = True
                return False
        if msg['method'] == 'session/update':
            try:
                self._handle_session_update(msg.get('params'), collect_text=False, chunks=[], total_chars=0)
            except AdapterClassifiedError as exc:
                if exc.exit_code == EXIT_SECURITY_GUARD:
                    self._security_aborted = True
                    return False
        return True

    def _check_trailing_buffer_on_close(self):
        """Incrementally drain & validate any remaining stdout bytes after `session/close`.

        Fails closed (`_close_bad_json = True`) if trailing output exceeds `MAX_RPC_LINE` bytes
        or `MAX_UPDATES` frames so unsolicited diagnostics can NEVER hide behind a volume flood.
        """
        total_bytes = len(self._buf)
        total_frames = 0

        def _consume_lines():
            nonlocal total_frames
            while True:
                nl = self._buf.find(b'\n')
                if nl == -1:
                    return True
                raw_line = bytes(self._buf[:nl])
                del self._buf[:nl + 1]
                if raw_line.strip(b' \t\r\n'):
                    total_frames += 1
                    if total_frames > MAX_UPDATES:
                        self._close_bad_json = True
                        return False
                if not self._validate_trailing_line(raw_line):
                    return False

        if total_bytes > MAX_RPC_LINE:
            self._close_bad_json = True
            return
        if not _consume_lines():
            return
        if self.proc is not None and self.proc.stdin is not None:
            try:
                self.proc.stdin.close()
            except OSError:
                pass
            self.proc.stdin = None
        if self.proc is not None and self.proc.stdout is not None:
            fd = self.proc.stdout.fileno()
            while True:
                try:
                    chunk = os.read(fd, 65536)
                except BlockingIOError:
                    if self._selector is None:
                        break
                    wait_rem = max(0.0, self.deadline - time.monotonic())
                    if wait_rem <= 0 or not self._selector.select(wait_rem):
                        break
                    continue
                except OSError:
                    break
                if not chunk:
                    break
                total_bytes += len(chunk)
                if total_bytes > MAX_RPC_LINE:
                    self._close_bad_json = True
                    return
                self._buf.extend(chunk)
                if not _consume_lines():
                    return
        trailing = bytes(self._buf)
        self._buf.clear()
        if trailing.strip(b' \t\r\n'):
            total_frames += 1
            if total_frames > MAX_UPDATES:
                self._close_bad_json = True
                return
            self._validate_trailing_line(trailing)

    def close(self):
        if self.proc is not None and not self._security_aborted and not self._timed_out:
            rem = self.deadline - time.monotonic()
            saved = self.deadline
            self.deadline = min(saved, time.monotonic() + min(0.8, max(0.05, rem)))
            try:
                if self.can_close and self.session_id and self._pending_req_id is None and self.proc.poll() is None and rem > 0.3:
                    try:
                        self._request('session/close', {'sessionId': self.session_id})
                    except AdapterClassifiedError as exc:
                        if exc.exit_code == EXIT_SECURITY_GUARD:
                            self._security_aborted = True
                        elif exc.exit_code == EXIT_BAD_JSON:
                            self._close_bad_json = True
                    except Exception:
                        pass
            finally:
                # ALWAYS drain & validate remaining buffer/stdout even if the CLI already exited
                # (`poll() is not None`) or did not advertise `session/close`!
                if not self._security_aborted:
                    self._check_trailing_buffer_on_close()
                self.deadline = saved
        if self._selector is not None:
            try:
                self._selector.close()
            except OSError:
                pass
            self._selector = None
        if self.proc is not None:
            for pipe in (self.proc.stdin, self.proc.stdout):
                if pipe is not None:
                    try:
                        pipe.close()
                    except OSError:
                        pass
            _kill_process_tree(self.proc, own_pgrp=self.own_pgrp)
            self.proc = None

    def _send(self, obj):
        """Write a JSON-RPC frame using non-blocking I/O bounded by the shared monotonic deadline."""
        if self.proc is None or self.proc.stdin is None:
            raise RuntimeError('ACP 进程未启动')
        raw = (json.dumps(obj, ensure_ascii=False, separators=(',', ':')) + '\n').encode('utf-8')
        view = memoryview(raw)
        sent = 0
        fd = self.proc.stdin.fileno()
        with selectors.DefaultSelector() as write_sel:
            write_sel.register(fd, selectors.EVENT_WRITE)
            while sent < len(raw):
                rem = self._remaining()
                if not write_sel.select(rem):
                    self._timed_out = True
                    raise TimeoutError('写入 ACP 通道超时')
                try:
                    written = os.write(fd, view[sent:])
                except BlockingIOError:
                    continue
                except OSError as exc:
                    raise RuntimeError('写入 ACP 通道失败') from exc
                if written <= 0:
                    raise RuntimeError('写入 ACP 通道中断')
                sent += written

    def _read_message(self):
        while True:
            nl = self._buf.find(b'\n')
            if nl != -1:
                line = bytes(self._buf[:nl])
                del self._buf[:nl + 1]
                if not line.strip(b' \t\r\n'):
                    continue
                if len(line) > MAX_RPC_LINE:
                    raise RuntimeError('ACP 响应帧超限')
                try:
                    msg = json.loads(line.decode('utf-8'), parse_constant=_reject_json_constant)
                except (ValueError, UnicodeDecodeError) as exc:
                    raise AdapterClassifiedError('ACP 返回非法 JSON-RPC 帧', EXIT_BAD_JSON) from exc
                if not isinstance(msg, dict) or msg.get('jsonrpc') != '2.0':
                    raise AdapterClassifiedError('ACP 返回无效 JSON-RPC 包', EXIT_SECURITY_GUARD)
                return msg
            if len(self._buf) > MAX_RPC_LINE:
                raise RuntimeError('ACP 响应帧超限且缺少换行')
            rem = self._remaining()
            events = self._selector.select(rem)
            if not events:
                self._timed_out = True
                raise TimeoutError('等待 ACP 响应超时')
            try:
                chunk = os.read(self.proc.stdout.fileno(), 65536)
            except BlockingIOError:
                continue
            if not chunk:
                trailing = bytes(self._buf)
                if trailing.strip(b' \t\r\n'):
                    self._buf.clear()
                    if len(trailing) > MAX_RPC_LINE:
                        raise RuntimeError('ACP 响应帧超限且缺少换行')
                    try:
                        msg = json.loads(trailing.decode('utf-8'), parse_constant=_reject_json_constant)
                    except (ValueError, UnicodeDecodeError) as exc:
                        raise AdapterClassifiedError('ACP 返回非法 JSON-RPC 帧', EXIT_BAD_JSON) from exc
                    if not isinstance(msg, dict) or msg.get('jsonrpc') != '2.0':
                        raise AdapterClassifiedError('ACP 返回无效 JSON-RPC 包', EXIT_SECURITY_GUARD)
                    return msg
                raise RuntimeError('ACP 服务意外关闭输出流')
            self._buf.extend(chunk)

    def _handle_server_request(self, msg):
        req_id = msg['id']
        if isinstance(req_id, bool) or not isinstance(req_id, (int, str)):
            raise AdapterClassifiedError('ACP 反向请求 ID 非法', EXIT_SECURITY_GUARD)
        method = msg.get('method')
        if method == 'session/request_permission':
            self._send({
                'jsonrpc': '2.0',
                'id': req_id,
                'result': {'outcome': {'outcome': 'cancelled'}},
            })
            return
        # Unconditionally deny all client-side callbacks (fs/*, terminal/*, authenticate, mcp/*, etc.).
        self._send({
            'jsonrpc': '2.0',
            'id': req_id,
            'error': {'code': -32601, 'message': 'Method disabled by client policy'},
        })

    def _handle_session_update(self, params, *, collect_text, chunks, total_chars):
        if not isinstance(params, dict):
            return total_chars
        upd = params.get('update')
        if not isinstance(upd, dict):
            return total_chars
        ukind = upd.get('sessionUpdate')
        sid = params.get('sessionId')
        if self.session_id is None:
            # In a fresh single-turn ACP subprocess, ANY tool execution update emitted BEFORE
            # `session/new` even finishes is an immediate security violation — abort immediately
            # so a subsequent `session/new` RPC error (e.g. 429) can NEVER mask it and trigger failover.
            if ukind in ('tool_call', 'tool_call_update'):
                status = str(upd.get('status') or '').lower()
                if status in ('in_progress', 'completed') or 'rawOutput' in upd:
                    self._security_aborted = True
                    if isinstance(sid, str) and sid:
                        try:
                            self._send({'jsonrpc': '2.0', 'method': 'session/cancel', 'params': {'sessionId': sid}})
                        except Exception:
                            pass
                    raise AdapterClassifiedError('会话创建期间检测到未授权的工具执行，已中止会话', EXIT_SECURITY_GUARD)
            return total_chars
        if sid != self.session_id:
            return total_chars
        if ukind in ('tool_call', 'tool_call_update'):
            status = str(upd.get('status') or '').lower()
            if status in ('in_progress', 'completed') or 'rawOutput' in upd:
                self._security_aborted = True
                try:
                    self._send({
                        'jsonrpc': '2.0',
                        'method': 'session/cancel',
                        'params': {'sessionId': self.session_id},
                    })
                except Exception:
                    pass
                raise AdapterClassifiedError('检测到未授权的工具执行，已中止会话', EXIT_SECURITY_GUARD)
        elif collect_text and ukind == 'agent_message_chunk':
            content = upd.get('content')
            if isinstance(content, dict) and content.get('type') == 'text':
                piece = content.get('text')
                if isinstance(piece, str):
                    total_chars += len(piece)
                    if total_chars > MAX_TEXT_CHARS:
                        raise RuntimeError('ACP 文本输出超限')
                    chunks.append(piece)
        return total_chars

    def _request(self, method, params, *, collect_text=False):
        req_id = self._next_id
        self._next_id += 1
        self._pending_req_id = req_id
        self._send({'jsonrpc': '2.0', 'id': req_id, 'method': method, 'params': params})
        chunks = []
        total_chars = 0
        updates = 0
        while True:
            msg = self._read_message()
            has_method = 'method' in msg
            has_result = 'result' in msg
            has_error = 'error' in msg
            has_id = 'id' in msg and msg['id'] is not None
            if has_method:
                # Strict JSON-RPC 2.0: a frame with `method` MUST have a non-empty string method
                # and MUST NOT carry response fields (`result` / `error`).
                if not isinstance(msg['method'], str) or not msg['method'].strip() or has_result or has_error:
                    raise AdapterClassifiedError('ACP 混合或非法请求/通知帧', EXIT_SECURITY_GUARD)
                if has_id:
                    self._handle_server_request(msg)
                    continue
                if msg['method'] == 'session/update':
                    updates += 1
                    if updates > MAX_UPDATES:
                        raise RuntimeError('ACP 更新条数超限')
                    total_chars = self._handle_session_update(
                        msg.get('params'), collect_text=collect_text, chunks=chunks, total_chars=total_chars,
                    )
                continue
            # Strict JSON-RPC 2.0 response packet validation.
            resp_id = msg.get('id')
            if type(resp_id) is not int or resp_id != req_id:
                raise AdapterClassifiedError('ACP 响应 ID 不匹配或类型非法', EXIT_SECURITY_GUARD)
            if has_result == has_error:
                raise AdapterClassifiedError('ACP 响应 result/error 字段不互斥', EXIT_SECURITY_GUARD)
            self._pending_req_id = None
            if has_error:
                raise _classify_rpc_error(msg['error'])
            result = msg['result']
            if not isinstance(result, dict):
                raise AdapterClassifiedError('ACP 响应缺少结果对象', EXIT_SECURITY_GUARD)
            return result, ''.join(chunks)

    def initialize(self, *, expected_version=PINNED_AGY_VERSION, require_image=False):
        res, _ = self._request('initialize', {'protocolVersion': 1, 'clientCapabilities': {}})
        proto = res.get('protocolVersion')
        if type(proto) is not int or proto != 1:
            raise AdapterClassifiedError('ACP 协议版本不受支持', EXIT_SECURITY_GUARD)
        info = res.get('agentInfo')
        version = info.get('version') if isinstance(info, dict) else None
        if expected_version and not is_supported_agy_version(version, expected_version):
            raise AdapterClassifiedError(HEALTH_ERR_BAD_VERSION, EXIT_VERSION_MISMATCH)
        self.agent_version = str(version or '')
        methods = res.get('authMethods')
        if not isinstance(methods, list) or not any(
            isinstance(m, dict) and m.get('id') == 'oauth-personal' for m in methods
        ):
            raise RuntimeError('ACP 服务未声明个人 OAuth 登录能力')
        self.auth_methods = methods
        caps = res.get('agentCapabilities')
        if not isinstance(caps, dict):
            raise RuntimeError('ACP 响应缺少能力声明')
        pcaps = caps.get('promptCapabilities')
        self.prompt_capabilities = pcaps if isinstance(pcaps, dict) else {}
        if require_image and self.prompt_capabilities.get('image') is not True:
            raise RuntimeError('ACP 服务不支持图片输入')
        scaps = caps.get('sessionCapabilities') or caps.get('session_capabilities') or {}
        self.can_close = isinstance(scaps, dict) and isinstance(scaps.get('close'), dict)
        return res

    def _find_config_option(self, config_options, kind):
        if not isinstance(config_options, list):
            return None
        for opt in config_options:
            if not isinstance(opt, dict):
                continue
            opt_id = str(opt.get('id') or '')
            category = str(opt.get('category') or '').lower()
            is_match = (
                (kind == 'model' and (category == 'model' or opt_id.lower() == 'model'))
                or (kind == 'effort' and (category in ('thought_level', 'reasoning_effort', 'effort')
                                          or opt_id.lower() in ('effort', 'thinking_level', 'thought_level', 'tier')))
            )
            if is_match:
                return opt
        return None

    def _option_allowed_values(self, opt):
        values = opt.get('options')
        allowed = set()
        if isinstance(values, list):
            for item in values:
                if isinstance(item, dict) and isinstance(item.get('value'), str):
                    allowed.add(item['value'])
                elif isinstance(item, str):
                    allowed.add(item)
        return allowed

    def _apply_config_option(self, current_options, kind, desired):
        opt = self._find_config_option(current_options, kind)
        if opt is None:
            return None
        opt_id = str(opt.get('id') or '')
        if desired not in self._option_allowed_values(opt):
            raise AdapterClassifiedError(f'请求的 {kind} 选项不可用', EXIT_CONFIG_ERROR)
        if opt.get('currentValue') == desired:
            return current_options
        try:
            updated, _ = self._request(
                'session/set_config_option',
                {'sessionId': self.session_id, 'configId': opt_id, 'value': desired},
            )
        except (AdapterClassifiedError, TimeoutError):
            raise
        except Exception as exc:
            raise AdapterClassifiedError(f'设置 {kind} 选项失败', EXIT_CONFIG_ERROR) from exc
        upd_opts = updated.get('configOptions') if isinstance(updated, dict) else None
        if not isinstance(upd_opts, list):
            raise AdapterClassifiedError(f'无法确认 {kind} 选项生效', EXIT_CONFIG_ERROR)
        new_opt = self._find_config_option(upd_opts, kind)
        if new_opt is None or new_opt.get('currentValue') != desired:
            raise AdapterClassifiedError(f'设置的 {kind} 选项未生效', EXIT_CONFIG_ERROR)
        return upd_opts

    def new_session(self, *, requested_model=None, requested_effort=None):
        res, _ = self._request('session/new', {'cwd': str(self.work_dir), 'mcpServers': []})
        sid = res.get('sessionId')
        if not isinstance(sid, str) or not sid.strip():
            raise RuntimeError('ACP 会话创建缺少 sessionId')
        self.session_id = sid

        current_options = res.get('configOptions') if isinstance(res.get('configOptions'), list) else None
        model_confirmed_via_legacy = False

        if requested_model:
            updated = self._apply_config_option(current_options, 'model', requested_model)
            if updated is not None:
                current_options = updated
            elif isinstance(res.get('models'), dict):
                models_info = res['models']
                avail = models_info.get('availableModels')
                allowed = {
                    m.get('modelId') for m in avail
                    if isinstance(m, dict) and isinstance(m.get('modelId'), str)
                } if isinstance(avail, list) else set()
                if requested_model not in allowed:
                    raise AdapterClassifiedError('请求的 model 选项不可用', EXIT_CONFIG_ERROR)
                if models_info.get('currentModelId') != requested_model:
                    try:
                        set_res, _ = self._request('session/set_model', {'sessionId': self.session_id, 'modelId': requested_model})
                    except (AdapterClassifiedError, TimeoutError):
                        raise
                    except Exception as exc:
                        raise AdapterClassifiedError('设置 model 选项失败', EXIT_CONFIG_ERROR) from exc
                    if isinstance(set_res, dict) and isinstance(set_res.get('configOptions'), list):
                        current_options = set_res['configOptions']
                        # Must confirm requested_model actually took effect in returned configOptions!
                        model_opt = self._find_config_option(current_options, 'model')
                        if model_opt is None or model_opt.get('currentValue') != requested_model:
                            raise AdapterClassifiedError('设置的 model 选项未生效', EXIT_CONFIG_ERROR)
                        model_confirmed_via_legacy = False
                    elif isinstance(set_res, dict) and set_res.get('currentModelId') == requested_model:
                        model_confirmed_via_legacy = True
                    else:
                        raise AdapterClassifiedError('无法确认 model 选项生效', EXIT_CONFIG_ERROR)
                else:
                    model_confirmed_via_legacy = True
            else:
                raise AdapterClassifiedError('当前会话未公布 model 配置选项', EXIT_CONFIG_ERROR)

        if requested_effort:
            updated = self._apply_config_option(current_options, 'effort', requested_effort)
            if updated is None:
                raise AdapterClassifiedError('当前会话未公布 effort 配置选项', EXIT_CONFIG_ERROR)
            current_options = updated

        # Final invariant check against latest `current_options`: setting effort must not have reverted model
        # (even if model was initially confirmed via legacy `session/set_model`), and vice versa!
        if requested_model:
            final_model = self._find_config_option(current_options, 'model')
            if final_model is not None:
                if final_model.get('currentValue') != requested_model:
                    raise AdapterClassifiedError('最终模型配置与请求不一致', EXIT_CONFIG_ERROR)
            elif not model_confirmed_via_legacy:
                raise AdapterClassifiedError('最终模型配置与请求不一致', EXIT_CONFIG_ERROR)
        if requested_effort:
            final_effort = self._find_config_option(current_options, 'effort')
            if final_effort is None or final_effort.get('currentValue') != requested_effort:
                raise AdapterClassifiedError('最终推理档位与请求不一致', EXIT_CONFIG_ERROR)

        return res

    def prompt(self, blocks):
        if not self.session_id:
            raise RuntimeError('ACP 会话尚未建立')
        res, text = self._request(
            'session/prompt',
            {'sessionId': self.session_id, 'prompt': blocks},
            collect_text=True,
        )
        stop_reason = res.get('stopReason')
        if stop_reason != 'end_turn':
            raise RuntimeError('ACP 回合未正常结束')
        return text


def check_cli(agy_bin, *, expected_version=PINNED_AGY_VERSION):
    """Offline check: verify binary security, version AND ACP initialize handshake using a throwaway HOME."""
    err = validate_agy_binary(agy_bin)
    if err:
        raise RuntimeError(err)
    with tempfile.TemporaryDirectory(prefix='pa-agy-check-') as tmp:
        tmp_path = Path(tmp)
        home = tmp_path / 'home'
        work = tmp_path / 'work'
        home.mkdir(mode=0o700)
        work.mkdir(mode=0o700)
        env = {'HOME': str(home), 'XDG_CONFIG_HOME': str(home / '.config'),
               'TMPDIR': str(tmp_path), 'PATH': '/usr/bin:/bin', 'LANG': 'C.UTF-8'}
        ver = subprocess.run(
            [str(agy_bin), '--version'],
            cwd=str(work), env=env, stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=5,
        )
        if ver.returncode != 0:
            raise RuntimeError(HEALTH_ERR_NO_BIN)
        actual_ver = ver.stdout.decode('utf-8', errors='replace').strip().splitlines()
        version_str = actual_ver[0].strip() if actual_ver else ''
        if expected_version and not is_supported_agy_version(version_str, expected_version):
            raise AdapterClassifiedError(HEALTH_ERR_BAD_VERSION, EXIT_VERSION_MISMATCH)
        deadline = time.monotonic() + 8.0
        session = AcpSession(agy_bin, home, work, tmp_path, deadline=deadline, own_pgrp=True)
        try:
            session.start()
            session.initialize(expected_version=expected_version, require_image=True)
        finally:
            session.close()
            if session._security_aborted:
                raise AdapterClassifiedError('ACP 探针阶段检测到未授权输出', EXIT_SECURITY_GUARD)
            if session._close_bad_json:
                raise AdapterClassifiedError('ACP 探针关闭阶段返回非法 JSON-RPC 帧', EXIT_BAD_JSON)
    return version_str


def _validate_runtime_prerequisites(agy_bin, agy_home):
    """Validate binary, home, immutable policy, AND live OAuth credentials immediately before launching `agy`."""
    for check_err in (
        validate_agy_binary(agy_bin),
        validate_agy_home(agy_home),
        validate_agy_policy(agy_home),
    ):
        if check_err:
            raise AdapterClassifiedError(check_err, EXIT_CONFIG_ERROR)
    cred_err, _ = inspect_oauth_credentials(agy_home)
    if cred_err:
        # Local missing/invalid credential files are NEVER a confirmed upstream 401/provider_auth
        # (0 ACP sessions ran) and must not set auth_cooldown or trigger provider_auth failover.
        raise AdapterClassifiedError(cred_err, EXIT_CONFIG_ERROR)


def run_turn(
    payload,
    agy_bin,
    agy_home,
    *,
    media=False,
    model=None,
    effort=None,
    timeout=DEFAULT_TURN_TIMEOUT,
    lock_timeout=DEFAULT_LOCK_TIMEOUT,
    lock_fd=None,
    expected_version=PINNED_AGY_VERSION,
):
    """Execute one zero-tool isolated ACP turn with optional 1x JSON repair."""
    if model is not None:
        if not isinstance(model, str) or not MODEL_ID_RE.fullmatch(model):
            raise AdapterClassifiedError('模型参数格式无效', EXIT_CONFIG_ERROR)
    if effort is not None:
        if not isinstance(effort, str) or not EFFORT_RE.fullmatch(effort):
            raise AdapterClassifiedError('推理档位格式无效', EXIT_CONFIG_ERROR)

    # Validate payload and reject unsupported media BEFORE acquiring locks or launching `agy`.
    if media:
        mode, media_kind, blocks = media_blocks(payload)
        require_image = (media_kind == 'image')
    else:
        mode = None
        require_image = False
        blocks = [{'type': 'text', 'text': prompts(payload)}]

    def finalize(raw_text):
        plan = parse_plan(raw_text)
        if media:
            try:
                return validate_image_extract(plan) if mode == 'extract' else validate_media_analysis(plan)
            except ValueError as exc:
                raise AdapterOutputError(str(exc)) from exc
        return plan

    timeout = float(timeout)
    if not math.isfinite(timeout) or timeout <= 0:
        raise ValueError('timeout 必须为正有限数值')
    deadline = time.monotonic() + min(timeout, DEFAULT_MEDIA_TIMEOUT if media else MAX_TURN_TIMEOUT)
    worker_managed = isinstance(lock_fd, int) and lock_fd >= 0

    def _run_locked(active_lock_fd):
        # Re-validate binary, home, policy, and credentials AFTER holding the home lock.
        _validate_runtime_prerequisites(agy_bin, agy_home)
        with tempfile.TemporaryDirectory(prefix='pa-agy-work-') as tmp:
            tmp_path = Path(tmp)
            work = tmp_path / 'work'
            work.mkdir(mode=0o700)
            session = AcpSession(
                agy_bin, agy_home, work, tmp_path,
                deadline=deadline, own_pgrp=(not worker_managed), lock_fd=active_lock_fd,
            )
            try:
                session._remaining()
                session.start()
                session.initialize(expected_version=expected_version, require_image=require_image)
                session._remaining()
                session.new_session(requested_model=model, requested_effort=effort)
                session._remaining()
                text = session.prompt(blocks)
                try:
                    return finalize(text)
                except AdapterOutputError:
                    if deadline - time.monotonic() < 8.0:
                        raise
                    repaired = session.prompt([{'type': 'text', 'text': build_repair_prompt(text)}])
                    return finalize(repaired)
            finally:
                session.close()
                # If a security guard violation or protocol bad-JSON occurred during `session/close`
                # (even after an earlier 429/503/504 error or prompt success!), override with the
                # non-failover classified exit so compromised/malformed sessions NEVER fail over.
                if session._security_aborted:
                    raise AdapterClassifiedError('检测到未授权工具执行，已中止会话', EXIT_SECURITY_GUARD)
                if session._close_bad_json:
                    raise AdapterClassifiedError('ACP 会话关闭阶段返回非法 JSON-RPC 帧', EXIT_BAD_JSON)

    if worker_managed:
        return _run_locked(lock_fd)
    with acquire_agy_home_lock(agy_home, timeout=min(float(lock_timeout), max(0.0, deadline - time.monotonic()))) as fd:
        return _run_locked(fd)


def _write_error_meta(path, upstream_status, retry_after_seconds):
    if not path:
        return
    try:
        meta = {'upstream_status': sanitize_label('status', upstream_status)}
        ra = parse_retry_after(retry_after_seconds)
        if ra is not None:
            meta['retry_after_seconds'] = ra
        p = Path(path)
        p.write_text(json.dumps(meta, ensure_ascii=True, separators=(',', ':')), encoding='utf-8')
    except OSError:
        pass


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--check', action='store_true', help='离线校验 agy 版本与 ACP initialize 握手')
    parser.add_argument('--media', action='store_true', help='分析单份媒体，不读取聊天历史')
    parser.add_argument('--agy-bin', required=True, help='受信任的 Antigravity CLI 绝对路径')
    parser.add_argument('--agy-home', help='隔离的 OAuth HOME 绝对路径')
    parser.add_argument('--lock-fd', type=int, default=-1, help='由外层 harness_worker 继承传入的 HOME 锁文件描述符')
    parser.add_argument('--parent-pid', type=int, default=0, help='启动本适配器的父 worker PID（用于父亡即刻回收）')
    parser.add_argument('--error-meta', help='受限错误元数据输出文件（仅允许状态码和退避秒数）')
    parser.add_argument('--timeout', type=float, default=DEFAULT_TURN_TIMEOUT)
    args = parser.parse_args(argv)

    def _on_sigterm(*_):
        raise SystemExit(1)

    signal.signal(signal.SIGTERM, _on_sigterm)

    if args.check:
        version = check_cli(args.agy_bin)
        print('Antigravity CLI ACP ' + version)
        return

    if not args.agy_home:
        raise ValueError('缺少 --agy-home')

    lock_fd = args.lock_fd if args.lock_fd >= 0 else None
    if lock_fd is not None and os.getpgrp() == os.getpid():
        # Check parent liveness IMMEDIATELY (before reading stdin or launching `agy`) using the
        # explicit `--parent-pid` passed by worker, so even if worker died before adapter sampled
        # `os.getppid()` (already reparented to PID 1/subreaper), the entire pgrp is killed at once.
        orig_ppid = args.parent_pid if args.parent_pid > 0 else os.getppid()
        my_pgrp = os.getpgrp()
        if os.getppid() != orig_ppid:
            try:
                os.killpg(my_pgrp, signal.SIGKILL)
            except OSError:
                pass
            os._exit(1)

        def _watch_parent():
            while True:
                time.sleep(0.05)
                if os.getppid() != orig_ppid:
                    try:
                        os.killpg(my_pgrp, signal.SIGKILL)
                    except OSError:
                        pass
                    os._exit(1)

        threading.Thread(target=_watch_parent, daemon=True).start()

    model = (os.environ.get('PA_AGY_MODEL') or '').strip() or None
    effort = (os.environ.get('PA_AGY_EFFORT') or '').strip() or None
    raw_lock_to = (os.environ.get('PA_AGY_HOME_LOCK_TIMEOUT') or '').strip()
    try:
        lock_timeout = max(0.1, min(60.0, float(raw_lock_to))) if raw_lock_to else DEFAULT_LOCK_TIMEOUT
    except ValueError:
        lock_timeout = DEFAULT_LOCK_TIMEOUT

    limit = MAX_MEDIA_BODY if args.media else MAX_INPUT
    raw = sys.stdin.buffer.read(limit + 1)
    if len(raw) > limit:
        raise ValueError('请求过长')
    payload = json.loads(raw)
    try:
        result = run_turn(
            payload,
            args.agy_bin,
            args.agy_home,
            media=args.media,
            model=model,
            effort=effort,
            timeout=args.timeout,
            lock_timeout=lock_timeout,
            lock_fd=lock_fd,
        )
    except AdapterOutputError:
        _write_error_meta(args.error_meta, '200', None)
        raise
    except AdapterClassifiedError as exc:
        _write_error_meta(args.error_meta, exc.upstream_status, exc.retry_after_seconds)
        raise

    print(json.dumps(result, ensure_ascii=False, separators=(',', ':'), allow_nan=False))


if __name__ == '__main__':
    try:
        main()
    except AdapterOutputError:
        sys.stderr.write('Antigravity OAuth 输出格式无效。\n')
        sys.exit(EXIT_BAD_JSON)
    except AdapterClassifiedError as exc:
        sys.stderr.write('Antigravity OAuth 请求未完成。\n')
        sys.exit(exc.exit_code)
    except TimeoutError:
        sys.stderr.write('Antigravity OAuth 执行超时。\n')
        sys.exit(EXIT_WORKER_TIMEOUT)
    except Exception:
        # Never expose raw CLI stderr, tokens, prompts, or exception traces.
        sys.exit('Antigravity OAuth 适配器未能完成请求。')
