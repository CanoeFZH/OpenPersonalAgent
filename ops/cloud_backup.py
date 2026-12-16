#!/usr/bin/env python3
"""Automated encrypted off-site backup, offline restore drill, S3 SigV4 transport, and SSH pull.

Self-contained security boundary: imports ONLY Python standard library + cryptography.
Never imports feature-editable repository modules and never mutates live application state.
"""
from __future__ import annotations

import argparse
import base64
from contextlib import ExitStack, closing, contextmanager
import ctypes
from dataclasses import dataclass
from datetime import date, datetime, timedelta, timezone
import errno
import fcntl
import hashlib
import hmac
import http.client
import io
import ipaddress
import json
import os
from pathlib import Path
import plistlib
import pwd
import re
import secrets
import selectors
import shlex
import shutil
import sqlite3
import ssl
import stat
import struct
import subprocess
import sys
import tempfile
import time
from urllib.parse import quote, urlsplit
import xml.etree.ElementTree as ET
import zlib

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

# ---------------------------------------------------------------------------
# Format & policy constants (v1 frozen)
# ---------------------------------------------------------------------------
MAGIC = b'PABAK01\n'
FORMAT_VERSION = 1
AEAD_ALG = 'AES-256-GCM'
KDF_ALG = 'HKDF-SHA256'
KDF_INFO = b'personal-agent-backup-v1-aead-key'
COMPRESSION_ALG = 'gzip'

FLAG_INTERMEDIATE = 0x00
FLAG_FINAL = 0x01
VALID_FLAGS = frozenset({FLAG_INTERMEDIATE, FLAG_FINAL})

MIN_CHUNK_SIZE = 4 * 1024
DEFAULT_CHUNK_SIZE = 1024 * 1024
MAX_CHUNK_SIZE = 4 * 1024 * 1024
MAX_CHUNKS = (1 << 32)

MAX_HEADER_BYTES = 16 * 1024
DEFAULT_MAX_MANIFEST_BYTES = 2 * 1024 * 1024
DEFAULT_MAX_MEMBERS = 4096
DEFAULT_MAX_SINGLE_FILE_BYTES = 256 * 1024 * 1024
DEFAULT_MAX_TOTAL_EXPANDED_BYTES = 512 * 1024 * 1024
DEFAULT_MAX_ARCHIVE_BYTES = 512 * 1024 * 1024
MAX_WECHAT_STATE_BYTES = 32 * 1024 * 1024
MAX_TAR_ZERO_BLOCKS = 32

ARCHIVE_NAME_RE = re.compile(r'^pa-backup-(\d{8}T\d{6}Z)-([0-9a-f]{16})\.pabak$')
HOST_RE = re.compile(r'^[a-zA-Z0-9][a-zA-Z0-9@._-]*$')
BUCKET_RE = re.compile(r'^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$')
REGION_RE = re.compile(r'^[a-z0-9][a-z0-9-]{0,62}$')
HEX64_RE = re.compile(r'^[0-9a-f]{64}$')
HEX16_RE = re.compile(r'^[0-9a-f]{16}$')

MANIFEST_NAME = 'backup-manifest.json'
DB_RELPATH = 'runtime/state.sqlite3'
WECHAT_STATE_RELPATH = 'wechat/state.json'
EXPECTED_APP = 'open-personal-agent'
EXPECTED_OWNER = 'single-local-owner'
EXPECTED_SCHEMA_VERSION = 4
REQUIRED_FILES = frozenset({
    DB_RELPATH,
    'runtime/admin.token',
})
PROHIBITED_SERVICE_TOKEN_NAMES = frozenset({
    'admin.token',
    'metrics.token',
    'runner.token',
    'mcp.token',
    'bridge.token',
    'wechat_bind.token',
    'billing.key',
    'backup.key',
    'claim_seal.key',
    'mcp_policy.json',
    'model.json',
    'harnesses.json',
    'gemini_api.json',
    'search_provider.json',
    'upstream.json',
    'alipay.json',
    'plans.json',
    'capacity.json',
    'registry.json',
    'applied.json',
    'state.sqlite3',
    'state.sqlite3-wal',
    'state.sqlite3-shm',
    'billing.sqlite3',
    'billing.sqlite3-wal',
    'billing.sqlite3-shm',
})
BILLING_PAYMENT_SENTINEL_FILES = frozenset({
    'billing.sqlite3',
    'billing.sqlite3-wal',
    'billing.sqlite3-shm',
    'upstream.json',
    'alipay.json',
    'plans.json',
    'capacity.json',
    'claim_seal.key',
})
RUNTIME_OPTIONAL_FILES = frozenset({
    'runtime/model.json',
    'runtime/harnesses.json',
    'runtime/metrics.token',
    'runtime/runner.token',
    'runtime/mcp.token',
    'runtime/mcp_policy.json',
    'runtime/gemini_api.json',
    'runtime/search_provider.json',
})
SEARCH_PROVIDERS = frozenset({'tavily', 'brave', 'serper', 'bocha', 'exa'})
CUSTOM_SERVICE_TOKEN_NAME_RE = re.compile(r'^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$')
INBOX_BLOB_RE = re.compile(r'^runtime/inbox-files/[0-9a-f]{32}\.bin$')
INBOX_BASENAME_RE = re.compile(r'^[0-9a-f]{32}\.bin$')
WECHAT_CACHE_RE = re.compile(r'^wechat/attachments/[0-9a-f]{64}\.bin$')

# The protected standalone verifier pins the v4 Store and Application schema.
# Like Application startup, it accepts extra columns and preserves extension tables.
REQUIRED_SCHEMA_COLUMNS = {
    'meta': 'key value',
    'messages': 'id channel external_id text created_at result',
    'items': (
        'id type title status facts suggestions next_action due_at next_followup source_message_id '
        'created_at updated_at'
    ),
    'events': 'id item_id source_message_id text snapshot created_at',
    'memories': (
        'id text source_message_id created_at kind topic slot updated_at superseded importance tags '
        'access_count last_accessed_at'
    ),
    'outbox': 'id item_id scheduled_for text status error created_at updated_at',
    'delivery_events': 'id outbox_id status error created_at',
    'routines': (
        'id kind title schedule weekday day_of_month time_hm enabled next_run_at last_run_at '
        'source_message_id created_at updated_at'
    ),
    'routine_deliveries': 'id routine_id scheduled_for text status error created_at updated_at',
    'feedback': 'id note harness status source_message_id created_at context_turn_count',
    'feedback_snapshots': 'feedback_id version channel turns truncated redacted created_at',
    'channel_objects': (
        'id channel parent_message_id seq kind object_ref message_id filename parse_status '
        'extracted_chars preview summary_json created_at'
    ),
    'multimodal_dispatches': 'scope dispatch_key fingerprint status result_json error updated_at',
    'feature_jobs': (
        'id seq message_id channel request_text status stage branch_name base_sha head_sha pr_number '
        'pr_url summary changed_files_json diff_stat regression_summary deploy_result error '
        'diagnostic_log cancel_requested created_at updated_at started_at finished_at deployed_at '
        'claim_token proposal_frozen_at deploy_grant_id approved_head_sha approved_pr_number '
        'approved_at grant_consumed_at merge_sha'
    ),
    'diag_requests': 'id job_id status result_text created_at updated_at claim_token',
    'moa_jobs': (
        'id seq message_id channel request_text trigger_source mode engine claim_token status stage '
        'fast_reply delegated_agents_json final_reply duration_seconds error cancel_requested '
        'created_at updated_at started_at finished_at'
    ),
    'system_notifications': (
        'id source_type source_id dedupe_key scheduled_for text status error created_at updated_at'
    ),
    'message_provenance': (
        'message_id channel verified_owner modality is_standalone is_synthetic memory_eligible '
        'created_at'
    ),
    'proactive_threads': (
        'topic_key topic summary evidence_json heat_score last_seen_at last_surfaced_at muted_until '
        'ignored_streak updated_at'
    ),
    'proactive_actions': (
        'id seq topic_key kind tier status title result_text dedupe_key evidence_json source_channel '
        'source_item_id payload_json memory_context_version expires_at created_at updated_at '
        'surfaced_at engaged_at'
    ),
    'proactive_memory_effects': (
        'action_id memory_id memory_text memory_updated_at undone undone_at idempotency_key created_at'
    ),
    'proactive_deliveries': (
        'id action_id topic_key text status error reserved_at authorized_at sent_at engaged_at '
        'dispatch_connector_id dispatch_recipient_id dispatch_attempt_id created_at updated_at'
    ),
    'proactive_runs': 'id trigger status reason started_at expires_at completed_at',
    'proactive_action_members': 'action_id topic_key event_id',
    'watch_topics': (
        'topic_key display_name kind auth_origin aliases_json status revision muted_until '
        'last_engaged_at created_at updated_at'
    ),
    'watch_sources': (
        'id topic_key adapter url query tier expected_owner etag last_modified baselined_at '
        'last_attempt_at last_success_at last_status last_error last_item_count consecutive_failures '
        'next_due_at revision created_at updated_at'
    ),
    'watch_source_items': (
        'id source_id external_id canonical_url event_key title summary published_at publisher '
        'first_seen_at'
    ),
    'watch_events': (
        'id event_key primary_topic_key entity_name event_kind version_key title summary evidence_json '
        'tier materiality_score publishers_json status editorial_decision action_id published_at '
        'first_seen_at updated_at'
    ),
    'memory_turns': 'message_id conversational',
    'memory_exclusions': 'slot through_rowid',
    'memory_versions': 'id memory_id slot topic text source_message_id valid_from valid_until reason',
    'memory_forgotten_terms': 'id slot term source_message_id through_rowid created_at',
    'im_connectors': (
        'connector_id platform display_name capabilities_json bound_sender_id '
        'webhook_url webhook_secret metadata_json created_at updated_at last_seen_at last_message_at'
    ),
    'devices': 'token_hash created_at',
    'inbox_entries': (
        'id request_id fingerprint title source filename content_type size created_at parse_status '
        'parse_message extracted_text summary suggested_tasks private_file'
    ),
    'inbox_conversions': 'id entry_id operation_key kind task_index item_id title',
    'inbox_bridge_links': (
        'entry_id channel parent_message_id seq bound_eligible has_caption quick_summary '
        'quick_summary_status quick_next_step frozen_reply created_at'
    ),
    'wechat_media_objects': 'request_id fingerprint mode kind object_json route_target created_at updated_at',
    'wechat_media_receipts': 'request_id fingerprint analysis',
}

EMPTY_SHA256 = 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855'
DEFAULT_KEEP_DAILY = 14
DEFAULT_KEEP_WEEKLY = 8
DEFAULT_CAPTURE_TIMEOUT_S = 180.0
DEFAULT_CONSISTENCY_RETRIES = 5
FUTURE_DRIFT_TOLERANCE = timedelta(minutes=5)

DEFAULT_STATE_DIR = Path.home() / '.open-personal-agent/state'
DEFAULT_BACKUP_DIR = Path.home() / '.open-personal-agent/backups-encrypted'
DEFAULT_META_DIR = Path.home() / '.open-personal-agent/backup-meta'
DEFAULT_MAC_SUPPORT_DIR = Path.home() / 'Library/Application Support/OpenPersonalAgent'
DEFAULT_MAC_BACKUP_DIR = DEFAULT_MAC_SUPPORT_DIR / 'backups'
DEFAULT_MAC_META_DIR = DEFAULT_MAC_SUPPORT_DIR / 'backup-meta'
DEFAULT_UPDATE_LOCK = Path.home() / '.open-personal-agent-update.lock'
REPO_ROOT = Path(__file__).resolve().parents[1]


class BackupError(ValueError):
    """Domain failure during backup, verification, transport, or retention."""


class ConsistencyError(BackupError):
    """Capture could not observe a consistent SQLite + WeChat receipt point."""


class ArchiveFormatError(BackupError):
    """Encrypted archive envelope, gzip stream, or USTAR framing failed validation."""


class S3Error(BackupError):
    """S3-compatible object storage operation failed."""

    def __init__(self, code, message, *, retryable=False, status=None):
        super().__init__(message)
        self.code = code
        self.retryable = retryable
        self.status = status


class S3ConflictError(S3Error):
    """Remote object already exists with conflicting bytes."""


class S3ListingIncompleteError(S3Error):
    """ListObjectsV2 pagination or XML validation did not complete cleanly."""


@dataclass(frozen=True)
class ArchiveLimits:
    max_header_bytes: int = MAX_HEADER_BYTES
    max_manifest_bytes: int = DEFAULT_MAX_MANIFEST_BYTES
    max_members: int = DEFAULT_MAX_MEMBERS
    max_single_file_bytes: int = DEFAULT_MAX_SINGLE_FILE_BYTES
    max_total_expanded_bytes: int = DEFAULT_MAX_TOTAL_EXPANDED_BYTES
    max_archive_bytes: int = DEFAULT_MAX_ARCHIVE_BYTES


# ---------------------------------------------------------------------------
# Time & formatting helpers
# ---------------------------------------------------------------------------
def utc_now():
    return datetime.now(timezone.utc)


def format_utc(dt):
    return dt.astimezone(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')


def parse_utc(value):
    if not isinstance(value, str) or not re.fullmatch(r'\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z', value):
        raise BackupError(f'无效的 UTC 时间戳：{value!r}')
    try:
        return datetime.strptime(value, '%Y-%m-%dT%H:%M:%SZ').replace(tzinfo=timezone.utc)
    except ValueError as exc:
        raise BackupError(f'无效的 UTC 时间戳：{value!r}') from exc


def archive_basename(created_at_dt, digest_hex):
    if not HEX64_RE.fullmatch(digest_hex):
        raise BackupError('无效的归档摘要')
    stamp = created_at_dt.astimezone(timezone.utc).strftime('%Y%m%dT%H%M%SZ')
    return f'pa-backup-{stamp}-{digest_hex[:16]}.pabak'


def _is_candidate_custom_service_token_member(name):
    if not isinstance(name, str) or not name.startswith('runtime/'):
        return False
    leaf = name[len('runtime/'):]
    if '/' in leaf or not CUSTOM_SERVICE_TOKEN_NAME_RE.fullmatch(leaf):
        return False
    if leaf.casefold() in PROHIBITED_SERVICE_TOKEN_NAMES:
        return False
    if leaf.lower().endswith(('.sqlite3', '.db', '.key', '.pem', '.p12', '.pabak', '.tmp')):
        return False
    return True


TENANT_REQUIRED_FILES = frozenset({
    'runtime/state.sqlite3', 'runtime/admin.token', 'runtime/mcp.token', 'runtime/mcp_policy.json',
})


def is_allowed_archive_member(name, *, tenant=False):
    if not isinstance(name, str) or not name or '\x00' in name:
        return False
    if name.startswith('/') or name.startswith('./') or '\\' in name or '//' in name:
        return False
    parts = name.split('/')
    if any(p in ('', '.', '..') for p in parts):
        return False
    if tenant:
        return (
            name in TENANT_REQUIRED_FILES
            or name in ('runtime/model.json', MANIFEST_NAME)
            or INBOX_BLOB_RE.fullmatch(name) is not None
        )
    return (
        name in REQUIRED_FILES
        or name == WECHAT_STATE_RELPATH
        or name in RUNTIME_OPTIONAL_FILES
        or name == 'runtime/search.key'
        or name == MANIFEST_NAME
        or INBOX_BLOB_RE.fullmatch(name) is not None
        or WECHAT_CACHE_RE.fullmatch(name) is not None
        or _is_candidate_custom_service_token_member(name)
    )


# ---------------------------------------------------------------------------
# Strict file/directory & secret boundary helpers
# ---------------------------------------------------------------------------
def _fsync_dir(directory):
    if os.name == 'nt':
        return
    flags = os.O_RDONLY
    if hasattr(os, 'O_DIRECTORY'):
        flags |= os.O_DIRECTORY
    fd = os.open(str(directory), flags)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _check_not_inside(path, forbidden_roots, label):
    resolved = Path(path).expanduser().resolve()
    for root in forbidden_roots:
        if root is None:
            continue
        root_res = Path(root).expanduser().resolve()
        if resolved == root_res or root_res in resolved.parents:
            raise BackupError(f'{label}不能位于受禁目录内：{root_res}')


def _check_not_overlapping(path, forbidden_roots, label):
    resolved = Path(path).expanduser().resolve()
    for root in forbidden_roots:
        if root is None:
            continue
        root_res = Path(root).expanduser().resolve()
        if resolved == root_res or root_res in resolved.parents or resolved in root_res.parents:
            raise BackupError(f'{label}与受保护目录重叠：{root_res}')


def ensure_private_dir(path, *, mode=0o700):
    p = Path(path).expanduser()
    p.mkdir(mode=mode, parents=True, exist_ok=True)
    try:
        fd = os.open(p, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    except OSError as exc:
        if exc.errno in (errno.ELOOP, errno.ENOTDIR):
            raise BackupError(f'路径不是普通目录或为符号链接：{p}') from exc
        raise
    try:
        st = os.fstat(fd)
        if st.st_uid != os.getuid():
            raise BackupError(f'私有目录属主不匹配：{p}')
        if stat.S_IMODE(st.st_mode) != mode:
            os.fchmod(fd, mode)
    finally:
        os.close(fd)
    return p.resolve()


def real_dir(path, label='目录'):
    p = Path(path).expanduser()
    if p.is_symlink() or not p.is_dir():
        raise BackupError(f'{label}不存在或不是普通目录：{p}')
    return p.resolve()


def open_regular_nofollow(path, *, max_bytes=None):
    """Open an existing regular file with O_NOFOLLOW and validate fstat."""
    p = Path(path)
    flags = os.O_RDONLY | os.O_NONBLOCK
    if hasattr(os, 'O_NOFOLLOW'):
        flags |= os.O_NOFOLLOW
    try:
        fd = os.open(str(p), flags)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise BackupError(f'拒绝读取符号链接：{p}') from None
        raise
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise BackupError(f'路径不是普通文件：{p}')
        if max_bytes is not None and st.st_size > max_bytes:
            raise BackupError(f'文件超过体积上限：{p}')
        return fd, st
    except BaseException:
        os.close(fd)
        raise


def read_regular_bytes(path, *, max_bytes=None):
    fd, st = open_regular_nofollow(path, max_bytes=max_bytes)
    with os.fdopen(fd, 'rb') as stream:
        data = stream.read() if max_bytes is None else stream.read(max_bytes + 1)
    if max_bytes is not None and len(data) > max_bytes:
        raise BackupError(f'文件读取超过上限：{path}')
    return data, st


def open_strict_private_file(path, *, forbidden_roots=(), max_bytes=65536, label='密钥/配置'):
    """Strictly validate ownership, exact 0600 mode, regular file, non-symlink, safe location."""
    p = Path(path).expanduser()
    if p.is_symlink():
        raise BackupError(f'{label}不能是符号链接：{p}')
    parent = p.parent
    if parent.is_symlink() or not parent.is_dir():
        raise BackupError(f'{label}父目录无效或为符号链接：{parent}')
    pst = os.lstat(parent)
    if pst.st_uid not in (os.getuid(), 0):
        raise BackupError(f'{label}父目录属主不受信任：{parent}')
    if (pst.st_mode & 0o022) != 0:
        raise BackupError(f'{label}父目录允许组或其他用户写入：{parent}')
    _check_not_inside(p, forbidden_roots, label)
    fd, st = open_regular_nofollow(p, max_bytes=max_bytes)
    try:
        if st.st_uid != os.getuid():
            raise BackupError(f'{label}属主不匹配当前用户：{p}')
        if (st.st_mode & 0o777) != 0o600:
            raise BackupError(f'{label}权限必须严格为 0600：{p}')
        with os.fdopen(fd, 'rb') as stream:
            fd = -1
            data = stream.read(max_bytes + 1)
        if len(data) > max_bytes:
            raise BackupError(f'{label}体积超出限制：{p}')
        return data
    finally:
        if fd >= 0:
            os.close(fd)


def atomic_write_private(path, data, *, mode=0o600):
    """Write bytes atomically with 0600 permissions, fsync, os.replace, and dir fsync."""
    p = Path(path)
    if p.is_symlink():
        raise BackupError(f'目标路径不能是符号链接：{p}')
    if isinstance(data, str):
        data = data.encode('utf-8')
    parent = p.parent
    fd, tmp_name = tempfile.mkstemp(prefix='.pa-tmp-', dir=str(parent))
    try:
        os.fchmod(fd, mode)
        with os.fdopen(fd, 'wb') as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(tmp_name, p)
        _fsync_dir(parent)
    finally:
        if os.path.exists(tmp_name):
            try:
                os.unlink(tmp_name)
            except OSError:
                pass


def sha256_and_size(path, *, also_md5=False):
    fd, st = open_regular_nofollow(path)
    sha = hashlib.sha256()
    md5 = hashlib.md5() if also_md5 else None
    total = 0
    with os.fdopen(fd, 'rb') as stream:
        for chunk in iter(lambda: stream.read(256 * 1024), b''):
            sha.update(chunk)
            if md5 is not None:
                md5.update(chunk)
            total += len(chunk)
    if also_md5:
        return sha.hexdigest(), total, base64.b64encode(md5.digest()).decode('ascii')
    return sha.hexdigest(), total


def publish_exclusive(tmp_path, final_path, expected_sha256, expected_size):
    """Publish tmp_path to final_path without overwriting a conflicting existing file."""
    tmp = Path(tmp_path)
    final = Path(final_path)
    if final.is_symlink():
        raise BackupError(f'目标归档路径不能是符号链接：{final}')
    if sha256_and_size(tmp) != (expected_sha256, expected_size):
        raise BackupError('发布前密文与演练验证的摘要或长度不一致')
    try:
        os.link(tmp, final)
    except FileExistsError:
        existing_sha, existing_size = sha256_and_size(final)
        if existing_sha == expected_sha256 and existing_size == expected_size:
            tmp.unlink(missing_ok=True)
            return False  # Already published with identical bytes
        raise BackupError(f'目标归档已存在且内容冲突，拒绝覆盖：{final.name}') from None
    try:
        _fsync_dir(final.parent)
    finally:
        tmp.unlink(missing_ok=True)
    return True


def cleanup_owned_temp_dirs(parent, *, prefixes):
    """Safely remove stale private temp dirs owned by current UID left by interrupted runs."""
    parent = Path(parent)
    if not parent.is_dir() or parent.is_symlink():
        return 0
    removed = 0
    uid = os.getuid()
    for entry in list(parent.iterdir()):
        if not any(entry.name.startswith(pref) for pref in prefixes):
            continue
        if entry.is_symlink():
            continue
        try:
            st = os.lstat(entry)
        except OSError:
            continue
        if stat.S_ISDIR(st.st_mode) and st.st_uid == uid:
            shutil.rmtree(entry, ignore_errors=True)
            removed += 1
    return removed


@contextmanager
def exclusive_lock(lock_path, *, blocking=False, deadline=None, label='操作锁'):
    p = Path(lock_path)
    if not p.parent.exists():
        ensure_private_dir(p.parent)
    parent = real_dir(p.parent, '锁文件父目录')
    pst = parent.stat()
    if pst.st_uid != os.getuid() or pst.st_mode & 0o022:
        raise BackupError(f'{label}父目录属主或写权限不安全：{parent}')
    flags = os.O_CREAT | os.O_RDWR
    if hasattr(os, 'O_NOFOLLOW'):
        flags |= os.O_NOFOLLOW
    try:
        fd = os.open(str(p), flags, 0o600)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise BackupError(f'{label}不能是符号链接：{p}') from None
        raise
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_uid != os.getuid() or st.st_nlink != 1:
            raise BackupError(f'{label}不是普通文件：{p}')
        os.fchmod(fd, 0o600)
        if blocking and deadline is None:
            fcntl.flock(fd, fcntl.LOCK_EX)
        else:
            while True:
                try:
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    break
                except BlockingIOError:
                    if not blocking or deadline is None or time.monotonic() >= deadline:
                        raise BackupError(f'{label}正被其他进程占用：{p.name}') from None
                    time.sleep(min(0.05, max(0.005, deadline - time.monotonic())))
        try:
            yield
        finally:
            fcntl.flock(fd, fcntl.LOCK_UN)
    finally:
        os.close(fd)


# ---------------------------------------------------------------------------
# Key management & key ring
# ---------------------------------------------------------------------------
def compute_key_id(key_bytes):
    if not isinstance(key_bytes, (bytes, bytearray)) or len(key_bytes) != 32:
        raise BackupError('主密钥必须是 32 字节')
    return hashlib.sha256(key_bytes).hexdigest()[:16]


def parse_key_bytes(raw_bytes):
    text = raw_bytes.decode('ascii', errors='strict').strip()
    if not HEX64_RE.fullmatch(text):
        raise BackupError('备份密钥格式无效（需要 64 位小写十六进制字符）')
    return bytes.fromhex(text)


def generate_key_file(key_path, *, forbidden_roots=()):
    p = Path(key_path).expanduser()
    if p.is_symlink():
        raise BackupError(f'密钥目标不能是符号链接：{p}')
    _check_not_inside(p, forbidden_roots, '备份密钥')
    ensure_private_dir(p.parent)
    key_bytes = secrets.token_bytes(32)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, 'O_NOFOLLOW'):
        flags |= os.O_NOFOLLOW
    try:
        fd = os.open(str(p), flags, 0o600)
    except FileExistsError:
        raise BackupError(f'密钥文件已存在，拒绝覆盖：{p}') from None
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, 'wb') as stream:
            stream.write((key_bytes.hex() + '\n').encode('ascii'))
            stream.flush()
            os.fsync(stream.fileno())
        _fsync_dir(p.parent)
    except BaseException:
        try:
            p.unlink(missing_ok=True)
        except OSError:
            pass
        raise
    return {'path': str(p.resolve()), 'key_id': compute_key_id(key_bytes)}


def load_key_ring(primary_key_file, *, old_key_files=(), key_dir=None, forbidden_roots=()):
    """Load primary key (required) plus optional retained older keys for decryption."""
    if not primary_key_file:
        raise BackupError('必须提供主备份密钥路径')
    primary_path = Path(primary_key_file).expanduser()
    if not primary_path.exists() and not primary_path.is_symlink():
        raise BackupError(f'备份主密钥不存在（不会自动创建）：{primary_path}')
    primary_bytes = parse_key_bytes(
        open_strict_private_file(primary_path, forbidden_roots=forbidden_roots, max_bytes=256, label='备份主密钥')
    )
    ring = [(compute_key_id(primary_bytes), primary_bytes)]
    seen = {primary_bytes}

    extra_paths = [Path(p).expanduser() for p in (old_key_files or ())]
    if key_dir is not None:
        kd = Path(key_dir).expanduser()
        _check_not_inside(kd, forbidden_roots, '历史密钥目录')
        if kd.exists() or kd.is_symlink():
            kd_real = real_dir(kd, '历史密钥目录')
            for candidate in sorted(kd_real.glob('*.key')):
                if candidate.resolve() != primary_path.resolve():
                    extra_paths.append(candidate)

    for extra in extra_paths:
        kb = parse_key_bytes(
            open_strict_private_file(extra, forbidden_roots=forbidden_roots, max_bytes=256, label='历史备份密钥')
        )
        if kb not in seen:
            seen.add(kb)
            ring.append((compute_key_id(kb), kb))
    return ring


# ---------------------------------------------------------------------------
# Strict USTAR writer & streaming USTAR extractor
# ---------------------------------------------------------------------------
def _encode_ustar_header(name, size, mtime):
    name_bytes = name.encode('utf-8')
    if len(name_bytes) > 100:
        raise ArchiveFormatError(f'归档路径超过 USTAR 100 字节上限：{name}')
    if size < 0 or size >= (1 << 33):
        raise ArchiveFormatError(f'文件大小超出 USTAR 范围：{size}')
    mtime_int = max(0, int(mtime))
    buf = bytearray(512)
    buf[0:len(name_bytes)] = name_bytes
    buf[100:108] = f'{0o600:07o}\x00'.encode('ascii')
    buf[108:116] = b'0000000\x00'
    buf[116:124] = b'0000000\x00'
    buf[124:136] = f'{size:011o}\x00'.encode('ascii')
    buf[136:148] = f'{mtime_int:011o}\x00'.encode('ascii')
    buf[148:156] = b'        '  # Checksum placeholder
    buf[156:157] = b'0'  # REGTYPE
    buf[257:263] = b'ustar\x00'
    buf[263:265] = b'00'
    chksum = sum(buf)
    buf[148:156] = f'{chksum:06o}\x00 '.encode('ascii')
    return bytes(buf)


def _parse_octal_field(raw, label):
    trimmed = raw.rstrip(b'\x00 ')
    if not trimmed:
        return 0
    if not all(48 <= b <= 55 for b in trimmed):
        raise ArchiveFormatError(f'USTAR 字段 {label} 八进制格式无效')
    return int(trimmed.decode('ascii'), 8)


def _parse_ustar_header(block):
    if len(block) != 512:
        raise ArchiveFormatError('USTAR 头块长度无效')
    if block == b'\x00' * 512:
        return None
    magic = block[257:263]
    version = block[263:265]
    if magic != b'ustar\x00' or version != b'00':
        raise ArchiveFormatError('拒绝非标准 POSIX USTAR 成员头')
    stored_chksum = _parse_octal_field(block[148:156], 'chksum')
    computed = sum(block[:148]) + 8 * 32 + sum(block[156:])
    if stored_chksum != computed:
        raise ArchiveFormatError('USTAR 头校验和不匹配')
    typeflag = block[156:157]
    if typeflag not in (b'0', b'\x00'):
        raise ArchiveFormatError(f'拒绝非普通文件或扩展 USTAR 成员类型：{typeflag!r}')
    linkname = block[157:257].split(b'\x00', 1)[0]
    if linkname:
        raise ArchiveFormatError('拒绝含链接目标的 USTAR 成员')
    name_raw = block[0:100].split(b'\x00', 1)[0]
    prefix_raw = block[345:500].split(b'\x00', 1)[0]
    try:
        name = name_raw.decode('utf-8')
        prefix = prefix_raw.decode('utf-8')
    except UnicodeDecodeError as exc:
        raise ArchiveFormatError('USTAR 文件名非合法 UTF-8') from exc
    full_name = f'{prefix}/{name}' if prefix else name
    size = _parse_octal_field(block[124:136], 'size')
    return full_name, size


class _StreamingUstarExtractor:
    """Strictly validates and extracts a single POSIX USTAR stream into a private staging dir."""

    def __init__(self, stage_dir, limits: ArchiveLimits, *, tenant=False):
        self.stage_dir = Path(stage_dir)
        self.limits = limits
        self.tenant = tenant
        self._buf = bytearray()
        self._state = 'header'  # header | data | pad | zero_tail
        self._current_name = None
        self._current_remaining = 0
        self._current_pad = 0
        self._current_fh = None
        self._current_sha = None
        self._seen = set()
        self._manifest_seen = False
        self._zero_blocks = 0
        self.extracted_files = {}  # relpath -> sha256 (excluding MANIFEST_NAME)
        self.manifest_bytes = None
        self._manifest_chunks = None

    def close(self):
        if self._current_fh is not None:
            try:
                self._current_fh.close()
            except OSError:
                pass
            self._current_fh = None

    def _open_target_file(self, relpath):
        target = self.stage_dir / relpath
        rel_parts = relpath.split('/')[:-1]
        cur = self.stage_dir
        for part in rel_parts:
            cur = cur / part
            if cur.is_symlink():
                raise ArchiveFormatError(f'解压目录包含符号链接：{relpath}')
            cur.mkdir(mode=0o700, exist_ok=True)
            os.chmod(cur, 0o700)
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
        if hasattr(os, 'O_NOFOLLOW'):
            flags |= os.O_NOFOLLOW
        try:
            fd = os.open(str(target), flags, 0o600)
        except FileExistsError:
            raise ArchiveFormatError(f'归档中存在重复文件路径：{relpath}') from None
        os.fchmod(fd, 0o600)
        return os.fdopen(fd, 'wb')

    def feed(self, data):
        if not data:
            return
        self._buf.extend(data)
        while True:
            if self._state == 'header':
                if len(self._buf) < 512:
                    return
                block = bytes(self._buf[:512])
                del self._buf[:512]
                parsed = _parse_ustar_header(block)
                if parsed is None:
                    self._state = 'zero_tail'
                    self._zero_blocks = 1
                    continue
                name, size = parsed
                if self._manifest_seen:
                    raise ArchiveFormatError('backup-manifest.json 必须是归档最后一个成员')
                if not is_allowed_archive_member(name, tenant=self.tenant):
                    raise ArchiveFormatError(f'归档包含不在白名单内的路径：{name}')
                if name in self._seen:
                    raise ArchiveFormatError(f'归档中存在重复文件路径：{name}')
                if len(self._seen) + 1 > self.limits.max_members:
                    raise ArchiveFormatError('归档成员数超出上限')
                if size > self.limits.max_single_file_bytes:
                    raise ArchiveFormatError(f'单文件大小超出上限：{name}')
                if name == MANIFEST_NAME and size > self.limits.max_manifest_bytes:
                    raise ArchiveFormatError('backup-manifest.json 超过体积上限')
                self._seen.add(name)
                self._current_name = name
                self._current_remaining = size
                self._current_pad = (512 - (size % 512)) % 512
                self._current_sha = hashlib.sha256()
                self._current_fh = self._open_target_file(name)
                if name == MANIFEST_NAME:
                    self._manifest_seen = True
                    self._manifest_chunks = bytearray()
                else:
                    self._manifest_chunks = None
                self._state = 'data' if size > 0 else 'finish_member'

            elif self._state == 'data':
                if not self._buf:
                    return
                take = min(self._current_remaining, len(self._buf))
                chunk = bytes(self._buf[:take])
                del self._buf[:take]
                self._current_fh.write(chunk)
                self._current_sha.update(chunk)
                if self._manifest_chunks is not None:
                    self._manifest_chunks.extend(chunk)
                self._current_remaining -= take
                if self._current_remaining == 0:
                    self._state = 'pad' if self._current_pad > 0 else 'finish_member'

            elif self._state == 'pad':
                if len(self._buf) < self._current_pad:
                    return
                pad = bytes(self._buf[:self._current_pad])
                del self._buf[:self._current_pad]
                if any(b != 0 for b in pad):
                    raise ArchiveFormatError('USTAR 成员对齐填充包含非零字节')
                self._state = 'finish_member'

            elif self._state == 'finish_member':
                self._current_fh.flush()
                self._current_fh.close()
                self._current_fh = None
                if self._current_name == MANIFEST_NAME:
                    self.manifest_bytes = bytes(self._manifest_chunks)
                    self._manifest_chunks = None
                else:
                    self.extracted_files[self._current_name] = self._current_sha.hexdigest()
                self._current_name = None
                self._current_sha = None
                self._state = 'header'

            elif self._state == 'zero_tail':
                if len(self._buf) < 512:
                    return
                block = bytes(self._buf[:512])
                del self._buf[:512]
                if block != b'\x00' * 512:
                    raise ArchiveFormatError('USTAR 结束零块后出现非零尾随数据')
                self._zero_blocks += 1
                if self._zero_blocks > MAX_TAR_ZERO_BLOCKS:
                    raise ArchiveFormatError('USTAR 尾部零块填充超过允许范围')

    def finish(self):
        self.close()
        if self._state != 'zero_tail' or self._buf:
            raise ArchiveFormatError('USTAR 流未正常结束或存在截断块')
        if self._zero_blocks < 2:
            raise ArchiveFormatError('USTAR 缺少完整结束双零块')
        if not self._manifest_seen or self.manifest_bytes is None:
            raise ArchiveFormatError('归档缺少最终 backup-manifest.json 成员')


# ---------------------------------------------------------------------------
# Chunked AEAD + HKDF-SHA256 + Gzip envelope (PABAK01)
# ---------------------------------------------------------------------------
def _derive_archive_key(master_key, salt_bytes):
    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt_bytes,
        info=KDF_INFO,
    ).derive(master_key)


def _chunk_nonce(chunk_index):
    if chunk_index < 0 or chunk_index >= MAX_CHUNKS:
        raise ArchiveFormatError('AEAD 分片序号越界')
    return b'\x00\x00\x00\x00' + struct.pack('>Q', chunk_index)


def _chunk_aad(header_len_and_bytes, chunk_index, flags):
    return MAGIC + header_len_and_bytes + struct.pack('>QB', chunk_index, flags)


def _encode_b64url(data):
    return base64.urlsafe_b64encode(data).rstrip(b'=').decode('ascii')


def _decode_b64url(text):
    if not isinstance(text, str) or not re.fullmatch(r'[A-Za-z0-9_-]+', text):
        raise ArchiveFormatError('归档盐值编码无效')
    padded = text + '=' * ((4 - len(text) % 4) % 4)
    return base64.urlsafe_b64decode(padded.encode('ascii'))


def encrypt_stream_to_file(plaintext_iter, out_path, master_key, *,
                           created_at=None, chunk_size=DEFAULT_CHUNK_SIZE, salt=None):
    """Encrypt arbitrary plaintext byte chunks into a PABAK01 file with deterministic lookahead framing."""
    if not (MIN_CHUNK_SIZE <= int(chunk_size) <= MAX_CHUNK_SIZE):
        raise ArchiveFormatError(f'chunk_size 必须在 {MIN_CHUNK_SIZE}..{MAX_CHUNK_SIZE} 之间')
    chunk_size = int(chunk_size)
    created_dt = created_at or utc_now()
    salt_bytes = secrets.token_bytes(16) if salt is None else bytes(salt)
    if len(salt_bytes) < 16:
        raise ArchiveFormatError('归档 salt 至少需要 16 字节（128 位）')
    kid = compute_key_id(master_key)
    archive_key = _derive_archive_key(master_key, salt_bytes)
    aead = AESGCM(archive_key)
    header_obj = {
        'v': FORMAT_VERSION,
        'alg': AEAD_ALG,
        'kdf': KDF_ALG,
        'compression': COMPRESSION_ALG,
        'chunk_size': chunk_size,
        'created_at': format_utc(created_dt),
        'key_id': kid,
        'salt': _encode_b64url(salt_bytes),
    }
    header_bytes = json.dumps(header_obj, sort_keys=True, separators=(',', ':')).encode('utf-8')
    if len(header_bytes) > MAX_HEADER_BYTES:
        raise ArchiveFormatError('归档头超过上限')
    header_prefix = struct.pack('>I', len(header_bytes)) + header_bytes

    out = Path(out_path)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, 'O_NOFOLLOW'):
        flags |= os.O_NOFOLLOW
    fd = os.open(str(out), flags, 0o600)
    os.fchmod(fd, 0o600)
    sha = hashlib.sha256()
    md5 = hashlib.md5()
    total_written = 0

    def _emit_raw(fh, raw):
        nonlocal total_written
        fh.write(raw)
        sha.update(raw)
        md5.update(raw)
        total_written += len(raw)

    try:
        with os.fdopen(fd, 'wb') as fh:
            fd = -1
            _emit_raw(fh, MAGIC)
            _emit_raw(fh, header_prefix)
            # 1-byte lookahead buffer guarantees canonical exact-multiple framing:
            # intermediate frames ALWAYS carry exactly `chunk_size` bytes;
            # final frame carries 1..chunk_size bytes (or 0 bytes iff total input == 0).
            pending = bytearray()
            chunk_index = 0
            for piece in plaintext_iter:
                if not piece:
                    continue
                pending.extend(piece)
                while len(pending) > chunk_size:
                    block = bytes(pending[:chunk_size])
                    del pending[:chunk_size]
                    aad = _chunk_aad(header_prefix, chunk_index, FLAG_INTERMEDIATE)
                    ct = aead.encrypt(_chunk_nonce(chunk_index), block, aad)
                    _emit_raw(fh, struct.pack('>BI', FLAG_INTERMEDIATE, len(ct)))
                    _emit_raw(fh, ct)
                    chunk_index += 1
            # Flush remaining bytes (0..chunk_size) as final authenticated frame.
            final_block = bytes(pending)
            aad = _chunk_aad(header_prefix, chunk_index, FLAG_FINAL)
            ct = aead.encrypt(_chunk_nonce(chunk_index), final_block, aad)
            _emit_raw(fh, struct.pack('>BI', FLAG_FINAL, len(ct)))
            _emit_raw(fh, ct)
            fh.flush()
            os.fsync(fh.fileno())
    except BaseException:
        if fd >= 0:
            os.close(fd)
        try:
            out.unlink(missing_ok=True)
        except OSError:
            pass
        raise
    return {
        'header': header_obj,
        'sha256': sha.hexdigest(),
        'md5_b64': base64.b64encode(md5.digest()).decode('ascii'),
        'size': total_written,
        'chunks': chunk_index + 1,
    }


def _iter_gzip_ustar_bytes(stage_dir, file_list, created_dt):
    """Yield gzip-compressed canonical USTAR stream for `file_list` (ending with manifest)."""
    mtime = int(created_dt.timestamp())
    comp = zlib.compressobj(level=6, method=zlib.DEFLATED, wbits=16 + zlib.MAX_WBITS)
    for relpath in file_list:
        full = Path(stage_dir) / relpath
        fd, st = open_regular_nofollow(full)
        size = st.st_size
        hdr = _encode_ustar_header(relpath, size, mtime)
        out = comp.compress(hdr)
        if out:
            yield out
        remaining = size
        with os.fdopen(fd, 'rb') as fh:
            while remaining > 0:
                chunk = fh.read(min(256 * 1024, remaining))
                if not chunk:
                    raise ArchiveFormatError(f'打包读取时文件被截断：{relpath}')
                remaining -= len(chunk)
                out = comp.compress(chunk)
                if out:
                    yield out
        pad = (512 - (size % 512)) % 512
        if pad:
            out = comp.compress(b'\x00' * pad)
            if out:
                yield out
    # Exactly 2 trailing zero blocks (1024 bytes) terminate USTAR deterministically.
    out = comp.compress(b'\x00' * 1024)
    if out:
        yield out
    tail = comp.flush(zlib.Z_FINISH)
    if tail:
        yield tail


def _read_exact(stream, n):
    chunks = []
    remaining = n
    while remaining > 0:
        piece = stream.read(remaining)
        if not piece:
            break
        chunks.append(piece)
        remaining -= len(piece)
    return b''.join(chunks)


def read_archive_header(archive_path, *, limits=ArchiveLimits()):
    """Read and validate the unencrypted PABAK01 header without trusting it for integrity."""
    fd, st = open_regular_nofollow(archive_path, max_bytes=limits.max_archive_bytes)
    with os.fdopen(fd, 'rb') as fh:
        magic = _read_exact(fh, len(MAGIC))
        if magic != MAGIC:
            raise ArchiveFormatError('归档魔数无效（非 PABAK01）')
        len_raw = _read_exact(fh, 4)
        if len(len_raw) != 4:
            raise ArchiveFormatError('归档头长度截断')
        (header_len,) = struct.unpack('>I', len_raw)
        if not (1 <= header_len <= limits.max_header_bytes):
            raise ArchiveFormatError('归档头长度超出范围')
        header_bytes = _read_exact(fh, header_len)
        if len(header_bytes) != header_len:
            raise ArchiveFormatError('归档头正文截断')
    header = _validate_header_json(header_bytes)
    return header, st.st_size


def _validate_header_json(header_bytes):
    try:
        header = json.loads(header_bytes.decode('utf-8'))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ArchiveFormatError('归档头 JSON 损坏') from exc
    expected_keys = {'v', 'alg', 'kdf', 'compression', 'chunk_size', 'created_at', 'key_id', 'salt'}
    if not isinstance(header, dict) or set(header.keys()) != expected_keys:
        raise ArchiveFormatError('归档头字段集合不合法')
    if header['v'] != FORMAT_VERSION:
        raise ArchiveFormatError(f'不支持的归档格式版本：{header["v"]!r}')
    if header['alg'] != AEAD_ALG or header['kdf'] != KDF_ALG or header['compression'] != COMPRESSION_ALG:
        raise ArchiveFormatError('归档算法或压缩标识不匹配')
    cs = header['chunk_size']
    if type(cs) is not int or not (MIN_CHUNK_SIZE <= cs <= MAX_CHUNK_SIZE):
        raise ArchiveFormatError('归档 chunk_size 超出允许范围')
    parse_utc(header['created_at'])
    if not isinstance(header['key_id'], str) or not HEX16_RE.fullmatch(header['key_id']):
        raise ArchiveFormatError('归档 key_id 格式无效')
    salt = _decode_b64url(header['salt'])
    if len(salt) < 16:
        raise ArchiveFormatError('归档 salt 长度不足 128 位')
    return header


def decrypt_and_extract_archive(archive_path, stage_dir, key_ring, *, limits=ArchiveLimits(), tenant=False):
    """Perform all three independent end checks: AEAD+EOF, single gzip+caps, strict USTAR+manifest."""
    if not key_ring:
        raise BackupError('密钥环为空')
    fd, st = open_regular_nofollow(archive_path, max_bytes=limits.max_archive_bytes)
    archive_sha = hashlib.sha256()
    bytes_read = 0

    def _read_counted(fh, n):
        nonlocal bytes_read
        if bytes_read + n > limits.max_archive_bytes:
            raise ArchiveFormatError('归档体积超过上限')
        raw = _read_exact(fh, n)
        archive_sha.update(raw)
        bytes_read += len(raw)
        return raw

    extractor = _StreamingUstarExtractor(stage_dir, limits, tenant=tenant)
    decomp = zlib.decompressobj(16 + zlib.MAX_WBITS)
    total_expanded = 0
    try:
        with os.fdopen(fd, 'rb') as fh:
            fd = -1
            magic = _read_counted(fh, len(MAGIC))
            if magic != MAGIC:
                raise ArchiveFormatError('归档魔数无效')
            len_raw = _read_counted(fh, 4)
            if len(len_raw) != 4:
                raise ArchiveFormatError('归档头长度截断')
            (header_len,) = struct.unpack('>I', len_raw)
            if not (1 <= header_len <= limits.max_header_bytes):
                raise ArchiveFormatError('归档头长度超出范围')
            header_bytes = _read_counted(fh, header_len)
            if len(header_bytes) != header_len:
                raise ArchiveFormatError('归档头截断')
            header = _validate_header_json(header_bytes)
            header_prefix = len_raw + header_bytes
            chunk_size = header['chunk_size']
            salt_bytes = _decode_b64url(header['salt'])

            # Order candidate keys with matching key_id hint first, then fall back to all keys in ring.
            hint = header['key_id']
            ordered_keys = sorted(key_ring, key=lambda pair: (0 if pair[0] == hint else 1))
            active_aead = None
            matched_key_id = None

            chunk_index = 0
            saw_final = False
            while True:
                if chunk_index >= MAX_CHUNKS:
                    raise ArchiveFormatError('AEAD 分片序号溢出')
                frame_hdr = _read_counted(fh, 5)
                if not frame_hdr:
                    raise ArchiveFormatError('归档缺少最终 AEAD 结束帧（截断）')
                if len(frame_hdr) != 5:
                    raise ArchiveFormatError('AEAD 分片头截断')
                flags, ct_len = struct.unpack('>BI', frame_hdr)
                if flags not in VALID_FLAGS:
                    raise ArchiveFormatError(f'未知 AEAD 分片标志位：0x{flags:02x}')
                if ct_len < 16 or ct_len > chunk_size + 16:
                    raise ArchiveFormatError(f'AEAD 分片长度非法：{ct_len}')
                ct = _read_counted(fh, ct_len)
                if len(ct) != ct_len:
                    raise ArchiveFormatError('AEAD 分片密文截断')

                aad = _chunk_aad(header_prefix, chunk_index, flags)
                nonce = _chunk_nonce(chunk_index)
                if active_aead is None:
                    pt = None
                    for kid, key_bytes in ordered_keys:
                        cand_aead = AESGCM(_derive_archive_key(key_bytes, salt_bytes))
                        try:
                            pt = cand_aead.decrypt(nonce, ct, aad)
                            active_aead = cand_aead
                            matched_key_id = kid
                            break
                        except InvalidTag:
                            continue
                    if pt is None:
                        raise ArchiveFormatError('AEAD 认证失败：密钥错误或密文/头部被篡改')
                else:
                    try:
                        pt = active_aead.decrypt(nonce, ct, aad)
                    except InvalidTag as exc:
                        raise ArchiveFormatError(f'AEAD 分片 #{chunk_index} 认证失败') from exc

                # Enforce canonical framing lengths.
                if flags == FLAG_INTERMEDIATE and len(pt) != chunk_size:
                    raise ArchiveFormatError('中间 AEAD 分片长度不符合规范')
                if flags == FLAG_FINAL and chunk_index > 0 and len(pt) == 0:
                    raise ArchiveFormatError('非空归档出现多余空结束帧')

                # Feed ONLY authenticated plaintext into bounded gzip decompressor.
                pending_in = pt
                while pending_in:
                    remaining_budget = limits.max_total_expanded_bytes - total_expanded
                    # At the limit zlib may still need input for a zero-output gzip trailer.
                    step_cap = min(256 * 1024, max(1, remaining_budget + 1))
                    try:
                        out = decomp.decompress(pending_in, step_cap)
                    except zlib.error as exc:
                        raise ArchiveFormatError(f'gzip 解压校验失败：{exc}') from exc
                    total_expanded += len(out)
                    if total_expanded > limits.max_total_expanded_bytes:
                        raise ArchiveFormatError('解压后总体积超出安全上限（防解压炸弹）')
                    if out:
                        extractor.feed(out)
                    if decomp.eof:
                        if decomp.unconsumed_tail or decomp.unused_data:
                            raise ArchiveFormatError('gzip 成员结束后存在非法尾随字节')
                        pending_in = b''
                        break
                    pending_in = decomp.unconsumed_tail

                chunk_index += 1
                if flags == FLAG_FINAL:
                    saw_final = True
                    # Check #3: immediate physical EOF after authenticated final frame.
                    trailing = fh.read(1)
                    if trailing:
                        raise ArchiveFormatError('最终 AEAD 认证帧之后存在尾随字节')
                    break
                elif decomp.eof:
                    # Gzip ended early, yet more AEAD frames remain (or data appended after gzip).
                    raise ArchiveFormatError('gzip 流结束早于最终 AEAD 帧')

            if not saw_final:
                raise ArchiveFormatError('未观测到最终 AEAD 帧')

            # Check #2: complete gzip member trailer verified + flush + no unused_data.
            try:
                rem = decomp.flush()
            except zlib.error as exc:
                raise ArchiveFormatError(f'gzip 尾校验失败：{exc}') from exc
            if rem:
                total_expanded += len(rem)
                if total_expanded > limits.max_total_expanded_bytes:
                    raise ArchiveFormatError('解压后总体积超出安全上限')
                extractor.feed(rem)
            if not decomp.eof:
                raise ArchiveFormatError('gzip 流缺少完整 CRC32/ISIZE 尾校验')
            if decomp.unused_data:
                raise ArchiveFormatError('gzip 成员后存在未消费字节')

            # Check #1: strict USTAR finish (2..32 zero blocks + final manifest).
            extractor.finish()
    finally:
        if fd >= 0:
            os.close(fd)
        extractor.close()

    return {
        'header': header,
        'matched_key_id': matched_key_id,
        'archive_sha256': archive_sha.hexdigest(),
        'archive_bytes': bytes_read,
        'expanded_bytes': total_expanded,
        'extracted_files': extractor.extracted_files,
        'manifest_bytes': extractor.manifest_bytes,
    }


# ---------------------------------------------------------------------------
# Pre-existing application evidence & receipt consistency verification
# ---------------------------------------------------------------------------
def _validate_official_wechat_origin(value):
    if not isinstance(value, str) or not value:
        return False
    try:
        url = urlsplit(value)
        hostname = (url.hostname or '').lower()
        return (
            url.scheme == 'https'
            and hostname.endswith('.weixin.qq.com')
            and not url.username
            and not url.password
            and url.port in (None, 443)
            and not url.query
            and not url.fragment
            and url.path in ('', '/')
        )
    except ValueError:
        return False


def _collect_table_counts(conn):
    tables = [
        row[0]
        for row in conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name NOT GLOB 'sqlite_*' ORDER BY name"
        )
    ]
    counts = {}
    for name in tables:
        if not re.fullmatch(r'[A-Za-z_][A-Za-z0-9_]*', name):
            raise BackupError(f'数据库表名非法：{name!r}')
        counts[name] = conn.execute(f'SELECT COUNT(*) FROM "{name}"').fetchone()[0]
    return counts


def _compute_inbox_fingerprint(source, title, filename, content_type, data_sha256):
    payload = json.dumps(
        [source, title, filename, content_type, data_sha256],
        ensure_ascii=False,
    ).encode('utf-8')
    return hashlib.sha256(payload).hexdigest()


_TENANT_OPTIONAL_TABLES = frozenset({'wechat_media_objects', 'wechat_media_receipts'})
RSI_HOST_TABLES = frozenset({'rsi_revisions', 'rsi_synthetic_cases'})
RSI_SCHEMA_VERSION = '1'


def _verify_schema(db, table_counts, *, tenant_mode=False):
    expected_tables = (
        {k: v for k, v in REQUIRED_SCHEMA_COLUMNS.items() if k not in _TENANT_OPTIONAL_TABLES or k in table_counts}
        if tenant_mode else REQUIRED_SCHEMA_COLUMNS
    )
    missing_core = expected_tables.keys() - table_counts.keys()
    if missing_core:
        raise BackupError(f'SQLite 缺少预期核心表：{sorted(missing_core)[:6]}')
    for table, required in expected_tables.items():
        columns = {row['name'] for row in db.execute(f'PRAGMA table_info("{table}")')}
        missing = set(required.split()) - columns
        if missing:
            raise BackupError(f'SQLite 表 {table} 缺少必需字段：{sorted(missing)}')
    for table, required_keys in (
        ('im_connectors', {('connector_id',)}),
        ('messages', {('id',), ('channel', 'external_id')}),
        ('system_notifications', {('id',), ('dedupe_key',)}),
        ('proactive_actions', {('id',), ('seq',), ('dedupe_key',)}),
        ('proactive_deliveries', {('id',), ('action_id',)}),
    ):
        indexes = db.execute('SELECT name FROM pragma_index_list(?) WHERE "unique" AND NOT partial', (table,))
        keys = {tuple(r[0] for r in db.execute('SELECT name FROM pragma_index_info(?) ORDER BY seqno', (name,)))
                for (name,) in indexes}
        if not required_keys <= keys:
            raise BackupError(f'SQLite 表 {table} 缺少唯一约束：{sorted(required_keys - keys)}')
    queue_index = db.execute(
        "SELECT sql FROM sqlite_master WHERE type='index' AND name='system_notifications_queue' "
        "AND tbl_name='system_notifications'"
    ).fetchone()
    definition = queue_index[0] if queue_index and queue_index[0] else ''
    if not re.search(r"(?i:\bwhere\s+\(*\s*status)\s*=\s*'queued'\s*\)*\s*$", definition):
        raise BackupError('SQLite 缺少系统通知索引 system_notifications_queue')
    rsi_present = RSI_HOST_TABLES.intersection(table_counts.keys())
    rsi_marker_row = db.execute("SELECT value FROM meta WHERE key='rsi_schema_version'").fetchone()
    if tenant_mode:
        if rsi_marker_row is not None or rsi_present:
            raise BackupError('隔离租户备份禁止包含宿主机 RSI 表或架构标记')
    elif rsi_marker_row is not None or rsi_present:
        if rsi_marker_row is None:
            raise BackupError(f'SQLite 缺少 rsi_schema_version 标记但存在残余 RSI 表：{sorted(rsi_present)}')
        if str(rsi_marker_row[0] or '') != RSI_SCHEMA_VERSION:
            raise BackupError('SQLite 包含不支持的 RSI 架构版本')
        missing_rsi = RSI_HOST_TABLES - table_counts.keys()
        if missing_rsi:
            raise BackupError(f'SQLite 缺少宿主机 RSI 表：{sorted(missing_rsi)}')


def _extract_wechat_file_receipts(wechat_state):
    """Extract imported file receipts & pending cache dependencies without starting Bridge."""
    imported = []
    pending_files = []
    pending_cache_ids = []
    inbox = wechat_state.get('inbox')
    if not isinstance(inbox, dict):
        return imported, pending_files, pending_cache_ids
    for rec_id, rec in sorted(inbox.items()):
        if not isinstance(rec, dict):
            continue
        for att in rec.get('files') or ():
            if not isinstance(att, dict):
                continue
            status = att.get('status')
            req_id = att.get('request_id')
            if status == 'imported':
                entry = att.get('entry')
                entry_id = entry.get('id') if isinstance(entry, dict) else None
                imported.append({
                    'record_id': rec_id,
                    'request_id': req_id,
                    'entry_id': entry_id,
                })
            elif status not in ('failed',):
                pending_files.append({
                    'record_id': rec_id,
                    'request_id': req_id,
                    'status': status,
                    'sha256': att.get('sha256'),
                })
                if isinstance(req_id, str) and req_id:
                    pending_cache_ids.append(req_id)
        for item in rec.get('media') or ():
            if isinstance(item, dict) and item.get('status') not in ('extracted', 'analyzed', 'failed'):
                req_id = item.get('request_id')
                if isinstance(req_id, str) and req_id:
                    pending_cache_ids.append(req_id)
        vasr = rec.get('voice_asr')
        if isinstance(vasr, dict) and vasr.get('status') not in ('done', 'failed'):
            req_id = vasr.get('request_id')
            if isinstance(req_id, str) and req_id:
                pending_cache_ids.append(req_id)
    return imported, pending_files, sorted(set(pending_cache_ids))


def _cache_filename_for_request(request_id):
    return hashlib.sha256(request_id.encode('utf-8')).hexdigest() + '.bin'


def _validate_service_token_ref(token_file):
    """Validate an operator-referenced relative service token filename; reject role tokens and traversal."""
    if not isinstance(token_file, str):
        raise BackupError('运行配置缺少令牌文件引用')
    raw = token_file.strip()
    if not raw or raw != token_file or '\\' in raw or '\x00' in raw:
        raise BackupError(f'运行配置引用了非法令牌文件名：{token_file!r}')
    p = Path(raw)
    if p.is_absolute() or '..' in p.parts or len(p.parts) != 1:
        raise BackupError(f'运行配置引用了非法令牌文件名：{token_file!r}')
    leaf = p.parts[0]
    if not CUSTOM_SERVICE_TOKEN_NAME_RE.fullmatch(leaf):
        raise BackupError(f'运行配置引用了非法令牌文件名：{token_file!r}')
    if not _is_candidate_custom_service_token_member('runtime/' + leaf):
        raise BackupError(f'运行配置禁止引用受保护的角色/系统令牌：{leaf}')
    return 'runtime/' + leaf


def _strict_json(raw, label):
    def reject_constant(_value):
        raise ValueError('Invalid JSON number')

    def unique_fields(pairs):
        fields = dict(pairs)
        if len(fields) != len(pairs):
            raise ValueError('Duplicate JSON field')
        return fields

    try:
        return json.loads(raw.decode('utf-8'), parse_constant=reject_constant, object_pairs_hook=unique_fields)
    except (ValueError, RecursionError) as exc:
        raise BackupError(f'{label} JSON 损坏') from exc


def _read_config_json(path, max_bytes):
    raw, _ = read_regular_bytes(path, max_bytes=max_bytes)
    return _strict_json(raw, f'runtime/{path.name}')


def _staged_service_config(runtime_dir):
    """Read service references and harness names from the exact config bytes being archived."""
    referenced = set()
    targets = {}
    hpath = Path(runtime_dir) / 'harnesses.json'
    if hpath.exists() or hpath.is_symlink():
        hcfg = _read_config_json(hpath, 256 * 1024)
        if not isinstance(hcfg, dict) or not isinstance(hcfg.get('targets'), dict):
            raise BackupError('runtime/harnesses.json 结构无效')
        targets = hcfg['targets']
        for tname, tspec in targets.items():
            if not isinstance(tspec, dict):
                raise BackupError(f'harnesses.json 目标配置无效：{tname}')
            referenced.add(_validate_service_token_ref(tspec.get('token_file')))

    gpath = Path(runtime_dir) / 'gemini_api.json'
    if gpath.exists() or gpath.is_symlink():
        gcfg = _read_config_json(gpath, 64 * 1024)
        if not isinstance(gcfg, dict):
            raise BackupError('runtime/gemini_api.json 配置无效')
        referenced.add(_validate_service_token_ref(gcfg.get('token_file')))
    return sorted(referenced), targets.keys()


def _staged_search_key_ref(runtime_dir):
    spath = Path(runtime_dir) / 'search_provider.json'
    if not os.path.lexists(spath):
        return None
    raw, info = read_regular_bytes(spath, max_bytes=4096)
    if info.st_nlink != 1 or (os.name != 'nt' and stat.S_IMODE(info.st_mode) != 0o600):
        raise BackupError('runtime/search_provider.json 必须为独立文件且权限 0600')
    scfg = _strict_json(raw, 'runtime/search_provider.json')
    if not isinstance(scfg, dict) or set(scfg.keys()) != {'provider', 'key_file'}:
        raise BackupError('runtime/search_provider.json 结构无效')
    provider = scfg['provider']
    key_file = scfg['key_file']
    if not isinstance(provider, str) or provider != provider.strip() or provider not in SEARCH_PROVIDERS:
        raise BackupError('runtime/search_provider.json 的 provider 不受支持')
    if (not isinstance(key_file, str)
            or CUSTOM_SERVICE_TOKEN_NAME_RE.fullmatch(key_file) is None
            or key_file.casefold() in PROHIBITED_SERVICE_TOKEN_NAMES
            or not is_allowed_archive_member('runtime/' + key_file)):
        raise BackupError('runtime/search_provider.json 引用了不受支持或禁止的密钥文件')
    return 'runtime/' + key_file


def _verify_search_key_token(root, disk_files, rel, role_tokens):
    if rel not in disk_files:
        raise BackupError(f'商业搜索配置引用的密钥文件缺失：{rel}')
    raw, info = read_regular_bytes(root / rel, max_bytes=4096)
    if info.st_nlink != 1 or (os.name != 'nt' and stat.S_IMODE(info.st_mode) != 0o600):
        raise BackupError(f'商业搜索密钥文件必须为独立文件且权限 0600：{rel}')
    token = raw.strip()
    if not re.fullmatch(rb'[!-~]{16,512}', token):
        raise BackupError('商业搜索配置引用的密钥文件格式无效')
    if any(hmac.compare_digest(token, role_token.encode('ascii')) for role_token in role_tokens.values()):
        raise BackupError('商业搜索密钥与角色令牌冲突')
    return token.decode('ascii')


def _verify_runtime_token(root, disk_files, rel, role_tokens):
    if rel not in disk_files:
        raise BackupError(f'运行配置引用的令牌文件缺失：{rel}')
    raw, _ = read_regular_bytes(root / rel, max_bytes=4096)
    try:
        token = raw.decode('utf-8').strip()
    except UnicodeDecodeError:
        raise BackupError('运行配置引用的令牌文件格式无效') from None
    if not re.fullmatch(r'[!-~]{16,4096}', token):
        raise BackupError('运行配置引用的令牌文件格式无效')
    if any(hmac.compare_digest(token, role_token) for role_token in role_tokens.values()):
        raise BackupError('运行配置引用的服务令牌与角色令牌冲突')


TENANT_ID_RE = re.compile(r'^[a-z0-9](?!.*--)[a-z0-9-]{1,30}[a-z0-9]$')
RESERVED_TENANT_IDS = frozenset({
    'admin', 'api', 'backend', 'caddy', 'default', 'gateway', 'grafana', 'grokbot',
    'health', 'im', 'mcp', 'metrics', 'moa', 'owner', 'pay', 'proxy', 'root', 'runner',
    'static', 'system', 't', 'tenant', 'tenants', 'v1', 'wechat',
})


def _validate_backup_tenant_id(value):
    if not isinstance(value, str):
        raise BackupError('tenant_id 必须为字符串')
    cleaned = value.strip()
    if cleaned != value or not TENANT_ID_RE.fullmatch(cleaned) or cleaned in RESERVED_TENANT_IDS:
        raise BackupError(f'无效的 tenant_id：{value!r}')
    return cleaned


def _check_db_tenant(db, expected_tid):
    rows = db.execute("SELECT value FROM meta WHERE key='tenant_id' LIMIT 2").fetchall()
    if len(rows) > 1:
        raise BackupError('数据库 tenant_id 标识重复')
    db_tid = _validate_backup_tenant_id(rows[0][0]) if rows else None
    if db_tid != expected_tid:
        raise BackupError(f'数据库 tenant_id 不匹配（期望 {expected_tid or "主实例"}，实际 {db_tid or "主实例"}）')


def _tenant_owner_roots(tenant_id):
    return (DEFAULT_BACKUP_DIR, DEFAULT_META_DIR, DEFAULT_STATE_DIR) if tenant_id is not None else ()


TENANT_FORBIDDEN_FILES = frozenset({
    'runtime/harnesses.json', 'runtime/gemini_api.json', 'runtime/search_provider.json',
    'runtime/runner.token', 'runtime/metrics.token',
    'runtime/upstream.json', 'runtime/alipay.json', 'runtime/plans.json', 'runtime/capacity.json',
    'runtime/claim_seal.key', 'runtime/billing.key', 'runtime/bridge.token', 'runtime/wechat_bind.token',
    'runtime/billing.sqlite3', 'runtime/billing.sqlite3-wal', 'runtime/billing.sqlite3-shm',
})
TENANT_CONFIG_ARCHIVE_FILES = frozenset({
    'runtime/admin.token', 'runtime/mcp.token', 'runtime/mcp_policy.json',
})
TENANT_CONTROL_FILE_NAMES = frozenset({
    'admin.token', 'mcp.token', 'mcp_policy.json', 'billing.key', 'bridge.token', 'wechat_bind.token',
})


def _billing_roots(active, tid):
    roots = [
        Path.home() / '.open-personal-agent' / 'tenants' / 'billing',
        Path.home() / '.open-personal-agent' / 'tenants' / 'billing-private',
        Path.home() / 'personal-agent-tenants' / 'billing',
        Path.home() / 'personal-agent-tenants' / 'billing-private',
    ]
    if active is not None:
        path = Path(active).expanduser().resolve()
        tenant = path.parent if path.name in ('runtime', 'config') else path
        if tid is not None and tenant.name == tid and tenant.parent.name == 'tenants':
            roots.append(tenant.parent.parent / 'billing')
            roots.append(tenant.parent.parent / 'billing-private')
    return tuple(roots)


def _restore_revocations(tenant_id, registry_path):
    """Use the operator's registry, outside the archive, as the revocation authority."""
    if tenant_id is None:
        if registry_path is not None:
            raise BackupError('--tenant-registry 需要同时指定 --tenant-id')
        return ()
    tid = _validate_backup_tenant_id(tenant_id)
    if registry_path is None:
        registry_path = Path.home() / '.open-personal-agent' / 'tenants' / 'registry.json'
        if not os.path.lexists(registry_path):
            raise BackupError('租户恢复演练及恢复需要当前注册表以核验已吊销的凭据，请提供 --tenant-registry')
    raw = open_strict_private_file(registry_path, forbidden_roots=_tenant_owner_roots(tid),
                                   max_bytes=512 * 1024, label='租户注册表')
    try:
        registry = _strict_json(raw, '租户注册表')
        entry = registry['tenants'][tid]
        revoked = entry['revoked_token_hashes']
        if (type(registry['version']) is not int or registry['version'] != 1
                or entry['id'] != tid or not isinstance(revoked, list)
                or any(not isinstance(h, str) or not HEX64_RE.fullmatch(h) for h in revoked)):
            raise ValueError()
    except (ValueError, KeyError, TypeError) as exc:
        raise BackupError('无法从租户注册表验证吊销记录') from exc
    for subdir in ('config', 'runtime'):
        for cred_name in ('billing.key', 'bridge.token', 'wechat_bind.token'):
            key_path = Path(registry_path).parent / 'tenants' / tid / subdir / cred_name
            if os.path.lexists(key_path):
                token = _read_role_token(key_path, cred_name)
                revoked = [*revoked, hashlib.sha256(token.encode('ascii')).hexdigest()]
    return revoked


def _validate_model_json(mcfg, *, tenant_mode=False):
    if not isinstance(mcfg, dict):
        raise BackupError('runtime/model.json 结构无效')
    base = mcfg.get('base_url')
    model = mcfg.get('model')
    key = mcfg.get('api_key')
    if not isinstance(base, str) or not base.strip() or len(base) > 2000:
        raise BackupError('runtime/model.json 缺少有效的 base_url')
    try:
        parsed = urlsplit(base.strip())
        host = (parsed.hostname or '').lower()
        parsed.port
    except ValueError as exc:
        raise BackupError('runtime/model.json 的 base_url 格式无效') from exc
    if (not host or parsed.username or parsed.password or parsed.query or parsed.fragment
            or parsed.scheme not in ('http', 'https')):
        raise BackupError('runtime/model.json 的 base_url 格式无效')
    if tenant_mode:
        url = base.strip().rstrip('/')
        clean_host = host.rstrip('.')
        if (parsed.scheme != 'https' or not url.isascii() or not url.isprintable() or ' ' in url
                or '\\' in url or parsed.port == 0
                or clean_host in ('localhost', 'localhost.localdomain')
                or clean_host.endswith(('.local', '.localhost', '.internal'))
                or '/..' in parsed.path or parsed.path.endswith('..') or len(url) > 1024
                or not re.fullmatch(r'(?:\[[a-fA-F0-9:.]+\]|[A-Za-z0-9._-]+)(?::[0-9]+)?', parsed.netloc)):
            raise BackupError('租户 runtime/model.json 的 base_url 不是有效的公网 HTTPS 地址')
        try:
            address = ipaddress.ip_address(host)
        except ValueError:
            pass  # Domain resolution and pinning occur on the live request, never in an offline drill.
        else:
            address = getattr(address, 'ipv4_mapped', None) or address
            if not address.is_global or address.is_multicast or address.is_reserved or getattr(address, 'is_site_local', False):
                raise BackupError('租户 runtime/model.json 的 base_url 包含非公网 IP')
    if parsed.scheme == 'http':
        try:
            loopback = ipaddress.ip_address(host).is_loopback
        except ValueError:
            loopback = host == 'localhost'
        if not loopback:
            raise BackupError('runtime/model.json 的非回环 base_url 必须使用 HTTPS')
    if not isinstance(model, str) or not model.strip() or len(model) > 160:
        raise BackupError('runtime/model.json 缺少有效的 model')
    if not isinstance(key, str) or not key.strip() or len(key) > 4096 or any(c in key for c in '\r\n'):
        raise BackupError('runtime/model.json 缺少有效的 api_key')


def _valid_mcp_origin(origin):
    if not isinstance(origin, str):
        return False
    value = origin.strip()
    if not re.fullmatch(r'https?://(?:\[[0-9a-f:.]+\]|[a-z0-9.-]+)(?::[0-9]+)?/?',
                        value, re.ASCII | re.IGNORECASE):
        return False
    try:
        parts = urlsplit(value)
        host = parts.hostname
        parts.port  # Validate the numeric port range.
        if parts.netloc.startswith('['):
            ipaddress.IPv6Address(host)
            return True
    except ValueError:
        return False
    domain = host.removesuffix('.')
    return len(domain) <= 253 and all(
        re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?', label)
        for label in domain.split('.')
    )


def _validate_mcp_policy(doc, *, tenant=False):
    # The independently installed backup executable must verify the file without
    # importing application code or consulting deployment-specific env overrides.
    fields = {'grants', 'allowed_origins', 'allow_admin_access', 'external_model_target', 'max_concurrency'}
    if not isinstance(doc, dict) or set(doc) - fields:
        raise BackupError('runtime/mcp_policy.json 结构无效')
    if tenant and set(doc) != fields:
        raise BackupError('租户 runtime/mcp_policy.json 缺少显式策略字段')
    known_grants = {
        'chat', 'memory:read', 'memory:write', 'items:read', 'items:write', 'items:write_all',
        'reminders:schedule', 'inbox:read', 'proactive:read', 'watch:read', 'notify:send',
    }
    grants = doc.get('grants', [])
    if not isinstance(grants, list) or any(not isinstance(g, str) or g.strip() not in known_grants for g in grants):
        raise BackupError('runtime/mcp_policy.json 的 grants 无效')
    origins = doc.get('allowed_origins', [])
    if not isinstance(origins, list) or not all(_valid_mcp_origin(origin) for origin in origins):
        raise BackupError('runtime/mcp_policy.json 的 allowed_origins 无效')
    if type(doc.get('allow_admin_access', False)) is not bool:
        raise BackupError('runtime/mcp_policy.json 的 allow_admin_access 无效')
    target = doc.get('external_model_target', 'default')
    if not isinstance(target, str) or not re.fullmatch(r'[a-z0-9-]{1,40}', target.strip().lower()):
        raise BackupError('runtime/mcp_policy.json 的 external_model_target 无效')
    concurrency = doc.get('max_concurrency', 4)
    if type(concurrency) is not int or not 1 <= concurrency <= 16:
        raise BackupError('runtime/mcp_policy.json 的 max_concurrency 无效')


def _db_wechat_bindings(db):
    """Include named WeChat connectors and the legacy default binding."""
    bindings = dict(db.execute(
        """SELECT connector_id, bound_sender_id FROM im_connectors
           WHERE (platform='wechat' OR connector_id='wechat') AND bound_sender_id <> ''"""
    ))
    if 'wechat' not in bindings:
        row = db.execute(
            """SELECT value FROM meta WHERE key='wechat_sender' AND value <> ''
               AND NOT EXISTS (SELECT 1 FROM meta WHERE key='im_wechat_connector_deleted' AND value='1')"""
        ).fetchone()
        if row:
            bindings['wechat'] = row[0]
    return bindings


def _env_secrets_needed(db, harness_targets):
    """Identify connector and harness environment secrets to reprovision on a fresh host."""
    secrets_needed = []
    platforms = {
        (r[0] or '').strip().lower()
        for r in db.execute('SELECT DISTINCT platform FROM im_connectors').fetchall()
    }
    if 'telegram' in platforms:
        secrets_needed.append('TELEGRAM_BOT_TOKEN')
    if 'webhook' in platforms:
        secrets_needed.extend(['WEBHOOK_INBOUND_SECRET', 'WEBHOOK_OUTBOX_SECRET'])
    if 'grokbot' in platforms:
        secrets_needed.append('GROKBOT_WEBHOOK_INBOUND_SECRET')
    if any(name.startswith('grokbot-') for name in harness_targets):
        secrets_needed.append('GROKBOT_API_KEY')
    return sorted(set(secrets_needed))


def _read_role_token(path, label):
    raw, _ = read_regular_bytes(path, max_bytes=4096)
    try:
        tok = raw.decode('utf-8').strip()
    except UnicodeDecodeError:
        raise BackupError(f'{label} 编码无效') from None
    if len(tok) < 32 or not tok.isascii() or not tok.isprintable() or any(ch.isspace() for ch in tok):
        raise BackupError(f'{label} 无效（至少需要 32 个非空白 ASCII 字符）')
    return tok


def verify_staged_state(
    stage_dir,
    *,
    expected_created_at=None,
    expected_extracted_files=None,
    expected_tenant_id=None,
    revoked_token_hashes=(),
):
    """Verify full OpenPersonalAgent integrity (39 tables, optional WeChat reconciliation, tokens & blobs)."""
    expected_tid = _validate_backup_tenant_id(expected_tenant_id) if expected_tenant_id is not None else None
    revoked_hashes = set(revoked_token_hashes)
    if any(not isinstance(h, str) or not HEX64_RE.fullmatch(h) for h in revoked_hashes):
        raise BackupError('租户吊销记录格式无效')
    root = real_dir(stage_dir, '恢复暂存目录')
    manifest_raw, _ = read_regular_bytes(root / MANIFEST_NAME, max_bytes=DEFAULT_MAX_MANIFEST_BYTES)
    try:
        manifest = json.loads(manifest_raw.decode('utf-8'))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise BackupError('backup-manifest.json JSON 无效') from exc
    if (
        not isinstance(manifest, dict)
        or manifest.get('version') != 1
        or manifest.get('format') != 'pabak-v1'
        or manifest.get('app') != EXPECTED_APP
        or manifest.get('schema_version') != EXPECTED_SCHEMA_VERSION
        or not isinstance(manifest.get('files'), dict)
        or not isinstance(manifest.get('table_counts'), dict)
    ):
        raise BackupError('backup-manifest.json 结构、应用标识或 schema_version 无效')
    manifest_tid = manifest.get('tenant_id')
    if manifest_tid is not None:
        manifest_tid = _validate_backup_tenant_id(manifest_tid)
    if expected_tid is None:
        if manifest_tid is not None:
            raise BackupError(f'主实例恢复/校验拒绝租户归档（manifest tenant_id={manifest_tid}）')
    else:
        if manifest_tid != expected_tid:
            raise BackupError(f'归档 tenant_id 与期望不匹配（期望 {expected_tid}，manifest 为 {manifest_tid or "主实例"}）')
    wechat_present = manifest.get('wechat_present')
    if type(wechat_present) is not bool:
        raise BackupError('backup-manifest.json 缺少严格布尔字段 wechat_present')
    wechat_scope = manifest.get('wechat_scope')
    if wechat_present:
        if wechat_scope != 'included':
            raise BackupError('wechat_present=true 时 wechat_scope 必须为 included')
    elif wechat_scope not in ('absent', 'remote_excluded'):
        raise BackupError('wechat_present=false 时 wechat_scope 必须为 absent 或 remote_excluded')
    parse_utc(manifest.get('created_at'))
    if expected_created_at is not None and manifest.get('created_at') != expected_created_at:
        raise BackupError('manifest 捕获时间与已认证归档头不一致')

    # Re-inventory disk directly (never trust extracted_files blindly)
    disk_files = {}
    allowed_dirs = {'runtime', 'runtime/inbox-files'}
    if expected_tid is None:
        allowed_dirs.update(('wechat', 'wechat/attachments'))
    for item in root.rglob('*'):
        rel = item.relative_to(root).as_posix()
        if item.is_symlink():
            raise BackupError(f'恢复目录不允许符号链接：{rel}')
        if item.is_dir():
            if rel not in allowed_dirs:
                raise BackupError(f'恢复目录包含非预期子目录：{rel}')
            continue
        if not is_allowed_archive_member(rel, tenant=expected_tid is not None) or not item.is_file():
            raise BackupError(f'恢复目录包含非预期文件：{rel}')
        if rel != MANIFEST_NAME:
            disk_files[rel], _ = sha256_and_size(item)
    if REQUIRED_FILES - disk_files.keys():
        raise BackupError('缺少核心数据库或 runtime/admin.token')
    if disk_files != manifest['files']:
        raise BackupError('恢复文件集合或 SHA-256 与 manifest 不一致')
    if expected_extracted_files is not None and expected_extracted_files != disk_files:
        raise BackupError('解压流统计文件集与落盘文件集不一致')

    # Strict wechat_present consistency with actual archive members
    wechat_disk_members = sorted(f for f in disk_files if f.startswith('wechat/'))
    if wechat_present:
        if WECHAT_STATE_RELPATH not in disk_files:
            raise BackupError('manifest 声明 wechat_present=true 但缺少 wechat/state.json')
    else:
        if wechat_disk_members:
            raise BackupError(f'manifest 声明 wechat_present=false 但归档包含微信文件：{wechat_disk_members[:4]}')

    if expected_tid is not None:
        if wechat_scope != 'absent':
            raise BackupError('租户归档禁止包含微信状态或缓存文件')
        for required in ('runtime/mcp.token', 'runtime/mcp_policy.json'):
            if required not in disk_files:
                raise BackupError(f'租户归档缺少 {required}')
        forbidden_tenant_files = {
            'runtime/harnesses.json', 'runtime/gemini_api.json',
            'runtime/runner.token', 'runtime/metrics.token',
        }
        bad_tf = sorted(forbidden_tenant_files & disk_files.keys())
        if bad_tf:
            raise BackupError(f'租户归档包含禁止的宿主文件：{bad_tf}')

    # Role token checks & pairwise distinctness
    admin_token = _read_role_token(root / 'runtime/admin.token', 'runtime/admin.token')
    role_tokens = {'admin': admin_token}
    if 'runtime/metrics.token' in disk_files:
        metrics_token = _read_role_token(root / 'runtime/metrics.token', 'runtime/metrics.token')
        if hmac.compare_digest(metrics_token, admin_token):
            raise BackupError('runtime/metrics.token 与 runtime/admin.token 冲突')
        role_tokens['metrics'] = metrics_token
    if 'runtime/runner.token' in disk_files:
        runner_token = _read_role_token(root / 'runtime/runner.token', 'runtime/runner.token')
        if hmac.compare_digest(runner_token, admin_token):
            raise BackupError('runtime/runner.token 与 runtime/admin.token 冲突')
        if 'metrics' in role_tokens and hmac.compare_digest(runner_token, role_tokens['metrics']):
            raise BackupError('runtime/runner.token 与 runtime/metrics.token 冲突')
        role_tokens['runner'] = runner_token
    if 'runtime/mcp.token' in disk_files:
        mcp_token = _read_role_token(root / 'runtime/mcp.token', 'runtime/mcp.token')
        for rname, rtok in role_tokens.items():
            if hmac.compare_digest(mcp_token, rtok):
                raise BackupError(f'runtime/mcp.token 与 runtime/{rname}.token 冲突')
        role_tokens['mcp'] = mcp_token
    if revoked_hashes:
        for rname, rtok in role_tokens.items():
            if hashlib.sha256(rtok.encode('utf-8')).hexdigest() in revoked_hashes:
                raise BackupError(f'归档中的 runtime/{rname}.token 已被吊销，拒绝直接恢复旧凭据')

    # Optional runtime config-to-token reference checks (including custom operator-named service tokens!)
    optional_present = sorted(f for f in disk_files if f in RUNTIME_OPTIONAL_FILES)
    referenced_tokens, harness_targets = _staged_service_config(root / 'runtime')
    search_key_rel = _staged_search_key_ref(root / 'runtime')
    if search_key_rel is not None and expected_tid is not None:
        raise BackupError('租户归档禁止包含宿主商业搜索配置')
    all_referenced_tokens = set(referenced_tokens)
    search_key_token = None
    if search_key_rel is not None:
        all_referenced_tokens.add(search_key_rel)
        search_key_token = _verify_search_key_token(root, disk_files, search_key_rel, role_tokens)
    for rel in referenced_tokens:
        if rel != search_key_rel:
            _verify_runtime_token(root, disk_files, rel, role_tokens)

    if 'runtime/mcp_policy.json' in disk_files:
        policy_doc = _read_config_json(root / 'runtime/mcp_policy.json', 32 * 1024)
        _validate_mcp_policy(policy_doc, tenant=expected_tid is not None)
        if expected_tid is not None and policy_doc.get('external_model_target', 'default').strip().lower() != 'default':
            raise BackupError('租户归档的 runtime/mcp_policy.json 禁止指向非 default 模型目标')

    if 'runtime/model.json' in disk_files:
        if expected_tid is not None:
            model_config = _read_config_json(root / 'runtime/model.json', 65536)
            _validate_model_json(model_config, tenant_mode=True)
            if hashlib.sha256(model_config['api_key'].strip().encode()).hexdigest() in revoked_hashes:
                raise BackupError('租户模型凭据与禁用或隔离凭据冲突')
        else:
            mcfg = json.loads(read_regular_bytes(root / 'runtime/model.json', max_bytes=65536)[0].decode('utf-8'))
            _validate_model_json(mcfg, tenant_mode=False)

    # Reject any non-standard file under runtime/ that is NOT explicitly referenced by harnesses.json/gemini_api.json/search_provider.json!
    for rel in disk_files:
        if (rel.startswith('runtime/')
                and rel not in REQUIRED_FILES
                and rel not in RUNTIME_OPTIONAL_FILES
                and INBOX_BLOB_RE.fullmatch(rel) is None
                and rel not in all_referenced_tokens):
            raise BackupError(f'归档包含未在运行配置中引用的非白名单文件：{rel}')

    # Optional WeChat state validation (pure JSON, NEVER instantiate Bridge)
    wstate = None
    acct = None
    if wechat_present:
        wraw, _ = read_regular_bytes(root / WECHAT_STATE_RELPATH, max_bytes=MAX_WECHAT_STATE_BYTES)
        try:
            wstate = json.loads(wraw.decode('utf-8'))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise BackupError('wechat/state.json JSON 损坏') from exc
        acct = wstate.get('account') if isinstance(wstate, dict) else None
        if (
            not isinstance(wstate, dict)
            or wstate.get('version') != 1
            or not isinstance(acct, dict)
            or not all(isinstance(acct.get(k), str) and acct[k] for k in ('bot_token', 'bot_id', 'owner_id', 'baseurl'))
            or not _validate_official_wechat_origin(acct['baseurl'])
            or not all(isinstance(wstate.get(k), dict) for k in ('inbox', 'outbox', 'contexts'))
            or not isinstance(wstate.get('cursor'), str)
        ):
            raise BackupError('wechat/state.json 结构或官方服务域名无效')

    # SQLite closed-copy immutable verification + 39-table schema + owner + device collisions + inbox fingerprints
    db_uri = (root / DB_RELPATH).as_uri() + '?mode=ro&immutable=1'
    mandatory_inbox_count = 0
    imported_verified = 0
    env_secrets_needed = []
    with closing(sqlite3.connect(db_uri, uri=True)) as db:
        db.row_factory = sqlite3.Row
        if [tuple(r) for r in db.execute('PRAGMA integrity_check').fetchall()] != [('ok',)]:
            raise BackupError('SQLite PRAGMA integrity_check 失败')
        if db.execute('PRAGMA foreign_key_check').fetchone() is not None:
            raise BackupError('SQLite PRAGMA foreign_key_check 发现外键损坏')
        uv = db.execute('PRAGMA user_version').fetchone()[0]
        if uv != EXPECTED_SCHEMA_VERSION:
            raise BackupError(f'SQLite schema user_version={uv}，期望 {EXPECTED_SCHEMA_VERSION}')
        owner_row = db.execute("SELECT value FROM meta WHERE key='owner'").fetchone()
        if owner_row is None or owner_row[0] != EXPECTED_OWNER:
            raise BackupError('SQLite 缺少预期属主标识 single-local-owner')
        _check_db_tenant(db, expected_tid)

        table_counts = _collect_table_counts(db)
        _verify_schema(db, table_counts, tenant_mode=expected_tid is not None)
        if (any(type(count) is not int for count in manifest['table_counts'].values())
                or table_counts != manifest['table_counts']):
            raise BackupError('SQLite 表集合或全表行计数与 manifest 不一致')

        # Role tokens must never collide with any paired device token hash
        device_hashes = {r[0] for r in db.execute('SELECT token_hash FROM devices').fetchall()}
        if revoked_hashes and (device_hashes & revoked_hashes):
            raise BackupError('归档中的配对设备凭据已被吊销')
        for rname, rtok in role_tokens.items():
            if hashlib.sha256(rtok.encode('utf-8')).hexdigest() in device_hashes:
                raise BackupError(f'runtime/{rname}.token 与已配对设备令牌冲突')
        if search_key_token is not None and hashlib.sha256(search_key_token.encode('ascii')).hexdigest() in device_hashes:
            raise BackupError('商业搜索密钥与已配对设备令牌冲突')

        # Check the application's SHA-256 fingerprint for every referenced inbox blob.
        rows = db.execute(
            'SELECT id, request_id, fingerprint, source, title, filename, content_type, size, private_file '
            'FROM inbox_entries WHERE private_file IS NOT NULL'
        ).fetchall()
        for row in rows:
            pf = row['private_file']
            if not isinstance(pf, str) or not INBOX_BASENAME_RE.fullmatch(pf):
                raise BackupError(f'inbox_entries.private_file 文件名非法：{pf!r}')
            rel = 'runtime/inbox-files/' + pf
            if rel not in disk_files:
                raise BackupError(f'缺少数据库引用的收件箱附件：{rel}')
            actual_sha, actual_size = sha256_and_size(root / rel)
            if actual_size != row['size']:
                raise BackupError(f'收件箱附件长度不匹配：{pf}')
            if not isinstance(row['fingerprint'], str) or not HEX64_RE.fullmatch(row['fingerprint']):
                raise BackupError(f'收件箱附件缺少有效应用 SHA-256 指纹：{pf}')
            expected_fp = _compute_inbox_fingerprint(
                row['source'], row['title'], row['filename'], row['content_type'], actual_sha
            )
            if expected_fp != row['fingerprint']:
                raise BackupError(f'收件箱附件应用指纹校验失败（可能存在同长度损坏）：{pf}')
            mandatory_inbox_count += 1

        # Reconcile DB WeChat binding with wechat_present / wechat_scope
        wx_bindings = _db_wechat_bindings(db)
        env_secrets_needed = _env_secrets_needed(db, harness_targets)
        if wechat_present:
            if len(wx_bindings) > 1:
                raise BackupError('检测到多个已绑定的微信连接器，单个 wechat/state.json 无法验证全部状态')
            cid, sender = next(iter(wx_bindings.items()), ('wechat', ''))
            if sender and acct['owner_id'] != sender:
                raise BackupError('wechat/state.json 属主与数据库绑定微信身份不一致')
            inbox_receipts = {
                tuple(row) for row in db.execute('SELECT id, request_id, source FROM inbox_entries')
            }
            imported_receipts, pending_files, _ = _extract_wechat_file_receipts(wstate)
            for rec in imported_receipts:
                eid, rid = rec['entry_id'], rec['request_id']
                if not isinstance(eid, str) or not eid or not isinstance(rid, str) or not rid:
                    raise ConsistencyError(f'微信 imported 回执缺少标识（entry={eid!r}, req={rid!r}）')
                source = 'wechat_file' if cid == 'wechat' else 'im_file'
                expected_id = rid if cid == 'wechat' and rid.startswith('wechat-file-') else f'im-{cid}-{rid}'
                if (eid, expected_id, source) not in inbox_receipts:
                    raise ConsistencyError(
                        f'微信 imported 回执在恢复数据库中缺失对应 inbox_entries 行（entry={eid!r}, req={rid!r}）'
                    )
                imported_verified += 1
        else:
            pending_files = []
            if wx_bindings and expected_tid is None and wechat_scope != 'remote_excluded':
                raise BackupError('数据库存在已绑定的微信连接器，但归档未包含微信状态且未标记 remote_excluded')

    pending_cached = 0
    cdn_dependent = []
    if wechat_present:
        for pfile in pending_files:
            rid = pfile.get('request_id')
            if not isinstance(rid, str) or not rid:
                continue
            cache_rel = 'wechat/attachments/' + _cache_filename_for_request(rid)
            if cache_rel in disk_files:
                if isinstance(pfile.get('sha256'), str) and pfile['sha256']:
                    if disk_files[cache_rel] != pfile['sha256']:
                        raise BackupError(f'待重试缓存文件 SHA-256 与 wechat/state.json 不一致：{cache_rel}')
                pending_cached += 1
            else:
                cdn_dependent.append(rid)

    result = {
        'ok': True,
        'created_at': manifest['created_at'],
        'wechat_present': wechat_present,
        'wechat_scope': wechat_scope,
        'file_count': len(disk_files),
        'table_count': len(table_counts),
        'table_counts': table_counts,
        'mandatory_inbox_files': mandatory_inbox_count,
        'imported_receipts_verified': imported_verified,
        'pending_with_local_cache': pending_cached,
        'pending_cdn_dependent_count': len(cdn_dependent),
        'pending_cdn_dependent': cdn_dependent,
        'optional_configs': optional_present,
        'referenced_service_tokens': sorted(referenced_tokens),
        'env_secrets_to_reprovision': env_secrets_needed,
    }
    if expected_tid is not None:
        result['tenant_id'] = expected_tid
    return result


# ---------------------------------------------------------------------------
# Hot consistent online capture (zero container downtime, WAL-safe)
# ---------------------------------------------------------------------------
def _estimate_source_bytes(runtime_dir, wechat_dir=None):
    total = 0
    for base in (runtime_dir, wechat_dir):
        if base is None:
            continue
        for p in base.rglob('*'):
            if p.is_symlink():
                continue
            try:
                st = os.lstat(p)
            except OSError:
                continue
            if stat.S_ISREG(st.st_mode):
                total += st.st_size
    return total


def _copy_private_regular(src_path, dst_path, *, service_token=False, require_private_single_link=False):
    fd, st = open_regular_nofollow(src_path)
    with os.fdopen(fd, 'rb') as reader:
        if (service_token or require_private_single_link) and st.st_nlink != 1:
            raise BackupError(f'服务配置或令牌文件不能有其他硬链接：{src_path}')
        if require_private_single_link and os.name != 'nt' and stat.S_IMODE(st.st_mode) != 0o600:
            raise BackupError(f'文件权限必须严格为 0600：{src_path}')
        dst = Path(dst_path)
        dst.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
        os.chmod(dst.parent, 0o700)
        with os.fdopen(os.open(dst, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), 'wb') as writer:
            os.fchmod(writer.fileno(), 0o600)
            shutil.copyfileobj(reader, writer, length=256 * 1024)


def _stat_sig(st):
    return (st.st_dev, st.st_ino, st.st_mtime_ns, st.st_size)


def _tenant_archive_signatures(directory):
    signatures = {}
    for rel in TENANT_CONFIG_ARCHIVE_FILES:
        path = directory / Path(rel).name
        try:
            info = os.lstat(path)
        except FileNotFoundError:
            continue
        if not stat.S_ISREG(info.st_mode):
            raise BackupError(f'{path.name} 必须是普通文件')
        signatures[rel] = _stat_sig(info)
    return signatures


def _wechat_dir_snapshot_sig(wechat_dir):
    """Capture a lightweight directory + file metadata signature to detect mutation across the WAL pin."""
    sig = []
    entries = sorted(os.listdir(wechat_dir))
    for name in entries:
        p = wechat_dir / name
        st = os.lstat(p)
        sig.append((name, st.st_mode, st.st_ino, st.st_mtime_ns, st.st_size))
    att_dir = wechat_dir / 'attachments'
    if att_dir.exists() or att_dir.is_symlink():
        if att_dir.is_symlink() or not att_dir.is_dir():
            raise BackupError(f'微信附件缓存目录无效或为符号链接：{att_dir}')
        for name in sorted(os.listdir(att_dir)):
            p = att_dir / name
            st = os.lstat(p)
            sig.append(('attachments/' + name, st.st_mode, st.st_ino, st.st_mtime_ns, st.st_size))
    return tuple(sig)


def _resolve_wechat_capture_dir(wechat_dir, *, explicit=False):
    """Validate optional wechat_dir. Fails closed on symlinks, unreadable dirs, or orphan cache without state.json."""
    if wechat_dir is None:
        return None
    p = Path(wechat_dir).expanduser()
    if p.is_symlink():
        raise BackupError(f'wechat 目录不能是符号链接：{p}')
    if not p.exists():
        if explicit:
            raise BackupError(f'指定的 wechat 目录不存在：{p}')
        return None
    if not p.is_dir():
        raise BackupError(f'wechat 路径不是普通目录：{p}')
    try:
        entries = list(os.listdir(p))
    except OSError as exc:
        raise BackupError(f'wechat 目录不可读：{p}') from exc
    state_file = p / 'state.json'
    if state_file.is_symlink():
        raise BackupError(f'wechat/state.json 不能是符号链接：{state_file}')
    if state_file.exists():
        return p.resolve()
    if explicit:
        raise BackupError(f'指定的 wechat 目录缺少 state.json：{p}')
    # Reject orphan attachments or stray files when state.json is missing!
    for name in entries:
        child = p / name
        if child.is_symlink():
            raise BackupError(f'wechat 目录包含非法符号链接：{child}')
        if child.is_file():
            raise BackupError(f'wechat 目录缺少 state.json 但存在孤立文件：{name}')
        if child.is_dir():
            try:
                sub = list(os.listdir(child))
            except OSError as exc:
                raise BackupError(f'wechat 子目录不可读：{child}') from exc
            if sub:
                raise BackupError(f'wechat 目录缺少 state.json 但存在孤立缓存：{name}')
    return None


def capture_hot_consistent_stage(
    runtime_dir,
    wechat_dir,
    stage_parent,
    *,
    wechat_explicit=False,
    allow_remote_wechat=False,
    tenant_id=None,
    created_at=None,
    timeout_s=DEFAULT_CAPTURE_TIMEOUT_S,
    max_retries=DEFAULT_CONSISTENCY_RETRIES,
    min_free_bytes=None,
    update_lock_path=DEFAULT_UPDATE_LOCK,
    backup_pages=100,
    backup_sleep=0.02,
    _on_after_pin_hook=None,
):
    """Capture a consistent hot WAL SQLite + optional WeChat state + attachments snapshot."""
    expected_tid = _validate_backup_tenant_id(tenant_id) if tenant_id is not None else None
    runtime = real_dir(runtime_dir, 'runtime 目录')
    if expected_tid is not None:
        if wechat_explicit or wechat_dir is not None or allow_remote_wechat:
            raise BackupError('租户模式备份不支持微信状态目录')
        _check_not_overlapping(runtime, _tenant_owner_roots(expected_tid), '租户 runtime 目录')
        wechat = None
        sibling_wechat = runtime.parent / 'wechat'
        sibling_config_cand = runtime.parent / 'config'
        if sibling_config_cand.is_symlink():
            raise BackupError('租户 config 目录不能是符号链接')
        sibling_config = real_dir(sibling_config_cand, '租户 config 目录') if sibling_config_cand.exists() else None
        if sibling_config is not None:
            _check_not_overlapping(sibling_config, _tenant_owner_roots(expected_tid), '租户 config 目录')
            _check_not_overlapping(sibling_config, (runtime,), '租户 config 目录')
    else:
        wechat = _resolve_wechat_capture_dir(wechat_dir, explicit=wechat_explicit)
        sibling_wechat = None
        sibling_config = None
    forbidden = tuple(
        p for p in (runtime, sibling_config, wechat, sibling_wechat, REPO_ROOT, *_tenant_owner_roots(expected_tid), *_billing_roots(runtime, expected_tid))
        if p is not None
    )
    for path in (runtime, sibling_config, wechat, stage_parent):
        if path is not None:
            _check_backup_markers(path, expected_tid)
    _check_not_overlapping(stage_parent, forbidden, '备份暂存目录')
    sparent = ensure_private_dir(stage_parent)

    deadline = time.monotonic() + float(timeout_s)

    def _check_deadline(stage_name):
        if time.monotonic() > deadline:
            raise BackupError(f'热备份在阶段 {stage_name} 超过时间上限（{timeout_s:.1f}s）')

    @contextmanager
    def _maybe_update_lock():
        if update_lock_path is None:
            yield
            return
        with exclusive_lock(update_lock_path, blocking=True, deadline=deadline, label='部署更新锁'):
            yield

    with _maybe_update_lock():
        _check_deadline('disk_check')
        src_bytes = _estimate_source_bytes(runtime, wechat)
        required_free = (
            int(min_free_bytes)
            if min_free_bytes is not None
            else max(64 * 1024 * 1024, src_bytes * 3 + 64 * 1024 * 1024)
        )
        free_bytes = shutil.disk_usage(sparent).free
        if free_bytes < required_free:
            raise BackupError(
                f'可用磁盘空间不足（可用 {free_bytes // (1024 * 1024)} MiB < 需要 {required_free // (1024 * 1024)} MiB）'
            )

        last_err = None
        for attempt in range(1, int(max_retries) + 1):
            _check_deadline(f'attempt_{attempt}')
            attempt_dir = Path(tempfile.mkdtemp(prefix='.pa-backup-stage-', dir=str(sparent)))
            os.chmod(attempt_dir, 0o700)
            try:
                capture_dt = created_at or utc_now()
                # Pin control-plane file stat signatures before WAL snapshot so concurrent rotation triggers retry.
                cfg_source = sibling_config if (expected_tid is not None and sibling_config is not None) else runtime
                if expected_tid is not None and sibling_config is not None:
                    for cname in sorted(TENANT_CONTROL_FILE_NAMES):
                        rt_shadow = runtime / cname
                        if os.path.lexists(rt_shadow):
                            cfg_path = sibling_config / cname
                            if not os.path.lexists(cfg_path):
                                raise BackupError(f'租户可写 runtime 包含未迁移的控制面文件：{cname}')
                            rt_fd, _ = open_regular_nofollow(rt_shadow, max_bytes=32 * 1024)
                            with os.fdopen(rt_fd, 'rb') as f_rt:
                                rt_bytes = f_rt.read(32 * 1024 + 1)
                            cfg_fd, _ = open_regular_nofollow(cfg_path, max_bytes=32 * 1024)
                            with os.fdopen(cfg_fd, 'rb') as f_cfg:
                                cfg_bytes = f_cfg.read(32 * 1024 + 1)
                            if rt_bytes != cfg_bytes:
                                raise BackupError(f'租户 config 与 runtime 中的 {cname} 内容不一致，拒绝备份')
                cfg_sigs_before = _tenant_archive_signatures(cfg_source) if expected_tid is not None else None
                wfd = -1
                wbytes = None
                st1 = None
                wdir_sig1 = None
                wechat = _resolve_wechat_capture_dir(wechat_dir, explicit=wechat_explicit)
                wechat_state_path = (wechat / 'state.json') if wechat is not None else None
                try:
                    if wechat is not None:
                        # Step A: Open & HOLD one exact generation fd of wechat/state.json across WAL pin
                        wdir_sig1 = _wechat_dir_snapshot_sig(wechat)
                        wfd, wst1 = open_regular_nofollow(wechat_state_path, max_bytes=MAX_WECHAT_STATE_BYTES)
                        wbytes = bytearray()
                        while True:
                            _check_deadline('wechat_read')
                            read_size = min(256 * 1024, MAX_WECHAT_STATE_BYTES + 1 - len(wbytes))
                            piece = os.pread(wfd, read_size, len(wbytes))
                            if not piece:
                                break
                            wbytes.extend(piece)
                            if len(wbytes) > MAX_WECHAT_STATE_BYTES:
                                raise BackupError('wechat/state.json 超过读取上限')
                        st1 = _stat_sig(wst1)
                        try:
                            wstate = json.loads(wbytes.decode('utf-8'))
                        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                            raise BackupError('wechat/state.json JSON 损坏') from exc

                        # Step B: Pin existing retry attachment bytes for pending items BEFORE DB snapshot
                        _, _, pending_cache_ids = _extract_wechat_file_receipts(wstate)
                        cache_dir = wechat / 'attachments'
                        pinned_cache = set()
                        if cache_dir.exists() or cache_dir.is_symlink():
                            cache_real = real_dir(cache_dir, '微信附件缓存目录')
                            for rid in pending_cache_ids:
                                cname = _cache_filename_for_request(rid)
                                cpath = cache_real / cname
                                try:
                                    _copy_private_regular(cpath, attempt_dir / 'wechat/attachments' / cname)
                                    pinned_cache.add(cname)
                                except FileNotFoundError:
                                    pass
                            for cfile in sorted(cache_real.glob('*.bin')):
                                if cfile.name in pinned_cache:
                                    continue
                                if WECHAT_CACHE_RE.fullmatch('wechat/attachments/' + cfile.name) is None:
                                    raise BackupError(f'微信缓存包含非法文件名：{cfile.name}')
                                try:
                                    _copy_private_regular(cfile, attempt_dir / 'wechat/attachments' / cfile.name)
                                    pinned_cache.add(cfile.name)
                                except FileNotFoundError:
                                    pass

                    # Step C: Open live SQLite in WAL-safe mode=ro + real read to pin the WAL snapshot!
                    db_src_path = runtime / 'state.sqlite3'
                    db_chk_fd, _ = open_regular_nofollow(db_src_path)
                    os.close(db_chk_fd)
                    db_uri = db_src_path.as_uri() + '?mode=ro'
                    (attempt_dir / 'runtime').mkdir(mode=0o700, exist_ok=True)
                    dst_db_path = attempt_dir / DB_RELPATH
                    remaining_s = max(0.2, deadline - time.monotonic())
                    with closing(sqlite3.connect(db_uri, uri=True, timeout=min(5.0, remaining_s), isolation_level=None)) as src_db:
                        src_db.execute('BEGIN DEFERRED')
                        _check_db_tenant(src_db, expected_tid)
                        if _on_after_pin_hook is not None:
                            _on_after_pin_hook(attempt)

                        # Step D: Confirm wechat/state.json and attachments stayed unchanged across WAL pin
                        if _resolve_wechat_capture_dir(wechat_dir, explicit=wechat_explicit) != wechat:
                            raise ConsistencyError('微信状态目录在快照锚定窗口内发生变化，重试一致性捕获')
                        if wechat is not None:
                            if wechat_state_path.is_symlink():
                                raise BackupError('wechat/state.json 不能是符号链接')
                            wst2 = os.lstat(wechat_state_path)
                            if not stat.S_ISREG(wst2.st_mode):
                                raise BackupError('wechat/state.json 不是普通文件')
                            if _stat_sig(wst2) != st1 or _wechat_dir_snapshot_sig(wechat) != wdir_sig1:
                                raise ConsistencyError('wechat 目录或 state.json 在快照锚定窗口内发生变化，重试一致性捕获')

                        # Step E: Copy from the SAME pinned read connection with bounded monotonic deadline
                        def _progress(_status, _remaining, _total):
                            _check_deadline('sqlite_backup_step')

                        with closing(sqlite3.connect(str(dst_db_path))) as dst_db:
                            src_db.backup(dst_db, pages=int(backup_pages), progress=_progress, sleep=float(backup_sleep))
                            dst_db.execute('PRAGMA journal_mode=DELETE')
                            dst_db.commit()
                        src_db.execute('COMMIT')
                finally:
                    if wfd >= 0:
                        os.close(wfd)
                os.chmod(dst_db_path, 0o600)

                # Step F: Write exact pinned wechat/state.json bytes when WeChat is in scope
                include_wechat = wechat is not None
                if include_wechat:
                    (attempt_dir / 'wechat').mkdir(mode=0o700, exist_ok=True)
                    atomic_write_private(attempt_dir / WECHAT_STATE_RELPATH, wbytes, mode=0o600)

                # Copy admin.token, known optional runtime files, and validated referenced custom service tokens.
                # For migrated split-layout tenants, read control-plane files from sibling config/ while
                # preserving PABAK01 logical archive member names (`runtime/admin.token`, etc.).
                _copy_private_regular(cfg_source / 'admin.token', attempt_dir / 'runtime/admin.token')
                for rel in sorted(RUNTIME_OPTIONAL_FILES):
                    name = Path(rel).name
                    src_base = cfg_source if (expected_tid is not None and rel in TENANT_CONFIG_ARCHIVE_FILES) else runtime
                    src_opt = src_base / name
                    if expected_tid is not None and rel in TENANT_FORBIDDEN_FILES:
                        if os.path.lexists(runtime / name) or (sibling_config is not None and os.path.lexists(sibling_config / name)):
                            raise BackupError(f'租户目录包含禁止的宿主文件：{rel}')
                        continue
                    if os.path.lexists(src_opt):
                        _copy_private_regular(
                            src_opt,
                            attempt_dir / rel,
                            require_private_single_link=(rel == 'runtime/search_provider.json'),
                        )
                if cfg_sigs_before is not None and _tenant_archive_signatures(cfg_source) != cfg_sigs_before:
                    raise ConsistencyError('租户凭据或策略在快照窗口内发生轮换，重试一致性捕获')
                referenced_service_tokens, harness_targets = _staged_service_config(attempt_dir / 'runtime')
                search_key_rel = _staged_search_key_ref(attempt_dir / 'runtime')
                if search_key_rel is not None and expected_tid is not None:
                    raise BackupError('租户备份禁止包含宿主商业搜索配置')
                copied_tokens = set()
                for rel in referenced_service_tokens:
                    strict = (rel == search_key_rel)
                    try:
                        _copy_private_regular(
                            runtime / Path(rel).name,
                            attempt_dir / rel,
                            service_token=True,
                            require_private_single_link=strict,
                        )
                    except FileNotFoundError as exc:
                        raise BackupError(f'运行配置引用的服务令牌文件不存在：{rel}') from exc
                    copied_tokens.add(rel)
                if search_key_rel is not None and search_key_rel not in copied_tokens:
                    try:
                        _copy_private_regular(
                            runtime / Path(search_key_rel).name,
                            attempt_dir / search_key_rel,
                            service_token=True,
                            require_private_single_link=True,
                        )
                    except FileNotFoundError as exc:
                        raise BackupError(f'商业搜索配置引用的密钥文件不存在：{search_key_rel}') from exc

                # Inspect staged DB: table counts, tenant identity, inbox blobs, and WeChat scope reconciliation!
                with closing(sqlite3.connect(dst_db_path.as_uri() + '?mode=ro&immutable=1', uri=True)) as staged_ro:
                    table_counts = _collect_table_counts(staged_ro)
                    wx_bindings = _db_wechat_bindings(staged_ro)
                    env_secrets_needed = _env_secrets_needed(staged_ro, harness_targets)
                    inbox_rows = staged_ro.execute(
                        'SELECT private_file FROM inbox_entries WHERE private_file IS NOT NULL'
                    ).fetchall()

                if include_wechat:
                    wechat_scope = 'included'
                elif expected_tid is not None:
                    # Tenant backups intentionally capture runtime only (never sibling wechat/ credentials).
                    wechat_scope = 'absent'
                elif wx_bindings:
                    if not allow_remote_wechat:
                        raise BackupError(
                            '数据库存在已绑定的微信连接器，但未挂载或缺少 wechat/state.json；'
                            '若微信桥运行在独立主机，请显式传入 --allow-remote-wechat'
                        )
                    wechat_scope = 'remote_excluded'
                else:
                    wechat_scope = 'absent'

                if inbox_rows:
                    inbox_src_dir = real_dir(runtime / 'inbox-files', '收件箱附件目录')
                    for (pf,) in inbox_rows:
                        if not isinstance(pf, str) or not INBOX_BASENAME_RE.fullmatch(pf):
                            raise BackupError(f'收件箱附件路径非法：{pf!r}')
                        _copy_private_regular(inbox_src_dir / pf, attempt_dir / 'runtime/inbox-files' / pf)

                # Build file inventory & manifest
                file_hashes = {}
                for item in sorted(attempt_dir.rglob('*')):
                    if item.is_file():
                        rel = item.relative_to(attempt_dir).as_posix()
                        file_hashes[rel], _ = sha256_and_size(item)

                manifest = {
                    'version': 1,
                    'format': 'pabak-v1',
                    'app': EXPECTED_APP,
                    'schema_version': EXPECTED_SCHEMA_VERSION,
                    'created_at': format_utc(capture_dt),
                    'wechat_present': include_wechat,
                    'wechat_scope': wechat_scope,
                    'files': file_hashes,
                    'table_counts': table_counts,
                    'referenced_service_tokens': referenced_service_tokens,
                    'env_secrets_to_reprovision': env_secrets_needed,
                }
                if expected_tid is not None:
                    manifest['tenant_id'] = expected_tid
                manifest_bytes = json.dumps(manifest, sort_keys=True, separators=(',', ':')).encode('utf-8')
                atomic_write_private(attempt_dir / MANIFEST_NAME, manifest_bytes, mode=0o600)

                # Step G: Verify full staged state INCLUDING 39-table schema, tokens, inbox fingerprints & receipts!
                verify_report = verify_staged_state(
                    attempt_dir,
                    expected_created_at=manifest['created_at'],
                    expected_tenant_id=expected_tid,
                )
                return attempt_dir, capture_dt, manifest, verify_report
            except ConsistencyError as exc:
                last_err = exc
                shutil.rmtree(attempt_dir, ignore_errors=True)
                if attempt < int(max_retries):
                    _check_deadline('consistency_backoff')
                    time.sleep(min(0.1 * attempt, max(0.01, deadline - time.monotonic())))
                    continue
                raise ConsistencyError(f'连续 {max_retries} 次未能捕获一致的 SQLite/WeChat 状态：{exc}') from exc
            except BaseException:
                shutil.rmtree(attempt_dir, ignore_errors=True)
                raise

        raise ConsistencyError(f'一致性捕获失败：{last_err}')


# ---------------------------------------------------------------------------
# Pure-Python stdlib AWS SigV4 S3 Client (AWS S3 / Lightsail / Cloudflare R2)
# ---------------------------------------------------------------------------
def aws_quote(value, *, safe=''):
    return quote(str(value).encode('utf-8'), safe=safe)


def build_canonical_query(params):
    if not params:
        return ''
    encoded = sorted((aws_quote(k, safe=''), aws_quote(v, safe='')) for k, v in params)
    return '&'.join(f'{k}={v}' for k, v in encoded)


def sign_v4(
    method,
    canonical_uri,
    canonical_query,
    headers,
    payload_sha256,
    *,
    access_key,
    secret_key,
    region,
    amz_dt,
    service='s3',
):
    """Compute AWS Signature Version 4 Authorization header and canonical request artifacts."""
    date_stamp = amz_dt[:8]
    norm_headers = {}
    for k, v in headers.items():
        lk = k.lower().strip()
        lv = re.sub(r'[ \t]+', ' ', str(v).strip())
        norm_headers[lk] = lv
    sorted_keys = sorted(norm_headers.keys())
    canonical_headers = ''.join(f'{k}:{norm_headers[k]}\n' for k in sorted_keys)
    signed_headers = ';'.join(sorted_keys)
    canonical_request = '\n'.join([
        method.upper(),
        canonical_uri,
        canonical_query,
        canonical_headers,
        signed_headers,
        payload_sha256,
    ])
    credential_scope = f'{date_stamp}/{region}/{service}/aws4_request'
    string_to_sign = '\n'.join([
        'AWS4-HMAC-SHA256',
        amz_dt,
        credential_scope,
        hashlib.sha256(canonical_request.encode('utf-8')).hexdigest(),
    ])

    def _hmac(key, msg):
        return hmac.new(key, msg.encode('utf-8'), hashlib.sha256).digest()

    k_date = _hmac(('AWS4' + secret_key).encode('utf-8'), date_stamp)
    k_region = _hmac(k_date, region)
    k_service = _hmac(k_region, service)
    k_signing = _hmac(k_service, 'aws4_request')
    signature = hmac.new(k_signing, string_to_sign.encode('utf-8'), hashlib.sha256).hexdigest()
    auth_header = (
        f'AWS4-HMAC-SHA256 Credential={access_key}/{credential_scope}, '
        f'SignedHeaders={signed_headers}, Signature={signature}'
    )
    return {
        'authorization': auth_header,
        'signature': signature,
        'canonical_request': canonical_request,
        'string_to_sign': string_to_sign,
        'signed_headers': signed_headers,
    }


def load_s3_config(path, *, forbidden_roots=(), allow_insecure_loopback_for_test=False):
    raw = open_strict_private_file(path, forbidden_roots=forbidden_roots, max_bytes=32768, label='S3 配置')
    try:
        cfg = json.loads(raw.decode('utf-8'))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise BackupError('S3 配置文件 JSON 格式损坏') from exc
    if not isinstance(cfg, dict):
        raise BackupError('S3 配置必须是 JSON 对象')
    for req in ('endpoint', 'region', 'bucket', 'access_key_id', 'secret_access_key'):
        val = cfg.get(req)
        if not isinstance(val, str) or not val.strip():
            raise BackupError(f'S3 配置缺少必填字段：{req}')
    endpoint = cfg['endpoint'].strip().rstrip('/')
    parsed = urlsplit(endpoint)
    host = (parsed.hostname or '').lower()
    if not host or parsed.username or parsed.password or parsed.query or parsed.fragment or parsed.path not in ('', '/'):
        raise BackupError('S3 endpoint URL 格式非法')
    if parsed.scheme == 'https':
        pass
    elif parsed.scheme == 'http' and allow_insecure_loopback_for_test and host in ('127.0.0.1', 'localhost', '::1'):
        pass
    else:
        raise BackupError('S3 endpoint 必须使用 HTTPS')
    region = cfg['region'].strip()
    if not REGION_RE.fullmatch(region):
        raise BackupError(f'S3 region 格式非法：{region!r}')
    bucket = cfg['bucket'].strip()
    if not BUCKET_RE.fullmatch(bucket):
        raise BackupError(f'S3 bucket 名称非法：{bucket!r}')
    prefix_raw = str(cfg.get('prefix') or '').strip()
    if '\x00' in prefix_raw or '\\' in prefix_raw or prefix_raw.startswith('/'):
        raise BackupError('S3 prefix 格式非法')
    prefix_parts = [p for p in prefix_raw.split('/') if p]
    if any(p in ('.', '..') for p in prefix_parts):
        raise BackupError('S3 prefix 不允许包含路径遍历段')
    prefix = ('/'.join(prefix_parts) + '/') if prefix_parts else ''
    path_style = bool(cfg.get('path_style', False))
    session_token = str(cfg.get('session_token') or '').strip()
    return {
        'endpoint': endpoint,
        'scheme': parsed.scheme,
        'host': host,
        'port': parsed.port,
        'region': region,
        'bucket': bucket,
        'prefix': prefix,
        'access_key_id': cfg['access_key_id'].strip(),
        'secret_access_key': cfg['secret_access_key'].strip(),
        'session_token': session_token,
        'path_style': path_style,
    }


def _parse_s3_error_code(body_bytes):
    if not body_bytes or len(body_bytes) > 64 * 1024:
        return ''
    if b'<!DOCTYPE' in body_bytes or b'<!ENTITY' in body_bytes:
        return ''
    try:
        root = ET.fromstring(body_bytes)
    except ET.ParseError:
        return ''
    for child in root:
        tag = child.tag.rsplit('}', 1)[-1]
        if tag == 'Code' and child.text:
            return child.text.strip()
    return ''


def _classify_s3_http_error(status, body_bytes):
    code = _parse_s3_error_code(body_bytes)
    if code == 'RequestTimeTooSkewed':
        return S3Error('clock_skew', 'S3 拒绝请求：主机时钟偏差过大（RequestTimeTooSkewed）', retryable=False, status=status)
    if code in ('AuthorizationHeaderMalformed', 'PermanentRedirect', 'IllegalLocationConstraintException', 'BadDigest'):
        return S3Error('wrong_region_or_endpoint', f'S3 区域/端点或校验错误（{code}）', retryable=False, status=status)
    if code in ('InvalidAccessKeyId', 'SignatureDoesNotMatch', 'AccessDenied', 'ExpiredToken') or status in (401, 403):
        return S3Error('auth_rejected', f'S3 凭据或权限被拒绝（HTTP {status} {code}）'.strip(), retryable=False, status=status)
    if status in (301, 302, 303, 307, 308):
        return S3Error('redirect_rejected', f'S3 返回未授权重定向（HTTP {status}），已拒绝跟随', retryable=False, status=status)
    retryable = status in (408, 429, 500, 502, 503, 504)
    return S3Error(code or f'http_{status}', f'S3 请求失败（HTTP {status} {code}）'.strip(), retryable=retryable, status=status)


def parse_list_objects_v2_xml(xml_bytes, *, max_xml_bytes=2 * 1024 * 1024):
    """Strictly parse bounded, namespaced S3 ListObjectsV2 XML; reject malformed 200 responses."""
    if not xml_bytes or len(xml_bytes) > max_xml_bytes:
        raise S3ListingIncompleteError('xml_bounds', 'ListObjectsV2 XML 为空或超过体积上限')
    if b'<!DOCTYPE' in xml_bytes or b'<!ENTITY' in xml_bytes:
        raise S3ListingIncompleteError('xml_dtd_rejected', 'ListObjectsV2 XML 包含非法 DTD/ENTITY 声明')
    try:
        root = ET.fromstring(xml_bytes)
    except ET.ParseError as exc:
        raise S3ListingIncompleteError('xml_malformed', f'ListObjectsV2 XML 解析失败：{exc}') from exc
    if root.tag.startswith('{'):
        ns, local = root.tag[1:].split('}', 1)
        if ns != 'http://s3.amazonaws.com/doc/2006-03-01/':
            raise S3ListingIncompleteError('xml_namespace', f'非预期 ListObjectsV2 XML 命名空间：{ns}')
    else:
        local = root.tag
    if local != 'ListBucketResult':
        raise S3ListingIncompleteError('xml_root', f'非预期 ListObjectsV2 根元素：{local}')

    is_truncated_raw = None
    next_token = None
    entries = []
    for child in root:
        tag = child.tag.rsplit('}', 1)[-1]
        if tag == 'IsTruncated':
            is_truncated_raw = (child.text or '').strip()
        elif tag == 'NextContinuationToken':
            next_token = child.text or ''
        elif tag == 'Contents':
            key = None
            size = None
            last_mod = ''
            for item in child:
                itag = item.tag.rsplit('}', 1)[-1]
                if itag == 'Key':
                    key = item.text or ''
                elif itag == 'Size':
                    try:
                        size = int((item.text or '').strip())
                    except ValueError as exc:
                        raise S3ListingIncompleteError('xml_size', 'ListObjectsV2 Size 非整数') from exc
                elif itag == 'LastModified':
                    last_mod = (item.text or '').strip()
            if key is None or size is None or size < 0:
                raise S3ListingIncompleteError('xml_contents', 'ListObjectsV2 Contents 缺少 Key 或 Size')
            entries.append({'key': key, 'size': size, 'last_modified': last_mod})

    if is_truncated_raw not in ('true', 'false'):
        raise S3ListingIncompleteError('xml_truncated_invalid', f'ListObjectsV2 IsTruncated 无效：{is_truncated_raw!r}')
    is_truncated = (is_truncated_raw == 'true')
    if is_truncated and not next_token:
        raise S3ListingIncompleteError('xml_missing_token', 'ListObjectsV2 IsTruncated=true 但缺少 NextContinuationToken')
    return entries, is_truncated, next_token


class S3Client:
    """Minimal, strict pure-Python AWS SigV4 S3 client (supports AWS S3, Lightsail, Cloudflare R2)."""

    def __init__(
        self,
        config,
        *,
        timeout_s=30.0,
        max_retries=3,
        clock=utc_now,
        sleep_fn=time.sleep,
        ssl_context=None,
        allow_insecure_loopback_for_test=False,
        connection_factory=None,
        max_archive_bytes=DEFAULT_MAX_ARCHIVE_BYTES,
    ):
        self.cfg = dict(config)
        self.timeout_s = float(timeout_s)
        self.max_retries = max(1, int(max_retries))
        self.clock = clock
        self.sleep_fn = sleep_fn
        self.ssl_context = ssl_context or ssl.create_default_context()
        self.allow_insecure_loopback_for_test = bool(allow_insecure_loopback_for_test)
        self.connection_factory = connection_factory
        self.max_archive_bytes = int(max_archive_bytes)

    def _target(self, key='', query_params=()):
        scheme = self.cfg['scheme']
        base_host = self.cfg['host']
        port = self.cfg['port']
        bucket = self.cfg['bucket']
        default_port = 443 if scheme == 'https' else 80
        effective_port = port or default_port

        if self.cfg['path_style']:
            connect_host = base_host
            host_header = base_host if effective_port == default_port else f'{base_host}:{effective_port}'
            encoded_bucket = aws_quote(bucket, safe='')
            if key:
                canonical_uri = f'/{encoded_bucket}/{aws_quote(key, safe="/")}'
            else:
                canonical_uri = f'/{encoded_bucket}'
        else:
            connect_host = f'{bucket}.{base_host}'
            host_header = connect_host if effective_port == default_port else f'{connect_host}:{effective_port}'
            canonical_uri = '/' + aws_quote(key, safe='/') if key else '/'

        canonical_query = build_canonical_query(query_params)
        wire_target = canonical_uri + (('?' + canonical_query) if canonical_query else '')
        return scheme, connect_host, effective_port, host_header, canonical_uri, canonical_query, wire_target

    def _open_conn(self, scheme, connect_host, effective_port):
        if self.connection_factory is not None:
            return self.connection_factory(scheme, connect_host, effective_port, self.timeout_s)
        if scheme == 'https':
            return http.client.HTTPSConnection(
                connect_host, effective_port, timeout=self.timeout_s, context=self.ssl_context
            )
        if self.allow_insecure_loopback_for_test and connect_host in ('127.0.0.1', 'localhost', '::1'):
            return http.client.HTTPConnection(connect_host, effective_port, timeout=self.timeout_s)
        raise S3Error('insecure_scheme', '禁止非回环明文 HTTP 访问对象存储')

    def _request_once(self, method, *, key='', query_params=(), extra_headers=None,
                      payload_sha256=EMPTY_SHA256, body_file=None, body_size=0, stream_consumer=None):
        scheme, connect_host, port, host_hdr, canonical_uri, canonical_query, wire_target = self._target(
            key=key, query_params=query_params
        )
        amz_dt = self.clock().astimezone(timezone.utc).strftime('%Y%m%dT%H%M%SZ')
        sign_headers = {
            'host': host_hdr,
            'x-amz-content-sha256': payload_sha256,
            'x-amz-date': amz_dt,
        }
        if self.cfg.get('session_token'):
            sign_headers['x-amz-security-token'] = self.cfg['session_token']
        if extra_headers:
            for k, v in extra_headers.items():
                sign_headers[k.lower()] = v
        signed = sign_v4(
            method, canonical_uri, canonical_query, sign_headers, payload_sha256,
            access_key=self.cfg['access_key_id'],
            secret_key=self.cfg['secret_access_key'],
            region=self.cfg['region'],
            amz_dt=amz_dt,
        )
        wire_headers = dict(sign_headers)
        wire_headers['authorization'] = signed['authorization']
        if body_file is not None:
            wire_headers['content-length'] = str(body_size)

        conn = self._open_conn(scheme, connect_host, port)
        try:
            conn.putrequest(method.upper(), wire_target, skip_host=True, skip_accept_encoding=True)
            for k, v in wire_headers.items():
                conn.putheader(k, v)
            conn.endheaders()
            if body_file is not None:
                body_file.seek(0)
                sent = 0
                while True:
                    chunk = body_file.read(64 * 1024)
                    if not chunk:
                        break
                    conn.send(chunk)
                    sent += len(chunk)
                if sent != body_size:
                    raise S3Error('short_local_read', '上传文件长度在读取期间发生变化')
            resp = conn.getresponse()
            status = resp.status
            if status in (301, 302, 303, 307, 308):
                resp.read(4096)
                raise S3Error('redirect_rejected', f'S3 返回重定向 HTTP {status}，已拒绝跟随', status=status)
            if stream_consumer is not None and 200 <= status < 300:
                result = stream_consumer(resp)
                return status, result
            body = resp.read(2 * 1024 * 1024 + 1)
            if not 200 <= status < 300:
                raise _classify_s3_http_error(status, body)
            return status, body
        except (OSError, http.client.HTTPException) as exc:
            raise S3Error('transport', f'S3 网络传输错误：{exc}', retryable=True) from exc
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def _head_exists(self, key):
        for attempt in range(self.max_retries):
            try:
                self._request_once('HEAD', key=key)
                return True
            except S3Error as exc:
                if exc.status == 404 or exc.code == 'NoSuchKey':
                    return False
                if not exc.retryable or attempt + 1 >= self.max_retries:
                    raise
                self.sleep_fn(min(1.0 * (2 ** attempt), 4.0))

    def get_and_verify(self, key, expected_sha256, expected_size):
        """Stream full GET readback and verify exact byte length and full SHA-256."""
        for attempt in range(self.max_retries):
            try:
                def _consume(resp):
                    sha = hashlib.sha256()
                    total = 0
                    while True:
                        chunk = resp.read(64 * 1024)
                        if not chunk:
                            break
                        total += len(chunk)
                        if total > expected_size:
                            return False, total, ''
                        sha.update(chunk)
                    return (total == expected_size and sha.hexdigest() == expected_sha256), total, sha.hexdigest()

                _, (ok, _total, _digest) = self._request_once('GET', key=key, stream_consumer=_consume)
                return ok
            except S3Error as exc:
                if exc.status == 404 or exc.code == 'NoSuchKey':
                    return False
                if exc.retryable and attempt + 1 < self.max_retries:
                    self.sleep_fn(min(1.0 * (2 ** attempt), 4.0))
                    continue
                raise
        return False

    def put_file(self, key, local_path, expected_sha256, expected_size, expected_md5_b64):
        """Upload an immutable file with SHA-256, Content-MD5, conflict guard, and ambiguous PUT reconciliation."""
        if expected_size > self.max_archive_bytes:
            raise S3Error('too_large', '归档大小超出单次 PUT 上限')
        # Check for pre-existing conflicting object before overwriting
        if self._head_exists(key):
            if self.get_and_verify(key, expected_sha256, expected_size):
                return {'uploaded': False, 'reconciled': True}
            raise S3ConflictError('object_conflict', f'S3 已存在同名冲突对象，拒绝覆盖：{key}')

        fd, st = open_regular_nofollow(local_path, max_bytes=self.max_archive_bytes)
        if st.st_size != expected_size:
            os.close(fd)
            raise BackupError('本地归档体积与预期不一致')
        with os.fdopen(fd, 'rb') as fh:
            for attempt in range(self.max_retries):
                try:
                    self._request_once(
                        'PUT',
                        key=key,
                        extra_headers={'content-md5': expected_md5_b64, 'if-none-match': '*'},
                        payload_sha256=expected_sha256,
                        body_file=fh,
                        body_size=expected_size,
                    )
                    return {'uploaded': True, 'reconciled': False}
                except S3Error as exc:
                    if exc.status == 412:
                        # A concurrent uploader won the conditional create after our HEAD.
                        if self.get_and_verify(key, expected_sha256, expected_size):
                            return {'uploaded': False, 'reconciled': True}
                        raise S3ConflictError('object_conflict', f'S3 已存在同名冲突对象，拒绝覆盖：{key}') from exc
                    if not exc.retryable and exc.code != 'ConditionalRequestConflict':
                        raise
                    # Ambiguous PUT: reconcile via full GET readback before retrying!
                    try:
                        if self._head_exists(key):
                            if self.get_and_verify(key, expected_sha256, expected_size):
                                return {'uploaded': True, 'reconciled': True}
                            raise S3ConflictError('object_conflict', f'PUT 异常后发现远端存在内容冲突对象：{key}')
                    except S3ConflictError:
                        raise
                    except S3Error:
                        pass
                    if attempt + 1 < self.max_retries:
                        self.sleep_fn(min(1.0 * (2 ** attempt), 4.0))
                        continue
                    raise

    def list_objects(self, prefix=None, *, max_pages=100, max_xml_bytes=2 * 1024 * 1024):
        """Complete full paginated ListObjectsV2 or raise S3ListingIncompleteError (never partial)."""
        target_prefix = self.cfg['prefix'] if prefix is None else prefix
        all_items = []
        token = None
        seen_tokens = set()
        for _page in range(int(max_pages)):
            params = [('list-type', '2')]
            if target_prefix:
                params.append(('prefix', target_prefix))
            if token is not None:
                params.append(('continuation-token', token))
            body = None
            for attempt in range(self.max_retries):
                try:
                    _, body = self._request_once('GET', key='', query_params=params)
                    break
                except S3Error as exc:
                    if exc.retryable and attempt + 1 < self.max_retries:
                        self.sleep_fn(min(1.0 * (2 ** attempt), 4.0))
                        continue
                    raise S3ListingIncompleteError(exc.code, f'ListObjectsV2 失败：{exc}', status=exc.status) from exc
            page_entries, is_truncated, next_token = parse_list_objects_v2_xml(body, max_xml_bytes=max_xml_bytes)
            all_items.extend(page_entries)
            if not is_truncated:
                return all_items
            if next_token in seen_tokens:
                raise S3ListingIncompleteError('token_repeat', 'ListObjectsV2 分页游标重复（无进展）')
            seen_tokens.add(next_token)
            token = next_token
        raise S3ListingIncompleteError('page_limit', f'ListObjectsV2 分页超过最大页数限制（{max_pages}）')

    def delete_object(self, key):
        """Delete ONLY a canonical archive basename directly under configured prefix."""
        prefix = self.cfg['prefix']
        if not key.startswith(prefix):
            raise S3Error('prefix_violation', f'拒绝删除非授权前缀对象：{key}')
        rel = key[len(prefix):]
        if '/' in rel or not ARCHIVE_NAME_RE.fullmatch(rel):
            raise S3Error('key_violation', f'拒绝删除非归档对象：{key}')
        for attempt in range(self.max_retries):
            try:
                self._request_once('DELETE', key=key)
                return True
            except S3Error as exc:
                if exc.retryable and attempt + 1 < self.max_retries:
                    self.sleep_fn(min(1.0 * (2 ** attempt), 4.0))
                    continue
                raise


# ---------------------------------------------------------------------------
# Destination-specific verified ledger, GFS retention, and status tracking
# ---------------------------------------------------------------------------
def load_verified_ledger(ledger_path):
    p = Path(ledger_path)
    if not p.exists():
        return {'version': 1, 'generations': {}}
    raw, _ = read_regular_bytes(p, max_bytes=4 * 1024 * 1024)
    try:
        data = json.loads(raw.decode('utf-8'))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise BackupError(f'已验证账本损坏：{p}') from exc
    if not isinstance(data, dict) or data.get('version') != 1 or not isinstance(data.get('generations'), dict):
        raise BackupError(f'已验证账本结构无效：{p}')
    return data


def record_verified_generation(ledger_path, *, name, sha256_hex, size, created_at, key_id, verified_at=None, extra=None):
    ensure_private_dir(Path(ledger_path).parent)
    ledger = load_verified_ledger(ledger_path)
    entry = {
        'name': name,
        'sha256': sha256_hex,
        'size': int(size),
        'created_at': created_at,
        'key_id': key_id,
        'verified_at': verified_at or format_utc(utc_now()),
        'drill_passed': True,
    }
    if extra:
        entry.update(extra)
    ledger['generations'][name] = entry
    atomic_write_private(ledger_path, json.dumps(ledger, sort_keys=True, indent=2) + '\n', mode=0o600)
    return ledger


def select_gfs_survivors(
    verified_entries,
    *,
    now_utc=None,
    keep_daily=DEFAULT_KEEP_DAILY,
    keep_weekly=DEFAULT_KEEP_WEEKLY,
    recoverable_key_ids=None,
):
    """Select verified, key-recoverable GFS survivors (UTC calendar days + ISO Monday weeks + newest)."""
    now_dt = (now_utc or utc_now()).astimezone(timezone.utc)
    max_allowed_dt = now_dt + FUTURE_DRIFT_TOLERANCE

    valid = []
    for item in verified_entries:
        name = item.get('name')
        sha = item.get('sha256')
        kid = item.get('key_id')
        if (
            not isinstance(name, str)
            or not ARCHIVE_NAME_RE.fullmatch(name)
            or not isinstance(sha, str)
            or not HEX64_RE.fullmatch(sha)
            or item.get('drill_passed') is not True
        ):
            continue
        if recoverable_key_ids is not None and kid not in recoverable_key_ids:
            continue
        try:
            cdt = parse_utc(item.get('created_at'))
        except BackupError:
            continue
        # Exclude future-dated anomalies from survivor selection.
        if cdt > max_allowed_dt:
            continue
        valid.append((cdt, sha, name, item))

    if not valid:
        return set()

    # Deterministic newest-first order with full-digest tie-breaker
    valid.sort(key=lambda row: (row[0], row[1], row[2]), reverse=True)
    survivors = set()

    # Always protect the newest verified, key-recoverable generation regardless of age!
    survivors.add(valid[0][2])

    # Last `keep_daily` UTC calendar days (missing days remain gaps)
    today_utc = now_dt.date()
    daily_window = {today_utc - timedelta(days=i) for i in range(max(0, int(keep_daily)))}
    picked_days = set()
    for cdt, _sha, name, _item in valid:
        d = cdt.date()
        if d in daily_window and d not in picked_days:
            picked_days.add(d)
            survivors.add(name)

    # Last `keep_weekly` ISO Monday-based calendar weeks (handles ISO week-year rollover cleanly)
    this_monday = today_utc - timedelta(days=today_utc.weekday())
    weekly_window = {
        (this_monday - timedelta(weeks=i)).isocalendar()[:2]
        for i in range(max(0, int(keep_weekly)))
    }
    picked_weeks = set()
    for cdt, _sha, name, _item in valid:
        wk = cdt.date().isocalendar()[:2]
        if wk in weekly_window and wk not in picked_weeks:
            picked_weeks.add(wk)
            survivors.add(name)

    return survivors


def prune_local_destination(
    backup_dir,
    ledger_path,
    *,
    now_utc=None,
    keep_daily=DEFAULT_KEEP_DAILY,
    keep_weekly=DEFAULT_KEEP_WEEKLY,
    recoverable_key_ids=None,
    protected_name=None,
    expected_tenant_id=None,
):
    """Prune excess verified local archives ONLY after confirming verified survivors exist on disk."""
    bdir = real_dir(backup_dir, '备份目录')
    _check_prune_scope((bdir, Path(ledger_path).parent), expected_tenant_id)
    ledger = load_verified_ledger(ledger_path)
    gens = ledger.get('generations', {})

    on_disk = {}
    for entry in sorted(bdir.iterdir()):
        if entry.is_symlink() or not entry.is_file():
            continue
        if not ARCHIVE_NAME_RE.fullmatch(entry.name):
            continue
        on_disk[entry.name] = entry

    # Only count generations that BOTH exist on disk with exact matching SHA-256 & size AND are verified in ledger!
    verified_on_disk = []
    for name, path in on_disk.items():
        rec = gens.get(name)
        if not isinstance(rec, dict) or rec.get('name') != name or rec.get('drill_passed') is not True:
            continue
        if rec.get('directory', str(bdir)) != str(bdir):
            continue
        actual_sha, actual_size = sha256_and_size(path)
        if actual_sha == rec.get('sha256') and actual_size == rec.get('size'):
            verified_on_disk.append(rec)

    if protected_name is not None and not any(rec['name'] == protected_name for rec in verified_on_disk):
        raise BackupError('当前归档在轮转前未通过已验证账本核对')
    survivors = select_gfs_survivors(
        verified_on_disk,
        now_utc=now_utc,
        keep_daily=keep_daily,
        keep_weekly=keep_weekly,
        recoverable_key_ids=recoverable_key_ids,
    )
    if not survivors:
        # Never prune when zero verified recoverable survivors exist!
        return {'kept': [], 'deleted': [], 'skipped_no_verified_survivor': True}

    # The caller still needs this exact archive for upload or for the path
    # returned by backup/pull, even if it lost a same-second GFS tie.
    if protected_name is not None:
        survivors.add(protected_name)
    deleted = []
    # Delete ONLY excess verified generations outside survivors (never let unverified/corrupt displace survivors,
    # and never touch foreign or non-archive files).
    for rec in verified_on_disk:
        name = rec['name']
        if name not in survivors:
            on_disk[name].unlink(missing_ok=True)
            gens.pop(name, None)
            deleted.append(name)

    # A metadata directory can outlive or serve more than one archive directory.
    # Absence here proves nothing about another destination or a legacy unscoped row.
    for name, rec in list(gens.items()):
        if name not in on_disk and isinstance(rec, dict) and rec.get('directory') == str(bdir):
            del gens[name]
    atomic_write_private(ledger_path, json.dumps(ledger, sort_keys=True, indent=2) + '\n', mode=0o600)
    return {'kept': sorted(survivors), 'deleted': sorted(deleted), 'skipped_no_verified_survivor': False}


def _s3_ledger_scope_matches(record, config, *, allow_legacy=False):
    return (isinstance(record, dict)
            and record.get('bucket') == config['bucket']
            and record.get('prefix') == config['prefix']
            and (record.get('endpoint') == config.get('endpoint')
                 or (allow_legacy and 'endpoint' not in record)))


def prune_s3_destination(
    s3_client: S3Client,
    s3_ledger_path,
    *,
    now_utc=None,
    keep_daily=DEFAULT_KEEP_DAILY,
    keep_weekly=DEFAULT_KEEP_WEEKLY,
    recoverable_key_ids=None,
    freshly_verified=None,
    expected_tenant_id=None,
):
    """Prune S3 ONLY after complete ListObjectsV2 AND confirmed verified survivors."""
    _check_prune_scope((Path(s3_ledger_path).parent,), expected_tenant_id)
    prefix = s3_client.cfg['prefix']
    # Must finish ENTIRE valid paginated listing before selecting ANY deletion!
    remote_objects = s3_client.list_objects(prefix)
    ledger = load_verified_ledger(s3_ledger_path)
    gens = ledger.get('generations', {})

    remote_archives = {}
    for obj in remote_objects:
        key = obj['key']
        if not key.startswith(prefix):
            continue
        rel = key[len(prefix):]
        if '/' in rel or not ARCHIVE_NAME_RE.fullmatch(rel):
            continue
        remote_archives[rel] = obj

    verified_remote = []
    for name, obj in remote_archives.items():
        rec = gens.get(name)
        if not isinstance(rec, dict) or rec.get('name') != name or rec.get('drill_passed') is not True:
            continue
        if not _s3_ledger_scope_matches(rec, s3_client.cfg, allow_legacy=True):
            continue
        if obj['size'] == rec.get('size'):
            verified_remote.append(rec)

    survivors = select_gfs_survivors(
        verified_remote,
        now_utc=now_utc,
        keep_daily=keep_daily,
        keep_weekly=keep_weekly,
        recoverable_key_ids=recoverable_key_ids,
    )
    if freshly_verified is not None:
        if not any((rec['name'], rec.get('sha256'), rec['size']) == freshly_verified for rec in verified_remote):
            raise S3ListingIncompleteError('missing_verified_object', 'S3 列表与刚完成回读校验的归档不一致')
        survivors.add(freshly_verified[0])
    if not survivors:
        return {'kept': [], 'deleted': [], 'skipped_no_verified_survivor': True}

    deleted = [rec['name'] for rec in verified_remote if rec['name'] not in survivors]
    if deleted:
        # A listing reports size, which cannot detect a same-length replacement. Before
        # deleting anything, verify both the survivors and the objects selected for removal.
        for rec in verified_remote:
            name, digest, size = rec['name'], rec['sha256'], rec['size']
            if (name, digest, size) != freshly_verified:
                if not s3_client.get_and_verify(prefix + name, digest, size):
                    raise S3Error('get_verify_failed', f'S3 轮转前回读校验失败：{name}')
        for name in deleted:
            s3_client.delete_object(prefix + name)
            gens.pop(name, None)

    for name, rec in list(gens.items()):
        if name not in remote_archives and _s3_ledger_scope_matches(rec, s3_client.cfg):
            gens.pop(name)
    atomic_write_private(s3_ledger_path, json.dumps(ledger, sort_keys=True, indent=2) + '\n', mode=0o600)
    return {'kept': sorted(survivors), 'deleted': sorted(deleted), 'skipped_no_verified_survivor': False}


def _default_dest_status():
    return {
        'configured': False,
        'last_attempt_at': None,
        'last_attempt_status': 'unconfigured',
        'last_verified_at': None,
        'last_verified_bytes': None,
        'last_verified_sha256': None,
        'verified_count': 0,
    }


def load_backup_status(status_path):
    p = Path(status_path)
    base = {
        'version': 1,
        'local': _default_dest_status(),
        's3': _default_dest_status(),
        'remote': _default_dest_status(),
    }
    if not p.exists():
        return base
    try:
        raw, _ = read_regular_bytes(p, max_bytes=256 * 1024)
        data = json.loads(raw.decode('utf-8'))
        if isinstance(data, dict) and data.get('version') == 1:
            for k in ('local', 's3', 'remote'):
                if isinstance(data.get(k), dict):
                    merged = _default_dest_status()
                    merged.update(data[k])
                    base[k] = merged
    except Exception:
        pass
    return base


def update_backup_status(status_path, dest_key, *, configured, attempt_status,
                         attempt_at=None, verified_at=None, verified_bytes=None,
                         verified_sha256=None, verified_count=None):
    if dest_key == 'mac':
        dest_key = 'remote'
    if dest_key not in ('local', 's3', 'remote'):
        raise BackupError(f'未知备份目标：{dest_key}')
    ensure_private_dir(Path(status_path).parent)
    status = load_backup_status(status_path)
    slot = status[dest_key]
    slot['configured'] = bool(configured)
    slot['last_attempt_at'] = attempt_at or format_utc(utc_now())
    slot['last_attempt_status'] = attempt_status if attempt_status in ('ok', 'failed', 'unconfigured') else 'failed'
    if verified_at is not None:
        slot['last_verified_at'] = verified_at
    if verified_bytes is not None:
        slot['last_verified_bytes'] = int(verified_bytes)
    if verified_sha256 is not None:
        slot['last_verified_sha256'] = verified_sha256
    if verified_count is not None:
        slot['verified_count'] = int(verified_count)
    atomic_write_private(status_path, json.dumps(status, sort_keys=True, indent=2) + '\n', mode=0o600)
    return status


# ---------------------------------------------------------------------------
# End-to-end operations: restore_drill, restore, backup, pull
# ---------------------------------------------------------------------------
def restore_drill(
    archive_path,
    key_ring,
    *,
    stage_parent=None,
    stage_prefix='.pa-drill-',
    limits=ArchiveLimits(),
    forbidden_roots=(),
    expected_tenant_id=None,
    revoked_token_hashes=None,
):
    """Offline restore drill into a fresh private directory; always cleans up staging."""
    if stage_prefix not in ('.pa-drill-', '.pa-backup-drill-', '.pa-pull-drill-'):
        raise BackupError('无效的演练暂存目录前缀')
    _check_not_inside(archive_path, _tenant_owner_roots(expected_tenant_id), '租户归档')
    _check_backup_markers(Path(archive_path).expanduser().parent, expected_tenant_id)
    if revoked_token_hashes is None:
        revoked_token_hashes = _restore_revocations(expected_tenant_id, None)
    forbidden_roots = (*forbidden_roots, *_tenant_owner_roots(expected_tenant_id))
    if stage_parent is None:
        parent = Path(tempfile.gettempdir())
        _check_not_inside(parent, forbidden_roots, '演练临时目录')
    else:
        _check_not_overlapping(stage_parent, forbidden_roots, '演练临时目录')
        _check_backup_markers(stage_parent, expected_tenant_id)
        parent = ensure_private_dir(stage_parent)
    drill_dir = Path(tempfile.mkdtemp(prefix=stage_prefix, dir=str(parent)))
    os.chmod(drill_dir, 0o700)
    try:
        dec = decrypt_and_extract_archive(archive_path, drill_dir, key_ring, limits=limits, tenant=expected_tenant_id is not None)
        verify_res = verify_staged_state(
            drill_dir,
            expected_created_at=dec['header']['created_at'],
            expected_extracted_files=dec['extracted_files'],
            expected_tenant_id=expected_tenant_id,
            revoked_token_hashes=revoked_token_hashes,
        )
        return {
            **verify_res,
            'key_id': dec['matched_key_id'],
            'header_key_id': dec['header']['key_id'],
            'archive_sha256': dec['archive_sha256'],
            'archive_bytes': dec['archive_bytes'],
            'expanded_bytes': dec['expanded_bytes'],
            'aead_verified': True,
            'gzip_verified': True,
            'ustar_verified': True,
        }
    finally:
        shutil.rmtree(drill_dir, ignore_errors=True)


def _publish_restored_directory(stage, destination):
    """Publish the verified directory without replacing a concurrently created destination."""
    libc = ctypes.CDLL(None, use_errno=True)
    source, target = os.fsencode(stage), os.fsencode(destination)
    if sys.platform.startswith('linux') and hasattr(libc, 'renameat2'):
        # AT_FDCWD, RENAME_NOREPLACE
        rc = libc.renameat2(-100, source, -100, target, 1)
    elif sys.platform == 'darwin' and hasattr(libc, 'renamex_np'):
        rc = libc.renamex_np(source, target, 0x4)  # RENAME_EXCL
    else:
        raise BackupError('当前平台不支持原子独占发布恢复目录')
    if rc != 0:
        err = ctypes.get_errno()
        if err in (errno.EEXIST, errno.ENOTEMPTY):
            raise BackupError(f'恢复期间目标已出现，拒绝覆盖：{destination}')
        raise OSError(err, os.strerror(err), str(destination))


def _quarantine_restored_tenant_deliveries(db_path):
    """Mark pre-restore queued/in-flight WeChat deliveries as `uncertain` and cancel unfinished download_jobs."""
    reason = '从备份恢复后投递结果不明，已隔离不自动重发'
    dl_reason = '从备份恢复后已隔离未完成异步下载任务，不会自动续下或推送通知'
    now_s = format_utc(utc_now())
    counts = {
        'outbox': 0,
        'routine_deliveries': 0,
        'system_notifications': 0,
        'proactive_deliveries': 0,
        'download_jobs': 0,
    }
    with closing(sqlite3.connect(str(db_path))) as conn:
        conn.row_factory = sqlite3.Row
        tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
        with conn:
            if 'outbox' in tables:
                rows = conn.execute("SELECT id FROM outbox WHERE status='queued'").fetchall()
                for row in rows:
                    conn.execute(
                        "UPDATE outbox SET status='uncertain', error=?, updated_at=? WHERE id=?",
                        (reason, now_s, row['id']),
                    )
                    if 'delivery_events' in tables:
                        conn.execute(
                            "INSERT INTO delivery_events(id,outbox_id,status,error,created_at) VALUES (?,?,?,?,?)",
                            (secrets.token_hex(16), row['id'], 'uncertain', reason, now_s),
                        )
                counts['outbox'] = len(rows)
            if 'routine_deliveries' in tables:
                cur = conn.execute(
                    "UPDATE routine_deliveries SET status='uncertain', error=?, updated_at=? WHERE status='queued'",
                    (reason, now_s),
                )
                counts['routine_deliveries'] = cur.rowcount if cur.rowcount and cur.rowcount > 0 else 0
            if 'system_notifications' in tables:
                cur = conn.execute(
                    "UPDATE system_notifications SET status='uncertain', error=?, updated_at=? WHERE status='queued'",
                    (reason, now_s),
                )
                counts['system_notifications'] = cur.rowcount if cur.rowcount and cur.rowcount > 0 else 0
            if 'proactive_deliveries' in tables:
                cur = conn.execute(
                    "UPDATE proactive_deliveries SET status='uncertain', error=?, updated_at=? "
                    "WHERE status IN ('pending','reserved','dispatched','watch_pending','watch_reserved','watch_dispatched')",
                    (reason, now_s),
                )
                counts['proactive_deliveries'] = cur.rowcount if cur.rowcount and cur.rowcount > 0 else 0
            if 'download_jobs' in tables:
                dl_cols = {r['name'] for r in conn.execute('PRAGMA table_info(download_jobs)').fetchall()}
                required_dl_cols = {
                    'status', 'cancel_requested', 'last_error_code', 'last_error_origin',
                    'last_error_stage', 'last_error_message', 'finished_at', 'updated_at',
                }
                if not required_dl_cols.issubset(dl_cols):
                    raise BackupError('恢复的租户数据库 download_jobs 表结构异常，无法安全隔离')
                cur = conn.execute(
                    "UPDATE download_jobs "
                    "SET status='cancelled', cancel_requested=1, "
                    "    last_error_code='restore_quarantined', last_error_origin='policy', "
                    "    last_error_stage='restore', last_error_message=?, "
                    "    finished_at=CASE WHEN finished_at='' THEN ? ELSE finished_at END, "
                    "    updated_at=? "
                    "WHERE status IN ('queued','downloading','parsing','summarizing')",
                    (dl_reason, now_s, now_s),
                )
                counts['download_jobs'] = cur.rowcount if cur.rowcount and cur.rowcount > 0 else 0
        conn.execute('PRAGMA wal_checkpoint(TRUNCATE)')
    for sidecar in (db_path.with_name(db_path.name + '-wal'), db_path.with_name(db_path.name + '-shm')):
        if sidecar.exists() and sidecar.stat().st_size == 0:
            sidecar.unlink(missing_ok=True)
    return counts


def restore_archive(
    archive_path,
    destination,
    key_ring,
    *,
    limits=ArchiveLimits(),
    active_state_dir=DEFAULT_STATE_DIR,
    forbidden_roots=(),
    expected_tenant_id=None,
    revoked_token_hashes=None,
):
    """Decrypt, fully verify, and atomically publish restored state into a new private directory."""
    _check_not_inside(archive_path, _tenant_owner_roots(expected_tenant_id), '租户归档')
    _check_backup_markers(Path(archive_path).expanduser().parent, expected_tenant_id)
    dest = Path(destination).expanduser().absolute()
    if dest.exists() or dest.is_symlink():
        raise BackupError(f'恢复目标已存在或为符号链接，拒绝覆盖：{dest}')
    parent = real_dir(dest.parent, '恢复目标父目录')
    _check_backup_markers(parent, expected_tenant_id)
    target = parent / dest.name
    active_p = Path(active_state_dir).expanduser() if active_state_dir is not None else None
    extra_wechat_roots = (
        (active_p / 'wechat', active_p.parent / 'wechat', active_p / 'config', active_p.parent / 'config')
        if (active_p is not None and expected_tenant_id is not None)
        else ()
    )
    _check_not_overlapping(target, (*forbidden_roots, active_state_dir, *extra_wechat_roots, *_billing_roots(active_p, expected_tenant_id), REPO_ROOT,
                                    *_tenant_owner_roots(expected_tenant_id)), '恢复目标目录')
    if revoked_token_hashes is None:
        revoked_token_hashes = _restore_revocations(expected_tenant_id, None)

    stage_root = Path(tempfile.mkdtemp(prefix='.pa-restore-', dir=str(parent)))
    os.chmod(stage_root, 0o700)
    stage_state = stage_root / 'state'
    stage_state.mkdir(mode=0o700)
    try:
        dec = decrypt_and_extract_archive(archive_path, stage_state, key_ring, limits=limits, tenant=expected_tenant_id is not None)
        verify_res = verify_staged_state(
            stage_state,
            expected_created_at=dec['header']['created_at'],
            expected_extracted_files=dec['extracted_files'],
            expected_tenant_id=expected_tenant_id,
            revoked_token_hashes=revoked_token_hashes,
        )
        quarantined = None
        restored_db = stage_state / 'runtime' / 'state.sqlite3'
        if expected_tenant_id is not None:
            quarantined = _quarantine_restored_tenant_deliveries(restored_db)
            restored_cfg = stage_state / 'config'
            restored_cfg.mkdir(mode=0o700, exist_ok=True)
            os.chmod(restored_cfg, 0o700)
            for cname in ('admin.token', 'mcp.token', 'mcp_policy.json'):
                src_ctrl = stage_state / 'runtime' / cname
                dst_ctrl = restored_cfg / cname
                if src_ctrl.exists():
                    os.replace(src_ctrl, dst_ctrl)
                    os.chmod(dst_ctrl, 0o600)
            _fsync_dir(restored_cfg)
            _fsync_dir(stage_state / 'runtime')
        else:
            # An archived owner queue cannot attest whether its capability link was already delivered.
            with closing(sqlite3.connect(str(restored_db))) as conn, conn:
                held_reviews = conn.execute(
                    "UPDATE system_notifications SET status='uncertain', error=?, updated_at=? "
                    "WHERE source_type='payment_review' AND status='queued'",
                    ('从备份恢复后核款链接投递结果不明，已隔离不自动重发', format_utc(utc_now())),
                ).rowcount
        _publish_restored_directory(stage_state, target)
        _fsync_dir(parent)
        res = {
            **verify_res,
            'destination': str(target),
            'key_id': dec['matched_key_id'],
            'archive_sha256': dec['archive_sha256'],
            'archive_bytes': dec['archive_bytes'],
        }
        if expected_tenant_id is not None:
            res['quarantined_deliveries'] = quarantined
            res['wechat_channel_disabled_until_reverified'] = True
            res['config_layout'] = 'split_ro_v2'
        else:
            res['quarantined_review_notifications'] = held_reviews
        return res
    finally:
        shutil.rmtree(stage_root, ignore_errors=True)


def _recover_local_publication(bdir, ledger_path, pending_path, key_ring, clock, *, expected_tenant_id=None):
    """Recover only a previously journaled publication, never adopt unknown archives by scanning."""
    try:
        raw = open_strict_private_file(pending_path, max_bytes=2048, label='待记账归档记录')
    except FileNotFoundError:
        return
    try:
        record = json.loads(raw.decode('utf-8'))
    except (ValueError, UnicodeError) as exc:
        raise BackupError('待记账归档记录损坏') from exc
    if not isinstance(record, dict):
        raise BackupError('待记账归档记录格式错误')
    name, digest, size = record.get('name'), record.get('sha256'), record.get('size')
    if (not isinstance(name, str) or not ARCHIVE_NAME_RE.fullmatch(name)
            or not isinstance(digest, str) or not HEX64_RE.fullmatch(digest)
            or not name.endswith('-' + digest[:16] + '.pabak')
            or type(size) is not int or not 0 < size <= DEFAULT_MAX_ARCHIVE_BYTES):
        raise BackupError('待记账归档名称、摘要或长度无效')

    path = bdir / name
    if path.is_symlink():
        raise BackupError('待记账归档不能是符号链接')
    if path.exists():
        report = restore_drill(
            path, key_ring, stage_parent=ledger_path.parent, stage_prefix='.pa-backup-drill-',
            expected_tenant_id=expected_tenant_id, revoked_token_hashes=(),
        )
        if ((report['archive_sha256'], report['archive_bytes']) != (digest, size)
                or archive_basename(parse_utc(report['created_at']), digest) != name):
            raise BackupError('待记账归档与演练结果不一致')
        record_verified_generation(ledger_path, name=name, sha256_hex=digest, size=size,
                                   key_id=report['key_id'], created_at=report['created_at'],
                                   verified_at=format_utc(clock()), extra={'directory': str(bdir)})
    # No final name means the previous run stopped before publication. Its temporary
    # bytes can be discarded and the new capture will use fresh state.
    pending_path.unlink()
    _fsync_dir(pending_path.parent)


def _cleanup_partial_backups(bdir):
    """Clean interrupted ciphertext writes while holding the destination lock."""
    for entry in bdir.iterdir():
        if re.fullmatch(r'\.pa-backup-[0-9a-f]{16}\.tmp', entry.name):
            st = entry.lstat()
            if stat.S_ISREG(st.st_mode) and st.st_uid == os.getuid() and stat.S_IMODE(st.st_mode) == 0o600:
                entry.unlink()


@contextmanager
def _backup_directory_locks(archive_dir, meta_dir):
    # A directory can be named as either destination on a concurrent invocation.
    # Use the same lock for that directory in both roles, retaining the legacy
    # metadata lock for compatibility with existing owner jobs.
    with ExitStack() as stack:
        for directory in sorted({archive_dir, meta_dir}):
            stack.enter_context(exclusive_lock(directory / '.pa-pull.lock', label='归档目录互斥锁'))
        stack.enter_context(exclusive_lock(meta_dir / '.pa-backup.lock', label='备份互斥锁'))
        yield


def _check_backup_scope(directory, tenant_id):
    """Called under both destination locks, before recovery, status writes or pruning."""
    if _check_backup_markers(directory, tenant_id):
        return True
    if tenant_id is not None and any(
        ARCHIVE_NAME_RE.fullmatch(p.name) or p.name in (
            'verified_generations.json', 's3_verified_generations.json', 'backup_status.json',
        ) or p.name.startswith(('.pa-local-publication-', '.pa-backup-', '.pa-pull-')) for p in directory.iterdir()
    ):
        raise BackupError(f'既有备份目录缺少租户绑定，请为 {tenant_id} 指定新的独立目录：{directory}')
    return False


def _check_backup_markers(directory, tenant_id):
    """A nested path inherits its enclosing backup scope, even before it is created."""
    path = Path(directory).expanduser().resolve()
    bound = False
    for parent in (path, *path.parents):
        for sentinel in BILLING_PAYMENT_SENTINEL_FILES:
            if os.path.lexists(parent / sentinel):
                raise BackupError(f'拒绝将计费或支付数据目录作为备份/恢复目标：{parent}')
        marker = parent / '.pa-backup-tenant'
        if os.path.lexists(marker):
            saved = open_strict_private_file(marker, max_bytes=64, label='备份租户标识')
            if tenant_id is None or saved != (tenant_id + '\n').encode('ascii'):
                raise BackupError(f'备份目录已绑定到其他租户：{parent}')
            if parent == path:
                bound = True
    return bound


def _check_prune_scope(directories, tenant_id):
    for directory in directories:
        if not _check_backup_markers(directory, tenant_id) and tenant_id is not None:
            raise BackupError(f'轮转目录缺少租户绑定：{directory}')


def run_backup(
    *,
    state_dir=DEFAULT_STATE_DIR,
    runtime_dir=None,
    wechat_dir=None,
    allow_remote_wechat=False,
    tenant_id=None,
    backup_dir=DEFAULT_BACKUP_DIR,
    meta_dir=DEFAULT_META_DIR,
    key_file=None,
    old_key_files=(),
    key_dir=None,
    s3_config_file=None,
    require_s3=False,
    s3_prune_authority=True,
    keep_daily=DEFAULT_KEEP_DAILY,
    keep_weekly=DEFAULT_KEEP_WEEKLY,
    chunk_size=DEFAULT_CHUNK_SIZE,
    timeout_s=DEFAULT_CAPTURE_TIMEOUT_S,
    min_free_bytes=None,
    update_lock_path=DEFAULT_UPDATE_LOCK,
    clock=utc_now,
    s3_client_factory=None,
    allow_insecure_loopback_for_test=False,
    _on_after_pin_hook=None,
    _on_before_publish_hook=None,
):
    """Run hot capture -> encrypt -> offline drill on ciphertext -> publish -> ledger -> S3 -> prune."""
    expected_tid = _validate_backup_tenant_id(tenant_id) if tenant_id is not None else None
    owner_roots = _tenant_owner_roots(expected_tid)
    if expected_tid is not None:
        _check_not_overlapping(backup_dir, owner_roots, '租户归档目录')
        _check_not_overlapping(meta_dir, owner_roots, '租户备份元数据目录')
        if key_file is None:
            raise BackupError('租户备份必须显式指定租户专属 --key-file，不得隐式复用主实例密钥')
        for path in (key_file, *(old_key_files or ()), key_dir, s3_config_file):
            if path is not None:
                _check_not_inside(path, owner_roots, '租户备份配置或密钥')
        _check_not_overlapping(runtime_dir if runtime_dir is not None else state_dir, owner_roots, '租户源目录')
        if wechat_dir is not None or allow_remote_wechat:
            raise BackupError('租户备份不支持微信参数')
    if runtime_dir is not None:
        state_root = None
        rt_dir = real_dir(runtime_dir, 'runtime 目录')
        wx_candidate = Path(wechat_dir).expanduser() if wechat_dir is not None else None
        wx_explicit = wechat_dir is not None
    else:
        state_root = real_dir(state_dir, '状态目录')
        rt_dir = real_dir(state_root / 'runtime', 'runtime 目录')
        wx_candidate = None if expected_tid is not None else (Path(wechat_dir).expanduser() if wechat_dir is not None else (state_root / 'wechat'))
        wx_explicit = wechat_dir is not None
    sibling_wechat = (rt_dir.parent / 'wechat') if expected_tid is not None else None
    sibling_cfg = (rt_dir.parent / 'config') if expected_tid is not None else None
    wx_resolved = None if expected_tid is not None else _resolve_wechat_capture_dir(wx_candidate, explicit=wx_explicit)
    forbidden = tuple(
        p for p in (state_root, rt_dir, sibling_cfg, wx_resolved, sibling_wechat, REPO_ROOT, *owner_roots, *_billing_roots(rt_dir, expected_tid))
        if p is not None
    )
    _check_not_overlapping(backup_dir, forbidden, '备份输出目录')
    _check_not_overlapping(meta_dir, forbidden, '备份元数据目录')
    for directory in (rt_dir, wx_resolved, backup_dir, meta_dir):
        if directory is not None:
            _check_backup_markers(directory, expected_tid)
    for path in (key_file, *(old_key_files or ()), s3_config_file):
        if path is not None:
            _check_backup_markers(Path(path).expanduser().parent, expected_tid)
    if key_dir is not None:
        _check_backup_markers(key_dir, expected_tid)
    bdir = ensure_private_dir(backup_dir)
    mdir = ensure_private_dir(meta_dir)

    status_path = mdir / 'backup_status.json'
    local_ledger_path = mdir / 'verified_generations.json'
    # A metadata directory may be reused with a different destination on a later invocation.
    destination_id = hashlib.sha256(os.fsencode(bdir)).hexdigest()
    pending_path = mdir / f'.pa-local-publication-{destination_id}.json'
    s3_ledger_path = mdir / 's3_verified_generations.json'
    key_path = Path(key_file) if key_file else (mdir / 'backup.key')

    s3_cfg_path = Path(s3_config_file) if s3_config_file else (mdir / 's3_config.json')

    attempt_iso = format_utc(clock())
    with _backup_directory_locks(bdir, mdir):
        unbound = [d for d in {bdir, mdir} if not _check_backup_scope(d, expected_tid)]
        if expected_tid is not None and unbound:
            db_path = rt_dir / 'state.sqlite3'
            if db_path.is_symlink() or not db_path.is_file():
                raise BackupError('无法验证租户源数据库')
            with closing(sqlite3.connect(db_path.as_uri() + '?mode=ro', uri=True)) as db:
                _check_db_tenant(db, expected_tid)
            for directory in unbound:
                atomic_write_private(directory / '.pa-backup-tenant', expected_tid + '\n', mode=0o600)
        cleanup_owned_temp_dirs(mdir, prefixes=('.pa-backup-stage-', '.pa-backup-drill-'))
        stage_dir = None
        tmp_cipher = None
        try:
            key_ring = load_key_ring(key_path, old_key_files=old_key_files, key_dir=key_dir, forbidden_roots=forbidden)
            primary_kid, primary_key = key_ring[0]
            recoverable_kids = {kid for kid, _ in key_ring}
            _recover_local_publication(
                bdir, local_ledger_path, pending_path, key_ring, clock, expected_tenant_id=expected_tid,
            )
            _cleanup_partial_backups(bdir)
            # 1. Hot consistent capture (update lock acquired & released strictly around capture!)
            stage_dir, capture_dt, manifest, _stage_report = capture_hot_consistent_stage(
                rt_dir,
                wx_candidate,
                mdir,
                wechat_explicit=wx_explicit,
                allow_remote_wechat=allow_remote_wechat,
                tenant_id=expected_tid,
                created_at=clock(),
                timeout_s=timeout_s,
                min_free_bytes=min_free_bytes,
                update_lock_path=update_lock_path,
                _on_after_pin_hook=_on_after_pin_hook,
            )

            # 2. Stream USTAR -> gzip -> chunked AEAD ciphertext into private .tmp in backup_dir
            file_order = sorted(manifest['files'].keys()) + [MANIFEST_NAME]
            tmp_cipher = bdir / f'.pa-backup-{secrets.token_hex(8)}.tmp'
            enc_info = encrypt_stream_to_file(
                _iter_gzip_ustar_bytes(stage_dir, file_order, capture_dt),
                tmp_cipher,
                primary_key,
                created_at=capture_dt,
                chunk_size=chunk_size,
            )
            # Release plaintext staging immediately after ciphertext is synced!
            shutil.rmtree(stage_dir, ignore_errors=True)
            stage_dir = None

            # 3. Drill the EXACT closed & synced ciphertext bytes BEFORE publishing or pruning!
            drill_report = restore_drill(
                tmp_cipher,
                key_ring,
                stage_parent=mdir,
                forbidden_roots=forbidden,
                stage_prefix='.pa-backup-drill-',
                expected_tenant_id=expected_tid,
                # Capture-time integrity check; operator recovery checks the current registry.
                revoked_token_hashes=(),
            )
            if drill_report['archive_sha256'] != enc_info['sha256'] or drill_report['archive_bytes'] != enc_info['size']:
                raise BackupError('演练校验摘要与加密输出不一致')

            # 4. Publish atomically without overwriting conflicting names
            final_name = archive_basename(capture_dt, enc_info['sha256'])
            final_path = bdir / final_name
            atomic_write_private(pending_path, json.dumps({
                'name': final_name, 'sha256': enc_info['sha256'], 'size': enc_info['size'],
            }))
            if _on_before_publish_hook is not None:
                _on_before_publish_hook(tmp_cipher, enc_info)
            publish_exclusive(tmp_cipher, final_path, enc_info['sha256'], enc_info['size'])
            tmp_cipher = None

            # 5. Durably record verified local generation BEFORE pruning!
            local_ledger = record_verified_generation(
                local_ledger_path,
                name=final_name,
                sha256_hex=enc_info['sha256'],
                size=enc_info['size'],
                created_at=manifest['created_at'],
                key_id=primary_kid,
                verified_at=format_utc(clock()),
                extra={'directory': str(bdir)},
            )
            pending_path.unlink()
            _fsync_dir(mdir)
            local_prune = prune_local_destination(
                bdir,
                local_ledger_path,
                now_utc=clock(),
                keep_daily=keep_daily,
                keep_weekly=keep_weekly,
                recoverable_key_ids=recoverable_kids,
                protected_name=final_name,
                expected_tenant_id=expected_tid,
            )
            update_backup_status(
                status_path,
                'local',
                configured=True,
                attempt_status='ok',
                attempt_at=attempt_iso,
                verified_at=format_utc(clock()),
                verified_bytes=enc_info['size'],
                verified_sha256=enc_info['sha256'],
                verified_count=len(local_prune['kept']) or len(local_ledger['generations']),
            )
        except BaseException:
            if stage_dir is not None:
                shutil.rmtree(stage_dir, ignore_errors=True)
            if tmp_cipher is not None:
                try:
                    tmp_cipher.unlink(missing_ok=True)
                except OSError:
                    pass
            update_backup_status(
                status_path,
                'local',
                configured=True,
                attempt_status='failed',
                attempt_at=attempt_iso,
            )
            raise

        # 6. Optional S3 off-site transport, full GET readback verification, and authority pruning
        s3_result = {'configured': False, 'status': 'unconfigured'}
        if s3_config_file is not None or s3_cfg_path.exists() or s3_cfg_path.is_symlink() or require_s3:
            try:
                if not s3_cfg_path.exists() and not s3_cfg_path.is_symlink():
                    raise BackupError(f'S3 配置文件不存在：{s3_cfg_path}')
                s3_cfg = load_s3_config(
                    s3_cfg_path, forbidden_roots=forbidden,
                    allow_insecure_loopback_for_test=allow_insecure_loopback_for_test,
                )
                client = (s3_client_factory(s3_cfg) if s3_client_factory is not None
                          else S3Client(s3_cfg, clock=clock,
                                        allow_insecure_loopback_for_test=allow_insecure_loopback_for_test))
                remote_key = s3_cfg['prefix'] + final_name
                put_res = client.put_file(
                    remote_key, final_path, enc_info['sha256'], enc_info['size'], enc_info['md5_b64']
                )
                # Mandatory full GET readback verification BEFORE recording or pruning!
                if not client.get_and_verify(remote_key, enc_info['sha256'], enc_info['size']):
                    raise S3Error('get_verify_failed', 'S3 全量 GET 回读校验失败（摘要或长度不匹配）')
                s3_ledger = record_verified_generation(
                    s3_ledger_path,
                    name=final_name,
                    sha256_hex=enc_info['sha256'],
                    size=enc_info['size'],
                    created_at=manifest['created_at'],
                    key_id=primary_kid,
                    verified_at=format_utc(clock()),
                    extra={'bucket': s3_cfg['bucket'], 'prefix': s3_cfg['prefix'], 'endpoint': s3_cfg['endpoint']},
                )
                s3_prune = {'kept': [], 'deleted': [], 'skipped_authority': True}
                if s3_prune_authority:
                    s3_prune = prune_s3_destination(
                        client,
                        s3_ledger_path,
                        now_utc=clock(),
                        keep_daily=keep_daily,
                        keep_weekly=keep_weekly,
                        recoverable_key_ids=recoverable_kids,
                        freshly_verified=(final_name, enc_info['sha256'], enc_info['size']),
                        expected_tenant_id=expected_tid,
                    )
                update_backup_status(
                    status_path,
                    's3',
                    configured=True,
                    attempt_status='ok',
                    attempt_at=attempt_iso,
                    verified_at=format_utc(clock()),
                    verified_bytes=enc_info['size'],
                    verified_sha256=enc_info['sha256'],
                    verified_count=(len(s3_prune['kept']) if s3_prune_authority else
                                    sum(_s3_ledger_scope_matches(rec, s3_cfg)
                                        for rec in s3_ledger['generations'].values())),
                )
                s3_result = {
                    'configured': True,
                    'status': 'ok',
                    'key': remote_key,
                    'put': put_res,
                    'prune': s3_prune,
                }
            except BaseException:
                update_backup_status(
                    status_path,
                    's3',
                    configured=True,
                    attempt_status='failed',
                    attempt_at=attempt_iso,
                )
                raise
        else:
            update_backup_status(
                status_path, 's3', configured=False, attempt_status='unconfigured', attempt_at=attempt_iso,
            )

    return {
        'ok': True,
        'archive': final_name,
        'archive_path': str(final_path),
        'sha256': enc_info['sha256'],
        'size': enc_info['size'],
        'created_at': manifest['created_at'],
        'key_id': primary_kid,
        'drill': drill_report,
        'local_prune': local_prune,
        's3': s3_result,
    }


# ---------------------------------------------------------------------------
# Authenticated SSH pull with verification before pruning and catch-up after missed runs
# ---------------------------------------------------------------------------
def ssh_base_args(host, *, ssh_bin='ssh'):
    if not isinstance(host, str) or not HOST_RE.fullmatch(host) or host.startswith('-'):
        raise BackupError(f'SSH 目标别名格式非法：{host!r}')
    return [
        ssh_bin, '-T',
        '-o', 'StrictHostKeyChecking=yes',
        '-o', 'BatchMode=yes',
        '-o', 'ConnectTimeout=12',
        host,
    ]


def _validate_remote_abs_path(path_str, label):
    if not isinstance(path_str, str) or not path_str.startswith('/') or re.search(r'[\r\n\x00]', path_str):
        raise BackupError(f'{label}必须是无控制字符的绝对路径')
    if '/..' in path_str or path_str.endswith('/..'):
        raise BackupError(f'{label}不允许包含 ..')
    return path_str


def pull_from_ssh(
    *,
    ssh_host,
    remote_dir,
    local_backup_dir=DEFAULT_MAC_BACKUP_DIR,
    local_meta_dir=DEFAULT_MAC_META_DIR,
    key_file=None,
    old_key_files=(),
    key_dir=None,
    archive_name=None,
    keep_daily=DEFAULT_KEEP_DAILY,
    keep_weekly=DEFAULT_KEEP_WEEKLY,
    if_stale_hours=None,
    timeout_s=180.0,
    ssh_bin='ssh',
    clock=utc_now,
    forbidden_roots=(),
    _on_before_publish_hook=None,
):
    """Pull encrypted archive from remote over strict SSH, verify digest & offline drill, publish & prune."""
    ssh_cmd = ssh_base_args(ssh_host, ssh_bin=ssh_bin)
    rdir = _validate_remote_abs_path(remote_dir, '远端备份目录')
    all_forbidden = (*forbidden_roots, REPO_ROOT)
    _check_not_overlapping(local_backup_dir, all_forbidden, '本地拉取目录')
    _check_not_overlapping(local_meta_dir, all_forbidden, '本地元数据目录')
    for directory in (local_backup_dir, local_meta_dir):
        _check_backup_markers(directory, None)
    ldir = ensure_private_dir(local_backup_dir)
    mdir = ensure_private_dir(local_meta_dir)

    status_path = mdir / 'backup_status.json'
    ledger_path = mdir / 'verified_generations.json'
    key_path = Path(key_file) if key_file else (mdir / 'backup.key')

    deadline = time.monotonic() + float(timeout_s)
    attempt_iso = format_utc(clock())

    def remaining_time():
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise BackupError('SSH 拉取超时')
        return remaining

    def verify_copy(path, name, expected_sha, expected_size):
        report = restore_drill(
            path, key_ring, stage_parent=mdir, stage_prefix='.pa-pull-drill-',
            forbidden_roots=all_forbidden,
        )
        if report['archive_sha256'] != expected_sha or report['archive_bytes'] != expected_size:
            raise BackupError('本地演练摘要与拉取密文不一致')
        if name != archive_basename(parse_utc(report['created_at']), report['archive_sha256']):
            raise BackupError('远端归档名与已验证捕获时间或摘要不一致')
        return report

    with _backup_directory_locks(ldir, mdir):
        for directory in (ldir, mdir):
            _check_backup_scope(directory, None)
        try:
            key_ring = load_key_ring(key_path, old_key_files=old_key_files, key_dir=key_dir, forbidden_roots=all_forbidden)
            recoverable_kids = {kid for kid, _ in key_ring}
            cleanup_owned_temp_dirs(mdir, prefixes=('.pa-pull-drill-',))
            # Scheduled pulls can reuse a recent successful verification.
            if if_stale_hours is not None:
                remote_status = load_backup_status(status_path)['remote']
                if remote_status['last_attempt_status'] == 'ok' and remote_status.get('last_verified_at'):
                    try:
                        age_h = (clock() - parse_utc(remote_status['last_verified_at'])).total_seconds() / 3600.0
                        if 0 <= age_h < float(if_stale_hours):
                            return {'ok': True, 'skipped_fresh': True, 'age_hours': round(age_h, 2)}
                    except BackupError:
                        pass
            chosen_name = None
            remote_sha = None
            remote_size = None
            tmp_path = None
            reused = False
            relist_attempts = 3

            for attempt in range(relist_attempts):
                # Step 1: List valid canonical archive basenames + SHA-256 + exact sizes on remote
                list_py = (
                    'import hashlib, json, os, re, sys; '
                    'd = sys.argv[1]; '
                    'pat = re.compile(r"^pa-backup-\\d{8}T\\d{6}Z-[0-9a-f]{16}\\.pabak$"); '
                    'out = []; '
                    'names = sorted(n for n in os.listdir(d) if pat.fullmatch(n)); '
                    'print(json.dumps(names))'
                )
                res_list = subprocess.run(
                    [*ssh_cmd, shlex.join(['python3', '-c', list_py, rdir])],
                    stdin=subprocess.DEVNULL, capture_output=True, text=True,
                    timeout=remaining_time(),
                )
                if res_list.returncode != 0:
                    raise BackupError(f'远端列举备份失败（exit {res_list.returncode}）')
                try:
                    names = json.loads(res_list.stdout)
                except json.JSONDecodeError as exc:
                    raise BackupError('远端归档列表 JSON 无效') from exc
                if not isinstance(names, list):
                    raise BackupError('远端归档列表格式无效')
                valid_names = [n for n in names if isinstance(n, str) and ARCHIVE_NAME_RE.fullmatch(n)]
                if not valid_names:
                    raise BackupError('远端目录中未找到有效加密备份')

                if archive_name is not None:
                    if not ARCHIVE_NAME_RE.fullmatch(archive_name):
                        raise BackupError(f'指定归档名格式非法：{archive_name!r}')
                    if archive_name not in valid_names:
                        raise BackupError(f'远端不存在指定归档：{archive_name}')
                    chosen_name = archive_name
                else:
                    chosen_name = sorted(valid_names)[-1]

                # Step 2: Fetch remote full SHA-256 and exact byte length for chosen_name
                meta_py = (
                    'import hashlib, json, os, stat, sys\n'
                    'p = os.path.join(sys.argv[1], sys.argv[2])\n'
                    'fd = os.open(p, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))\n'
                    'h = hashlib.sha256()\n'
                    'n = 0\n'
                    'with os.fdopen(fd, "rb") as f:\n'
                    '  st = os.fstat(f.fileno())\n'
                    '  assert stat.S_ISREG(st.st_mode)\n'
                    '  for c in iter(lambda: f.read(262144), b""):\n'
                    '    h.update(c)\n'
                    '    n += len(c)\n'
                    'print(json.dumps({"sha256": h.hexdigest(), "size": n}))\n'
                )
                res_meta = subprocess.run(
                    [*ssh_cmd, shlex.join(['python3', '-c', meta_py, rdir, chosen_name])],
                    stdin=subprocess.DEVNULL, capture_output=True, text=True,
                    timeout=remaining_time(),
                )
                if res_meta.returncode != 0:
                    # File may have been pruned between list and open -> relist within deadline
                    if archive_name is None and attempt + 1 < relist_attempts:
                        continue
                    raise BackupError(f'读取远端归档摘要失败（exit {res_meta.returncode}）')
                meta_obj = json.loads(res_meta.stdout)
                remote_sha = meta_obj.get('sha256')
                remote_size = meta_obj.get('size')
                if not isinstance(remote_sha, str) or not HEX64_RE.fullmatch(remote_sha) or type(remote_size) is not int or remote_size <= 0:
                    raise BackupError('远端返回的摘要或大小无效')
                if remote_size > DEFAULT_MAX_ARCHIVE_BYTES:
                    raise BackupError('远端归档超出拉取大小上限')

                # Step 3: Check idempotent reuse if already present & verified locally
                local_final = ldir / chosen_name
                if local_final.exists() and not local_final.is_symlink():
                    lsha, lsize = sha256_and_size(local_final)
                    if (lsha, lsize) != (remote_sha, remote_size):
                        raise BackupError(f'本地已存在同名但摘要冲突的归档：{chosen_name}')
                    reused = True
                    break

                # Step 4: Stream ciphertext over SSH into private same-filesystem .tmp
                tmp_path = ldir / f'.pa-pull-{secrets.token_hex(8)}.tmp'
                stream_py = (
                    'import os, stat, sys\n'
                    'p = os.path.join(sys.argv[1], sys.argv[2])\n'
                    'fd = os.open(p, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))\n'
                    'with os.fdopen(fd, "rb") as f:\n'
                    '  assert stat.S_ISREG(os.fstat(f.fileno()).st_mode)\n'
                    '  for c in iter(lambda: f.read(262144), b""):\n'
                    '    sys.stdout.buffer.write(c)\n'
                    '  sys.stdout.buffer.flush()\n'
                )
                with subprocess.Popen(
                    [*ssh_cmd, shlex.join(['python3', '-c', stream_py, rdir, chosen_name])],
                    stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                ) as proc:
                    got_sha = hashlib.sha256()
                    got_size = 0
                    try:
                        tfd = os.open(str(tmp_path), os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, 'O_NOFOLLOW', 0), 0o600)
                        os.fchmod(tfd, 0o600)
                        with os.fdopen(tfd, 'wb') as out_fh, selectors.DefaultSelector() as selector:
                            selector.register(proc.stdout, selectors.EVENT_READ)
                            while True:
                                if not selector.select(remaining_time()):
                                    raise BackupError('SSH 拉取超时')
                                chunk = os.read(proc.stdout.fileno(), 262144)
                                if not chunk:
                                    break
                                got_size += len(chunk)
                                if got_size > remote_size:
                                    proc.kill()
                                    raise BackupError('SSH 流传输字节数超过远端声明大小')
                                got_sha.update(chunk)
                                out_fh.write(chunk)
                            out_fh.flush()
                            os.fsync(out_fh.fileno())
                        rc = proc.wait(timeout=remaining_time())
                    except BaseException:
                        proc.kill()
                        proc.wait()
                        tmp_path.unlink(missing_ok=True)
                        raise
                if rc != 0:
                    tmp_path.unlink(missing_ok=True)
                    if archive_name is None and attempt + 1 < relist_attempts:
                        continue
                    raise BackupError(f'SSH 拉取归档失败（exit {rc}）')
                if got_size != remote_size or got_sha.hexdigest() != remote_sha:
                    tmp_path.unlink(missing_ok=True)
                    raise BackupError('SSH 拉取字节长度或完整 SHA-256 与远端不一致')
                break

            # Step 5: Offline restore drill using Mac's independently stored key ring!
            try:
                drill_report = verify_copy(local_final if reused else tmp_path, chosen_name, remote_sha, remote_size)
                if not reused:
                    if _on_before_publish_hook is not None:
                        _on_before_publish_hook(tmp_path, drill_report)
                    publish_exclusive(tmp_path, local_final, remote_sha, remote_size)
                    tmp_path = None
            finally:
                if tmp_path is not None:
                    tmp_path.unlink(missing_ok=True)

            # Step 6: Durably record verified Mac generation BEFORE pruning!
            ledger = record_verified_generation(
                ledger_path,
                name=chosen_name,
                sha256_hex=remote_sha,
                size=remote_size,
                created_at=drill_report['created_at'],
                key_id=drill_report['key_id'],
                verified_at=format_utc(clock()),
                extra={'directory': str(ldir)},
            )
            prune_res = prune_local_destination(
                ldir, ledger_path, now_utc=clock(),
                keep_daily=keep_daily, keep_weekly=keep_weekly,
                recoverable_key_ids=recoverable_kids,
                protected_name=chosen_name,
            )
            update_backup_status(
                status_path, 'remote', configured=True, attempt_status='ok',
                attempt_at=attempt_iso, verified_at=format_utc(clock()),
                verified_bytes=remote_size, verified_sha256=remote_sha,
                verified_count=len(prune_res['kept']) or len(ledger['generations']),
            )
            return {
                'ok': True,
                'archive': chosen_name,
                'archive_path': str(local_final),
                'sha256': remote_sha,
                'size': remote_size,
                'reused': reused,
                'drill': drill_report,
                'prune': prune_res,
            }
        except BaseException:
            update_backup_status(
                status_path, 'remote', configured=True, attempt_status='failed', attempt_at=attempt_iso
            )
            raise


# ---------------------------------------------------------------------------
# Scheduler installation (Linux systemd timer + macOS LaunchAgent catch-up)
# ---------------------------------------------------------------------------
def _provision_timer_dir(path, *, service_owner=None):
    """As root, pin each path component before changing ownership or mode."""
    path = Path(path).expanduser().absolute()
    if '..' in path.parts or path == Path('/'):
        raise BackupError(f'定时器安装目录无效：{path}')
    shared = service_owner is None
    uid = 0 if shared else service_owner[0]
    mode = 0o755 if shared else 0o700
    flags = os.O_DIRECTORY | os.O_RDONLY | os.O_NOFOLLOW
    fd = os.open('/', flags)
    try:
        for i, part in enumerate(path.parts[1:], 1):
            created = False
            try:
                child = os.open(part, flags, dir_fd=fd)
            except FileNotFoundError:
                try:
                    os.mkdir(part, mode=mode, dir_fd=fd)
                    created = True
                except FileExistsError:
                    pass
                child = os.open(part, flags, dir_fd=fd)
            os.close(fd)
            fd = child
            st = os.fstat(fd)
            leaf = i == len(path.parts) - 1
            if leaf or created:
                if created and not shared and st.st_uid == 0:
                    os.fchown(fd, *service_owner)
                elif st.st_uid != uid:
                    raise BackupError(f'定时器目录属主不匹配：{path}')
                if stat.S_IMODE(st.st_mode) != mode:
                    os.fchmod(fd, mode)
            elif shared and (st.st_uid != 0 or not st.st_mode & stat.S_IXOTH
                             or (st.st_mode & 0o022 and not st.st_mode & stat.S_ISVTX)):
                raise BackupError(f'共享脚本父目录必须由 root 控制且可遍历：{path}')
    except OSError as exc:
        if exc.errno in (errno.ELOOP, errno.ENOTDIR):
            raise BackupError(f'定时器目录路径不能包含符号链接或普通文件：{path}') from exc
        raise
    finally:
        os.close(fd)
    return path


def _install_protected_script(install_script_dir, *, mode=0o700):
    sdir = (_provision_timer_dir(install_script_dir) if mode == 0o755
            else ensure_private_dir(install_script_dir))
    dst = sdir / 'cloud_backup.py'
    src = Path(__file__).resolve()
    data, _ = read_regular_bytes(src, max_bytes=2 * 1024 * 1024)
    # The standalone copy is relocated out of the release. Freeze its original
    # release root so its path guards still protect the release, including when
    # launchd executes backup-meta/bin/cloud_backup.py.
    origin = f'REPO_ROOT = Path({ascii(str(REPO_ROOT))})'.encode('ascii')
    data, count = re.subn(rb'^REPO_ROOT = .+$', lambda _: origin, data, flags=re.MULTILINE)
    if count != 1:
        raise BackupError('无法在受保护脚本中固定原始发布目录')
    atomic_write_private(dst, data, mode=mode)
    return dst


def install_systemd_timer(
    *,
    state_dir=None,
    backup_dir=None,
    meta_dir=None,
    unit_dir='/etc/systemd/system',
    install_script_dir=None,
    python_bin='/usr/bin/python3',
    run_user=None,
    systemctl_bin='systemctl',
    dry_run=False,
):
    """Install protected backup script + systemd oneshot service & UTC daily timer with jitter/catch-up."""
    installer_uid = os.getuid()
    owner = None
    service_home = Path.home()
    if run_user is not None:
        if not re.fullmatch(r'[a-zA-Z_][a-zA-Z0-9_.-]*\$?', run_user):
            raise BackupError('无效的 systemd 服务用户名')
        try:
            account = pwd.getpwnam(run_user)
        except KeyError as exc:
            raise BackupError(f'systemd 服务用户不存在：{run_user}') from exc
        service_home = Path(account.pw_dir)
        if account.pw_uid != installer_uid:
            if installer_uid != 0:
                raise BackupError('只有 root 可以为其他用户安装定时器')
            owner = (account.pw_uid, account.pw_gid)
    sroot = real_dir(state_dir or service_home / '.open-personal-agent/state', '状态目录')
    backup_dir = backup_dir or service_home / '.open-personal-agent/backups-encrypted'
    meta_dir = meta_dir or service_home / '.open-personal-agent/backup-meta'
    _check_not_overlapping(backup_dir, (sroot, REPO_ROOT), '备份输出目录')
    _check_not_overlapping(meta_dir, (sroot, REPO_ROOT), '备份元数据目录')
    bdir = Path(backup_dir).expanduser()
    mdir = Path(meta_dir).expanduser()
    udir = Path(unit_dir)
    default_script_dir = Path('/usr/local/lib/open-personal-agent-backup') if owner else mdir / 'bin'
    script_dir = Path(install_script_dir or default_script_dir).expanduser()
    _check_not_overlapping(script_dir, (sroot, REPO_ROOT), '脚本安装目录')
    if dry_run:
        installed_script = script_dir.absolute() / 'cloud_backup.py'
        bdir, mdir = bdir.resolve(), mdir.resolve()
    else:
        if owner:
            bdir = _provision_timer_dir(bdir, service_owner=owner)
            mdir = _provision_timer_dir(mdir, service_owner=owner)
        else:
            bdir = ensure_private_dir(bdir)
            mdir = ensure_private_dir(mdir)
        shared_script = owner is not None or (installer_uid == 0 and Path('/usr') in script_dir.absolute().parents)
        installed_script = _install_protected_script(script_dir, mode=0o755 if shared_script else 0o700)

    exec_cmd = ' '.join(shlex.quote(arg) for arg in [
        str(python_bin), '-I', str(installed_script), 'backup',
        '--state-dir', str(sroot),
        '--backup-dir', str(bdir),
        '--meta-dir', str(mdir),
    ])
    user_line = f'User={run_user}\n' if run_user else ''
    service_text = (
        '[Unit]\n'
        'Description=Personal Agent Daily Encrypted Backup\n'
        'After=network-online.target\n\n'
        '[Service]\n'
        'Type=oneshot\n'
        f'{user_line}'
        'UMask=0077\n'
        'Nice=10\n'
        'IOSchedulingClass=idle\n'
        'TimeoutStartSec=600\n'
        f'ExecStart={exec_cmd}\n'
    )
    timer_text = (
        '[Unit]\n'
        'Description=Run Personal Agent Encrypted Backup Daily (03:30 UTC)\n\n'
        '[Timer]\n'
        'OnCalendar=*-*-* 03:30:00 UTC\n'
        'RandomizedDelaySec=600\n'
        'Persistent=true\n'
        'Unit=pa-backup.service\n\n'
        '[Install]\n'
        'WantedBy=timers.target\n'
    )
    if dry_run:
        return {
            'service_path': str(udir / 'pa-backup.service'),
            'timer_path': str(udir / 'pa-backup.timer'),
            'script_path': str(installed_script),
            'service_text': service_text,
            'timer_text': timer_text,
        }
    udir.mkdir(parents=True, exist_ok=True)
    atomic_write_private(udir / 'pa-backup.service', service_text, mode=0o644)
    atomic_write_private(udir / 'pa-backup.timer', timer_text, mode=0o644)
    subprocess.run([systemctl_bin, 'daemon-reload'], check=True, stdin=subprocess.DEVNULL)
    subprocess.run([systemctl_bin, 'enable', '--now', 'pa-backup.timer'], check=True, stdin=subprocess.DEVNULL)
    return {
        'ok': True,
        'service_path': str(udir / 'pa-backup.service'),
        'timer_path': str(udir / 'pa-backup.timer'),
        'script_path': str(installed_script),
        'service_text': service_text,
        'timer_text': timer_text,
    }


def install_mac_pull_agent(
    *,
    ssh_host,
    remote_dir,
    local_backup_dir=DEFAULT_MAC_BACKUP_DIR,
    local_meta_dir=DEFAULT_MAC_META_DIR,
    plist_dir=None,
    install_script_dir=None,
    python_bin=sys.executable,
    if_stale_hours=20,
    launchctl_bin='/bin/launchctl',
    dry_run=False,
):
    """Install opt-in macOS LaunchAgent for automated off-site SSH pull with sleep/network catch-up."""
    ssh_base_args(ssh_host)
    rdir = _validate_remote_abs_path(remote_dir, '远端备份目录')
    ldir = ensure_private_dir(local_backup_dir)
    mdir = ensure_private_dir(local_meta_dir)
    script_dir = Path(install_script_dir) if install_script_dir else (mdir / 'bin')
    installed_script = _install_protected_script(script_dir, mode=0o700) if not dry_run else (script_dir / 'cloud_backup.py')
    pdir = Path(plist_dir) if plist_dir else (Path.home() / 'Library/LaunchAgents')
    label = 'local.open-personal-agent.backup-pull'
    plist_path = pdir / f'{label}.plist'
    plist_obj = {
        'Label': label,
        'ProgramArguments': [
            str(python_bin), '-I', str(installed_script), 'pull',
            '--ssh', ssh_host,
            '--remote-dir', rdir,
            '--backup-dir', str(ldir),
            '--meta-dir', str(mdir),
            '--if-stale-hours', str(int(if_stale_hours)),
        ],
        'RunAtLoad': True,
        'StartInterval': 3600,
        'Umask': 0o077,
        'StandardOutPath': str(mdir / 'pull-agent.out.log'),
        'StandardErrorPath': str(mdir / 'pull-agent.err.log'),
    }
    plist_bytes = plistlib.dumps(plist_obj)
    if dry_run:
        return {
            'plist_path': str(plist_path),
            'script_path': str(installed_script),
            'plist': plist_obj,
        }
    pdir.mkdir(parents=True, exist_ok=True)
    atomic_write_private(plist_path, plist_bytes, mode=0o600)
    uid = os.getuid()
    subprocess.run([launchctl_bin, 'bootout', f'gui/{uid}', str(plist_path)],
                   stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    subprocess.run([launchctl_bin, 'bootstrap', f'gui/{uid}', str(plist_path)],
                   check=True, stdin=subprocess.DEVNULL)
    return {
        'ok': True,
        'plist_path': str(plist_path),
        'script_path': str(installed_script),
        'plist': plist_obj,
    }


# ---------------------------------------------------------------------------
# CLI entrypoint
# ---------------------------------------------------------------------------
def main(argv=None):
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest='command', required=True)

    p_kg = sub.add_parser('keygen', help='独占创建 0600 备份主密钥（不覆盖已有密钥）')
    p_kg.add_argument('--key-file', type=Path, default=DEFAULT_META_DIR / 'backup.key')
    p_kg.add_argument('--state-dir', type=Path, default=DEFAULT_STATE_DIR)

    p_bk = sub.add_parser('backup', help='执行在线热备份、密文离线恢复演练、可选 S3 同步与 GFS 轮转')
    p_bk.add_argument('--state-dir', type=Path, default=DEFAULT_STATE_DIR)
    p_bk.add_argument('--runtime-dir', type=Path)
    p_bk.add_argument('--wechat-dir', type=Path)
    p_bk.add_argument('--allow-remote-wechat', action='store_true')
    p_bk.add_argument('--tenant-id', help='租户模式备份：显式绑定 tenant_id（要求独立目录与密钥）')
    p_bk.add_argument('--backup-dir', type=Path, default=DEFAULT_BACKUP_DIR)
    p_bk.add_argument('--meta-dir', type=Path, default=DEFAULT_META_DIR)
    p_bk.add_argument('--key-file', type=Path)
    p_bk.add_argument('--old-key-file', type=Path, action='append', default=[])
    p_bk.add_argument('--key-dir', type=Path)
    p_bk.add_argument('--s3-config', type=Path)
    p_bk.add_argument('--require-s3', action='store_true')
    p_bk.add_argument('--no-s3-prune', action='store_true')
    p_bk.add_argument('--keep-daily', type=int, default=DEFAULT_KEEP_DAILY)
    p_bk.add_argument('--keep-weekly', type=int, default=DEFAULT_KEEP_WEEKLY)
    p_bk.add_argument('--timeout', type=float, default=DEFAULT_CAPTURE_TIMEOUT_S)
    p_bk.add_argument('--no-update-lock', action='store_true')
    p_bk.add_argument('--json', action='store_true')

    p_dr = sub.add_parser('restore-drill', help='离线解密并在隔离临时目录执行全量恢复与完整性校验')
    p_dr.add_argument('--archive', type=Path, required=True)
    p_dr.add_argument('--key-file', type=Path, required=True)
    p_dr.add_argument('--old-key-file', type=Path, action='append', default=[])
    p_dr.add_argument('--key-dir', type=Path)
    p_dr.add_argument('--tenant-id', help='租户归档演练：显式校验归档与数据库绑定到该 tenant_id')
    p_dr.add_argument('--tenant-registry', type=Path, help='当前租户注册表，用于核验已吊销的凭据')
    p_dr.add_argument('--json', action='store_true')

    p_rs = sub.add_parser('restore', help='离线解密并原子恢复到新的私有目标目录')
    p_rs.add_argument('--archive', type=Path, required=True)
    p_rs.add_argument('--destination', type=Path, required=True)
    p_rs.add_argument('--key-file', type=Path, required=True)
    p_rs.add_argument('--old-key-file', type=Path, action='append', default=[])
    p_rs.add_argument('--key-dir', type=Path)
    p_rs.add_argument('--tenant-id', help='租户归档恢复：显式校验归档与数据库绑定到该 tenant_id')
    p_rs.add_argument('--tenant-registry', type=Path, help='当前租户注册表，用于核验已吊销的凭据')
    p_rs.add_argument('--active-state-dir', type=Path, default=DEFAULT_STATE_DIR)
    p_rs.add_argument('--json', action='store_true')

    p_pl = sub.add_parser('pull', help='通过受限 SSH 从远端拉取最新加密归档并做本地演练与轮转')
    p_pl.add_argument('--ssh', required=True)
    p_pl.add_argument('--remote-dir', required=True)
    p_pl.add_argument('--backup-dir', type=Path, default=DEFAULT_MAC_BACKUP_DIR)
    p_pl.add_argument('--meta-dir', type=Path, default=DEFAULT_MAC_META_DIR)
    p_pl.add_argument('--key-file', type=Path)
    p_pl.add_argument('--old-key-file', type=Path, action='append', default=[])
    p_pl.add_argument('--key-dir', type=Path)
    p_pl.add_argument('--archive')
    p_pl.add_argument('--keep-daily', type=int, default=DEFAULT_KEEP_DAILY)
    p_pl.add_argument('--keep-weekly', type=int, default=DEFAULT_KEEP_WEEKLY)
    p_pl.add_argument('--if-stale-hours', type=float)
    p_pl.add_argument('--timeout', type=float, default=180.0)
    p_pl.add_argument('--json', action='store_true')

    p_st = sub.add_parser('status', help='查看本地、S3 与远端拉取各自独立记录的备份与验证状态')
    p_st.add_argument('--meta-dir', type=Path, default=DEFAULT_META_DIR)
    p_st.add_argument('--json', action='store_true')

    p_tm = sub.add_parser('install-timer', help='安装受保护脚本及每日 03:30 UTC systemd 定时器')
    p_tm.add_argument('--state-dir', type=Path)
    p_tm.add_argument('--backup-dir', type=Path)
    p_tm.add_argument('--meta-dir', type=Path)
    p_tm.add_argument('--unit-dir', type=Path, default=Path('/etc/systemd/system'))
    p_tm.add_argument('--install-script-dir', type=Path)
    p_tm.add_argument('--python-bin', default='/usr/bin/python3')
    p_tm.add_argument('--user')
    p_tm.add_argument('--systemctl-bin', default='systemctl')
    p_tm.add_argument('--dry-run', action='store_true')

    p_ma = sub.add_parser('install-mac-agent', help='在 Mac 安装可选的自动异地拉取 LaunchAgent（支持休眠/断网补拉）')
    p_ma.add_argument('--ssh', required=True)
    p_ma.add_argument('--remote-dir', required=True)
    p_ma.add_argument('--backup-dir', type=Path, default=DEFAULT_MAC_BACKUP_DIR)
    p_ma.add_argument('--meta-dir', type=Path, default=DEFAULT_MAC_META_DIR)
    p_ma.add_argument('--plist-dir', type=Path)
    p_ma.add_argument('--install-script-dir', type=Path)
    p_ma.add_argument('--python-bin', default=sys.executable)
    p_ma.add_argument('--if-stale-hours', type=int, default=20)
    p_ma.add_argument('--launchctl-bin', default='/bin/launchctl')
    p_ma.add_argument('--dry-run', action='store_true')

    args = parser.parse_args(argv)
    if args.command == 'keygen':
        res = generate_key_file(args.key_file, forbidden_roots=(args.state_dir, REPO_ROOT))
    elif args.command == 'backup':
        res = run_backup(
            state_dir=args.state_dir,
            runtime_dir=args.runtime_dir,
            wechat_dir=args.wechat_dir,
            allow_remote_wechat=args.allow_remote_wechat,
            tenant_id=args.tenant_id,
            backup_dir=args.backup_dir,
            meta_dir=args.meta_dir,
            key_file=args.key_file,
            old_key_files=args.old_key_file,
            key_dir=args.key_dir,
            s3_config_file=args.s3_config,
            require_s3=args.require_s3,
            s3_prune_authority=not args.no_s3_prune,
            keep_daily=args.keep_daily,
            keep_weekly=args.keep_weekly,
            timeout_s=args.timeout,
            update_lock_path=None if args.no_update_lock else DEFAULT_UPDATE_LOCK,
        )
    elif args.command == 'restore-drill':
        forbidden = (REPO_ROOT, *_tenant_owner_roots(args.tenant_id))
        ring = load_key_ring(args.key_file, old_key_files=args.old_key_file, key_dir=args.key_dir, forbidden_roots=forbidden)
        revocations = _restore_revocations(args.tenant_id, args.tenant_registry)
        res = restore_drill(
            args.archive, ring, forbidden_roots=(REPO_ROOT,), expected_tenant_id=args.tenant_id,
            revoked_token_hashes=revocations,
        )
        if args.tenant_id is not None:
            res['registry_revocations_checked'] = True
    elif args.command == 'restore':
        forbidden = (args.active_state_dir, REPO_ROOT, *_tenant_owner_roots(args.tenant_id))
        if args.tenant_id is not None:
            registry = Path(args.tenant_registry or (Path.home() / 'personal-agent-tenants' / 'registry.json'))
            forbidden += (registry.parent / 'billing',)
        ring = load_key_ring(args.key_file, old_key_files=args.old_key_file, key_dir=args.key_dir, forbidden_roots=forbidden)
        res = restore_archive(
            args.archive, args.destination, ring,
            active_state_dir=args.active_state_dir,
            forbidden_roots=forbidden,
            expected_tenant_id=args.tenant_id,
            revoked_token_hashes=_restore_revocations(args.tenant_id, args.tenant_registry),
        )
    elif args.command == 'pull':
        res = pull_from_ssh(
            ssh_host=args.ssh,
            remote_dir=args.remote_dir,
            local_backup_dir=args.backup_dir,
            local_meta_dir=args.meta_dir,
            key_file=args.key_file,
            old_key_files=args.old_key_file,
            key_dir=args.key_dir,
            archive_name=args.archive,
            keep_daily=args.keep_daily,
            keep_weekly=args.keep_weekly,
            if_stale_hours=args.if_stale_hours,
            timeout_s=args.timeout,
        )
    elif args.command == 'status':
        res = load_backup_status(args.meta_dir / 'backup_status.json')
    elif args.command == 'install-timer':
        res = install_systemd_timer(
            state_dir=args.state_dir,
            backup_dir=args.backup_dir,
            meta_dir=args.meta_dir,
            unit_dir=args.unit_dir,
            install_script_dir=args.install_script_dir,
            python_bin=args.python_bin,
            run_user=args.user,
            systemctl_bin=args.systemctl_bin,
            dry_run=args.dry_run,
        )
    elif args.command == 'install-mac-agent':
        res = install_mac_pull_agent(
            ssh_host=args.ssh,
            remote_dir=args.remote_dir,
            local_backup_dir=args.backup_dir,
            local_meta_dir=args.meta_dir,
            plist_dir=args.plist_dir,
            install_script_dir=args.install_script_dir,
            python_bin=args.python_bin,
            if_stale_hours=args.if_stale_hours,
            launchctl_bin=args.launchctl_bin,
            dry_run=args.dry_run,
        )
    else:
        parser.error('未知子命令')

    print(json.dumps(res, ensure_ascii=False, indent=2))
    return 0


if __name__ == '__main__':
    try:
        sys.exit(main())
    except (BackupError, OSError, sqlite3.Error, subprocess.SubprocessError) as err:
        print(f'备份操作失败：{err}', file=sys.stderr)
        sys.exit(1)
