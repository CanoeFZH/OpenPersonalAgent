"""Hardened, bounded, per-page PDF extraction worker and parent controller (PA-133).

Security & isolation invariants:
- Always executes pypdf inside an isolated subprocess (`python -I -B`) with stripped env,
  RLIMIT_AS (Linux) / RSS watchdog (Darwin), RLIMIT_CPU, RLIMIT_FSIZE, RLIMIT_NOFILE, and
  pypdf decompression/object-tree/stream caps.
- Parent streams worker stdout with a hard byte cap and immediately kills/reaps the worker
  if output exceeds limit (never buffers unbounded stdout via communicate()).
- Public PDF mode (`isolated_public=True`) runs in an empty temporary working directory
  with no runtime/private paths in env or cwd, and enforces no-network / minimal file-descriptor
  access via OS primitives where supported.
- Extracts per-page text with full coverage reporting (total_pages, pages_parsed,
  nonempty_pages, sparse_pages, stop_reason) so later pages are never silently dropped.
"""
from __future__ import annotations

import ctypes
import json
import os
from pathlib import Path
import selectors
import shutil
import signal
import struct
import subprocess
import sys
import sysconfig
import tempfile
import threading
import time

PDF_TIMEOUT = 25
PDF_MEMORY = 512 * 1024 * 1024
TENANT_PDF_MEMORY = 96 * 1024 * 1024
PDF_CONTENT = 16 * 1024 * 1024
PDF_TOTAL_CONTENT = 48 * 1024 * 1024
MAX_PDF_PAGES = 200
MAX_TOTAL_EXTRACTED_CHARS = 240000
MAX_PREVIEW_CHARS = 40000
MAX_WORKER_STDOUT_BYTES = 1536 * 1024  # 1.5 MiB hard streaming cap on JSON payload
SPARSE_PAGE_THRESHOLD = 40

# Per-instance concurrency guard so low-RAM containers never run parallel heavy PDF parses.
_PDF_ADMISSION = threading.BoundedSemaphore(1)


def _parse_cpu_limit(raw, *, default=15):
    if raw is None:
        return default
    s = str(raw).strip()
    if not s or not s.isdigit():
        return default
    return max(1, min(int(s), 300))


def _failure(status, message, *, total_pages=0, error_code='', error_origin=''):
    return {
        'status': status,
        'text': '',
        'message': message,
        'pages': [],
        'total_pages': total_pages,
        'pages_parsed': 0,
        'nonempty_pages': 0,
        'sparse_pages': 0,
        'stop_reason': status,
        'error_code': str(error_code or ''),
        'error_origin': str(error_origin or ''),
    }


def _collect_allowed_read_roots(allowed_pdf_path):
    """Collect minimal read-only roots required for Python + pypdf + this single PDF file."""
    allowed_file = os.path.realpath(str(allowed_pdf_path))
    roots = {allowed_file}
    for key in ('stdlib', 'platstdlib', 'purelib', 'platlib'):
        root = os.path.realpath(sysconfig.get_path(key))
        if root != os.path.sep and os.path.isdir(root):
            roots.add(root)
    return sorted(roots)


def _apply_linux_landlock(allowed_roots):
    """Enforce kernel-level Landlock filesystem + TCP network restriction on Linux (ABI >= 1)."""
    import platform

    arch = platform.machine().lower()
    if arch in ('x86_64', 'amd64'):
        nr_create, nr_add, nr_restrict = 444, 445, 446
    elif arch in ('aarch64', 'arm64'):
        nr_create, nr_add, nr_restrict = 444, 445, 446
    else:
        return False

    libc = ctypes.CDLL(None, use_errno=True)
    # Query ABI version: landlock_create_ruleset(NULL, 0, LANDLOCK_CREATE_RULESET_VERSION=1)
    abi = libc.syscall(nr_create, ctypes.c_void_p(0), ctypes.c_size_t(0), ctypes.c_uint32(1))
    if abi < 1:
        return False

    # ABI v1 FS access mask (bits 0..12 = 0x1FFF)
    handled_fs = 0x1FFF
    if abi >= 2:
        handled_fs |= 1 << 13  # REFER
    if abi >= 3:
        handled_fs |= 1 << 14  # TRUNCATE
    if abi >= 5:
        handled_fs |= 1 << 15  # IOCTL_DEV
    # ABI v4+ adds TCP bind/connect network restriction (bits 0..1 = 0x3)
    handled_net = 0x3 if abi >= 4 else 0
    if abi >= 4:
        attr = ctypes.create_string_buffer(struct.pack('<QQ', handled_fs, handled_net), 16)
    else:
        attr = ctypes.create_string_buffer(struct.pack('<Q', handled_fs), 8)

    ruleset_fd = libc.syscall(nr_create, attr, ctypes.c_size_t(len(attr)), ctypes.c_uint32(0))
    if ruleset_fd < 0:
        return False

    LANDLOCK_RULE_PATH_BENEATH = 1
    READ_FILE = 1 << 2
    READ_DIR = 1 << 3
    O_PATH = getattr(os, 'O_PATH', 0o10000000)
    try:
        for root in allowed_roots:
            try:
                pfd = os.open(root, O_PATH | os.O_CLOEXEC)
            except OSError:
                return False
            try:
                access = (READ_FILE | READ_DIR) if os.path.isdir(root) else READ_FILE
                path_attr = ctypes.create_string_buffer(struct.pack('<Qi', access, pfd), 12)
                if libc.syscall(
                    nr_add,
                    ctypes.c_int(ruleset_fd),
                    ctypes.c_uint32(LANDLOCK_RULE_PATH_BENEATH),
                    path_attr,
                    ctypes.c_uint32(0),
                ) != 0:
                    return False
            finally:
                os.close(pfd)
        rc = libc.syscall(nr_restrict, ctypes.c_int(ruleset_fd), ctypes.c_uint32(0))
        return rc == 0
    finally:
        os.close(ruleset_fd)


def _install_public_audit_hook(allowed_roots):
    """Install an irreversible CPython audit hook restricting file reads and blocking sockets/subprocesses."""
    allowed_exact = set(allowed_roots)
    allowed_prefixes_tuple = tuple(p.rstrip('/') + '/' for p in allowed_roots if os.path.isdir(p))
    write_flags = os.O_ACCMODE | os.O_CREAT | os.O_APPEND | os.O_TRUNC | os.O_EXCL

    def _check_path(raw_path):
        if not isinstance(raw_path, (str, bytes, os.PathLike)):
            raise PermissionError('PDF public worker requires an absolute path')
        try:
            p = os.fsdecode(raw_path)
        except Exception:
            raise PermissionError('PDF public worker blocked invalid path')
        # CPython's open audit event omits dir_fd. Only absolute paths are unambiguous.
        if not os.path.isabs(p):
            raise PermissionError('PDF public worker requires an absolute path')
        rp = os.path.realpath(p)
        if rp in allowed_exact:
            return
        if rp.startswith(allowed_prefixes_tuple):
            return
        raise PermissionError('PDF public worker blocked file access')

    def _hook(event, args):
        if (event.startswith(('socket.', 'urllib.', 'http.client.', 'ftplib.', 'smtplib.', 'subprocess.'))
                or event in ('os.system', 'os.posix_spawn', 'os.fork', 'os.exec', 'ctypes.dlopen', 'ctypes.dlsym',
                             'os.chdir', 'os.chmod', 'os.chown', 'os.link', 'os.mkdir', 'os.remove', 'os.rename',
                             'os.rmdir', 'os.symlink', 'os.truncate', 'os.utime', 'os.setxattr', 'os.removexattr')):
            raise PermissionError(f'PDF public worker blocked {event}')
        if event == 'open' and args:
            mode = str(args[1]) if len(args) > 1 and args[1] is not None else 'r'
            flags = args[2] if len(args) > 2 else 0
            if flags & write_flags or any(flag in mode for flag in ('w', 'a', 'x', '+')):
                raise PermissionError('PDF public worker blocked write mode')
            _check_path(args[0])
        elif event in ('os.listdir', 'os.scandir', 'os.open', 'glob.glob') and args:
            _check_path(args[0])

    sys.addaudithook(_hook)


def _apply_worker_limits(mem_cap, *, isolated_public=False, allowed_pdf_path='', cpu_limit=None):
    import resource

    try:
        resource.setrlimit(resource.RLIMIT_AS, (mem_cap, mem_cap))
    except (ValueError, OSError):
        if sys.platform != 'darwin':
            raise
    raw_cpu = os.environ.get('PA_PDF_CPU_LIMIT', '') if cpu_limit is None else cpu_limit
    cpu_cap = _parse_cpu_limit(raw_cpu, default=15)
    cpu_hard = cpu_cap + 2
    cur_soft, cur_hard = resource.getrlimit(resource.RLIMIT_CPU)
    if cur_hard not in (-1, resource.RLIM_INFINITY):
        cpu_hard = min(cpu_hard, cur_hard)
        cpu_cap = min(cpu_cap, cpu_hard)
    resource.setrlimit(resource.RLIMIT_CPU, (cpu_cap, cpu_hard))
    resource.setrlimit(resource.RLIMIT_FSIZE, (1024 * 1024, 1024 * 1024))
    resource.setrlimit(resource.RLIMIT_NOFILE, (32, 32))
    if isolated_public:
        allowed_roots = _collect_allowed_read_roots(allowed_pdf_path)
        if sys.platform.startswith('linux'):
            libc = ctypes.CDLL(None, use_errno=True)
            PR_SET_DUMPABLE = 4
            PR_SET_NO_NEW_PRIVS = 38
            if libc.prctl(PR_SET_DUMPABLE, 0, 0, 0, 0) != 0:
                raise OSError('prctl PR_SET_DUMPABLE failed')
            if libc.prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0:
                raise OSError('prctl PR_SET_NO_NEW_PRIVS failed')
            if not _apply_linux_landlock(allowed_roots):
                raise OSError('Linux Landlock isolation could not be enforced')
        _install_public_audit_hook(allowed_roots)
        import socket as _sock

        def _deny_socket(*args, **kwargs):
            raise PermissionError('PDF worker network disabled')

        _sock.socket = _deny_socket  # type: ignore[assignment]
        _sock.create_connection = _deny_socket  # type: ignore[assignment]


def run_pdf_worker(path, *, isolated_public=False, omit_preview=False):
    """Child-process entry point: extract per-page text and coverage metadata safely."""
    path = os.path.abspath(path)
    # Pre-import trusted parser & codec modules BEFORE locking down Landlock + audit hook,
    # so zero untrusted PDF bytes have been touched yet while lazy C-extension/codec loads succeed cleanly.
    try:
        import zlib as _zlib  # noqa: F401
        import unicodedata as _ud  # noqa: F401
        import encodings.utf_8  # noqa: F401
        import encodings.latin_1  # noqa: F401
        import encodings.cp1252  # noqa: F401
        from pypdf import PdfReader, apply_configuration
        from pypdf.generic import ArrayObject
    except ImportError:
        return _failure('unsupported', '服务器缺少支持资源限制的 pypdf 版本，请安装项目依赖后读取 PDF；原文件已保存。')

    try:
        raw_limit = os.environ.get('PA_PDF_MEMORY', '')
        mem_cap = int(raw_limit) if raw_limit.isdigit() else PDF_MEMORY
        mem_cap = max(64 * 1024 * 1024, min(mem_cap, PDF_MEMORY))
        _apply_worker_limits(mem_cap, isolated_public=isolated_public, allowed_pdf_path=path)
    except (ImportError, ValueError, OSError):
        return _failure('error', '当前系统无法建立受限 PDF 解析环境；原文件已保存。')

    try:
        with open(path, 'rb') as fh:
            head = fh.read(16)
        if not head.startswith(b'%PDF-'):
            return _failure('error', '文件内容不是有效的 PDF 文档头；原文件已保存。')

        with apply_configuration(
            maximum_declared_stream_length=PDF_CONTENT,
            array_based_stream_maximum_output_length=PDF_CONTENT,
            zlib_maximum_output_length=PDF_CONTENT,
            lzw_maximum_output_length=PDF_CONTENT,
            run_length_maximum_output_length=PDF_CONTENT,
            brotli_maximum_output_length=PDF_CONTENT,
            jbig2_maximum_output_length=PDF_CONTENT,
            image_maximum_buffer_size=PDF_CONTENT,
            stream_decoding_work_maximum_length=PDF_TOTAL_CONTENT,
            stream_parsing_work_maximum_count=300000,
            stream_filters_maximum_length=4,
            array_maximum_element_count=20000,
            dictionary_maximum_element_count=20000,
            page_tree_maximum_entries=2000,
            page_tree_maximum_depth=30,
            page_tree_maximum_page_entries=200000,
            xform_maximum_invocations_per_extraction=100,
            zlib_maximum_recovery_input_length=100000,
            jbig2dec_binary=None,
        ):
            reader = PdfReader(path, strict=False, root_object_recovery_limit=2000, xref_stream_maximum_entries=200000)
            if reader.is_encrypted:
                return _failure('error', '加密 PDF 暂不支持读取；原文件已保存。')

            total_pages = len(reader.pages)
            pages = []
            total_content = 0
            total_chars = 0
            nonempty_pages = 0
            sparse_pages = 0
            stop_reason = 'complete'

            for page_idx, page in enumerate(reader.pages[:MAX_PDF_PAGES], 1):
                rem = MAX_TOTAL_EXTRACTED_CHARS - total_chars
                if rem <= 0:
                    stop_reason = 'char_limit'
                    break
                contents = page.get('/Contents')
                if contents is not None:
                    contents = contents.get_object()
                    streams = contents if isinstance(contents, ArrayObject) else [contents]
                    if len(streams) > 1000:
                        return _failure('error', 'PDF 单页内容流数量超过限制；原文件已保存。', total_pages=total_pages)
                    for stream in streams:
                        stream = stream.get_object()
                        if hasattr(stream, 'get_data'):
                            decoded = stream.get_data()
                            total_content += len(decoded)
                            if len(decoded) > PDF_CONTENT or total_content > PDF_TOTAL_CONTENT:
                                return _failure('error', 'PDF 解压内容超过安全读取限制；原文件已保存。', total_pages=total_pages)
                            del decoded
                raw_page_text = (page.extract_text() or '').replace('\x00', '')
                cleaned = raw_page_text.strip()
                if cleaned:
                    nonempty_pages += 1
                    if len(cleaned) < SPARSE_PAGE_THRESHOLD:
                        sparse_pages += 1
                else:
                    sparse_pages += 1

                if len(cleaned) > rem:
                    cleaned = cleaned[:rem]
                    pages.append({'page': page_idx, 'text': cleaned, 'chars': len(cleaned), 'truncated': True})
                    total_chars += len(cleaned)
                    stop_reason = 'char_limit'
                    break
                pages.append({'page': page_idx, 'text': cleaned, 'chars': len(cleaned), 'truncated': False})
                total_chars += len(cleaned)

            if stop_reason == 'complete' and total_pages > MAX_PDF_PAGES:
                stop_reason = 'page_limit'

            pages_parsed = len(pages)
            joined = '\n\n'.join(p['text'] for p in pages if p['text']).strip()
            if not joined:
                msg = f'PDF 共 {total_pages} 页，未提取到文本层（可能是扫描件或纯图 PPT，需要 OCR/视觉识别）。'
                return {
                    'status': 'empty',
                    'text': '',
                    'message': msg,
                    'pages': pages,
                    'total_pages': total_pages,
                    'pages_parsed': pages_parsed,
                    'nonempty_pages': 0,
                    'sparse_pages': sparse_pages,
                    'stop_reason': 'empty_text',
                }

            notes = [f'已提取 PDF 文本层（第 1–{pages_parsed}/{total_pages} 页，有字页 {nonempty_pages} 页）；未执行 OCR。']
            if stop_reason == 'page_limit':
                notes.append(f'文档超过 {MAX_PDF_PAGES} 页上限，已保留前 {pages_parsed} 页。')
            elif stop_reason == 'char_limit':
                notes.append(f'提取字符达到 {MAX_TOTAL_EXTRACTED_CHARS:,} 字上限，停在第 {pages_parsed}/{total_pages} 页。')
            if total_pages >= 2 and sparse_pages >= max(1, int(pages_parsed * 0.6)):
                notes.append(f'其中 {sparse_pages}/{pages_parsed} 页文字极少或空白，可能含扫描图/PPT 图片，需结合 OCR 或截图补充。')

            return {
                'status': 'ready',
                'text': '' if omit_preview else joined[:MAX_PREVIEW_CHARS],
                'message': ' '.join(notes),
                'pages': pages,
                'total_pages': total_pages,
                'pages_parsed': pages_parsed,
                'nonempty_pages': nonempty_pages,
                'sparse_pages': sparse_pages,
                'stop_reason': stop_reason,
            }
    except MemoryError:
        return _failure('error', 'PDF 解析超过内存限制；原文件已保存。',
                        error_code='local_memory_limit', error_origin='local')
    except Exception:
        return _failure('error', '无法安全读取此 PDF，可能损坏、超过资源限制或不支持；原文件已保存。')


def _available_mem_bytes():
    """Read Linux MemAvailable / cgroup remaining memory where available, else None."""
    try:
        # Check cgroup v2 memory.max and memory.current first (accurate inside Docker containers!)
        cg_max = Path('/sys/fs/cgroup/memory.max')
        cg_cur = Path('/sys/fs/cgroup/memory.current')
        if cg_max.is_file() and cg_cur.is_file():
            mmax = cg_max.read_text(encoding='ascii').strip()
            mcur = cg_cur.read_text(encoding='ascii').strip()
            if mmax.isdigit() and mcur.isdigit():
                return max(0, int(mmax) - int(mcur))
    except OSError:
        pass
    return None


def _process_rss(pid):
    try:
        proc = subprocess.run(['ps', '-o', 'rss=', '-p', str(pid)], capture_output=True, text=True, timeout=1)
        if proc.returncode == 0 and proc.stdout.strip().isdigit():
            return int(proc.stdout.strip()) * 1024
    except (OSError, subprocess.SubprocessError):
        pass
    return 0


def _kill_and_reap(proc):
    if proc is None:
        return
    try:
        proc.kill()
    except OSError:
        pass
    try:
        proc.wait(timeout=3)
    except (OSError, subprocess.SubprocessError):
        pass


def extract_pdf_structured(path, *, memory_limit=PDF_MEMORY, timeout=PDF_TIMEOUT,
                           cpu_limit=None,
                           isolated_public=False, admission_wait=5.0, min_headroom_bytes=32 * 1024 * 1024):
    """Run hardened PDF worker with admission control, streaming bounded stdout, and RSS/deadline watchdogs."""
    src_path = Path(path).absolute()
    timeout_s = float(timeout)
    deadline = time.monotonic() + timeout_s
    if timeout_s <= 0:
        return _failure('error', 'PDF 解析超过时间上限；原文件已保存，可换较小文件重试。',
                        error_code='local_parse_timeout', error_origin='local')
    if not _PDF_ADMISSION.acquire(timeout=min(timeout_s, max(0, float(admission_wait)))):
        return _failure('error', '当前已有 PDF 正在解析，请稍后重试；原文件已保存。',
                        error_code='local_parse_timeout', error_origin='local')

    sandbox_dir = None
    proc = None
    try:
        min_memory = 64 * 1024 * 1024
        mem_cap = max(min_memory, min(int(memory_limit), PDF_MEMORY))
        if min_headroom_bytes > 0:
            avail = _available_mem_bytes()
            if avail is not None:
                mem_cap = min(mem_cap, avail - min_headroom_bytes)
                if mem_cap < min_memory:
                    return _failure('error', '当前容器可用内存不足，暂跳过重型 PDF 解析以保护服务稳定；原文件已保存。',
                                    error_code='local_memory_limit', error_origin='local')

        target_path = src_path
        work_cwd = src_path.parent
        if isolated_public:
            sandbox_dir = Path(tempfile.mkdtemp(prefix='pa-pdf-iso-'))
            try:
                os.chmod(sandbox_dir, 0o700)
            except OSError:
                pass
            target_path = sandbox_dir / 'input.pdf'
            shutil.copyfile(src_path, target_path)
            work_cwd = sandbox_dir

        cmd = [sys.executable, '-I', '-B', str(Path(__file__).resolve()), '--pdf-worker', str(target_path)]
        if isolated_public:
            cmd.append('--isolated-public')

        if time.monotonic() >= deadline:
            return _failure('error', 'PDF 解析超过时间上限；原文件已保存，可换较小文件重试。',
                            error_code='local_parse_timeout', error_origin='local')

        env = {
            'PATH': os.defpath,
            'PYTHONIOENCODING': 'utf-8',
            'PA_PDF_MEMORY': str(mem_cap),
            'HOME': str(work_cwd),
            'TMPDIR': str(work_cwd),
        }
        eff_cpu = 15
        if cpu_limit is not None:
            try:
                eff_cpu = max(1, min(int(cpu_limit), 300))
            except (TypeError, ValueError):
                eff_cpu = 15
            env['PA_PDF_CPU_LIMIT'] = str(eff_cpu)
        proc_started_at = time.monotonic()
        proc = subprocess.Popen(
            cmd,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            close_fds=True,
            cwd=str(work_cwd),
            env=env,
        )
        chunks = []
        total_out = 0
        sel = selectors.DefaultSelector()
        assert proc.stdout is not None
        sel.register(proc.stdout, selectors.EVENT_READ)
        try:
            while True:
                rem = deadline - time.monotonic()
                if rem <= 0:
                    _kill_and_reap(proc)
                    return _failure('error', 'PDF 解析超过时间上限；原文件已保存，可换较小文件重试。',
                                    error_code='local_parse_timeout', error_origin='local')
                if sys.platform == 'darwin' and _process_rss(proc.pid) > mem_cap:
                    _kill_and_reap(proc)
                    return _failure('error', 'PDF 解析超过内存限制；原文件已保存。',
                                    error_code='local_memory_limit', error_origin='local')
                events = sel.select(timeout=min(0.1, rem))
                if not events:
                    if proc.poll() is not None:
                        # Drain any remaining buffered bytes once child exits
                        tail = os.read(proc.stdout.fileno(), 65536)
                        if tail:
                            total_out += len(tail)
                            if total_out > MAX_WORKER_STDOUT_BYTES:
                                _kill_and_reap(proc)
                                return _failure('error', 'PDF 解析输出超出安全限制；原文件已保存。')
                            chunks.append(tail)
                        break
                    continue
                data = os.read(proc.stdout.fileno(), 65536)
                if not data:
                    break
                total_out += len(data)
                if total_out > MAX_WORKER_STDOUT_BYTES:
                    _kill_and_reap(proc)
                    return _failure('error', 'PDF 解析输出超出安全限制；原文件已保存。')
                chunks.append(data)
            try:
                proc.wait(timeout=max(0, deadline - time.monotonic()))
            except subprocess.TimeoutExpired:
                _kill_and_reap(proc)
                return _failure('error', 'PDF 解析超时，已中止；原文件已保存。',
                                error_code='local_parse_timeout', error_origin='local')
        finally:
            sel.close()
            try:
                proc.stdout.close()
            except OSError:
                pass

        if proc.returncode != 0:
            sigxcpu = getattr(signal, 'SIGXCPU', None)
            sigkill = getattr(signal, 'SIGKILL', None)
            if sigxcpu is not None and proc.returncode == -sigxcpu:
                return _failure('error', '无法安全读取此 PDF，可能超过内存或解析限制；原文件已保存。',
                                error_code='local_parse_timeout', error_origin='local')
            if sigkill is not None and proc.returncode == -sigkill:
                elapsed = time.monotonic() - proc_started_at
                if elapsed >= eff_cpu * 0.85:
                    return _failure('error', '无法安全读取此 PDF，可能超过内存或解析限制；原文件已保存。',
                                    error_code='local_parse_timeout', error_origin='local')
                avail_after = _available_mem_bytes() if min_headroom_bytes > 0 else None
                if avail_after is not None and avail_after <= max(int(min_headroom_bytes), 16 * 1024 * 1024):
                    return _failure('error', '无法安全读取此 PDF，可能超过内存或解析限制；原文件已保存。',
                                    error_code='local_memory_limit', error_origin='local')
                return _failure('error', '无法安全读取此 PDF，可能超过内存或解析限制；原文件已保存。',
                                error_code='', error_origin='local')
            return _failure('error', '无法安全读取此 PDF，可能超过内存或解析限制；原文件已保存。')
        raw = b''.join(chunks)
        parsed = json.loads(raw.decode('utf-8'))
        if not isinstance(parsed, dict) or parsed.get('status') not in {'ready', 'empty', 'unsupported', 'error'}:
            return _failure('error', 'PDF 解析返回格式无效；原文件已保存。')
        if parsed.get('status') == 'ready' and not parsed.get('text'):
            pages = parsed.get('pages') or []
            joined = '\n\n'.join(str(p.get('text') or '') for p in pages if isinstance(p, dict) and p.get('text')).strip()
            parsed['text'] = joined[:MAX_PREVIEW_CHARS]
        return parsed
    except Exception:
        _kill_and_reap(proc)
        return _failure('error', '无法安全读取此 PDF；原文件已保存。')
    finally:
        _PDF_ADMISSION.release()
        if sandbox_dir is not None:
            shutil.rmtree(sandbox_dir, ignore_errors=True)


if __name__ == '__main__':
    if len(sys.argv) >= 3 and sys.argv[1] == '--pdf-worker':
        iso = '--isolated-public' in sys.argv[3:]
        print(json.dumps(run_pdf_worker(sys.argv[2], isolated_public=iso, omit_preview=True), ensure_ascii=False))
