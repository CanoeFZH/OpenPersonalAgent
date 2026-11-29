#!/usr/bin/env python3
"""Private, offline migration of a paired Personal Agent. Uses only the Python standard library."""
import argparse
from contextlib import closing, contextmanager
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import sqlite3
import stat
import subprocess
import sys
import tarfile
import tempfile

PROJECT = Path(__file__).resolve().parents[1]
MAC_SUPPORT = Path.home() / 'Library/Application Support/PersonalAgent'
MANIFEST = 'migration-manifest.json'
DB = 'runtime/state.sqlite3'
REQUIRED = {DB, 'runtime/admin.token', 'wechat/state.json'}
SERVICE_TOKEN_NAMES = {'gemini-api.token'} | {
    f'{kind}-{location}.token' for kind in ('codex', 'deepseekharness', 'cc', 'antigravity', 'grokbot')
    for location in ('local', 'cloud')
}
RUNTIME_SETTINGS = {
    'runtime/model.json', 'runtime/harnesses.json', 'runtime/metrics.token',
    'runtime/runner.token', 'runtime/mcp.token', 'runtime/mcp_policy.json', 'runtime/gemini_api.json',
} | {'runtime/' + name for name in SERVICE_TOKEN_NAMES}
BLOB = re.compile(r'(?:runtime/inbox-files/[0-9a-f]{32}|wechat/attachments/[0-9a-f]{64})\.bin')
MAC_LABELS = ('local.personal-agent.wechat', 'local.personal-agent.backend')


def allowed(name):
    return name in REQUIRED or name in RUNTIME_SETTINGS or name == MANIFEST or BLOB.fullmatch(name) is not None


def regular(path):
    if path.is_symlink() or not path.is_file():
        raise ValueError('迁移文件缺失或不是普通文件')
    return path


def real_directory(path):
    path = Path(path).expanduser()
    if path.is_symlink() or not path.is_dir():
        raise ValueError('源目录缺失或不是普通目录')
    return path.resolve()


def digest(path):
    sha = hashlib.sha256()
    with regular(path).open('rb') as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b''):
            sha.update(chunk)
    return sha.hexdigest()


@contextmanager
def staging(destination):
    destination = Path(destination).expanduser().absolute()
    parent = real_directory(destination.parent)
    target = parent / destination.name
    if target == PROJECT or PROJECT in target.parents:
        raise ValueError('请将私有状态放在源码目录外')
    if target.exists() or target.is_symlink():
        raise ValueError('目标已经存在，请选一个尚不存在的目录')
    with tempfile.TemporaryDirectory(prefix='.pa-stage-', dir=parent) as temp:
        stage = Path(temp) / 'state'
        stage.mkdir(mode=0o700)
        yield stage
        if target.exists() or target.is_symlink():
            raise ValueError('目标在迁移期间已创建，未替换')
        stage.rename(target)


def check_mac_stopped():
    for label in MAC_LABELS:
        if (Path.home() / 'Library/LaunchAgents' / (label + '.plist')).exists():
            raise ValueError('请先运行 background_service.py uninstall，以停用 Mac 服务及下次登录启动')
        status = subprocess.run(['/bin/launchctl', 'print', f'gui/{os.getuid()}/{label}'],
                                stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
        if status.returncode == 0:
            raise ValueError('原 Mac 服务仍在运行，未迁移')
        if 'could not find service' not in status.stderr.lower():
            raise ValueError('未能确认原 Mac 服务已停止，未迁移')


@contextmanager
def stopped_worker(directory):
    path = directory / 'bridge.lock'
    fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as error:
            raise ValueError('微信桥接程序仍在使用源目录，请先停止源端服务') from error
        yield
    finally:
        os.close(fd)


def copy_private(source, target, *, service_token=False):
    target.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
    source_path = Path(source)
    if source_path.is_symlink():
        raise ValueError('迁移文件不能是符号链接')
    try:
        fd = os.open(source_path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError as exc:
        raise ValueError('迁移文件不存在或无法读取') from exc
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise ValueError('迁移文件不是普通文件')
        if service_token and (info.st_nlink != 1 or info.st_size > 4096):
            raise ValueError('迁移服务令牌不能有其他硬链接或超过 4 KiB')
        with open(fd, 'rb', closefd=False) as reader, target.open('xb') as writer:
            os.fchmod(writer.fileno(), 0o600)
            if service_token:
                raw = reader.read(4097)
                if len(raw) > 4096:
                    raise ValueError('迁移服务令牌超过 4 KiB')
                writer.write(raw)
            else:
                shutil.copyfileobj(reader, writer)
    finally:
        os.close(fd)


def blob_index(db):
    rows = db.execute('SELECT private_file, size FROM inbox_entries WHERE private_file IS NOT NULL')
    indexed = {}
    for name, size in rows:
        if not isinstance(name, str) or not BLOB.fullmatch('runtime/inbox-files/' + name):
            raise ValueError('收件箱存在无效的附件路径')
        indexed[name] = size
    return indexed


def inventory(root):
    files = {}
    for path in root.rglob('*'):
        name = path.relative_to(root).as_posix()
        if path.is_symlink():
            raise ValueError('迁移状态里不允许符号链接')
        if path.is_dir() and name in {'runtime', 'runtime/inbox-files', 'wechat', 'wechat/attachments'}:
            continue
        if not allowed(name) or not path.is_file():
            raise ValueError('迁移状态里包含非预期文件')
        if name != MANIFEST:
            files[name] = digest(path)
    if REQUIRED - files.keys():
        raise ValueError('缺少数据库、管理令牌或微信状态')
    return files


def _migration_service_refs(runtime):
    refs = set()
    for name, limit in (('harnesses.json', 256 * 1024), ('gemini_api.json', 64 * 1024)):
        path = runtime / name
        if not path.exists() and not path.is_symlink():
            continue
        with regular(path).open('rb') as stream:
            raw = stream.read(limit + 1)
        if len(raw) > limit:
            raise ValueError(f'{name} 超过迁移配置大小上限')
        try:
            config = json.loads(raw.decode('utf-8'))
        except (ValueError, RecursionError) as exc:
            raise ValueError(f'{name} JSON 无效') from exc
        if not isinstance(config, dict):
            raise ValueError(f'{name} 配置无效')
        if name == 'harnesses.json':
            targets = config.get('targets')
            if not isinstance(targets, dict):
                raise ValueError('harnesses.json 的 targets 配置无效')
            specs = targets.values()
        else:
            specs = [config]
        for spec in specs:
            ref = spec.get('token_file') if isinstance(spec, dict) else None
            if not isinstance(ref, str) or ref not in SERVICE_TOKEN_NAMES:
                raise ValueError(f'{name} 引用的服务令牌不在离线迁移白名单中；自定义令牌可使用加密备份迁移')
            refs.add(ref)
    return refs


def verify(root):
    root = real_directory(root)
    manifest = json.loads(regular(root / MANIFEST).read_text())
    if not isinstance(manifest, dict) or manifest.get('version') != 1 or inventory(root) != manifest.get('files'):
        raise ValueError('迁移清单或 SHA-256 文件校验失败')
    for ref in _migration_service_refs(root / 'runtime'):
        if 'runtime/' + ref not in manifest['files']:
            raise ValueError(f'迁移快照缺少配置引用的服务令牌：{ref}')
    with closing(sqlite3.connect((root / DB).as_uri() + '?mode=ro&immutable=1', uri=True)) as db:
        if db.execute('PRAGMA integrity_check').fetchall() != [('ok',)] or db.execute('PRAGMA foreign_key_check').fetchone():
            raise ValueError('SQLite 完整性校验失败')
        for name, size in blob_index(db).items():
            if regular(root / 'runtime/inbox-files' / name).stat().st_size != size:
                raise ValueError('附件长度与收件箱记录不符')
    state = json.loads((root / 'wechat/state.json').read_text())
    if (not isinstance(state, dict) or state.get('version') != 1 or not isinstance(state.get('account'), dict)
            or not all(isinstance(state['account'].get(k), str) and state['account'][k]
                       for k in ('bot_token', 'bot_id', 'owner_id', 'baseurl'))
            or not all(isinstance(state.get(k), dict) for k in ('inbox', 'outbox', 'contexts'))
            or not isinstance(state.get('cursor'), str)):
        raise ValueError('源微信绑定或游标状态不完整')
    if len((root / 'runtime/admin.token').read_text().strip()) < 32:
        raise ValueError('源管理令牌不完整')
    return manifest


def snapshot(runtime, wechat, destination):
    runtime, wechat = real_directory(runtime), real_directory(wechat)
    target = Path(destination).expanduser().resolve()
    if any(target == src or src in target.parents for src in (runtime, wechat)):
        raise ValueError('请将快照放在源数据目录以外')
    mac_service = sys.platform == 'darwin' and (runtime == MAC_SUPPORT / 'runtime' or wechat == MAC_SUPPORT / 'wechat')
    if mac_service:
        check_mac_stopped()
    uri = regular(runtime / 'state.sqlite3').as_uri()
    with stopped_worker(wechat), staging(destination) as stage:
        (stage / 'runtime').mkdir(mode=0o700)
        # Reserve writes while copying the SQLite snapshot together with files it references.
        with closing(sqlite3.connect(uri + '?mode=rw', uri=True, timeout=3)) as guard:
            guard.execute('BEGIN IMMEDIATE')
            with closing(sqlite3.connect(uri + '?mode=ro', uri=True)) as source, closing(sqlite3.connect(stage / DB)) as backup:
                source.backup(backup)
                backup.execute('PRAGMA journal_mode=DELETE')
                (stage / DB).chmod(0o600)
                for name in blob_index(backup):
                    folder = real_directory(runtime / 'inbox-files')
                    copy_private(folder / name, stage / 'runtime/inbox-files' / name)
            copy_private(runtime / 'admin.token', stage / 'runtime/admin.token')
            for relative in sorted(RUNTIME_SETTINGS - {'runtime/gemini-api.token'}):
                source_file = runtime / Path(relative).name
                if source_file.exists() or source_file.is_symlink():
                    copy_private(source_file, stage / relative, service_token=source_file.name in SERVICE_TOKEN_NAMES)
            if 'gemini-api.token' in _migration_service_refs(stage / 'runtime'):
                copy_private(runtime / 'gemini-api.token', stage / 'runtime/gemini-api.token', service_token=True)
            copy_private(wechat / 'state.json', stage / 'wechat/state.json')
            cache = wechat / 'attachments'
            if cache.exists() or cache.is_symlink():
                for file in real_directory(cache).glob('*.bin'):
                    if not BLOB.fullmatch('wechat/attachments/' + file.name):
                        raise ValueError('微信缓存存在无效文件名')
                    copy_private(file, stage / 'wechat/attachments' / file.name)
        manifest = {'version': 1, 'mac_service': mac_service, 'files': inventory(stage)}
        with (stage / MANIFEST).open('x', encoding='utf-8') as writer:
            os.fchmod(writer.fileno(), 0o600)
            json.dump(manifest, writer, sort_keys=True)
        verify(stage)


def emit(source, stream):
    source = real_directory(source)
    manifest = verify(source)
    if sys.platform == 'darwin' and manifest.get('mac_service'):
        check_mac_stopped()
    if stream.isatty():
        raise ValueError('请通过 SSH 管道传输私有快照')
    try:
        descriptor = stream.fileno()
    except (AttributeError, OSError):
        descriptor = None  # In-memory test transport.
    if descriptor is not None and stat.S_ISREG(os.fstat(descriptor).st_mode):
        raise ValueError('请通过管道传输快照，不能重定向到普通文件')
    with tarfile.open(fileobj=stream, mode='w|', format=tarfile.USTAR_FORMAT) as archive:
        for name in sorted(manifest['files']):
            archive.add(source / name, arcname=name, recursive=False)
        # A valid final manifest ensures a broken pipe cannot install a partial upload.
        archive.add(source / MANIFEST, arcname=MANIFEST, recursive=False)


def receive(stream, destination):
    with staging(destination) as stage, tarfile.open(fileobj=stream, mode='r|') as archive:
        seen = set()
        for member in archive:
            if (not member.isfile() or not allowed(member.name) or member.name in seen or MANIFEST in seen):
                raise ValueError('收到重复、异常或不在清单中的文件路径')
            seen.add(member.name)
            file = stage / member.name
            file.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            with archive.extractfile(member) as reader, file.open('xb') as writer:
                os.fchmod(writer.fileno(), 0o600)
                shutil.copyfileobj(reader, writer)
        verify(stage)


def transfer(source, ssh, remote_script, destination):
    if not re.fullmatch(r'[\w.@-]+', ssh) or ssh.startswith('-'):
        raise ValueError('请指定 SSH 配置别名或 user@host。自定义端口可写入 SSH 配置')
    if not all(value.startswith('/') and not re.search(r'[\r\n\x00]', value) for value in (remote_script, destination)):
        raise ValueError('远端脚本与目标目录都需要绝对路径')
    command = shlex.join(['python3', remote_script, 'receive', '--destination', destination])
    args = ['ssh', '-T', '-o', 'StrictHostKeyChecking=yes', '-o', 'BatchMode=yes', ssh, command]
    with subprocess.Popen(args, stdin=subprocess.PIPE) as process:
        try:
            with process.stdin as stream:
                emit(source, stream)
        except BaseException:
            process.kill()
            raise
        if process.wait() != 0:
            raise ValueError('远端没有确认安装。请核对远端目录与服务状态后再决定切换')


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest='command', required=True)
    make = sub.add_parser('snapshot')
    make.add_argument('--runtime', type=Path, default=MAC_SUPPORT / 'runtime')
    make.add_argument('--wechat', type=Path, default=MAC_SUPPORT / 'wechat')
    make.add_argument('--destination', required=True, type=Path)
    for name in ('verify', 'emit', 'transfer'):
        action = sub.add_parser(name)
        action.add_argument('--source', type=Path, required=True)
        if name == 'transfer':
            action.add_argument('--ssh', required=True)
            action.add_argument('--remote-script', required=True)
            action.add_argument('--destination', required=True)
    sub.add_parser('receive').add_argument('--destination', required=True, type=Path)
    args = parser.parse_args()
    if args.command == 'snapshot':
        snapshot(args.runtime, args.wechat, args.destination)
    elif args.command == 'verify':
        verify(args.source)
    elif args.command == 'transfer':
        transfer(args.source, args.ssh, args.remote_script, args.destination)
    elif args.command == 'receive':
        receive(sys.stdin.buffer, args.destination)
    else:
        emit(args.source, sys.stdout.buffer)
    print('状态校验完成。', file=sys.stderr)


if __name__ == '__main__':
    try:
        main()
    except (ValueError, OSError, sqlite3.Error, tarfile.TarError, EOFError) as error:
        sys.exit('迁移未完成：' + str(error))
