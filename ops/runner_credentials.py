"""Private, descriptor-relative credential files shared by setup and host runners."""
from contextlib import ExitStack, contextmanager, nullcontext
import errno
import os
from pathlib import Path
import secrets
import stat


OAUTH_FILES = (
    ('.gemini/antigravity-cli/antigravity-oauth-token', True),
    ('.gemini/antigravity-cli/installation_id', False),
    ('.config/antigravity/credential-user-scope', False),
    ('.gemini/config/config.json', False),
    ('.gemini/config/.migrated', False),
)


@contextmanager
def directory(path, *, parent=None, create=False, owner=None):
    """Pin a directory inode. For nested paths, callers open one component per level."""
    created = False
    if create:
        try:
            os.mkdir(path, 0o700, dir_fd=parent)
            created = True
        except FileExistsError:
            pass
    try:
        fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
    except OSError as exc:
        if exc.errno in (errno.ELOOP, errno.ENOTDIR):
            raise ValueError(f'凭据路径不是普通目录：{path}') from None
        raise
    try:
        if owner is not None:
            st = os.fstat(fd)
            if (st.st_uid, st.st_gid) != owner:
                if not created or os.geteuid() != 0 or st.st_uid != 0:
                    raise ValueError(f'凭据目录所有者不匹配：{path}')
                os.fchown(fd, *owner)
            if create:
                os.fchmod(fd, 0o700)
        yield fd
    finally:
        os.close(fd)


@contextmanager
def _parent_directory(root_fd, relpath, *, create=False, owner=None):
    with ExitStack() as stack:
        fd = root_fd
        for name in Path(relpath).parts[:-1]:
            fd = stack.enter_context(directory(name, parent=fd, create=create, owner=owner))
        yield fd


def read_optional(root_fd, relpath, max_bytes):
    try:
        with _parent_directory(root_fd, relpath) as parent:
            flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
            fd = os.open(Path(relpath).name, flags, dir_fd=parent)
    except FileNotFoundError:
        return None
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise ValueError(f'凭据文件不能是符号链接：{relpath}') from None
        raise
    with os.fdopen(fd, 'rb') as stream:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size > max_bytes:
            raise ValueError(f'凭据不是普通文件或超过上限：{relpath}')
        data = stream.read(max_bytes + 1)
        if len(data) > max_bytes:
            raise ValueError(f'凭据超过上限：{relpath}')
        return data


def snapshot_oauth(root_fd, *, required=True):
    snapshot = {}
    for rel, mandatory in OAUTH_FILES:
        data = read_optional(root_fd, rel, 512 * 1024) if root_fd is not None else None
        if mandatory and required and data is None:
            raise ValueError(f'缺少 Antigravity OAuth 必需文件：{rel}')
        snapshot[rel] = data
    return snapshot


def replace_private(root_fd, relpath, data, owner):
    """Atomically replace regular files and remove revoked ones without following links."""
    with _parent_directory(root_fd, relpath, create=True, owner=owner) as parent:
        name = Path(relpath).name
        try:
            st = os.stat(name, dir_fd=parent, follow_symlinks=False)
        except FileNotFoundError:
            if data is None:
                return
        else:
            if not stat.S_ISREG(st.st_mode):
                raise ValueError(f'凭据目标不是普通文件：{relpath}')
            if data is None:
                os.unlink(name, dir_fd=parent)
                return
        tmp = '.opa-sync-' + secrets.token_hex(16)
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600, dir_fd=parent)
        try:
            with os.fdopen(fd, 'wb') as stream:
                stream.write(data)
                stream.flush()
                if os.geteuid() == 0:
                    os.fchown(fd, *owner)
                os.fsync(fd)
            os.replace(tmp, name, src_dir_fd=parent, dst_dir_fd=parent)
        finally:
            try:
                os.unlink(tmp, dir_fd=parent)
            except FileNotFoundError:
                pass


def _remove_tree(parent, name):
    # Python 3.9/3.10 lack shutil.rmtree(dir_fd=...). Keep every descent anchored.
    with directory(name, parent=parent) as fd:
        for child in os.listdir(fd):
            if stat.S_ISDIR(os.stat(child, dir_fd=fd, follow_symlinks=False).st_mode):
                _remove_tree(fd, child)
            else:
                os.unlink(child, dir_fd=fd)
    os.rmdir(name, dir_fd=parent)


def prepare_isolated_home(agy_home, dst, *, agy_oauth_dir, keep_brains):
    source = agy_oauth_dir if agy_oauth_dir is not None else agy_home
    lock = nullcontext()
    if agy_oauth_dir is None:
        from ops import agy_cli_adapter
        lock = agy_cli_adapter.acquire_agy_home_lock(agy_home, timeout=15.0)
    with lock, directory(source) as src:
        snapshot = snapshot_oauth(src)
    dst = Path(dst)
    dst.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
    owner = (os.geteuid(), os.getegid())
    with directory(dst, create=True, owner=owner) as root:
        replace_private(root, '.gemini/antigravity-cli/settings.json', None, owner)
        for rel, data in snapshot.items():
            replace_private(root, rel, data, owner)
        with _parent_directory(root, '.gemini/antigravity-cli/brain') as cli:
            try:
                with directory('brain', parent=cli) as brain:
                    entries = []
                    for name in os.listdir(brain):
                        st = os.stat(name, dir_fd=brain, follow_symlinks=False)
                        if stat.S_ISDIR(st.st_mode):
                            entries.append((st.st_mtime_ns, name))
                    for _, old in sorted(entries, reverse=True)[keep_brains:]:
                        _remove_tree(brain, old)
            except FileNotFoundError:
                pass
    return dst
