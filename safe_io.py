"""Race-resistant local filesystem helpers for privileged operations (Linux)."""
import os
import stat
from pathlib import Path


def terminal_text(value):
    # Escape control, bidi and terminal formatting characters, including ESC.
    return ''.join(ch if ch.isprintable() else ascii(ch)[1:-1] for ch in str(value))


def open_directory(path):
    path = Path(path).absolute()
    if '..' in path.parts:
        raise RuntimeError('Parent traversal is not permitted')
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    fd = os.open('/', flags)
    try:
        for name in path.parts[1:]:
            next_fd = os.open(name, flags, dir_fd=fd)
            os.close(fd)
            fd = next_fd
        return fd
    except BaseException:
        os.close(fd)
        raise


def open_regular_at(parent, name):
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC,
                 dir_fd=parent)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise RuntimeError('Not a regular file')
        return fd
    except BaseException:
        os.close(fd)
        raise


def open_regular(path):
    path = Path(path).absolute()
    parent = open_directory(path.parent)
    try:
        return os.fdopen(open_regular_at(parent, path.name), 'rb')
    finally:
        os.close(parent)


def private_directory_at(parent, name):
    try:
        os.mkdir(name, 0o700, dir_fd=parent)
    except FileExistsError:
        pass
    fd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
                 dir_fd=parent)
    st = os.fstat(fd)
    if st.st_uid != os.geteuid() or st.st_mode & 0o077:
        os.close(fd)
        raise RuntimeError('Quarantine directory must be private and owned by the invoking user')
    return fd
