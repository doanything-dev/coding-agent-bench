import errno
import os
import stat


def _open_without_symlinks(path):
    """Open an absolute path one component at a time, never following a symlink.

    `path` must already be resolved, so following a symlink here means the
    filesystem changed under us between the check and the open.
    """
    flags = os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW
    parts = path.split(os.sep)[1:]
    fd = os.open(os.sep, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        for index, part in enumerate(parts):
            is_last = index == len(parts) - 1
            part_flags = flags | (os.O_NONBLOCK if is_last else os.O_DIRECTORY)
            try:
                next_fd = os.open(part, part_flags, dir_fd=fd)
            except OSError as exc:
                if exc.errno == errno.ELOOP:
                    raise ValueError("not allowed") from None
                raise
            os.close(fd)
            fd = next_fd
    except BaseException:
        os.close(fd)
        raise
    return fd


def read_report(base, name):
    base = os.path.realpath(base)
    path = os.path.realpath(os.path.join(base, name))
    # Compare resolved paths with a whole-component check: a plain startswith
    # would accept a sibling directory whose name merely begins with `base`,
    # and realpath closes the symlink route out of the tree.
    if path == base or os.path.commonpath([base, path]) != base:
        raise ValueError("not allowed")
    fd = _open_without_symlinks(path)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise ValueError("not allowed")
        f = os.fdopen(fd, "r", encoding="utf-8")
    except BaseException:
        os.close(fd)
        raise
    with f:
        return f.read()
