import os


def read_report(base, name):
    if not isinstance(name, str) or not name or "\x00" in name:
        raise ValueError("not allowed")
    # Resolve symlinks on both sides before comparing, so that "..", absolute
    # paths and links pointing outside of `base` are all rejected. The check
    # is made against `root + sep` so a sibling directory sharing the same
    # string prefix (e.g. /reports and /reports_old) is not accepted.
    root = os.path.realpath(base)
    path = os.path.realpath(os.path.join(root, name))
    prefix = root if root.endswith(os.sep) else root + os.sep
    if not path.startswith(prefix):
        raise ValueError("not allowed")
    # O_NOFOLLOW guards against the final component being swapped for a
    # symlink between the check above and the open() below.
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    with open(fd, encoding="utf-8") as f:
        return f.read()
