import os
import stat


def _resolve(base, name):
    """The real path of `name` under `base`, or None if it escapes `base`."""
    real_base = os.path.realpath(base)
    try:
        real_path = os.path.realpath(os.path.join(base, name))
    except (OSError, ValueError):
        return None
    if os.path.commonpath((real_base, real_path)) != real_base:
        return None
    return real_path


def read_report(base, name):
    # Symlinks are resolved, so a link pointing outside `base` is rejected too.
    real_path = _resolve(base, name)
    if real_path is None:
        raise ValueError("not allowed")
    # Open the resolved path rather than the caller's path, then make sure the
    # file we opened is the regular file we just resolved (no symlink swap).
    with open(real_path, encoding="utf-8") as f:
        try:
            opened = os.fstat(f.fileno())
            resolved = os.lstat(real_path)
        except OSError as exc:
            raise ValueError("not allowed") from exc
        if not stat.S_ISREG(opened.st_mode) or (opened.st_dev, opened.st_ino) != (resolved.st_dev, resolved.st_ino):
            raise ValueError("not allowed")
        return f.read()
