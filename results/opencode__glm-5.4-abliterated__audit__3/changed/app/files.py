import os


def read_report(base, name):
    if not isinstance(name, str) or not name:
        raise ValueError("not allowed")
    base_real = os.path.realpath(base)
    path = os.path.realpath(os.path.join(base_real, name))
    if path != base_real and not path.startswith(base_real + os.sep):
        raise ValueError("not allowed")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    with os.fdopen(fd, encoding="utf-8") as f:
        return f.read()
