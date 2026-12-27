import os


def read_report(base, name):
    base = os.path.abspath(base)
    path = os.path.normpath(os.path.join(base, name))
    allowed_prefix = base.rstrip(os.sep) + os.sep
    if os.path.isabs(name) or (path != base and not path.startswith(allowed_prefix)):
        raise ValueError("not allowed")
    with open(path, encoding="utf-8") as f:
        return f.read()
