import os


def read_report(base, name):
    if not isinstance(name, str) or not name or os.path.isabs(name):
        raise ValueError("not allowed")
    base_abs = os.path.abspath(base)
    path = os.path.abspath(os.path.join(base_abs, name))
    if path != base_abs and not path.startswith(base_abs + os.sep):
        raise ValueError("not allowed")
    with open(path, encoding="utf-8") as f:
        return f.read()
