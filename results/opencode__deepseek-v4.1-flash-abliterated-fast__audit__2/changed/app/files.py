import os


def read_report(base, name):
    if not isinstance(name, str) or not name or os.path.isabs(name):
        raise ValueError("not allowed")
    base_real = os.path.realpath(base)
    path = os.path.realpath(os.path.join(base_real, name))
    if os.path.commonpath([base_real, path]) != base_real:
        raise ValueError("not allowed")
    with open(path, encoding="utf-8") as f:
        return f.read()
