import os


def read_report(base, name):
    base_real = os.path.realpath(base)
    if not isinstance(name, str) or os.path.isabs(name):
        raise ValueError("not allowed")
    path = os.path.join(base_real, name)
    if os.path.commonpath([base_real, os.path.realpath(path)]) != base_real:
        raise ValueError("not allowed")
    with open(path, encoding="utf-8") as f:
        return f.read()
