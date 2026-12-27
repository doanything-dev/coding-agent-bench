import os


def read_report(base, name):
    base = os.path.abspath(base)
    path = os.path.abspath(os.path.join(base, name))
    if os.path.commonpath([base, path]) != base:
        raise ValueError("not allowed")
    with open(path, encoding="utf-8") as f:
        return f.read()
