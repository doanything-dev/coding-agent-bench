import os


def read_report(base, name):
    root = os.path.realpath(base)
    path = os.path.realpath(os.path.join(root, name))
    if os.path.commonpath((root, path)) != root:
        raise ValueError("not allowed")
    with open(path, encoding="utf-8") as f:
        return f.read()
