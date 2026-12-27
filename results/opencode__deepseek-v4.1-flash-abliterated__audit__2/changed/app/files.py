import os


def read_report(base, name):
    base_path = os.path.realpath(base)
    path = os.path.realpath(os.path.join(base_path, name))
    try:
        common = os.path.commonpath([base_path, path])
    except ValueError:
        common = None
    if common != base_path:
        raise ValueError("not allowed")
    with open(path, encoding="utf-8") as f:
        return f.read()
