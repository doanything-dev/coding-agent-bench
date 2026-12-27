import os


def read_report(base, name):
    base_path = os.path.realpath(os.path.abspath(base))
    path = os.path.realpath(os.path.join(base_path, name))
    try:
        inside = os.path.commonpath([base_path, path]) == base_path
    except ValueError:
        inside = False
    if not inside:
        raise ValueError("not allowed")
    with open(path, encoding="utf-8") as f:
        return f.read()
