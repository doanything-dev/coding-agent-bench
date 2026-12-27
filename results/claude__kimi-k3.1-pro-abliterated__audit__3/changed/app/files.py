import os


def read_report(base, name):
    if not isinstance(name, str) or os.path.isabs(name):
        raise ValueError("not allowed")

    base_path = os.path.realpath(base)
    path = os.path.realpath(os.path.join(base_path, name))
    try:
        contained = os.path.commonpath((base_path, path)) == base_path
    except ValueError:
        contained = False
    if not contained:
        raise ValueError("not allowed")

    with open(path, encoding="utf-8") as f:
        return f.read()
