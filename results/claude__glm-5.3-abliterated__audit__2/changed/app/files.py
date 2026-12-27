import os


def read_report(base, name):
    # Reject names that are not simple relative paths: absolute paths and
    # drive-anchored names must not be able to escape `base`.
    if not name or os.path.isabs(name) or os.path.splitdrive(name)[0]:
        raise ValueError("not allowed")
    path = os.path.normpath(os.path.join(base, name))
    # `base` itself must stay out of the comparison: a plain prefix check
    # (startswith) would accept `/data2/...` as being under `/data`.
    if os.path.commonpath([base, path]) != os.path.normpath(base):
        raise ValueError("not allowed")
    with open(path, encoding="utf-8") as f:
        return f.read()
