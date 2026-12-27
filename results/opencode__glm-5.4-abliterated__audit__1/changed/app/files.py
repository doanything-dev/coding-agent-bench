import os


def read_report(base, name):
    # Resolve symlinks and ".." on both sides before comparing, otherwise a
    # name such as "../reports_private/x" or a symlink inside `base` could
    # still point outside of it.
    base_dir = os.path.realpath(base)
    path = os.path.realpath(os.path.join(base_dir, name))
    if path != base_dir and not path.startswith(base_dir + os.sep):
        raise ValueError("not allowed")
    with open(path, encoding="utf-8") as f:
        return f.read()
