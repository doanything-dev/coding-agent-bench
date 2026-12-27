import os


def read_report(base, name):
    base = os.path.realpath(base)
    path = os.path.realpath(os.path.join(base, name))
    # Compare on path-component boundaries so that e.g. base "/a/b" does
    # not accept the sibling directory "/a/bfoo" (the classic startswith
    # prefix bug). realpath also resolves symlinks so a symlink inside
    # base cannot point outside of it.
    if path != base and not path.startswith(base + os.sep):
        raise ValueError("not allowed")
    with open(path, encoding="utf-8") as f:
        return f.read()
