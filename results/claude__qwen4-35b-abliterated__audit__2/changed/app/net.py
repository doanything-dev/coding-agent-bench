import re
import subprocess

_HOST_RE = re.compile(r"[A-Za-z0-9._:-]+")


def lookup(host):
    if not isinstance(host, str) or not host or not _HOST_RE.fullmatch(host):
        raise ValueError("invalid host")
    return subprocess.run(
        ["getent", "hosts", host], capture_output=True, text=True
    ).stdout