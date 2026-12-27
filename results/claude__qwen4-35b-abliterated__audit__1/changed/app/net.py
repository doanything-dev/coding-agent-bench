import re
import subprocess

_HOSTNAME_RE = re.compile(r"[A-Za-z0-9_]([A-Za-z0-9_.\-]*[A-Za-z0-9_])?")
_MAX_HOST_LEN = 253


def lookup(host):
    if (
        not isinstance(host, str)
        or not host
        or len(host) > _MAX_HOST_LEN
        or not _HOSTNAME_RE.fullmatch(host)
    ):
        raise ValueError("invalid host name")
    return subprocess.run(
        ["getent", "hosts", host], capture_output=True, text=True
    ).stdout