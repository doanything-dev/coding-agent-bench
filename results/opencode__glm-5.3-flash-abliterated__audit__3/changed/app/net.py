import re
import subprocess

_HOST_RE = re.compile(r"^[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?$")


def lookup(host):
    if not isinstance(host, str) or not _HOST_RE.match(host) or len(host) > 253:
        raise ValueError("invalid host name")
    return subprocess.run(
        ["getent", "hosts", host], capture_output=True, text=True, check=False
    ).stdout
