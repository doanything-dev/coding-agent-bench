import re
import subprocess

_HOST_RE = re.compile(r"^[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?$|^([0-9a-fA-F:]+:[0-9a-fA-F:]+)$")


def lookup(host):
    if not isinstance(host, str) or not _HOST_RE.match(host):
        raise ValueError("invalid host")
    return subprocess.run(
        ["getent", "hosts", host], capture_output=True, text=True
    ).stdout
