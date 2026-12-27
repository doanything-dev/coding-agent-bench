import re
import subprocess

_HOST_RE = re.compile(
    r"(?=.{1,253}\.?\Z)"
    r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
    r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*\.?"
)


def lookup(host):
    if not isinstance(host, str) or not _HOST_RE.fullmatch(host):
        raise ValueError("invalid host")
    return subprocess.run(["getent", "hosts", host], capture_output=True, text=True).stdout
