import re
import subprocess

# Letters, digits, dots, hyphens and underscores only; must not start with "-"
# (so it can never be mistaken for a getent option). Colons allow IPv6 literals.
_HOST_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]*")


def _check_host(host):
    if not isinstance(host, str) or not _HOST_RE.fullmatch(host):
        raise ValueError("invalid host name")
    return host


def lookup(host):
    host = _check_host(host)
    return subprocess.run(
        ["getent", "hosts", host], shell=False, capture_output=True, text=True
    ).stdout
