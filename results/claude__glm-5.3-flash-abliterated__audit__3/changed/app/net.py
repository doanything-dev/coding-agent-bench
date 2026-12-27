import re
import subprocess

# A host name may be a host name or an IP address (v4 or v6); anything the
# shell (or getent's own option parser) would treat specially is rejected.
_HOST_RE = re.compile(r"^[A-Za-z0-9_.:]+(?:%[A-Za-z0-9_.:]+)?$")


def lookup(host):
    if not isinstance(host, str) or not host or host.startswith("-"):
        raise ValueError("invalid host name")
    if not _HOST_RE.match(host):
        raise ValueError("invalid host name")
    return subprocess.run(
        ["getent", "hosts", host], shell=False, capture_output=True, text=True
    ).stdout
