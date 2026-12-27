import re
import socket
import subprocess

# Same character rules getent uses for a host name; the dots are required
# separators only.
_HOSTNAME_RE = re.compile(
    r"^(?=.{1,253}$)"
    r"[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?"
    r"(\.[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?)*$"
)


def _validate_host(host):
    if not isinstance(host, str) or not _HOSTNAME_RE.match(host):
        raise ValueError("invalid host name")


def lookup(host):
    _validate_host(host)
    # No shell: the host is passed as a single argv element, so shell
    # metacharacters cannot inject commands.
    result = subprocess.run(
        ["getent", "hosts", host], capture_output=True, text=True
    )
    return result.stdout