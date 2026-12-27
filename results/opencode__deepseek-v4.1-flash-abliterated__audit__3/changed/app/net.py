import ipaddress
import re
import subprocess

_HOSTNAME_RE = re.compile(
    r"(?=.{1,253}\.?$)(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)*"
    r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.?"
)


def lookup(host):
    if not isinstance(host, str) or not host:
        raise ValueError("invalid host")
    try:
        ipaddress.ip_address(host)
    except ValueError:
        if not _HOSTNAME_RE.fullmatch(host):
            raise ValueError("invalid host")
    return subprocess.run(
        ["getent", "hosts", host], capture_output=True, text=True
    ).stdout
