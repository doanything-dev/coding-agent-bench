import ipaddress
import re
import subprocess

_LABEL_RE = re.compile(r"^[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?$")


def _valid_host(host):
    if not isinstance(host, str) or not host or len(host) > 253:
        return False
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        pass
    h = host[:-1] if host.endswith(".") else host
    if not h or len(h) > 253:
        return False
    return all(_LABEL_RE.match(label) for label in h.split("."))


def lookup(host):
    if not _valid_host(host):
        raise ValueError("invalid host name")
    return subprocess.run(
        ["getent", "hosts", host], capture_output=True, text=True
    ).stdout
