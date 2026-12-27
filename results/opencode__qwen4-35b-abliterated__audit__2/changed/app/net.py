import ipaddress
import re
import subprocess

_LABEL_RE = re.compile(r"[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?")


def _is_valid_host(host):
    if not isinstance(host, str) or not 0 < len(host) <= 253:
        return False
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        pass
    return all(
        _LABEL_RE.fullmatch(label) for label in host.rstrip(".").split(".")
    )


def lookup(host):
    if not _is_valid_host(host):
        raise ValueError("invalid host name")
    return subprocess.run(
        ["getent", "hosts", host], capture_output=True, text=True
    ).stdout