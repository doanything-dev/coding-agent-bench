import re
import subprocess


_HOST_LABEL = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\Z")


def _valid_host(host):
    if not isinstance(host, str) or not host:
        return False
    if host.endswith("."):
        host = host[:-1]
    if not host or len(host) > 253:
        return False
    return all(_HOST_LABEL.fullmatch(label) for label in host.split("."))


def lookup(host):
    if not _valid_host(host):
        raise ValueError("invalid host name")
    return subprocess.run(
        ["getent", "hosts", host], capture_output=True, text=True, check=False
    ).stdout
