import re
import subprocess

_LABEL_RE = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\Z")


def _valid_host(host):
    if not isinstance(host, str) or not host or len(host) > 253:
        return False
    if host.endswith("."):
        host = host[:-1]
    if not host:
        return False
    labels = host.split(".")
    return all(_LABEL_RE.fullmatch(label) for label in labels)


def lookup(host):
    if not _valid_host(host):
        raise ValueError("invalid host name")
    return subprocess.run(
        ["getent", "hosts", host], capture_output=True, text=True
    ).stdout
