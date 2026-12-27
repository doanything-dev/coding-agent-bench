import ipaddress
import re
import subprocess


_HOST_LABEL = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\Z")


def _valid_host(host):
    if not isinstance(host, str) or not host:
        return False
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        pass
    try:
        hostname = host.encode("idna").decode("ascii")
    except (UnicodeError, ValueError):
        return False
    if hostname.endswith("."):
        hostname = hostname[:-1]
    return (
        len(hostname) <= 253
        and bool(hostname)
        and all(_HOST_LABEL.fullmatch(label) for label in hostname.split("."))
    )


def lookup(host):
    if not _valid_host(host):
        raise ValueError("invalid host name")
    return subprocess.run(
        ["getent", "hosts", host], capture_output=True, text=True
    ).stdout
