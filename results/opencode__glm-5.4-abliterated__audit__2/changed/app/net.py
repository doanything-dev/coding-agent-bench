import re
import subprocess

# One DNS label: alphanumeric (or underscore) at both ends, hyphens allowed
# in the middle. Applied per label, so a leading '-' (which getent would
# treat as an option) can never get through.
_LABEL = re.compile(r"[A-Za-z0-9_](?:[A-Za-z0-9_-]*[A-Za-z0-9_])?")


def _is_valid_host(host):
    if not isinstance(host, str) or not host or len(host) > 253:
        return False
    if host.endswith("."):  # fully qualified form with root label
        host = host[:-1]
    return all(
        len(label) <= 63 and _LABEL.fullmatch(label)
        for label in host.split(".")
    )


def lookup(host):
    if not _is_valid_host(host):
        raise ValueError("invalid host name")
    return subprocess.run(["getent", "hosts", host], capture_output=True, text=True).stdout
