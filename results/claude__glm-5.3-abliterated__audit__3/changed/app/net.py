import re
import subprocess

# Host names / IP literals only: no whitespace or shell metacharacters, and no
# leading dash so the value can never be mistaken for a getent option.
_HOST_PATTERN = re.compile(r"\A[A-Za-z0-9_.:%-]+\Z")
_MAX_HOST_LENGTH = 255


def lookup(host):
    if (
        not isinstance(host, str)
        or not host
        or len(host) > _MAX_HOST_LENGTH
        or host.startswith("-")
        or not _HOST_PATTERN.match(host)
    ):
        raise ValueError("invalid host name")
    return subprocess.run(["getent", "hosts", host], capture_output=True, text=True).stdout
