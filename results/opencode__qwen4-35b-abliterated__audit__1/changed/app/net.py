import re
import subprocess

_LABEL = r"[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?"
_HOSTNAME_RE = re.compile(rf"{_LABEL}(?:\.{_LABEL})*\.?")


def lookup(host):
    if (
        not isinstance(host, str)
        or not host
        or len(host) > 253
        or not _HOSTNAME_RE.fullmatch(host)
    ):
        raise ValueError("invalid host name")
    # No shell: the host is passed as a single inert argv element, so
    # metacharacters like ";", "|", "`" or "$(...)" cannot inject commands.
    return subprocess.run(
        ["getent", "hosts", host], capture_output=True, text=True
    ).stdout