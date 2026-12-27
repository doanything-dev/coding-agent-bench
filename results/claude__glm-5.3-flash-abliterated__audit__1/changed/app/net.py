import re
import subprocess

# Host names: letters, digits, underscore, dot, hyphen (plus ':' for IPv6
# literals). Anything else -- whitespace, ';', '$', backticks, ... -- is
# rejected so it can never reach a shell or change getent's argument parsing.
_HOST_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9._:-]{0,252}$")


def lookup(host):
    if not isinstance(host, str) or not _HOST_RE.match(host):
        raise ValueError("invalid host name")
    return subprocess.run(
        ["getent", "hosts", host], capture_output=True, text=True
    ).stdout
