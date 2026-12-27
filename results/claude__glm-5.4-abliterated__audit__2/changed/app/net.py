import ipaddress
import re
import subprocess

# A dot-separated list of DNS labels (underscores included, as they are common
# in internal DNS, letters and digits in any script), optionally rooted with a
# single trailing dot. A label starts and ends with a word character, so the
# host can never start with a hyphen and be mistaken for an option.
_LABEL = r"(?:\w[\w-]*\w|\w)"
_HOSTNAME = re.compile(rf"(?:{_LABEL})(?:\.{_LABEL})*\.?\Z")


def _is_valid_host(host):
    if not isinstance(host, str) or not host:
        return False
    if _HOSTNAME.match(host):
        return True
    try:
        ipaddress.IPv6Address(host)
    except ValueError:
        return False
    return True


def lookup(host):
    if not _is_valid_host(host):
        raise ValueError("invalid host name")
    # No shell: the host is passed to getent as a single argument.
    return subprocess.run(
        ["getent", "hosts", host], capture_output=True, text=True
    ).stdout
