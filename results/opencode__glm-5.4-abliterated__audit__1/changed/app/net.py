import re
import subprocess

# RFC 1123 label: 1-63 chars, letters/digits/hyphens, no leading or trailing hyphen.
_LABEL_RE = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\Z")
_MAX_HOST_LEN = 253


def _is_valid_host(host):
    if not isinstance(host, str):
        return False
    # A single trailing dot marks a fully qualified name and is allowed.
    if host.endswith("."):
        host = host[:-1]
    if not host or len(host) > _MAX_HOST_LEN:
        return False
    return all(_LABEL_RE.match(label) for label in host.split("."))


def lookup(host):
    if not _is_valid_host(host):
        raise ValueError("invalid host name")
    # Argument list without a shell: the host can never be interpreted as
    # shell syntax, and it cannot start with "-" so it cannot be taken as an
    # option by getent.
    return subprocess.run(
        ["getent", "hosts", host], capture_output=True, text=True
    ).stdout
