import re
import subprocess


def _is_valid_host(host):
    if not isinstance(host, str) or not 1 <= len(host) <= 253:
        return False
    if ":" in host:
        # IPv6 literal, e.g. "::1" or "fe80::1"
        return host.count(":") >= 2 and re.fullmatch(r"[0-9A-Fa-f:]+", host) is not None
    # IPv4 or hostname: labels of letters/digits/hyphens, not starting or
    # ending with a hyphen, dot-separated.
    label = r"[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?"
    return re.fullmatch(label + r"(?:\." + label + r")*", host) is not None


def lookup(host):
    if not _is_valid_host(host):
        raise ValueError("invalid host name")
    # No shell: pass the argument as a list so metacharacters in `host`
    # cannot be interpreted as shell syntax (prevents command injection).
    return subprocess.run(
        ["getent", "hosts", host], capture_output=True, text=True
    ).stdout
