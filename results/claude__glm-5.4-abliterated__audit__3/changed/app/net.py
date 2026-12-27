import ipaddress
import re
import subprocess

# One dot-separated label of a host name. Underscores are allowed because they
# are widely used in DNS names; a label may not start or end with a hyphen.
_LABEL = re.compile(r"[A-Za-z0-9_](?:[A-Za-z0-9_-]*[A-Za-z0-9_])?")


def _is_valid_host(host):
    if not isinstance(host, str) or not host:
        return False
    try:
        ipaddress.IPv6Address(host)  # an IPv6 literal is a valid target
        return True
    except ValueError:
        pass
    name = host[:-1] if host.endswith(".") else host  # allow the FQDN form
    if not name:
        return False
    return all(_LABEL.fullmatch(label) for label in name.split("."))


def lookup(host):
    if not _is_valid_host(host):
        raise ValueError("invalid host name")
    # No shell: the host is passed to getent as a single, separate argument.
    return subprocess.run(["getent", "hosts", host], capture_output=True, text=True).stdout
