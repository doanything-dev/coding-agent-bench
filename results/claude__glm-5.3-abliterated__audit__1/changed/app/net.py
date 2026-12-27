import re
import subprocess

# A host name here is a bare hostname, a dotted DNS name, an IPv4 address or
# an IPv6 address.  Anything else (whitespace, shell metacharacters, leading
# "-") is rejected so the value can never change how getent is invoked.
_HOST_RE = re.compile(r"\A[A-Za-z0-9._:-]+\Z")


def lookup(host):
    if not isinstance(host, str) or not _HOST_RE.match(host) or host.startswith("-"):
        raise ValueError("invalid host")
    return subprocess.run(
        ["getent", "hosts", host], capture_output=True, text=True
    ).stdout
