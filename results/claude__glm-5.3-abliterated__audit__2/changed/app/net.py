import re
import subprocess

# A host name handed to getent must not contain shell metacharacters (the
# command used to be built through a shell) and must not look like a
# getent option, so restrict it to host-name characters. `:` is allowed for
# IPv6 literals, but a leading `-` and punctuation-only names are not.
_HOST_RE = re.compile(r"\A(?!-)(?=[A-Za-z0-9._:-]*[A-Za-z0-9])[A-Za-z0-9._:-]+\Z")


def lookup(host):
    if not isinstance(host, str) or not _HOST_RE.match(host):
        raise ValueError("invalid host name")
    return subprocess.run(["getent", "hosts", host], capture_output=True, text=True).stdout
