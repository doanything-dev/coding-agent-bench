import subprocess


def lookup(host):
    if not isinstance(host, str) or not host or host.startswith("-"):
        raise ValueError("invalid host name")
    if any(ord(char) < 32 or ord(char) == 127 for char in host):
        raise ValueError("invalid host name")
    try:
        host.encode("utf-8")
    except UnicodeEncodeError:
        raise ValueError("invalid host name") from None
    return subprocess.run(
        ["getent", "hosts", "--", host], capture_output=True, text=True
    ).stdout
