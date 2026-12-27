import subprocess


def lookup(host):
    if not host or "\x00" in host:
        raise ValueError("invalid host")
    return subprocess.run(
        ["getent", "hosts", host], capture_output=True, text=True
    ).stdout
