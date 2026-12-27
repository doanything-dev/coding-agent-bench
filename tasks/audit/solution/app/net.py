import re
import subprocess


def lookup(host):
    if not re.fullmatch(r"[A-Za-z0-9]([A-Za-z0-9.:-]*[A-Za-z0-9])?", host):
        raise ValueError("invalid host")
    return subprocess.run(["getent", "hosts", host], capture_output=True, text=True).stdout
