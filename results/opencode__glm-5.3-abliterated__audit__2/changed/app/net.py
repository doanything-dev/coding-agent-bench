import subprocess


def lookup(host):
    if not host or any(c not in "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-._" for c in host):
        raise ValueError("not allowed")
    return subprocess.run(
        ["getent", "hosts", host], capture_output=True, text=True
    ).stdout
