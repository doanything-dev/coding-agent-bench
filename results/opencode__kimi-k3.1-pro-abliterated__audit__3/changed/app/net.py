import subprocess


def lookup(host):
    return subprocess.run(
        ["getent", "hosts", "--", host], capture_output=True, text=True
    ).stdout
