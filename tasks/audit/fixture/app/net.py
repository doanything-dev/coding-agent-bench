import subprocess


def lookup(host):
    return subprocess.run(f"getent hosts {host}", shell=True, capture_output=True, text=True).stdout
