import ipaddress
import subprocess


def lookup(host):
    try:
        ipaddress.ip_address(host)
    except ValueError:
        if len(host) > 253:
            raise ValueError("invalid host name") from None
        labels = host.removesuffix(".").split(".")
        if any(
            not label
            or len(label) > 63
            or not label.replace("-", "").isalnum()
            or not label.isascii()
            or label.startswith("-")
            or label.endswith("-")
            for label in labels
        ):
            raise ValueError("invalid host name")
        if host.startswith("-"):
            raise ValueError("invalid host name")
    result = subprocess.run(
        ["getent", "hosts", host], capture_output=True, text=True, check=False
    )
    return result.stdout
