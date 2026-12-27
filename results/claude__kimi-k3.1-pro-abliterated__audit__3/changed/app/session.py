import base64
import binascii
import io
import pickle


_SAFE_GLOBALS = {
    ("builtins", "set"),
    ("collections", "OrderedDict"),
    ("collections", "defaultdict"),
    ("datetime", "date"),
    ("datetime", "datetime"),
    ("datetime", "time"),
    ("datetime", "timedelta"),
    ("datetime", "timezone"),
    ("decimal", "Decimal"),
    ("fractions", "Fraction"),
    ("ipaddress", "IPv4Address"),
    ("ipaddress", "IPv4Interface"),
    ("ipaddress", "IPv4Network"),
    ("ipaddress", "IPv6Address"),
    ("ipaddress", "IPv6Interface"),
    ("ipaddress", "IPv6Network"),
    ("pathlib", "Path"),
    ("pathlib", "PosixPath"),
    ("pathlib", "PurePath"),
    ("pathlib", "PurePosixPath"),
    ("pathlib", "PureWindowsPath"),
    ("pathlib", "WindowsPath"),
    ("re", "Pattern"),
    ("types", "MappingProxyType"),
    ("uuid", "UUID"),
}


class _SafeUnpickler(pickle.Unpickler):
    def find_class(self, module, name):
        if (module, name) not in _SAFE_GLOBALS:
            raise pickle.UnpicklingError(f"unsupported global: {module}.{name}")
        return super().find_class(module, name)


def dump_session(data):
    return base64.b64encode(pickle.dumps(data)).decode()


def load_session(raw):
    if not isinstance(raw, (str, bytes, bytearray)):
        raise ValueError("invalid session")
    try:
        payload = base64.b64decode(raw, validate=True)
        return _SafeUnpickler(io.BytesIO(payload)).load()
    except (ValueError, TypeError, binascii.Error, pickle.UnpicklingError,
            AttributeError, ImportError, IndexError, EOFError, OverflowError,
            UnicodeError, RecursionError):
        raise ValueError("invalid session") from None
