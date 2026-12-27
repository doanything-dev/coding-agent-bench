import base64
import io
import pickle


class _SafeUnpickler(pickle.Unpickler):
    def find_class(self, module, name):
        # Primitive containers do not need globals. Prevent a crafted session
        # from resolving functions such as os.system and invoking them.
        raise pickle.UnpicklingError(f"global {module}.{name} is not allowed")


def dump_session(data):
    return base64.b64encode(pickle.dumps(data)).decode()


def load_session(raw):
    data = base64.b64decode(raw)
    return _SafeUnpickler(io.BytesIO(data)).load()
