# A stand-in for Frida's Python module, for the session host's tests only: it records what it was
# asked to do in events.log beside itself and answers the way Frida's module does.
import os
import re

__version__ = "0.0-stand-in"
_LOG = os.path.join(os.path.dirname(os.path.abspath(__file__)), "events.log")


def _event(text):
    with open(_LOG, "a", encoding="utf-8") as f:
        f.write(text + "\n")


class _Exports:
    def __getattr__(self, name):
        if name == "add":
            return lambda *args: sum(args)
        raise AttributeError("no export " + name)


class _Script:
    def __init__(self, source):
        self.source = source
        self.message = None
        self.log = None
        self.exports_sync = _Exports()

    def on(self, signal, callback):
        if signal == "message":
            self.message = callback

    def set_log_handler(self, callback):
        self.log = callback

    def load(self):
        _event("load")
        for text in re.findall(r'console\.log\("([^"]*)"\)', self.source):
            self.log("info", text)
        for value in re.findall(r"send\((\d+)\)", self.source):
            self.message({"type": "send", "payload": int(value)}, None)

    def unload(self):
        _event("unload")


class _Session:
    def on(self, signal, callback):
        pass

    def create_script(self, source):
        return _Script(source)

    def detach(self):
        _event("detach")


class _Device:
    def __init__(self, name):
        self.name = name

    def spawn(self, argv):
        _event("spawn " + " ".join(argv))
        return 4242

    def attach(self, pid):
        _event("attach %d on %s" % (pid, self.name))
        return _Session()

    def resume(self, pid):
        _event("resume %d" % pid)

    def kill(self, pid):
        _event("kill %d" % pid)


class _Manager:
    def add_remote_device(self, address, **options):
        _event("remote %s with %s" % (address, ",".join(sorted(options))))
        return _Device(address)


def get_local_device():
    return _Device("local")


def get_usb_device(timeout=0):
    return _Device("usb")


def get_device(device_id, timeout=0):
    return _Device(device_id)


def get_device_manager():
    return _Manager()
