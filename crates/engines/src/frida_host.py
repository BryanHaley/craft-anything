# Craft Anything's Frida session host. One process holds one Frida session for as long as the
# session lasts, so a script loaded in one tool call is still loaded in the next.
#
# Requests arrive on stdin, one JSON object per line: {"id": 1, "op": "...", ...}. Each gets one
# answer on stdout: {"id": 1, "ok": true, ...} or {"id": 1, "ok": false, "error": "..."}. Nothing
# else is written to stdout: a script's console output and messages are kept and handed out with
# "messages". The host ends when stdin closes (its owner stopped or died), after "end", or after
# IDLE_SECONDS without a request, detaching first.
import json
import sys
import threading
import time

PROTOCOL = sys.stdout
sys.stdout = sys.stderr  # a stray print can't break the protocol

MAX_KEPT = 5000
MAX_TEXT = 8192
IDLE_SECONDS = 30 * 60


def answer(req_id, ok, **fields):
    fields["id"] = req_id
    fields["ok"] = ok
    PROTOCOL.write(json.dumps(fields, default=str) + "\n")
    PROTOCOL.flush()


class Host:
    def __init__(self, frida):
        self.frida = frida
        self.device = None
        self.session = None
        self.pid = None
        self.spawned = False
        self.resumed = False
        self.detached = None
        self.scripts = {}
        self.next_script = 1
        self.lock = threading.Lock()
        self.kept = []
        self.dropped = 0

    def keep(self, script_id, entry):
        with self.lock:
            if len(self.kept) >= MAX_KEPT:
                self.dropped += 1
                return
            entry["script_id"] = script_id
            self.kept.append(entry)

    def take(self):
        with self.lock:
            taken, dropped = self.kept, self.dropped
            self.kept, self.dropped = [], 0
        return taken, dropped

    def pick_device(self, req):
        remote = req.get("remote")
        if remote:
            options = {}
            for key in ("token", "certificate", "origin", "keepalive_interval"):
                if remote.get(key) is not None:
                    options[key] = remote[key]
            return self.frida.get_device_manager().add_remote_device(remote["address"], **options)
        device_id = req.get("device_id") or "local"
        if device_id == "local":
            return self.frida.get_local_device()
        if device_id == "usb":
            return self.frida.get_usb_device(timeout=5)
        return self.frida.get_device(device_id, timeout=5)

    def on_detached(self, reason, *_rest):
        self.detached = str(reason)

    def begin(self, req):
        self.device = self.pick_device(req)
        if req.get("mode") == "spawn":
            argv = [req["program"]] + list(req.get("argv") or [])
            self.pid = self.device.spawn(argv)
            self.spawned = True
        else:
            self.pid = int(req["pid"])
        self.session = self.device.attach(self.pid)
        self.session.on("detached", self.on_detached)
        return {"pid": self.pid, "state": "paused" if self.spawned else "running", "frida": getattr(self.frida, "__version__", None)}

    def live(self):
        if self.session is None:
            raise RuntimeError("no session has begun")
        if self.detached is not None:
            raise RuntimeError("the session was detached: " + self.detached)

    def load(self, req):
        self.live()
        script_id = "s%d" % self.next_script
        self.next_script += 1
        script = self.session.create_script(req["source"])

        def on_message(message, data):
            entry = {"kind": message.get("type", "message")}
            if message.get("type") == "send":
                entry["payload"] = message.get("payload")
            elif message.get("type") == "error":
                entry["text"] = str(message.get("description", ""))[:MAX_TEXT]
                if message.get("stack"):
                    entry["stack"] = str(message["stack"])[:MAX_TEXT]
            else:
                entry["payload"] = message
            if data:
                entry["data_bytes"] = len(data)
            self.keep(script_id, entry)

        def on_log(level, text):
            self.keep(script_id, {"kind": "log", "level": level, "text": str(text)[:MAX_TEXT]})

        script.on("message", on_message)
        script.set_log_handler(on_log)
        script.load()
        self.scripts[script_id] = script
        return {"script_id": script_id}

    def wait_messages(self, req):
        wait = max(0, min(int(req.get("wait_ms", 0)), 60000)) / 1000.0
        end = time.monotonic() + wait
        while time.monotonic() < end and self.detached is None:
            time.sleep(0.05)
        taken, dropped = self.take()
        return {"messages": taken, "dropped": dropped, "detached": self.detached}

    def call(self, req):
        self.live()
        script = self.scripts.get(req["script_id"])
        if script is None:
            raise RuntimeError("no script " + str(req["script_id"]) + " is loaded in this session")
        name = req["export"]
        result = getattr(script.exports_sync, name)(*list(req.get("args") or []))
        return {"result": result}

    def resume(self, req):
        self.live()
        if not self.spawned:
            raise RuntimeError("only a spawned program waits to be resumed; this session attached to a running one")
        if not self.resumed:
            self.device.resume(self.pid)
            self.resumed = True
        return {"state": "running"}

    def unload(self, req):
        script = self.scripts.pop(req["script_id"], None)
        if script is None:
            raise RuntimeError("no script " + str(req["script_id"]) + " is loaded in this session")
        if self.detached is None:
            script.unload()
        return {"unloaded": True}

    def end(self, req):
        stopped = False
        for script in list(self.scripts.values()):
            try:
                script.unload()
            except Exception:
                pass
        self.scripts.clear()
        if self.session is not None and self.detached is None:
            try:
                self.session.detach()
            except Exception:
                pass
        # A program spawned and never resumed never ran: it would wait, paused, for good.
        if self.spawned and self.pid is not None and (req.get("stop_target") or not self.resumed):
            try:
                self.device.kill(self.pid)
                stopped = True
            except Exception:
                pass
        return {"target_stopped": stopped}


OPS = {"begin": "begin", "load": "load", "messages": "wait_messages", "call": "call", "resume": "resume", "unload": "unload", "end": "end"}


def main():
    for i, arg in enumerate(sys.argv):
        if arg == "--path" and i + 1 < len(sys.argv):
            sys.path.insert(0, sys.argv[i + 1])
    try:
        import frida
    except Exception as e:
        answer(0, False, error="Python can't import frida: %s" % e, missing_module=True)
        return
    host = Host(frida)
    answer(0, True, ready=True, frida=getattr(frida, "__version__", None))
    last = [time.monotonic()]

    def idle_watch():
        while True:
            time.sleep(5)
            if time.monotonic() - last[0] > IDLE_SECONDS:
                try:
                    host.end({})
                finally:
                    import os
                    os._exit(0)

    threading.Thread(target=idle_watch, daemon=True).start()
    for line in sys.stdin:
        last[0] = time.monotonic()
        line = line.strip()
        if not line:
            continue
        try:
            req = json.loads(line)
        except Exception as e:
            answer(None, False, error="not JSON: %s" % e)
            continue
        req_id = req.get("id")
        op = OPS.get(req.get("op"))
        if op is None:
            answer(req_id, False, error="unknown op %r" % req.get("op"))
            continue
        try:
            fields = getattr(host, op)(req)
            answer(req_id, True, **fields)
        except Exception as e:
            answer(req_id, False, error="%s: %s" % (type(e).__name__, e))
        if req.get("op") == "end":
            return
    host.end({})


if __name__ == "__main__":
    main()
