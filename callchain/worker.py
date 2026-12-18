"""Read one task request and emit one UTF-8 JSON response."""

from importlib.machinery import SourceFileLoader
import importlib.util
import json
import os
from pathlib import Path
import signal
import sys
import threading

from .builtins import run_builtin


def _watch_scheduler():
    # The scheduler holds our stdin open until it has reaped the task.
    if os.read(sys.stdin.fileno(), 1) == b"":
        os.killpg(os.getpgrp(), signal.SIGKILL)


def _run_plugin(handler, request):
    path = Path(handler)
    if not path.is_absolute() or path.suffix.lower() != ".py":
        raise ValueError("Plugin handler must be an absolute Python file path")
    loader = SourceFileLoader("_callchain_plugin", str(path))
    spec = importlib.util.spec_from_file_location(loader.name, path, loader=loader)
    plugin = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = plugin
    # Read source directly so a same-size edit with an unchanged mtime takes effect.
    exec(compile(path.read_bytes(), str(path), "exec"), plugin.__dict__)
    if not all(callable(getattr(plugin, name, None)) for name in ("startup", "run", "destroy")):
        raise ValueError("Plugin must define startup, run, and destroy")
    try:
        plugin.startup(request)
        return plugin.run(request)
    finally:
        plugin.destroy(request)


def _response_bytes(response):
    if (not isinstance(response, dict) or "result" not in response
            or not isinstance(response.get("spawn"), list)
            or response.keys() - {"result", "spawn", "files"}):
        raise ValueError("Worker must return result and spawn fields and may return files")
    if "files" in response and (
        not isinstance(response["files"], list)
        or any(not isinstance(path, str) for path in response["files"])
    ):
        raise ValueError("Worker files must be an array of path strings")
    return json.dumps(response, ensure_ascii=False, allow_nan=False).encode("utf-8")


def main():
    try:
        request = json.loads(sys.stdin.buffer.readline())
        if os.name != "nt" and os.getpid() == os.getpgrp():
            threading.Thread(target=_watch_scheduler, daemon=True).start()
        handler = request.get("handler")
        if not isinstance(handler, str):
            raise ValueError("worker request requires a handler")
        stdout_fd = sys.stdout.fileno()
        with os.fdopen(os.dup(stdout_fd), "wb") as protocol:
            # Keep native and subprocess stdout alongside Python logs on stderr.
            os.dup2(sys.stderr.fileno(), stdout_fd)
            sys.stdout = sys.stderr
            if handler.startswith("builtin:"):
                response = run_builtin(handler, request)
            else:
                response = _run_plugin(handler, request)
            protocol.write(_response_bytes(response))
        return 0
    except Exception as error:
        print(f"{type(error).__name__}: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
