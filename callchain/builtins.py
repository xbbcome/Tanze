"""Built-in task definitions and worker adapters."""

import os


HANDLERS = {
    ("dag", "graph"): "builtin:graph",
    ("dag", "screen"): "builtin:screen",
    ("dag", "fanout"): "builtin:fanout",
    ("dag", "merge"): "builtin:merge",
    ("agent", "review"): "builtin:review",
    ("agent", "summarize"): "builtin:opencode",
}
DEFAULT_TASKS = [{"id": "graph", "kind": "dag", "action": "graph", "payload": {}, "deps": []}]

_SYSTEM_ENV = {
    "PATH", "PATHEXT", "SYSTEMROOT", "WINDIR", "COMSPEC", "SYSTEMDRIVE",
    "TEMP", "TMP", "TMPDIR", "LANG", "LC_ALL",
}


def worker_env(handler, profile):
    sources = set(_SYSTEM_ENV)
    if handler in {"builtin:review", "builtin:opencode"}:
        sources.update(profile["env"].values())
    elif handler == "builtin:screen":
        sources.add("DS-API-KEY")
    if os.name == "nt":
        sources = {name.upper() for name in sources}
    return {name: os.environ[name] for name in sources if name in os.environ}


def run_builtin(handler, request):
    if handler not in HANDLERS.values():
        raise ValueError(f"Unknown built-in handler: {handler!r}")
    if handler == "builtin:graph":
        from .graph import run
    elif handler == "builtin:opencode":
        from .opencode import run
    else:
        from .analysis import run
    return run({**request, "handler": handler})
