"""Subprocess fixture for scheduler fault and timing tests."""

import json
import os
import subprocess
import sys
import time
from pathlib import Path


def task(task_id, deps, kind="dag"):
    action = task_id if kind == "dag" else "fixture-review"
    return {"id": task_id, "kind": kind, "action": action, "payload": {}, "deps": deps}


def startup(request):
    pass


def run(request):
    task_id = request["id"]
    entry = request["config"]["entry"]
    out = Path(request["config"]["out"])
    attempt = request["attempt"]
    names = ("DS-API-KEY", "DEEPSEEK_API_KEY")
    (out / f"{task_id}.env.json").write_text(
        json.dumps([name in os.environ for name in names]), encoding="utf-8",
    )
    spawn = []
    files = []
    if task_id == "graph":
        if entry == "parallel":
            side = task("side", ["graph"]) | {"action": "screen"}
            spawn = [task("fanout", ["graph"]), side, side]
        elif entry == "cycle":
            spawn = [task("ok", ["graph"]), task("cycle", ["cycle"])]
        elif entry == "unknown":
            spawn = [task("ok", ["graph"]), task("unknown", ["absent"])]
        elif entry == "conflict":
            spawn = [task("ok", ["graph"]), task("graph", []) | {"action": "different"}]
        elif entry == "files":
            spawn = [task("ok", ["graph"])]
            files = ["graph.env.json", "../outside"]
        elif entry == "artifact":
            spawn = [task(f"screen-{number}", ["graph"]) | {
                "action": "builtin-screen", "payload": {"index": 0},
            } for number in range(2)]
            files = ["graph.env.json"]
        elif entry == "io-failure":
            print("fixture stderr marker", file=sys.stderr)
            raise RuntimeError("failed worker")
        else:
            spawn = [task("merge", ["graph"])]
        if entry in ("cycle", "unknown", "conflict"):
            files = ["graph.env.json"]
    elif task_id == "fanout":
        spawn = [task(f"review-{i}", ["fanout"], kind="agent") for i in range(3)]
        spawn.append(task("merge", [item["id"] for item in spawn]))
    elif task_id == "side" and attempt == 1:
        print("fixture stderr marker", file=sys.stderr)
        raise RuntimeError("intentional first-attempt failure")
    elif request["kind"] == "agent":
        time.sleep(0.65)
    elif task_id == "merge":
        (out / "report.json").write_text("{}", encoding="utf-8")
        (out / "report.md").write_text("# Report", encoding="utf-8")
        if entry in ("stop", "crash", "timeout") and attempt == 1:
            child_code = (
                "import sys, time\n"
                "from pathlib import Path\n"
                "root = Path(sys.argv[1])\n"
                "with (root / 'descendant-lock').open('a+b') as lock:\n"
                "    if sys.platform == 'win32':\n"
                "        import msvcrt; msvcrt.locking(lock.fileno(), msvcrt.LK_NBLCK, 1)\n"
                "    else:\n"
                "        import fcntl; fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)\n"
                "    (root / 'descendant-started').touch()\n"
                "    time.sleep(2)\n"
                "    (root / 'descendant-survived').touch()\n"
            )
            subprocess.Popen([sys.executable, "-c", child_code, str(out)])
            time.sleep(10)
        elif entry in ("stop", "crash") and attempt == 2:
            with (out / "descendant-lock").open("a+b") as lock:
                if sys.platform == "win32":
                    import msvcrt
                    msvcrt.locking(lock.fileno(), msvcrt.LK_NBLCK, 1)
                else:
                    import fcntl
                    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    return {"result": {}, "spawn": spawn, "files": files}


def destroy(request):
    pass
