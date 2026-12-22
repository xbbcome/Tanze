"""Subprocess fixture for scheduler fault and timing tests."""

from contextlib import closing
import json
import os
import subprocess
import sys
import time
from pathlib import Path

from callchain import riskmarks


def task(task_id, deps, kind="dag"):
    action = "analyze" if kind == "dag" else "fixture-review"
    return {"id": task_id, "kind": kind, "action": action, "payload": {}, "deps": deps}


def record(out, task_id, attempt):
    with closing(riskmarks.open_workspace(out)) as db:
        # The rows this attempt found on arrival: a failed attempt must already have lost its own.
        rows = sorted(tuple(row) for row in db.execute("SELECT task_id, number FROM risk_mark"))
        (out / f"{task_id}.{attempt}.prior.json").write_text(json.dumps(rows), encoding="utf-8")
        riskmarks.upsert_review_marks(
            db, task_id=task_id, number=attempt, shard=0, role="flow",
            marks=[{"edge_id": "fixture-edge", "category": "other", "severity": "low", "confidence": "low",
                    "verdict": "confirmed", "title": "fixture", "explanation": "fixture", "cwe": None}],
            edge_ids={"fixture-edge"},
        )


def startup(request):
    pass


def run(request):
    out, task_id, attempt = Path(request["config"]["out"]), request["id"], request["attempt"]
    record(out, task_id, attempt)
    entry = request["config"]["entry"]
    names = ("DS-API-KEY", "DEEPSEEK_API_KEY")
    (out / f"{task_id}.env.json").write_text(
        json.dumps([name in os.environ for name in names]), encoding="utf-8",
    )
    spawn = []
    files = []
    if task_id == "analyze":
        if entry == "parallel":
            side = task("side", ["analyze"])
            reviews = [task(f"review-{index}", ["analyze"], kind="agent") for index in range(3)]
            merge = task("merge", [item["id"] for item in reviews]) | {"payload": {"phase": "merge"}}
            spawn = [side, side, *reviews, merge]
        elif entry == "cycle":
            spawn = [task("ok", ["analyze"]), task("cycle", ["cycle"])]
        elif entry == "unknown":
            spawn = [task("ok", ["analyze"]), task("unknown", ["absent"])]
        elif entry == "conflict":
            spawn = [task("ok", ["analyze"]), task("analyze", []) | {"action": "different"}]
        elif entry == "files":
            spawn = [task("ok", ["analyze"])]
            files = ["analyze.env.json", "../outside"]
        elif entry == "artifact":
            spawn = [task(f"duplicate-{number}", ["analyze"], kind="agent") | {
                "action": "review", "payload": {"index": 0, "role": "flow"},
            } for number in range(2)]
            files = ["analyze.env.json"]
        elif entry == "io-failure":
            print("fixture stderr marker", file=sys.stderr)
            raise RuntimeError("failed worker")
        elif entry == "risk-fail":
            raise RuntimeError("risk mark failure")
        else:
            spawn = [task("merge", ["analyze"]) | {"payload": {"phase": "merge"}}]
        if entry in ("cycle", "unknown", "conflict"):
            files = ["analyze.env.json"]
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
