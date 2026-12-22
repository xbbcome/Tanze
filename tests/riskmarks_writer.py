"""Subprocess fixture: one concurrent review writer for the risk-point store."""

import sqlite3
import sys
import time
from contextlib import closing
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from callchain import riskmarks  # noqa: E402

ROUNDS = riskmarks.MAX_MARKS


def wait_for_round(out, number):
    deadline = time.monotonic() + 30
    while not (out / f"round-{number}").exists():
        if time.monotonic() > deadline:
            raise RuntimeError(f"round {number} was never signalled")
        time.sleep(0.005)


def main(argv):
    db_path, task_id, out = argv[1], argv[2], Path(argv[3]).resolve()
    with closing(riskmarks.connect(Path(db_path))) as db:
        for number in range(ROUNDS):
            wait_for_round(out, number)
            riskmarks.upsert_review_marks(
                db, task_id=task_id, number=1, shard=0, role="flow",
                marks=[{"edge_id": f"e{number}", "category": "other", "severity": "low", "confidence": "low",
                        "verdict": "uncertain", "title": "并发写入", "explanation": f"writer {task_id} round {number}."}],
                edge_ids={f"e{i}" for i in range(ROUNDS)},
            )
    return 0


if __name__ == "__main__":
    # The parent decodes our pipes as UTF-8; do not rely on the console code page.
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")
    try:
        sys.exit(main(sys.argv))
    except sqlite3.OperationalError as error:
        print(f"writer {sys.argv[2]}: {error}", file=sys.stderr)
        sys.exit(1)
