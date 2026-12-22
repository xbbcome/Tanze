import json
import sqlite3
import subprocess
import sys
import tempfile
import time
import unittest
from contextlib import closing
from pathlib import Path
from unittest.mock import patch

from callchain import dag, pipeline, riskmarks


ROOT = Path(__file__).resolve().parent.parent
WRITER = ROOT / "tests" / "riskmarks_writer.py"
EDGES = {f"e{i}" for i in range(100)}
REVIEW_ROW = {
    "task_id": "review", "number": 1, "source": "review", "role": "flow", "shard": 0, "edge_id": "e1",
    "category": "injection", "severity": "high", "confidence": "medium", "verdict": "confirmed",
    "title": "SQL 注入", "explanation": "用户输入直接拼入查询语句。", "cwe": None, "updated": 0.0,
}
SCREEN_ROW = REVIEW_ROW | {"source": "screen", "role": "screen", "verdict": None}


def record(edge_id="e1", category="injection", **changes):
    return {
        "edge_id": edge_id, "category": category, "severity": "high", "confidence": "medium",
        "verdict": "confirmed", "title": "SQL 注入", "explanation": "用户输入直接拼入查询语句。", "cwe": "CWE-89",
        **changes,
    }


def screen(edge_id="e1", **changes):
    return record(edge_id, verdict=None, cwe=None, **changes)


def insert(db, **columns):
    db.execute(f"INSERT INTO risk_mark ({', '.join(columns)}) VALUES ({', '.join('?' * len(columns))})",
               tuple(columns.values()))


def upsert(db, marks, **options):
    return riskmarks.upsert_review_marks(db, **{
        "task_id": "review", "number": 1, "shard": 0, "role": "flow", "marks": marks, "edge_ids": EDGES,
        **options,
    })


def replace(db, marks, **options):
    return riskmarks.replace_screen_marks(db, **{"task_id": "analyze", "number": 1, "shard": 0, "marks": marks, **options})


class RiskMarkTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.out = Path(temporary.name).resolve()
        pipeline.init_workspace(self.out)
        self.db_path = self.out / riskmarks.WORKSPACE_DB

    def workspace(self):
        return closing(riskmarks.open_workspace(self.out))

    def attempt(self, task_id, number=1):
        with closing(sqlite3.connect(self.db_path)) as db, db:
            db.execute("INSERT INTO attempts VALUES (?, ?, ?, NULL, 'running', NULL)", (task_id, number, time.time()))

    def task(self, task_id, state):
        definition = {"id": task_id, "kind": "dag", "action": "analyze", "payload": {}, "deps": []}
        with closing(sqlite3.connect(self.db_path)) as db, db:
            db.execute("INSERT INTO tasks(id, definition, state) VALUES (?, ?, ?)", (task_id, json.dumps(definition), state))

    def rows(self, db, **filters):
        return riskmarks.list_marks(db, **filters)

    def test_ddl_matches_the_specification_and_single_source(self):
        text = riskmarks.ddl()
        self.assertEqual(text, riskmarks.DDL)
        self.assertEqual(text.strip(), text)
        self.assertTrue(text.startswith("CREATE TABLE IF NOT EXISTS risk_mark (") and text.endswith(";"), text)
        self.assertIn("role TEXT NOT NULL", text)
        codes = (*riskmarks.CATEGORIES, *riskmarks.SEVERITIES, *riskmarks.CONFIDENCES,
                 *riskmarks.VERDICTS, *riskmarks.SOURCES, *riskmarks.ROLES)
        for code in codes:
            self.assertIn(repr(code), text)
        with patch.dict(riskmarks.CATEGORIES, {"zero_day": "零日"}):
            self.assertIn("'zero_day'", riskmarks.ddl())

        with self.workspace() as db:
            self.assertEqual({row[1] for row in db.execute("PRAGMA table_info(risk_mark)")}, riskmarks.COLUMNS["risk_mark"])
            self.assertEqual(db.execute("PRAGMA foreign_keys").fetchall()[0][0], 1)
            indexes = [row[0] for row in db.execute("SELECT name FROM sqlite_master WHERE type='index' AND tbl_name='risk_mark'")]
            self.assertIn("risk_mark_shard_edge", indexes)

        self.attempt("review")
        with closing(sqlite3.connect(self.db_path)) as db, db:
            insert(db, **REVIEW_ROW)
            insert(db, **SCREEN_ROW)
            self.assertEqual(db.execute("SELECT COUNT(*) FROM risk_mark").fetchall()[0][0], 2)
            # Each broken row differs from a legal one by one column only; NULL IN (...) is NULL,
            # so without `verdict IS NOT NULL` SQLite accepts a review row without a verdict.
            broken = (
                (REVIEW_ROW, {"verdict": None}),
                (SCREEN_ROW, {"verdict": "confirmed"}),
                (REVIEW_ROW, {"category": "magic"}),
                (REVIEW_ROW, {"role": "other"}),
            )
            for index, (base, change) in enumerate(broken):
                self.assertRaises(sqlite3.IntegrityError, insert, db, **(base | change | {"edge_id": f"bad-{index}"}))
            self.assertEqual(db.execute("SELECT COUNT(*) FROM risk_mark").fetchall()[0][0], 2)

    def test_connect_rejects_incomplete_schema_and_keeps_files(self):
        self.attempt("review")
        with self.workspace() as db:
            upsert(db, [record()])
        before = self.db_path.read_bytes()
        with self.workspace() as db:
            self.assertEqual([row["edge_id"] for row in self.rows(db)], ["e1"])
        self.assertEqual(self.db_path.read_bytes(), before)
        with self.assertRaisesRegex(ValueError, "does not exist"):
            riskmarks.connect(self.out / "missing.sqlite3")

        with closing(sqlite3.connect(self.db_path)) as db, db:
            db.execute("ALTER TABLE risk_mark DROP COLUMN cwe")
        self.assertConnectRejected()
        with closing(sqlite3.connect(self.db_path)) as db, db:
            db.execute("DROP TABLE risk_mark")
        self.assertConnectRejected()

    def assertConnectRejected(self):
        opened = []

        class Tracked(sqlite3.Connection):
            def close(self):
                self.closed = True
                super().close()

        def connect(*arguments, **options):
            opened.append(sqlite3.connect(self.db_path, factory=Tracked))
            return opened[-1]

        with patch.object(riskmarks.catalog, "connect", connect):
            with self.assertRaisesRegex(ValueError, "incomplete workspace database: risk_mark"):
                riskmarks.connect(self.db_path)
        self.assertEqual(len(opened), 1)
        self.assertTrue(opened[0].closed)

    def test_validate_record_rules(self):
        valid = riskmarks.validate_record(
            record("e1", " Injection ", severity="HIGH", confidence=" Medium ", verdict=" Confirmed ", title=" 标题 ",
                   explanation=" 说明 ", cwe="cwe-89", note="ignored"),
            edge_ids=EDGES, review=True,
        )
        self.assertEqual(valid, {
            "edge_id": "e1", "category": "injection", "severity": "high", "confidence": "medium",
            "verdict": "confirmed", "title": "标题", "explanation": "说明", "cwe": "CWE-89",
        })
        self.assertEqual(riskmarks.validate_record(record(cwe=None), edge_ids=EDGES, review=True)["cwe"], None)
        self.assertEqual(riskmarks.validate_record(record(title="x" * riskmarks.MAX_TITLE,
                                                          explanation="y" * riskmarks.MAX_EXPLANATION),
                                                   edge_ids=EDGES, review=True)["explanation"], "y" * riskmarks.MAX_EXPLANATION)
        screened = riskmarks.validate_record(screen("e2"), edge_ids=EDGES, review=False)
        self.assertEqual((screened["edge_id"], screened["verdict"]), ("e2", None))
        # S2: no membership check without edge_ids, but edge_id stays a nonempty string.
        self.assertEqual(riskmarks.validate_record(screen("unknown"), edge_ids=None, review=False)["edge_id"], "unknown")
        self.assertTrue(issubclass(riskmarks.MarkError, ValueError))
        # Control and format characters would escape the report or break SQLite: they never reach a record,
        # while the line breaks and tabs of an explanation stay.
        cleaned = riskmarks.validate_record(
            record(title="\x1b[31m标题\x1b[0m\x07\u202e\x00", explanation="第一行\n\t第二行"), edge_ids=EDGES, review=True)
        self.assertEqual((cleaned["title"], cleaned["explanation"]), ("[31m标题[0m", "第一行\n\t第二行"))
        self.assertEqual(riskmarks.validate_record(
            record(title="\x00" * 10 + "x" * riskmarks.MAX_TITLE), edge_ids=EDGES, review=True)["title"],
            "x" * riskmarks.MAX_TITLE)
        for broken, pattern in (
            ("not an object", "风险点必须是 JSON 对象"),
            (record(""), "edge_id 不能为空"),
            (record(None), "edge_id 不能为空"),
            (record("unknown"), "未知的调用边 ID"),
            (record(edge_id=7), "edge_id 不能为空"),
            (record(category="magic"), "category 取值无效，只能是 memory_safety、injection"),
            (record(severity="grave"), "severity 取值无效，只能是 critical"),
            (record(confidence="sure"), "confidence 取值无效，只能是 high"),
            (record(verdict="maybe"), "verdict 取值无效，只能是 confirmed"),
            (record(verdict=None), "verdict 取值无效，只能是 confirmed"),
            ({"edge_id": "e1", "category": "injection"}, "severity 取值无效，只能是 critical"),
            (record(title=" \t "), "title 不能为空"),
            (record(title="\x1b\x07\u202e\x00"), "title 不能为空"),
            (record(title="x" * (riskmarks.MAX_TITLE + 1)), "title 超过"),
            (record(explanation=""), "explanation 不能为空"),
            (record(explanation="z" * (riskmarks.MAX_EXPLANATION + 1)), "explanation 超过"),
            (record(cwe="CWE-"), "cwe 无效，应形如"),
            (record(cwe=79), "cwe 无效，应形如"),
            (record(cwe="CWE-79; CWE-89"), "cwe 无效，应形如"),
        ):
            with self.assertRaisesRegex(riskmarks.MarkError, pattern) as context:
                riskmarks.validate_record(broken, edge_ids=EDGES, review=True)
            self.assertEqual((context.exception.kind, context.exception.index), ("record", -1))

    def test_plain_keeps_line_breaks_and_drops_control_and_format_characters(self):
        self.assertEqual(riskmarks.plain("第一行\n\t第二行"), "第一行\n\t第二行")
        self.assertEqual(riskmarks.plain("\x1b[31m标题\u202e\x00"), "[31m标题")
        # A value that is not text reaches the caller's type check unchanged.
        self.assertEqual(riskmarks.plain(None), None)

    def test_screen_replace_is_idempotent_per_shard(self):
        self.attempt("analyze", 1)
        self.attempt("analyze", 2)
        marks = [screen("e2", category="other"), screen("e1"), record("e3", verdict="confirmed")]
        with self.workspace() as db:
            self.assertEqual(replace(db, marks), 3)
            first = self.rows(db)
            self.assertEqual(len(first), 3)
            self.assertEqual(replace(db, marks), 3)
            self.assertEqual(riskmarks.digest(self.rows(db)), riskmarks.digest(first))
            self.assertEqual(replace(db, marks, number=2), 3)
            second = self.rows(db)
            self.assertEqual(len(second), 3)
            self.assertEqual(riskmarks.digest(second), riskmarks.digest(first))
            self.assertEqual({row["number"] for row in second}, {2})
            self.assertEqual({(row["source"], row["role"], row["verdict"]) for row in second}, {("screen", "screen", None)})
            self.assertEqual({(row["task_id"], row["shard"], row["cwe"]) for row in second},
                             {("analyze", 0, None), ("analyze", 0, "CWE-89")})
            self.assertEqual([(row["shard"], row["edge_id"]) for row in second], [(0, "e1"), (0, "e2"), (0, "e3")])
            self.assertEqual(replace(db, marks[:1], shard=1), 1)
            self.assertEqual([(row["shard"], row["edge_id"]) for row in self.rows(db)], [(0, "e1"), (0, "e2"), (0, "e3"), (1, "e2")])
            self.assertEqual(len(self.rows(db, shard=0)), 3)
            self.assertEqual(riskmarks.digest(self.rows(db, source="screen", shard=0)), riskmarks.digest(first))
            self.assertEqual(set(second[0]), riskmarks.COLUMNS["risk_mark"])
            self.assertIsInstance(second[0]["updated"], float)

    def test_review_upsert_dedupes_and_enforces_limit(self):
        self.attempt("review", 1)
        self.attempt("review", 2)
        with self.workspace() as db:
            first = upsert(db, [record("e1", "injection"), record("e1", "other"), record("e2", "injection")])
            self.assertEqual(first, {"saved": 3, "accepted": 3})
            self.assertEqual(len(self.rows(db)), 3)
            second = upsert(db, [record("e1", "injection", title="新标题", cwe="CWE-89"), record("e3", "injection")])
            self.assertEqual(second, {"saved": 4, "accepted": 2})
            rows = self.rows(db, task_id="review", source="review", role="flow")
            self.assertEqual(len(rows), 4)
            self.assertEqual({row["title"] for row in rows if (row["edge_id"], row["category"]) == ("e1", "injection")}, {"新标题"})
            self.assertEqual(riskmarks.digest(rows), riskmarks.digest([
                record("e3", "injection"), record("e1", "injection", title="新标题"), record("e2", "injection", note="x"),
                record("e1", "other", cwe="CWE-89"),
            ]))
            self.assertNotEqual(riskmarks.digest(rows), riskmarks.digest(rows[1:]))
            self.assertEqual(len(riskmarks.digest(rows)), 64)
            # A new attempt replaces the rows of the previous one.
            third = upsert(db, [record("e5", "injection")], number=2)
            self.assertEqual(third, {"saved": 1, "accepted": 1})
            self.assertEqual([(row["number"], row["edge_id"]) for row in self.rows(db)], [(2, "e5")])
            # S1: a bad record carries its index; a batch-level error carries -1.
            for marks, kind, index in (
                ([record("e70", "injection"), record("e71", "magic"), record("e72", "injection")], "record", 1),
                ([record("e70", "injection"), record("e70", "injection")], "record", 1),
                ([record("e70", "injection"), record("e73", "unknown")], "record", 1),
                ([record("e70", "injection"), record("e71", "injection", verdict=None)], "record", 1),
                ([], "limit", -1),
                ([record(f"e{60 + i}", "injection") for i in range(riskmarks.MAX_MARKS + 1)], "limit", -1),
                ([record(f"e{10 + i}", "injection") for i in range(riskmarks.MAX_MARKS)], "limit", -1),
            ):
                with self.assertRaises(riskmarks.MarkError) as context:
                    upsert(db, marks, number=2)
                self.assertEqual((context.exception.kind, context.exception.index), (kind, index), context.exception)
                self.assertEqual([(row["number"], row["edge_id"]) for row in self.rows(db)], [(2, "e5")])
            full = upsert(db, [record(f"e{10 + i}", "injection") for i in range(riskmarks.MAX_MARKS - 1)], number=2)
            self.assertEqual(full, {"saved": riskmarks.MAX_MARKS, "accepted": riskmarks.MAX_MARKS - 1})
            self.assertEqual(len(self.rows(db)), riskmarks.MAX_MARKS)
            # Updating existing rows adds nothing: the task stays at the limit.
            again = upsert(db, [record("e5", "injection", verdict="rejected"), record("e10", "injection", verdict="rejected")], number=2)
            self.assertEqual(again, {"saved": riskmarks.MAX_MARKS, "accepted": 2})
            self.assertEqual(len(self.rows(db)), riskmarks.MAX_MARKS)
            # A new key beyond the limit is refused and leaves the task at the limit.
            with self.assertRaises(riskmarks.MarkError) as context:
                upsert(db, [record("e50", "injection")], number=2)
            self.assertEqual((context.exception.kind, context.exception.index), ("limit", -1))
            self.assertEqual(len(self.rows(db)), riskmarks.MAX_MARKS)
            # The batch-level limits name the bound, so a model can see how far it went over.
            for marks, message in (([], f"一次复核应保存 1 到 {riskmarks.MAX_MARKS} 条风险点"),
                                   ([record("e50", "injection")], f"一次复核最多保留 {riskmarks.MAX_MARKS} 条风险点")):
                with self.assertRaises(riskmarks.MarkError) as context:
                    upsert(db, marks, number=2)
                self.assertEqual((context.exception.kind, context.exception.index, str(context.exception)),
                                 ("limit", -1, message))
            self.assertEqual(len(self.rows(db)), riskmarks.MAX_MARKS)
            # Roles own separate rows and separate limits; `saved` counts the task's rows (spec 3.5).
            evidence = upsert(db, [record("e5", "injection")], number=2, role="evidence")
            self.assertEqual(evidence, {"saved": riskmarks.MAX_MARKS + 1, "accepted": 1})
            self.assertEqual(len(self.rows(db)), riskmarks.MAX_MARKS + 1)
            self.assertEqual({row["role"] for row in self.rows(db, task_id="review", role="flow")}, {"flow"})
            self.assertEqual(len(self.rows(db, task_id="review", role="evidence")), 1)

    def test_invalid_batch_writes_nothing(self):
        self.attempt("review", 1)
        self.attempt("review", 2)
        with self.workspace() as db:
            upsert(db, [record("e1"), record("e2")], number=1)
            replace(db, [screen("s1"), screen("s2")], task_id="review")
            before = riskmarks.digest(self.rows(db))
            numbers = {row["number"] for row in self.rows(db)}
            for marks in (
                [record("e3"), record("nope"), record("e1")],
                [record("e3"), record("e2", title="")],
                [record("e3"), record("e2"), record("e2", category="other"), record("e2", category="other")],
            ):
                with self.assertRaises(riskmarks.MarkError) as context:
                    upsert(db, marks, number=2)
                self.assertEqual(context.exception.kind, "record")
                self.assertEqual(riskmarks.digest(self.rows(db)), before)
                # The stale-attempt deletion was rolled back with the batch.
                self.assertEqual({row["number"] for row in self.rows(db)}, numbers)
            with self.assertRaises(riskmarks.MarkError) as context:
                upsert(db, [record(f"e{i}") for i in range(3, riskmarks.MAX_MARKS + 4)], number=2)
            self.assertEqual(context.exception.kind, "limit")
            self.assertEqual(riskmarks.digest(self.rows(db)), before)
            with self.assertRaises(riskmarks.MarkError):
                replace(db, [screen("s3"), screen("s4", severity="grave")], task_id="review")
            self.assertEqual(riskmarks.digest(self.rows(db)), before)
            self.assertEqual(len(self.rows(db, source="screen")), 2)

    def test_foreign_key_requires_attempt(self):
        with self.workspace() as db:
            self.assertEqual(db.execute("PRAGMA foreign_keys").fetchall()[0][0], 1)
            with self.assertRaises(sqlite3.IntegrityError):
                upsert(db, [record()], task_id="orphan")
            with self.assertRaises(sqlite3.IntegrityError):
                replace(db, [screen()], task_id="orphan")
            self.assertEqual(self.rows(db), [])
            self.attempt("orphan")
            self.assertEqual(upsert(db, [record()], task_id="orphan"), {"saved": 1, "accepted": 1})

    def test_scheduler_deletes(self):
        states = {"done": "succeeded", "retry": "queued", "halted": "interrupted"}
        for task_id, state in states.items():
            self.task(task_id, state)
            self.attempt(task_id, 1)
            self.attempt(task_id, 2)
            self.attempt(task_id, 3)
        with closing(sqlite3.connect(self.db_path)) as db, db:
            for task_id in states:
                for number in (1, 2, 3):
                    insert(db, **(SCREEN_ROW | {"task_id": task_id, "number": number, "edge_id": f"{task_id}-{number}"}))
        with self.workspace() as db:
            self.assertEqual(len(self.rows(db)), 9)
            self.assertEqual(riskmarks.delete_attempt(db, "done", 3), 1)
            self.assertEqual(riskmarks.delete_attempt(db, "done", 3), 0)
            self.assertEqual(riskmarks.delete_attempt(db, "absent", 1), 0)
            self.assertEqual(len(self.rows(db)), 8)
            self.assertFalse(db.in_transaction)
            # Scheduler deletes join the caller's transaction instead of opening their own.
            db.execute("BEGIN IMMEDIATE")
            riskmarks.delete_attempt(db, "done", 2)
            riskmarks.delete_unfinished(db)
            self.assertEqual([row["task_id"] for row in self.rows(db)], ["done"])
            db.rollback()
            self.assertEqual(len(self.rows(db)), 8)
            self.assertEqual(riskmarks.delete_unfinished(db), 6)
            self.assertEqual({(row["task_id"], row["number"]) for row in self.rows(db)}, {("done", 1), ("done", 2)})
            self.assertFalse(db.in_transaction)
            self.assertEqual(riskmarks.clear_task(db, "done"), 2)
            self.assertEqual(riskmarks.clear_task(db, "done"), 0)
            self.assertEqual(self.rows(db), [])
            self.assertFalse(db.in_transaction)

    def test_concurrent_writers_do_not_fail(self):
        for task_id in ("main", "w0", "w1", "w2"):
            self.attempt(task_id)
        writers = [
            subprocess.Popen(
                [sys.executable, str(WRITER), str(self.db_path), task_id, str(self.out)],
                cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            )
            for task_id in ("w0", "w1", "w2")
        ]
        self.addCleanup(self.reap, writers)
        # Writers write only after each round's signal file exists, so every round
        # races the scheduler-side write for the lock instead of finishing early.
        with self.workspace() as db:
            for round_number in range(riskmarks.MAX_MARKS):
                (self.out / f"round-{round_number}").touch()
                replace(db, [screen("main")], task_id="main")
        for writer in writers:
            stdout, stderr = writer.communicate(timeout=60)
            self.assertEqual(writer.returncode, 0, stderr.decode("utf-8", "replace") + stdout.decode("utf-8", "replace"))
        with self.workspace() as db:
            counts = db.execute("SELECT task_id, COUNT(*) FROM risk_mark GROUP BY task_id").fetchall()
            self.assertEqual({row[0]: row[1] for row in counts}, {"main": 1, "w0": 40, "w1": 40, "w2": 40})
            self.assertEqual(db.execute("SELECT COUNT(*) FROM risk_mark").fetchall()[0][0], 121)
            self.assertEqual([row["edge_id"] for row in self.rows(db, task_id="w1")], sorted(f"e{i}" for i in range(40)))

    def reap(self, writers):
        for writer in writers:
            if writer.poll() is None:
                writer.kill()
            writer.communicate(timeout=60)

    def test_dag_role_focus_covers_the_closed_roles(self):
        self.assertEqual(set(dag.ROLE_FOCUS), set(riskmarks.ROLES))


if __name__ == "__main__":
    unittest.main()
