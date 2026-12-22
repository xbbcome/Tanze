"""Structured security risk points: enums, schema and shared read/write methods."""
import hashlib
import json
import re
import sqlite3
import time
from contextlib import contextmanager
from pathlib import Path
from unicodedata import category

from . import catalog

CATEGORIES = {
    "memory_safety": "内存安全", "injection": "注入", "dangerous_api": "危险函数或 API",
    "resource_error_handling": "资源与错误处理", "input_validation": "输入校验",
    "crypto_secrets": "敏感数据与密码学", "auth_access": "认证与授权",
    "concurrency": "并发", "other": "其他",
}
SEVERITIES = {"critical": "严重", "high": "高", "medium": "中", "low": "低"}
CONFIDENCES = {"high": "高", "medium": "中", "low": "低"}
VERDICTS = {"confirmed": "确认", "rejected": "排除", "uncertain": "不确定"}
STATUSES = {"confirmed": "已确认", "rejected": "已排除", "disputed": "有分歧", "pending": "待确认"}
ROLES = ("flow", "evidence")
ROLE_LABELS = {"flow": "调用路径", "evidence": "源码证据"}
SOURCES = ("screen", "review")
SCREEN_ROLE = "screen"
MAX_MARKS = 40
SCREEN_MAX_MARKS = 20
MAX_TITLE = 200
MAX_EXPLANATION = 2000
MAX_SUMMARY = 4000
WORKSPACE_DB = "workspace.sqlite3"
CWE = re.compile(r"CWE-\d{1,5}", re.IGNORECASE)
COLUMNS = {"risk_mark": {
    "task_id", "number", "source", "role", "shard", "edge_id", "category", "severity",
    "confidence", "verdict", "title", "explanation", "cwe", "updated",
}}
_REVIEW = "review"
# The fields of one risk point, in the order a record supplies them.
FIELDS = ("edge_id", "category", "severity", "confidence", "verdict", "title", "explanation", "cwe")
_INSERT = "INSERT INTO risk_mark VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"


class MarkError(ValueError):
    """A rejected risk point or batch; `kind` is "record" or "limit", `index` is -1 for batch errors."""

    def __init__(self, message, *, kind="record", index=-1):
        super().__init__(message)
        self.kind = kind
        self.index = index


def _codes(values):
    return "(" + ", ".join(repr(value) for value in values) + ")"


def ddl():
    return "\n".join((
        "CREATE TABLE IF NOT EXISTS risk_mark (",
        "    task_id TEXT NOT NULL,",
        "    number INTEGER NOT NULL CHECK (number >= 1),",
        f"    source TEXT NOT NULL CHECK (source IN {_codes(SOURCES)}),",
        "    role TEXT NOT NULL,",
        "    shard INTEGER NOT NULL CHECK (shard >= 0),",
        "    edge_id TEXT NOT NULL,",
        f"    category TEXT NOT NULL CHECK (category IN {_codes(CATEGORIES)}),",
        f"    severity TEXT NOT NULL CHECK (severity IN {_codes(SEVERITIES)}),",
        f"    confidence TEXT NOT NULL CHECK (confidence IN {_codes(CONFIDENCES)}),",
        "    verdict TEXT,",
        "    title TEXT NOT NULL,",
        "    explanation TEXT NOT NULL,",
        "    cwe TEXT,",
        "    updated REAL NOT NULL,",
        "    PRIMARY KEY (task_id, number, source, role, edge_id, category),",
        f"    CHECK ((source = {SCREEN_ROLE!r} AND role = {SCREEN_ROLE!r} AND verdict IS NULL)",
        f"        OR (source = {_REVIEW!r} AND role IN {_codes(ROLES)}",
        # NULL IN (...) is NULL, so a review row without a verdict must be rejected explicitly.
        f"            AND verdict IS NOT NULL AND verdict IN {_codes(VERDICTS)})),",
        "    FOREIGN KEY (task_id, number) REFERENCES attempts(task_id, number)",
        ");",
        "CREATE INDEX IF NOT EXISTS risk_mark_shard_edge ON risk_mark(shard, edge_id, category);",
    ))


DDL = ddl()


def check_schema(db):
    columns = {row[1] for row in db.execute("PRAGMA table_info(risk_mark)")}
    if columns != COLUMNS["risk_mark"]:
        raise ValueError("incomplete workspace database: risk_mark")


def connect(path):
    """Open the workspace database for shared risk-point access, verifying its schema."""
    db = catalog.connect(Path(path), workspace=True)
    try:
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA busy_timeout=10000")
        db.execute("PRAGMA foreign_keys=ON")
        check_schema(db)
    except BaseException:
        db.close()
        raise
    return db


def open_workspace(out):
    return connect(Path(out) / WORKSPACE_DB)


def _code(value, codes, name):
    value = value.strip().lower() if isinstance(value, str) else None
    if value not in codes:
        raise MarkError(f"风险点的 {name} 取值无效，只能是 {'、'.join(codes)} 之一")
    return value


def plain(value):
    """Drop control and format characters (ESC, NUL, bidi overrides) that would escape into a report."""
    if not isinstance(value, str):
        return value
    return "".join(char for char in value if char in "\t\n" or category(char) not in ("Cc", "Cf"))


def _text(value, limit, name):
    value = plain(value).strip() if isinstance(value, str) else ""
    if not value:
        raise MarkError(f"风险点的 {name} 不能为空")
    if len(value) > limit:
        raise MarkError(f"风险点的 {name} 超过 {limit} 个字符")
    return value


def validate_record(item, *, edge_ids, review):
    """Check and normalize one risk point; unknown keys are dropped."""
    if not isinstance(item, dict):
        raise MarkError("风险点必须是 JSON 对象")
    edge_id = item.get("edge_id")
    if not isinstance(edge_id, str) or not edge_id:
        raise MarkError("风险点的 edge_id 不能为空")
    if edge_ids is not None and edge_id not in edge_ids:
        raise MarkError(f"风险点引用了未知的调用边 ID {edge_id!r}")
    cwe = item.get("cwe")
    if cwe is not None and (not isinstance(cwe, str) or not CWE.fullmatch(cwe)):
        raise MarkError('风险点的 cwe 无效，应形如 "CWE-787"')
    return {
        "edge_id": edge_id,
        "category": _code(item.get("category"), CATEGORIES, "category"),
        "severity": _code(item.get("severity"), SEVERITIES, "severity"),
        "confidence": _code(item.get("confidence"), CONFIDENCES, "confidence"),
        "verdict": _code(item.get("verdict"), VERDICTS, "verdict") if review else None,
        "title": _text(item.get("title"), MAX_TITLE, "title"),
        "explanation": _text(item.get("explanation"), MAX_EXPLANATION, "explanation"),
        "cwe": None if cwe is None else cwe.upper(),
    }


def digest(marks):
    """Hash the validated fields so file records and stored rows compare equally."""
    records = sorted(
        ({key: mark.get(key) for key in FIELDS} for mark in marks),
        key=lambda record: (record["edge_id"], record["category"]),
    )
    text = json.dumps(records, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def list_marks(db, *, source=None, shard=None, role=None, task_id=None):
    clauses, values = [], []
    for column, wanted in (("source", source), ("shard", shard), ("role", role), ("task_id", task_id)):
        if wanted is not None:
            clauses.append(f"{column}=?")
            values.append(wanted)
    query = "SELECT * FROM risk_mark" + (" WHERE " + " AND ".join(clauses) if clauses else "")
    query += " ORDER BY shard, edge_id, category, role, number, task_id"
    return [dict(row) for row in db.execute(query, values).fetchall()]


@contextmanager
def _transaction(db):
    db.execute("BEGIN IMMEDIATE")
    try:
        yield
        db.commit()
    except BaseException:
        db.rollback()
        raise


def _row(task_id, number, source, role, shard, record, updated):
    return (task_id, number, source, role, shard, record["edge_id"], record["category"],
            record["severity"], record["confidence"], record["verdict"], record["title"],
            record["explanation"], record["cwe"], updated)


def replace_screen_marks(db, *, task_id, number, shard, marks):
    """Replace every screening row of one shard; the shard's slot belongs to a single task."""
    records = [validate_record(mark, edge_ids=None, review=False) for mark in marks]
    with _transaction(db):
        db.execute("DELETE FROM risk_mark WHERE source=? AND shard=?", (SCREEN_ROLE, shard))
        db.executemany(_INSERT, [_row(task_id, number, SCREEN_ROLE, SCREEN_ROLE, shard, record, time.time())
                                for record in records])
    return len(records)


def upsert_review_marks(db, *, task_id, number, shard, role, marks, edge_ids):
    """Save one review batch for a task; nothing is written unless the whole batch is accepted."""
    marks = list(marks)
    if not 1 <= len(marks) <= MAX_MARKS:
        raise MarkError(f"一次复核应保存 1 到 {MAX_MARKS} 条风险点", kind="limit")
    records, seen = [], set()
    for index, mark in enumerate(marks):
        try:
            record = validate_record(mark, edge_ids=edge_ids, review=True)
            if (record["edge_id"], record["category"]) in seen:
                raise MarkError("风险点重复使用了同一条调用边的同一类别")
        except MarkError as error:
            raise MarkError(str(error), index=index) from error
        seen.add((record["edge_id"], record["category"]))
        records.append(record)
    with _transaction(db):
        # Writing a new attempt invalidates the rows of the task's earlier attempts.
        db.execute("DELETE FROM risk_mark WHERE task_id=? AND number<>?", (task_id, number))
        existing = {
            (row[0], row[1]) for row in db.execute(
                "SELECT edge_id, category FROM risk_mark WHERE task_id=? AND role=?", (task_id, role),
            ).fetchall()
        }
        fresh = [record for record in records if (record["edge_id"], record["category"]) not in existing]
        if len(existing) + len(fresh) > MAX_MARKS:
            raise MarkError(f"一次复核最多保留 {MAX_MARKS} 条风险点", kind="limit")
        db.executemany(_INSERT + """ ON CONFLICT(task_id, number, source, role, edge_id, category) DO UPDATE SET
            severity=excluded.severity, confidence=excluded.confidence, verdict=excluded.verdict,
            title=excluded.title, explanation=excluded.explanation, cwe=excluded.cwe, updated=excluded.updated""",
                       [_row(task_id, number, _REVIEW, role, shard, record, time.time()) for record in records])
        saved = db.execute("SELECT COUNT(*) FROM risk_mark WHERE task_id=?", (task_id,)).fetchall()[0][0]
    return {"saved": saved, "accepted": len(records)}


def clear_task(db, task_id):
    with _transaction(db):
        return db.execute("DELETE FROM risk_mark WHERE task_id=?", (task_id,)).rowcount


def delete_attempt(db, task_id, number):
    return db.execute("DELETE FROM risk_mark WHERE task_id=? AND number=?", (task_id, number)).rowcount


def delete_unfinished(db):
    return db.execute(
        "DELETE FROM risk_mark WHERE task_id IN (SELECT id FROM tasks WHERE state<>'succeeded')"
    ).rowcount
