"""Configuration and report presentation for the callchain workflow."""

import hashlib
import json
from pathlib import Path

from .dag import ROLES


class ArtifactConflict(ValueError):
    """Multiple tasks would write the same built-in artifact."""


def validate_artifact_slots(tasks):
    claimed = set()
    for task, handler in tasks:
        if handler in ("builtin:graph", "builtin:merge"):
            slot = (handler,)
        elif handler in ("builtin:screen", "builtin:review"):
            payload = task["payload"]
            index = payload.get("index")
            if type(index) is not int or index < 0:
                continue
            if handler == "builtin:review":
                role = payload.get("role")
                if not isinstance(role, str) or role not in ROLES:
                    continue
                slot = (handler, index, role)
            else:
                slot = (handler, index)
        else:
            continue
        if slot in claimed:
            raise ArtifactConflict("artifact slot conflict")
        claimed.add(slot)


def validate_config(config):
    if config.get("opencode") and not Path(config["opencode"]).is_file():
        raise ValueError("OpenCode executable does not exist")
    if "source" not in config:
        return
    source = Path(config["source"])
    out = Path(config["out"])
    if not source.is_dir():
        raise ValueError(f"source directory does not exist: {source}")
    if out.is_relative_to(source) or source.is_relative_to(out):
        raise ValueError("source and output directories must be separate")
    if not config["entry"].strip():
        raise ValueError("entry must contain a symbol")
    if config["depth"] < 1 or not 1 <= config["budget"] <= 100_000:
        raise ValueError("depth must be positive and budget must be between 1 and 100000")
    if config.get("joern_home") and not Path(config["joern_home"]).is_dir():
        raise ValueError("--joern-home must point to the Joern directory")


def validate_handlers(config, pending, registered):
    """Check tool dependencies of the selected built-in workflow handlers."""
    handlers = {handler for handler, _ in pending}
    uses_graph = "builtin:graph" in handlers
    if uses_graph and "source" not in config:
        raise ValueError("the built-in graph worker requires a source directory; use run")
    if uses_graph and not config.get("joern_home"):
        raise ValueError("--joern-home must point to the Joern directory")
    uses_fanout = "builtin:fanout" in handlers or (
        uses_graph and registered.get(("dag", "fanout")) == "builtin:fanout"
    )
    review_handler = registered.get(("agent", "review"))
    uses_opencode = any(profile is not None for _, profile in pending) or (
        uses_fanout and review_handler in {"builtin:review", "builtin:opencode"}
    )
    if uses_opencode and not config.get("opencode"):
        raise ValueError("--opencode must point to the OpenCode executable")


def fingerprint(config):
    if "source" not in config:
        return ""
    source = Path(config["source"])
    tree = hashlib.sha256()
    for path in sorted(source.rglob("*")):
        relative = path.relative_to(source)
        if ".git" in relative.parts or path.is_symlink() or not path.is_file():
            continue
        with path.open("rb") as stream:
            content_hash = hashlib.file_digest(stream, "sha256").hexdigest()
        tree.update(json.dumps([relative.as_posix(), content_hash], separators=(",", ":")).encode("ascii"))
    return tree.hexdigest()


def reports(snapshot, config, out):
    if "source" in config and snapshot["state"] == "succeeded" and any(
        task["id"] == "merge" and task["state"] == "succeeded" for task in snapshot["tasks"]
    ):
        snapshot["reports"] = [
            str(out / name) for name in ("report.json", "report.md") if (out / name).is_file()
        ]
