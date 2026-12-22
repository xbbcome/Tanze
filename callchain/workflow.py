"""Configuration and report presentation for the callchain workflow."""

import hashlib
import json
from pathlib import Path

from .dag import PHASES, ROLES


class ArtifactConflict(ValueError):
    """Multiple tasks would write the same built-in artifact."""


def validate_artifact_slots(tasks):
    claimed = set()
    for task, handler in tasks:
        if handler == "builtin:analyze":
            phase = task["payload"].get("phase", "analyze")
            if phase not in PHASES:
                continue
            slot = (handler, phase)
        elif handler == "builtin:review":
            payload = task["payload"]
            index = payload.get("index")
            if type(index) is not int or index < 0:
                continue
            role = payload.get("role")
            if not isinstance(role, str) or role not in ROLES:
                continue
            slot = (handler, index, role)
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
    uses_analyze = any(
        handler == "builtin:analyze" and (payload or {}).get("phase", "analyze") == "analyze"
        for handler, _, payload in pending
    )
    if uses_analyze and "source" not in config:
        raise ValueError("the built-in analyze worker requires a source directory; use run")
    if uses_analyze and not config.get("joern_home"):
        raise ValueError("--joern-home must point to the Joern directory")
    uses_opencode = any(profile is not None for _, profile, _ in pending) or (
        uses_analyze and registered.get(("agent", "review")) in {"builtin:review", "builtin:opencode"}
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
