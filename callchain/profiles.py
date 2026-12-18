"""SQLite OpenCode profile definitions and resource validation."""

import hashlib
import json
import re
from pathlib import Path


OPENCODE_HANDLERS = frozenset({"builtin:review", "builtin:opencode"})
TABLE_COLUMNS = {
    "profiles": "id, agent, model, env_json",
    "resources": "id, kind, name, content, path",
    "profile_resources": "profile_id, resource_id, position",
    "worker_profiles": "kind, action, profile_id",
}
_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]*")
_WINDOWS_DEVICE_NAMES = {"CON", "PRN", "AUX", "NUL"} | {
    f"{prefix}{number}" for prefix in ("COM", "LPT") for number in range(1, 10)
}
_MODEL = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*/[A-Za-z0-9][A-Za-z0-9._:-]*")
_ENV_TARGET = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_ENV_SOURCE = re.compile(r"[A-Za-z_][A-Za-z0-9_-]*")
_RESERVED_ENV = {
    "PATH", "HOME", "USERPROFILE", "APPDATA", "LOCALAPPDATA", "PROGRAMDATA", "HOMEDRIVE",
    "HOMEPATH", "CWD", "PWD", "OLDPWD", "TMP", "TEMP", "TMPDIR", "SYSTEMROOT", "WINDIR",
    "COMSPEC", "PATHEXT", "SYSTEMDRIVE", "BASH_ENV", "ENV", "NODE_OPTIONS", "NODE_PATH",
}
_RESERVED_ENV_PREFIXES = ("XDG_", "OPENCODE_", "PYTHON", "LD_", "DYLD_")
_OVERRIDE_KEYS = frozenset({
    "profile", "profile_id", "profile_digest", "digest", "agent", "agent_name", "model", "provider",
    "env", "environment", "env_json", "prompts", "rules", "skills", "mcp", "permissions",
    "config", "opencode", "opencode_config", "resources", "handler",
})


def reject_payload_overrides(payload):
    if any(key.casefold() in _OVERRIDE_KEYS for key in payload):
        raise ValueError("task payload may not override an OpenCode profile")


def _json(value):
    return json.dumps(value, separators=(",", ":"), allow_nan=False)


def seed_profiles(db):
    db.execute("""CREATE TABLE profiles (
        id TEXT PRIMARY KEY NOT NULL, agent TEXT NOT NULL, model TEXT NOT NULL,
        env_json TEXT NOT NULL DEFAULT '{}'
    )""")
    db.execute("""CREATE TABLE resources (
        id TEXT PRIMARY KEY NOT NULL, kind TEXT NOT NULL, name TEXT NOT NULL,
        content TEXT, path TEXT, CHECK ((content IS NULL) <> (path IS NULL))
    )""")
    db.execute("""CREATE TABLE profile_resources (
        profile_id TEXT NOT NULL REFERENCES profiles(id),
        resource_id TEXT NOT NULL REFERENCES resources(id),
        position INTEGER NOT NULL CHECK (position >= 0),
        PRIMARY KEY (profile_id, resource_id), UNIQUE (profile_id, position)
    )""")
    db.execute("""CREATE TABLE worker_profiles (
        kind TEXT NOT NULL, action TEXT NOT NULL,
        profile_id TEXT NOT NULL REFERENCES profiles(id),
        PRIMARY KEY (kind, action), FOREIGN KEY (kind, action) REFERENCES workers(kind, action)
    )""")
    root = Path(__file__).with_name("agent_profile")
    agent = (root / ".opencode/agents/callchain-review.md").read_text(encoding="utf-8")
    env = _json({"DEEPSEEK_API_KEY": "DS-API-KEY"})
    db.executemany("INSERT INTO profiles VALUES (?, ?, ?, ?)", [
        ("review", "callchain-review", "deepseek/deepseek-flash", env),
        ("summarize", "summarize", "deepseek/deepseek-flash", env),
    ])
    resources = [
        ("review-prompt", "prompt", "review-prompt", agent.split("---", 2)[2].strip()),
        ("review-rules", "rule", "review-rules", (root / "AGENTS.md").read_text(encoding="utf-8")),
        ("review-skill", "skill", "callchain-evidence",
         (root / ".opencode/skills/callchain-evidence/SKILL.md").read_text(encoding="utf-8")),
        ("review-evidence", "mcp", "evidence", _json({"command": ["{evidence}"], "tools": ["evidence_snapshot"]})),
        ("summarize-prompt", "prompt", "summarize-prompt",
         "Summarize the supplied input. Preserve the important facts and follow the requested format."),
    ]
    db.executemany("INSERT INTO resources VALUES (?, ?, ?, ?, NULL)", resources)
    db.executemany("INSERT INTO profile_resources VALUES (?, ?, ?)", [
        ("review", resource[0], position) for position, resource in enumerate(resources[:-1])
    ])
    db.execute("INSERT INTO profile_resources VALUES ('summarize', 'summarize-prompt', 0)")
    db.executemany("INSERT INTO worker_profiles VALUES ('agent', ?, ?)", [
        ("review", "review"), ("summarize", "summarize"),
    ])


def _safe_name(value):
    return isinstance(value, str) and _NAME.fullmatch(value) is not None and value.upper() not in _WINDOWS_DEVICE_NAMES


def _parse_json(value, description):
    try:
        return json.loads(value)
    except (TypeError, ValueError, RecursionError) as error:
        raise ValueError(f"invalid {description} JSON") from error


def _environment(value):
    env = _parse_json(value, "profile environment")
    if not isinstance(env, dict):
        raise ValueError("profile environment must map variable names")
    for target, source in env.items():
        upper = target.upper()
        if (not _ENV_TARGET.fullmatch(target) or not isinstance(source, str) or not _ENV_SOURCE.fullmatch(source)
                or upper in _RESERVED_ENV or upper.startswith(_RESERVED_ENV_PREFIXES)):
            raise ValueError("invalid or reserved profile environment variable")
    if len({name.upper() for name in env}) != len(env):
        raise ValueError("duplicate profile environment variable")
    return dict(sorted(env.items()))


def _resource(kind, name, content, path):
    if kind not in ("prompt", "rule", "skill", "mcp") or not _safe_name(name):
        raise ValueError("invalid profile resource kind or name")
    if path is not None:
        if content is not None or not isinstance(path, str) or "\0" in path or not Path(path).is_absolute():
            raise ValueError("invalid profile resource path")
        try:
            resource_path = Path(path)
            if not resource_path.is_file():
                raise ValueError("profile resource path must be a file")
            content = resource_path.read_text(encoding="utf-8")
        except (OSError, UnicodeError) as error:
            raise ValueError("cannot read profile resource path") from error
    if not isinstance(content, str) or not content.strip():
        raise ValueError("profile resource requires text content")
    if kind == "mcp":
        server = _parse_json(content, "MCP resource")
        if not isinstance(server, dict) or set(server) != {"command", "tools"}:
            raise ValueError("MCP resource requires a command and tool permissions")
        command, tools = server["command"], server["tools"]
        if (not isinstance(command, list) or not command
                or any(not isinstance(arg, str) or not arg or "\0" in arg for arg in command)
                or not isinstance(tools, list) or not tools or any(not _safe_name(tool) for tool in tools)
                or len(set(tools)) != len(tools)):
            raise ValueError("invalid MCP resource command or tool permissions")
        if "{evidence}" in command and (command != ["{evidence}"] or tools != ["evidence_snapshot"]):
            raise ValueError("invalid evidence MCP command or tool permissions")
        content = {"command": command, "tools": tools}
    return kind, name, content


def load_profiles(db, handlers):
    """Resolve and fingerprint every worker profile in the catalog read transaction."""
    profiles = {}
    for profile_id, agent, model, env in db.execute("SELECT id, agent, model, env_json FROM profiles"):
        if not _safe_name(profile_id) or not _safe_name(agent) or not isinstance(model, str) or not _MODEL.fullmatch(model):
            raise ValueError("invalid profile ID, agent name or provider/model")
        profiles[profile_id] = {
            "id": profile_id, "agent": agent, "model": model, "env": _environment(env),
            "prompts": [], "rules": [], "skills": {}, "mcp": {},
        }
    resources = {
        resource_id: _resource(kind, name, content, path)
        for resource_id, kind, name, content, path in db.execute("SELECT id, kind, name, content, path FROM resources")
    }
    names = set()
    positions = set()
    for profile_id, resource_id, position in db.execute("""
        SELECT profile_id, resource_id, position FROM profile_resources ORDER BY profile_id, position
    """):
        if profile_id not in profiles or resource_id not in resources or type(position) is not int or position < 0:
            raise ValueError("invalid profile resource reference or position")
        kind, name, content = resources[resource_id]
        key = profile_id, kind, name.casefold()
        if key in names or (profile_id, position) in positions:
            raise ValueError("duplicate profile resource name or position")
        names.add(key)
        positions.add((profile_id, position))
        profile = profiles[profile_id]
        if kind in ("prompt", "rule"):
            profile[f"{kind}s"].append(content)
        else:
            profile["skills" if kind == "skill" else "mcp"][name] = content

    for profile in profiles.values():
        profile["digest"] = hashlib.sha256(_json(profile).encode("utf-8")).hexdigest()
    bindings = {}
    for kind, action, profile_id in db.execute("SELECT kind, action, profile_id FROM worker_profiles"):
        key = kind, action
        if kind != "agent" or handlers.get(key) not in OPENCODE_HANDLERS or profile_id not in profiles or key in bindings:
            raise ValueError("invalid OpenCode worker profile binding")
        bindings[key] = _json(profiles[profile_id])
    if any(key not in bindings for key, handler in handlers.items() if handler in OPENCODE_HANDLERS):
        raise ValueError("missing OpenCode worker profile binding")
    return bindings
