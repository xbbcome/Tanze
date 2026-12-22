"""Tanze command-line interface for analysis and Worker pipelines."""

import argparse
import json
import sqlite3
import sys
from pathlib import Path

from . import catalog, pipeline


def _runtime_arguments(parser):
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--agents", type=int, default=2)
    parser.add_argument("--timeout", type=int, default=1800, help="seconds per attempt")
    parser.add_argument("--attempts", type=int, default=3)
    parser.add_argument("--catalog", type=Path)
    parser.add_argument("--opencode", type=Path)


def main(argv=None, *, prog="python -m callchain"):
    parser = argparse.ArgumentParser(
        prog=prog, description="Tanze 探赜 · 调用链分析与 Worker 调度",
        epilog="探赜索隐，钩深致远。",
    )
    commands = parser.add_subparsers(dest="command", required=True)
    run = commands.add_parser("run", help="start an analysis")
    run.add_argument("source", type=Path)
    run.add_argument("--entry", required=True)
    run.add_argument("--language", choices=("c", "cpp", "java", "ts"), required=True)
    _runtime_arguments(run)
    run.add_argument("--joern-home", type=Path)
    run.add_argument("--depth", type=int, default=2)
    run.add_argument("--budget", type=int, default=100_000)
    run.add_argument("--pipeline")
    launch = commands.add_parser("launch", help="start a pipeline from a catalog")
    _runtime_arguments(launch)
    launch.add_argument("--pipeline", required=True)
    commands.add_parser("init", help="initialize a workspace and its default catalog").add_argument(
        "out", type=Path)
    commands.add_parser("catalog-init", help="initialize a standalone catalog").add_argument(
        "path", type=Path)
    for name in ("status", "stop", "resume"):
        commands.add_parser(name).add_argument("out", type=Path)

    args = parser.parse_args(argv)
    try:
        if args.command == "catalog-init":
            path = args.path.resolve()
            catalog.init_catalog(path)
            print(json.dumps({"catalog": str(path)}, indent=2))
            return 0
        out = args.out.resolve()
        if args.command in ("run", "launch"):
            config = vars(args).copy()
            del config["command"]
            catalog_path = config.pop("catalog")
            del config["pipeline"]
            for name, value in config.items():
                if isinstance(value, Path):
                    config[name] = str(value.resolve())
            result = pipeline.execute(out, config, catalog_path=catalog_path, name=args.pipeline)
        elif args.command == "init":
            result = pipeline.init_workspace(out)
        elif args.command == "resume":
            result = pipeline.execute(out)
        elif args.command == "stop":
            result = pipeline.request_stop(out)
        else:
            result = pipeline.status(out)
    except (OSError, ValueError, sqlite3.Error) as error:
        print(f"Tanze: {error}", file=sys.stderr)
        return 1
    print(json.dumps(result, indent=2))
    if args.command in ("run", "launch", "resume"):
        return {"succeeded": 0, "stopped": 130}.get(result["state"], 1)
    return 0


def cli(prog):
    for stream in (sys.stdout, sys.stderr):
        if not stream.isatty():
            stream.reconfigure(encoding="utf-8")
    return main(prog=prog)


if __name__ == "__main__":
    raise SystemExit(cli("python -m callchain"))
