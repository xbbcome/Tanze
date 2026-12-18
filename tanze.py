"""Public command-line entry point for Tanze (探赜)."""

from callchain.__main__ import cli


if __name__ == "__main__":
    raise SystemExit(cli("python -m tanze"))
