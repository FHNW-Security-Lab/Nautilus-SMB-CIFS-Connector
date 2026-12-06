"""CLI entrypoint for launching the Nautilus SMB/DFS graphical manager."""

from __future__ import annotations

import sys

from .app import NautilusSmbApplication


def main(argv: list[str] | None = None) -> int:
    app = NautilusSmbApplication()
    return int(app.run(argv if argv is not None else sys.argv))


if __name__ == "__main__":
    raise SystemExit(main())
