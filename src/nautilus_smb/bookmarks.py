"""Manage GNOME Files (Nautilus) sidebar bookmarks in ~/.config/gtk-3.0/bookmarks."""

from __future__ import annotations

import os
from pathlib import Path
from urllib.parse import quote


def get_bookmarks_path() -> Path:
    xdg = os.environ.get("XDG_CONFIG_HOME")
    base = Path(xdg) if xdg else Path.home() / ".config"
    return base / "gtk-3.0" / "bookmarks"


def path_to_file_uri(path: str) -> str:
    norm = os.path.normpath(os.path.abspath(os.path.expanduser(path)))
    return "file://" + quote(norm, safe="/")


def add_bookmark(
    path: str,
    label: str = "",
    bookmarks_file: Path | None = None,
) -> bool:
    """Ensure `path` is present in GTK/Nautilus sidebar bookmarks. Returns True if modified."""
    target_file = bookmarks_file or get_bookmarks_path()
    uri = path_to_file_uri(path)
    clean_label = " ".join(label.split())
    new_line = f"{uri} {clean_label}" if clean_label else uri

    existing_lines: list[str] = []
    if target_file.exists():
        existing_lines = target_file.read_text(encoding="utf-8", errors="replace").splitlines()

    for line in existing_lines:
        stripped = line.strip()
        if not stripped:
            continue
        existing_uri = stripped.split(" ", 1)[0]
        if existing_uri == uri:
            return False

    target_file.parent.mkdir(parents=True, exist_ok=True)
    updated = [*existing_lines, new_line]
    target_file.write_text("\n".join(updated) + "\n", encoding="utf-8")
    return True


def remove_bookmark(path: str, bookmarks_file: Path | None = None) -> bool:
    """Remove `path` from GTK/Nautilus sidebar bookmarks if present. Returns True if modified."""
    target_file = bookmarks_file or get_bookmarks_path()
    if not target_file.exists():
        return False

    uri = path_to_file_uri(path)
    existing_lines = target_file.read_text(encoding="utf-8", errors="replace").splitlines()
    kept: list[str] = []
    removed = False

    for line in existing_lines:
        stripped = line.strip()
        if stripped and stripped.split(" ", 1)[0] == uri:
            removed = True
            continue
        kept.append(line)

    if not removed:
        return False

    content = "\n".join(kept) + ("\n" if kept else "")
    target_file.write_text(content, encoding="utf-8")
    return True
