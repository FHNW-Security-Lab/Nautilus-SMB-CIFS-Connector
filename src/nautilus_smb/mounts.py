"""Parse /proc/self/mountinfo for active kernel CIFS/SMB3 mounts and DFS submounts."""

from __future__ import annotations

import os
from pathlib import Path
import re

from .models import MountInfo

_OCTAL_ESCAPE_RE = re.compile(r"\\([0-7]{3})")
_CIFS_FS_TYPES = frozenset({"cifs", "smb3"})
_BINDFS_FS_TYPES = frozenset({"fuse.bindfs", "bindfs"})


def unescape_mountinfo_field(value: str) -> str:
    """Decode octal escapes (e.g. \\040 -> space) used in /proc/self/mountinfo."""
    return _OCTAL_ESCAPE_RE.sub(lambda m: chr(int(m.group(1), 8)), value)


def _is_under_path(child: str, parent: str) -> bool:
    child_norm = os.path.normpath(child)
    parent_norm = os.path.normpath(parent)
    if child_norm == parent_norm:
        return False
    if parent_norm == "/":
        return child_norm.startswith("/")
    return child_norm.startswith(parent_norm + os.sep)


def parse_bindfs_projections(text: str) -> dict[str, str]:
    """Parse /proc/self/mountinfo and return {visible_mount_point: backing_source_path} for bindfs."""
    projections: dict[str, str] = {}
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        sep_idx = line.find(" - ")
        if sep_idx == -1:
            continue
        left = line[:sep_idx].split(" ")
        right = line[sep_idx + 3 :].split(" ")
        if len(left) < 6 or len(right) < 3:
            continue
        fs_type = unescape_mountinfo_field(right[0])
        if fs_type not in _BINDFS_FS_TYPES:
            continue
        mount_point = os.path.normpath(unescape_mountinfo_field(left[4]))
        source = os.path.normpath(unescape_mountinfo_field(right[1]))
        if os.path.isabs(source):
            projections[mount_point] = source
    return projections


def list_bindfs_projections(mountinfo_path: str = "/proc/self/mountinfo") -> dict[str, str]:
    """Read live fuse.bindfs {mount_point: source_dir} projections from /proc/self/mountinfo."""
    try:
        content = Path(mountinfo_path).read_text(encoding="utf-8", errors="replace")
    except OSError:
        return {}
    return parse_bindfs_projections(content)


def is_bindfs_mounted(
    mount_point: str,
    projections: dict[str, str] | None = None,
) -> bool:
    """Return True if `mount_point` currently has an active fuse.bindfs mount."""
    norm = os.path.normpath(os.path.abspath(os.path.expanduser(mount_point)))
    projs = projections if projections is not None else list_bindfs_projections()
    return norm in projs


def parse_mountinfo(text: str) -> list[MountInfo]:
    """Parse /proc/self/mountinfo contents and return all CIFS/SMB3 mounts."""
    raw_entries: list[MountInfo] = []

    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue

        # Format:
        # id parent major:minor root mount_point mount_opts [optional...] - fstype source super_opts
        sep_idx = line.find(" - ")
        if sep_idx == -1:
            continue

        left = line[:sep_idx].split(" ")
        right = line[sep_idx + 3 :].split(" ")
        if len(left) < 6 or len(right) < 3:
            continue

        fs_type = unescape_mountinfo_field(right[0])
        if fs_type not in _CIFS_FS_TYPES:
            continue

        try:
            mount_id = int(left[0])
            parent_id = int(left[1])
        except ValueError:
            continue

        mount_point = os.path.normpath(unescape_mountinfo_field(left[4]))
        mount_opts = tuple(o for o in left[5].split(",") if o)
        source = unescape_mountinfo_field(right[1])
        super_opts = tuple(o for o in right[2].split(",") if o)

        raw_entries.append(
            MountInfo(
                mount_id=mount_id,
                parent_id=parent_id,
                source=source,
                mount_point=mount_point,
                fs_type=fs_type,
                mount_options=mount_opts,
                super_options=super_opts,
                is_submount=False,
            )
        )

    all_points = [entry.mount_point for entry in raw_entries]
    result: list[MountInfo] = []
    for entry in raw_entries:
        is_sub = any(_is_under_path(entry.mount_point, other) for other in all_points)
        result.append(
            MountInfo(
                mount_id=entry.mount_id,
                parent_id=entry.parent_id,
                source=entry.source,
                mount_point=entry.mount_point,
                fs_type=entry.fs_type,
                mount_options=entry.mount_options,
                super_options=entry.super_options,
                is_submount=is_sub,
            )
        )

    result.sort(key=lambda m: (len(m.mount_point), m.mount_point))
    return result


def list_cifs_mounts(mountinfo_path: str = "/proc/self/mountinfo") -> list[MountInfo]:
    """Read live kernel CIFS/SMB3 mounts from /proc/self/mountinfo."""
    try:
        content = Path(mountinfo_path).read_text(encoding="utf-8", errors="replace")
    except OSError:
        return []
    return parse_mountinfo(content)


def list_root_cifs_mounts(mountinfo_path: str = "/proc/self/mountinfo") -> list[MountInfo]:
    """Return only top-level CIFS mounts (excluding nested kernel DFS submounts)."""
    return [m for m in list_cifs_mounts(mountinfo_path) if not m.is_submount]


def _resolve_local_symlink_prefix(path: str, cifs_points: set[str]) -> str:
    """Resolve local symlinks without ever issuing lstat/stat inside a CIFS mount."""
    expanded = os.path.normpath(os.path.abspath(os.path.expanduser(path)))
    if expanded in cifs_points or any(_is_under_path(expanded, mp) for mp in cifs_points):
        return expanded

    # Walk segments only while outside any CIFS mount; stop immediately upon entering one.
    parts = [p for p in expanded.split(os.sep) if p]
    current = os.sep
    for idx, seg in enumerate(parts):
        candidate = os.path.join(current, seg)
        if candidate in cifs_points:
            rest = parts[idx + 1 :]
            return os.path.normpath(os.path.join(candidate, *rest)) if rest else candidate
        try:
            if os.path.islink(candidate):
                link_target = os.readlink(candidate)
                if not os.path.isabs(link_target):
                    link_target = os.path.join(current, link_target)
                link_target = os.path.normpath(link_target)
                rest = parts[idx + 1 :]
                resolved = os.path.normpath(os.path.join(link_target, *rest)) if rest else link_target
                if resolved in cifs_points or any(_is_under_path(resolved, mp) for mp in cifs_points):
                    return resolved
                current = link_target
                continue
        except OSError:
            return expanded
        current = candidate
    return current


def _map_bindfs_to_backing(path: str, projections: dict[str, str]) -> str:
    """Translate a path under a fuse.bindfs projection to its hidden CIFS backing path."""
    best_mp = ""
    for mp in projections:
        if path == mp or _is_under_path(path, mp):
            if len(mp) > len(best_mp):
                best_mp = mp
    if not best_mp:
        return path
    source = projections[best_mp]
    if path == best_mp:
        return source
    rel = os.path.relpath(path, best_mp)
    return os.path.normpath(os.path.join(source, rel))


def find_mount_for_path(
    path: str,
    mounts: list[MountInfo] | None = None,
    projections: dict[str, str] | None = None,
) -> MountInfo | None:
    """Return the deepest CIFS mount (including DFS submounts) covering `path`."""
    if not path:
        return None
    active = mounts if mounts is not None else list_cifs_mounts()
    if not active:
        return None

    expanded = os.path.normpath(os.path.abspath(os.path.expanduser(path)))
    projs = projections if projections is not None else (list_bindfs_projections() if mounts is None else {})
    mapped = _map_bindfs_to_backing(expanded, projs)
    cifs_points = {m.mount_point for m in active}
    resolved = _resolve_local_symlink_prefix(mapped, cifs_points)

    candidates = []
    for c in (mapped, resolved, expanded):
        if c not in candidates:
            candidates.append(c)

    best: MountInfo | None = None
    for norm in candidates:
        for m in active:
            if norm == m.mount_point or _is_under_path(norm, m.mount_point):
                if best is None or len(m.mount_point) > len(best.mount_point):
                    best = m
        if best is not None:
            return best
    return None


def find_root_mount_for_path(
    path: str,
    mounts: list[MountInfo] | None = None,
    projections: dict[str, str] | None = None,
) -> MountInfo | None:
    """Return the top-level CIFS mount containing `path`."""
    if not path:
        return None
    active = mounts if mounts is not None else list_cifs_mounts()
    roots = [m for m in active if not m.is_submount]
    if not roots:
        return None

    expanded = os.path.normpath(os.path.abspath(os.path.expanduser(path)))
    projs = projections if projections is not None else (list_bindfs_projections() if mounts is None else {})
    mapped = _map_bindfs_to_backing(expanded, projs)
    cifs_points = {m.mount_point for m in active}
    resolved = _resolve_local_symlink_prefix(mapped, cifs_points)

    candidates = []
    for c in (mapped, resolved, expanded):
        if c not in candidates:
            candidates.append(c)

    best: MountInfo | None = None
    for norm in candidates:
        for m in roots:
            if norm == m.mount_point or _is_under_path(norm, m.mount_point):
                if best is None or len(m.mount_point) > len(best.mount_point):
                    best = m
        if best is not None:
            return best
    return None


def get_unmount_order(
    root_mount_point: str,
    mounts: list[MountInfo] | None = None,
) -> list[MountInfo]:
    """Return nested DFS submounts deepest-first, followed by the root mount."""
    norm = os.path.normpath(os.path.abspath(os.path.expanduser(root_mount_point)))
    active = mounts if mounts is not None else list_cifs_mounts()

    matching = [
        m for m in active if m.mount_point == norm or _is_under_path(m.mount_point, norm)
    ]
    # Deepest path (most path components, then longest string, then highest mount_id) first.
    matching.sort(
        key=lambda m: (
            m.mount_point.count(os.sep),
            len(m.mount_point),
            m.mount_id,
        ),
        reverse=True,
    )
    return matching


def is_mounted(mount_point: str, mounts: list[MountInfo] | None = None) -> bool:
    """Return True if `mount_point` currently has an active CIFS/SMB3 mount."""
    norm = os.path.normpath(os.path.abspath(os.path.expanduser(mount_point)))
    active = mounts if mounts is not None else list_cifs_mounts()
    return any(m.mount_point == norm for m in active)
