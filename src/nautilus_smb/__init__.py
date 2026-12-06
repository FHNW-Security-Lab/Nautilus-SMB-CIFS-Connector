"""Nautilus SMB/DFS Share Manager — kernel CIFS mounting with native GNOME UI."""

from __future__ import annotations

import os

__version__ = "0.1.0"
APP_ID = "io.github.nautilus_smb"
HELPER_SEARCH_PATHS = (
    "/usr/libexec/nautilus-smb-helper",
    "/usr/local/libexec/nautilus-smb-helper",
)
UMOUNT_HELPER_SEARCH_PATHS = (
    "/usr/libexec/nautilus-smb-umount-helper",
    "/usr/local/libexec/nautilus-smb-umount-helper",
)
POLICY_PATH = "/usr/share/polkit-1/actions/io.github.nautilus_smb.policy"


def resolve_helper_path() -> str:
    """Return the installed Polkit mount helper path."""
    for candidate in HELPER_SEARCH_PATHS:
        if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
            return candidate
    return HELPER_SEARCH_PATHS[0]


def resolve_umount_helper_path() -> str:
    """Return the installed passwordless Polkit unmount helper path (falls back to main helper)."""
    for candidate in UMOUNT_HELPER_SEARCH_PATHS:
        if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
            return candidate
    return resolve_helper_path()


HELPER_PATH = resolve_helper_path()
