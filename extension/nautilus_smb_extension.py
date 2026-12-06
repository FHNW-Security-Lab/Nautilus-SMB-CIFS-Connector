"""Nautilus 4.x Python extension for SMB/DFS kernel CIFS mounting.

Provides:
- Right-click context menu on GVFS smb:// folders/files to re-open them via kernel CIFS
  (fixing Windows DFS subfolder failures).
- Right-click "SMB / DFS Shares" menu anywhere in Files for one-click graphical login,
  quick connect of saved shares, Share Manager, and Diagnostics.
- Right-click "Disconnect SMB Share" on mounted CIFS folders.
- Native "SMB / DFS Mount" Properties section showing the resolved DFS backend target.
"""

from __future__ import annotations

import os
from pathlib import Path
import shutil
import subprocess
import sys
from typing import List

# Allow loading installed system package or local checkout cleanly.
for _candidate in (
    "/usr/local/lib/nautilus-smb",
    str(Path(__file__).resolve().parent.parent / "src"),
):
    if os.path.isdir(_candidate) and _candidate not in sys.path:
        sys.path.insert(0, _candidate)

import gi

for _ver in ("4.1", "4.0"):
    try:
        gi.require_version("Nautilus", _ver)
        break
    except ValueError:
        continue

from gi.repository import Gio, GObject, Nautilus  # noqa: E402

from nautilus_smb.config import ProfileStore  # noqa: E402
from nautilus_smb.mounts import (  # noqa: E402
    find_mount_for_path,
    find_root_mount_for_path,
    is_bindfs_mounted,
    is_mounted,
    list_bindfs_projections,
    list_cifs_mounts,
)


def _gui_command() -> list[str]:
    for candidate in ("/usr/bin/nautilus-smb-gui", "/usr/local/bin/nautilus-smb-gui"):
        if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
            return [candidate]
    found = shutil.which("nautilus-smb-gui")
    if found:
        return [found]
    return [sys.executable, "-m", "nautilus_smb.cli"]


def _launch_gui(*extra_args: str) -> None:
    cmd = [*_gui_command(), *extra_args]
    env = os.environ.copy()
    repo_src = str(Path(__file__).resolve().parent.parent / "src")
    if os.path.isdir(repo_src):
        existing = env.get("PYTHONPATH", "")
        env["PYTHONPATH"] = f"{repo_src}:{existing}" if existing else repo_src
    try:
        subprocess.Popen(
            cmd,
            env=env,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
        )
    except OSError:
        pass


def _open_local_path(path: str) -> None:
    nautilus = shutil.which("nautilus")
    if nautilus:
        try:
            subprocess.Popen(
                [nautilus, path],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                start_new_session=True,
            )
        except OSError:
            pass


def _local_path_from_file(file_info: Nautilus.FileInfo) -> str | None:
    if file_info.get_uri_scheme() != "file":
        return None
    location = file_info.get_location()
    if location is None:
        return None
    return location.get_path()


class NautilusSmbMenuProvider(GObject.GObject, Nautilus.MenuProvider):
    """Adds SMB/DFS mount, disconnect, and share manager items to Nautilus menus."""

    def __init__(self) -> None:
        super().__init__()
        self._store = ProfileStore()

    def _make_smb_upgrade_item(self, uri: str, suffix: str) -> Nautilus.MenuItem:
        item = Nautilus.MenuItem(
            name=f"NautilusSmb::MountKernelCifs_{suffix}",
            label="Mount via Kernel CIFS (Fixes DFS Subfolders)…",
            tip="Mount this SMB share using the Linux kernel CIFS client with full DFS support",
            icon="folder-remote",
        )
        item.connect("activate", lambda *_, u=uri: _launch_gui("--connect", u))
        return item

    def _make_disconnect_item(self, mount_point: str, suffix: str) -> Nautilus.MenuItem:
        name = os.path.basename(mount_point.rstrip("/")) or mount_point
        item = Nautilus.MenuItem(
            name=f"NautilusSmb::Disconnect_{suffix}",
            label=f"Disconnect SMB Share ({name})",
            tip=f"Unmount {mount_point} and all nested DFS submounts",
            icon="media-eject",
        )
        item.connect("activate", lambda *_, mp=mount_point: _launch_gui("--disconnect", mp))
        return item

    def _make_shares_submenu(self) -> Nautilus.MenuItem:
        top = Nautilus.MenuItem(
            name="NautilusSmb::SharesMenu",
            label="SMB / DFS Shares",
            tip="Connect or manage kernel CIFS/DFS network shares",
            icon="network-server",
        )
        submenu = Nautilus.Menu()
        top.set_submenu(submenu)

        mounts = list_cifs_mounts()
        projs = list_bindfs_projections()
        profiles = self._store.load()

        for prof in profiles[:8]:
            eff_mp = prof.effective_mount_point()
            vis_mp = prof.resolved_mount_point()
            mounted_mp = eff_mp if is_mounted(eff_mp, mounts=mounts) else (vis_mp if is_mounted(vis_mp, mounts=mounts) else None)
            if mounted_mp is not None:
                shortcut = prof.shortcut_path()
                open_path = (
                    shortcut
                    if (
                        shortcut
                        and shortcut != mounted_mp
                        and (is_bindfs_mounted(shortcut, projections=projs) or os.path.islink(shortcut))
                    )
                    else mounted_mp
                )
                item = Nautilus.MenuItem(
                    name=f"NautilusSmb::OpenProfile_{prof.id}",
                    label=f"Open {prof.name} (Connected)",
                    icon="folder-remote",
                )
                item.connect("activate", lambda *_, path=open_path: _open_local_path(path))
                submenu.append_item(item)
            else:
                item = Nautilus.MenuItem(
                    name=f"NautilusSmb::ConnectProfile_{prof.id}",
                    label=f"Connect {prof.name}…",
                    icon="network-server",
                )
                item.connect("activate", lambda *_, pid=prof.id: _launch_gui("--profile", pid))
                submenu.append_item(item)

        add_item = Nautilus.MenuItem(
            name="NautilusSmb::AddShare",
            label="Add SMB / DFS Server…",
            icon="list-add",
        )
        add_item.connect("activate", lambda *_: _launch_gui("--add"))
        submenu.append_item(add_item)

        mgr_item = Nautilus.MenuItem(
            name="NautilusSmb::OpenManager",
            label="Open Share Manager…",
            icon="preferences-system",
        )
        mgr_item.connect("activate", lambda *_: _launch_gui())
        submenu.append_item(mgr_item)

        diag_item = Nautilus.MenuItem(
            name="NautilusSmb::OpenDiagnostics",
            label="Run SMB / DFS Diagnostics…",
            icon="dialog-information",
        )
        diag_item.connect("activate", lambda *_: _launch_gui("--diagnostics"))
        submenu.append_item(diag_item)

        return top

    def get_file_items(
        self,
        files: List[Nautilus.FileInfo],
    ) -> List[Nautilus.MenuItem]:
        if len(files) != 1:
            return []

        target = files[0]
        scheme = target.get_uri_scheme()
        if scheme == "smb":
            return [self._make_smb_upgrade_item(target.get_uri(), "file")]

        if scheme == "file" and target.is_directory():
            path = _local_path_from_file(target)
            if path:
                root_mount = find_root_mount_for_path(path)
                if root_mount is not None:
                    return [self._make_disconnect_item(root_mount.mount_point, "file")]

        return []

    def get_background_items(
        self,
        current_folder: Nautilus.FileInfo,
    ) -> List[Nautilus.MenuItem]:
        items: list[Nautilus.MenuItem] = []
        scheme = current_folder.get_uri_scheme()

        if scheme == "smb":
            items.append(self._make_smb_upgrade_item(current_folder.get_uri(), "bg"))
        elif scheme == "file":
            path = _local_path_from_file(current_folder)
            if path:
                root_mount = find_root_mount_for_path(path)
                if root_mount is not None:
                    items.append(self._make_disconnect_item(root_mount.mount_point, "bg"))

        items.append(self._make_shares_submenu())
        return items


class NautilusSmbPropertiesProvider(GObject.GObject, Nautilus.PropertiesModelProvider):
    """Shows kernel CIFS/DFS target info inside the Nautilus Properties dialog."""

    def get_models(
        self,
        files: List[Nautilus.FileInfo],
    ) -> List[Nautilus.PropertiesModel]:
        if len(files) != 1:
            return []

        path = _local_path_from_file(files[0])
        if not path:
            return []

        mounts = list_cifs_mounts()
        projs = list_bindfs_projections()
        active = find_mount_for_path(path, mounts=mounts, projections=projs)
        if active is None:
            return []

        root = find_root_mount_for_path(path, mounts=mounts, projections=projs) or active
        opts = active.options_dict

        section = Gio.ListStore.new(item_type=Nautilus.PropertiesItem)
        section.append(
            Nautilus.PropertiesItem(
                name="SMB Share Target",
                value=active.source,
            )
        )
        section.append(
            Nautilus.PropertiesItem(
                name="DFS Status",
                value=(
                    f"Resolved DFS referral (under {root.source})"
                    if active.is_submount
                    else "Namespace root"
                ),
            )
        )
        section.append(
            Nautilus.PropertiesItem(
                name="Local Mount Root",
                value=root.mount_point,
            )
        )
        section.append(
            Nautilus.PropertiesItem(
                name="SMB Protocol",
                value=active.smb_version,
            )
        )
        section.append(
            Nautilus.PropertiesItem(
                name="Inode Handling",
                value="noserverino (DFS-safe)" if "noserverino" in opts else "serverino",
            )
        )

        return [
            Nautilus.PropertiesModel(
                title="SMB / DFS Mount",
                model=section,
            )
        ]
