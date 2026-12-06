"""Native GTK4 + Libadwaita graphical login and multi-server SMB/DFS share manager."""

from __future__ import annotations

import argparse
import os
import threading
from typing import Callable

import gi

gi.require_version("Gtk", "4.0")
gi.require_version("Adw", "1")
from gi.repository import Adw, Gio, GLib, Gtk

from . import APP_ID
from .client import OperationResult, SmbClient, can_mount_silently, open_in_nautilus
from .diagnostics import check_cifs_utils, check_helper_installation, run_diagnostics
from .keyring import KeyringStore
from .models import (
    DiagnosticItem,
    MountInfo,
    ShareProfile,
    VALID_SECURITY_MODES,
    VALID_SMB_VERSIONS,
    infer_dns_domain,
    parse_smb_url,
    suggest_mount_point,
)
from .mounts import is_bindfs_mounted, list_bindfs_projections, list_cifs_mounts

_SECURITY_LABELS = [
    "Username & Password (Auto)",
    "Username & Password (NTLMSSP)",
    "Kerberos SSO Ticket (krb5)",
    "NTLMv2",
]

_VERSION_LABELS = [
    "Auto (Recommended for DFS)",
    "SMB 3.1.1",
    "SMB 3.0",
    "SMB 2.1",
    "SMB 2.0",
]


def _display_path(path: str) -> str:
    home = os.path.expanduser("~")
    if path.startswith(home + os.sep):
        return "~" + path[len(home) :]
    return path


def _esc(text: str) -> str:
    """Escape plain text for Libadwaita rows/groups that parse Pango markup."""
    return GLib.markup_escape_text(text)


class DiagnosticsDialog(Adw.Dialog):
    """Displays live system, DNS, port 445, and DFS short-name diagnostics."""

    def __init__(self, initial_url: str = "") -> None:
        super().__init__()
        self.set_title("SMB / DFS Diagnostics")
        self.set_content_width(560)
        self.set_content_height(520)

        toolbar = Adw.ToolbarView()
        header = Adw.HeaderBar()
        toolbar.add_top_bar(header)

        self._rerun_btn = Gtk.Button(label="Run Checks")
        self._rerun_btn.add_css_class("suggested-action")
        self._rerun_btn.connect("clicked", lambda *_: self._start_checks())
        header.pack_end(self._rerun_btn)

        page = Adw.PreferencesPage()
        target_group = Adw.PreferencesGroup(
            title="Target Share (optional)",
            description="Enter an SMB share URL (e.g. smb://server.example.com/Share) to test DNS and port 445.",
        )
        self._url_row = Adw.EntryRow(title="Share URL")
        self._url_row.set_text(initial_url)
        self._url_row.connect("entry-activated", lambda *_: self._start_checks())
        target_group.add(self._url_row)
        page.add(target_group)

        self._results_group = Adw.PreferencesGroup(
            title="Checks",
            description="Verifies cifs-utils, keyutils DFS upcall, Polkit helper, DNS, and SMB port 445.",
        )
        page.add(self._results_group)

        self._rows: list[Gtk.Widget] = []
        toolbar.set_content(page)
        self.set_child(toolbar)

        self._start_checks()

    def _clear_rows(self) -> None:
        for row in self._rows:
            self._results_group.remove(row)
        self._rows.clear()

    def _start_checks(self) -> None:
        self._clear_rows()
        self._rerun_btn.set_sensitive(False)

        spinner_row = Adw.ActionRow(title="Running diagnostics…")
        spinner = Gtk.Spinner(spinning=True)
        spinner_row.add_suffix(spinner)
        self._results_group.add(spinner_row)
        self._rows.append(spinner_row)

        url = self._url_row.get_text().strip()

        def worker() -> None:
            items = run_diagnostics(url)
            GLib.idle_add(self._show_results, items)

        threading.Thread(target=worker, daemon=True).start()

    def _show_results(self, items: list[DiagnosticItem]) -> bool:
        self._clear_rows()
        self._rerun_btn.set_sensitive(True)

        icon_map = {
            "ok": ("emblem-ok-symbolic", "success"),
            "warn": ("dialog-warning-symbolic", "warning"),
            "error": ("dialog-error-symbolic", "error"),
            "info": ("dialog-information-symbolic", "accent"),
        }

        for item in items:
            row = Adw.ActionRow(title=_esc(item.title), subtitle=_esc(item.detail))
            row.set_subtitle_lines(4)
            icon_name, css_class = icon_map.get(item.status, ("dialog-information-symbolic", ""))
            icon = Gtk.Image.new_from_icon_name(icon_name)
            if css_class:
                icon.add_css_class(css_class)
            row.add_prefix(icon)
            self._results_group.add(row)
            self._rows.append(row)

        return GLib.SOURCE_REMOVE


class ConnectDialog(Adw.Dialog):
    """Graphical SMB/DFS login and per-server profile dialog."""

    def __init__(
        self,
        parent: "ShareManagerWindow",
        client: SmbClient,
        profile: ShareProfile,
        *,
        is_new: bool = False,
        on_completed: Callable[[OperationResult, ShareProfile], None] | None = None,
        on_saved: Callable[[ShareProfile], None] | None = None,
    ) -> None:
        super().__init__()
        self._parent_win = parent
        self._client = client
        self._profile = profile
        self._is_new = is_new
        self._on_completed = on_completed
        self._on_saved = on_saved
        self._user_edited_mount = not is_new and bool(profile.mount_point)
        self._user_edited_domain = not is_new and bool(profile.domain)
        self._user_edited_name = not is_new and bool(profile.name)
        self._busy = False

        self.set_title("Connect to SMB / DFS Share" if not is_new else "Add SMB / DFS Share")
        self.set_content_width(540)
        self.set_content_height(680)

        toolbar = Adw.ToolbarView()
        header = Adw.HeaderBar()
        header.set_show_end_title_buttons(False)
        header.set_show_start_title_buttons(False)
        toolbar.add_top_bar(header)

        cancel_btn = Gtk.Button(label="Cancel")
        cancel_btn.connect("clicked", lambda *_: self.close())
        header.pack_start(cancel_btn)

        actions_box = Gtk.Box(spacing=8)
        self._save_btn = Gtk.Button(label="Save")
        self._save_btn.set_tooltip_text("Save server profile without connecting now")
        self._save_btn.connect("clicked", lambda *_: self._save_only())
        actions_box.append(self._save_btn)

        self._connect_btn = Gtk.Button()
        self._connect_btn.add_css_class("suggested-action")
        self._connect_box = Gtk.Box(spacing=6)
        self._spinner = Gtk.Spinner(visible=False)
        self._connect_label = Gtk.Label(label="Connect")
        self._connect_box.append(self._spinner)
        self._connect_box.append(self._connect_label)
        self._connect_btn.set_child(self._connect_box)
        self._connect_btn.connect("clicked", lambda *_: self._start_connect())
        actions_box.append(self._connect_btn)
        header.pack_end(actions_box)

        page = Adw.PreferencesPage()

        # --- Share Details ---
        conn_group = Adw.PreferencesGroup(
            title=_esc("Server & Share"),
            description=_esc(
                "Enter an SMB share address (smb://server/Share, //server/Share, or "
                "\\\\server\\Share). Mounted via Linux kernel CIFS with native DFS subfolder support."
            ),
        )
        self._url_row = Adw.EntryRow(title="Share Address")
        self._url_row.set_text(profile.url)
        self._url_row.connect("changed", self._on_url_changed)
        conn_group.add(self._url_row)

        self._name_row = Adw.EntryRow(title="Display Name (optional)")
        self._name_row.set_text(profile.name)
        self._name_row.connect("changed", self._on_name_changed)
        conn_group.add(self._name_row)

        self._mount_row = Adw.EntryRow(title="Local Mount Folder")
        self._mount_row.set_text(_display_path(profile.mount_point) if profile.url else "")
        self._mount_row.connect("changed", self._on_mount_changed)
        conn_group.add(self._mount_row)
        page.add(conn_group)

        # --- Authentication ---
        auth_group = Adw.PreferencesGroup(
            title="Credentials (Stored Per Server)",
            description=(
                "Supports username + domain, DOMAIN\\username, or full UPN (user@example.com). "
                "Passwords are encrypted per server in GNOME Keyring."
            ),
        )
        self._sec_row = Adw.ComboRow(title="Authentication")
        self._sec_row.set_model(Gtk.StringList.new(_SECURITY_LABELS))
        sec_idx = (
            VALID_SECURITY_MODES.index(profile.security)
            if profile.security in VALID_SECURITY_MODES
            else 0
        )
        self._sec_row.set_selected(sec_idx)
        self._sec_row.connect("notify::selected", self._on_security_changed)
        auth_group.add(self._sec_row)

        self._user_row = Adw.EntryRow(title="Username")
        self._user_row.set_text(profile.username)
        self._user_row.connect("entry-activated", lambda *_: self._start_connect())
        auth_group.add(self._user_row)

        self._domain_row = Adw.EntryRow(title="Domain (optional for UPN)")
        self._domain_row.set_text(profile.domain)
        self._domain_row.connect("changed", self._on_domain_changed)
        self._domain_row.connect("entry-activated", lambda *_: self._start_connect())
        auth_group.add(self._domain_row)

        self._pass_row = Adw.PasswordEntryRow(title="Password")
        self._pass_row.connect("entry-activated", lambda *_: self._start_connect())
        auth_group.add(self._pass_row)

        self._remember_row = Adw.SwitchRow(
            title="Remember password in GNOME Keyring",
            subtitle="Required for one-click reconnect and silent auto-connect",
        )
        self._remember_row.set_active(profile.remember_password and KeyringStore.is_available())
        self._remember_row.set_sensitive(KeyringStore.is_available())
        auth_group.add(self._remember_row)

        self._autoconnect_row = Adw.SwitchRow(
            title="Auto-connect when available",
            subtitle="Silently mounts when network/VPN reaches this server; idle when offline",
        )
        self._autoconnect_row.set_active(profile.auto_connect)
        auth_group.add(self._autoconnect_row)

        self._autodisconnect_row = Adw.SwitchRow(
            title="Auto-disconnect when offline",
            subtitle="Cleanly detaches if VPN/network drops so apps never hang; reconnects when back",
        )
        self._autodisconnect_row.set_active(profile.auto_disconnect_offline)
        auth_group.add(self._autodisconnect_row)
        page.add(auth_group)

        # --- Advanced DFS & Mount Options ---
        adv_group = Adw.PreferencesGroup()
        adv_expander = Adw.ExpanderRow(
            title=_esc("DFS & Compatibility Options"),
            subtitle=_esc("Pre-tuned for Windows DFS namespaces & mixed CIFS backends"),
        )

        self._hide_dfs_row = Adw.SwitchRow(
            title="Show single mount in Files sidebar",
            subtitle="Hides dozens of DFS subfolder mount icons and allows ejecting without superuser",
        )
        self._hide_dfs_row.set_active(profile.hide_dfs_mounts)
        adv_expander.add_row(self._hide_dfs_row)

        self._vers_row = Adw.ComboRow(title="SMB Protocol Version")
        self._vers_row.set_model(Gtk.StringList.new(_VERSION_LABELS))
        vers_idx = (
            VALID_SMB_VERSIONS.index(profile.smb_version)
            if profile.smb_version in VALID_SMB_VERSIONS
            else 0
        )
        self._vers_row.set_selected(vers_idx)
        adv_expander.add_row(self._vers_row)

        self._noserverino_row = Adw.SwitchRow(
            title="DFS Inode Fix (noserverino)",
            subtitle="Prevents inode collisions across DFS backend servers",
        )
        self._noserverino_row.set_active(profile.noserverino)
        adv_expander.add_row(self._noserverino_row)

        self._dns_row = Adw.SwitchRow(
            title="Auto-configure DNS Search Domain",
            subtitle="Allows DFS referrals using short hostnames to resolve over VPN",
        )
        self._dns_row.set_active(profile.auto_dns_search)
        adv_expander.add_row(self._dns_row)

        self._soft_row = Adw.SwitchRow(
            title="Soft Mount",
            subtitle="Prevents Files from freezing if network or VPN disconnects",
        )
        self._soft_row.set_active(profile.soft)
        adv_expander.add_row(self._soft_row)

        self._open_row = Adw.SwitchRow(
            title="Open in Files After Manual Connect",
        )
        self._open_row.set_active(profile.open_after_mount)
        adv_expander.add_row(self._open_row)

        self._ro_row = Adw.SwitchRow(title="Mount Read-Only")
        self._ro_row.set_active(profile.read_only)
        adv_expander.add_row(self._ro_row)

        self._mfsym_row = Adw.SwitchRow(
            title="Enable Minshall+French Symlinks (mfsymlinks)",
        )
        self._mfsym_row.set_active(profile.mfsymlinks)
        adv_expander.add_row(self._mfsym_row)

        self._extra_row = Adw.EntryRow(title="Extra CIFS Options (e.g. seal,nobrl)")
        self._extra_row.set_text(profile.extra_options)
        adv_expander.add_row(self._extra_row)

        adv_group.add(adv_expander)
        page.add(adv_group)

        toolbar.set_content(page)
        self.set_child(toolbar)

        self._sync_auth_sensitivity()
        self._preload_saved_password()

    def _preload_saved_password(self) -> None:
        if self._profile.security == "krb5" or not self._profile.url:
            return
        try:
            parsed = self._profile.parsed_url()
        except ValueError:
            return
        saved = self._client.keyring.get_password(self._profile.id, parsed.unc)
        if saved:
            self._pass_row.set_text(saved)

    def _on_name_changed(self, _row: Adw.EntryRow) -> None:
        self._user_edited_name = True

    def _on_mount_changed(self, _row: Adw.EntryRow) -> None:
        self._user_edited_mount = True

    def _on_domain_changed(self, _row: Adw.EntryRow) -> None:
        self._user_edited_domain = True

    def _on_url_changed(self, _row: Adw.EntryRow) -> None:
        raw = self._url_row.get_text().strip()
        try:
            parsed = parse_smb_url(raw)
        except ValueError:
            return
        if not self._user_edited_name:
            self._name_row.set_text(f"{parsed.share} ({parsed.host})")
            self._user_edited_name = False
        if not self._user_edited_domain:
            inferred = parsed.domain or infer_dns_domain(parsed.host)
            if inferred:
                self._domain_row.set_text(inferred)
                self._user_edited_domain = False
        if not self._user_edited_mount:
            suggested = suggest_mount_point(parsed.smb_uri, self._name_row.get_text().strip())
            self._mount_row.set_text(_display_path(suggested))
            self._user_edited_mount = False

    def _on_security_changed(self, _row: Adw.ComboRow, _pspec) -> None:
        self._sync_auth_sensitivity()

    def _sync_auth_sensitivity(self) -> None:
        sec = VALID_SECURITY_MODES[self._sec_row.get_selected()]
        needs_pw = sec != "krb5"
        self._user_row.set_visible(needs_pw)
        self._domain_row.set_visible(needs_pw)
        self._pass_row.set_visible(needs_pw)
        self._remember_row.set_visible(needs_pw)

    def _build_profile_from_form(self) -> ShareProfile:
        raw_url = self._url_row.get_text().strip()
        parsed = parse_smb_url(raw_url)

        name = self._name_row.get_text().strip() or f"{parsed.share} ({parsed.host})"
        mount_point = self._mount_row.get_text().strip() or suggest_mount_point(parsed.smb_uri, name)
        sec = VALID_SECURITY_MODES[self._sec_row.get_selected()]
        vers = VALID_SMB_VERSIONS[self._vers_row.get_selected()]

        return ShareProfile(
            id=self._profile.id,
            name=name,
            url=parsed.smb_uri,
            username=self._user_row.get_text().strip(),
            domain=self._domain_row.get_text().strip(),
            mount_point=mount_point,
            smb_version=vers,
            security=sec,
            noserverino=self._noserverino_row.get_active(),
            soft=self._soft_row.get_active(),
            auto_dns_search=self._dns_row.get_active(),
            auto_connect=self._autoconnect_row.get_active(),
            auto_disconnect_offline=self._autodisconnect_row.get_active(),
            hide_dfs_mounts=self._hide_dfs_row.get_active(),
            open_after_mount=self._open_row.get_active(),
            remember_password=self._remember_row.get_active(),
            read_only=self._ro_row.get_active(),
            mfsymlinks=self._mfsym_row.get_active(),
            extra_options=self._extra_row.get_text().strip(),
        )

    def _show_error(self, heading: str, body: str, url_for_diag: str = "") -> None:
        alert = Adw.AlertDialog(heading=heading, body=body)
        alert.add_response("close", "Close")
        if url_for_diag:
            alert.add_response("diag", "Run Diagnostics")
            alert.set_response_appearance("diag", Adw.ResponseAppearance.SUGGESTED)
        alert.set_default_response("close")
        alert.set_close_response("close")

        def on_resp(_dlg: Adw.AlertDialog, resp: str) -> None:
            if resp == "diag":
                DiagnosticsDialog(url_for_diag).present(self._parent_win)

        alert.connect("response", on_resp)
        alert.present(self._parent_win)

    def _save_only(self) -> None:
        try:
            profile = self._build_profile_from_form()
        except ValueError as exc:
            self._show_error("Invalid Share Settings", str(exc))
            return

        pw = self._pass_row.get_text()
        self._client.save_profile_credentials(profile, pw)
        self._client.store.clear_manual_disconnect(profile.id)

        if self._on_saved:
            self._on_saved(profile)
        self.close()

    def _set_busy(self, busy: bool) -> None:
        self._busy = busy
        self._connect_btn.set_sensitive(not busy)
        self._save_btn.set_sensitive(not busy)
        self._spinner.set_visible(busy)
        self._spinner.set_spinning(busy)
        self._connect_label.set_label("Connecting…" if busy else "Connect")

    def _start_connect(self) -> None:
        if self._busy:
            return

        try:
            profile = self._build_profile_from_form()
        except ValueError as exc:
            self._show_error("Invalid Share Settings", str(exc))
            return

        password = self._pass_row.get_text()
        if profile.security != "krb5" and not profile.username:
            self._show_error(
                "Username Required",
                "Enter your username (e.g. username, DOMAIN\\username, or user@example.com), "
                "or switch Authentication to Kerberos SSO.",
            )
            return

        self._set_busy(True)

        def worker() -> None:
            result = self._client.mount_profile(profile, password=password, save_profile=True)
            GLib.idle_add(self._finish_connect, result, profile)

        threading.Thread(target=worker, daemon=True).start()

    def _finish_connect(self, result: OperationResult, profile: ShareProfile) -> bool:
        self._set_busy(False)
        if result.ok:
            target_open = result.visible_path or result.mount_point
            if profile.open_after_mount and target_open:
                open_in_nautilus(target_open)
            if self._on_completed:
                self._on_completed(result, profile)
            self.close()
        elif not result.cancelled:
            parts = [result.message]
            if result.hint:
                parts.append(f"\nHint: {result.hint}")
            if result.dmesg:
                parts.append(f"\nKernel CIFS log:\n{result.dmesg}")
            self._show_error("Connection Failed", "\n".join(parts), url_for_diag=profile.url)
        return GLib.SOURCE_REMOVE


class ShareManagerWindow(Adw.ApplicationWindow):
    """Main GNOME Libadwaita window managing multiple SMB/DFS servers and live mounts."""

    def __init__(self, app: Adw.Application, client: SmbClient) -> None:
        super().__init__(application=app, title="SMB / DFS Share Manager")
        self.set_default_size(700, 580)
        self._client = client

        self._toast_overlay = Adw.ToastOverlay()
        toolbar = Adw.ToolbarView()

        header = Adw.HeaderBar()
        add_btn = Gtk.Button(icon_name="list-add-symbolic", tooltip_text="Add SMB/DFS Share")
        add_btn.connect("clicked", lambda *_: self.open_new_share_dialog())
        header.pack_start(add_btn)

        refresh_btn = Gtk.Button(icon_name="view-refresh-symbolic", tooltip_text="Refresh Mount Status")
        refresh_btn.connect("clicked", lambda *_: self.refresh())
        header.pack_end(refresh_btn)

        diag_btn = Gtk.Button(icon_name="preferences-system-symbolic", tooltip_text="Run Diagnostics")
        diag_btn.connect("clicked", lambda *_: self.open_diagnostics())
        header.pack_end(diag_btn)

        toolbar.add_top_bar(header)

        self._banner = Adw.Banner()
        self._banner.set_button_label("Diagnostics")
        self._banner.connect("button-clicked", lambda *_: self.open_diagnostics())
        toolbar.add_top_bar(self._banner)

        page = Adw.PreferencesPage()
        self._profiles_group = Adw.PreferencesGroup(
            title="Saved SMB / DFS Servers",
            description="Store multiple servers with individual credentials and silent auto-connect when reachable.",
        )
        page.add(self._profiles_group)

        self._mounts_group = Adw.PreferencesGroup(
            title="Active Kernel CIFS Mounts",
            description="Live mounts detected in /proc/self/mountinfo (including resolved DFS targets).",
        )
        page.add(self._mounts_group)

        self._profile_rows: list[Gtk.Widget] = []
        self._mount_rows: list[Gtk.Widget] = []

        toolbar.set_content(page)
        self._toast_overlay.set_child(toolbar)
        self.set_content(self._toast_overlay)

        self.refresh()

    def show_toast(self, text: str) -> None:
        self._toast_overlay.add_toast(Adw.Toast.new(text))

    def _update_setup_banner(self, profiles: list[ShareProfile]) -> None:
        cifs_chk = check_cifs_utils()
        helper_chk = check_helper_installation()
        if cifs_chk.status != "ok":
            self._banner.set_title("cifs-utils is not installed — run ./install.sh to enable CIFS/DFS mounts.")
            self._banner.set_revealed(True)
        elif helper_chk.status != "ok":
            self._banner.set_title("Polkit mount helper is not installed — run ./install.sh first.")
            self._banner.set_revealed(True)
        elif any(p.auto_connect for p in profiles) and not can_mount_silently():
            self._banner.set_title(
                "Silent background auto-connect requires the Polkit rule — run ./install.sh to enable it."
            )
            self._banner.set_revealed(True)
        else:
            self._banner.set_revealed(False)

    def refresh(self) -> None:
        profiles = self._client.store.load()
        self._update_setup_banner(profiles)

        for row in self._profile_rows:
            self._profiles_group.remove(row)
        self._profile_rows.clear()

        for row in self._mount_rows:
            self._mounts_group.remove(row)
        self._mount_rows.clear()

        all_mounts = list_cifs_mounts()
        bindfs_projs = list_bindfs_projections()
        mounts_by_point: dict[str, MountInfo] = {m.mount_point: m for m in all_mounts}
        submount_counts: dict[str, int] = {}
        for m in all_mounts:
            if m.is_submount:
                for root in all_mounts:
                    if not root.is_submount and m.mount_point.startswith(root.mount_point + os.sep):
                        submount_counts[root.mount_point] = submount_counts.get(root.mount_point, 0) + 1

        if not profiles:
            empty = Adw.ActionRow(
                title="No servers saved yet",
                subtitle="Add an SMB/DFS server address and credentials to connect manually or automatically when available.",
            )
            add_inline = Gtk.Button(label="Add Server", valign=Gtk.Align.CENTER)
            add_inline.add_css_class("suggested-action")
            add_inline.connect("clicked", lambda *_: self.open_new_share_dialog())
            empty.add_suffix(add_inline)
            self._profiles_group.add(empty)
            self._profile_rows.append(empty)
        else:
            for profile in profiles:
                eff_mp = profile.effective_mount_point()
                vis_mp = profile.resolved_mount_point()
                live = mounts_by_point.get(eff_mp) or mounts_by_point.get(vis_mp)
                sub_count = submount_counts.get(live.mount_point, 0) if live else 0
                self._profiles_group.add(
                    self._build_profile_row(profile, live, sub_count, bindfs_projs)
                )

        roots = [m for m in all_mounts if not m.is_submount]
        if not roots:
            none_row = Adw.ActionRow(
                title="No active CIFS mounts",
                subtitle="Connected shares will appear here along with any kernel-resolved DFS targets.",
            )
            self._mounts_group.add(none_row)
            self._mount_rows.append(none_row)
        else:
            for root in roots:
                children = [
                    m
                    for m in all_mounts
                    if m.is_submount and m.mount_point.startswith(root.mount_point + os.sep)
                ]
                row = self._build_live_mount_row(root, children)
                self._mounts_group.add(row)
                self._mount_rows.append(row)

    def _build_profile_row(
        self,
        profile: ShareProfile,
        live: MountInfo | None,
        dfs_submounts: int,
        bindfs_projs: dict[str, str],
    ) -> Adw.ActionRow:
        meta_parts: list[str] = []
        if profile.security == "krb5":
            meta_parts.append("Kerberos SSO")
        elif profile.username:
            meta_parts.append(profile.username)
        if profile.auto_connect:
            meta_parts.append("Auto-connect")

        meta_suffix = f" • {' • '.join(meta_parts)}" if meta_parts else ""
        shortcut = profile.shortcut_path()
        use_shortcut = bool(
            live
            and shortcut
            and shortcut != live.mount_point
            and (is_bindfs_mounted(shortcut, projections=bindfs_projs) or os.path.islink(shortcut))
        )
        if live:
            dfs_text = f" • {dfs_submounts} DFS link(s)" if dfs_submounts else ""
            shown_path = shortcut if use_shortcut else live.mount_point
            subtitle = f"Connected at {_display_path(shown_path)}{dfs_text}{meta_suffix}"
        else:
            subtitle = f"{profile.url}{meta_suffix}"

        row = Adw.ActionRow(title=_esc(profile.name), subtitle=_esc(subtitle))
        icon = Gtk.Image.new_from_icon_name(
            "folder-remote-symbolic" if live else "network-server-symbolic"
        )
        if live:
            icon.add_css_class("success")
        row.add_prefix(icon)

        btn_box = Gtk.Box(spacing=6, valign=Gtk.Align.CENTER)
        if live:
            open_target = shortcut if use_shortcut else live.mount_point
            open_btn = Gtk.Button(label="Open")
            open_btn.add_css_class("suggested-action")
            open_btn.connect("clicked", lambda *_, p=open_target: open_in_nautilus(p))
            btn_box.append(open_btn)

            disc_btn = Gtk.Button(label="Disconnect")
            disc_btn.add_css_class("destructive-action")
            disc_btn.connect("clicked", lambda *_, p=live.mount_point, n=profile.name: self.disconnect_mount(p, n))
            btn_box.append(disc_btn)
        else:
            conn_btn = Gtk.Button(label="Connect")
            conn_btn.add_css_class("suggested-action")
            conn_btn.connect("clicked", lambda *_, prof=profile, btn=conn_btn: self._quick_connect_or_prompt(prof, btn))
            btn_box.append(conn_btn)

        edit_btn = Gtk.Button(icon_name="document-edit-symbolic", tooltip_text="Edit Server & Credentials")
        edit_btn.add_css_class("flat")
        edit_btn.connect("clicked", lambda *_, prof=profile: self.open_connect_dialog(prof))
        btn_box.append(edit_btn)

        del_btn = Gtk.Button(icon_name="user-trash-symbolic", tooltip_text="Delete Server")
        del_btn.add_css_class("flat")
        del_btn.connect("clicked", lambda *_, prof=profile: self._confirm_delete(prof))
        btn_box.append(del_btn)

        row.add_suffix(btn_box)
        self._profile_rows.append(row)
        return row

    def _quick_connect_or_prompt(self, profile: ShareProfile, btn: Gtk.Button) -> None:
        """One-click connect if credentials are already saved; otherwise open login dialog."""
        password = ""
        if profile.security != "krb5":
            if not profile.username.strip():
                self.open_connect_dialog(profile)
                return
            try:
                parsed = profile.parsed_url()
            except ValueError:
                self.open_connect_dialog(profile)
                return
            saved_pw = self._client.keyring.get_password(profile.id, parsed.unc)
            if not saved_pw:
                self.open_connect_dialog(profile)
                return
            password = saved_pw

        btn.set_sensitive(False)
        btn.set_label("Connecting…")

        def worker() -> None:
            res = self._client.mount_profile(profile, password=password, save_profile=False)
            GLib.idle_add(self._finish_quick_connect, res, profile)

        threading.Thread(target=worker, daemon=True).start()

    def _finish_quick_connect(self, res: OperationResult, profile: ShareProfile) -> bool:
        self.refresh()
        if res.ok:
            target_open = res.visible_path or res.mount_point
            if profile.open_after_mount and target_open:
                open_in_nautilus(target_open)
            self.show_toast(f"Connected {profile.name}")
        elif not res.cancelled:
            if res.auth_error:
                self.show_toast(f"Authentication failed for {profile.name} — please update credentials")
                self.open_connect_dialog(profile)
            else:
                body = res.message
                if res.hint:
                    body += f"\n\nHint: {res.hint}"
                if res.dmesg:
                    body += f"\n\nKernel CIFS log:\n{res.dmesg}"
                alert = Adw.AlertDialog(heading=f"Could Not Connect '{profile.name}'", body=body)
                alert.add_response("close", "Close")
                alert.add_response("edit", "Edit Settings")
                alert.set_response_appearance("edit", Adw.ResponseAppearance.SUGGESTED)
                alert.set_default_response("close")
                alert.set_close_response("close")
                alert.connect(
                    "response",
                    lambda _d, r, p=profile: self.open_connect_dialog(p) if r == "edit" else None,
                )
                alert.present(self)
        return GLib.SOURCE_REMOVE

    def _build_live_mount_row(
        self,
        root: MountInfo,
        children: list[MountInfo],
    ) -> Gtk.Widget:
        title = f"{root.source}"
        subtitle = f"{_display_path(root.mount_point)} • SMB {root.smb_version}"
        if children:
            exp = Adw.ExpanderRow(
                title=_esc(title),
                subtitle=_esc(f"{subtitle} • {len(children)} resolved DFS target(s)"),
            )
            open_btn = Gtk.Button(icon_name="folder-open-symbolic", tooltip_text="Open in Files", valign=Gtk.Align.CENTER)
            open_btn.add_css_class("flat")
            open_btn.connect("clicked", lambda *_, p=root.mount_point: open_in_nautilus(p))
            exp.add_suffix(open_btn)

            disc_btn = Gtk.Button(icon_name="media-eject-symbolic", tooltip_text="Disconnect", valign=Gtk.Align.CENTER)
            disc_btn.add_css_class("flat")
            disc_btn.connect("clicked", lambda *_, p=root.mount_point: self.disconnect_mount(p, p))
            exp.add_suffix(disc_btn)

            for child in children:
                rel = os.path.relpath(child.mount_point, root.mount_point)
                sub_row = Adw.ActionRow(
                    title=_esc(f"DFS link: {rel}"),
                    subtitle=_esc(f"Backend: {child.source} (SMB {child.smb_version})"),
                )
                exp.add_row(sub_row)
            return exp

        row = Adw.ActionRow(title=_esc(title), subtitle=_esc(subtitle))
        open_btn = Gtk.Button(icon_name="folder-open-symbolic", tooltip_text="Open in Files", valign=Gtk.Align.CENTER)
        open_btn.add_css_class("flat")
        open_btn.connect("clicked", lambda *_, p=root.mount_point: open_in_nautilus(p))
        row.add_suffix(open_btn)

        disc_btn = Gtk.Button(icon_name="media-eject-symbolic", tooltip_text="Disconnect", valign=Gtk.Align.CENTER)
        disc_btn.add_css_class("flat")
        disc_btn.connect("clicked", lambda *_, p=root.mount_point: self.disconnect_mount(p, p))
        row.add_suffix(disc_btn)
        return row

    def open_connect_dialog(self, profile: ShareProfile, *, is_new: bool = False) -> None:
        def on_done(res: OperationResult, prof: ShareProfile) -> None:
            self.refresh()
            msg = f"Connected {prof.name}"
            if res.dns_note:
                msg = f"{msg} (DFS DNS search active)"
            self.show_toast(msg)

        def on_saved(prof: ShareProfile) -> None:
            self.refresh()
            self.show_toast(f"Saved {prof.name}")

        dlg = ConnectDialog(
            self,
            self._client,
            profile,
            is_new=is_new,
            on_completed=on_done,
            on_saved=on_saved,
        )
        dlg.present(self)

    def open_new_share_dialog(self, url: str = "") -> None:
        if url:
            try:
                profile = self._client.store.make_profile_from_url(url)
                is_new = self._client.store.find_by_url(url) is None
                self.open_connect_dialog(profile, is_new=is_new)
                return
            except ValueError:
                pass
        # Always start empty so the user enters their own server address.
        profile = ShareProfile(name="", url="", domain="", mount_point="")
        self.open_connect_dialog(profile, is_new=True)

    def open_diagnostics(self, url: str = "") -> None:
        if not url:
            profiles = self._client.store.load()
            url = profiles[0].url if profiles else ""
        DiagnosticsDialog(url).present(self)

    def _confirm_delete(self, profile: ShareProfile) -> None:
        alert = Adw.AlertDialog(
            heading=f"Delete '{profile.name}'?",
            body="This removes the saved server profile and its stored password in GNOME Keyring.",
        )
        alert.add_response("cancel", "Cancel")
        alert.add_response("delete", "Delete")
        alert.set_response_appearance("delete", Adw.ResponseAppearance.DESTRUCTIVE)
        alert.set_default_response("cancel")
        alert.set_close_response("cancel")

        def on_resp(_dlg: Adw.AlertDialog, resp: str) -> None:
            if resp == "delete":
                self._client.keyring.delete_password(profile.id)
                self._client.store.delete(profile.id)
                self.refresh()
                self.show_toast(f"Deleted {profile.name}")

        alert.connect("response", on_resp)
        alert.present(self)

    def disconnect_mount(self, mount_point: str, label: str = "", *, lazy: bool = False) -> None:
        display = label or _display_path(mount_point)

        def worker() -> None:
            res = self._client.unmount_path(mount_point, lazy=lazy)
            GLib.idle_add(self._finish_disconnect, res, mount_point, display, lazy)

        threading.Thread(target=worker, daemon=True).start()

    def _finish_disconnect(
        self,
        res: OperationResult,
        mount_point: str,
        display: str,
        was_lazy: bool,
    ) -> bool:
        self.refresh()
        if res.ok:
            self.show_toast(f"Disconnected {display}")
        elif not res.cancelled:
            body = res.message
            if res.hint:
                body += f"\n\n{res.hint}"
            alert = Adw.AlertDialog(heading="Disconnect Failed", body=body)
            alert.add_response("close", "Close")
            if not was_lazy:
                alert.add_response("force", "Force Disconnect")
                alert.set_response_appearance("force", Adw.ResponseAppearance.DESTRUCTIVE)
            alert.set_default_response("close")
            alert.set_close_response("close")

            def on_resp(_dlg: Adw.AlertDialog, resp: str) -> None:
                if resp == "force":
                    self.disconnect_mount(mount_point, display, lazy=True)

            alert.connect("response", on_resp)
            alert.present(self)
        return GLib.SOURCE_REMOVE


class NautilusSmbApplication(Adw.Application):
    """GTK4/Libadwaita application supporting CLI dispatch from Nautilus plugin."""

    def __init__(self, helper_path: str | None = None) -> None:
        super().__init__(
            application_id=APP_ID,
            flags=Gio.ApplicationFlags.HANDLES_COMMAND_LINE,
        )
        self._client = SmbClient(helper_path=helper_path)
        self._win: ShareManagerWindow | None = None

    def _ensure_window(self) -> ShareManagerWindow:
        if self._win is None or not self._win.is_visible():
            self._win = ShareManagerWindow(self, self._client)
        self._win.present()
        self._win.refresh()
        return self._win

    def do_activate(self) -> None:
        self._ensure_window()

    def do_command_line(self, command_line: Gio.ApplicationCommandLine) -> int:
        argv = command_line.get_arguments()[1:]
        parser = build_arg_parser()
        try:
            args = parser.parse_args(argv)
        except SystemExit:
            return 0

        win = self._ensure_window()

        if args.diagnostics is not None:
            win.open_diagnostics(args.diagnostics)
        elif args.disconnect:
            win.disconnect_mount(args.disconnect)
        elif args.profile:
            profile = self._client.store.get_by_id(args.profile)
            if profile:
                win.open_connect_dialog(profile)
            else:
                win.show_toast(f"Profile '{args.profile}' not found")
        elif args.add:
            win.open_new_share_dialog()
        elif args.connect:
            win.open_new_share_dialog(args.connect)

        return 0


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="nautilus-smb-gui",
        description="Graphical SMB/DFS share manager using Linux kernel CIFS.",
    )
    parser.add_argument(
        "--add",
        action="store_true",
        help="Open the Add SMB / DFS Share dialog with empty fields.",
    )
    parser.add_argument(
        "--connect",
        metavar="URL",
        help="Open the graphical login dialog prefilled with an SMB URL (e.g. smb://server.example.com/Share).",
    )
    parser.add_argument(
        "--profile",
        metavar="ID",
        help="Open the graphical login dialog for a saved profile ID.",
    )
    parser.add_argument(
        "--disconnect",
        metavar="MOUNT_POINT",
        help="Disconnect a mounted kernel CIFS/DFS share cleanly (including nested DFS submounts).",
    )
    parser.add_argument(
        "--diagnostics",
        nargs="?",
        const="",
        default=None,
        metavar="URL",
        help="Open live SMB/DFS diagnostics (optionally prefilled with a target share URL).",
    )
    return parser
