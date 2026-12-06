"""High-level client controller bridging UI/extension/daemon with the Polkit mount helper."""

from __future__ import annotations

from dataclasses import dataclass
import json
import os
import shutil
import subprocess

from . import resolve_helper_path, resolve_umount_helper_path
from .config import ProfileStore
from .keyring import KeyringStore
from .models import ShareProfile
from .mounts import is_mounted, list_cifs_mounts

POLKIT_ACTION_ID = "io.github.nautilus-smb.mount"
POLKIT_UMOUNT_ACTION_ID = "io.github.nautilus-smb.umount"


@dataclass(frozen=True)
class OperationResult:
    ok: bool
    message: str
    mount_point: str = ""
    visible_path: str = ""
    hint: str = ""
    dmesg: str = ""
    dns_note: str = ""
    cancelled: bool = False
    auth_error: bool = False


def _check_polkit_silent(action_id: str) -> bool:
    """Check via Polkit D-Bus whether an action is authorized without an interactive prompt."""
    try:
        from gi.repository import Gio, GLib

        bus = Gio.bus_get_sync(Gio.BusType.SYSTEM, None)
        proxy = Gio.DBusProxy.new_sync(
            bus,
            Gio.DBusProxyFlags.NONE,
            None,
            "org.freedesktop.PolicyKit1",
            "/org/freedesktop/PolicyKit1/Authority",
            "org.freedesktop.PolicyKit1.Authority",
            None,
        )
        subject = (
            "unix-process",
            {
                "pid": GLib.Variant("u", os.getpid()),
                "start-time": GLib.Variant("t", 0),
            },
        )
        res = proxy.call_sync(
            "CheckAuthorization",
            GLib.Variant("((sa{sv})sa{ss}us)", (subject, action_id, {}, 0, "")),
            Gio.DBusCallFlags.NONE,
            2000,
            None,
        )
        is_authorized, _is_challenge, _details = res.unpack()[0]
        return bool(is_authorized)
    except Exception:
        return False


def can_mount_silently() -> bool:
    """Return True if mounting is authorized without an interactive Polkit prompt."""
    return _check_polkit_silent(POLKIT_ACTION_ID)


def can_unmount_silently() -> bool:
    """Return True if unmounting own shares is authorized without an interactive Polkit prompt."""
    return _check_polkit_silent(POLKIT_UMOUNT_ACTION_ID) or _check_polkit_silent(POLKIT_ACTION_ID)


def _is_auth_failure(error: str, dmesg: str) -> bool:
    combined = f"{error}\n{dmesg}".lower()
    return any(
        needle in combined
        for needle in (
            "error(13)",
            "permission denied",
            "status_logon_failure",
            "status_account_locked_out",
            "status_password_expired",
        )
    )


def _ensure_shortcut_symlink(shortcut: str, target: str) -> bool:
    """Create a user-owned symlink `shortcut -> target` without overwriting real files."""
    if not shortcut or shortcut == target:
        return False
    try:
        os.makedirs(os.path.dirname(shortcut), exist_ok=True)
        if os.path.islink(shortcut):
            if os.readlink(shortcut) == target:
                return True
            os.unlink(shortcut)
            os.symlink(target, shortcut)
            return True
        if os.path.exists(shortcut):
            # Replace only an empty leftover mount directory; never touch real user files.
            if os.path.isdir(shortcut) and not os.listdir(shortcut):
                os.rmdir(shortcut)
                os.symlink(target, shortcut)
                return True
            return False
        os.symlink(target, shortcut)
        return True
    except OSError:
        return False


def _remove_shortcut_symlink(shortcut: str, expected_target: str = "") -> None:
    """Remove `shortcut` if it is a symlink pointing to `expected_target`."""
    if not shortcut:
        return
    try:
        if os.path.islink(shortcut):
            if not expected_target or os.readlink(shortcut) == expected_target:
                os.unlink(shortcut)
    except OSError:
        pass


class SmbClient:
    """Executes mount/unmount operations cleanly via pkexec + helper."""

    def __init__(
        self,
        store: ProfileStore | None = None,
        keyring: KeyringStore | None = None,
        helper_path: str | None = None,
    ) -> None:
        self.store = store or ProfileStore()
        self.keyring = keyring or KeyringStore()
        self._explicit_helper_path = helper_path

    @property
    def helper_path(self) -> str:
        return self._explicit_helper_path or resolve_helper_path()

    @property
    def umount_helper_path(self) -> str:
        return self._explicit_helper_path or resolve_umount_helper_path()

    def _invoke_helper(
        self,
        payload: dict,
        *,
        non_interactive: bool = False,
        helper_executable: str | None = None,
    ) -> OperationResult:
        exe = helper_executable or self.helper_path
        if not os.path.isfile(exe):
            return OperationResult(
                ok=False,
                message=f"Mount helper is not installed ({exe}).",
                hint="Install the .deb package or run ./install.sh to install the helper and cifs-utils.",
            )

        pkexec = shutil.which("pkexec")
        if not pkexec:
            return OperationResult(
                ok=False,
                message="'pkexec' (PolicyKit) was not found on this system.",
                hint="Install policykit-1 / pkexec.",
            )

        cmd = [pkexec]
        if non_interactive:
            cmd.append("--disable-internal-agent")
        cmd.append(exe)

        try:
            proc = subprocess.run(
                cmd,
                input=json.dumps(payload),
                capture_output=True,
                text=True,
                timeout=60,
                check=False,
            )
        except subprocess.TimeoutExpired:
            return OperationResult(
                ok=False,
                message="Mount operation timed out.",
                hint="Check whether the SMB server is reachable and your network/VPN is active.",
            )
        except OSError as exc:
            return OperationResult(ok=False, message=f"Failed to launch pkexec: {exc}")

        if proc.returncode in (126, 127) and not proc.stdout.strip():
            stderr = (proc.stderr or "").strip()
            if proc.returncode == 126 or "dismissed" in stderr.lower():
                return OperationResult(
                    ok=False,
                    message="Authentication cancelled.",
                    cancelled=True,
                )
            return OperationResult(
                ok=False,
                message=stderr or f"pkexec failed with exit code {proc.returncode}.",
                hint="Ensure the Polkit policy/rule is installed via the .deb package or ./install.sh.",
            )

        raw_out = (proc.stdout or "").strip()
        try:
            data = json.loads(raw_out) if raw_out else {}
        except json.JSONDecodeError:
            return OperationResult(
                ok=False,
                message=(proc.stderr or raw_out or f"Helper exited with code {proc.returncode}").strip(),
            )

        if data.get("ok"):
            return OperationResult(
                ok=True,
                message=str(data.get("message", "Done.")),
                mount_point=str(data.get("mount_point", "")),
                dns_note=str(data.get("dns_note", "")),
            )

        err_msg = str(data.get("error") or proc.stderr or "Mount operation failed.")
        dmesg = str(data.get("dmesg", ""))
        return OperationResult(
            ok=False,
            message=err_msg,
            hint=str(data.get("hint", "")),
            dmesg=dmesg,
            auth_error=_is_auth_failure(err_msg, dmesg),
        )

    def save_profile_credentials(self, profile: ShareProfile, password: str | None) -> None:
        """Persist profile and isolate/clean its per-server GNOME Keyring entry."""
        previous = self.store.get_by_id(profile.id)
        parsed = profile.parsed_url()

        if previous is not None:
            try:
                old_unc = previous.parsed_url().unc
                if old_unc != parsed.unc:
                    self.keyring.delete_password(profile.id, old_unc)
            except ValueError:
                pass

        self.store.upsert(profile)

        if profile.security == "krb5":
            return

        if profile.remember_password and password:
            self.keyring.set_password(profile.id, parsed.unc, profile.name, password)
        elif not profile.remember_password:
            self.keyring.delete_password(profile.id)

    def mount_profile(
        self,
        profile: ShareProfile,
        password: str = "",
        *,
        save_profile: bool = True,
        non_interactive: bool = False,
    ) -> OperationResult:
        parsed = profile.parsed_url()
        mount_point = profile.effective_mount_point()

        payload = {
            "action": "mount",
            "url": parsed.smb_uri,
            "mount_point": mount_point,
            "username": profile.username,
            "domain": profile.domain,
            "password": password,
            "smb_version": profile.smb_version,
            "security": profile.security,
            "noserverino": profile.noserverino,
            "soft": profile.soft,
            "auto_dns_search": profile.auto_dns_search,
            "read_only": profile.read_only,
            "mfsymlinks": profile.mfsymlinks,
            "extra_options": profile.extra_options,
        }

        result = self._invoke_helper(payload, non_interactive=non_interactive)
        if not result.ok:
            return result

        self.store.clear_manual_disconnect(profile.id)

        if save_profile:
            self.save_profile_credentials(profile, password)

        # Expose a single clean symlink (e.g. ~/Network/<Name>) to the hidden mount
        # so Nautilus never floods the sidebar with 100 kernel DFS submount drives.
        visible_path = mount_point
        shortcut = profile.shortcut_path()
        if shortcut and _ensure_shortcut_symlink(shortcut, mount_point):
            visible_path = shortcut

        return OperationResult(
            ok=True,
            message=result.message,
            mount_point=mount_point,
            visible_path=visible_path,
            dns_note=result.dns_note,
        )

    def unmount_path(
        self,
        mount_point: str,
        *,
        lazy: bool = False,
        remove_sidebar_bookmark: bool = False,
        mark_manual: bool = True,
        non_interactive: bool = False,
    ) -> OperationResult:
        expanded = os.path.normpath(os.path.abspath(os.path.expanduser(mount_point)))
        prof = self.store.find_by_mount_point(expanded)

        # Never call realpath/lstat on an already-mounted CIFS path (avoids hangs if VPN dropped).
        active_mounts = list_cifs_mounts()
        target_mp = expanded
        if not is_mounted(expanded, mounts=active_mounts):
            try:
                if os.path.islink(expanded):
                    link_target = os.readlink(expanded)
                    if not os.path.isabs(link_target):
                        link_target = os.path.join(os.path.dirname(expanded), link_target)
                    target_mp = os.path.normpath(link_target)
            except OSError:
                pass

        result = self._invoke_helper(
            {
                "action": "umount",
                "mount_point": target_mp,
                "lazy": lazy,
                "remove_dir": True,
            },
            non_interactive=non_interactive,
            helper_executable=self.umount_helper_path,
        )
        if result.ok:
            if prof is not None:
                if mark_manual:
                    self.store.mark_manual_disconnect(prof.id)
                shortcut = prof.shortcut_path()
                if shortcut and shortcut != target_mp:
                    _remove_shortcut_symlink(shortcut, target_mp)
            elif expanded != target_mp and os.path.islink(expanded):
                _remove_shortcut_symlink(expanded, target_mp)
        return result


def open_in_nautilus(path: str) -> None:
    """Open a local directory in GNOME Files (Nautilus)."""
    norm = os.path.normpath(os.path.abspath(os.path.expanduser(path)))
    nautilus = shutil.which("nautilus")
    if nautilus:
        subprocess.Popen(
            [nautilus, norm],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
        )
        return
    gio = shutil.which("gio")
    if gio:
        subprocess.Popen(
            [gio, "open", norm],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
        )
