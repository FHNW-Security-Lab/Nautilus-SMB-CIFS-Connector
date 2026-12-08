"""Silent, zero-load, event-driven auto-connect & offline auto-disconnect daemon.

Design goals:
- Zero polling / zero idle CPU: sleeps in GLib.MainLoop until an OS event arrives
  (NetworkManager, systemd-resolved DNS/VPN changes, GIO netlink NetworkMonitor,
  resume from suspend, or profile config edits via inotify).
- Zero hangs when leaving VPN: if a mounted server becomes unreachable (confirmed
  after a short grace check so brief Wi-Fi roams don't flap), lazily unmounts the
  root and all nested DFS submounts (`umount -l`) so Nautilus, VS Code, file
  dialogs, and kernel `cifsd` threads never hang or consume CPU while offline.
- Silent reconnect when available again: performs a fast DNS + TCP 445 probe
  before mounting, never pops up interactive prompts, backs off permanently on
  auth errors until credentials change (preventing AD lockouts), and respects
  manual user disconnects until the server leaves and returns.
"""

from __future__ import annotations

import argparse
import hashlib
import logging
import os
import signal
import socket
import threading
import time
from typing import Callable

from .client import SmbClient, can_mount_silently, can_unmount_silently, ensure_trackerignore
from .models import MountInfo, ShareProfile
from .mounts import is_bindfs_mounted, is_mounted, list_bindfs_projections, list_cifs_mounts

logger = logging.getLogger("nautilus_smb.daemon")


def is_smb_host_reachable(host: str, port: int = 445, timeout: float = 1.5) -> bool:
    """Fast, lightweight check for DNS resolution + TCP port 445 reachability."""
    return probe_smb_host(host, port=port, timeout=timeout)[0]


def probe_smb_host(host: str, port: int = 445, timeout: float = 1.5) -> tuple[bool, bool]:
    """Probe SMB server reachability.

    Returns (tcp_reachable, dns_resolved).
    Distinguishing DNS resolution from TCP 445 lets the daemon stay 100% asleep
    when off-VPN/offline (dns_resolved=False), while still recovering gently if a
    reachable-DNS server temporarily reboots or drops port 445.
    """
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except OSError:
        return False, False

    seen: set[str] = set()
    for info in infos:
        ip = info[4][0]
        if ip in seen:
            continue
        seen.add(ip)
        try:
            with socket.create_connection((ip, port), timeout=timeout):
                return True, True
        except OSError:
            continue
        if len(seen) >= 2:
            break
    return False, True


def _credential_fingerprint(url: str, username: str, domain: str, password: str) -> str:
    raw = f"{url}\x00{username}\x00{domain}\x00{password}".encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def _find_profile_active_mount(profile: ShareProfile, active_mounts: list[MountInfo]) -> str | None:
    """Return the currently mounted path for a profile (supports both hidden and direct paths)."""
    for candidate in (profile.effective_mount_point(), profile.resolved_mount_point()):
        if is_mounted(candidate, mounts=active_mounts):
            return candidate
    return None


class AutoMountController:
    """Reconciliation engine for silent multi-server auto-connect & offline cleanup."""

    def __init__(
        self,
        client: SmbClient | None = None,
        *,
        reachability_probe: Callable[[str, int, float], bool] | None = None,
        detailed_probe: Callable[[str, int, float], tuple[bool, bool]] | None = None,
        can_silent_mount_fn: Callable[[], bool] = can_mount_silently,
        can_silent_umount_fn: Callable[[], bool] | None = None,
        list_mounts_fn: Callable[[], list[MountInfo]] = list_cifs_mounts,
        list_bindfs_fn: Callable[[], dict[str, str]] = list_bindfs_projections,
        probe_timeout: float = 1.5,
        offline_confirm_delay: float = 1.5,
        sleep_fn: Callable[[float], None] = time.sleep,
    ) -> None:
        self.client = client or SmbClient()
        if detailed_probe is not None:
            self._detailed_probe = detailed_probe
        elif reachability_probe is not None:
            self._detailed_probe = lambda h, p, t: (reachability_probe(h, p, t), False)
        else:
            self._detailed_probe = probe_smb_host
        self._can_silent_mount = can_silent_mount_fn
        self._can_silent_umount = can_silent_umount_fn or (
            can_unmount_silently if can_silent_mount_fn is can_mount_silently else can_silent_mount_fn
        )
        self._list_mounts = list_mounts_fn
        self._list_bindfs = list_bindfs_fn
        self._probe_timeout = probe_timeout
        self._offline_confirm_delay = offline_confirm_delay
        self._sleep = sleep_fn
        # Maps profile_id -> credential fingerprint that previously failed auth.
        self._auth_failed: dict[str, str] = {}
        # State flags computed on each reconcile pass to let the daemon decide whether
        # any lightweight watchdog or server-reboot backoff timer is needed at all.
        self.has_monitored_mounts: bool = False
        self.has_dns_up_tcp_down: bool = False

    def ensure_trackerignore_markers(self) -> None:
        """Ensure .trackerignore exists in managed mount parent dirs (stops localsearch-3 FUSE crawls)."""
        mounts_root = os.path.join(
            os.path.expanduser("~"), ".local", "share", "nautilus-smb", "mounts"
        )
        if os.path.isdir(mounts_root):
            ensure_trackerignore(mounts_root)
        for prof in self.client.store.load():
            parent = os.path.dirname(prof.resolved_mount_point())
            if os.path.isdir(parent):
                ensure_trackerignore(parent)

    def detach_all_for_sleep(self) -> list[tuple[str, str]]:
        """Cleanly lazy-detach all managed bindfs + CIFS mounts right before system suspend.

        Prevents kernel freezer deadlocks (processes waiting on frozen FUSE bindfs)
        and prevents kernel Filesystems sync hangs when VPN drops before sleep.
        Does NOT mark manual_disconnect so shares silently reconnect on wake.
        """
        outcomes: list[tuple[str, str]] = []
        active_mounts = self._list_mounts()
        projs = self._list_bindfs()
        profiles = self.client.store.load()

        detached_targets: set[str] = set()

        # 1. Detach all active saved profiles (without setting manual_disconnect).
        for prof in profiles:
            mounted_mp = _find_profile_active_mount(prof, active_mounts)
            shortcut = prof.shortcut_path()
            has_bindfs = bool(shortcut and shortcut in projs)
            if mounted_mp is None and not has_bindfs:
                continue

            target = shortcut if has_bindfs else mounted_mp
            assert target is not None
            detached_targets.add(target)
            if mounted_mp:
                detached_targets.add(mounted_mp)

            res = self.client.unmount_path(
                target,
                lazy=True,
                mark_manual=False,
                non_interactive=True,
            )
            status = "detached_for_sleep" if res.ok else "sleep_detach_failed"
            if res.ok:
                logger.info("Detached '%s' (%s) before system suspend.", prof.name, target)
            else:
                logger.warning("Pre-sleep detach failed for '%s': %s", prof.name, res.message)
            outcomes.append((prof.id, status))

        # 2. Catch any remaining nautilus-smb hidden CIFS or bindfs mounts not in profiles.
        marker = "/.local/share/nautilus-smb/mounts/"
        for vis_mp, src_mp in projs.items():
            if marker in src_mp and vis_mp not in detached_targets and src_mp not in detached_targets:
                res = self.client.unmount_path(
                    vis_mp,
                    lazy=True,
                    mark_manual=False,
                    non_interactive=True,
                )
                detached_targets.add(vis_mp)
                detached_targets.add(src_mp)
                outcomes.append((vis_mp, "detached_for_sleep" if res.ok else "sleep_detach_failed"))

        for m in active_mounts:
            if not m.is_submount and marker in m.mount_point and m.mount_point not in detached_targets:
                res = self.client.unmount_path(
                    m.mount_point,
                    lazy=True,
                    mark_manual=False,
                    non_interactive=True,
                )
                detached_targets.add(m.mount_point)
                outcomes.append((m.mount_point, "detached_for_sleep" if res.ok else "sleep_detach_failed"))

        self.has_monitored_mounts = False
        self.has_dns_up_tcp_down = False
        return outcomes

    def handle_external_eject(self, ejected_path: str) -> str:
        """Clean up hidden backing CIFS mount when user clicks Nautilus's native eject button."""
        if not ejected_path:
            return "ignored"

        prof = self.client.store.find_by_mount_point(ejected_path)
        if prof is None or not prof.hide_dfs_mounts:
            return "ignored"

        shortcut = prof.shortcut_path()
        hidden = prof.hidden_mount_point()
        if not shortcut or ejected_path != shortcut:
            return "ignored"

        # If frontend is still mounted, nothing was ejected.
        if is_bindfs_mounted(shortcut):
            return "still_mounted"

        # If backing hidden CIFS mount is already gone, our own GUI/daemon handled it.
        active_mounts = self._list_mounts()
        if not is_mounted(hidden, mounts=active_mounts):
            return "already_cleaned"

        # User ejected the user-owned bindfs mount natively in Files -> clean up hidden CIFS
        # and mark manual disconnect so the daemon respects the user's eject.
        if not self._can_silent_umount():
            self.client.store.mark_manual_disconnect(prof.id)
            return "polkit_interactive_required"

        res = self.client.unmount_path(
            hidden,
            lazy=True,
            mark_manual=True,
            non_interactive=True,
        )
        if res.ok:
            logger.info("Cleaned up hidden CIFS mount '%s' after native Files eject.", prof.name)
            return "cleaned_after_eject"
        return "cleanup_failed"

    def reconcile_once(self) -> list[tuple[str, str]]:
        """Reconcile all saved profiles against current network/VPN/server reachability."""
        self.has_monitored_mounts = False
        self.has_dns_up_tcp_down = False

        profiles = self.client.store.load()
        if not profiles:
            return []

        active_mounts = self._list_mounts()
        active_bindfs = self._list_bindfs()
        manual_disconnects = self.client.store.get_manual_disconnects()
        outcomes: list[tuple[str, str]] = []
        polkit_mount_ok: bool | None = None
        polkit_umount_ok: bool | None = None

        known_ids = {p.id for p in profiles}
        for pid in list(self._auth_failed):
            if pid not in known_ids:
                del self._auth_failed[pid]

        def _heal_bindfs_if_missing(prof: ShareProfile, mp: str) -> bool:
            """Re-attach bindfs if backing hidden CIFS is mounted but frontend vanished (e.g. after upgrade)."""
            shortcut = prof.shortcut_path()
            if (
                prof.hide_dfs_mounts
                and shortcut
                and mp == prof.hidden_mount_point()
                and shortcut not in active_bindfs
            ):
                if self.client.ensure_visible_frontend(prof, mp):
                    logger.info("Re-attached single sidebar mount at %s for '%s'.", shortcut, prof.name)
                    return True
            return False

        for profile in profiles:
            mounted_mp = _find_profile_active_mount(profile, active_mounts)

            # --- Case 1: Currently mounted -> heal missing bindfs or detach if offline ---
            if mounted_mp is not None:
                self._auth_failed.pop(profile.id, None)
                if not profile.auto_disconnect_offline:
                    healed = _heal_bindfs_if_missing(profile, mounted_mp)
                    outcomes.append((profile.id, "reattached_frontend" if healed else "already_mounted"))
                    continue

                try:
                    parsed = profile.parsed_url()
                except ValueError:
                    outcomes.append((profile.id, "already_mounted"))
                    continue

                tcp_ok, dns_ok = self._detailed_probe(parsed.host, 445, self._probe_timeout)
                if tcp_ok:
                    self.has_monitored_mounts = True
                    healed = _heal_bindfs_if_missing(profile, mounted_mp)
                    outcomes.append((profile.id, "reattached_frontend" if healed else "already_mounted"))
                    continue

                # Confirm offline after a short grace delay so tiny Wi-Fi roams do not flap.
                if self._offline_confirm_delay > 0:
                    self._sleep(self._offline_confirm_delay)
                    tcp_ok, dns_ok = self._detailed_probe(parsed.host, 445, self._probe_timeout)
                    if tcp_ok:
                        self.has_monitored_mounts = True
                        healed = _heal_bindfs_if_missing(profile, mounted_mp)
                        outcomes.append((profile.id, "reattached_frontend" if healed else "already_mounted"))
                        continue

                if polkit_umount_ok is None:
                    polkit_umount_ok = self._can_silent_umount()
                if not polkit_umount_ok:
                    self.has_monitored_mounts = True
                    outcomes.append((profile.id, "polkit_interactive_required"))
                    continue

                res = self.client.unmount_path(
                    mounted_mp,
                    lazy=True,
                    mark_manual=False,
                    non_interactive=True,
                )
                if res.ok:
                    logger.info(
                        "Server '%s' unreachable; cleanly detached %s to prevent hangs.",
                        profile.name,
                        mounted_mp,
                    )
                    if dns_ok and profile.auto_connect:
                        # Server is on current network/VPN (DNS resolves) but port 445 is
                        # down (e.g. server reboot or temporary outage).
                        self.has_dns_up_tcp_down = True
                    outcomes.append((profile.id, "auto_disconnected_offline"))
                else:
                    self.has_monitored_mounts = True
                    logger.debug("Silent offline detach failed for '%s': %s", profile.name, res.message)
                    outcomes.append((profile.id, "disconnect_failed"))
                continue

            # --- Case 2: Not mounted -> auto-connect silently if enabled and reachable ---
            if not profile.auto_connect:
                continue

            try:
                parsed = profile.parsed_url()
            except ValueError:
                outcomes.append((profile.id, "invalid_url"))
                continue

            password = ""
            if profile.security != "krb5":
                if not profile.username.strip():
                    outcomes.append((profile.id, "missing_credentials"))
                    continue
                saved_pw = self.client.keyring.get_password(profile.id, parsed.unc)
                if not saved_pw:
                    outcomes.append((profile.id, "missing_credentials"))
                    continue
                password = saved_pw

            fp = _credential_fingerprint(parsed.unc, profile.username, profile.domain, password)
            if self._auth_failed.get(profile.id) == fp:
                outcomes.append((profile.id, "auth_backoff"))
                continue

            tcp_ok, dns_ok = self._detailed_probe(parsed.host, 445, self._probe_timeout)
            if not tcp_ok:
                if profile.id in manual_disconnects:
                    self.client.store.clear_manual_disconnect(profile.id)
                elif dns_ok:
                    self.has_dns_up_tcp_down = True
                outcomes.append((profile.id, "unreachable"))
                continue

            if profile.id in manual_disconnects:
                outcomes.append((profile.id, "manual_disconnect"))
                continue

            if polkit_mount_ok is None:
                polkit_mount_ok = self._can_silent_mount()
            if not polkit_mount_ok:
                outcomes.append((profile.id, "polkit_interactive_required"))
                continue

            res = self.client.mount_profile(
                profile,
                password=password,
                save_profile=False,
                non_interactive=True,
            )
            if res.ok:
                self._auth_failed.pop(profile.id, None)
                if profile.auto_disconnect_offline:
                    self.has_monitored_mounts = True
                logger.info("Auto-mounted '%s' (%s) at %s", profile.name, parsed.unc, res.mount_point)
                outcomes.append((profile.id, "mounted"))
            elif res.auth_error:
                self._auth_failed[profile.id] = fp
                logger.warning(
                    "Auth failed auto-mounting '%s'; pausing retries until credentials change.",
                    profile.name,
                )
                outcomes.append((profile.id, "auth_failed"))
            else:
                logger.debug("Silent auto-mount skipped/failed for '%s': %s", profile.name, res.message)
                outcomes.append((profile.id, "mount_failed"))

        return outcomes


class AutoMountDaemon:
    """Event-driven daemon with lightweight mounted-health watchdog & zero idle polling.

    - When offline / no mounts exist: 0 timers, 0% CPU (pure OS event sleep).
    - While a share is actively mounted: gentle 30s health check catches silent
      server reboots, expired VPN sessions, or firewall blackholes even when no
      local NetworkManager/DNS event occurred, detaching lazily before apps hang.
    - If a server on the current network/VPN (DNS still resolves) went down
      temporarily (e.g. server reboot), backs off gently (15s -> 30s -> 60s -> 120s)
      until it returns, stopping immediately if DNS stops resolving (VPN off).
    """

    def __init__(
        self,
        controller: AutoMountController | None = None,
        *,
        debounce_seconds: int = 2,
        startup_delay_seconds: int = 3,
        mounted_watchdog_seconds: int = 30,
    ) -> None:
        self.controller = controller or AutoMountController()
        self._debounce_seconds = debounce_seconds
        self._startup_delay_seconds = startup_delay_seconds
        self._mounted_watchdog_seconds = mounted_watchdog_seconds
        self._loop = None
        self._debounce_source_id: int | None = None
        self._watchdog_source_id: int | None = None
        self._recovery_backoff_seconds: int = 15
        self._lock = threading.Lock()
        self._running = False
        self._rerun_pending = False
        self._subscriptions: list[int] = []
        self._file_monitor = None
        self._net_monitor = None
        self._volume_monitor = None
        self._system_bus = None
        self._sleep_inhibitor_fd: int | None = None
        self._sleeping: bool = False

    def _acquire_sleep_inhibitor(self) -> None:
        """Hold a logind sleep delay inhibitor so we can cleanly detach FUSE/CIFS before suspend."""
        if self._sleep_inhibitor_fd is not None or self._system_bus is None:
            return
        try:
            from gi.repository import Gio, GLib

            res, fd_list = self._system_bus.call_with_unix_fd_list_sync(
                "org.freedesktop.login1",
                "/org/freedesktop/login1",
                "org.freedesktop.login1.Manager",
                "Inhibit",
                GLib.Variant(
                    "(ssss)",
                    (
                        "sleep",
                        "Nautilus SMB/DFS",
                        "Detach SMB/CIFS mounts before suspend",
                        "delay",
                    ),
                ),
                GLib.VariantType("(h)"),
                Gio.DBusCallFlags.NONE,
                3000,
                None,
                None,
            )
            idx = res.unpack()[0]
            self._sleep_inhibitor_fd = fd_list.get(idx)
            logger.debug("Acquired logind sleep delay inhibitor (fd=%d).", self._sleep_inhibitor_fd)
        except Exception as exc:
            logger.debug("Could not acquire sleep delay inhibitor: %s", exc)

    def _release_sleep_inhibitor(self) -> None:
        fd = self._sleep_inhibitor_fd
        self._sleep_inhibitor_fd = None
        if fd is not None:
            try:
                os.close(fd)
                logger.debug("Released logind sleep delay inhibitor.")
            except OSError:
                pass

    def _cancel_timers(self) -> None:
        from gi.repository import GLib

        if self._debounce_source_id is not None:
            GLib.source_remove(self._debounce_source_id)
            self._debounce_source_id = None
        if self._watchdog_source_id is not None:
            GLib.source_remove(self._watchdog_source_id)
            self._watchdog_source_id = None

    def _prepare_for_sleep_worker(self) -> None:
        try:
            self.controller.detach_all_for_sleep()
        except Exception as exc:  # pragma: no cover - defensive guard
            logger.debug("Pre-sleep detach error: %s", exc)
        finally:
            self._release_sleep_inhibitor()

    def _schedule_reconcile(
        self,
        reason: str,
        delay_seconds: int | None = None,
        *,
        reset_backoff: bool = True,
    ) -> None:
        from gi.repository import GLib

        if self._sleeping:
            return

        delay = self._debounce_seconds if delay_seconds is None else delay_seconds

        def _arm() -> bool:
            if self._sleeping:
                return GLib.SOURCE_REMOVE
            if reset_backoff:
                self._recovery_backoff_seconds = 15
            if self._debounce_source_id is not None:
                GLib.source_remove(self._debounce_source_id)
                self._debounce_source_id = None
            logger.debug("Scheduling reconcile in %ds (%s)", delay, reason)
            self._debounce_source_id = GLib.timeout_add_seconds(delay, self._trigger_worker)
            return GLib.SOURCE_REMOVE

        GLib.idle_add(_arm)

    def _update_watchdog_timer(self) -> bool:
        """Arm a lightweight timer ONLY when needed; otherwise cancel all timers (0% idle load)."""
        from gi.repository import GLib

        if self._watchdog_source_id is not None:
            GLib.source_remove(self._watchdog_source_id)
            self._watchdog_source_id = None

        if self._sleeping:
            return GLib.SOURCE_REMOVE

        if self.controller.has_monitored_mounts:
            self._recovery_backoff_seconds = 15
            self._watchdog_source_id = GLib.timeout_add_seconds(
                self._mounted_watchdog_seconds,
                self._on_watchdog_tick,
            )
            logger.debug("Mounted-health watchdog active (%ds).", self._mounted_watchdog_seconds)
        elif self.controller.has_dns_up_tcp_down:
            delay = self._recovery_backoff_seconds
            self._recovery_backoff_seconds = min(self._recovery_backoff_seconds * 2, 120)
            self._watchdog_source_id = GLib.timeout_add_seconds(
                delay,
                self._on_recovery_tick,
            )
            logger.debug("Server DNS up / port 445 down; gentle recovery check in %ds.", delay)
        else:
            self._recovery_backoff_seconds = 15
            logger.debug("No active mounts and no reachable-DNS outage; sleeping with zero timers.")

        return GLib.SOURCE_REMOVE

    def _on_watchdog_tick(self) -> bool:
        self._watchdog_source_id = None
        self._schedule_reconcile("mounted-health-watchdog", delay_seconds=0, reset_backoff=False)
        return False

    def _on_recovery_tick(self) -> bool:
        self._watchdog_source_id = None
        self._schedule_reconcile("server-recovery-check", delay_seconds=0, reset_backoff=False)
        return False

    def _trigger_worker(self) -> bool:
        from gi.repository import GLib

        self._debounce_source_id = None
        with self._lock:
            if self._running:
                self._rerun_pending = True
                return GLib.SOURCE_REMOVE
            self._running = True

        threading.Thread(target=self._worker_loop, daemon=True).start()
        return GLib.SOURCE_REMOVE

    def _worker_loop(self) -> None:
        from gi.repository import GLib

        while True:
            try:
                self.controller.reconcile_once()
            except Exception as exc:  # pragma: no cover - defensive daemon guard
                logger.debug("Reconcile error: %s", exc)

            with self._lock:
                if self._rerun_pending:
                    self._rerun_pending = False
                    continue
                self._running = False
                GLib.idle_add(self._update_watchdog_timer)
                return

    def _subscribe_signals(self) -> None:
        from gi.repository import Gio

        # 1. Kernel netlink network/route changes via GIO NetworkMonitor.
        try:
            self._net_monitor = Gio.NetworkMonitor.get_default()
            self._net_monitor.connect(
                "network-changed",
                lambda _mon, _avail: self._schedule_reconcile("gio-network-changed"),
            )
        except Exception as exc:
            logger.debug("NetworkMonitor unavailable: %s", exc)

        # 2. System D-Bus events (NetworkManager, systemd-resolved, logind sleep/resume).
        try:
            bus = Gio.bus_get_sync(Gio.BusType.SYSTEM, None)
            self._system_bus = bus

            def _on_nm_signal(*_args) -> None:
                self._schedule_reconcile("networkmanager")

            def _on_resolved_signal(*_args) -> None:
                self._schedule_reconcile("systemd-resolved")

            def _on_sleep_signal(_conn, _sender, _path, _iface, _signal, params) -> None:
                try:
                    going_to_sleep = bool(params.unpack()[0])
                except Exception:
                    going_to_sleep = False
                if going_to_sleep:
                    self._sleeping = True
                    self._cancel_timers()
                    threading.Thread(target=self._prepare_for_sleep_worker, daemon=True).start()
                else:
                    self._sleeping = False
                    self._acquire_sleep_inhibitor()
                    self._schedule_reconcile("system-resume", delay_seconds=3)

            for sender, iface, member, obj_path, cb in (
                ("org.freedesktop.NetworkManager", "org.freedesktop.NetworkManager", "StateChanged", "/org/freedesktop/NetworkManager", _on_nm_signal),
                ("org.freedesktop.NetworkManager", "org.freedesktop.NetworkManager", "DeviceAdded", "/org/freedesktop/NetworkManager", _on_nm_signal),
                ("org.freedesktop.NetworkManager", "org.freedesktop.NetworkManager", "DeviceRemoved", "/org/freedesktop/NetworkManager", _on_nm_signal),
                ("org.freedesktop.NetworkManager", "org.freedesktop.NetworkManager.Device", "StateChanged", None, _on_nm_signal),
                ("org.freedesktop.NetworkManager", "org.freedesktop.DBus.Properties", "PropertiesChanged", "/org/freedesktop/NetworkManager", _on_nm_signal),
                ("org.freedesktop.resolve1", "org.freedesktop.DBus.Properties", "PropertiesChanged", None, _on_resolved_signal),
                ("org.freedesktop.login1", "org.freedesktop.login1.Manager", "PrepareForSleep", "/org/freedesktop/login1", _on_sleep_signal),
            ):
                sub_id = bus.signal_subscribe(
                    sender,
                    iface,
                    member,
                    obj_path,
                    None,
                    Gio.DBusSignalFlags.NONE,
                    cb,
                )
                self._subscriptions.append(sub_id)

            self._acquire_sleep_inhibitor()
        except Exception as exc:
            logger.debug("System D-Bus subscription warning: %s", exc)

        # 3. Kernel inotify monitor on ~/.config/nautilus-smb for profile edits.
        try:
            cfg_dir = self.controller.client.store.path.parent
            cfg_dir.mkdir(parents=True, exist_ok=True)
            gfile = Gio.File.new_for_path(str(cfg_dir))
            self._file_monitor = gfile.monitor_directory(Gio.FileMonitorFlags.NONE, None)

            def _on_cfg_changed(_mon, file_obj, _other, event_type) -> None:
                if event_type not in (
                    Gio.FileMonitorEvent.CHANGES_DONE_HINT,
                    Gio.FileMonitorEvent.RENAMED,
                    Gio.FileMonitorEvent.MOVED_IN,
                    Gio.FileMonitorEvent.CREATED,
                ):
                    return
                if file_obj and file_obj.get_basename() == self.controller.client.store.path.name:
                    self._schedule_reconcile("profiles-updated", delay_seconds=1)

            self._file_monitor.connect("changed", _on_cfg_changed)
        except Exception as exc:
            logger.debug("Config file monitor unavailable: %s", exc)

        # 4. Watch native Files (Nautilus) sidebar eject events on user bindfs mounts.
        try:
            from gi.repository import GLib

            self._volume_monitor = Gio.VolumeMonitor.get()

            def _on_mount_removed(_mon, mount) -> None:
                if self._sleeping:
                    return
                root = mount.get_root()
                path = root.get_path() if root else None
                if not path:
                    return

                def _delayed_cleanup() -> bool:
                    if self._sleeping:
                        return GLib.SOURCE_REMOVE
                    threading.Thread(
                        target=self.controller.handle_external_eject,
                        args=(path,),
                        daemon=True,
                    ).start()
                    return GLib.SOURCE_REMOVE

                # Wait 1s so our own GUI/daemon two-layer unmount finishes first.
                GLib.timeout_add_seconds(1, _delayed_cleanup)

            self._volume_monitor.connect("mount-removed", _on_mount_removed)
        except Exception as exc:
            logger.debug("VolumeMonitor unavailable: %s", exc)

    def run(self) -> int:
        from gi.repository import GLib

        self._loop = GLib.MainLoop()
        self._subscribe_signals()

        def _quit(*_args) -> bool:
            if self._loop is not None:
                self._loop.quit()
            return GLib.SOURCE_REMOVE

        GLib.unix_signal_add(GLib.PRIORITY_DEFAULT, signal.SIGTERM, _quit)
        GLib.unix_signal_add(GLib.PRIORITY_DEFAULT, signal.SIGINT, _quit)

        self.controller.ensure_trackerignore_markers()
        self._schedule_reconcile("startup", delay_seconds=self._startup_delay_seconds)
        logger.info("Nautilus SMB auto-connect daemon started (event-driven, suspend-safe).")
        try:
            self._loop.run()
        finally:
            self._release_sleep_inhibitor()
        return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="nautilus-smb-automount",
        description="Event-driven silent auto-connect & offline auto-disconnect service.",
    )
    parser.add_argument(
        "--once",
        action="store_true",
        help="Run a single silent reachability + reconcile pass and exit.",
    )
    parser.add_argument(
        "--verbose",
        action="store_true",
        help="Enable debug logging.",
    )
    parser.add_argument(
        "--helper",
        default=None,
        help="Override path to the Polkit mount helper.",
    )
    args = parser.parse_args(argv)

    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(levelname)s %(name)s: %(message)s",
    )

    client = SmbClient(helper_path=args.helper)
    controller = AutoMountController(client=client)

    if args.once:
        outcomes = controller.reconcile_once()
        for pid, status in outcomes:
            logger.info("%s -> %s", pid, status)
        return 0

    daemon = AutoMountDaemon(controller=controller)
    return daemon.run()


if __name__ == "__main__":
    raise SystemExit(main())
