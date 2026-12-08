"""Tests for the silent event-driven multi-server auto-connect daemon."""

from __future__ import annotations

from pathlib import Path
import tempfile
import unittest

from nautilus_smb.client import OperationResult, SmbClient
from nautilus_smb.config import ProfileStore
from nautilus_smb.daemon import AutoMountController
from nautilus_smb.models import ShareProfile
from nautilus_smb.mounts import parse_mountinfo


class _FakeKeyring:
    def __init__(self) -> None:
        self.secrets: dict[tuple[str, str], str] = {}

    def get_password(self, profile_id: str, unc: str) -> str | None:
        return self.secrets.get((profile_id, unc))

    def set_password(self, profile_id: str, unc: str, _label: str, password: str) -> bool:
        self.secrets[(profile_id, unc)] = password
        return True

    def delete_password(self, profile_id: str, unc: str = "") -> bool:
        for key in list(self.secrets):
            if key[0] == profile_id and (not unc or key[1] == unc):
                del self.secrets[key]
        return True


class _FakeClient(SmbClient):
    def __init__(self, store: ProfileStore, keyring: _FakeKeyring) -> None:
        super().__init__(store=store, keyring=keyring, helper_path="/nonexistent")
        self.mount_calls: list[tuple[str, str, bool]] = []
        self.unmount_calls: list[tuple[str, bool, bool, bool]] = []
        self.reattach_calls: list[tuple[str, str]] = []
        self.next_result_by_id: dict[str, OperationResult] = {}

    def ensure_visible_frontend(self, profile: ShareProfile, backing_mount: str) -> bool:
        self.reattach_calls.append((profile.id, backing_mount))
        return True

    def mount_profile(
        self,
        profile: ShareProfile,
        password: str = "",
        *,
        save_profile: bool = True,
        non_interactive: bool = False,
    ) -> OperationResult:
        self.mount_calls.append((profile.id, password, non_interactive))
        res = self.next_result_by_id.get(
            profile.id,
            OperationResult(ok=True, message="Mounted", mount_point=profile.effective_mount_point()),
        )
        if res.ok:
            self.store.clear_manual_disconnect(profile.id)
        return res

    def unmount_path(
        self,
        mount_point: str,
        *,
        lazy: bool = False,
        remove_sidebar_bookmark: bool = True,
        mark_manual: bool = True,
        non_interactive: bool = False,
    ) -> OperationResult:
        self.unmount_calls.append((mount_point, lazy, mark_manual, non_interactive))
        return OperationResult(ok=True, message="Unmounted", mount_point=mount_point)


class TestAutoMountController(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.store = ProfileStore(self.root / "profiles.json")
        self.keyring = _FakeKeyring()
        self.client = _FakeClient(self.store, self.keyring)

        self.prof_a = ShareProfile(
            id="srv-a",
            name="Server A",
            url="smb://a.corp.example.com/Data",
            username="alice",
            domain="corp.example.com",
            mount_point=str(self.root / "mnt" / "a"),
            auto_connect=True,
        )
        self.prof_b = ShareProfile(
            id="srv-b",
            name="Server B",
            url="smb://b.lab.example.org/Share",
            username="bob",
            domain="",
            mount_point=str(self.root / "mnt" / "b"),
            auto_connect=True,
        )
        self.prof_manual = ShareProfile(
            id="srv-c",
            name="Manual Only",
            url="smb://c.example.net/Docs",
            username="carol",
            mount_point=str(self.root / "mnt" / "c"),
            auto_connect=False,
        )

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_idle_when_no_profiles_or_unreachable(self) -> None:
        polkit_called = False

        def check_polkit() -> bool:
            nonlocal polkit_called
            polkit_called = True
            return True

        controller = AutoMountController(
            client=self.client,
            reachability_probe=lambda _h, _p, _t: False,
            can_silent_mount_fn=check_polkit,
            list_mounts_fn=lambda: [],
        )
        # Empty store -> does nothing at all.
        self.assertEqual(controller.reconcile_once(), [])
        self.assertFalse(polkit_called)

        # Unreachable server -> stays silent, never calls Polkit or mount helper.
        self.store.upsert(self.prof_a)
        self.keyring.set_password("srv-a", "//a.corp.example.com/Data", "Server A", "pw-a")
        self.assertEqual(controller.reconcile_once(), [("srv-a", "unreachable")])
        self.assertFalse(polkit_called)
        self.assertEqual(self.client.mount_calls, [])

    def test_mounts_multiple_servers_with_separate_credentials(self) -> None:
        self.store.upsert(self.prof_a)
        self.store.upsert(self.prof_b)
        self.store.upsert(self.prof_manual)
        self.keyring.set_password("srv-a", "//a.corp.example.com/Data", "Server A", "pw-alice")
        self.keyring.set_password("srv-b", "//b.lab.example.org/Share", "Server B", "pw-bob")
        self.keyring.set_password("srv-c", "//c.example.net/Docs", "Manual Only", "pw-carol")

        # Only server A and B are reachable; server C has auto_connect=False.
        reachable_hosts = {"a.corp.example.com", "b.lab.example.org"}
        controller = AutoMountController(
            client=self.client,
            reachability_probe=lambda host, _p, _t: host in reachable_hosts,
            can_silent_mount_fn=lambda: True,
            list_mounts_fn=lambda: [],
        )
        outcomes = controller.reconcile_once()
        self.assertEqual(outcomes, [("srv-a", "mounted"), ("srv-b", "mounted")])
        self.assertEqual(
            self.client.mount_calls,
            [
                ("srv-a", "pw-alice", True),
                ("srv-b", "pw-bob", True),
            ],
        )

    def test_skips_silently_when_polkit_requires_interactive_prompt(self) -> None:
        self.store.upsert(self.prof_a)
        self.keyring.set_password("srv-a", "//a.corp.example.com/Data", "Server A", "pw-alice")

        controller = AutoMountController(
            client=self.client,
            reachability_probe=lambda _h, _p, _t: True,
            can_silent_mount_fn=lambda: False,
            list_mounts_fn=lambda: [],
        )
        self.assertEqual(controller.reconcile_once(), [("srv-a", "polkit_interactive_required")])
        self.assertEqual(self.client.mount_calls, [])

    def test_auth_failure_halts_retries_until_password_changes(self) -> None:
        self.store.upsert(self.prof_a)
        self.keyring.set_password("srv-a", "//a.corp.example.com/Data", "Server A", "wrong-pw")
        self.client.next_result_by_id["srv-a"] = OperationResult(
            ok=False,
            message="mount error(13): Permission denied",
            auth_error=True,
        )

        controller = AutoMountController(
            client=self.client,
            reachability_probe=lambda _h, _p, _t: True,
            can_silent_mount_fn=lambda: True,
            list_mounts_fn=lambda: [],
        )
        # First attempt fails auth and records backoff.
        self.assertEqual(controller.reconcile_once(), [("srv-a", "auth_failed")])
        # Second attempt MUST NOT retry the same bad password (prevents AD lockout).
        self.assertEqual(controller.reconcile_once(), [("srv-a", "auth_backoff")])
        self.assertEqual(len(self.client.mount_calls), 1)

        # Updating password clears backoff automatically.
        self.keyring.set_password("srv-a", "//a.corp.example.com/Data", "Server A", "new-pw")
        self.client.next_result_by_id["srv-a"] = OperationResult(
            ok=True,
            message="Mounted",
            mount_point=self.prof_a.resolved_mount_point(),
        )
        self.assertEqual(controller.reconcile_once(), [("srv-a", "mounted")])
        self.assertEqual(len(self.client.mount_calls), 2)

    def test_respects_manual_disconnect_until_network_returns(self) -> None:
        self.store.upsert(self.prof_a)
        self.keyring.set_password("srv-a", "//a.corp.example.com/Data", "Server A", "pw-alice")
        self.store.mark_manual_disconnect("srv-a")

        online = True
        controller = AutoMountController(
            client=self.client,
            reachability_probe=lambda _h, _p, _t: online,
            can_silent_mount_fn=lambda: True,
            list_mounts_fn=lambda: [],
        )
        # Still on same network: respects manual disconnect.
        self.assertEqual(controller.reconcile_once(), [("srv-a", "manual_disconnect")])
        self.assertEqual(self.client.mount_calls, [])

        # User leaves network (server becomes unreachable): clears manual disconnect.
        online = False
        self.assertEqual(controller.reconcile_once(), [("srv-a", "unreachable")])
        self.assertEqual(self.store.get_manual_disconnects(), set())

        # User returns to network (server available again): auto-connects silently.
        online = True
        self.assertEqual(controller.reconcile_once(), [("srv-a", "mounted")])

    def test_skips_already_mounted_share_when_online(self) -> None:
        self.store.upsert(self.prof_a)
        self.keyring.set_password("srv-a", "//a.corp.example.com/Data", "Server A", "pw-alice")
        mp = self.prof_a.effective_mount_point()
        shortcut = self.prof_a.shortcut_path()
        live = parse_mountinfo(f"10 1 0:50 / {mp} rw - cifs //a.corp.example.com/Data rw\n")

        controller = AutoMountController(
            client=self.client,
            reachability_probe=lambda _h, _p, _t: True,
            can_silent_mount_fn=lambda: True,
            list_mounts_fn=lambda: live,
            list_bindfs_fn=lambda: {shortcut: mp},
            offline_confirm_delay=0,
        )
        self.assertEqual(controller.reconcile_once(), [("srv-a", "already_mounted")])
        self.assertEqual(self.client.mount_calls, [])
        self.assertEqual(self.client.unmount_calls, [])
        self.assertEqual(self.client.reattach_calls, [])

    def test_heals_missing_bindfs_frontend_when_hidden_cifs_is_mounted(self) -> None:
        self.store.upsert(self.prof_a)
        mp = self.prof_a.effective_mount_point()
        live = parse_mountinfo(f"10 1 0:50 / {mp} rw - cifs //a.corp.example.com/Data rw\n")

        # Hidden CIFS is mounted, but bindfs frontend vanished (e.g. after upgrade) -> auto-heals!
        controller = AutoMountController(
            client=self.client,
            reachability_probe=lambda _h, _p, _t: True,
            can_silent_mount_fn=lambda: True,
            list_mounts_fn=lambda: live,
            list_bindfs_fn=lambda: {},
            offline_confirm_delay=0,
        )
        self.assertEqual(controller.reconcile_once(), [("srv-a", "reattached_frontend")])
        self.assertEqual(self.client.reattach_calls, [("srv-a", mp)])

    def test_auto_detaches_lazily_when_vpn_drops_and_reconnects_when_back(self) -> None:
        self.store.upsert(self.prof_a)
        self.keyring.set_password("srv-a", "//a.corp.example.com/Data", "Server A", "pw-alice")
        mp = self.prof_a.effective_mount_point()
        live_mounts = parse_mountinfo(f"10 1 0:50 / {mp} rw - cifs //a.corp.example.com/Data rw\n")

        online = False
        controller = AutoMountController(
            client=self.client,
            reachability_probe=lambda _h, _p, _t: online,
            can_silent_mount_fn=lambda: True,
            list_mounts_fn=lambda: live_mounts,
            offline_confirm_delay=0,
        )
        # 1. VPN drops -> cleanly lazy-unmounts without marking manual disconnect!
        self.assertEqual(controller.reconcile_once(), [("srv-a", "auto_disconnected_offline")])
        self.assertEqual(self.client.unmount_calls, [(mp, True, False, True)])
        self.assertEqual(self.store.get_manual_disconnects(), set())

        # 2. While still offline & unmounted -> completely silent, zero mounts.
        live_mounts = []
        self.assertEqual(controller.reconcile_once(), [("srv-a", "unreachable")])
        self.assertEqual(self.client.mount_calls, [])

        # 3. VPN returns -> silently reconnects!
        online = True
        self.assertEqual(controller.reconcile_once(), [("srv-a", "mounted")])
        self.assertEqual(self.client.mount_calls, [("srv-a", "pw-alice", True)])

    def test_brief_blip_does_not_flap_offline_disconnect(self) -> None:
        self.store.upsert(self.prof_a)
        mp = self.prof_a.effective_mount_point()
        shortcut = self.prof_a.shortcut_path()
        live = parse_mountinfo(f"10 1 0:50 / {mp} rw - cifs //a.corp.example.com/Data rw\n")

        # First probe fails (brief Wi-Fi roam), confirmation probe succeeds!
        responses = iter([False, True])
        slept: list[float] = []
        controller = AutoMountController(
            client=self.client,
            reachability_probe=lambda _h, _p, _t: next(responses),
            can_silent_mount_fn=lambda: True,
            list_mounts_fn=lambda: live,
            list_bindfs_fn=lambda: {shortcut: mp},
            offline_confirm_delay=1.5,
            sleep_fn=slept.append,
        )
        self.assertEqual(controller.reconcile_once(), [("srv-a", "already_mounted")])
        self.assertEqual(slept, [1.5])
        self.assertEqual(self.client.unmount_calls, [])
        self.assertTrue(controller.has_monitored_mounts)

    def test_server_reboot_vs_vpn_off_timer_flags(self) -> None:
        self.store.upsert(self.prof_a)
        self.keyring.set_password("srv-a", "//a.corp.example.com/Data", "Server A", "pw-alice")
        mp = self.prof_a.effective_mount_point()

        # Case A: Server reboots while VPN is still up (DNS resolves, TCP 445 down).
        live = parse_mountinfo(f"10 1 0:50 / {mp} rw - cifs //a.corp.example.com/Data rw\n")
        controller = AutoMountController(
            client=self.client,
            detailed_probe=lambda _h, _p, _t: (False, True),
            can_silent_mount_fn=lambda: True,
            list_mounts_fn=lambda: live,
            offline_confirm_delay=0,
        )
        self.assertEqual(controller.reconcile_once(), [("srv-a", "auto_disconnected_offline")])
        self.assertFalse(controller.has_monitored_mounts)
        # Gentle recovery backoff is enabled only because DNS still resolves.
        self.assertTrue(controller.has_dns_up_tcp_down)

        # Case B: VPN disconnected (DNS no longer resolves) -> ZERO timers at all!
        controller_off_vpn = AutoMountController(
            client=self.client,
            detailed_probe=lambda _h, _p, _t: (False, False),
            can_silent_mount_fn=lambda: True,
            list_mounts_fn=lambda: [],
            offline_confirm_delay=0,
        )
        self.assertEqual(controller_off_vpn.reconcile_once(), [("srv-a", "unreachable")])
        self.assertFalse(controller_off_vpn.has_monitored_mounts)
        self.assertFalse(controller_off_vpn.has_dns_up_tcp_down)

    def test_native_nautilus_eject_cleans_up_hidden_cifs_mount(self) -> None:
        self.store.upsert(self.prof_a)
        hidden = self.prof_a.hidden_mount_point()
        shortcut = self.prof_a.shortcut_path()
        live = parse_mountinfo(f"10 1 0:50 / {hidden} rw - cifs //a.corp.example.com/Data rw\n")

        controller = AutoMountController(
            client=self.client,
            reachability_probe=lambda _h, _p, _t: True,
            can_silent_mount_fn=lambda: True,
            list_mounts_fn=lambda: live,
            list_bindfs_fn=lambda: {},
            offline_confirm_delay=0,
        )
        # User clicks native eject in Files -> bindfs at `shortcut` is gone while `hidden` CIFS remains.
        outcome = controller.handle_external_eject(shortcut)
        self.assertEqual(outcome, "cleaned_after_eject")
        self.assertEqual(self.client.unmount_calls, [(hidden, True, True, True)])

        # If hidden CIFS was already cleaned up by GUI/daemon, handler is a safe no-op.
        controller_done = AutoMountController(
            client=self.client,
            reachability_probe=lambda _h, _p, _t: True,
            can_silent_mount_fn=lambda: True,
            list_mounts_fn=lambda: [],
            offline_confirm_delay=0,
        )
        self.assertEqual(controller_done.handle_external_eject(shortcut), "already_cleaned")

    def test_detach_all_for_sleep_detaches_without_manual_flag(self) -> None:
        self.store.upsert(self.prof_a)
        hidden = self.prof_a.hidden_mount_point()
        live = parse_mountinfo(f"10 1 0:50 / {hidden} rw - cifs //a.corp.example.com/Data rw\n")

        controller = AutoMountController(
            client=self.client,
            reachability_probe=lambda _h, _p, _t: True,
            can_silent_mount_fn=lambda: True,
            list_mounts_fn=lambda: live,
            list_bindfs_fn=lambda: {},
            offline_confirm_delay=0,
        )
        outcomes = controller.detach_all_for_sleep()
        self.assertEqual(outcomes, [("srv-a", "detached_for_sleep")])
        self.assertEqual(self.client.unmount_calls, [(hidden, True, False, True)])
        # Must NOT mark manual_disconnect so shares silently reconnect on wake.
        self.assertEqual(self.store.get_manual_disconnects(), set())
        self.assertFalse(controller.has_monitored_mounts)


if __name__ == "__main__":
    unittest.main()
