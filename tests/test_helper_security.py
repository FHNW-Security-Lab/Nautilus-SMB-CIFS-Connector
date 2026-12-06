"""Security and functional tests for the privileged Polkit CIFS mount helper."""

from __future__ import annotations

import os
import pwd
import stat
import subprocess
import tempfile
import unittest
from unittest import mock

from nautilus_smb.helper import (
    HelperError,
    _shred_temp_credentials,
    _write_temp_credentials,
    build_mount_options,
    classify_mount_error,
    handle_mount,
    handle_umount,
    parse_extra_options,
    parse_resolvectl_active_links,
    validate_mount_point,
)
from nautilus_smb.mounts import parse_mountinfo

SAMPLE_RESOLVECTL_OUTPUT = """
Global
         Protocols: -LLMNR -mDNS -DNSOverTLS DNSSEC=no/unsupported
  resolv.conf mode: stub

Link 3 (wlp0s20f3)
    Current Scopes: none
     Default Route: no

Link 83 (tun0)
    Current Scopes: DNS
Current DNS Server: 192.0.2.53
       DNS Servers: 192.0.2.53 192.0.2.54
        DNS Domain: ~.
     Default Route: yes
"""


class TestHelperSecurity(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.home = os.path.join(self.tmp.name, "home", "alice")
        os.makedirs(self.home, exist_ok=True)
        self.pw = pwd.struct_passwd(("alice", "x", 1000, 1000, "Alice", self.home, "/bin/bash"))

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_valid_mount_points_accepted(self) -> None:
        mp, root = validate_mount_point("~/Network/Work-Data", self.home, "alice")
        self.assertEqual(mp, os.path.join(self.home, "Network", "Work-Data"))
        self.assertEqual(root, os.path.join(self.home, "Network"))

        mp2, root2 = validate_mount_point("/run/media/alice/Work-Data", self.home, "alice", check_filesystem=False)
        self.assertEqual(mp2, "/run/media/alice/Work-Data")
        self.assertEqual(root2, "/run/media/alice")

    def test_disallowed_mount_points_rejected(self) -> None:
        for bad in (
            "/etc/share",
            "/tmp/share",
            os.path.join(self.home, "Documents", "share"),
            os.path.join(self.home, "Network"),
            os.path.join(self.home, "Network", "..", "Documents", "x"),
            "relative/path",
            os.path.join(self.home, "Network", "a", "b", "c", "d"),
        ):
            with self.subTest(bad=bad):
                with self.assertRaises(HelperError):
                    validate_mount_point(bad, self.home, "alice")

    def test_symlink_escape_rejected(self) -> None:
        net_dir = os.path.join(self.home, "Network")
        os.makedirs(net_dir, exist_ok=True)
        evil_link = os.path.join(net_dir, "escape")
        os.symlink("/etc", evil_link)
        with self.assertRaises(HelperError):
            validate_mount_point(evil_link, self.home, "alice")

    def test_extra_options_allowlist_blocks_injection(self) -> None:
        self.assertEqual(
            parse_extra_options("seal, nobrl, actimeo=5, cache=strict"),
            ["seal", "nobrl", "actimeo=5", "cache=strict"],
        )
        for bad in (
            "credentials=/etc/shadow",
            "password=secret",
            "suid",
            "dev",
            "exec",
            "uid=0",
            "actimeo=999999",
            "cache=evil",
            "seal\nuid=0",
        ):
            with self.subTest(bad=bad):
                with self.assertRaises(HelperError):
                    parse_extra_options(bad)

    def test_build_mount_options_hardened(self) -> None:
        opts = build_mount_options(
            caller_uid=1000,
            caller_gid=1000,
            creds_path="/run/nautilus-smb-xyz/credentials",
            smb_version="auto",
            security="auto",
            noserverino=True,
            soft=True,
        )
        self.assertIn("nosuid", opts)
        self.assertIn("nodev", opts)
        self.assertIn("uid=1000", opts)
        self.assertIn("gid=1000", opts)
        self.assertIn("noserverino", opts)
        self.assertIn("soft", opts)
        self.assertIn("noperm", opts)
        self.assertIn("iocharset=utf8", opts)
        self.assertIn("echo_interval=10", opts)
        self.assertIn("closetimeo=1", opts)
        self.assertFalse(any(o.startswith("vers=") for o in opts))

        ro_opts = build_mount_options(
            caller_uid=1000,
            caller_gid=1000,
            creds_path="/run/nautilus-smb-xyz/credentials",
            read_only=True,
        )
        self.assertIn("ro", ro_opts)
        self.assertNotIn("noperm", ro_opts)

    def test_build_mount_options_krb5_sets_cruid(self) -> None:
        opts = build_mount_options(
            caller_uid=1000,
            caller_gid=1000,
            creds_path=None,
            security="krb5",
        )
        self.assertIn("sec=krb5", opts)
        self.assertIn("cruid=1000", opts)
        self.assertFalse(any(o.startswith("credentials=") for o in opts))

    def test_temp_credentials_permissions_and_cleanup(self) -> None:
        tmp_dir, cred_path = _write_temp_credentials("jdoe", "p@ss,word!", "corp.example.com")
        try:
            self.assertEqual(stat.S_IMODE(os.stat(tmp_dir).st_mode), 0o700)
            self.assertEqual(stat.S_IMODE(os.stat(cred_path).st_mode), 0o600)
            with open(cred_path, "r", encoding="utf-8") as fh:
                content = fh.read()
            self.assertIn("username=jdoe\n", content)
            self.assertIn("password=p@ss,word!\n", content)
            self.assertIn("domain=corp.example.com\n", content)
        finally:
            _shred_temp_credentials(tmp_dir, cred_path)
        self.assertFalse(os.path.exists(cred_path))
        self.assertFalse(os.path.exists(tmp_dir))

    def test_parse_resolvectl_links(self) -> None:
        links = parse_resolvectl_active_links(SAMPLE_RESOLVECTL_OUTPUT)
        self.assertEqual(links, [("tun0", ["~."], True)])

    def test_classify_mount_errors(self) -> None:
        self.assertIn("Authentication failed", classify_mount_error("mount error(13): Permission denied", ""))
        self.assertIn("VPN", classify_mount_error("mount error(115): Operation now in progress", ""))
        self.assertIn("SMB Version", classify_mount_error("mount error(112): Host is down", ""))
        self.assertIn("kinit", classify_mount_error("mount error(126): Required key not available", ""))

    def test_handle_mount_mocked_and_creds_deleted(self) -> None:
        captured_cmd: list[str] = []
        captured_cred_path: list[str] = []

        def fake_run(cmd, **_kwargs):
            captured_cmd.extend(cmd)
            for part in cmd[-1].split(","):
                if part.startswith("credentials="):
                    cred = part.split("=", 1)[1]
                    captured_cred_path.append(cred)
                    self.assertTrue(os.path.isfile(cred))
            return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

        with (
            mock.patch("nautilus_smb.helper._find_binary", return_value="/sbin/mount.cifs"),
            mock.patch("nautilus_smb.helper.is_mounted", return_value=False),
            mock.patch("nautilus_smb.helper.ensure_dns_search_domain", return_value="Added corp.example.com"),
            mock.patch("os.chown"),
            mock.patch("subprocess.run", side_effect=fake_run),
        ):
            res = handle_mount(
                {
                    "action": "mount",
                    "url": "smb://files.corp.example.com/Data",
                    "mount_point": "~/Network/Work-Data",
                    "username": "jdoe",
                    "domain": "corp.example.com",
                    "password": "secret,password",
                },
                self.pw,
            )

        self.assertTrue(res["ok"])
        self.assertEqual(captured_cmd[0], "/sbin/mount.cifs")
        self.assertEqual(captured_cmd[1], "//files.corp.example.com/Data")
        self.assertEqual(len(captured_cred_path), 1)
        # Credentials file MUST be removed after mount finishes.
        self.assertFalse(os.path.exists(captured_cred_path[0]))

    def test_handle_umount_recursive_order(self) -> None:
        mp = os.path.join(self.home, "Network", "Work-Data")
        sample = (
            f"10 1 0:50 / {mp} rw - cifs //files.corp.example.com/Data rw\n"
            f"11 10 0:51 / {mp}/DeptA rw - cifs //filesrv01.corp.example.com/DeptA$ rw\n"
        )
        fake_mounts = parse_mountinfo(sample)
        unmounted_calls: list[list[str]] = []

        def fake_run(cmd, **_kwargs):
            unmounted_calls.append(list(cmd))
            return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

        with (
            mock.patch("nautilus_smb.helper._find_binary", return_value="/usr/bin/umount"),
            mock.patch("nautilus_smb.helper.list_cifs_mounts", return_value=fake_mounts),
            mock.patch("subprocess.run", side_effect=fake_run),
        ):
            res = handle_umount({"action": "umount", "mount_point": mp, "remove_dir": False}, self.pw)

        self.assertTrue(res["ok"])
        self.assertEqual(unmounted_calls, [["/usr/bin/umount", f"{mp}/DeptA"], ["/usr/bin/umount", mp]])

    def test_umount_helper_rejects_mount_action(self) -> None:
        import io
        import json
        from nautilus_smb.helper import main as helper_main

        stdin = io.StringIO(json.dumps({"action": "mount", "url": "smb://files.corp.example.com/Data"}))
        stdout = io.StringIO()
        with (
            mock.patch("nautilus_smb.helper._get_caller_passwd", return_value=self.pw),
            mock.patch("sys.stdin", stdin),
            mock.patch("sys.stdout", stdout),
        ):
            rc = helper_main(forced_action="umount")

        self.assertEqual(rc, 1)
        payload = json.loads(stdout.getvalue())
        self.assertFalse(payload["ok"])
        self.assertIn("only permits the 'umount' action", payload["error"])


if __name__ == "__main__":
    unittest.main()
