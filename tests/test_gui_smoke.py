"""Smoke tests for GUI module, CLI argument parsing, systemd unit, diagnostics, and data files."""

from __future__ import annotations

from pathlib import Path
import subprocess
import unittest
import xml.etree.ElementTree as ET

from nautilus_smb.app import build_arg_parser
from nautilus_smb.diagnostics import check_cifs_utils, check_keyutils_dfs

REPO_ROOT = Path(__file__).resolve().parent.parent


class TestGuiAndPackagingSmoke(unittest.TestCase):
    def test_cli_arg_parser(self) -> None:
        parser = build_arg_parser()
        args = parser.parse_args(["--connect", "smb://files.corp.example.com/Data"])
        self.assertEqual(args.connect, "smb://files.corp.example.com/Data")

        args2 = parser.parse_args(["--disconnect", "/home/alice/Network/Work-Data"])
        self.assertEqual(args2.disconnect, "/home/alice/Network/Work-Data")

        # Diagnostics with no URL defaults to empty string (no hardcoded server).
        args3 = parser.parse_args(["--diagnostics"])
        self.assertEqual(args3.diagnostics, "")

        args4 = parser.parse_args(["--add"])
        self.assertTrue(args4.add)

    def test_polkit_policy_xml_is_valid(self) -> None:
        policy_path = REPO_ROOT / "data" / "io.github.nautilus_smb.policy.in"
        tree = ET.parse(policy_path)
        root = tree.getroot()
        self.assertEqual(root.tag, "policyconfig")
        actions = {a.attrib["id"]: a for a in root.findall("action")}
        self.assertIn("io.github.nautilus-smb.mount", actions)
        self.assertIn("io.github.nautilus-smb.umount", actions)
        umount_active = actions["io.github.nautilus-smb.umount"].find("./defaults/allow_active")
        self.assertIsNotNone(umount_active)
        self.assertEqual(umount_active.text, "yes")

    def test_systemd_service_unit_exists(self) -> None:
        unit_path = REPO_ROOT / "data" / "nautilus-smb-automount.service.in"
        text = unit_path.read_text(encoding="utf-8")
        self.assertIn("ExecStart=@BINDIR@/nautilus-smb-automount", text)
        self.assertIn("KillMode=process", text)
        self.assertIn("WantedBy=graphical-session.target", text)

    def test_shell_scripts_syntax_valid(self) -> None:
        for script in ("install.sh", "uninstall.sh", "build-deb.sh"):
            proc = subprocess.run(
                ["bash", "-n", str(REPO_ROOT / script)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, f"{script} syntax error: {proc.stderr}")

        sleep_hook = REPO_ROOT / "data" / "nautilus-smb-sleep.sh.in"
        proc_sh = subprocess.run(["sh", "-n", str(sleep_hook)], capture_output=True, text=True, check=False)
        self.assertEqual(proc_sh.returncode, 0, f"sleep hook syntax error: {proc_sh.stderr}")

    def test_ensure_trackerignore_skips_home_dir(self) -> None:
        import os
        import tempfile
        from nautilus_smb.client import ensure_trackerignore

        with tempfile.TemporaryDirectory() as td:
            sub = os.path.join(td, "Network")
            ensure_trackerignore(sub)
            self.assertTrue(os.path.isfile(os.path.join(sub, ".trackerignore")))

        home = os.path.expanduser("~")
        home_marker = os.path.join(home, ".trackerignore")
        existed_before = os.path.exists(home_marker)
        ensure_trackerignore(home)
        self.assertEqual(os.path.exists(home_marker), existed_before)

    def test_diagnostics_helpers_return_valid_status(self) -> None:
        for item in (check_cifs_utils(), check_keyutils_dfs()):
            self.assertIn(item.status, ("ok", "warn", "error", "info"))
            self.assertTrue(item.detail)


if __name__ == "__main__":
    unittest.main()
