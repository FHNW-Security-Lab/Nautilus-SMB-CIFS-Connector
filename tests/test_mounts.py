"""Tests for /proc/self/mountinfo parsing and nested DFS submount detection."""

from __future__ import annotations

import unittest

from nautilus_smb.mounts import (
    find_mount_for_path,
    find_root_mount_for_path,
    get_unmount_order,
    parse_bindfs_projections,
    parse_mountinfo,
    unescape_mountinfo_field,
)

SAMPLE_MOUNTINFO = r"""
29 1 0:25 / / rw,relatime shared:1 - ext4 /dev/nvme0n1p2 rw,errors=remount-ro
412 29 0:68 / /home/alice/Network/Work-Data rw,nosuid,nodev,relatime shared:210 - cifs //files.corp.example.com/Data rw,vers=3.1.1,sec=ntlmssp,noserverino,uid=1000,gid=1000
413 412 0:69 / /home/alice/Network/Work-Data/Dept\040A rw,nosuid,nodev,relatime shared:211 - cifs //filesrv01.corp.example.com/DeptA$ rw,vers=3.1.1,sec=ntlmssp,noserverino,uid=1000,gid=1000
414 413 0:70 / /home/alice/Network/Work-Data/Dept\040A/Deep\040Link rw,nosuid,nodev,relatime shared:212 - smb3 //filesrv02.corp.example.com/Deep$ rw,vers=3.0,sec=ntlmssp,noserverino,uid=1000,gid=1000
415 412 0:71 / /home/alice/Network/Work-Data/Finance rw,nosuid,nodev,relatime shared:213 - cifs //filesrv03.corp.example.com/Finance$ rw,vers=3.1.1,sec=ntlmssp,noserverino,uid=1000,gid=1000
"""


class TestMountinfoParser(unittest.TestCase):
    def test_unescape_octal(self) -> None:
        self.assertEqual(unescape_mountinfo_field(r"Dept\040A"), "Dept A")
        self.assertEqual(unescape_mountinfo_field(r"A\134B"), r"A\B")

    def test_detects_root_and_dfs_submounts(self) -> None:
        mounts = parse_mountinfo(SAMPLE_MOUNTINFO)
        self.assertEqual(len(mounts), 4)

        by_mp = {m.mount_point: m for m in mounts}
        self.assertFalse(by_mp["/home/alice/Network/Work-Data"].is_submount)
        self.assertTrue(by_mp["/home/alice/Network/Work-Data/Dept A"].is_submount)
        self.assertTrue(by_mp["/home/alice/Network/Work-Data/Dept A/Deep Link"].is_submount)
        self.assertTrue(by_mp["/home/alice/Network/Work-Data/Finance"].is_submount)
        self.assertEqual(by_mp["/home/alice/Network/Work-Data/Dept A/Deep Link"].smb_version, "3.0")

    def test_find_deepest_and_root_mount(self) -> None:
        mounts = parse_mountinfo(SAMPLE_MOUNTINFO)
        deep_file = "/home/alice/Network/Work-Data/Dept A/Deep Link/report.pdf"

        deepest = find_mount_for_path(deep_file, mounts=mounts)
        self.assertIsNotNone(deepest)
        self.assertEqual(deepest.source, "//filesrv02.corp.example.com/Deep$")
        self.assertTrue(deepest.is_submount)

        root = find_root_mount_for_path(deep_file, mounts=mounts)
        self.assertIsNotNone(root)
        self.assertEqual(root.mount_point, "/home/alice/Network/Work-Data")
        self.assertEqual(root.source, "//files.corp.example.com/Data")

    def test_recursive_unmount_order_deepest_first(self) -> None:
        mounts = parse_mountinfo(SAMPLE_MOUNTINFO)
        order = get_unmount_order("/home/alice/Network/Work-Data", mounts=mounts)
        points = [m.mount_point for m in order]
        self.assertEqual(points[0], "/home/alice/Network/Work-Data/Dept A/Deep Link")
        self.assertEqual(points[-1], "/home/alice/Network/Work-Data")
        self.assertLess(
            points.index("/home/alice/Network/Work-Data/Dept A/Deep Link"),
            points.index("/home/alice/Network/Work-Data/Dept A"),
        )

    def test_bindfs_projection_maps_to_hidden_dfs_submount(self) -> None:
        sample = (
            "412 29 0:68 / /home/alice/.local/share/nautilus-smb/mounts/work rw - cifs //files.corp.example.com/Data rw,vers=3.1.1,noserverino\n"
            r"413 412 0:69 / /home/alice/.local/share/nautilus-smb/mounts/work/Dept\040A rw - cifs //filesrv01.corp.example.com/DeptA$ rw,vers=3.1.1,noserverino"
            "\n"
            "500 29 0:75 / /home/alice/Network/Work-Data rw,nosuid,nodev - fuse.bindfs /home/alice/.local/share/nautilus-smb/mounts/work rw,user_id=1000,group_id=1000\n"
        )
        mounts = parse_mountinfo(sample)
        projs = parse_bindfs_projections(sample)
        self.assertEqual(
            projs,
            {"/home/alice/Network/Work-Data": "/home/alice/.local/share/nautilus-smb/mounts/work"},
        )

        # Browsing through the single visible bindfs mount resolves to the exact hidden DFS target!
        deepest = find_mount_for_path(
            "/home/alice/Network/Work-Data/Dept A/report.pdf",
            mounts=mounts,
            projections=projs,
        )
        self.assertIsNotNone(deepest)
        self.assertEqual(deepest.source, "//filesrv01.corp.example.com/DeptA$")
        self.assertTrue(deepest.is_submount)

        root = find_root_mount_for_path(
            "/home/alice/Network/Work-Data/Dept A/report.pdf",
            mounts=mounts,
            projections=projs,
        )
        self.assertIsNotNone(root)
        self.assertEqual(root.source, "//files.corp.example.com/Data")


if __name__ == "__main__":
    unittest.main()
