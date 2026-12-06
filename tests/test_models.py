"""Tests for SMB URL parsing, domain inference, credential normalization, and ShareProfile."""

from __future__ import annotations

import unittest

from nautilus_smb.models import (
    ShareProfile,
    infer_dns_domain,
    normalize_credentials,
    parse_smb_url,
    suggest_mount_point,
)


class TestParseSmbUrl(unittest.TestCase):
    def test_standard_smb_uri(self) -> None:
        parsed = parse_smb_url("smb://files.corp.example.com/Data")
        self.assertEqual(parsed.host, "files.corp.example.com")
        self.assertEqual(parsed.share, "Data")
        self.assertEqual(parsed.subpath, "")
        self.assertEqual(parsed.unc, "//files.corp.example.com/Data")
        self.assertEqual(parsed.smb_uri, "smb://files.corp.example.com/Data")

    def test_windows_unc_backslashes_and_subpath(self) -> None:
        parsed = parse_smb_url(r"\\files.corp.example.com\Data\Team A\Projects")
        self.assertEqual(parsed.host, "files.corp.example.com")
        self.assertEqual(parsed.share, "Data")
        self.assertEqual(parsed.subpath, "Team A/Projects")
        self.assertEqual(parsed.unc, "//files.corp.example.com/Data/Team A/Projects")
        self.assertEqual(parsed.root_unc, "//files.corp.example.com/Data")
        self.assertEqual(parsed.smb_uri, "smb://files.corp.example.com/Data/Team%20A/Projects")

    def test_gvfs_domain_semicolon_user_uri(self) -> None:
        parsed = parse_smb_url("smb://CORP;jdoe@files.corp.example.com/Data/Team%20Folder/")
        self.assertEqual(parsed.domain, "CORP")
        self.assertEqual(parsed.username, "jdoe")
        self.assertEqual(parsed.share, "Data")
        self.assertEqual(parsed.subpath, "Team Folder")

    def test_bare_host_and_share(self) -> None:
        parsed = parse_smb_url("files.corp.example.com/Data")
        self.assertEqual(parsed.unc, "//files.corp.example.com/Data")

    def test_rejects_invalid_urls(self) -> None:
        for bad in (
            "",
            "   ",
            "http://files.corp.example.com/Data",
            "smb://files.corp.example.com",
            "smb://files.corp.example.com/",
            "smb://files.corp.example.com/Data/../Secret",
            "smb://bad host/Data",
            "smb://files.corp.example.com/Data\ninjected",
        ):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    parse_smb_url(bad)


class TestDomainAndCredentials(unittest.TestCase):
    def test_infer_dns_domain(self) -> None:
        self.assertEqual(infer_dns_domain("files.corp.example.com"), "corp.example.com")
        self.assertEqual(infer_dns_domain("filesrv01.corp.example.com"), "corp.example.com")
        self.assertEqual(infer_dns_domain("192.0.2.10"), "")
        self.assertEqual(infer_dns_domain("filesrv01"), "")

    def test_normalize_credentials_formats(self) -> None:
        self.assertEqual(normalize_credentials("jdoe", "corp.example.com"), ("jdoe", "corp.example.com"))
        self.assertEqual(normalize_credentials(r"CORP\jdoe", "corp.example.com"), ("jdoe", "CORP"))
        self.assertEqual(normalize_credentials("CORP;jdoe", ""), ("jdoe", "CORP"))
        # UPN drops separate domain to prevent AD NTLMSSP conflict.
        self.assertEqual(normalize_credentials("jane.doe@example.com", "corp.example.com"), ("jane.doe@example.com", ""))

    def test_suggest_mount_point_sanitizes(self) -> None:
        mp = suggest_mount_point(
            "smb://files.corp.example.com/Data",
            "Work Data / Shared",
            base_dir="/home/alice/Network",
        )
        self.assertEqual(mp, "/home/alice/Network/Work-Data-Shared")

    def test_profile_roundtrip(self) -> None:
        prof = ShareProfile(
            id="work-data",
            name="Work Data",
            url="smb://files.corp.example.com/Data",
            domain="corp.example.com",
            auto_connect=True,
        )
        restored = ShareProfile.from_dict(prof.to_dict())
        self.assertEqual(restored.name, prof.name)
        self.assertEqual(restored.url, prof.url)
        self.assertTrue(restored.noserverino)
        self.assertTrue(restored.auto_dns_search)
        self.assertTrue(restored.auto_connect)
        self.assertTrue(restored.auto_disconnect_offline)
        self.assertTrue(restored.hide_dfs_mounts)
        # Hidden mount point contains '/.' so GLib hides all DFS submounts from sidebar.
        self.assertIn("/.local/share/nautilus-smb/mounts/work-data", restored.effective_mount_point())
        self.assertTrue(restored.shortcut_path().endswith("/Network/Work-Data"))


if __name__ == "__main__":
    unittest.main()
