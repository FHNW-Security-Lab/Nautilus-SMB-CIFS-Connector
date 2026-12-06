"""Tests for multi-server ProfileStore (no default address) and Nautilus sidebar bookmarks."""

from __future__ import annotations

import os
from pathlib import Path
import stat
import tempfile
import unittest

from nautilus_smb.bookmarks import add_bookmark, remove_bookmark
from nautilus_smb.config import ProfileStore
from nautilus_smb.models import ShareProfile


class TestConfigAndBookmarks(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_starts_empty_with_no_prestored_address(self) -> None:
        cfg_path = self.root / "profiles.json"
        store = ProfileStore(cfg_path)
        self.assertEqual(store.load(), [])
        self.assertFalse(cfg_path.exists())

    def test_multiple_servers_and_subfolder_matching(self) -> None:
        cfg_path = self.root / "profiles.json"
        store = ProfileStore(cfg_path)

        p1 = ShareProfile(
            id="work",
            name="Work Data",
            url="smb://files.corp.example.com/Data",
            username="alice",
            domain="corp.example.com",
        )
        p2 = ShareProfile(
            id="nas",
            name="Home NAS",
            url="smb://nas.home.example.org/Media",
            username="media_user",
            domain="",
            auto_connect=False,
        )
        store.upsert(p1)
        store.upsert(p2)

        self.assertEqual(stat.S_IMODE(os.stat(cfg_path).st_mode), 0o600)
        loaded = store.load()
        self.assertEqual([p.id for p in loaded], ["work", "nas"])
        self.assertEqual(loaded[0].username, "alice")
        self.assertEqual(loaded[1].username, "media_user")
        self.assertFalse(loaded[1].auto_connect)

        # Matches exact URL AND nested subfolder URLs inside GVFS.
        self.assertEqual(store.find_by_url("smb://files.corp.example.com/Data").id, "work")
        self.assertEqual(store.find_by_url("smb://files.corp.example.com/Data/DeptA/Sub").id, "work")
        self.assertEqual(store.find_by_url("smb://nas.home.example.org/Media").id, "nas")
        self.assertIsNone(store.find_by_url("smb://other.example.net/Share"))

        store.delete("nas")
        self.assertEqual([p.id for p in store.load()], ["work"])

    def test_manual_disconnect_state_persistence(self) -> None:
        store = ProfileStore(self.root / "profiles.json")
        self.assertEqual(store.get_manual_disconnects(), set())
        store.mark_manual_disconnect("work")
        self.assertEqual(store.get_manual_disconnects(), {"work"})
        store.clear_manual_disconnect("work")
        self.assertEqual(store.get_manual_disconnects(), set())

    def test_bookmarks_add_dedup_remove(self) -> None:
        bm_file = self.root / "bookmarks"
        bm_file.write_text("file:///home/alice/Documents Documents\n", encoding="utf-8")

        changed = add_bookmark("/home/alice/Network/Work Data", "Work Data", bookmarks_file=bm_file)
        self.assertTrue(changed)
        self.assertFalse(add_bookmark("/home/alice/Network/Work Data", "Work Data", bookmarks_file=bm_file))

        lines = bm_file.read_text(encoding="utf-8").splitlines()
        self.assertEqual(
            lines,
            [
                "file:///home/alice/Documents Documents",
                "file:///home/alice/Network/Work%20Data Work Data",
            ],
        )

        removed = remove_bookmark("/home/alice/Network/Work Data", bookmarks_file=bm_file)
        self.assertTrue(removed)
        self.assertEqual(
            bm_file.read_text(encoding="utf-8"),
            "file:///home/alice/Documents Documents\n",
        )


if __name__ == "__main__":
    unittest.main()
