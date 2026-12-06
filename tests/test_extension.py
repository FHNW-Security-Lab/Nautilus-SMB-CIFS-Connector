"""Tests for the Nautilus 4.1 Python extension (MenuProvider + PropertiesModelProvider)."""

from __future__ import annotations

import importlib.util
import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock

from nautilus_smb.mounts import parse_mountinfo

EXT_PATH = Path(__file__).resolve().parent.parent / "extension" / "nautilus_smb_extension.py"


def _load_extension_module():
    spec = importlib.util.spec_from_file_location("nautilus_smb_extension", EXT_PATH)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class _FakeLocation:
    def __init__(self, path: str | None) -> None:
        self._path = path

    def get_path(self) -> str | None:
        return self._path


class _FakeFileInfo:
    def __init__(self, uri: str, scheme: str, path: str | None, is_dir: bool = True) -> None:
        self._uri = uri
        self._scheme = scheme
        self._path = path
        self._is_dir = is_dir

    def get_uri(self) -> str:
        return self._uri

    def get_uri_scheme(self) -> str:
        return self._scheme

    def get_location(self):
        return _FakeLocation(self._path) if self._path is not None else None

    def is_directory(self) -> bool:
        return self._is_dir


class TestNautilusExtension(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.ext = _load_extension_module()

    def test_smb_uri_offers_kernel_cifs_mount(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            with mock.patch.dict(os.environ, {"XDG_CONFIG_HOME": td}):
                provider = self.ext.NautilusSmbMenuProvider()
                smb_file = _FakeFileInfo("smb://files.corp.example.com/Data", "smb", None, is_dir=True)

                file_items = provider.get_file_items([smb_file])
                self.assertEqual(len(file_items), 1)
                self.assertIn("Kernel CIFS", file_items[0].props.label)

                bg_items = provider.get_background_items(smb_file)
                labels = [item.props.label for item in bg_items]
                self.assertTrue(any("Kernel CIFS" in lbl for lbl in labels))
                self.assertTrue(any("SMB / DFS Shares" in lbl for lbl in labels))

    def test_mounted_cifs_folder_offers_disconnect_and_properties(self) -> None:
        sample = (
            "10 1 0:50 / /home/alice/Network/Work-Data rw - cifs //files.corp.example.com/Data rw,vers=3.1.1,noserverino\n"
            "11 10 0:51 / /home/alice/Network/Work-Data/DeptA rw - cifs //filesrv01.corp.example.com/DeptA$ rw,vers=3.1.1,noserverino\n"
        )
        fake_mounts = parse_mountinfo(sample)

        folder = _FakeFileInfo(
            "file:///home/alice/Network/Work-Data/DeptA",
            "file",
            "/home/alice/Network/Work-Data/DeptA",
            is_dir=True,
        )

        with mock.patch.object(self.ext, "list_cifs_mounts", return_value=fake_mounts):
            with mock.patch("nautilus_smb.mounts.list_cifs_mounts", return_value=fake_mounts):
                menu_provider = self.ext.NautilusSmbMenuProvider()
                items = menu_provider.get_file_items([folder])
                self.assertEqual(len(items), 1)
                self.assertIn("Disconnect SMB Share", items[0].props.label)

                props_provider = self.ext.NautilusSmbPropertiesProvider()
                models = props_provider.get_models([folder])
                self.assertEqual(len(models), 1)
                self.assertEqual(models[0].get_title(), "SMB / DFS Mount")

                model = models[0].get_model()
                entries = {
                    model.get_item(i).get_name(): model.get_item(i).get_value()
                    for i in range(model.get_n_items())
                }
                self.assertEqual(entries["SMB Share Target"], "//filesrv01.corp.example.com/DeptA$")
                self.assertIn("Resolved DFS referral", entries["DFS Status"])
                self.assertEqual(entries["SMB Protocol"], "3.1.1")
                self.assertIn("noserverino", entries["Inode Handling"])


if __name__ == "__main__":
    unittest.main()
