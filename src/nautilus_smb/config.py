"""Persistent XDG JSON configuration for multiple saved SMB/DFS share profiles."""

from __future__ import annotations

import json
import os
from pathlib import Path
import tempfile

from .models import ShareProfile, infer_dns_domain, parse_smb_url, suggest_mount_point


def get_config_dir() -> Path:
    xdg = os.environ.get("XDG_CONFIG_HOME")
    base = Path(xdg) if xdg else Path.home() / ".config"
    return base / "nautilus-smb"


def get_profiles_path() -> Path:
    return get_config_dir() / "profiles.json"


def get_state_path() -> Path:
    return get_config_dir() / "state.json"


def default_profiles() -> list[ShareProfile]:
    """Start empty so the user always enters their own server address(es)."""
    return []


class ProfileStore:
    """Load, save, and query multiple ShareProfile objects on disk."""

    def __init__(self, path: Path | None = None, state_path: Path | None = None) -> None:
        self.path = path or get_profiles_path()
        self.state_path = state_path or (self.path.parent / "state.json")

    def load(self) -> list[ShareProfile]:
        if not self.path.exists():
            return default_profiles()

        try:
            raw = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return []

        items = raw.get("profiles", []) if isinstance(raw, dict) else []
        profiles: list[ShareProfile] = []
        for entry in items:
            if isinstance(entry, dict) and entry.get("url"):
                try:
                    profiles.append(ShareProfile.from_dict(entry))
                except TypeError:
                    continue
        return profiles

    def _atomic_write_json(self, target: Path, payload: dict) -> None:
        target.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp_name = tempfile.mkstemp(
            prefix=f".{target.name}-",
            suffix=".tmp",
            dir=str(target.parent),
        )
        try:
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump(payload, fh, indent=2)
                fh.write("\n")
            os.replace(tmp_name, target)
        except Exception:
            try:
                os.unlink(tmp_name)
            except OSError:
                pass
            raise

    def save(self, profiles: list[ShareProfile]) -> None:
        self._atomic_write_json(
            self.path,
            {"version": 1, "profiles": [p.to_dict() for p in profiles]},
        )

    def upsert(self, profile: ShareProfile) -> list[ShareProfile]:
        profiles = self.load()
        for idx, existing in enumerate(profiles):
            if existing.id == profile.id:
                profiles[idx] = profile
                self.save(profiles)
                return profiles
        profiles.append(profile)
        self.save(profiles)
        return profiles

    def delete(self, profile_id: str) -> list[ShareProfile]:
        profiles = [p for p in self.load() if p.id != profile_id]
        self.save(profiles)
        self.clear_manual_disconnect(profile_id)
        return profiles

    def get_by_id(self, profile_id: str) -> ShareProfile | None:
        for p in self.load():
            if p.id == profile_id:
                return p
        return None

    def find_by_mount_point(self, mount_point: str) -> ShareProfile | None:
        norm = os.path.normpath(os.path.abspath(os.path.expanduser(mount_point)))
        profiles = self.load()
        for p in profiles:
            if p.resolved_mount_point() == norm or p.hidden_mount_point() == norm:
                return p
        # Only inspect readlink if `norm` wasn't a direct match (avoids lstat on stale CIFS mounts).
        try:
            if os.path.islink(norm):
                target = os.readlink(norm)
                if not os.path.isabs(target):
                    target = os.path.join(os.path.dirname(norm), target)
                target = os.path.normpath(target)
                for p in profiles:
                    if p.resolved_mount_point() == target or p.hidden_mount_point() == target:
                        return p
        except OSError:
            pass
        return None

    def find_by_url(self, url: str) -> ShareProfile | None:
        try:
            target = parse_smb_url(url)
        except ValueError:
            return None

        profiles = self.load()
        for p in profiles:
            try:
                candidate = p.parsed_url()
            except ValueError:
                continue
            if candidate.unc.lower() == target.unc.lower():
                return p

        # Also match if user clicked a subfolder inside an existing root share profile.
        for p in profiles:
            try:
                candidate = p.parsed_url()
            except ValueError:
                continue
            if not candidate.subpath and candidate.root_unc.lower() == target.root_unc.lower():
                return p
        return None

    def make_profile_from_url(self, url: str) -> ShareProfile:
        """Return existing matching profile or synthesize a sensible new one."""
        existing = self.find_by_url(url)
        if existing is not None:
            return existing

        parsed = parse_smb_url(url)
        name = f"{parsed.share} ({parsed.host})"
        return ShareProfile(
            name=name,
            url=parsed.smb_uri,
            username=parsed.username,
            domain=parsed.domain or infer_dns_domain(parsed.host),
            mount_point=suggest_mount_point(parsed.smb_uri, f"{parsed.host}-{parsed.share}"),
        )

    # --- Manual disconnect tracking (shared cleanly between GUI and auto-connect daemon) ---

    def _load_state(self) -> dict:
        if not self.state_path.exists():
            return {}
        try:
            data = json.loads(self.state_path.read_text(encoding="utf-8"))
            return data if isinstance(data, dict) else {}
        except (OSError, json.JSONDecodeError):
            return {}

    def get_manual_disconnects(self) -> set[str]:
        raw = self._load_state().get("manual_disconnects", [])
        return {str(item) for item in raw if isinstance(item, str)}

    def mark_manual_disconnect(self, profile_id: str) -> None:
        state = self._load_state()
        items = set(self.get_manual_disconnects())
        items.add(profile_id)
        state["manual_disconnects"] = sorted(items)
        try:
            self._atomic_write_json(self.state_path, state)
        except OSError:
            pass

    def clear_manual_disconnect(self, profile_id: str) -> None:
        items = self.get_manual_disconnects()
        if profile_id not in items:
            return
        items.discard(profile_id)
        state = self._load_state()
        state["manual_disconnects"] = sorted(items)
        try:
            self._atomic_write_json(self.state_path, state)
        except OSError:
            pass
