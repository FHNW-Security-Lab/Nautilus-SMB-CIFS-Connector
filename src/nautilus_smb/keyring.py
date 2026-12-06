"""GNOME Keyring credential storage via libsecret (GI Secret-1)."""

from __future__ import annotations

import logging

logger = logging.getLogger(__name__)

_SECRET_MOD = None
_SCHEMA = None


def _load_secret():
    global _SECRET_MOD, _SCHEMA
    if _SECRET_MOD is not None:
        return _SECRET_MOD, _SCHEMA

    try:
        import gi

        gi.require_version("Secret", "1")
        from gi.repository import Secret

        schema = Secret.Schema.new(
            "io.github.nautilus_smb.Credential",
            Secret.SchemaFlags.NONE,
            {
                "profile_id": Secret.SchemaAttributeType.STRING,
                "unc": Secret.SchemaAttributeType.STRING,
            },
        )
        _SECRET_MOD = Secret
        _SCHEMA = schema
        return _SECRET_MOD, _SCHEMA
    except Exception as exc:  # pragma: no cover - environment dependent
        logger.debug("libsecret unavailable: %s", exc)
        return None, None


class KeyringStore:
    """Thin wrapper around GNOME Keyring for storing SMB share passwords."""

    @staticmethod
    def is_available() -> bool:
        secret, schema = _load_secret()
        return secret is not None and schema is not None

    def get_password(self, profile_id: str, unc: str) -> str | None:
        secret, schema = _load_secret()
        if not secret or not schema:
            return None
        try:
            return secret.password_lookup_sync(
                schema,
                {"profile_id": profile_id, "unc": unc},
                None,
            )
        except Exception as exc:
            logger.warning("Failed to read keyring entry: %s", exc)
            return None

    def set_password(self, profile_id: str, unc: str, label: str, password: str) -> bool:
        secret, schema = _load_secret()
        if not secret or not schema:
            return False
        try:
            return bool(
                secret.password_store_sync(
                    schema,
                    {"profile_id": profile_id, "unc": unc},
                    secret.COLLECTION_DEFAULT,
                    f"Nautilus SMB ({label})",
                    password,
                    None,
                )
            )
        except Exception as exc:
            logger.warning("Failed to store keyring entry: %s", exc)
            return False

    def delete_password(self, profile_id: str, unc: str = "") -> bool:
        secret, schema = _load_secret()
        if not secret or not schema:
            return False
        attrs = {"profile_id": profile_id}
        if unc:
            attrs["unc"] = unc
        try:
            return bool(
                secret.password_clear_sync(
                    schema,
                    attrs,
                    None,
                )
            )
        except Exception as exc:
            logger.warning("Failed to delete keyring entry: %s", exc)
            return False
