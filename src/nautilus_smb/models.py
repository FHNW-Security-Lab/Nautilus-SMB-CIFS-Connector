"""Data models and URL / credential normalization for SMB/DFS shares."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
import ipaddress
import os
import re
from urllib.parse import quote, unquote, urlparse
import uuid

_HOST_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9._-]{0,251}[A-Za-z0-9])?$")
_SAFE_SLUG_RE = re.compile(r"[^A-Za-z0-9._-]+")

VALID_SMB_VERSIONS = ("auto", "3.1.1", "3.0", "2.1", "2.0")
VALID_SECURITY_MODES = ("auto", "ntlmssp", "krb5", "ntlmv2")


@dataclass(frozen=True)
class ParsedSmbUrl:
    """Normalized representation of an SMB/CIFS share address."""

    host: str
    share: str
    subpath: str = ""
    username: str = ""
    domain: str = ""

    @property
    def unc(self) -> str:
        """Return Linux/CIFS UNC path (e.g. //files.corp.example.com/Data)."""
        base = f"//{self.host}/{self.share}"
        if self.subpath:
            return f"{base}/{self.subpath}"
        return base

    @property
    def root_unc(self) -> str:
        """Return share root UNC path without subpath."""
        return f"//{self.host}/{self.share}"

    @property
    def smb_uri(self) -> str:
        """Return canonical smb:// URI."""
        encoded_share = quote(self.share, safe="")
        if self.subpath:
            encoded_sub = "/".join(quote(p, safe="") for p in self.subpath.split("/"))
            return f"smb://{self.host}/{encoded_share}/{encoded_sub}"
        return f"smb://{self.host}/{encoded_share}"


def _validate_control_chars(value: str, label: str) -> None:
    for ch in value:
        if ord(ch) < 32 or ord(ch) == 127:
            raise ValueError(f"{label} contains invalid control characters")


def parse_smb_url(raw: str) -> ParsedSmbUrl:
    """Parse smb://, //server/share, \\\\server\\share, or server/share into ParsedSmbUrl."""
    if not raw or not raw.strip():
        raise ValueError("SMB share URL cannot be empty")

    text = raw.strip()
    _validate_control_chars(text, "SMB URL")

    # Normalize Windows UNC or mixed backslashes.
    if text.startswith("\\\\"):
        text = "smb://" + text[2:].replace("\\", "/")
    elif text.startswith("//"):
        text = "smb:" + text.replace("\\", "/")
    elif "://" not in text:
        text = "smb://" + text.replace("\\", "/")
    else:
        scheme, rest = text.split("://", 1)
        scheme_lower = scheme.lower()
        if scheme_lower not in ("smb", "cifs"):
            raise ValueError(f"Unsupported scheme '{scheme}': expected smb:// or cifs://")
        text = "smb://" + rest.replace("\\", "/")

    parsed = urlparse(text)
    if not parsed.hostname:
        raise ValueError("Missing server hostname in SMB URL")

    host = parsed.hostname.strip()
    # Allow IPv4, IPv6, or valid DNS/NetBIOS hostname.
    try:
        ipaddress.ip_address(host)
    except ValueError:
        if not _HOST_RE.match(host):
            raise ValueError(f"Invalid server hostname: '{host}'")

    # Extract optional DOMAIN;user or user from authority.
    username = ""
    domain = ""
    if parsed.username:
        raw_user = unquote(parsed.username)
        if ";" in raw_user:
            domain, username = raw_user.split(";", 1)
        elif "\\" in raw_user:
            domain, username = raw_user.split("\\", 1)
        else:
            username = raw_user

    raw_path = unquote(parsed.path or "")
    segments = [seg for seg in raw_path.split("/") if seg]
    if not segments:
        raise ValueError("Missing share name in SMB URL (expected e.g. smb://server/Share)")

    for seg in segments:
        _validate_control_chars(seg, "Share path")
        if seg in (".", ".."):
            raise ValueError("Share path must not contain '.' or '..' traversal segments")

    share = segments[0]
    subpath = "/".join(segments[1:])

    return ParsedSmbUrl(
        host=host,
        share=share,
        subpath=subpath,
        username=username.strip(),
        domain=domain.strip(),
    )


def infer_dns_domain(host: str) -> str:
    """Infer parent AD/DNS domain from an FQDN (e.g. files.corp.example.com -> corp.example.com)."""
    host = host.strip().rstrip(".")
    if not host:
        return ""
    try:
        ipaddress.ip_address(host)
        return ""
    except ValueError:
        pass

    parts = [p for p in host.split(".") if p]
    if len(parts) >= 3:
        return ".".join(parts[1:])
    if len(parts) == 2:
        return host
    return ""


def normalize_credentials(username: str, domain: str) -> tuple[str, str]:
    """Normalize DOMAIN\\user, DOMAIN;user, and UPN user@domain formats for mount.cifs."""
    user = username.strip()
    dom = domain.strip()

    _validate_control_chars(user, "Username")
    _validate_control_chars(dom, "Domain")

    if "\\" in user:
        prefix, acct = user.split("\\", 1)
        if prefix.strip() and acct.strip():
            return acct.strip(), prefix.strip()
    if ";" in user:
        prefix, acct = user.split(";", 1)
        if prefix.strip() and acct.strip():
            return acct.strip(), prefix.strip()

    # For Active Directory UPNs (e.g. alice.smith@example.com), omitting a separate
    # domain option prevents NTLMSSP domain/UPN conflicts on Windows/NetApp servers.
    if "@" in user:
        return user, ""

    return user, dom


def suggest_mount_point(url: str, name: str = "", base_dir: str | None = None) -> str:
    """Suggest a safe, human-friendly local mount directory under ~/Network/."""
    root = base_dir or os.path.join(os.path.expanduser("~"), "Network")
    slug_source = name.strip()
    if not slug_source:
        try:
            parsed = parse_smb_url(url)
            slug_source = f"{parsed.host}-{parsed.share}"
        except ValueError:
            slug_source = "SMB-Share"

    slug = _SAFE_SLUG_RE.sub("-", slug_source).strip("-.")
    if not slug:
        slug = "SMB-Share"
    return os.path.join(root, slug)


@dataclass
class ShareProfile:
    """Saved SMB/DFS share connection profile (passwords are stored in GNOME Keyring)."""

    name: str
    url: str
    username: str = ""
    domain: str = ""
    mount_point: str = ""
    id: str = field(default_factory=lambda: uuid.uuid4().hex[:12])
    smb_version: str = "auto"
    security: str = "auto"
    noserverino: bool = True
    soft: bool = True
    auto_dns_search: bool = True
    auto_connect: bool = True
    auto_disconnect_offline: bool = True
    hide_dfs_mounts: bool = True
    open_after_mount: bool = True
    remember_password: bool = True
    read_only: bool = False
    mfsymlinks: bool = False
    extra_options: str = ""

    def __post_init__(self) -> None:
        if self.smb_version not in VALID_SMB_VERSIONS:
            self.smb_version = "auto"
        if self.security not in VALID_SECURITY_MODES:
            self.security = "auto"
        if not self.mount_point:
            self.mount_point = suggest_mount_point(self.url, self.name)

    def resolved_mount_point(self) -> str:
        return os.path.abspath(os.path.expanduser(self.mount_point))

    def hidden_mount_point(self) -> str:
        """Dot-prefixed mount path hidden from GLib/Nautilus sidebar mount spam."""
        safe_id = _SAFE_SLUG_RE.sub("-", self.id.strip()).strip("-.") or "share"
        return os.path.abspath(
            os.path.join(
                os.path.expanduser("~"),
                ".local",
                "share",
                "nautilus-smb",
                "mounts",
                safe_id,
            )
        )

    def effective_mount_point(self) -> str:
        """Actual kernel mount point (hidden dot-dir when hide_dfs_mounts is enabled)."""
        if self.hide_dfs_mounts:
            return self.hidden_mount_point()
        return self.resolved_mount_point()

    def shortcut_path(self) -> str:
        """Visible folder symlink (e.g. ~/Network/<Name>) pointing to the hidden mount."""
        if not self.hide_dfs_mounts:
            return ""
        visible = self.resolved_mount_point()
        hidden = self.hidden_mount_point()
        return visible if visible != hidden else ""

    def parsed_url(self) -> ParsedSmbUrl:
        return parse_smb_url(self.url)

    def to_dict(self) -> dict:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict) -> "ShareProfile":
        valid_keys = {f.name for f in cls.__dataclass_fields__.values()}
        filtered = {k: v for k, v in data.items() if k in valid_keys}
        return cls(**filtered)


@dataclass(frozen=True)
class MountInfo:
    """Represents a live CIFS/SMB3 mount discovered from /proc/self/mountinfo."""

    mount_id: int
    parent_id: int
    source: str
    mount_point: str
    fs_type: str
    mount_options: tuple[str, ...]
    super_options: tuple[str, ...]
    is_submount: bool = False

    @property
    def options_dict(self) -> dict[str, str]:
        result: dict[str, str] = {}
        for opt in (*self.mount_options, *self.super_options):
            if "=" in opt:
                k, v = opt.split("=", 1)
                result[k] = v
            else:
                result[opt] = "true"
        return result

    @property
    def smb_version(self) -> str:
        return self.options_dict.get("vers", "auto")


@dataclass(frozen=True)
class DiagnosticItem:
    """Single check result displayed in the Diagnostics dialog."""

    title: str
    status: str  # "ok", "warn", "error", "info"
    detail: str
