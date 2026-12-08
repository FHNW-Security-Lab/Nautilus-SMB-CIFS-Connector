"""Privileged Polkit helper for safe kernel CIFS/DFS mounting and recursive unmounting.

Invoked via pkexec as /usr/local/libexec/nautilus-smb-helper. Reads a JSON request
from stdin (never passing credentials on argv or environment) and writes a JSON
response to stdout.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
import pwd
import re
import shutil
import stat
import subprocess
import sys
import tempfile
from typing import Any

from .models import (
    VALID_SECURITY_MODES,
    VALID_SMB_VERSIONS,
    infer_dns_domain,
    normalize_credentials,
    parse_smb_url,
)
from .mounts import get_unmount_order, is_mounted, list_cifs_mounts

_DNS_DOMAIN_RE = re.compile(r"^[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+$")
_SAFE_IFACE_RE = re.compile(r"^[A-Za-z0-9._:@-]+$")

_ALLOWED_EXTRA_BOOLS = frozenset(
    {
        "seal",
        "nobrl",
        "noperm",
        "cifsacl",
        "nounix",
        "posix",
        "multichannel",
        "nodfs",
        "mfsymlinks",
        "noserverino",
        "soft",
        "ro",
    }
)

_ALLOWED_EXTRA_ENUMS: dict[str, frozenset[str]] = {
    "cache": frozenset({"strict", "loose", "none"}),
}

_ALLOWED_EXTRA_INTS: dict[str, tuple[int, int]] = {
    "actimeo": (0, 3600),
    "acregmax": (0, 3600),
    "acdirmax": (0, 3600),
    "closetimeo": (0, 600),
    "echo_interval": (5, 300),
    "handletimeout": (0, 600000),
    "rsize": (4096, 16777216),
    "wsize": (4096, 16777216),
    "max_channels": (1, 16),
}


class HelperError(Exception):
    """Structured error raised during validation or mount execution."""

    def __init__(self, message: str, hint: str = "", dmesg: str = "") -> None:
        super().__init__(message)
        self.message = message
        self.hint = hint
        self.dmesg = dmesg


def _find_binary(name: str) -> str:
    for directory in ("/sbin", "/usr/sbin", "/usr/bin", "/bin", "/usr/local/sbin", "/usr/local/bin"):
        candidate = os.path.join(directory, name)
        if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
            return candidate
    found = shutil.which(name)
    if found:
        return found
    raise HelperError(
        f"Required system command '{name}' was not found.",
        hint="Install cifs-utils (sudo apt install cifs-utils) and try again.",
    )


def allowed_mount_roots(user_home: str, username: str) -> tuple[str, ...]:
    """Return allowed parent directories under which a caller may mount CIFS shares."""
    home = os.path.realpath(user_home)
    return (
        os.path.normpath(os.path.join(home, "Network")),
        os.path.normpath(os.path.join(home, "SMB")),
        os.path.normpath(os.path.join(home, ".local", "share", "nautilus-smb", "mounts")),
        os.path.normpath(os.path.join("/run/media", username)),
    )


def validate_mount_point(
    raw_mount_point: str,
    user_home: str,
    username: str,
    check_filesystem: bool = True,
) -> tuple[str, str]:
    """Validate mount point strictly stays inside allowed caller roots without symlinks.

    Returns (normalized_mount_point, matching_allowed_root).
    """
    if not raw_mount_point or not isinstance(raw_mount_point, str):
        raise HelperError("Mount point cannot be empty.")

    if any(ord(c) < 32 or ord(c) == 127 for c in raw_mount_point):
        raise HelperError("Mount point contains invalid control characters.")

    if raw_mount_point.startswith("~/"):
        expanded = os.path.join(user_home, raw_mount_point[2:])
    elif raw_mount_point == "~":
        expanded = user_home
    else:
        expanded = raw_mount_point

    if not os.path.isabs(expanded):
        raise HelperError("Mount point must be an absolute path.")

    # Reject explicit '..' traversal components before normalization.
    parts = [p for p in expanded.split("/") if p]
    if any(p == ".." for p in parts):
        raise HelperError("Mount point must not contain '..' path segments.")

    norm = os.path.normpath(expanded)
    roots = allowed_mount_roots(user_home, username)

    matched_root: str | None = None
    for root in roots:
        if norm == root:
            raise HelperError(
                f"Mount point must be a subfolder inside {root}, not {root} itself."
            )
        if norm.startswith(root + os.sep):
            matched_root = root
            break

    if matched_root is None:
        allowed_str = ", ".join(roots)
        raise HelperError(
            f"Mount point '{norm}' is outside allowed directories.",
            hint=f"Choose a folder inside one of: {allowed_str}",
        )

    rel = os.path.relpath(norm, matched_root)
    rel_parts = [p for p in rel.split(os.sep) if p and p != "."]
    if not rel_parts or len(rel_parts) > 3:
        raise HelperError("Mount point must be 1 to 3 levels inside the allowed mount folder.")

    if check_filesystem:
        # Ensure neither the root nor any existing intermediate/target segment is a symlink.
        current = matched_root
        if os.path.lexists(current):
            st = os.lstat(current)
            if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
                raise HelperError(f"Mount base path '{current}' is a symlink or not a directory.")

        for seg in rel_parts:
            current = os.path.join(current, seg)
            if os.path.lexists(current):
                st = os.lstat(current)
                if stat.S_ISLNK(st.st_mode):
                    raise HelperError(f"Refusing to mount through symlink '{current}'.")
                if not stat.S_ISDIR(st.st_mode):
                    raise HelperError(f"Mount point '{current}' exists and is not a directory.")

    return norm, matched_root


def parse_extra_options(extra: str) -> list[str]:
    """Validate user-supplied extra mount options against a strict allowlist."""
    if not extra or not extra.strip():
        return []

    validated: list[str] = []
    for raw_token in extra.split(","):
        token = raw_token.strip()
        if not token:
            continue
        if any(ord(c) < 32 or ord(c) == 127 or c.isspace() for c in token):
            raise HelperError(f"Invalid whitespace or control character in option '{token}'.")

        if "=" in token:
            key, val = token.split("=", 1)
            key = key.strip()
            val = val.strip()
            if key in _ALLOWED_EXTRA_ENUMS:
                if val not in _ALLOWED_EXTRA_ENUMS[key]:
                    allowed = ", ".join(sorted(_ALLOWED_EXTRA_ENUMS[key]))
                    raise HelperError(f"Invalid value '{val}' for '{key}' (allowed: {allowed}).")
                validated.append(f"{key}={val}")
            elif key in _ALLOWED_EXTRA_INTS:
                try:
                    num = int(val)
                except ValueError as exc:
                    raise HelperError(f"Option '{key}' requires an integer value.") from exc
                lo, hi = _ALLOWED_EXTRA_INTS[key]
                if not (lo <= num <= hi):
                    raise HelperError(f"Option '{key}={num}' out of safe range ({lo}..{hi}).")
                validated.append(f"{key}={num}")
            else:
                raise HelperError(
                    f"Mount option '{key}' is not permitted by security policy.",
                    hint="Only safe CIFS performance/compatibility options are allowed.",
                )
        else:
            if token not in _ALLOWED_EXTRA_BOOLS:
                raise HelperError(
                    f"Mount option '{token}' is not permitted by security policy.",
                    hint="Only safe CIFS flags (e.g. seal, nobrl, mfsymlinks, nodfs) are allowed.",
                )
            validated.append(token)

    return validated


def build_mount_options(
    *,
    caller_uid: int,
    caller_gid: int,
    creds_path: str | None,
    smb_version: str = "auto",
    security: str = "auto",
    noserverino: bool = True,
    soft: bool = True,
    read_only: bool = False,
    mfsymlinks: bool = False,
    extra_options: str = "",
) -> list[str]:
    """Build hardened mount.cifs -o option list."""
    if smb_version not in VALID_SMB_VERSIONS:
        raise HelperError(f"Unsupported SMB version '{smb_version}'.")
    if security not in VALID_SECURITY_MODES:
        raise HelperError(f"Unsupported security mode '{security}'.")

    opts: list[str] = [
        "nosuid",
        "nodev",
        f"uid={caller_uid}",
        f"gid={caller_gid}",
        "file_mode=0600",
        "dir_mode=0700",
        "iocharset=utf8",
    ]

    if security == "krb5":
        opts.append("sec=krb5")
        opts.append(f"cruid={caller_uid}")
    else:
        if creds_path:
            opts.append(f"credentials={creds_path}")
        if security != "auto":
            opts.append(f"sec={security}")

    if smb_version != "auto":
        opts.append(f"vers={smb_version}")

    if noserverino:
        opts.append("noserverino")
    if soft:
        opts.append("soft")
    if read_only:
        opts.append("ro")
    else:
        # Delegate authorization to real SMB/NTFS server ACLs so Windows folders
        # carrying DOS ATTR_READONLY (e.g. for desktop.ini custom icons) remain writable.
        opts.append("noperm")
    if mfsymlinks:
        opts.append("mfsymlinks")

    extras = parse_extra_options(extra_options)
    extra_keys = {o.split("=", 1)[0] for o in extras}
    if "echo_interval" not in extra_keys:
        opts.append("echo_interval=10")
    if soft and "closetimeo" not in extra_keys:
        opts.append("closetimeo=1")

    for item in extras:
        if item not in opts:
            opts.append(item)

    return opts


def _ensure_mount_dir(mount_point: str, root: str, uid: int, gid: int, user_home: str) -> None:
    """Safely create mountpoint directory hierarchy owned by the calling user."""
    if not os.path.exists(root):
        if root.startswith("/run/media/"):
            os.makedirs(root, mode=0o750, exist_ok=True)
        else:
            home = os.path.realpath(user_home)
            rel_root = os.path.relpath(root, home)
            if not rel_root.startswith(".."):
                cur = home
                for seg in rel_root.split(os.sep):
                    cur = os.path.join(cur, seg)
                    if not os.path.exists(cur):
                        os.mkdir(cur, 0o700)
                        os.chown(cur, uid, gid)
            else:
                os.makedirs(root, mode=0o700, exist_ok=True)
                os.chown(root, uid, gid)

    # Mark the managed mount root directory with .trackerignore so GNOME's
    # localsearch-3 / Tracker indexer never crawls mounted remote shares.
    if not root.startswith("/run/media/"):
        marker = os.path.join(root, ".trackerignore")
        try:
            if not os.path.lexists(marker):
                fd = os.open(marker, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                os.close(fd)
                os.chown(marker, uid, gid)
        except OSError:
            pass

    rel = os.path.relpath(mount_point, root)
    current = root
    for seg in rel.split(os.sep):
        current = os.path.join(current, seg)
        if not os.path.exists(current):
            os.mkdir(current, 0o700)
            os.chown(current, uid, gid)

    # Refuse to mount over a non-empty unmounted directory to protect local user files.
    if os.listdir(mount_point):
        raise HelperError(
            f"Mount folder '{mount_point}' is not empty.",
            hint="Choose an empty folder name or move existing files out first.",
        )


def _write_temp_credentials(username: str, password: str, domain: str) -> tuple[str, str]:
    """Write a 0600 mount.cifs credentials file inside a 0700 private directory."""
    for label, val in (("username", username), ("password", password), ("domain", domain)):
        if "\n" in val or "\r" in val or "\x00" in val:
            raise HelperError(f"Field '{label}' must not contain newlines or NUL bytes.")

    base_tmp = "/run" if os.path.isdir("/run") and os.access("/run", os.W_OK) else None
    tmp_dir = tempfile.mkdtemp(prefix="nautilus-smb-", dir=base_tmp)
    os.chmod(tmp_dir, 0o700)

    cred_path = os.path.join(tmp_dir, "credentials")
    fd = os.open(cred_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        lines = [f"username={username}", f"password={password}"]
        if domain:
            lines.append(f"domain={domain}")
        content = ("\n".join(lines) + "\n").encode("utf-8")
        os.write(fd, content)
    finally:
        os.close(fd)

    return tmp_dir, cred_path


def _shred_temp_credentials(tmp_dir: str, cred_path: str) -> None:
    """Overwrite and remove temporary credentials file and private directory."""
    try:
        if os.path.isfile(cred_path):
            size = os.path.getsize(cred_path)
            with open(cred_path, "r+b") as fh:
                fh.write(b"\x00" * max(size, 64))
                fh.flush()
                os.fsync(fh.fileno())
            os.unlink(cred_path)
    except OSError:
        try:
            os.unlink(cred_path)
        except OSError:
            pass
    try:
        os.rmdir(tmp_dir)
    except OSError:
        shutil.rmtree(tmp_dir, ignore_errors=True)


def parse_resolvectl_active_links(status_output: str) -> list[tuple[str, list[str], bool]]:
    """Parse `resolvectl status` into (iface, domains, is_default_route) tuples."""
    links: list[tuple[str, list[str], bool]] = []
    cur_iface: str | None = None
    cur_domains: list[str] = []
    cur_default = False
    cur_has_dns = False

    def flush() -> None:
        if cur_iface and cur_has_dns:
            links.append((cur_iface, list(cur_domains), cur_default))

    for raw_line in status_output.splitlines():
        line = raw_line.strip()
        m = re.match(r"^Link\s+\d+\s+\(([^)]+)\)", line)
        if m:
            flush()
            cur_iface = m.group(1).strip()
            cur_domains = []
            cur_default = False
            cur_has_dns = False
            continue
        if not cur_iface:
            continue
        if line.startswith("Current DNS Server:") or line.startswith("DNS Servers:"):
            cur_has_dns = True
        elif line.startswith("DNS Domain:"):
            dom_str = line.split(":", 1)[1].strip()
            cur_domains = [d for d in dom_str.split() if d]
        elif line.startswith("Default Route:"):
            cur_default = line.split(":", 1)[1].strip().lower() == "yes"

    flush()
    return links


def ensure_dns_search_domain(domain: str) -> str:
    """Ensure `domain` is configured as a DNS search domain on the active VPN/DNS link.

    This enables kernel key.dns_resolver to resolve short NetBIOS/unqualified server
    names returned by Windows DFS referrals (e.g. `FILESRV01` -> `filesrv01.corp.example.com`).
    """
    domain = domain.strip().rstrip(".")
    if not domain or not _DNS_DOMAIN_RE.match(domain):
        return ""

    resolvectl = shutil.which("resolvectl")
    if not resolvectl:
        return ""

    try:
        proc = subprocess.run(
            [resolvectl, "status"],
            capture_output=True,
            text=True,
            timeout=3,
            check=False,
        )
        if proc.returncode != 0:
            return ""

        links = parse_resolvectl_active_links(proc.stdout)
        if not links:
            return ""

        # Prefer VPN / default-route link with DNS configured.
        links.sort(
            key=lambda item: (
                item[2],
                item[0].startswith(("tun", "wg", "vpn", "ppp", "gp", "cscotun")),
                "~." in item[1],
            ),
            reverse=True,
        )
        iface, existing_domains, _ = links[0]
        if not _SAFE_IFACE_RE.match(iface):
            return ""

        existing_lower = {d.lower() for d in existing_domains}
        if domain.lower() in existing_lower:
            return f"DNS search domain '{domain}' already active on {iface}."

        new_domains = [*existing_domains, domain]
        set_proc = subprocess.run(
            [resolvectl, "domain", iface, *new_domains],
            capture_output=True,
            text=True,
            timeout=3,
            check=False,
        )
        if set_proc.returncode == 0:
            return f"Added DNS search domain '{domain}' to {iface} for DFS short-name referrals."
        return ""
    except OSError:
        return ""


def _recent_cifs_dmesg() -> str:
    """Fetch recent kernel CIFS messages to help diagnose mount failures."""
    try:
        proc = subprocess.run(
            ["journalctl", "-k", "-n", "25", "--no-pager", "-o", "cat"],
            capture_output=True,
            text=True,
            timeout=3,
            check=False,
        )
        text = proc.stdout if proc.returncode == 0 else ""
        if not text:
            proc2 = subprocess.run(
                ["dmesg", "--ctime"],
                capture_output=True,
                text=True,
                timeout=3,
                check=False,
            )
            text = proc2.stdout if proc2.returncode == 0 else ""
        lines = [
            ln.strip()
            for ln in text.splitlines()
            if any(k in ln.lower() for k in ("cifs", "smb", "dfs", "dns_resolver"))
        ]
        return "\n".join(lines[-8:])
    except OSError:
        return ""


def classify_mount_error(stderr: str, dmesg: str) -> str:
    """Turn cryptic mount.cifs errno messages into an actionable user hint."""
    combined = f"{stderr}\n{dmesg}".lower()
    if "error(13)" in combined or "permission denied" in combined or "status_logon_failure" in combined:
        return (
            "Authentication failed. Check your username, domain, and password. "
            "Try either username + domain (e.g. corp.example.com or DOMAIN), "
            "DOMAIN\\username, or your full UPN (e.g. user@example.com)."
        )
    if "error(2)" in combined or "no such file or directory" in combined or "bad_network_name" in combined:
        return (
            "Share name or path was not found on the server. Verify the share URL "
            "(for example smb://server.example.com/Share) and your access permissions."
        )
    if "error(115)" in combined or "error(113)" in combined or "could not resolve" in combined or "host is unreachable" in combined:
        return "Could not reach the SMB server. Check your network or VPN connection."
    if "error(112)" in combined or "error(95)" in combined or "host is down" in combined or "operation not supported" in combined:
        return "SMB protocol version mismatch. Open Advanced options and try SMB Version 3.0 or 2.1."
    if "error(126)" in combined or "required key not available" in combined:
        return "Kernel upcall key error. For Kerberos (krb5), run 'kinit' first; otherwise use NTLMSSP."
    if "error(16)" in combined or "device or resource busy" in combined:
        return "Target folder is already mounted or busy."
    return "Check the kernel details below or run Diagnostics to verify VPN, DNS, and cifs-utils."


def handle_mount(req: dict[str, Any], caller_pw: pwd.struct_passwd) -> dict[str, Any]:
    raw_url = str(req.get("url", ""))
    parsed = parse_smb_url(raw_url)
    mount_point, matched_root = validate_mount_point(
        str(req.get("mount_point", "")),
        caller_pw.pw_dir,
        caller_pw.pw_name,
        check_filesystem=True,
    )

    if is_mounted(mount_point):
        return {
            "ok": True,
            "already_mounted": True,
            "mount_point": mount_point,
            "unc": parsed.unc,
            "message": f"Already mounted at {mount_point}.",
        }

    security = str(req.get("security", "auto"))
    smb_version = str(req.get("smb_version", "auto"))
    noserverino = bool(req.get("noserverino", True))
    soft = bool(req.get("soft", True))
    read_only = bool(req.get("read_only", False))
    mfsymlinks = bool(req.get("mfsymlinks", False))
    auto_dns_search = bool(req.get("auto_dns_search", True))
    extra_options = str(req.get("extra_options", ""))

    raw_user = str(req.get("username", "")) or parsed.username
    raw_domain = str(req.get("domain", "")) or parsed.domain
    password = str(req.get("password", ""))

    if security != "krb5":
        username, domain = normalize_credentials(raw_user, raw_domain)
        if not username:
            raise HelperError("Username is required unless Kerberos (krb5) authentication is selected.")
    else:
        username, domain = "", ""

    mount_cifs = _find_binary("mount.cifs")

    dns_note = ""
    if auto_dns_search:
        search_domain = infer_dns_domain(parsed.host) or (
            raw_domain if "." in raw_domain else ""
        )
        if search_domain:
            dns_note = ensure_dns_search_domain(search_domain)

    _ensure_mount_dir(mount_point, matched_root, caller_pw.pw_uid, caller_pw.pw_gid, caller_pw.pw_dir)

    tmp_dir: str | None = None
    cred_path: str | None = None
    try:
        if security != "krb5":
            tmp_dir, cred_path = _write_temp_credentials(username, password, domain)

        opts = build_mount_options(
            caller_uid=caller_pw.pw_uid,
            caller_gid=caller_pw.pw_gid,
            creds_path=cred_path,
            smb_version=smb_version,
            security=security,
            noserverino=noserverino,
            soft=soft,
            read_only=read_only,
            mfsymlinks=mfsymlinks,
            extra_options=extra_options,
        )

        cmd = [mount_cifs, parsed.unc, mount_point, "-o", ",".join(opts)]
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=25,
            check=False,
        )

        if proc.returncode != 0:
            stderr = (proc.stderr or proc.stdout or f"mount.cifs exited with code {proc.returncode}").strip()
            dmesg = _recent_cifs_dmesg()
            hint = classify_mount_error(stderr, dmesg)
            raise HelperError(stderr, hint=hint, dmesg=dmesg)

        return {
            "ok": True,
            "already_mounted": False,
            "mount_point": mount_point,
            "unc": parsed.unc,
            "dns_note": dns_note,
            "message": f"Mounted {parsed.unc} at {mount_point}",
        }
    finally:
        if tmp_dir and cred_path:
            _shred_temp_credentials(tmp_dir, cred_path)


def handle_umount(req: dict[str, Any], caller_pw: pwd.struct_passwd) -> dict[str, Any]:
    mount_point, _ = validate_mount_point(
        str(req.get("mount_point", "")),
        caller_pw.pw_dir,
        caller_pw.pw_name,
        check_filesystem=False,
    )
    lazy = bool(req.get("lazy", False))
    remove_dir = bool(req.get("remove_dir", True))

    mounts = list_cifs_mounts()
    targets = get_unmount_order(mount_point, mounts=mounts)
    if not targets:
        return {
            "ok": True,
            "mount_point": mount_point,
            "unmounted": [],
            "message": f"{mount_point} is not mounted.",
        }

    umount_bin = _find_binary("umount")
    unmounted: list[str] = []

    for m in targets:
        cmd = [umount_bin]
        if lazy:
            cmd.append("-l")
        cmd.append(m.mount_point)
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=15, check=False)
        if proc.returncode != 0:
            err = (proc.stderr or proc.stdout or f"umount exited with {proc.returncode}").strip()
            hint = (
                "A file or terminal may still be open inside this share. "
                "Close open files or use Force Disconnect (lazy unmount)."
                if not lazy
                else "Failed to detach mount point."
            )
            raise HelperError(f"Failed to unmount {m.mount_point}: {err}", hint=hint)
        unmounted.append(m.mount_point)

    if remove_dir and not lazy:
        try:
            if os.path.isdir(mount_point) and not os.path.islink(mount_point) and not os.listdir(mount_point):
                os.rmdir(mount_point)
        except OSError:
            pass

    return {
        "ok": True,
        "mount_point": mount_point,
        "unmounted": unmounted,
        "message": f"Disconnected {mount_point} ({len(unmounted)} mount(s) closed).",
    }


def _get_caller_passwd() -> pwd.struct_passwd:
    pkexec_uid = os.environ.get("PKEXEC_UID")
    if not pkexec_uid:
        raise HelperError(
            "Helper must be invoked via pkexec.",
            hint="Do not run the helper directly; use the Nautilus SMB GUI or pkexec.",
        )
    try:
        uid = int(pkexec_uid)
    except ValueError as exc:
        raise HelperError("Invalid PKEXEC_UID environment variable.") from exc
    if uid <= 0:
        raise HelperError("Refusing to run mount helper on behalf of uid 0.")
    try:
        return pwd.getpwuid(uid)
    except KeyError as exc:
        raise HelperError(f"Unknown calling user UID {uid}.") from exc


def process_request(req: dict[str, Any], caller_pw: pwd.struct_passwd) -> dict[str, Any]:
    action = str(req.get("action", "")).strip()
    if action == "mount":
        return handle_mount(req, caller_pw)
    if action == "umount":
        return handle_umount(req, caller_pw)
    raise HelperError(f"Unsupported helper action '{action}'.")


def main(forced_action: str | None = None) -> int:
    try:
        caller_pw = _get_caller_passwd()
        raw = sys.stdin.read()
        if not raw.strip():
            raise HelperError("Empty JSON request on stdin.")
        try:
            req = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise HelperError(f"Malformed JSON request: {exc}") from exc
        if not isinstance(req, dict):
            raise HelperError("Request payload must be a JSON object.")

        if forced_action is not None:
            if req.get("action") not in (None, "", forced_action):
                raise HelperError(f"This helper only permits the '{forced_action}' action.")
            req["action"] = forced_action

        result = process_request(req, caller_pw)
        sys.stdout.write(json.dumps(result) + "\n")
        return 0
    except HelperError as exc:
        sys.stdout.write(
            json.dumps(
                {
                    "ok": False,
                    "error": exc.message,
                    "hint": exc.hint,
                    "dmesg": exc.dmesg,
                }
            )
            + "\n"
        )
        return 1
    except ValueError as exc:
        sys.stdout.write(
            json.dumps({"ok": False, "error": str(exc), "hint": "", "dmesg": ""}) + "\n"
        )
        return 1
    except Exception as exc:  # pragma: no cover - defensive catch
        sys.stdout.write(
            json.dumps(
                {
                    "ok": False,
                    "error": f"Unexpected helper error: {exc}",
                    "hint": "",
                    "dmesg": "",
                }
            )
            + "\n"
        )
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
