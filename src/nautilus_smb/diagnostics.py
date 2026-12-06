"""System and network diagnostics for SMB/CIFS + DFS mounting."""

from __future__ import annotations

import os
from pathlib import Path
import shutil
import socket
import subprocess

from . import HELPER_SEARCH_PATHS, POLICY_PATH, resolve_helper_path
from .models import DiagnosticItem, infer_dns_domain, parse_smb_url


def _which_any(*names: str) -> str | None:
    extra_dirs = ("/sbin", "/usr/sbin", "/usr/local/sbin")
    for name in names:
        found = shutil.which(name)
        if found:
            return found
        for directory in extra_dirs:
            candidate = os.path.join(directory, name)
            if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
                return candidate
    return None


def check_cifs_utils() -> DiagnosticItem:
    mount_cifs = _which_any("mount.cifs")
    if mount_cifs:
        return DiagnosticItem(
            title="cifs-utils (mount.cifs)",
            status="ok",
            detail=f"Installed at {mount_cifs}",
        )
    return DiagnosticItem(
        title="cifs-utils (mount.cifs)",
        status="error",
        detail="Not installed. Run: sudo apt install cifs-utils (or ./install.sh)",
    )


def check_keyutils_dfs() -> DiagnosticItem:
    resolver = _which_any("key.dns_resolver")
    req_key_conf = Path("/etc/request-key.conf")
    has_rule = False
    if req_key_conf.exists():
        content = req_key_conf.read_text(encoding="utf-8", errors="replace")
        has_rule = "dns_resolver" in content and "key.dns_resolver" in content

    if resolver and has_rule:
        return DiagnosticItem(
            title="DFS DNS upcall (keyutils)",
            status="ok",
            detail=f"Configured via {resolver} in /etc/request-key.conf",
        )
    return DiagnosticItem(
        title="DFS DNS upcall (keyutils)",
        status="error",
        detail="Missing key.dns_resolver or /etc/request-key.conf dns_resolver entry. Install keyutils.",
    )


def check_helper_installation() -> DiagnosticItem:
    helper_path = resolve_helper_path()
    helper_ok = os.path.isfile(helper_path) and os.access(helper_path, os.X_OK)
    policy_ok = os.path.isfile(POLICY_PATH)
    if helper_ok and policy_ok:
        return DiagnosticItem(
            title="Polkit mount helper",
            status="ok",
            detail=f"Installed at {helper_path}",
        )
    missing = []
    if not helper_ok:
        missing.append(" or ".join(HELPER_SEARCH_PATHS))
    if not policy_ok:
        missing.append(POLICY_PATH)
    return DiagnosticItem(
        title="Polkit mount helper",
        status="error",
        detail=f"Missing {', '.join(missing)}. Install the .deb package or run ./install.sh.",
    )


def check_dns_and_port(url: str, timeout: float = 2.5) -> list[DiagnosticItem]:
    items: list[DiagnosticItem] = []
    try:
        parsed = parse_smb_url(url)
    except ValueError as exc:
        return [DiagnosticItem(title="SMB URL", status="error", detail=str(exc))]

    host = parsed.host
    canonical = host
    ips: list[str] = []

    try:
        infos = socket.getaddrinfo(host, 445, type=socket.SOCK_STREAM, flags=socket.AI_CANONNAME)
        ips = sorted({info[4][0] for info in infos})
        for info in infos:
            if info[3]:
                canonical = info[3]
                break
        extra = f" (CNAME: {canonical})" if canonical.lower() != host.lower() else ""
        items.append(
            DiagnosticItem(
                title=f"DNS lookup ({host})",
                status="ok",
                detail=f"Resolved to {', '.join(ips)}{extra}",
            )
        )
    except OSError as exc:
        items.append(
            DiagnosticItem(
                title=f"DNS lookup ({host})",
                status="error",
                detail=f"Could not resolve '{host}' ({exc}). Is your VPN connected?",
            )
        )
        return items

    # Check TCP port 445 reachability.
    sock_err: str | None = None
    connected_ip: str | None = None
    for ip in ips[:2]:
        try:
            with socket.create_connection((ip, 445), timeout=timeout):
                connected_ip = ip
                break
        except OSError as exc:
            sock_err = str(exc)

    if connected_ip:
        items.append(
            DiagnosticItem(
                title="SMB port 445 reachability",
                status="ok",
                detail=f"TCP 445 reachable on {connected_ip}",
            )
        )
    else:
        items.append(
            DiagnosticItem(
                title="SMB port 445 reachability",
                status="error",
                detail=f"Cannot connect to port 445 ({sock_err}). Check VPN or firewall.",
            )
        )

    # Test short-hostname DNS resolution for DFS referrals (e.g. filesrv01 vs filesrv01.corp.example.com).
    short_name = canonical.split(".", 1)[0]
    parent_domain = infer_dns_domain(canonical) or infer_dns_domain(host)
    if parent_domain and short_name and short_name != canonical:
        short_resolves = False
        try:
            socket.getaddrinfo(short_name, None)
            short_resolves = True
        except OSError:
            short_resolves = False

        if short_resolves:
            items.append(
                DiagnosticItem(
                    title="DFS short-hostname resolution",
                    status="ok",
                    detail=f"Short name '{short_name}' resolves cleanly (DNS search domain active).",
                )
            )
        else:
            items.append(
                DiagnosticItem(
                    title="DFS short-hostname resolution",
                    status="warn",
                    detail=(
                        f"Short hostname '{short_name}' does not resolve without '.{parent_domain}'. "
                        "Keep 'Auto-configure DNS search domain' enabled so kernel DFS referrals "
                        "pointing to short server names work seamlessly."
                    ),
                )
            )

    # Check key.dns_resolver debug lookup if installed.
    resolver = _which_any("key.dns_resolver")
    if resolver:
        try:
            proc = subprocess.run(
                [resolver, "-D", host, ""],
                capture_output=True,
                text=True,
                timeout=3,
                check=False,
            )
            if proc.returncode == 0:
                items.append(
                    DiagnosticItem(
                        title="Kernel key.dns_resolver test",
                        status="ok",
                        detail=f"key.dns_resolver successfully resolved {host}",
                    )
                )
            else:
                items.append(
                    DiagnosticItem(
                        title="Kernel key.dns_resolver test",
                        status="warn",
                        detail=(proc.stderr or proc.stdout or f"exit {proc.returncode}").strip(),
                    )
                )
        except OSError:
            pass

    return items


def check_bindfs() -> DiagnosticItem:
    bindfs = _which_any("bindfs")
    fusermount = _which_any("fusermount3", "fusermount")
    if bindfs and fusermount:
        return DiagnosticItem(
            title="Single-mount view (bindfs + fuse3)",
            status="ok",
            detail=f"Installed ({bindfs}): shows 1 clean mount in Files sidebar and enables passwordless eject.",
        )
    return DiagnosticItem(
        title="Single-mount view (bindfs + fuse3)",
        status="warn",
        detail="bindfs not installed. Install with: sudo apt install bindfs (or install the .deb package).",
    )


def run_diagnostics(url: str) -> list[DiagnosticItem]:
    """Run full environment + network diagnostics for a share URL."""
    results = [
        check_cifs_utils(),
        check_bindfs(),
        check_keyutils_dfs(),
        check_helper_installation(),
    ]
    if url.strip():
        results.extend(check_dns_and_port(url))
    return results
