# Nautilus SMB / DFS Share Manager

A **GNOME Files (Nautilus 4.x) plugin**, native **GTK4 / Libadwaita graphical login & share manager**, and **zero-load event-driven auto-connect service** for reliably mounting Windows Active Directory **SMB / CIFS + DFS** shares on Linux.

## Why Nautilus Fails on Enterprise SMB / DFS Subfolders

When opening an SMB share (`smb://server.example.com/Share`) directly in GNOME Files (Nautilus), it uses **GVFS (`gvfsd-smb` / `libsmbclient`)**:

1. **Top-level login works**, because the DFS namespace root lists link directories directly.
2. **Navigating deeper fails**, because subfolders inside a Windows DFS namespace are **DFS referrals** pointing to multiple backend SMB/CIFS file servers (and nested DFS links). `gvfsd-smb` / `libsmbclient` often fails to follow multi-hop DFS referrals or forward credentials across target servers.
3. **VPN short-hostname referrals**: On VPN connections that do not push an Active Directory search domain, DFS referrals returning short NetBIOS hostnames (e.g. `FILESRV01` instead of `filesrv01.corp.example.com`) fail kernel DNS lookups unless the parent DNS search domain is configured.

## Features

- **Kernel CIFS/SMB3 Mounting (`mount -t cifs`)**: Native multi-hop Windows DFS referral chasing with `noserverino` (prevents cross-server inode collisions), `iocharset=utf8`, and `soft` + `echo_interval=10` (fast dead-link detection).
- **Single Clean Sidebar Mount (No 100 DFS Mounts, No Bookmarks, Passwordless Eject)**:
  - The kernel CIFS/DFS tree mounts at `~/.local/share/nautilus-smb/mounts/<id>` (hidden from GLib's sidebar list so 100+ kernel DFS subfolder mounts never clutter Files).
  - A user-owned `bindfs` (FUSE3) view mounts at `~/Network/<Name>`, showing **only the 1 main mount** in Nautilus's sidebar (without touching `~/.config/gtk-3.0/bookmarks`) — and clicking Nautilus's native eject button (`▲`) unmounts cleanly **without superuser**, while the background daemon silently cleans up the hidden CIFS backing mount.
- **Multiple Servers & Per-Server Credentials**: Store as many SMB/DFS servers as you want. Every server keeps its own address, mount folder, username/domain, SMB options, and encrypted password in **GNOME Keyring** (`libsecret`). No server addresses are pre-stored.
- **Silent, Zero-Load Event-Driven Auto-Connect & Clean Offline Detach**:
  - Runs as a lightweight systemd user service (`nautilus-smb-automount.service`) with **no polling timer** (0% CPU while idle).
  - Wakes only on real OS events: NetworkManager link/device changes, `systemd-resolved` DNS/VPN updates, GIO netlink changes, wake from suspend (`logind`), or profile edits (`inotify`).
  - **Suspend / lid-close safe**: Places `.trackerignore` inside managed mount parent directories so GNOME's file indexer (`localsearch-3`) never crawls remote FUSE shares, holds a `systemd-logind` `sleep` delay inhibitor to cleanly detach `bindfs` + CIFS mounts before suspend, ships a failsafe `/usr/lib/systemd/system-sleep/nautilus-smb` hook, and silently reconnects after wake.
  - **Leaving VPN or any server outage**: Detects unreachability within seconds on network/VPN/DNS/resume events (plus a lightweight 30s health check only while mounted to catch silent server reboots, expired VPN sessions, or firewall drops) and cleanly lazy-unmounts (`umount -l`) the root and all nested DFS submounts, removes the offline folder shortcut, and stops kernel `cifsd` reconnect loops — so Nautilus, VS Code, and file dialogs never slow down or hang.
  - **Returning to VPN / server recovery**: Zero timers and 0% CPU when off-VPN (DNS unresolvable), waking immediately on the next network/VPN event to reconnect silently; if DNS still resolves during a server reboot, uses a gentle exponential backoff (`15s → 120s`) until the server comes back.
  - Halts retries on authentication errors until credentials are updated (preventing Active Directory account lockouts), and respects manual disconnects.
- **Automatic DFS Short-Hostname DNS Fix**: Optionally appends the server's parent DNS search domain to the active VPN/DNS link via `resolvectl` while preserving existing routing domains (`~.`).
- **Recursive DFS Unmount**: Unmounts kernel-created nested DFS submounts deepest-first so disconnecting never fails with `target is busy` (with optional Force Disconnect).
- **Native Nautilus 4.x Integration**:
  - Right-click **any `smb://` share or folder** in Files → **Mount via Kernel CIFS (Fixes DFS Subfolders)…**
  - Right-click anywhere in Files → **SMB / DFS Shares** (quick-connect saved servers, Add Server, Share Manager, Diagnostics)
  - Right-click any mounted CIFS folder → **Disconnect SMB Share**
  - Right-click → **Properties** inside any mounted share to view the **resolved DFS backend server**, SMB version, and mount root.
  - Exposes one clean user-owned `bindfs` mount at `~/Network/<ShareName>` over the hidden `~/.local/share/nautilus-smb/mounts/<id>` CIFS mount (accessible by Snap/Flatpak apps as well as native apps) with passwordless eject and without adding sidebar bookmarks or dozens of DFS drive icons.

## Security Model

- The privileged mount helper (`/usr/libexec/nautilus-smb-helper`) runs via `pkexec` in Python isolated mode (`-I`) from root-owned system packages; a separate dedicated unmount helper (`/usr/libexec/nautilus-smb-umount-helper`, Polkit `allow_active=yes`) allows any local active user to disconnect their **own** CIFS/DFS mounts without superuser prompts, while refusing any non-unmount action.
- Credentials are never passed on the command line or stored in plaintext config files; they are piped over `stdin` to a `0600` temp file inside a `0700` directory, then overwritten and unlinked immediately after `mount.cifs`.
- Mount paths are strictly restricted to caller-owned folders under `~/Network/`, `~/SMB/`, `~/.local/share/nautilus-smb/mounts/`, or `/run/media/<user>/` with symlink rejection and non-empty directory protection.
- Mount options are enforced against a strict allowlist with `nosuid,nodev,file_mode=0600,dir_mode=0700`.

## Installation

### Option A: Download & Install the Pre-Built `.deb` Package (Recommended)

Download the latest `.deb` package from the [GitHub Releases](https://github.com/FHNW-Security-Lab/Nautilus-SMB-CIFS-Connector/releases/latest) page, or fetch and install `v0.1.0` directly from the terminal:

```bash
curl -LO https://github.com/FHNW-Security-Lab/Nautilus-SMB-CIFS-Connector/releases/download/v0.1.0/nautilus-smb_0.1.0_all.deb
sudo apt install ./nautilus-smb_0.1.0_all.deb
```

`apt` automatically installs all required dependencies (`cifs-utils`, `keyutils`, `bindfs`, `python3-nautilus`, GTK4/Libadwaita, and `libsecret`), enables the event-driven background auto-connect user service, and reloads Files (Nautilus).

To upgrade later, download the newer `.deb` and run `sudo apt install ./nautilus-smb_<version>_all.deb`.  
To uninstall cleanly anytime:

```bash
sudo apt remove nautilus-smb
```

### Option B: Build the `.deb` Package from Source

```bash
git clone https://github.com/FHNW-Security-Lab/Nautilus-SMB-CIFS-Connector.git
cd Nautilus-SMB-CIFS-Connector
./build-deb.sh
sudo apt install ./dist/nautilus-smb_0.1.0_all.deb
```

### Option C: Install Directly from Source

```bash
chmod +x install.sh uninstall.sh
./install.sh
```

Options:
- `./install.sh --require-admin-prompt` — Do not install the scoped Polkit mount rule; prompt for a local admin password per mount session (disconnecting your own shares still works without superuser).
- `./install.sh --no-automount` — Install only the Nautilus extension and GUI without the background auto-connect service.
- `./install.sh --skip-apt` — Skip automatic `apt-get` installation of `cifs-utils`, `keyutils`, `bindfs`, and `python3-nautilus`.

## Usage

1. Launch **SMB / DFS Share Manager** from your GNOME Applications menu (or run `nautilus-smb-gui`), **or** right-click inside Files (Nautilus) → **SMB / DFS Shares** → **Add SMB / DFS Server…**.
2. Enter your share address (e.g. `smb://server.example.com/Share`, `//server.example.com/Share`, or `\\server.example.com\Share`) and your credentials:
   - **Username** + **Domain** (e.g. `corp.example.com` or `CORP`)
   - Or `CORP\username`
   - Or full UPN (`user@example.com`, domain omitted automatically)
   - Or switch **Authentication** to **Kerberos SSO Ticket (`krb5`)**.
3. Leave **Remember password in GNOME Keyring** and **Auto-connect when available** enabled, then click **Connect** (or **Save** if currently offline).
4. Add additional servers anytime with the **+** button.

## Troubleshooting

- Click the gear icon (**Run Diagnostics**) in the Share Manager (or run `nautilus-smb-gui --diagnostics`) to check `cifs-utils`, `keyutils`, Polkit helper, DNS resolution, port 445, and short-hostname DFS lookup.
- Check background auto-connect logs with:
  ```bash
  journalctl --user -u nautilus-smb-automount.service -n 50 --no-pager
  ```
- Run a single synchronous auto-connect check manually with:
  ```bash
  nautilus-smb-automount --once --verbose
  ```

## Running Tests

```bash
PYTHONPATH=src python3 -m unittest discover -s tests -v
```

## Uninstall

```bash
./uninstall.sh          # keeps saved profiles in ~/.config/nautilus-smb
./uninstall.sh --purge  # also removes saved profiles
```
