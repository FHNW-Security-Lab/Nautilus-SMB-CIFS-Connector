#!/usr/bin/env bash
set -euo pipefail

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REQUIRE_ADMIN_PROMPT=false
ENABLE_AUTOMOUNT=true
SKIP_APT=false

for arg in "$@"; do
    case "$arg" in
        --require-admin-prompt)
            REQUIRE_ADMIN_PROMPT=true
            ;;
        --no-automount)
            ENABLE_AUTOMOUNT=false
            ;;
        --skip-apt)
            SKIP_APT=true
            ;;
        -h|--help)
            cat <<'EOF'
Usage: ./install.sh [OPTIONS]

Installs Nautilus SMB/DFS Share Manager:
  - System dependencies: cifs-utils, keyutils, python3-nautilus
  - Python library in /usr/local/lib/nautilus-smb (root-owned for pkexec safety)
  - Privileged mount helper in /usr/local/libexec/nautilus-smb-helper
  - Polkit policy + scoped rule for silent background auto-connect
  - GUI launcher (/usr/local/bin/nautilus-smb-gui) + GNOME desktop entry
  - Event-driven silent auto-connect service (nautilus-smb-automount.service)
  - Nautilus 4.x extension in ~/.local/share/nautilus-python/extensions/

Options:
  --require-admin-prompt  Do not install the scoped Polkit rule; prompt for a local
                          admin password on each mount session (note: disables silent
                          background auto-connect when the session isn't pre-authorized).
  --no-automount          Do not install or enable the background auto-connect service.
  --skip-apt              Skip apt-get dependency installation.
  -h, --help              Show this help message.
EOF
            exit 0
            ;;
        *)
            echo "Unknown option: $arg" >&2
            exit 2
            ;;
    esac
done

TARGET_USER="${SUDO_USER:-$USER}"
TARGET_HOME="$(getent passwd "$TARGET_USER" | cut -d: -f6)"
TARGET_UID="$(id -u "$TARGET_USER")"
if [[ -z "$TARGET_HOME" || ! -d "$TARGET_HOME" ]]; then
    echo "Could not determine home directory for user '$TARGET_USER'." >&2
    exit 1
fi

run_root() {
    if [[ $EUID -eq 0 ]]; then
        "$@"
    else
        sudo "$@"
    fi
}

run_as_target_user() {
    if [[ $EUID -eq 0 && -n "${SUDO_USER:-}" ]]; then
        su - "$TARGET_USER" -c "XDG_RUNTIME_DIR=/run/user/$TARGET_UID DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$TARGET_UID/bus $*"
    else
        eval "$*"
    fi
}

echo "==> Installing Nautilus SMB/DFS Share Manager for user: $TARGET_USER"

if [[ "$SKIP_APT" == false ]]; then
    MISSING_PKGS=()
    for pkg in cifs-utils keyutils bindfs python3-nautilus; do
        if ! dpkg -s "$pkg" >/dev/null 2>&1; then
            MISSING_PKGS+=("$pkg")
        fi
    done

    if [[ ${#MISSING_PKGS[@]} -gt 0 ]]; then
        echo "==> Installing required packages via apt: ${MISSING_PKGS[*]}"
        run_root apt-get update
        run_root apt-get install -y "${MISSING_PKGS[@]}"
    else
        echo "==> Required apt packages (cifs-utils, keyutils, bindfs, python3-nautilus) already installed."
    fi
fi

echo "==> Installing Python package to /usr/local/lib/nautilus-smb"
run_root rm -rf /usr/local/lib/nautilus-smb
run_root install -d -m 0755 /usr/local/lib/nautilus-smb
run_root cp -r "$REPO_DIR/src/nautilus_smb" /usr/local/lib/nautilus-smb/
run_root chown -R root:root /usr/local/lib/nautilus-smb
run_root chmod -R a+rX,go-w /usr/local/lib/nautilus-smb

echo "==> Installing hardened Polkit mount & passwordless unmount helpers to /usr/local/libexec"
run_root install -d -m 0755 /usr/local/libexec
HELPER_TMP="$(mktemp)"
cat >"$HELPER_TMP" <<'EOF'
#!/usr/bin/python3 -I
import sys
sys.path.insert(0, "/usr/local/lib/nautilus-smb")
from nautilus_smb.helper import main
raise SystemExit(main())
EOF
run_root install -m 0755 -o root -g root "$HELPER_TMP" /usr/local/libexec/nautilus-smb-helper
rm -f "$HELPER_TMP"

UMOUNT_TMP="$(mktemp)"
cat >"$UMOUNT_TMP" <<'EOF'
#!/usr/bin/python3 -I
import sys
sys.path.insert(0, "/usr/local/lib/nautilus-smb")
from nautilus_smb.helper import main
raise SystemExit(main(forced_action="umount"))
EOF
run_root install -m 0755 -o root -g root "$UMOUNT_TMP" /usr/local/libexec/nautilus-smb-umount-helper
rm -f "$UMOUNT_TMP"

echo "==> Installing GUI and auto-connect launchers to /usr/local/bin"
GUI_TMP="$(mktemp)"
cat >"$GUI_TMP" <<'EOF'
#!/usr/bin/python3
import sys
sys.path.insert(0, "/usr/local/lib/nautilus-smb")
from nautilus_smb.cli import main
raise SystemExit(main())
EOF
run_root install -m 0755 -o root -g root "$GUI_TMP" /usr/local/bin/nautilus-smb-gui
rm -f "$GUI_TMP"

DAEMON_TMP="$(mktemp)"
cat >"$DAEMON_TMP" <<'EOF'
#!/usr/bin/python3
import sys
sys.path.insert(0, "/usr/local/lib/nautilus-smb")
from nautilus_smb.daemon import main
raise SystemExit(main())
EOF
run_root install -m 0755 -o root -g root "$DAEMON_TMP" /usr/local/bin/nautilus-smb-automount
rm -f "$DAEMON_TMP"

echo "==> Installing Polkit policy"
POLICY_TMP="$(mktemp)"
sed 's|@LIBEXECDIR@|/usr/local/libexec|g' "$REPO_DIR/data/io.github.nautilus_smb.policy.in" >"$POLICY_TMP"
run_root install -m 0644 -o root -g root \
    "$POLICY_TMP" \
    /usr/share/polkit-1/actions/io.github.nautilus_smb.policy
rm -f "$POLICY_TMP"

if [[ "$REQUIRE_ADMIN_PROMPT" == false ]]; then
    echo "==> Installing scoped Polkit rule for silent auto-connect (sudo group)"
    run_root install -d -m 0755 /etc/polkit-1/rules.d
    run_root install -m 0644 -o root -g root \
        "$REPO_DIR/data/49-nautilus-smb.rules.in" \
        /etc/polkit-1/rules.d/49-nautilus-smb.rules
else
    run_root rm -f /etc/polkit-1/rules.d/49-nautilus-smb.rules
fi

echo "==> Installing systemd sleep failsafe hook to /usr/lib/systemd/system-sleep/nautilus-smb"
run_root install -d -m 0755 /usr/lib/systemd/system-sleep
run_root install -m 0755 -o root -g root \
    "$REPO_DIR/data/nautilus-smb-sleep.sh.in" \
    /usr/lib/systemd/system-sleep/nautilus-smb

EXT_DIR="$TARGET_HOME/.local/share/nautilus-python/extensions"
APP_DIR="$TARGET_HOME/.local/share/applications"
SYSTEMD_USER_DIR="$TARGET_HOME/.config/systemd/user"

echo "==> Installing Nautilus extension and desktop entry"
mkdir -p "$EXT_DIR" "$APP_DIR"
install -m 0644 "$REPO_DIR/extension/nautilus_smb_extension.py" "$EXT_DIR/nautilus_smb_extension.py"
sed 's|@BINDIR@|/usr/local/bin|g' "$REPO_DIR/data/io.github.nautilus_smb.desktop.in" \
    >"$APP_DIR/io.github.nautilus_smb.desktop"
chmod 0644 "$APP_DIR/io.github.nautilus_smb.desktop"

if [[ "$ENABLE_AUTOMOUNT" == true ]]; then
    echo "==> Installing silent event-driven auto-connect systemd user service"
    mkdir -p "$SYSTEMD_USER_DIR"
    sed 's|@BINDIR@|/usr/local/bin|g' "$REPO_DIR/data/nautilus-smb-automount.service.in" \
        >"$SYSTEMD_USER_DIR/nautilus-smb-automount.service"
    chmod 0644 "$SYSTEMD_USER_DIR/nautilus-smb-automount.service"
fi

if [[ $EUID -eq 0 && -n "${SUDO_USER:-}" ]]; then
    TARGET_GROUP="$(id -gn "$TARGET_USER")"
    chown -R "$TARGET_USER:$TARGET_GROUP" "$EXT_DIR" "$APP_DIR/io.github.nautilus_smb.desktop"
    if [[ "$ENABLE_AUTOMOUNT" == true ]]; then
        chown -R "$TARGET_USER:$TARGET_GROUP" "$SYSTEMD_USER_DIR/nautilus-smb-automount.service"
    fi
fi

if command -v update-desktop-database >/dev/null 2>&1; then
    update-desktop-database "$APP_DIR" >/dev/null 2>&1 || true
fi

if [[ "$ENABLE_AUTOMOUNT" == true ]]; then
    echo "==> Enabling and restarting nautilus-smb-automount.service..."
    run_as_target_user "systemctl --user daemon-reload && systemctl --user enable nautilus-smb-automount.service && systemctl --user restart nautilus-smb-automount.service" >/dev/null 2>&1 || true
fi

echo "==> Reloading Nautilus so the plugin activates..."
run_as_target_user "nautilus -q" >/dev/null 2>&1 || true

cat <<'EOF'

Installation complete!

How to use:
  1. Open "SMB / DFS Share Manager" from your GNOME app launcher
     (or run `nautilus-smb-gui`), OR right-click inside Files (Nautilus) ->
     "SMB / DFS Shares" -> "Add SMB / DFS Server…".
  2. Enter your SMB share address (e.g. smb://server.example.com/Share) and
     credentials, leave "Remember password" and "Auto-connect when available"
     enabled, and click Connect.
  3. You can add as many servers as you like with separate credentials per server.
     When a server is unreachable (e.g. VPN off), the background service stays
     silent with zero polling and mounts automatically as soon as the network or
     VPN brings the server back into reach.
EOF
