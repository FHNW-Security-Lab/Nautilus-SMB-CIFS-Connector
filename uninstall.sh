#!/usr/bin/env bash
set -euo pipefail

PURGE=false
for arg in "$@"; do
    case "$arg" in
        --purge) PURGE=true ;;
        -h|--help)
            echo "Usage: ./uninstall.sh [--purge]"
            echo "  --purge   Also delete saved server profiles in ~/.config/nautilus-smb"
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

echo "==> Stopping and disabling auto-connect user service..."
run_as_target_user "systemctl --user disable --now nautilus-smb-automount.service" >/dev/null 2>&1 || true
rm -f "$TARGET_HOME/.config/systemd/user/nautilus-smb-automount.service"
run_as_target_user "systemctl --user daemon-reload" >/dev/null 2>&1 || true

echo "==> Removing system files..."
run_root rm -rf /usr/local/lib/nautilus-smb
run_root rm -f /usr/local/libexec/nautilus-smb-helper
run_root rm -f /usr/local/libexec/nautilus-smb-umount-helper
run_root rm -f /usr/local/bin/nautilus-smb-gui
run_root rm -f /usr/local/bin/nautilus-smb-automount
run_root rm -f /usr/share/polkit-1/actions/io.github.nautilus_smb.policy
run_root rm -f /etc/polkit-1/rules.d/49-nautilus-smb.rules
run_root rm -f /usr/lib/systemd/system-sleep/nautilus-smb

echo "==> Removing Nautilus extension and desktop entry..."
rm -f "$TARGET_HOME/.local/share/nautilus-python/extensions/nautilus_smb_extension.py"
rm -f "$TARGET_HOME/.local/share/applications/io.github.nautilus_smb.desktop"

if [[ "$PURGE" == true ]]; then
    echo "==> Purging ~/.config/nautilus-smb..."
    rm -rf "$TARGET_HOME/.config/nautilus-smb"
fi

run_as_target_user "nautilus -q" >/dev/null 2>&1 || true

echo "Uninstall complete."
