#!/usr/bin/env bash
set -euo pipefail

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PKG_NAME="nautilus-smb"
VERSION="$(sed -n 's/^version = "\([^"]*\)"/\1/p' "$REPO_DIR/pyproject.toml" | head -n 1)"
if [[ -z "$VERSION" ]]; then
    echo "Could not determine version from pyproject.toml" >&2
    exit 1
fi

OUT_DIR="${1:-$REPO_DIR/dist}"
mkdir -p "$OUT_DIR"
OUT_DEB="$OUT_DIR/${PKG_NAME}_${VERSION}_all.deb"

STAGE_DIR="$(mktemp -d)"
trap 'rm -rf "$STAGE_DIR"' EXIT

echo "==> Staging ${PKG_NAME} ${VERSION}..."

# Standard Debian FHS directories.
install -d -m 0755 \
    "$STAGE_DIR/DEBIAN" \
    "$STAGE_DIR/usr/bin" \
    "$STAGE_DIR/usr/libexec" \
    "$STAGE_DIR/usr/lib/python3/dist-packages/nautilus_smb" \
    "$STAGE_DIR/usr/lib/systemd/system-sleep" \
    "$STAGE_DIR/usr/lib/systemd/user" \
    "$STAGE_DIR/usr/share/applications" \
    "$STAGE_DIR/usr/share/doc/$PKG_NAME" \
    "$STAGE_DIR/usr/share/nautilus-python/extensions" \
    "$STAGE_DIR/usr/share/polkit-1/actions" \
    "$STAGE_DIR/usr/share/polkit-1/rules.d"

# 1. Python package (no __pycache__ artifacts).
for pyfile in "$REPO_DIR"/src/nautilus_smb/*.py; do
    install -m 0644 "$pyfile" "$STAGE_DIR/usr/lib/python3/dist-packages/nautilus_smb/"
done

# 2. Hardened Polkit helpers running in Python isolated mode (-I).
cat >"$STAGE_DIR/usr/libexec/nautilus-smb-helper" <<'EOF'
#!/usr/bin/python3 -I
from nautilus_smb.helper import main
raise SystemExit(main())
EOF
chmod 0755 "$STAGE_DIR/usr/libexec/nautilus-smb-helper"

cat >"$STAGE_DIR/usr/libexec/nautilus-smb-umount-helper" <<'EOF'
#!/usr/bin/python3 -I
from nautilus_smb.helper import main
raise SystemExit(main(forced_action="umount"))
EOF
chmod 0755 "$STAGE_DIR/usr/libexec/nautilus-smb-umount-helper"

# 3. GUI and silent auto-connect daemon launchers.
cat >"$STAGE_DIR/usr/bin/nautilus-smb-gui" <<'EOF'
#!/usr/bin/python3
from nautilus_smb.cli import main
raise SystemExit(main())
EOF
chmod 0755 "$STAGE_DIR/usr/bin/nautilus-smb-gui"

cat >"$STAGE_DIR/usr/bin/nautilus-smb-automount" <<'EOF'
#!/usr/bin/python3
from nautilus_smb.daemon import main
raise SystemExit(main())
EOF
chmod 0755 "$STAGE_DIR/usr/bin/nautilus-smb-automount"

# 4. System-wide Nautilus 4.x Python extension.
install -m 0644 \
    "$REPO_DIR/extension/nautilus_smb_extension.py" \
    "$STAGE_DIR/usr/share/nautilus-python/extensions/nautilus_smb_extension.py"

# 5. Desktop entry, Polkit action/rule, and systemd user service.
sed 's|@BINDIR@|/usr/bin|g' "$REPO_DIR/data/io.github.nautilus_smb.desktop.in" \
    >"$STAGE_DIR/usr/share/applications/io.github.nautilus_smb.desktop"
chmod 0644 "$STAGE_DIR/usr/share/applications/io.github.nautilus_smb.desktop"

sed 's|@LIBEXECDIR@|/usr/libexec|g' "$REPO_DIR/data/io.github.nautilus_smb.policy.in" \
    >"$STAGE_DIR/usr/share/polkit-1/actions/io.github.nautilus_smb.policy"
chmod 0644 "$STAGE_DIR/usr/share/polkit-1/actions/io.github.nautilus_smb.policy"

install -m 0644 \
    "$REPO_DIR/data/49-nautilus-smb.rules.in" \
    "$STAGE_DIR/usr/share/polkit-1/rules.d/49-nautilus-smb.rules"

sed 's|@BINDIR@|/usr/bin|g' "$REPO_DIR/data/nautilus-smb-automount.service.in" \
    >"$STAGE_DIR/usr/lib/systemd/user/nautilus-smb-automount.service"
chmod 0644 "$STAGE_DIR/usr/lib/systemd/user/nautilus-smb-automount.service"

install -m 0755 \
    "$REPO_DIR/data/nautilus-smb-sleep.sh.in" \
    "$STAGE_DIR/usr/lib/systemd/system-sleep/nautilus-smb"

# 6. Documentation, copyright, and compressed Debian changelog.
install -m 0644 "$REPO_DIR/README.md" "$STAGE_DIR/usr/share/doc/$PKG_NAME/README.md"

cat >"$STAGE_DIR/usr/share/doc/$PKG_NAME/copyright" <<'EOF'
Format: https://www.debian.org/doc/packaging-manuals/copyright-format/1.0/
Upstream-Name: nautilus-smb
Source: https://github.com/FHNW-Security-Lab/Nautilus-SMB-CIFS-Connector

Files: *
Copyright: 2026 FHNW Security Lab
License: MIT

License: MIT
 Permission is hereby granted, free of charge, to any person obtaining a copy
 of this software and associated documentation files (the "Software"), to deal
 in the Software without restriction, including without limitation the rights
 to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
 copies of the Software, and to permit persons to whom the Software is
 furnished to do so, subject to the following conditions:
 .
 The above copyright notice and this permission notice shall be included in all
 copies or substantial portions of the Software.
 .
 THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
 AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
 LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
 OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
 SOFTWARE.
EOF
chmod 0644 "$STAGE_DIR/usr/share/doc/$PKG_NAME/copyright"

CHANGELOG_DATE="$(date -R)"
cat <<EOF | gzip -n -9 >"$STAGE_DIR/usr/share/doc/$PKG_NAME/changelog.Debian.gz"
${PKG_NAME} (${VERSION}) unstable; urgency=medium

  * Initial release: Nautilus 4.x extension, GTK4/Libadwaita multi-server
    SMB/DFS share manager, hardened Polkit kernel CIFS mount helper, and
    zero-load event-driven silent auto-connect user service.

 -- FHNW Security Lab <security-lab@example.com>  ${CHANGELOG_DATE}
EOF
chmod 0644 "$STAGE_DIR/usr/share/doc/$PKG_NAME/changelog.Debian.gz"

# 7. Calculate Installed-Size (in KiB) and write DEBIAN/control.
INSTALLED_SIZE="$(du -sk "$STAGE_DIR/usr" | cut -f1)"

cat >"$STAGE_DIR/DEBIAN/control" <<EOF
Package: ${PKG_NAME}
Version: ${VERSION}
Section: gnome
Priority: optional
Architecture: all
Installed-Size: ${INSTALLED_SIZE}
Maintainer: FHNW Security Lab <security-lab@example.com>
Depends: python3 (>= 3.10), cifs-utils, keyutils, bindfs, pkexec | policykit-1, polkitd | policykit-1, python3-gi, python3-nautilus, gir1.2-gtk-4.0, gir1.2-adw-1, gir1.2-secret-1
Recommends: gnome-keyring
Description: Nautilus plugin and graphical manager for kernel CIFS/DFS SMB shares
 Integrates Linux kernel CIFS/SMB3 mounting into GNOME Files (Nautilus 4.x)
 to fix nested Windows DFS referral failures in GVFS.
 .
 Includes a native GTK4/Libadwaita multi-server share manager with per-server
 GNOME Keyring credentials, automatic DFS short-hostname DNS search support,
 deepest-first recursive DFS unmounting, and a zero-load event-driven
 background auto-connect systemd user service.
EOF
chmod 0644 "$STAGE_DIR/DEBIAN/control"

# 8. Maintainer scripts (postinst, prerm, postrm).
cat >"$STAGE_DIR/DEBIAN/postinst" <<'EOF'
#!/bin/sh
set -e

if [ "$1" = "configure" ]; then
    if command -v py3compile >/dev/null 2>&1; then
        py3compile -p nautilus-smb /usr/lib/python3/dist-packages/nautilus_smb || true
    fi

    if command -v update-desktop-database >/dev/null 2>&1; then
        update-desktop-database -q /usr/share/applications || true
    fi

    if command -v systemctl >/dev/null 2>&1; then
        systemctl --global enable nautilus-smb-automount.service >/dev/null 2>&1 || true

        if [ -n "${SUDO_USER:-}" ] && [ "${SUDO_USER}" != "root" ]; then
            TARGET_UID="$(id -u "$SUDO_USER" 2>/dev/null || true)"
            if [ -n "$TARGET_UID" ] && [ -S "/run/user/$TARGET_UID/bus" ]; then
                su - "$SUDO_USER" -c \
                    "XDG_RUNTIME_DIR=/run/user/$TARGET_UID DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$TARGET_UID/bus systemctl --user daemon-reload && XDG_RUNTIME_DIR=/run/user/$TARGET_UID DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$TARGET_UID/bus systemctl --user enable nautilus-smb-automount.service && XDG_RUNTIME_DIR=/run/user/$TARGET_UID DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$TARGET_UID/bus systemctl --user restart nautilus-smb-automount.service" \
                    >/dev/null 2>&1 || true
                su - "$SUDO_USER" -c \
                    "XDG_RUNTIME_DIR=/run/user/$TARGET_UID DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$TARGET_UID/bus nautilus -q" \
                    >/dev/null 2>&1 || true
            fi
        fi
    fi
fi

exit 0
EOF
chmod 0755 "$STAGE_DIR/DEBIAN/postinst"

cat >"$STAGE_DIR/DEBIAN/prerm" <<'EOF'
#!/bin/sh
set -e

if [ "$1" = "remove" ] || [ "$1" = "purge" ]; then
    if command -v systemctl >/dev/null 2>&1; then
        if [ -n "${SUDO_USER:-}" ] && [ "${SUDO_USER}" != "root" ]; then
            TARGET_UID="$(id -u "$SUDO_USER" 2>/dev/null || true)"
            if [ -n "$TARGET_UID" ] && [ -S "/run/user/$TARGET_UID/bus" ]; then
                su - "$SUDO_USER" -c \
                    "XDG_RUNTIME_DIR=/run/user/$TARGET_UID DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$TARGET_UID/bus systemctl --user stop nautilus-smb-automount.service" \
                    >/dev/null 2>&1 || true
            fi
        fi
        systemctl --global disable nautilus-smb-automount.service >/dev/null 2>&1 || true
    fi

    if command -v py3clean >/dev/null 2>&1; then
        py3clean -p nautilus-smb || true
    else
        rm -rf /usr/lib/python3/dist-packages/nautilus_smb/__pycache__
    fi
fi

exit 0
EOF
chmod 0755 "$STAGE_DIR/DEBIAN/prerm"

cat >"$STAGE_DIR/DEBIAN/postrm" <<'EOF'
#!/bin/sh
set -e

if [ "$1" = "remove" ] || [ "$1" = "purge" ]; then
    if command -v update-desktop-database >/dev/null 2>&1; then
        update-desktop-database -q /usr/share/applications || true
    fi
fi

exit 0
EOF
chmod 0755 "$STAGE_DIR/DEBIAN/postrm"

# 9. Generate standard DEBIAN/md5sums.
(
    cd "$STAGE_DIR"
    find usr -type f | sort | xargs md5sum >DEBIAN/md5sums
)
chmod 0644 "$STAGE_DIR/DEBIAN/md5sums"

# 10. Normalize all staged directory permissions to 0755 (Debian policy) and build .deb.
find "$STAGE_DIR" -type d -exec chmod 0755 {} +
dpkg-deb --root-owner-group --build "$STAGE_DIR" "$OUT_DEB"

echo "==> Built: $OUT_DEB"
