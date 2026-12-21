#!/bin/sh
set -eu
cd /phase25/app && mkdir -p pkg/DEBIAN pkg/opt pkg/usr/share/applications pkg/usr/share/icons/hicolor/scalable/apps
cp -a /phase25/app/dist/CyberShield pkg/opt/CyberShield4Preview24
cp /phase25/app/icon.svg pkg/usr/share/icons/hicolor/scalable/apps/cybershield4preview24.svg
cat >pkg/DEBIAN/control <<EOF
Package: cybershield4preview24
Version: 4.0.24~preview1
Architecture: amd64
Maintainer: CyberShield <367302748+oussamaouchefounedim-spec@users.noreply.github.com>
Depends: gnome-keyring, dbus, libc6 (>= 2.36), libgl1, libegl1, libglib2.0-0, libfontconfig1, libxkbcommon-x11-0, libxcb-cursor0, libdbus-1-3, libxcb-icccm4, libxcb-keysyms1, libxcb-shape0, libxcb-xinerama0, libxcb-randr0, libxcb-render-util0, libx11-xcb1, libsm6, libxrender1, libxext6
Description: CyberShield 4 local security preview
EOF
cat >pkg/usr/share/applications/cybershield4preview24.desktop <<EOF
[Desktop Entry]
Type=Application
Name=CyberShield 4
Exec=/opt/CyberShield4Preview24/CyberShield
Icon=cybershield4preview24
Terminal=false
Categories=Utility;Security;
EOF
dpkg-deb -Zgzip -z3 --build pkg /phase25/CyberShield4Preview24-amd64.deb
dpkg -i /phase25/CyberShield4Preview24-amd64.deb
id lab >/dev/null 2>&1 || useradd -m lab
su lab -s /bin/sh -c 'dbus-run-session -- sh session22.sh /opt/CyberShield4Preview24/CyberShield'
cp /tmp/run25.json /phase25/deb.json
dpkg -r cybershield4preview24
test ! -e /opt/CyberShield4Preview24/CyberShield
echo PASS-removed
