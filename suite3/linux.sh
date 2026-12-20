#!/bin/sh
set -eu
mkdir -p pkg/DEBIAN pkg/opt pkg/usr/share/applications pkg/usr/share/icons/hicolor/scalable/apps
cp -a /suite/dist/CyberShield3 pkg/opt/
cp /suite/icon.svg pkg/usr/share/icons/hicolor/scalable/apps/cybershield3.svg
cat >pkg/DEBIAN/control <<EOF
Package: cybershield3
Version: 3.0.0~preview1
Architecture: amd64
Maintainer: CyberShield <367302748+oussamaouchefounedim-spec@users.noreply.github.com>
Depends: libc6 (>= 2.36), libgl1, libegl1, libglib2.0-0, libfontconfig1, libxkbcommon-x11-0, libxcb-cursor0, libdbus-1-3, libxcb-icccm4, libxcb-keysyms1, libxcb-shape0, libxcb-xinerama0, libxcb-randr0, libxcb-render-util0, libx11-xcb1, libsm6, libxrender1, libxext6
Description: CyberShield 3 local security preview
EOF
cat >pkg/usr/share/applications/cybershield3.desktop <<EOF
[Desktop Entry]
Type=Application
Name=CyberShield 3
Exec=/opt/CyberShield3/CyberShield3
Icon=cybershield3
Terminal=false
Categories=Utility;Security;
EOF
dpkg-deb -Zgzip -z3 --build pkg /tmp/CyberShield3-amd64.deb
dpkg -i /tmp/CyberShield3-amd64.deb
id lab >/dev/null 2>&1 || useradd -m lab
su - lab -c 'xvfb-run -a /opt/CyberShield3/CyberShield3 --test'
dpkg -r cybershield3
test ! -e /opt/CyberShield3/CyberShield3
echo PASS-removed