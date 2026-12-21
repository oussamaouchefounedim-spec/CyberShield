set -eu
cd /phase25/app
mkdir -p AppDir/usr/bin
cp -a dist/CyberShield AppDir/usr/bin/
cp icon.svg AppDir/cybershield4preview24.svg
sed 's@Exec=.*@Exec=CyberShield@' pkg/usr/share/applications/cybershield4preview24.desktop > AppDir/cybershield4preview24.desktop
printf '%s\n' '#!/bin/sh' 'exec "$APPDIR/usr/bin/CyberShield/CyberShield" "$@"' > AppDir/AppRun
chmod +x AppDir/AppRun
mksquashfs AppDir /phase25/root.squashfs -noappend -comp gzip -processors 2 -no-progress
cat /tmp/runtime /phase25/root.squashfs >/phase25/CyberShield.AppImage
chmod +x /phase25/CyberShield.AppImage
su lab -s /bin/sh -c 'dbus-run-session -- sh session22.sh /phase25/CyberShield.AppImage --appimage-extract-and-run'
cp /tmp/run25.json /phase25/image.json
