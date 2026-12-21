set -eu
image=/phase25/CyberShield.AppImage
id
uname -m
stat -c '%a %s %n' "$image"
sha256sum "$image"
if test -e /dev/fuse;then echo FUSE-present;else echo FUSE-absent;fi
cd /phase25
test ! -w .
if "$image" --appimage-extract AppRun;then echo unexpected;exit 1;else echo "protected working directory rejected";fi
work=$(mktemp -d)
cd "$work"
umask 077
"$image" --appimage-extract >list.txt
test -x squashfs-root/AppRun
test -f squashfs-root/usr/bin/CyberShield/_internal/models/temporal.onnx
ldd squashfs-root/usr/bin/CyberShield/CyberShield
echo "private extraction OK"
export APPDIR="$work/squashfs-root"
dbus-run-session -- sh /phase25/app/session22.sh "$APPDIR/AppRun"
cp /tmp/run25.json /tmp/extracted25.json
echo "extracted Qt OK"
unset APPDIR
if timeout 90 dbus-run-session -- sh /phase25/app/session22.sh "$image";then echo "direct OK";else echo "direct unavailable";fi
dbus-run-session -- sh /phase25/app/session22.sh "$image" --appimage-extract-and-run
cp /tmp/run25.json /tmp/private25.json
echo "runtime extraction Qt OK"
