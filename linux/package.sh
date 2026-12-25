set -eu
mkdir -p pkg/DEBIAN pkg/opt pkg/usr/share/applications pkg/usr/share/pixmaps pkg/usr/bin /out
cp -a dist/CyberShield pkg/opt/
for size in 16 24 32 48 64 128 256 512; do
    install -D "assets/branding/icons/cybershield-${size}.png" \
        "pkg/usr/share/icons/hicolor/${size}x${size}/apps/cybershield.png"
done
cp assets/branding/icons/cybershield-128.png pkg/usr/share/pixmaps/cybershield.png
ln -s /opt/CyberShield/CyberShield pkg/usr/bin/cybershield
cat >pkg/DEBIAN/control <<'EOF'
Package: cybershield
Version: 0.5.0-1
Architecture: amd64
Maintainer: CyberShield <367302748+oussamaouchefounedim-spec@users.noreply.github.com>
Depends: libc6 (>= 2.36), libegl1, libgl1, libxkbcommon-x11-0, libxcb-cursor0, libxcb-icccm4, libxcb-keysyms1, libxcb-shape0, libxcb-xinerama0, libxcb-randr0, libxcb-render-util0, libdbus-1-3, libfontconfig1, libglib2.0-0 | libglib2.0-0t64, libgomp1, libx11-xcb1
Description: Experimental desktop file, URL and email scanner (French interface)
EOF
cat >pkg/usr/share/applications/cybershield.desktop <<'EOF'
[Desktop Entry]
Type=Application
Name=CyberShield
Exec=/usr/bin/cybershield
Icon=cybershield
Terminal=false
Categories=Utility;Security;
EOF
python - <<'PY'
from importlib.metadata import distributions
from pathlib import Path
import shutil
for pkg in distributions():
 for f in pkg.files or []:
  if any(k in f.name.lower() for k in ('license','copying','notice')) and f.locate().is_file():
   d=Path('pkg/opt/CyberShield/Licenses')/pkg.name
   d.mkdir(parents=True,exist_ok=True)
   shutil.copyfile(f.locate(),d/f.name)
PY
dpkg-deb --root-owner-group -Zgzip -z6 --build pkg /out/CyberShield-Linux-amd64.deb
dpkg -i /out/*.deb
cybershield --test-local-models
xvfb-run -a sh -c 'timeout 10 cybershield || test $? = 124'
