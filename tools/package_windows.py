import os
import re
import shutil
import subprocess
import sys
import uuid
from importlib.metadata import distribution
from pathlib import Path
from xml.etree import ElementTree as E

if (
    Path.cwd().parent != Path(__file__).resolve().parents[1] / "build"
    or Path("payload").exists()
):
    raise SystemExit("Run via tools/windows.py build in a fresh directory")
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from release_assets import verify_bundle

verify_bundle("../../dist/CyberShield")
d = Path("payload/CyberShield")
if not __debug__:
    raise RuntimeError("Checks require Python without -O")
if not d.exists():
    shutil.copytree("../../dist/CyberShield", d)
notices = d / "Licenses"
shutil.copytree("../../tools/notices", notices, dirs_exist_ok=True)
shutil.copyfile(Path(sys.base_prefix) / "LICENSE.txt", notices / "Python.txt")
lines = []
for name in [
    "pyside6-essentials",
    "shiboken6",
    "cryptography",
    "cffi",
    "pycparser",
    "numpy",
    "onnxruntime",
    "charset-normalizer",
    "watchdog",
    "yara-python",
    "pywin32",
    "tokenizers",
    "psutil",
    "flatbuffers",
    "protobuf",
    "packaging",
]:
    pkg = distribution(name)
    lines.append(f"{name} {pkg.version} https://pypi.org/project/{name}/{pkg.version}/")
    for entry in pkg.files or []:
        if "dist-info" in str(entry) and any(
            k in entry.name.upper()
            for k in [
                "LICENSE",
                "COPYING",
                "NOTICE",
                "LGPL",
                "GPL-",
                "APACHE",
                "BSD",
                "MIT.",
            ]
        ):
            to = notices / name / entry.name
            to.parent.mkdir(exist_ok=True)
            if Path(entry.locate()).is_file():
                shutil.copyfile(entry.locate(), to)
(notices / "Sources.txt").write_text(
    "\n".join(lines)
    + "\nQt modules are dynamically linked. Matching Qt sources: https://download.qt.io/archive/qt/ and https://code.qt.io/cgit/pyside/pyside-setup.git/\n",
    encoding="utf8",
)
for f in d.rglob("*"):
    if f.is_file():
        assert not f.name.endswith((".dpapi", ".db", ".eml", ".key", ".env", ".log"))
        assert not re.search(rb"sk-(?:proj-)?[a-zA-Z0-9_-]{40,}", f.read_bytes()), (
            f.name
        )
print("package checks OK", flush=True)
if not Path("CyberShield-Windows-x64.zip").exists():
    shutil.make_archive("CyberShield-Windows-x64", "zip", "payload", "CyberShield")
root = E.Element("Wix", xmlns="http://schemas.microsoft.com/wix/2006/wi")
sub = E.SubElement
p = sub(
    root,
    "Product",
    Id="*",
    Name="CyberShield",
    Language="1033",
    Version=os.environ.get("CS_RELEASE_VERSION", "0.5.1"),
    Manufacturer=os.environ.get("CS_RELEASE_PUBLISHER", "CyberShield"),
    UpgradeCode="79DDE1D6-6E74-4934-B03E-8D438A953AA7",
)
sub(
    p,
    "Icon",
    Id="CyberShieldIcon",
    SourceFile="../../dist/CyberShield/_internal/assets/branding/icons/cybershield.ico",
)
sub(p, "Property", Id="ARPPRODUCTICON", Value="CyberShieldIcon")
sub(
    p,
    "Package",
    InstallerVersion="500",
    Compressed="yes",
    InstallScope="perUser",
    InstallPrivileges="limited",
    Platform="x64",
)
sub(
    p,
    "MajorUpgrade",
    DowngradeErrorMessage="A newer version of CyberShield is installed.",
)
sub(p, "MediaTemplate", EmbedCab="yes", CompressionLevel="low")
sub(p, "Property", Id="WIXUI_INSTALLDIR", Value="INSTALLDIR")
sub(p, "UIRef", Id="WixUI_InstallDir")
sub(
    p,
    "WixVariable",
    Id="WixUILicenseRtf",
    Value="../../signing/notice.rtf"
    if "CS_RELEASE_VERSION" in os.environ
    else "../../tools/notice.rtf",
)
target = sub(p, "Directory", Id="TARGETDIR", Name="SourceDir")
local = sub(target, "Directory", Id="LocalAppDataFolder")
install = sub(
    sub(local, "Directory", Id="Apps", Name="Programs"),
    "Directory",
    Id="INSTALLDIR",
    Name="CyberShield",
)
start = sub(target, "Directory", Id="ProgramMenuFolder")
feature = sub(p, "Feature", Id="Main", Title="CyberShield", Level="1")
folders = {d: install}
for i, f in enumerate(sorted(d.rglob("*"))):
    parent = folders[f.parent]
    if f.is_dir():
        folders[f] = sub(parent, "Directory", Id="Dir" + str(i), Name=f.name)
        continue
    cid = "C" + str(i)
    uid = str(
        uuid.uuid5(uuid.NAMESPACE_URL, "cybershield.app/" + f.relative_to(d).as_posix())
    )
    c = sub(parent, "Component", Id=cid, Guid=uid, Win64="yes")
    sub(c, "File", Id="F" + str(i), Source=str(f), KeyPath="yes")
    sub(feature, "ComponentRef", Id=cid)
sc = sub(
    start,
    "Component",
    Id="Shortcut",
    Guid="6b4aaaec-b94c-4699-837b-04f3dd3ccab0",
    Win64="yes",
)
sub(
    sc,
    "Shortcut",
    Id="Launch",
    Name="CyberShield",
    Target="[INSTALLDIR]CyberShield.exe",
    WorkingDirectory="INSTALLDIR",
    Icon="CyberShieldIcon",
    IconIndex="0",
)
sub(
    sc,
    "RegistryValue",
    Root="HKCU",
    Key=r"Software\CyberShield",
    Name="Installed",
    Type="integer",
    Value="1",
    KeyPath="yes",
)
sub(feature, "ComponentRef", Id="Shortcut")
E.ElementTree(root).write("setup.wxs", encoding="utf-8", xml_declaration=True)
subprocess.run(["wix/candle.exe", "-nologo", "-arch", "x64", "setup.wxs"], check=True)
subprocess.run(
    [
        "wix/light.exe",
        "-nologo",
        "-ext",
        "WixUIExtension",
        "-sice:ICE38",
        "-sice:ICE64",
        "-sice:ICE91",
        "-out",
        "CyberShield-Setup-x64.msi",
        "setup.wixobj",
    ],
    check=True,
)
