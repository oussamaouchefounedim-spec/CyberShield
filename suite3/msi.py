import os
import subprocess
import uuid
import xml.etree.ElementTree as E
from pathlib import Path

d=Path("suite/dist/CyberShield3").absolute()
assert (d/"CyberShield3.exe").is_file()
root = E.Element("Wix", xmlns="http://schemas.microsoft.com/wix/2006/wi")
sub = E.SubElement
p = sub(
    root,
    "Product",
    Id="*",
    Name="CyberShield3",
    Language="1033",
    Version="3.0.0",
    Manufacturer="CyberShield3",
    UpgradeCode="31ACDD56-6E74-4934-B03E-8D438A953AA7",
)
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
    DowngradeErrorMessage="A newer version of CyberShield3 is installed.",
)
sub(p, "MediaTemplate", EmbedCab="yes", CompressionLevel="low")
sub(p, "Property", Id="WIXUI_INSTALLDIR", Value="INSTALLDIR")
target = sub(p, "Directory", Id="TARGETDIR", Name="SourceDir")
local = sub(target, "Directory", Id="LocalAppDataFolder")
install = sub(
    sub(local, "Directory", Id="Apps", Name="Programs"),
    "Directory",
    Id="INSTALLDIR",
    Name="CyberShield3",
)
start = sub(target, "Directory", Id="ProgramMenuFolder")
feature = sub(p, "Feature", Id="Main", Title="CyberShield3", Level="1")
folders = {d: install}
for i, f in enumerate(sorted(d.rglob("*"))):
    parent = folders[f.parent]
    if f.is_dir():
        folders[f] = sub(parent, "Directory", Id="Dir" + str(i), Name=f.name)
        continue
    cid = "C" + str(i)
    uid = str(
        uuid.uuid5(uuid.NAMESPACE_URL, "cybershield3.app/" + f.relative_to(d).as_posix())
    )
    c = sub(parent, "Component", Id=cid, Guid=uid, Win64="yes")
    sub(c, "File", Id="F" + str(i), Source=str(f), KeyPath="yes")
    sub(feature, "ComponentRef", Id=cid)
sc = sub(
    start,
    "Component",
    Id="Shortcut",
    Guid="db47d298-b94c-4699-837b-04f3dd3ccab0",
    Win64="yes",
)
sub(
    sc,
    "Shortcut",
    Id="Launch",
    Name="CyberShield3",
    Target="[INSTALLDIR]CyberShield3.exe",
    WorkingDirectory="INSTALLDIR",
)
sub(
    sc,
    "RegistryValue",
    Root="HKCU",
    Key=r"Software\CyberShield3",
    Name="Installed",
    Type="integer",
    Value="1",
    KeyPath="yes",
)
sub(feature, "ComponentRef", Id="Shortcut")
E.ElementTree(root).write("setup.wxs", encoding="utf-8", xml_declaration=True)
subprocess.run([os.environ["WIX3"]+"/candle.exe", "-nologo", "-arch", "x64", "setup.wxs"], check=True)
subprocess.run(
    [
        os.environ["WIX3"]+"/light.exe",
        "-nologo",
        "-ext",
        "WixUIExtension",
        "-sice:ICE38",
        "-sice:ICE64",
        "-sice:ICE91",
        "-out",
        "packages/CyberShield3-Setup-x64.msi",
        "setup.wixobj",
    ],
    check=True,
)