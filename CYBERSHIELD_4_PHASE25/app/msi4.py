import os
import subprocess
import uuid
import xml.etree.ElementTree as E
from pathlib import Path

d = Path("dist/CyberShield").absolute()
assert (d / "CyberShield.exe").is_file()
root = E.Element("Wix", xmlns="http://schemas.microsoft.com/wix/2006/wi")
sub = E.SubElement
p = sub(
    root,
    "Product",
    Id="*",
    Name="CyberShield4Preview24Fix25",
    Language="1033",
    Version="4.0.24",
    Manufacturer="CyberShield4Preview24Fix25",
    UpgradeCode="c198af52-080a-455b-95c5-b84908e1f349",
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
    DowngradeErrorMessage="A newer version of CyberShield4Preview24Fix25 is installed.",
)
sub(p, "MediaTemplate", EmbedCab="yes", CompressionLevel="low")
sub(p, "Property", Id="WIXUI_INSTALLDIR", Value="INSTALLDIR")
target = sub(p, "Directory", Id="TARGETDIR", Name="SourceDir")
local = sub(target, "Directory", Id="LocalAppDataFolder")
install = sub(
    sub(local, "Directory", Id="Apps", Name="Programs"),
    "Directory",
    Id="INSTALLDIR",
    Name="CyberShield4Preview24Fix25",
)
start = sub(target, "Directory", Id="ProgramMenuFolder")
feature = sub(p, "Feature", Id="Main", Title="CyberShield4Preview24Fix25", Level="1")
folders = {d: install}
for i, f in enumerate(sorted(d.rglob("*"))):
    parent = folders[f.parent]
    if f.is_dir():
        folders[f] = sub(parent, "Directory", Id="Dir" + str(i), Name=f.name)
        continue
    cid = "C" + str(i)
    uid = str(
        uuid.uuid5(
            uuid.NAMESPACE_URL, "cybershield4.preview24fix25/" + f.relative_to(d).as_posix()
        )
    )
    c = sub(parent, "Component", Id=cid, Guid=uid, Win64="yes")
    sub(c, "File", Id="F" + str(i), Source=str(f), KeyPath="yes")
    sub(feature, "ComponentRef", Id=cid)
sc = sub(
    start,
    "Component",
    Id="Shortcut",
    Guid="3095a1f8-962f-4031-af88-e5fa6ecdafd7",
    Win64="yes",
)
sub(
    sc,
    "Shortcut",
    Id="Launch",
    Name="CyberShield4Preview24Fix25",
    Target="[INSTALLDIR]CyberShield.exe",
    WorkingDirectory="INSTALLDIR",
)
sub(
    sc,
    "RegistryValue",
    Root="HKCU",
    Key=r"Software\CyberShield4Preview24Fix25",
    Name="Installed",
    Type="integer",
    Value="1",
    KeyPath="yes",
)
sub(feature, "ComponentRef", Id="Shortcut")
desk = sub(target, "Directory", Id="DesktopFolder")
sub(
    sc,
    "Shortcut",
    Id="DeskLaunch",
    Directory="DesktopFolder",
    Name="CyberShield 4 Preview24Fix25",
    Target="[INSTALLDIR]CyberShield.exe",
    WorkingDirectory="INSTALLDIR",
)
E.ElementTree(root).write("setup.wxs", encoding="utf-8", xml_declaration=True)
subprocess.run(
    [os.environ["WIX3"] + "/candle.exe", "-nologo", "-arch", "x64", "setup.wxs"],
    check=True,
)
subprocess.run(
    [
        os.environ["WIX3"] + "/light.exe",
        "-nologo",
        "-ext",
        "WixUIExtension",
        "-sice:ICE38",
        "-sice:ICE64",
        "-sice:ICE91",
        "-out",
        "../packages/CyberShield.msi",
        "setup.wixobj",
    ],
    check=True,
)
