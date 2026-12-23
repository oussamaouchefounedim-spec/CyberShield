import os
import subprocess
import sys
from pathlib import Path

root = Path.cwd()
sys.path.insert(0, str(root / "legacy"))
from release_assets import ALLOWED

args = [
    "-m",
    "PyInstaller",
    "--noconfirm",
    "--name",
    "CyberShield",
    "--onedir",
    "--windowed",
    "--paths",
    "legacy",
    "--paths",
    ".deps",
    "--collect-data","pyaxmlparser","--collect-binaries",
    "onnxruntime",
    "--hidden-import",
    "PySide6.QtSvg",
    "--hidden-import",
    "pyaxmlparser",
    "--collect-submodules",
    "elftools",
    "--exclude-module",
    "PySide6.QtWebEngineCore",
    "--exclude-module",
    "torch",
    "--exclude-module",
    "onnx",
    "--exclude-module",
    "transformers","--exclude-module","pip","--exclude-module","onnxruntime.tools",
]
if os.name!="nt": args += ["--hidden-import","keyring.backends.SecretService","--collect-all","secretstorage"]
for name in list(ALLOWED) + ["checksums.json", "NOTICE.txt", "LICENSE-MiniLM.txt"]:
    args += ["--add-data", "legacy/models/" + name + ":models"]
for f in [
    "sample.apk",
    "icon.svg",
    "LICENSE",
    "legacy/extension/domain.json",
    "legacy/extension/NOTICE.txt",
]:
    args += ["--add-data", f + (":extension" if "/" in f else ":.")]
subprocess.run([sys.executable, *args, "desktop.py"], check=True)
subprocess.run(
    [
        sys.executable,
        "-m",
        "PyInstaller",
        "--noconfirm",
        "--onefile",
        "--name",
        "CyberShieldLink",
        "--paths","legacy","--add-data","legacy/extension/domain.json:extension","bridge4.py",
    ],
    check=True,
)


import shutil

shutil.copy2('dist/CyberShieldLink'+('.exe' if os.name=='nt' else ''),'dist/CyberShield')
shutil.copytree('extensions','dist/CyberShield/extensions',dirs_exist_ok=True)

if os.name=='nt':
    dest=Path('dist/CyberShield/_internal/pyaxmlparser/resources')
    dest.mkdir(parents=True,exist_ok=True)
    for name in ('public.json','public.xml'):
        shutil.copy2(Path('.deps/pyaxmlparser/resources')/name,dest)
