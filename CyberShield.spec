# -*- mode: python ; coding: utf-8 -*-
from pathlib import Path
import sys
import ssl

# Some Python distributions require this companion file beside frozen ssl.py.
policy = Path(ssl.__file__).with_name("codex-rejected-cas.pem")
tls_files = [(str(policy), ".")] if policy.is_file() else []


a = Analysis(
    ['app.py'],
    pathex=[],
    binaries=[],
    datas=tls_files + [("models", "models"),("extension","extension")] + ([("build/native/CyberShieldLink","bridge")] if sys.platform == "win32" else []),
    hiddenimports=[],
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=['tkinter','sklearn','lightgbm','onnxmltools','onnx','scipy','huggingface_hub'],
    noarchive=False,
    optimize=0,
)
pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    [],
    exclude_binaries=True,
    name='CyberShield',
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=True,
    console=False,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
)
coll = COLLECT(
    exe,
    a.binaries,
    a.datas,
    strip=False,
    upx=True,
    upx_exclude=[],
    name='CyberShield',
)

