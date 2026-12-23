"""Print model integrity diagnostics without changing any model files."""

import hashlib
import json
import subprocess
import sys
from pathlib import Path


def run_git(*args):
    result = subprocess.run(
        ["git", *args],
        check=False,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
    )
    return result.returncode, result.stdout


def sha256(raw):
    return hashlib.sha256(raw).hexdigest()


root = Path(__file__).resolve().parent
models = root / "models"
topics = models / "topics.json"
manifest_path = models / "checksums.json"

print("=== Python ===")
print(sys.version)
print(sys.executable)

print("=== topics.json ===")
if topics.is_file():
    raw = topics.read_bytes()
    print(f"path={topics}")
    print(f"size={len(raw)}")
    print(f"actual_sha256={sha256(raw)}")
    crlf = raw.count(b"\r\n")
    lf = raw.count(b"\n") - crlf
    cr = raw.count(b"\r") - crlf
    print(f"line_endings=CRLF:{crlf},LF:{lf},CR:{cr}")

    try:
        parsed = json.loads(raw)
        print(f"json_valid=True json_type={type(parsed).__name__}")
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        print(f"json_valid=False json_error={error}")
else:
    print(f"path={topics}")
    print("missing=True")

print("=== expected manifest ===")
try:
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    expected = manifest.get("topics.json")
    print(f"manifest_path={manifest_path}")
    print(f"expected_sha256={expected if expected is not None else 'missing'}")
    print(f"manifest_valid=True manifest_key_present={expected is not None}")
except (OSError, UnicodeDecodeError, json.JSONDecodeError) as error:
    print(f"manifest_valid=False manifest_error={error}")

print("=== Git HEAD topics.json ===")
code, blob = run_git("show", "HEAD:models/topics.json")
print(f"git_head_read_exit={code}")
if code == 0:
    print(f"git_head_sha256={sha256(blob)}")
    print(f"git_head_size={len(blob)}")
else:
    print(blob.decode("utf-8", errors="replace").rstrip())

print("=== Git checkout status ===")
for args in (
    ("status", "--porcelain=v1", "--untracked-files=all"),
    ("diff", "--stat"),
    ("diff", "--", "models/topics.json"),
    ("ls-files", "--eol", "--", "models/topics.json"),
    ("check-attr", "-a", "--", "models/topics.json"),
):
    code, output = run_git(*args)
    print(f"git {' '.join(args)} exit={code}")
    text = output.decode("utf-8", errors="replace").rstrip()
    print(text if text else "(no output)")
