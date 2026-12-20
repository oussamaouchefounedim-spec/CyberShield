"""Private preparation only. No GitHub write token and no publication command."""

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import zipfile
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SIGN = ROOT / "signing"
MSI = "CyberShield-Setup-x64.msi"
OWNER = "oussamaouchefounedim-spec/CyberShield"
PE = {".exe", ".dll", ".pyd", ".sys", ".ocx", ".msi"}
PRIVATE = {
    ".pfx",
    ".p12",
    ".key",
    ".pem",
    ".pvk",
    ".p8",
    ".snk",
    ".jks",
    ".kdbx",
    ".env",
    ".dpapi",
    ".db",
    ".log",
}
HEX = r"[0-9a-fA-F]{64}"


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def sha(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def write(path, data):
    with path.open("x", encoding="utf8") as file:
        json.dump(data, file, ensure_ascii=False, indent=2)


def inventory(root):
    result = {}
    for p in root.rglob("*"):
        require(not p.is_symlink() and not p.is_junction(), "Link in release")
        if not p.is_file():
            continue
        name = p.relative_to(root).as_posix()
        if (
            name == "_internal/codex-rejected-cas.pem"
            and sha(p)
            == "c916ce1b14ed8ca69e9b5c9fab22799a900dd610d6d4ec9b1347f4fd48e53718"
        ):
            continue
        require(
            p.suffix.lower() not in PRIVATE and not p.name.lower().startswith(".env"),
            "Private file in release",
        )
        with p.open("rb") as f:
            mz = f.read(2) == b"MZ"
        if mz or p.suffix.lower() in PE:
            require(
                mz and p.suffix.lower() in {".exe", ".dll", ".pyd"},
                "Unexpected native component",
            )
            result[name] = sha(p)
    require(
        {"CyberShield.exe", "_internal/bridge/CyberShieldLink.exe"} <= set(result),
        "Missing application or connector",
    )
    return result


def compare(rows, expected):
    require(len(rows) == len(expected) and bool(rows), "Incomplete signature report")
    seen = set()
    for row in rows:
        key = row["file"]
        require(
            key not in seen and expected.get(key) == row["sha256"].lower(),
            "Changed or duplicate file",
        )
        require(
            row["verified"] is True and row["timestamp"] and row["tsa"],
            "Missing verification",
        )
        seen.add(key)


def checked(*cmd, cwd=ROOT):
    subprocess.run(cmd, cwd=cwd, check=True, timeout=7200)


def auth(mode, tool, policy, path=None, evidence=None):
    cmd = [
        "powershell.exe",
        "-NoProfile",
        "-NonInteractive",
        "-ExecutionPolicy",
        "RemoteSigned",
        "-File",
        SIGN / "Authenticode.ps1",
        "-Mode",
        mode,
        "-Tool",
        tool,
        "-Policy",
        policy,
        "-Python",
        sys.executable,
    ]
    if path:
        cmd.extend(["-Path", path, "-Evidence", evidence])
    checked(*cmd)
    if path:
        rows = json.loads(evidence.read_text(encoding="utf-8-sig"))
        compare(rows, inventory(path) if path.is_dir() else {path.name: sha(path)})
        return rows


def git(*args):
    return subprocess.check_output(["git", *args], cwd=ROOT, text=True).strip()


def source(version, config):
    require(
        re.fullmatch(r"(?:0|[1-9]\d?)\.(?:0|[1-9]\d?)\.(?:0|[1-9]\d{0,3})", version)
        and tuple(map(int, version.split("."))) > (0, 5, 0),
        "Use a new MSI version after 0.5.0",
    )
    commit = git("rev-parse", "HEAD")
    require(
        git("remote", "get-url", "origin").removesuffix(".git")
        == "https://github.com/" + OWNER,
        "Wrong repository",
    )
    require(
        config["approvedCommit"] == commit
        and git("rev-parse", f"refs/tags/v{version}^{{commit}}") == commit,
        "Unapproved tag or commit",
    )
    checked("git", "merge-base", "--is-ancestor", commit, "refs/remotes/origin/main")
    require(not git("status", "--porcelain"), "Working tree not clean")
    for p in git("ls-files").splitlines():
        require(
            Path(p).suffix.lower() not in PRIVATE
            and not Path(p).name.lower().startswith(".env"),
            "Sensitive tracked file",
        )
        require(
            not p.startswith(
                (
                    "docs/audit/",
                    "baseline/pe.onnx",
                    "models/pe.onnx",
                    "models/pe_metrics.json",
                )
            ),
            "Research files in release",
        )
    return commit


def package_files(work, expected):
    payload = work / "payload/CyberShield"
    require(inventory(payload) == expected, "Payload changed before packaging")
    items = {
        p.relative_to(payload).as_posix(): sha(p)
        for p in payload.rglob("*")
        if p.is_file()
    }
    with zipfile.ZipFile(work / "CyberShield-Windows-x64.zip") as z:
        names = [i for i in z.infolist() if not i.is_dir()]
        require(len(names) == len(items), "Unexpected ZIP entries")
        actual = {i.filename: hashlib.sha256(z.read(i)).hexdigest() for i in names}
        require(
            actual == {"CyberShield/" + n: h for n, h in items.items()},
            "Unexpected ZIP contents",
        )
    checked(
        work / "wix/dark.exe",
        "-nologo",
        "-x",
        "inspect",
        MSI,
        "-o",
        "check.wxs",
        cwd=work,
    )
    hashes = Counter(sha(p) for p in (work / "inspect/File").rglob("*") if p.is_file())
    require(hashes == Counter(items.values()), "MSI differs from verified payload")


def build(version, tool, policy):
    require(
        sys.platform == "win32"
        and sys.version_info[:2] == (3, 12)
        and sys.prefix != sys.base_prefix,
        "Windows x64 Python 3.12 venv required",
    )
    require(not policy.is_relative_to(ROOT), "Policy must be outside the repository")
    config = json.loads(policy.read_text(encoding="utf-8-sig"))
    require(config["version"] == version, "Version not approved")
    require(
        re.fullmatch(HEX, config["certificate"]) and re.fullmatch(HEX, config["root"]),
        "Certificate pins missing",
    )
    commit = source(version, config)
    auth("Preflight", tool, policy)
    sys.path.insert(0, str(ROOT))
    from tools import windows

    os.environ.update(QT_QPA_PLATFORM="offscreen", PYTHONUTF8="1")
    windows.verify()
    windows.test()
    windows.run("-m", "unittest", "discover", "-s", "signing", "-p", "test_*.py")
    scripts = sorted(ROOT.glob("*test.cjs"))
    require(
        {"browser", "gate", "mail", "navigation", "project_page", "setup"}
        <= {p.name.removesuffix("_test.cjs") for p in scripts},
        "Missing mandatory browser tests",
    )
    for script in scripts:
        checked("node", script)
    require(not git("status", "--porcelain"), "Sources changed during testing")
    windows.compile_windows()
    work = windows.prepare_wix()
    app = ROOT / "dist/CyberShield"
    write(work / "unsigned-inventory.json", inventory(app))
    require(commit == source(version, config), "Sources changed while building")
    auth("Sign", tool, policy, app, work / "initial.json")
    signed = inventory(app)
    compare(json.loads((work / "initial.json").read_text(encoding="utf-8-sig")), signed)
    rows = auth("Verify", tool, policy, app, work / "components.json")
    compare(rows, signed)
    publisher = next(r["publisher"] for r in rows if r["file"] == "CyberShield.exe")
    require(publisher == config["subject"], "Unexpected publisher")
    os.environ.update(CS_RELEASE_VERSION=version, CS_RELEASE_PUBLISHER=publisher)
    windows.run(str(ROOT / "tools/package_windows.py"), cwd=work)
    package_files(work, signed)
    installer = work / MSI
    auth("Sign", tool, policy, installer, work / "installer-initial.json")
    final = auth("Verify", tool, policy, installer, work / "installer.json")
    compare(
        json.loads((work / "installer-initial.json").read_text(encoding="utf-8-sig")),
        {MSI: sha(installer)},
    )
    require(final[0]["publisher"] == publisher, "MSI publisher mismatch")
    compare(rows, inventory(app))
    output = ROOT / "build" / ("candidate-" + version)
    output.mkdir(exist_ok=False)
    shutil.copyfile(installer, output / MSI)
    compare(final, {MSI: sha(output / MSI)})
    record = {
        "version": version,
        "commit": commit,
        "publisher": publisher,
        "sha256": sha(output / MSI),
        "size": (output / MSI).stat().st_size,
        "signatures": rows,
        "installer": final[0],
    }
    write(output / "evidence.json", record)
    (output / "SHA256SUMS.txt").write_text(
        record["sha256"] + "  " + MSI + "\n", encoding="ascii"
    )
    (output / "NOTES.md").write_text(
        f"# CyberShield {version}\n\nWindows x64. Analyse locale EMBER PE32 et PE64, contrôle des journaux et de la configuration. Les détections sont expérimentales.\n\nRévision {commit}\n",
        encoding="utf8",
    )
    print(
        "Private candidate only. Isolated installation and owner approval required.",
        output,
    )


if __name__ == "__main__":
    cli = argparse.ArgumentParser()
    cli.add_argument("version")
    cli.add_argument("--tool", required=True, type=Path)
    cli.add_argument("--policy", required=True, type=Path)
    args = cli.parse_args()
    build(args.version, args.tool.resolve(), args.policy.resolve())
