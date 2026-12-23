import os
import shutil
import subprocess
import zipfile
from pathlib import Path

os.chdir("mobile")
bt = Path(os.environ["LOCALAPPDATA"]) / "Android/Sdk/build-tools/36.0.0"
jar = bt.parents[1] / "platforms/android-35/android.jar"
os.environ["JAVA_HOME"] = str(Path(shutil.which("java")).parents[1])


def run(*a):
    subprocess.run(list(map(str, a)), check=True)


out = Path("../../packages")
for d in ["classes", "dex"]:
    Path(d).mkdir(exist_ok=True)
run(bt / "aapt2.exe", "compile", "--dir", "res", "-o", "res.zip")
run(
    bt / "aapt2.exe",
    "link",
    "--proto-format",
    "-I",
    jar,
    "--manifest",
    "AndroidManifest.xml",
    "-A",
    "assets",
    "-o",
    "proto.zip",
    "res.zip",
)
run(
    "javac",
    "-encoding",
    "UTF-8",
    "--release",
    "11",
    "-cp",
    jar,
    "-d",
    "classes",
    "Main.java",
)
run("jar", "cf", "main.jar", "-C", "classes", ".")
run(bt / "d8.bat", "--min-api", "28", "--lib", jar, "--output", "dex", "main.jar")
with zipfile.ZipFile("proto.zip") as src, zipfile.ZipFile("base.zip", "w") as dst:
    for n in src.namelist():
        dst.writestr("manifest/" + n if n == "AndroidManifest.xml" else n, src.read(n))
    dst.write("dex/classes.dex", "dex/classes.dex")
aab = out / "CyberShield.aab"
run(
    "java",
    "-jar",
    "../bundletool.jar",
    "build-bundle",
    "--modules=base.zip",
    "--output=" + str(aab),
    "--overwrite",
)
key = "../debug-only.jks"
if not Path(key).exists():
    run(
        "keytool",
        "-genkeypair",
        "-alias",
        "lab",
        "-keystore",
        key,
        "-storepass",
        "android",
        "-keypass",
        "android",
        "-keyalg",
        "RSA",
        "-validity",
        "365",
        "-dname",
        "CN=CyberShield4Lab",
    )
run("jarsigner", "-keystore", key, "-storepass", "android", aab, "lab")
run("java", "-jar", "../bundletool.jar", "validate", "--bundle=" + str(aab))
run(
    "java",
    "-jar",
    "../bundletool.jar",
    "build-apks",
    "--bundle=" + str(aab),
    "--output=lab.apks",
    "--overwrite",
    "--mode=universal",
    "--ks=" + key,
    "--ks-pass=pass:android",
    "--ks-key-alias=lab",
)
with zipfile.ZipFile("lab.apks") as z:
    (out / "CyberShield.apk").write_bytes(z.read("universal.apk"))
run(bt / "apksigner.bat", "verify", "--verbose", out / "CyberShield.apk")
