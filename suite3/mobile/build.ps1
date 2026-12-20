$ErrorActionPreference='Stop'
Set-Location $PSScriptRoot
New-Item -Force -ItemType Directory classes,dex,../packages | Out-Null
$s=$env:ANDROID_HOME
$bt="$s/build-tools/36.0.0"
$jar="$s/platforms/android-35/android.jar"
function Assert-BuildStep { if($LASTEXITCODE -ne 0){throw 'Android build failed'} }
& "$bt/aapt.exe" package -f -M AndroidManifest.xml -S res -A assets -I $jar -F unsigned.apk
Assert-BuildStep
javac -encoding UTF-8 --release 11 -cp $jar -d classes Main.java
Assert-BuildStep
jar cf main.jar -C classes .
Assert-BuildStep
& "$bt/d8.bat" --min-api 28 --lib $jar --output dex main.jar
Assert-BuildStep
Copy-Item dex/classes.dex .
& "$bt/aapt.exe" add unsigned.apk classes.dex
Assert-BuildStep
& "$bt/zipalign.exe" -f 4 unsigned.apk aligned.apk
Assert-BuildStep
$key="$HOME/.android/cybershield3-lab.jks"
if(!(Test-Path $key)){
 keytool -genkeypair -alias androiddebugkey -keystore $key -storepass android -keypass android -keyalg RSA -keysize 2048 -validity 365 -dname "CN=CyberShield Lab Debug"
 Assert-BuildStep
}
& "$bt/apksigner.bat" sign --ks $key --ks-pass pass:android --out ../packages/CyberShield-3-test.apk aligned.apk
Assert-BuildStep
& "$bt/apksigner.bat" verify --verbose ../packages/CyberShield-3-test.apk
Assert-BuildStep