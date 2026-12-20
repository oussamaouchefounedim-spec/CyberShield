[CmdletBinding()]
param([switch]$Disposable,[string]$Folder,[string]$Policy,[string]$Tool,[string]$Python,[string]$Previous)
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
$root="$env:LOCALAPPDATA\Programs\CyberShield"
$app="$root\CyberShield.exe"
if (!$Disposable -or (Test-Path $root) -or (Test-Path "$HOME\.cybershield") -or $env:QT_QPA_PLATFORM){throw 'Use a fresh disposable interactive Windows VM'}
$Folder=(Resolve-Path $Folder).Path
$msi=Join-Path $Folder 'CyberShield-Setup-x64.msi'
$config=Get-Content -Raw -Encoding UTF8 $Policy | ConvertFrom-Json
$data=Get-Content -Raw -Encoding UTF8 "$Folder\evidence.json" | ConvertFrom-Json
if ($data.version -ne $config.version -or $data.commit -ne $config.approvedCommit -or $data.sha256 -ne $config.testMSI){throw 'Unexpected build'}
function Assert-Msi($File,$Hash,$Label){
    if ((Get-FileHash -LiteralPath $File).Hash -ne $Hash){throw 'MSI changed'}
    & "$PSScriptRoot\Authenticode.ps1" -Mode Verify -Tool $Tool -Python $Python -Policy $Policy -Path $File -Evidence "$Folder\$Label.json"
    if (!$? -or (Get-FileHash -LiteralPath $File).Hash -ne $Hash){throw 'Signature check failed'}
}
function Invoke-Installer($File,$Action,$Label){
    $log="$Folder\$Label.log"
    $p=Start-Process msiexec.exe -ArgumentList "$Action ""$File"" /qn /norestart /L*v ""$log""" -PassThru -WindowStyle Hidden
    if (!$p.WaitForExit(300000) -or $p.ExitCode -ne 0 -or !(Get-Item $log).Length){throw "Installer failed $Label"}
    if ($Action -eq '/x' -and (Test-Path $app)){throw 'Uninstall incomplete'}
}
function Test-App($Label){
    & "$PSScriptRoot\Authenticode.ps1" -Mode Verify -Tool $Tool -Python $Python -Policy $Policy -Path $root -Evidence "$Folder\$Label-components.json"
    $rows=Get-Content -Raw -Encoding UTF8 "$Folder\$Label-components.json" | ConvertFrom-Json
    if ($rows.Count -ne $data.signatures.Count){throw 'Component count differs'}
    foreach ($row in $rows){
        $match=@($data.signatures | Where-Object { $_.file -ceq $row.file -and $_.sha256 -eq $row.sha256 })
        if ($match.Count -ne 1){throw 'Installed component mismatch'}
    }
    $p=Start-Process $app -ArgumentList '--test-local-models' -PassThru -WindowStyle Hidden
    if (!$p.WaitForExit(180000) -or $p.ExitCode -ne 0){throw 'Model test failed'}
    $gui=Start-Process $app -PassThru
    for ($i=0;$i -lt 90;$i++){
        Start-Sleep 1
        $gui.Refresh()
        if ($gui.MainWindowTitle -like '*CyberShield*'){break}
    }
    if ($i -eq 90){throw 'GUI did not start'}
    if ((Read-Host 'Scan a harmless test file, check quarantine and restore, compare restored SHA256 and inspect application logs. Type VERIFIED only on success') -cne 'VERIFIED'){throw 'Manual tests incomplete'}
    if (!$gui.CloseMainWindow() -or !$gui.WaitForExit(30000) -or $gui.ExitCode -ne 0 -or !(Test-Path "$HOME\.cybershield\local.db")){throw 'GUI exit failed'}
}
Assert-Msi $msi $config.testMSI 'candidate'
Invoke-Installer $msi '/i' 'install'
Test-App 'first'
Invoke-Installer $msi '/x' 'remove'
if (!$Previous -or $config.previousMSI -eq $config.testMSI){throw 'Distinct signed predecessor required'}
Assert-Msi $Previous $config.previousMSI 'previous'
Invoke-Installer $Previous '/i' 'baseline'
if (!(Test-Path $app)){throw 'Baseline missing'}
function Get-Version {
    $items=@(Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*' | Where-Object { $_.PSObject.Properties['DisplayName'] -and $_.DisplayName -eq 'CyberShield' })
    if ($items.Count -ne 1){throw 'Unexpected installation count'}
    return [version]$items[0].DisplayVersion
}
if ((Get-Version) -ge [version]$config.version){throw 'Previous version expected'}
Assert-Msi $msi $config.testMSI 'upgrade-check'
Invoke-Installer $msi '/i' 'upgrade'
if ((Get-Version) -ne [version]$config.version){throw 'Version mismatch'}
Test-App 'updated'
Invoke-Installer $msi '/x' 'remove-upgrade'
@{sha256=$config.testMSI;install=$true;upgrade=$true;launch=$true;models=$true;logs=$true;quarantine=$true;uninstall=$true} | ConvertTo-Json | Set-Content -Encoding UTF8 "$Folder\vm.json"
