[CmdletBinding()]
param([Parameter(Mandatory)][string]$Policy,[Parameter(Mandatory)][string]$Tool,[Parameter(Mandatory)][string]$Destination)
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
$Policy=(Resolve-Path -LiteralPath $Policy).Path
$Tool=(Resolve-Path -LiteralPath $Tool).Path
$c=Get-Content -Raw -Encoding UTF8 -LiteralPath $Policy | ConvertFrom-Json
if ($c.version -notmatch '^\d+\.\d+\.\d+$' -or $c.approvedCommit -notmatch '^[0-9a-f]{40}$'){throw 'Owner approval required'}
if (Test-Path $Destination){throw 'Use a new empty workspace'}
function Invoke-Checked([string]$Exe,[string[]]$Params){
    & $Exe @Params
    if ($LASTEXITCODE -ne 0){throw "Release stopped at $Exe"}
}
Invoke-Checked git @('clone','--no-checkout','--branch','main','https://github.com/oussamaouchefounedim-spec/CyberShield.git',$Destination)
Push-Location $Destination
try {
    $tag="refs/tags/v$($c.version)^{commit}"
    $id=git rev-parse --verify $tag
    if ($LASTEXITCODE -ne 0 -or $id -cne $c.approvedCommit){throw 'Tag not approved'}
    Invoke-Checked git @('merge-base','--is-ancestor',$id,'refs/remotes/origin/main')
    Invoke-Checked git @('checkout','--detach',$id)
    Invoke-Checked py @('-3.12','-m','venv','.venv')
    $python='.venv\Scripts\python.exe'
    Invoke-Checked $python @('-m','pip','install','--only-binary=:all:','--require-hashes','-r','windows.lock','-r','signing/signing.lock')
    Invoke-Checked $python @('signing/release.py',$c.version,'--policy',$Policy,'--tool',$Tool)
} finally {Pop-Location}
