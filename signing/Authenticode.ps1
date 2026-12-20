[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidateSet('Preflight','Sign','Verify','Inspect')][string]$Mode,
    [Parameter(Mandatory)][string]$Tool,
    [string]$Path,
    [string]$Policy,
    [string]$Python,
    [string]$Evidence
)
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
$Tool=(Resolve-Path -LiteralPath $Tool).Path
$sdk=Split-Path -Parent $Tool
$pins=@{
 'signtool.exe'='0D0189AF3356554A462C2A60D0D59F6006B68D743F5C0CC93C530B083706F075'
 'mssign32.dll'='5532C1E7CE8320010B1AEE94FD6F3C2B07FB18F5EB8DAF59C224719A0BDD9BF9'
 'wintrust.dll'='380C0A0C4EFF9E0B267FCF95E77D6D6023C97C0CCA26770B64DEBC9826FC6754'
}
if ((Split-Path $Tool -Leaf) -ne 'signtool.exe'){throw 'Invalid tool'}
foreach($n in $pins.Keys){
    $p=Join-Path $sdk $n
    if ((Get-FileHash -LiteralPath $p).Hash -ne $pins[$n] -or (Get-AuthenticodeSignature -LiteralPath $p).Status -ne 'Valid'){throw "Untrusted SDK component $n"}
}
function Get-CertDigest($Cert){
    return [BitConverter]::ToString([Security.Cryptography.SHA256]::Create().ComputeHash($Cert.RawData)).Replace('-','')
}
function Assert-Chain($Cert,$Usage,[datetime]$When=(Get-Date)){
    if (!$Cert -or $When -gt (Get-Date) -or $Cert.NotBefore -gt $When -or $Cert.NotAfter -le $When -or $Cert.Subject -eq $Cert.Issuer){throw 'Certificate invalid at verification time'}
    $chain=New-Object System.Security.Cryptography.X509Certificates.X509Chain
    try {
        $chain.ChainPolicy.VerificationTime=$When
        $chain.ChainPolicy.RevocationMode='Online'
        $chain.ChainPolicy.RevocationFlag='ExcludeRoot'
        $chain.ChainPolicy.UrlRetrievalTimeout=[TimeSpan]::FromSeconds(25)
        [void]$chain.ChainPolicy.ApplicationPolicy.Add([Security.Cryptography.Oid]::new($Usage))
        if (!$chain.Build($Cert)){throw 'Invalid chain or unavailable revocation check'}
        $root=$chain.ChainElements[$chain.ChainElements.Count-1].Certificate
        if (!(Test-Path "Cert:\LocalMachine\Root\$($root.Thumbprint)")){throw 'Root not trusted by machine'}
        return Get-CertDigest $root
    } finally { $chain.Dispose() }
}
function Assert-Signed($File){
    & $Tool verify /pa /all /tw /v $File | Out-Null
    if ($LASTEXITCODE -ne 0){throw "SignTool verification failed ($LASTEXITCODE)"}
    $sig=Get-AuthenticodeSignature -LiteralPath $File
    if ($sig.Status -ne 'Valid' -or !$sig.TimeStamperCertificate){throw 'Missing valid signature or timestamp'}
    return $sig
}
if ($Mode -eq 'Inspect'){
    $sig=Assert-Signed (Resolve-Path -LiteralPath $Path).Path
    [pscustomobject]@{Subject=$sig.SignerCertificate.Subject; CertificateSHA256=(Get-CertDigest $sig.SignerCertificate);TimestampAuthority=$sig.TimeStamperCertificate.Subject} | ConvertTo-Json
    exit 0
}
$config=Get-Content -Raw -Encoding UTF8 -LiteralPath $Policy | ConvertFrom-Json
if ($config.certificate -notmatch '^[A-Fa-f0-9]{64}$' -or $config.root -notmatch '^[A-Fa-f0-9]{64}$' -or !$config.subject){throw 'Missing publisher identity'}
$eku='1.3.6.1.5.5.7.3.3'
if ($Mode -in 'Preflight','Sign'){
    $matchesFound=@(Get-ChildItem Cert:\CurrentUser\My -CodeSigningCert | Where-Object { $_.HasPrivateKey -and (Get-CertDigest $_) -eq $config.certificate })
    if ($matchesFound.Count -ne 1){throw 'Expected one hardware-backed code signing certificate'}
    $cert=$matchesFound[0]
    if ($cert.Subject -cne $config.subject -or (Assert-Chain $cert $eku) -ne $config.root){throw 'Identity or root mismatch'}
    $rsa=[Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPrivateKey($cert)
    try {
        $hardware=$false
        if ($rsa -is [Security.Cryptography.RSACryptoServiceProvider]) {
            $hardware=$rsa.CspKeyContainerInfo.HardwareDevice -and !$rsa.CspKeyContainerInfo.Exportable
        } elseif ($rsa -is [Security.Cryptography.RSACng]) {
            $hardware=$rsa.Key.Provider.Provider -eq 'Microsoft Smart Card Key Storage Provider' -and [int]$rsa.Key.ExportPolicy -eq 0
        }
        if (!$hardware){throw 'Non-exportable hardware RSA key required'}
    } finally {if ($rsa){$rsa.Dispose()}}
    if ($Mode -eq 'Preflight'){Write-Output 'Signing certificate and chain checked';exit 0}
}
$target=Get-Item -LiteralPath $Path
$files=if ($target.PSIsContainer){Get-ChildItem -LiteralPath $target.FullName -Recurse -File -Force}else{$target}
$records=@()
foreach ($item in $files){
    $file=$item.FullName
    if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Link rejected'}
    $stream=[IO.File]::OpenRead($file)
    try {$mz=($stream.ReadByte() -eq 77 -and $stream.ReadByte() -eq 90)} finally {$stream.Dispose()}
    $ext=$item.Extension.ToLowerInvariant()
    if (!$mz -and $ext -notin '.exe','.dll','.pyd','.ocx','.sys','.msi'){continue}
    if ($ext -notin '.exe','.dll','.pyd','.msi' -or ($ext -eq '.msi' -and $target.PSIsContainer)){throw 'Unexpected executable'}
    $rel=if($target.PSIsContainer){$file.Substring($target.FullName.Length+1).Replace('\','/')}else{$item.Name}
    $before=Get-AuthenticodeSignature -LiteralPath $file
    if ($Mode -eq 'Sign' -and $before.Status -eq 'NotSigned'){
        & $Tool sign /s My /sha1 $cert.Thumbprint /fd SHA256 /tr http://ts.ssl.com /td SHA256 /d CyberShield $file | Out-Null
        if ($LASTEXITCODE -ne 0){throw "Signing failed for $rel"}
    }
    $sig=Assert-Signed $file
    $leaf=$sig.SignerCertificate
    $pin=Get-CertDigest $leaf
    $mine=($pin -eq $config.certificate)
    $time=& $Python (Join-Path $PSScriptRoot 'timestamp_check.py') $file
    if ($LASTEXITCODE -ne 0 -or !$time){throw "Missing SHA256 RFC3161 timestamp for $rel"}
    $when=[DateTimeOffset]::Parse($time,[cultureinfo]::InvariantCulture).LocalDateTime
    [void](Assert-Chain $sig.TimeStamperCertificate '1.3.6.1.5.5.7.3.8' $when)
    if ($mine){
        if ($leaf.Subject -cne $config.subject -or (Assert-Chain $leaf $eku) -ne $config.root){throw 'Publisher mismatch'}
        [void](Assert-Chain $leaf $eku $when)
    } else {
        if ($ext -in '.exe','.msi' -or $pin -notin @($config.vendors)){throw "Unapproved signer for $rel"}
        [void](Assert-Chain $leaf $eku $when)
    }
    $records += [pscustomobject]@{file=$rel;timestamp=$time;sha256=(Get-FileHash -LiteralPath $file).Hash;publisher=$leaf.Subject;certificate=$pin;issuer=$leaf.Issuer;validFrom=$leaf.NotBefore.ToUniversalTime().ToString('o');validUntil=$leaf.NotAfter.ToUniversalTime().ToString('o');tsa=$sig.TimeStamperCertificate.Subject;verified=$true}
}
if (!$records.Count){throw 'Empty signing set'}
if ($target.PSIsContainer){
    foreach($exe in 'CyberShield.exe','_internal/bridge/CyberShieldLink.exe'){
        if ($exe -notin $records.file){throw "Missing $exe"}
    }
}
ConvertTo-Json -InputObject $records -Depth 4 | Set-Content -Encoding UTF8 -LiteralPath $Evidence
