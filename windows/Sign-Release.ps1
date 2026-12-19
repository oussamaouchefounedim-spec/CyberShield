# Use a trusted code-signing certificate already provisioned for this publisher.
# Sign the app and native bridge before packaging, then the final MSI.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string[]] $Files,
    [Parameter(Mandatory)][ValidatePattern('^[0-9A-Fa-f]{40}$')][string] $Thumbprint,
    [Parameter(Mandatory)][uri] $TimestampServer,
    [switch] $MachineStore
)
$ErrorActionPreference = 'Stop'
if (!$TimestampServer.IsAbsoluteUri -or $TimestampServer.Scheme -ne 'https') {
    throw 'An HTTPS timestamp service is required.'
}
$store = if ($MachineStore) { 'LocalMachine' } else { 'CurrentUser' }
$cert = Get-ChildItem "Cert:\$store\My" -CodeSigningCert |
    Where-Object { $_.Thumbprint -eq $Thumbprint -and $_.HasPrivateKey }
if (!$cert -or !$cert.Verify() -or $cert.Subject -eq $cert.Issuer) {
    throw 'A valid trusted publisher certificate with a private key is required.'
}
$tool = (Get-Command signtool.exe -CommandType Application).Source
$paths = foreach ($file in $Files) {
    $item = Get-Item -LiteralPath $file
    if ($item.Name -notin @('CyberShield.exe','CyberShieldLink.exe','CyberShield-Setup-x64.msi')) {
        throw 'Unexpected release filename.'
    }
    if ((Get-AuthenticodeSignature -LiteralPath $item.FullName).Status -ne 'NotSigned') {
        throw 'Refusing to overwrite an existing signature.'
    }
    $item.FullName
}
$opts = @('/sha1', $cert.Thumbprint, '/fd', 'SHA256', '/tr', $TimestampServer.AbsoluteUri, '/td', 'SHA256')
if ($MachineStore) { $opts += '/sm' }
foreach ($path in $paths) {
    & $tool sign @opts $path
    if ($LASTEXITCODE -ne 0) { throw 'Signing failed.' }
    & $tool verify /pa /all /tw $path
    $signature = Get-AuthenticodeSignature -LiteralPath $path
    if ($LASTEXITCODE -ne 0 -or $signature.Status -ne 'Valid' -or
        $signature.SignerCertificate.Thumbprint -ne $cert.Thumbprint -or !$signature.TimeStamperCertificate) {
        throw 'The release signature or timestamp could not be verified.'
    }
    Get-FileHash -LiteralPath $path -Algorithm SHA256
}
