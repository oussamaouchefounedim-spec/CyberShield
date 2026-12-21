[CmdletBinding(SupportsShouldProcess=$true)]
param(
 [Parameter(Mandatory)][string]$Artifact,
 [Parameter(Mandatory)][ValidatePattern('^[a-fA-F0-9]{40}$')][string]$Thumbprint,
 [Parameter(Mandatory)][string]$ExpectedSubject,
 [Parameter(Mandatory)][uri]$Timestamp,
 [Parameter(Mandatory)][string]$SignTool
)
$ErrorActionPreference='Stop'
$file=(Resolve-Path -LiteralPath $Artifact).Path
if([IO.Path]::GetExtension($file) -notin '.exe','.msi'){throw 'Format inattendu'}
if(!$Timestamp.IsAbsoluteUri -or $Timestamp.Scheme -ne 'https'){throw 'Horodatage HTTPS requis'}
$cert=Get-Item -LiteralPath "Cert:\CurrentUser\My\$Thumbprint"
if(!$cert.HasPrivateKey -or $cert.Subject -cne $ExpectedSubject -or !$cert.Verify() -or '1.3.6.1.5.5.7.3.3' -notin $cert.EnhancedKeyUsageList.ObjectId.Value){throw 'Certificat éditeur invalide'}
if((Get-AuthenticodeSignature -LiteralPath $SignTool).Status -ne 'Valid'){throw 'SDK non vérifié'}
if((Get-AuthenticodeSignature -LiteralPath $file).Status -ne 'NotSigned'){throw 'Utiliser un nouvel artefact non signé'}
if($PSCmdlet.ShouldProcess($file,'Signer une copie de diffusion')){
 & $SignTool sign /sha1 $Thumbprint /fd SHA256 /tr $Timestamp.AbsoluteUri /td SHA256 $file
 if($LASTEXITCODE){throw 'Signature refusée'}
 & $SignTool verify /pa /all /tw /v $file
 if($LASTEXITCODE){throw 'Vérification refusée'}
 $auth=Get-AuthenticodeSignature -LiteralPath $file
 if($auth.Status -ne 'Valid' -or !$auth.TimeStamperCertificate -or $auth.SignerCertificate.Thumbprint -ne $Thumbprint){throw 'Signature ou horodatage invalide'}
 Get-FileHash -LiteralPath $file -Algorithm SHA256
}
