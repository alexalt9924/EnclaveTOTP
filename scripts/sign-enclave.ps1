<#
.SYNOPSIS
  Stamps the enclave image ID (veiid) and signs TotpEnclave.dll with the dev certificate.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)] [string]$DllPath,
    [string]$Thumbprint
)
$ErrorActionPreference = 'Stop'

$sdkBin = 'C:\Program Files (x86)\Windows Kits\10\bin\10.0.26100.0\x64'
$veiid = Join-Path $sdkBin 'veiid.exe'
$signtool = Join-Path $sdkBin 'signtool.exe'
foreach ($tool in $veiid, $signtool) {
    if (-not (Test-Path $tool)) { throw "Missing $tool (install the Windows SDK 10.0.26100)." }
}

if (-not $Thumbprint) {
    $thumbFile = Join-Path $PSScriptRoot 'devcert.thumbprint'
    if (-not (Test-Path $thumbFile)) { throw "No dev certificate yet. Run scripts\make-dev-cert.ps1 first." }
    $Thumbprint = (Get-Content $thumbFile -Raw).Trim()
}
if (-not (Test-Path "Cert:\CurrentUser\My\$Thumbprint")) {
    throw "Certificate $Thumbprint isn't in Cert:\CurrentUser\My. Run scripts\make-dev-cert.ps1."
}

$DllPath = (Resolve-Path $DllPath).Path

& $veiid $DllPath
if ($LASTEXITCODE -ne 0) { throw "veiid failed ($LASTEXITCODE)" }

& $signtool sign /ph /fd SHA256 /sha1 $Thumbprint /s My $DllPath
# signtool exit codes: 0 = success, 1 = failure, 2 = success with warnings.
if ($LASTEXITCODE -eq 1) { throw "signtool failed ($LASTEXITCODE)" }

Write-Host "Signed $DllPath"
