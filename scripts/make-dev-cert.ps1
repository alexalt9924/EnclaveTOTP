<#
.SYNOPSIS
  Creates a self-signed code-signing certificate for VBS enclave development.

.DESCRIPTION
  Puts the certificate in Cert:\CurrentUser\My with the VBS enclave EKU
  (1.3.6.1.4.1.311.76.57.1.15) and writes its thumbprint to scripts\devcert.thumbprint
  for sign-enclave.ps1 to read.

  Enclaves signed with this certificate load only when test signing is on:
      bcdedit /set testsigning on   (elevated prompt), then reboot.

  The certificate is part of the enclave's sealing identity. If you create a new
  one, enclaves signed with it can't unseal vaults sealed under the old one.
  Run this once and keep the certificate.
#>
[CmdletBinding()]
param(
    [string]$Subject = "CN=EnclaveTOTP Dev Enclave Signing",
    [switch]$Force
)
$ErrorActionPreference = 'Stop'
$thumbFile = Join-Path $PSScriptRoot 'devcert.thumbprint'

if ((Test-Path $thumbFile) -and -not $Force) {
    $existing = (Get-Content $thumbFile -Raw).Trim()
    if (Test-Path "Cert:\CurrentUser\My\$existing") {
        Write-Host "Dev certificate already exists: $existing (use -Force to create a new one)"
        return
    }
}

# EKUs: code signing, VBS enclave, and the enclave-signing policy OID used by Microsoft's dev guidance.
$ekus = '1.3.6.1.5.5.7.3.3,1.3.6.1.4.1.311.76.57.1.15,1.3.6.1.4.1.311.97.814040577.346743379.4783502.105532346'

$cert = New-SelfSignedCertificate `
    -CertStoreLocation Cert:\CurrentUser\My `
    -Subject $Subject `
    -KeyUsage DigitalSignature `
    -KeySpec Signature `
    -KeyAlgorithm RSA `
    -KeyLength 3072 `
    -HashAlgorithm SHA256 `
    -NotAfter (Get-Date).AddYears(5) `
    -TextExtension @("2.5.29.37={text}$ekus")

Set-Content -Path $thumbFile -Value $cert.Thumbprint -Encoding ascii
Write-Host "Created $($cert.Subject)  thumbprint $($cert.Thumbprint)"
Write-Host "Saved thumbprint to $thumbFile"
