<#
.SYNOPSIS
  Builds EnclaveTOTP and signs the enclave DLL.

.EXAMPLE
  .\build.ps1                  # Release
  .\build.ps1 -Configuration Debug
  .\build.ps1 -SkipSign        # compile only
#>
[CmdletBinding()]
param(
    [ValidateSet('Release', 'Debug')] [string]$Configuration = 'Release',
    [switch]$SkipSign
)
$ErrorActionPreference = 'Stop'
$root = $PSScriptRoot

$vswhere = 'C:\Program Files (x86)\Microsoft Visual Studio\Installer\vswhere.exe'
$msbuild = $null
if (Test-Path $vswhere) {
    $msbuild = & $vswhere -latest -products * -requires Microsoft.Component.MSBuild -find 'MSBuild\**\Bin\MSBuild.exe' | Select-Object -First 1
}
if (-not $msbuild) {
    $msbuild = Get-ChildItem 'C:\Program Files*\Microsoft Visual Studio\*\*\MSBuild\Current\Bin\MSBuild.exe' -ErrorAction SilentlyContinue |
        Select-Object -First 1 -ExpandProperty FullName
}
if (-not $msbuild) { throw 'MSBuild not found. Install Visual Studio 2022 or Build Tools with the C++ workload.' }

& $msbuild (Join-Path $root 'EnclaveTOTP.sln') /p:Configuration=$Configuration /p:Platform=x64 /m /nologo /v:minimal
if ($LASTEXITCODE -ne 0) { throw "Build failed ($LASTEXITCODE)" }

$dll = Join-Path $root "bin\$Configuration\TotpEnclave.dll"
if ($SkipSign) {
    Write-Warning 'Skipped signing. The enclave will not load until it is signed.'
} else {
    & (Join-Path $root 'scripts\make-dev-cert.ps1')
    & (Join-Path $root 'scripts\sign-enclave.ps1') -DllPath $dll
}

Write-Host ""
Write-Host "Built bin\$Configuration\TotpHost.exe + TotpEnclave.dll"
Write-Host "Self-test:  bin\$Configuration\TotpHost.exe --selftest | Out-Host"
