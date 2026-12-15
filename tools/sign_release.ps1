<#
.SYNOPSIS
  Authenticode-sign Tete's release executables with a PFX code-signing certificate.

.DESCRIPTION
  Signs target\release\tete.exe and target\release\tete-service.exe (SHA-256, RFC 3161
  timestamp) and checks that each file now carries a signature from that certificate.
  Run it after `cargo build --release` and before `tools/package_release.py --skip-build`,
  so SHA256SUMS.txt covers the signed files.

  The PFX comes from -PfxPath, or from the base64 text in $env:TETE_PFX_BASE64 (CI secret);
  the password from $env:TETE_PFX_PASSWORD. A temporary PFX file is always deleted.

  Windows trust of the certificate is not checked here: a self-signed test certificate signs
  fine but is still untrusted on other machines.

.EXAMPLE
  $env:TETE_PFX_PASSWORD = '...'; powershell -File tools\sign_release.ps1 -PfxPath C:\keys\tete.pfx
#>
[CmdletBinding()]
param(
    [string]$PfxPath,
    [string[]]$Files = @('target\release\tete.exe', 'target\release\tete-service.exe'),
    [string]$TimestampUrl = 'http://timestamp.digicert.com'
)

$ErrorActionPreference = 'Stop'
Set-Location (Split-Path -Parent $PSScriptRoot)

function Find-SignTool {
    $cmd = Get-Command signtool.exe -ErrorAction SilentlyContinue
    if ($cmd) { return $cmd.Source }
    $roots = @([Environment]::GetFolderPath('ProgramFilesX86'), [Environment]::GetFolderPath('ProgramFiles'),
        'C:\Program Files (x86)') | Where-Object { $_ } | Select-Object -Unique
    $kits = $roots | ForEach-Object { Join-Path $_ 'Windows Kits\10\bin' } | Where-Object { Test-Path $_ }
    if (-not $kits) { throw 'Windows Kits not found (install the Windows SDK)' }
    $found = Get-ChildItem -Path $kits -Filter signtool.exe -Recurse -ErrorAction SilentlyContinue |
        Where-Object { $_.Directory.Name -eq 'x64' } |
        Sort-Object { [version]$_.Directory.Parent.Name } -Descending -ErrorAction SilentlyContinue |
        Select-Object -First 1
    if (-not $found) { throw 'signtool.exe not found (install the Windows SDK)' }
    return $found.FullName
}

$password = $env:TETE_PFX_PASSWORD
if ($null -eq $password) { throw 'TETE_PFX_PASSWORD is not set' }

$tempPfx = $null
if (-not $PfxPath) {
    if (-not $env:TETE_PFX_BASE64) { throw 'pass -PfxPath or set TETE_PFX_BASE64' }
    $tempDir = if ($env:RUNNER_TEMP) { $env:RUNNER_TEMP } else { [IO.Path]::GetTempPath() }
    $tempPfx = Join-Path $tempDir ("tete-{0}.pfx" -f [guid]::NewGuid())
    [IO.File]::WriteAllBytes($tempPfx, [Convert]::FromBase64String($env:TETE_PFX_BASE64))
    $PfxPath = $tempPfx
}

try {
    $cert = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2(
        (Resolve-Path $PfxPath).Path, $password)
    if (-not $cert.HasPrivateKey) { throw 'the PFX has no private key' }
    if ($cert.NotAfter -lt (Get-Date)) { throw "certificate expired on $($cert.NotAfter)" }
    Write-Host "certificate: $($cert.Subject) (thumbprint $($cert.Thumbprint), expires $($cert.NotAfter.ToString('yyyy-MM-dd')))"

    foreach ($f in $Files) {
        if (-not (Test-Path $f -PathType Leaf)) { throw "missing $f (run cargo build --release first)" }
    }

    $signtool = Find-SignTool
    & $signtool sign /fd SHA256 /f $PfxPath /p $password /tr $TimestampUrl /td SHA256 /d Tete @Files
    if ($LASTEXITCODE -ne 0) { throw "signtool failed with exit code $LASTEXITCODE" }

    foreach ($f in $Files) {
        $sig = Get-AuthenticodeSignature -FilePath $f
        if (-not $sig.SignerCertificate -or $sig.SignerCertificate.Thumbprint -ne $cert.Thumbprint) {
            throw "$f is not signed with $($cert.Thumbprint)"
        }
        if (-not $sig.TimeStamperCertificate) { throw "$f has no timestamp" }
        Write-Host "signed: $f ($($sig.Status))"
    }
}
finally {
    if ($tempPfx -and (Test-Path $tempPfx)) { Remove-Item -Force $tempPfx }
}
