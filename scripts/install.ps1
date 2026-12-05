#Requires -Version 5.1
<#
.SYNOPSIS
  Installs the latest (or specified) release of portus-protocol on Windows,
  verifies its SHA-256 checksum, and adds it to the current user's PATH.
.EXAMPLE
  irm https://raw.githubusercontent.com/PerceivingAI/portus-protocol/main/scripts/install.ps1 | iex
#>
param(
  [string]$Version = $env:PORTUS_VERSION,
  [string]$InstallDir = $(if ($env:PORTUS_INSTALL_DIR) { $env:PORTUS_INSTALL_DIR } else { Join-Path $env:LOCALAPPDATA "Programs\Portus Protocol" }),
  [switch]$NoSkill
)

$ErrorActionPreference = "Stop"
$Repo = "PerceivingAI/portus-protocol"
$Asset = "portus-protocol-x86_64-pc-windows-msvc.exe"

if ([string]::IsNullOrWhiteSpace($Version)) {
  $BaseUrl = "https://github.com/$Repo/releases/latest/download"
} else {
  $Tag = if ($Version.StartsWith("v")) { $Version } else { "v$Version" }
  $BaseUrl = "https://github.com/$Repo/releases/download/$Tag"
}

$BinUrl = "$BaseUrl/$Asset"
$ShaUrl = "$BaseUrl/$Asset.sha256"

$TmpDir = Join-Path $env:TEMP ("portus-install-" + [guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Force -Path $TmpDir | Out-Null

try {
  $TmpBin = Join-Path $TmpDir $Asset
  $TmpSha = Join-Path $TmpDir "$Asset.sha256"

  Write-Host "Downloading $BinUrl ..."
  Invoke-WebRequest -Uri $BinUrl -OutFile $TmpBin -UseBasicParsing
  Invoke-WebRequest -Uri $ShaUrl -OutFile $TmpSha -UseBasicParsing

  $ExpectedHash = ((Get-Content -Raw $TmpSha).Trim() -split '\s+')[0].ToLowerInvariant()
  $ActualHash = (Get-FileHash -Algorithm SHA256 -Path $TmpBin).Hash.ToLowerInvariant()
  if ($ActualHash -ne $ExpectedHash) {
    throw "SHA-256 mismatch! Expected $ExpectedHash, got $ActualHash"
  }
  Write-Host "Verified SHA-256: $ActualHash"

  New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
  $DestBin = Join-Path $InstallDir "portus-protocol.exe"
  Copy-Item -Force -Path $TmpBin -Destination $DestBin

  $UserPath = [Environment]::GetEnvironmentVariable("Path", "User")
  $PathEntries = @()
  if (-not [string]::IsNullOrWhiteSpace($UserPath)) {
    $PathEntries = $UserPath -split ';' | Where-Object { -not [string]::IsNullOrWhiteSpace($_) }
  }
  $AlreadyInPath = $PathEntries | Where-Object { $_.TrimEnd('\') -ieq $InstallDir.TrimEnd('\') }
  if (-not $AlreadyInPath) {
    $NewUserPath = if ([string]::IsNullOrWhiteSpace($UserPath)) { $InstallDir } else { "$UserPath;$InstallDir" }
    [Environment]::SetEnvironmentVariable("Path", $NewUserPath, "User")
    Write-Host "Added '$InstallDir' to your user PATH."
  }
  if (($env:Path -split ';') -notcontains $InstallDir) {
    $env:Path = "$env:Path;$InstallDir"
  }

  Write-Host ""
  Write-Host "Installed portus-protocol to $DestBin"
  & $DestBin version

  if (-not $NoSkill -and $env:PORTUS_NO_SKILL -ne "1") {
    Write-Host "Installing bundled agent skill (set PORTUS_NO_SKILL=1 to skip) ..."
    & $DestBin skill install
  }

  Write-Host "Open a new terminal (or run directly in this session): portus-protocol --help"
} finally {
  Remove-Item -Recurse -Force $TmpDir -ErrorAction SilentlyContinue
}
