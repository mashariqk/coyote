# Copyright 2026 Mashariq Khan and Coyote Contributors
# SPDX-License-Identifier: Apache-2.0

<#
.SYNOPSIS
    Packages Coyote Vault on Windows into a single per-user NSIS installer executable.
.DESCRIPTION
    File Purpose: Assembles `coyote-<version>-<target>-setup.exe` bundling `coyote-desktop.exe`,
    `coyoted.exe`, `coyote.exe`, and `coyote-nm-host.exe` side-by-side under
    `%LOCALAPPDATA%\Programs\Coyote Vault` with Start Menu and Desktop shortcuts, Windows Installed
    Apps uninstaller metadata (including per-user Chrome/Chromium/Brave/Edge/Firefox Native Messaging
    manifest and `HKCU` registry cleanup), and Apache-2.0 `LICENSE`/`NOTICE` attribution files.
.PARAMETER Build
    Compile release binaries (`coyoted`, `coyote`, `coyote-nm-host`, `coyote-desktop`) for `-Target`
    before packaging.
.PARAMETER Target
    Rust target triple to package (defaults to `x86_64-pc-windows-msvc`).
.PARAMETER VersionLabel
    Release tag label such as `v0.2.7` (defaults to `v<version>` from `tauri.conf.json`).
.PARAMETER OutDir
    Destination directory for the generated `-setup.exe` installer executable.
.OUTPUTS
    Writes `<OutDir>\coyote-<VersionLabel>-<Target>-setup.exe`.
#>

[CmdletBinding()]
param(
    [switch]$Build,
    [string]$Target = "x86_64-pc-windows-msvc",
    [string]$VersionLabel = "",
    [string]$OutDir = "target/installer"
)

$ErrorActionPreference = "Stop"
Set-StrictMode -Version Latest

$CallerPwd = (Get-Location).Path
$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
if (-not [string]::IsNullOrWhiteSpace($env:CARGO_TARGET_DIR)) {
    if (-not [System.IO.Path]::IsPathRooted($env:CARGO_TARGET_DIR)) {
        $env:CARGO_TARGET_DIR = [System.IO.Path]::GetFullPath((Join-Path $CallerPwd $env:CARGO_TARGET_DIR))
    }
    $WorkspaceTargetDir = $env:CARGO_TARGET_DIR
    $DesktopTargetDir = $env:CARGO_TARGET_DIR
} else {
    $WorkspaceTargetDir = Join-Path $RepoRoot "target"
    $DesktopTargetDir = Join-Path $RepoRoot "apps/coyote-desktop/src-tauri/target"
}
Set-Location $RepoRoot

$TauriConfPath = Join-Path $RepoRoot "apps/coyote-desktop/src-tauri/tauri.conf.json"
$IconIcoPath = Join-Path $RepoRoot "apps/coyote-desktop/src-tauri/icons/icon.ico"
if (-not (Test-Path -LiteralPath $TauriConfPath)) {
    throw "Missing Tauri configuration: $TauriConfPath"
}

$TauriConf = Get-Content -LiteralPath $TauriConfPath -Raw | ConvertFrom-Json
$ProductName = [string]$TauriConf.productName
$AppVersion = [string]$TauriConf.version
if ([string]::IsNullOrWhiteSpace($VersionLabel)) {
    $VersionLabel = "v$AppVersion"
}

if ($Build) {
    Write-Host "==> Building release binaries (coyoted, coyote, coyote-nm-host, coyote-desktop) for $Target"
    & cargo build -p coyote-vault-daemon --bin coyoted --locked --release --all-features --target $Target
    if ($LASTEXITCODE -ne 0) { throw "cargo build coyoted failed ($LASTEXITCODE)" }
    & cargo build -p coyote-vault-cli --bin coyote --locked --release --all-features --target $Target
    if ($LASTEXITCODE -ne 0) { throw "cargo build coyote failed ($LASTEXITCODE)" }
    & cargo build -p coyote-vault-nm-host --bin coyote-nm-host --locked --release --target $Target
    if ($LASTEXITCODE -ne 0) { throw "cargo build coyote-nm-host failed ($LASTEXITCODE)" }
    & cargo build --manifest-path apps/coyote-desktop/src-tauri/Cargo.toml --bin coyote-desktop --locked --release --target $Target
    if ($LASTEXITCODE -ne 0) { throw "cargo build coyote-desktop failed ($LASTEXITCODE)" }
}

$DesktopBin = Join-Path $DesktopTargetDir "$Target/release/coyote-desktop.exe"
$DaemonBin = Join-Path $WorkspaceTargetDir "$Target/release/coyoted.exe"
$CliBin = Join-Path $WorkspaceTargetDir "$Target/release/coyote.exe"
$NmHostBin = Join-Path $WorkspaceTargetDir "$Target/release/coyote-nm-host.exe"
$LicensePath = Join-Path $RepoRoot "LICENSE"
$NoticePath = Join-Path $RepoRoot "NOTICE"
$ReadmePath = Join-Path $RepoRoot "README.md"

foreach ($Required in @($IconIcoPath, $DesktopBin, $DaemonBin, $CliBin, $NmHostBin, $LicensePath, $NoticePath, $ReadmePath)) {
    if (-not (Test-Path -LiteralPath $Required -PathType Leaf)) {
        throw "Required packaging input missing: $Required"
    }
}

$MakeNsis = $null
$CmdLookup = Get-Command "makensis.exe" -ErrorAction SilentlyContinue
if ($null -ne $CmdLookup) {
    $MakeNsis = $CmdLookup.Source
} else {
    foreach ($Candidate in @(
        "C:\Program Files (x86)\NSIS\makensis.exe",
        "C:\Program Files\NSIS\makensis.exe"
    )) {
        if (Test-Path -LiteralPath $Candidate -PathType Leaf) {
            $MakeNsis = $Candidate
            break
        }
    }
}
if ([string]::IsNullOrWhiteSpace($MakeNsis)) {
    throw "makensis.exe (NSIS) was not found. Install NSIS (`winget install NSIS.NSIS`) and retry."
}

$ResolvedOutDir = if ([System.IO.Path]::IsPathRooted($OutDir)) { $OutDir } else { Join-Path $RepoRoot $OutDir }
New-Item -ItemType Directory -Force -Path $ResolvedOutDir | Out-Null

$SetupFileName = "coyote-$VersionLabel-$Target-setup.exe"
$SetupOutPath = Join-Path $ResolvedOutDir $SetupFileName
foreach ($NsisToken in @($ProductName, $AppVersion, $VersionLabel, $Target, $SetupOutPath)) {
    if ($NsisToken -match '["$`\r\n]') {
        throw "NSIS packaging metadata or output path contains forbidden quote, dollar, backtick, or newline characters: $NsisToken"
    }
}
if (Test-Path -LiteralPath $SetupOutPath) {
    Remove-Item -LiteralPath $SetupOutPath -Force
}

$VersionParts = ($AppVersion -split '[^0-9]') | Where-Object { $_ -ne "" }
while ($VersionParts.Count -lt 4) { $VersionParts += "0" }
$FourPartVersion = ($VersionParts[0..3] -join ".")

$TotalBytes = 0L
foreach ($File in @($DesktopBin, $DaemonBin, $CliBin, $NmHostBin, $IconIcoPath, $LicensePath, $NoticePath, $ReadmePath)) {
    $TotalBytes += (Get-Item -LiteralPath $File).Length
}
$EstimatedSizeKb = [Math]::Max(1, [int][Math]::Ceiling($TotalBytes / 1024.0))

$WorkDir = Join-Path ([System.IO.Path]::GetTempPath()) ("coyote-nsis-" + [System.Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Force -Path $WorkDir | Out-Null

try {
    Copy-Item -LiteralPath $DesktopBin -Destination (Join-Path $WorkDir "coyote-desktop.exe")
    Copy-Item -LiteralPath $DaemonBin -Destination (Join-Path $WorkDir "coyoted.exe")
    Copy-Item -LiteralPath $CliBin -Destination (Join-Path $WorkDir "coyote.exe")
    Copy-Item -LiteralPath $NmHostBin -Destination (Join-Path $WorkDir "coyote-nm-host.exe")
    Copy-Item -LiteralPath $IconIcoPath -Destination (Join-Path $WorkDir "icon.ico")
    Copy-Item -LiteralPath $LicensePath -Destination (Join-Path $WorkDir "LICENSE")
    Copy-Item -LiteralPath $NoticePath -Destination (Join-Path $WorkDir "NOTICE")
    Copy-Item -LiteralPath $ReadmePath -Destination (Join-Path $WorkDir "README.md")

    $NsiPath = Join-Path $WorkDir "coyote-installer.nsi"
    $NsiContent = @"
Unicode True
SetCompressor /SOLID lzma

!include "MUI2.nsh"

!define PRODUCT_NAME "$ProductName"
!define PRODUCT_PUBLISHER "Mashariq Khan and Coyote Contributors"
!define PRODUCT_VERSION "$AppVersion"
!define UNINSTALL_KEY "Software\Microsoft\Windows\CurrentVersion\Uninstall\CoyoteVault"

Name "`${PRODUCT_NAME}"
OutFile "$SetupOutPath"
InstallDir "`$LOCALAPPDATA\Programs\Coyote Vault"
InstallDirRegKey HKCU "Software\CoyoteVault" "InstallDir"
RequestExecutionLevel user

!define MUI_ABORTWARNING
!define MUI_ICON "icon.ico"
!define MUI_UNICON "icon.ico"
!define MUI_FINISHPAGE_RUN "`$INSTDIR\coyote-desktop.exe"
!define MUI_FINISHPAGE_RUN_TEXT "Launch `${PRODUCT_NAME}"

!insertmacro MUI_PAGE_WELCOME
!insertmacro MUI_PAGE_LICENSE "LICENSE"
!insertmacro MUI_PAGE_DIRECTORY
!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_PAGE_FINISH

!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES

!insertmacro MUI_LANGUAGE "English"

VIProductVersion "$FourPartVersion"
VIAddVersionKey /LANG=`${LANG_ENGLISH} "ProductName" "`${PRODUCT_NAME}"
VIAddVersionKey /LANG=`${LANG_ENGLISH} "CompanyName" "`${PRODUCT_PUBLISHER}"
VIAddVersionKey /LANG=`${LANG_ENGLISH} "LegalCopyright" "Copyright 2026 Mashariq Khan and Coyote Contributors (Apache-2.0)"
VIAddVersionKey /LANG=`${LANG_ENGLISH} "FileDescription" "`${PRODUCT_NAME} Setup"
VIAddVersionKey /LANG=`${LANG_ENGLISH} "FileVersion" "`${PRODUCT_VERSION}"
VIAddVersionKey /LANG=`${LANG_ENGLISH} "ProductVersion" "`${PRODUCT_VERSION}"

Section "Install"
  SetShellVarContext current
  nsExec::ExecToLog '"`$SYSDIR\taskkill.exe" /F /IM coyote-desktop.exe'
  nsExec::ExecToLog '"`$SYSDIR\taskkill.exe" /F /IM coyote-nm-host.exe'
  IfFileExists "`$INSTDIR\coyote.exe" 0 +2
    nsExec::ExecToLog '"`$INSTDIR\coyote.exe" daemon stop'
  nsExec::ExecToLog '"`$SYSDIR\taskkill.exe" /F /IM coyoted.exe'

  SetOutPath "`$INSTDIR"
  File "coyote-desktop.exe"
  File "coyoted.exe"
  File "coyote.exe"
  File "coyote-nm-host.exe"
  File "icon.ico"
  File "LICENSE"
  File "NOTICE"
  File "README.md"

  WriteRegStr HKCU "Software\CoyoteVault" "InstallDir" "`$INSTDIR"
  WriteUninstaller "`$INSTDIR\Uninstall.exe"

  CreateDirectory "`$SMPROGRAMS\Coyote Vault"
  CreateShortcut "`$SMPROGRAMS\Coyote Vault\Coyote Vault.lnk" "`$INSTDIR\coyote-desktop.exe" "" "`$INSTDIR\icon.ico" 0
  CreateShortcut "`$DESKTOP\Coyote Vault.lnk" "`$INSTDIR\coyote-desktop.exe" "" "`$INSTDIR\icon.ico" 0

  WriteRegStr HKCU "`${UNINSTALL_KEY}" "DisplayName" "`${PRODUCT_NAME}"
  WriteRegStr HKCU "`${UNINSTALL_KEY}" "DisplayVersion" "`${PRODUCT_VERSION}"
  WriteRegStr HKCU "`${UNINSTALL_KEY}" "Publisher" "`${PRODUCT_PUBLISHER}"
  WriteRegStr HKCU "`${UNINSTALL_KEY}" "DisplayIcon" "`$INSTDIR\icon.ico"
  WriteRegStr HKCU "`${UNINSTALL_KEY}" "InstallLocation" "`$INSTDIR"
  WriteRegStr HKCU "`${UNINSTALL_KEY}" "UninstallString" '"`$INSTDIR\Uninstall.exe"'
  WriteRegStr HKCU "`${UNINSTALL_KEY}" "QuietUninstallString" '"`$INSTDIR\Uninstall.exe" /S'
  WriteRegDWORD HKCU "`${UNINSTALL_KEY}" "NoModify" 1
  WriteRegDWORD HKCU "`${UNINSTALL_KEY}" "NoRepair" 1
  WriteRegDWORD HKCU "`${UNINSTALL_KEY}" "EstimatedSize" $EstimatedSizeKb
SectionEnd

Section "Uninstall"
  SetShellVarContext current
  nsExec::ExecToLog '"`$SYSDIR\taskkill.exe" /F /IM coyote-desktop.exe'
  nsExec::ExecToLog '"`$SYSDIR\taskkill.exe" /F /IM coyote-nm-host.exe'
  IfFileExists "`$INSTDIR\coyote.exe" 0 +2
    nsExec::ExecToLog '"`$INSTDIR\coyote.exe" daemon stop'
  nsExec::ExecToLog '"`$SYSDIR\taskkill.exe" /F /IM coyoted.exe'

  Delete "`$SMPROGRAMS\Coyote Vault\Coyote Vault.lnk"
  RMDir "`$SMPROGRAMS\Coyote Vault"
  Delete "`$DESKTOP\Coyote Vault.lnk"

  Delete "`$INSTDIR\coyote-desktop.exe"
  Delete "`$INSTDIR\coyoted.exe"
  Delete "`$INSTDIR\coyote.exe"
  Delete "`$INSTDIR\coyote-nm-host.exe"
  Delete "`$INSTDIR\icon.ico"
  Delete "`$INSTDIR\LICENSE"
  Delete "`$INSTDIR\NOTICE"
  Delete "`$INSTDIR\README.md"
  Delete "`$INSTDIR\Uninstall.exe"
  RMDir "`$INSTDIR"

  Delete "`$LOCALAPPDATA\Coyote\NativeMessaging\chromium.com.coyote.vault.nm.json"
  Delete "`$LOCALAPPDATA\Coyote\NativeMessaging\firefox.com.coyote.vault.nm.json"
  RMDir "`$LOCALAPPDATA\Coyote\NativeMessaging"
  RMDir "`$LOCALAPPDATA\Coyote"

  DeleteRegKey HKCU "Software\Google\Chrome\NativeMessagingHosts\com.coyote.vault.nm"
  DeleteRegKey HKCU "Software\Chromium\NativeMessagingHosts\com.coyote.vault.nm"
  DeleteRegKey HKCU "Software\BraveSoftware\Brave-Browser\NativeMessagingHosts\com.coyote.vault.nm"
  DeleteRegKey HKCU "Software\Microsoft\Edge\NativeMessagingHosts\com.coyote.vault.nm"
  DeleteRegKey HKCU "Software\Vivaldi\NativeMessagingHosts\com.coyote.vault.nm"
  DeleteRegKey HKCU "Software\Mozilla\NativeMessagingHosts\com.coyote.vault.nm"
  DeleteRegKey HKCU "Software\LibreWolf\NativeMessagingHosts\com.coyote.vault.nm"
  DeleteRegKey HKCU "`${UNINSTALL_KEY}"
  DeleteRegKey HKCU "Software\CoyoteVault"
SectionEnd
"@
    [System.IO.File]::WriteAllText($NsiPath, $NsiContent, (New-Object System.Text.UTF8Encoding($true)))

    Write-Host "==> Building single-file Windows installer $SetupOutPath"
    & $MakeNsis /V2 /WX $NsiPath
    if ($LASTEXITCODE -ne 0) {
        throw "makensis.exe failed with exit code $LASTEXITCODE"
    }
    if (-not (Test-Path -LiteralPath $SetupOutPath -PathType Leaf)) {
        throw "Expected Windows installer output missing: $SetupOutPath"
    }
    Write-Host "==> Windows installer ready: $SetupOutPath"
} finally {
    if (Test-Path -LiteralPath $WorkDir) {
        Remove-Item -LiteralPath $WorkDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}
