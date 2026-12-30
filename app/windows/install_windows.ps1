<#
.SYNOPSIS
  Install SentinelWall UTM for the current Windows user.

.DESCRIPTION
  Per-user install, no administrator rights:
    * Copies the staged application (this folder, produced by
      build_windows_app.py) to %LOCALAPPDATA%\Programs\SentinelWall
    * Writes a Startup-folder entry (SentinelWall.cmd in the user's
      Startup folder) so SentinelWall starts at sign-in
    * Creates a Start Menu entry ("SentinelWall UTM") that opens the
      same launcher

  Your data (settings, quarantine vault, logs) lives separately in
  %LOCALAPPDATA%\SentinelWall and is never touched by install or
  uninstall.

  Python 3.11 or newer must be on PATH (pythonw.exe is used so no
  console window appears). The script checks and explains in plain
  words if Python is missing; it does not install software itself.

.PARAMETER DryRun
  Print every action and change nothing.

.PARAMETER InstallDir
  Override the install directory (used by tests).

.PARAMETER StartupDir
  Override the Startup folder (used by tests).
#>
[CmdletBinding()]
param(
  [switch]$DryRun,
  [string]$InstallDir = (Join-Path $env:LOCALAPPDATA 'Programs\SentinelWall'),
  [string]$StartupDir = (Join-Path $env:APPDATA 'Microsoft\Windows\Start Menu\Programs\Startup')
)

$ErrorActionPreference = 'Stop'
$SourceDir = $PSScriptRoot

function Invoke-Step {
  param([string]$Description, [scriptblock]$Action)
  if ($DryRun) {
    Write-Host "dry-run: $Description"
  } else {
    Write-Host $Description
    & $Action
  }
}

# --- Python check (plain words, no silent installs) -----------------
$pythonw = Get-Command pythonw -ErrorAction SilentlyContinue
$python  = Get-Command python  -ErrorAction SilentlyContinue
if (-not $pythonw -and -not $python) {
  Write-Host ''
  Write-Host 'SentinelWall needs Python 3.11 or newer, and no python or'
  Write-Host 'pythonw command was found on PATH.'
  Write-Host 'Install Python from https://www.python.org/downloads/ and'
  Write-Host 'tick "Add python.exe to PATH" during setup, then run this'
  Write-Host 'installer again. Nothing was installed.'
  exit 1
}
if ($python) {
  $versionText = (& $python.Source --version 2>&1 | Out-String).Trim()
  Write-Host "Found $versionText"
}

# --- Copy the application -------------------------------------------
Invoke-Step "Copy SentinelWall to $InstallDir" {
  New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
  Copy-Item -Path (Join-Path $SourceDir '*') -Destination $InstallDir `
    -Recurse -Force
}

# --- Startup entry (auto-start at sign-in, per user, no admin) ------
$startupCmd = Join-Path $StartupDir 'SentinelWall.cmd'
$startupBody = "@echo off`r`nstart `"`" `"$InstallDir\SentinelWall.cmd`"`r`n"
Invoke-Step "Write Startup entry $startupCmd" {
  New-Item -ItemType Directory -Force -Path $StartupDir | Out-Null
  Set-Content -Path $startupCmd -Value $startupBody -Encoding ASCII
}

# --- Start Menu entry -------------------------------------------------
$startMenuDir = Join-Path $env:APPDATA 'Microsoft\Windows\Start Menu\Programs\SentinelWall UTM'
$shortcutPath = Join-Path $startMenuDir 'SentinelWall UTM.lnk'
Invoke-Step "Create Start Menu entry $shortcutPath" {
  New-Item -ItemType Directory -Force -Path $startMenuDir | Out-Null
  $shell = New-Object -ComObject WScript.Shell
  $shortcut = $shell.CreateShortcut($shortcutPath)
  $shortcut.TargetPath = Join-Path $InstallDir 'SentinelWall.cmd'
  $shortcut.WorkingDirectory = $InstallDir
  $shortcut.Description = 'SentinelWall UTM - Unified Threat Management'
  $shortcut.Save()
}

Write-Host ''
if ($DryRun) {
  Write-Host 'Dry run only - nothing was changed.'
} else {
  Write-Host 'SentinelWall is installed. It will start by itself each'
  Write-Host 'time you sign in. To open it now, use the Start Menu entry'
  Write-Host '"SentinelWall UTM", or run:'
  Write-Host "  $InstallDir\SentinelWall.cmd"
  Write-Host 'The first open shows the sign-in screen; after that, the'
  Write-Host 'console opens on your protected dashboard.'
}
