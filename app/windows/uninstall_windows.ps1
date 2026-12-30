<#
.SYNOPSIS
  Remove the SentinelWall UTM Windows install for the current user.

.DESCRIPTION
  Removes the Startup entry, the Start Menu entry, and the
  installed program files (%LOCALAPPDATA%\Programs\SentinelWall).

  Your data in %LOCALAPPDATA%\SentinelWall (settings, quarantine
  vault, logs) is KEPT by default - reinstalling brings everything
  back. Pass -PurgeData to delete the data too; the script says
  plainly that quarantined files are destroyed with it.

.PARAMETER DryRun
  Print every action and change nothing.

.PARAMETER PurgeData
  Also delete %LOCALAPPDATA%\SentinelWall (settings, vault, logs).
#>
[CmdletBinding()]
param(
  [switch]$DryRun,
  [switch]$PurgeData,
  [string]$InstallDir = (Join-Path $env:LOCALAPPDATA 'Programs\SentinelWall'),
  [string]$StartupDir = (Join-Path $env:APPDATA 'Microsoft\Windows\Start Menu\Programs\Startup'),
  [string]$DataDir = (Join-Path $env:LOCALAPPDATA 'SentinelWall')
)

$ErrorActionPreference = 'Stop'

function Remove-Step {
  param([string]$Path, [string]$Label)
  if ($DryRun) {
    Write-Host "dry-run: would remove $Label ($Path)"
  } elseif (Test-Path $Path) {
    Write-Host "Removing $Label ($Path)"
    Remove-Item -Path $Path -Recurse -Force
  } else {
    Write-Host "Already gone: $Label ($Path)"
  }
}

Remove-Step (Join-Path $StartupDir 'SentinelWall.cmd') 'Startup entry'
Remove-Step (Join-Path $env:APPDATA 'Microsoft\Windows\Start Menu\Programs\SentinelWall UTM') 'Start Menu entry'
Remove-Step $InstallDir 'installed program files'

if ($PurgeData) {
  Write-Host 'PurgeData was requested: the data folder holds the'
  Write-Host 'quarantine vault - quarantined files inside it will be'
  Write-Host 'deleted permanently.'
  Remove-Step $DataDir 'data folder (settings, vault, logs)'
} else {
  Write-Host "Kept your data folder: $DataDir"
  Write-Host 'Reinstalling SentinelWall brings your settings and'
  Write-Host 'quarantine vault back. To delete the data too, run this'
  Write-Host 'script again with -PurgeData.'
}

Write-Host ''
if ($DryRun) {
  Write-Host 'Dry run only - nothing was changed.'
} else {
  Write-Host 'SentinelWall is uninstalled.'
}
