<#
.SYNOPSIS
  Copy the deployable parts of this repo to a Linux host and run one of the server-side scripts there.
.EXAMPLE
  .\scripts\remote.ps1 -TargetHost <host> -Script scripts/deploy.sh -Arguments '--rules 00,10'
  .\scripts\remote.ps1 -TargetHost <host> -Script scripts/health.sh
.NOTES
  The host is always a parameter (or $env:AUDITD_MODULAR_HOST); no address is stored in the repo.
  Uses the OpenSSH client and your ~/.ssh/config. Files go to /root/auditd-modular on the host.
#>
param(
  [string]$TargetHost = $env:AUDITD_MODULAR_HOST,
  [Parameter(Mandatory = $true)][string]$Script,
  [string]$Arguments = '',
  [string]$RemoteDir = '/root/auditd-modular'
)
$ErrorActionPreference = 'Stop'
if (-not $TargetHost) { throw 'Set -TargetHost or $env:AUDITD_MODULAR_HOST' }

$repo = Split-Path -Parent $PSScriptRoot
$stage = Join-Path ([IO.Path]::GetTempPath()) ("auditd-modular-" + [guid]::NewGuid())
New-Item -ItemType Directory -Path $stage | Out-Null
try {
  foreach ($d in 'rules.d', 'laurel', 'auditd', 'scripts', 'tests') {
    Copy-Item -Recurse -Path (Join-Path $repo $d) -Destination $stage
  }
  # Host programs: sources only (rust/target is a build of this workstation, not of the host); deploy.sh builds
  # them on the host when cargo is installed there (README, "Build the host programs")
  New-Item -ItemType Directory -Path (Join-Path $stage 'rust') | Out-Null
  foreach ($f in 'Cargo.toml', 'Cargo.lock', 'tables.json', 'src') {
    Copy-Item -Recurse -Path (Join-Path $repo "rust\$f") -Destination (Join-Path $stage 'rust')
  }
  # Normalize line endings and strip BOMs so sh does not choke
  Get-ChildItem -Recurse -File $stage | Where-Object { $_.Extension -ne '.ps1' } | ForEach-Object {
    $text = [IO.File]::ReadAllText($_.FullName) -replace "`r`n", "`n"
    [IO.File]::WriteAllText($_.FullName, $text, (New-Object Text.UTF8Encoding $false))
  }
  ssh -o BatchMode=yes $TargetHost "rm -rf '$RemoteDir' && mkdir -p '$RemoteDir'"
  scp -q -r -o BatchMode=yes (Join-Path $stage '*') "${TargetHost}:$RemoteDir/"
  ssh -o BatchMode=yes $TargetHost "cd '$RemoteDir' && sh '$Script' $Arguments"
}
finally {
  Remove-Item -Recurse -Force $stage
}
