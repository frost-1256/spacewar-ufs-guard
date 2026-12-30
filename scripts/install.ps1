# SPDX-License-Identifier: MIT
# Safe installer for EpiUfsGuard.sys (Boot-Start KMDF Disk LowerFilter).
# Run ONLY on the target Windows 11 ARM64 device with test-signing enabled and a verified backup/WinRE path.
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [string]$PackageDir = '',
    [string]$BackupFile = '',
    [switch]$Force
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$scriptRoot = if (-not [string]::IsNullOrWhiteSpace($PSScriptRoot)) {
    $PSScriptRoot
} elseif (-not [string]::IsNullOrWhiteSpace($MyInvocation.MyCommand.Path)) {
    Split-Path -Parent $MyInvocation.MyCommand.Path
} else {
    (Get-Location).Path
}
if ([string]::IsNullOrWhiteSpace($PackageDir)) {
    $PackageDir = Join-Path $scriptRoot '..\build\driver'
}
if ([string]::IsNullOrWhiteSpace($BackupFile)) {
    $BackupFile = Join-Path $scriptRoot ("disk_lowerfilters_backup_{0}.txt" -f (Get-Date -Format 'yyyyMMdd_HHmmss'))
}

$diskClassKey = 'HKLM:\SYSTEM\CurrentControlSet\Control\Class\{4d36e967-e325-11ce-bfc1-08002be10318}'
$serviceKey   = 'HKLM:\SYSTEM\CurrentControlSet\Services\EpiUfsGuard'
$driverSrc    = Join-Path $PackageDir 'EpiUfsGuard.sys'
$infSrc       = Join-Path $PackageDir 'EpiUfsGuard.inf'
$catSrc       = Join-Path $PackageDir 'epiufsguard.cat'

if (-not (Test-Path -LiteralPath $driverSrc) -or
    -not (Test-Path -LiteralPath $infSrc) -or
    -not (Test-Path -LiteralPath $catSrc)) {
    throw "Missing driver package files in '$PackageDir' (expected EpiUfsGuard.sys, EpiUfsGuard.inf, epiufsguard.cat)."
}

$arch = [System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture
if ($arch -ne 'Arm64') {
    throw "Refusing to install ARM64 Boot-Start driver on non-ARM64 host ($arch)."
}

$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Administrator privileges are required.'
}

$bcdOut = (& bcdedit.exe /enum '{current}') 2>&1 | Out-String
if ($bcdOut -notmatch '(?im)^\s*testsigning\s+Yes\s*$') {
    throw 'testsigning is not enabled on {current}. Aborting so Windows does not reject a boot-start test-signed filter.'
}

if (-not (Test-Path -LiteralPath $diskClassKey)) {
    throw "Disk class registry key '$diskClassKey' not found. Aborting."
}

$classItem = Get-Item -LiteralPath $diskClassKey -ErrorAction Stop
$hasLowerFilters = @($classItem.GetValueNames() | Where-Object { $_ -ieq 'LowerFilters' }).Count -gt 0
$currentFilters = @()
if ($hasLowerFilters) {
    $rawFilters = (Get-ItemProperty -LiteralPath $diskClassKey -Name 'LowerFilters' -ErrorAction Stop).LowerFilters
    if ($null -ne $rawFilters) {
        $currentFilters = @($rawFilters | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
    }
}

$newFilters = @($currentFilters)
if ($newFilters -notcontains 'EpiUfsGuard') {
    # Append EpiUfsGuard while strictly preserving all existing entries (e.g. EhStorClass).
    $newFilters += 'EpiUfsGuard'
}

Write-Host ('Package directory        : ' + $PackageDir)
Write-Host ('Backup file              : ' + $BackupFile)
Write-Host ('Current Disk LowerFilters: ' + ($currentFilters -join ', '))
Write-Host ('Target  Disk LowerFilters: ' + ($newFilters -join ', '))

if ($WhatIfPreference) {
    [void]$PSCmdlet.ShouldProcess(
        $diskClassKey,
        "Add driver '$infSrc', verify Boot-Start signed .sys, back up to '$BackupFile', and set LowerFilters to '$($newFilters -join ', ')'"
    )
    return
}

if (-not $Force) {
    $prompt = "Install Boot-Start Disk LowerFilter 'EpiUfsGuard' from '$PackageDir' and set Disk LowerFilters to '$($newFilters -join ', ')'? (Backup: '$BackupFile')"
    if (-not $PSCmdlet.ShouldContinue($prompt, 'Confirm EpiUfsGuard Boot-Start Filter Install')) {
        Write-Host 'Aborted by user.'
        return
    }
}

# Step 1: Add driver package via pnputil and verify service registration + Boot-Start + signed .sys BEFORE touching LowerFilters.
& pnputil.exe /add-driver $infSrc /install | Out-Host
if ($LASTEXITCODE -ne 0 -and $LASTEXITCODE -ne 3010) {
    throw "pnputil.exe failed with exit code $LASTEXITCODE. Aborting before touching Disk LowerFilters."
}

if (-not (Test-Path -LiteralPath $serviceKey)) {
    throw "Service key '$serviceKey' does not exist after pnputil. Aborting before touching Disk LowerFilters."
}

$svcProps = Get-ItemProperty -LiteralPath $serviceKey -ErrorAction Stop
if ($null -eq $svcProps.PSObject.Properties['Start'] -or [int]$svcProps.Start -ne 0) {
    $actualStart = if ($null -ne $svcProps.PSObject.Properties['Start']) { $svcProps.Start } else { '<missing>' }
    throw "Service Start value is '$actualStart' (expected 0 / SERVICE_BOOT_START). Aborting before touching Disk LowerFilters."
}

if ($null -eq $svcProps.PSObject.Properties['ImagePath'] -or [string]::IsNullOrWhiteSpace($svcProps.ImagePath)) {
    throw "Service ImagePath is missing. Aborting before touching Disk LowerFilters."
}
$imgPath = [string]$svcProps.ImagePath
if ($imgPath -match '^\\SystemRoot\\') {
    $resolvedPath = $imgPath -replace '^\\SystemRoot\\', ($env:SystemRoot + '\')
} elseif ($imgPath -match '^(?i)System32\\') {
    $resolvedPath = Join-Path $env:SystemRoot $imgPath
} else {
    $resolvedPath = $imgPath
}
if (-not (Test-Path -LiteralPath $resolvedPath -PathType Leaf)) {
    throw "Service ImagePath '$resolvedPath' (from '$imgPath') does not exist. Aborting before touching Disk LowerFilters."
}

$sig = Get-AuthenticodeSignature -LiteralPath $resolvedPath
if ($null -eq $sig -or $null -eq $sig.SignerCertificate -or
    $sig.Status -in @('NotSigned', 'HashMismatch', 'NotSupportedFileFormat')) {
    $sigStatus = if ($null -ne $sig) { $sig.Status } else { '<null>' }
    throw "Resolved driver binary '$resolvedPath' is not validly signed (Status=$sigStatus). Aborting before touching Disk LowerFilters."
}
Write-Host ("Verified Service Start=0, ImagePath='$resolvedPath', SigStatus=$($sig.Status), Subject='$($sig.SignerCertificate.Subject)'")

# Step 2: Back up current LowerFilters to timestamped file.
$backupDir = Split-Path -Parent $BackupFile
if (-not [string]::IsNullOrWhiteSpace($backupDir) -and -not (Test-Path -LiteralPath $backupDir)) {
    New-Item -ItemType Directory -Path $backupDir -Force | Out-Null
}
Set-Content -LiteralPath $BackupFile -Value $currentFilters -Encoding ASCII -ErrorAction Stop
if (-not (Test-Path -LiteralPath $BackupFile -PathType Leaf)) {
    throw "Backup file '$BackupFile' could not be verified after writing. Aborting before touching Disk LowerFilters."
}
Write-Host "Backed up current LowerFilters to '$BackupFile'."

# Step 3: Write LowerFilters preserving existing entries (e.g. EhStorClass) with EpiUfsGuard added once.
Set-ItemProperty -LiteralPath $diskClassKey -Name 'LowerFilters' -Type MultiString -Value ([string[]]$newFilters) -ErrorAction Stop

# Step 4: Read-back verify LowerFilters.
$readBackRaw = (Get-ItemProperty -LiteralPath $diskClassKey -Name 'LowerFilters' -ErrorAction Stop).LowerFilters
$readBack = @($readBackRaw | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
$epiCount = @($readBack | Where-Object { $_ -ieq 'EpiUfsGuard' }).Count
if ($epiCount -ne 1) {
    throw "Read-back verification FAILED: expected exactly 1 'EpiUfsGuard' in LowerFilters, got $epiCount (actual: '$($readBack -join ', ')')."
}
foreach ($existing in $currentFilters) {
    if ($readBack -notcontains $existing) {
        throw "Read-back verification FAILED: existing filter '$existing' missing from LowerFilters (actual: '$($readBack -join ', ')')."
    }
}

Write-Host ('Verified Disk LowerFilters: ' + ($readBack -join ', '))
Write-Host 'Installed EpiUfsGuard (reboot required to attach to disk stacks).'
Write-Host 'Verify after reboot with: epiufsguardctl.exe stats'
