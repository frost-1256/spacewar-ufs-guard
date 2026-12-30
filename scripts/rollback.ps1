# SPDX-License-Identifier: MIT
# Safe rollback/uninstaller for EpiUfsGuard.sys.
# Removes ONLY 'EpiUfsGuard' from Disk class LowerFilters (preserving EhStorClass and others),
# and read-back verifies removal BEFORE setting Services\EpiUfsGuard\Start = 4.
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
    [switch]$RemoveBinary
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$diskClassKey = 'HKLM:\SYSTEM\CurrentControlSet\Control\Class\{4d36e967-e325-11ce-bfc1-08002be10318}'
$serviceKey   = 'HKLM:\SYSTEM\CurrentControlSet\Services\EpiUfsGuard'
$driverDst    = Join-Path $env:SystemRoot 'System32\drivers\EpiUfsGuard.sys'

$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Administrator privileges are required.'
}

if (-not (Test-Path -LiteralPath $diskClassKey)) {
    throw "Disk class registry key '$diskClassKey' not found. Failing closed without modifying service Start."
}

# Fail closed if LowerFilters cannot be read reliably.
$classItem = Get-Item -LiteralPath $diskClassKey -ErrorAction Stop
$hasLowerFilters = @($classItem.GetValueNames() | Where-Object { $_ -ieq 'LowerFilters' }).Count -gt 0

$current = @()
$updated = @()
if ($hasLowerFilters) {
    $prop = Get-ItemProperty -LiteralPath $diskClassKey -Name 'LowerFilters' -ErrorAction Stop
    if ($null -eq $prop -or $null -eq $prop.PSObject.Properties['LowerFilters']) {
        throw "Failed to read 'LowerFilters' from '$diskClassKey'. Failing closed without modifying service Start."
    }
    if ($null -ne $prop.LowerFilters) {
        $current = @($prop.LowerFilters | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
    }
    $updated = @($current | Where-Object { $_ -ine 'EpiUfsGuard' })
    Write-Host ('Current Disk LowerFilters : ' + ($current -join ', '))
    Write-Host ('Restored Disk LowerFilters: ' + ($updated -join ', '))

    if ($current.Count -ne $updated.Count) {
        if ($PSCmdlet.ShouldProcess($diskClassKey, 'Remove EpiUfsGuard from Disk LowerFilters')) {
            if ($updated.Count -gt 0) {
                Set-ItemProperty -LiteralPath $diskClassKey -Name 'LowerFilters' -Type MultiString -Value ([string[]]$updated) -ErrorAction Stop
            } else {
                Remove-ItemProperty -LiteralPath $diskClassKey -Name 'LowerFilters' -ErrorAction Stop
            }
        }
    }
} else {
    Write-Host 'Current Disk LowerFilters : <absent>'
}

# Read-back verify EpiUfsGuard is gone from LowerFilters BEFORE disabling the Boot-Start service.
if (-not $WhatIfPreference) {
    $verifyItem = Get-Item -LiteralPath $diskClassKey -ErrorAction Stop
    $verifyHasValue = @($verifyItem.GetValueNames() | Where-Object { $_ -ieq 'LowerFilters' }).Count -gt 0
    $verifyFilters = @()
    if ($verifyHasValue) {
        $verifyProp = Get-ItemProperty -LiteralPath $diskClassKey -Name 'LowerFilters' -ErrorAction Stop
        if ($null -eq $verifyProp -or $null -eq $verifyProp.PSObject.Properties['LowerFilters']) {
            throw 'Read-back of Disk LowerFilters failed. Aborting before setting Services\EpiUfsGuard\Start = 4.'
        }
        if ($null -ne $verifyProp.LowerFilters) {
            $verifyFilters = @($verifyProp.LowerFilters | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
        }
    }
    if (@($verifyFilters | Where-Object { $_ -ieq 'EpiUfsGuard' }).Count -ne 0) {
        throw "Read-back verification FAILED: 'EpiUfsGuard' is still present in Disk LowerFilters ('$($verifyFilters -join ', ')'). Refusing to disable Boot-Start service."
    }
    foreach ($keep in $updated) {
        if ($verifyFilters -notcontains $keep) {
            throw "Read-back verification FAILED: existing filter '$keep' missing from Disk LowerFilters ('$($verifyFilters -join ', ')'). Refusing to disable Boot-Start service."
        }
    }
    Write-Host ('Verified Disk LowerFilters after removal: ' + ($verifyFilters -join ', '))
}

if (Test-Path -LiteralPath $serviceKey) {
    if ($PSCmdlet.ShouldProcess($serviceKey, 'Set EpiUfsGuard Start=4 (disabled)')) {
        & sc.exe config EpiUfsGuard start= disabled | Out-Host
        if ($LASTEXITCODE -ne 0) {
            throw "sc.exe config EpiUfsGuard start= disabled failed with exit code $LASTEXITCODE."
        }
        $svcStart = (Get-ItemProperty -LiteralPath $serviceKey -Name 'Start' -ErrorAction Stop).Start
        if ([int]$svcStart -ne 4) {
            throw "Service Start verification FAILED: expected 4, got '$svcStart'."
        }
    }
}

if ($RemoveBinary -and (Test-Path -LiteralPath $driverDst)) {
    if ($PSCmdlet.ShouldProcess($driverDst, 'Remove System32\drivers\EpiUfsGuard.sys')) {
        Remove-Item -LiteralPath $driverDst -Force -ErrorAction Stop
    }
}

Write-Host 'Rollback complete. Reboot to detach EpiUfsGuard from all disk stacks.'
Write-Host 'Optional DriverStore cleanup after reboot: find the oemXX.inf for EpiUfsGuard.inf via "pnputil /enum-drivers" and run "pnputil /delete-driver oemXX.inf /uninstall".'
Write-Host ''
Write-Host 'Offline WinRE recovery (if system fails to boot):'
Write-Host '  reg load HKLM\OFFLINE C:\Windows\System32\config\SYSTEM'
Write-Host '  reg add "HKLM\OFFLINE\ControlSet001\Control\Class\{4d36e967-e325-11ce-bfc1-08002be10318}" /v LowerFilters /t REG_MULTI_SZ /d "EhStorClass" /f'
Write-Host '  reg add "HKLM\OFFLINE\ControlSet001\Services\EpiUfsGuard" /v Start /t REG_DWORD /d 4 /f'
Write-Host '  reg unload HKLM\OFFLINE'
