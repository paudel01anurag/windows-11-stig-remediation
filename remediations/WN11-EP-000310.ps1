<#
.SYNOPSIS
    This PowerShell script enables Windows 11 Kernel DMA (Direct Memory Access) Protection by setting the enumeration policy for external devices incompatible with Kernel DMA Protection to "Block All" (DeviceEnumerationPolicy = 0).

.NOTES
    Author          : Anurag Paudel
    LinkedIn        : linkedin.com/in/paudel01anurag/
    GitHub          : github.com/paudel01anurag
    Date Created    : 2026-11-28
    Last Modified   : 2026-11-28
    Version         : 1.0
    CVEs            : N/A
    Plugin IDs      : N/A
    STIG-ID         : WN11-EP-000310
    Documentation   : https://stigaview.com/products/win11/v2r7/WN11-EP-000310/

.TESTED ON
    Date(s) Tested  : 2026-11-28
    Tested By       : Anurag Paudel
    Systems Tested  : Microsoft Windows 11 Pro 25H2 (Build 10.0.26200)
    PowerShell Ver. : 5.1.26100.9818

.USAGE
    Run from an elevated (Run as administrator) PowerShell session.
    The script creates the registry key if it is missing, sets the value, and prints PASS or FAIL.
    No reboot is required for the setting to be detected by a compliance scan.
    Example syntax:
    PS C:\> .\WN11-EP-000310.ps1
#>

# Registry setting required by STIG WN11-EP-000310
$registryPath = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Kernel DMA Protection'
$valueName    = 'DeviceEnumerationPolicy'
$valueData    = 0   # 0 = Block All

# Stop if the session is not elevated; HKLM policy keys need administrator rights
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
    Write-Error 'This script must be run from an elevated (Run as administrator) PowerShell session.'
    exit 1
}

# Create the registry key if it does not exist
if (-not (Test-Path -Path $registryPath)) {
    New-Item -Path $registryPath -Force -ErrorAction Stop | Out-Null
}

# Set the value as a DWORD
New-ItemProperty -Path $registryPath -Name $valueName -Value $valueData -PropertyType DWord -Force -ErrorAction Stop | Out-Null

# Verify the result
$key         = Get-Item -Path $registryPath
$currentData = $key.GetValue($valueName)
$currentType = $key.GetValueKind($valueName)

if ($currentData -eq $valueData -and $currentType -eq 'DWord') {
    Write-Output "PASS: $valueName = $currentData (REG_DWORD) at $registryPath"
}
else {
    Write-Error "FAIL: $valueName is '$currentData' ($currentType) at $registryPath; expected $valueData (DWord)."
    exit 1
}
