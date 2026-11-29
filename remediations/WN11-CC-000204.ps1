<#
.SYNOPSIS
    This PowerShell script limits Enhanced diagnostic data to the minimum required to support Windows Analytics by setting LimitEnhancedDiagnosticDataWindowsAnalytics to 1.

.NOTES
    Author          : Anurag Paudel
    LinkedIn        : linkedin.com/in/paudel01anurag/
    GitHub          : github.com/paudel01anurag
    Date Created    : 2026-11-29
    Last Modified   : 2026-11-29
    Version         : 1.0
    CVEs            : N/A
    Plugin IDs      : N/A
    STIG-ID         : WN11-CC-000204
    Documentation   : https://stigaview.com/products/win11/v2r7/WN11-CC-000204/

.TESTED ON
    Date(s) Tested  : 2026-11-29
    Tested By       : Anurag Paudel
    Systems Tested  : Microsoft Windows 11 Pro 25H2 (Build 10.0.26200)
    PowerShell Ver. : 5.1.26100.9818

.USAGE
    Run from an elevated (Run as administrator) PowerShell session.
    The script creates the registry key if it is missing, sets the value, and prints PASS or FAIL.
    No reboot is required for the setting to be detected by a compliance scan.
    Example syntax:
    PS C:\> .\WN11-CC-000204.ps1
#>

# Registry setting required by STIG WN11-CC-000204
$registryPath = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\DataCollection'
$valueName    = 'LimitEnhancedDiagnosticDataWindowsAnalytics'
$valueData    = 1   # 1 = limit Enhanced diagnostic data to what Windows Analytics requires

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
