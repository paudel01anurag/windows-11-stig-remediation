<#
.SYNOPSIS
    This PowerShell script restricts Kerberos to AES128, AES256 and future encryption types, preventing the use of the DES and RC4 encryption suites, by setting SupportedEncryptionTypes to 0x7ffffff8.

.NOTES
    Author          : Anurag Paudel
    LinkedIn        : linkedin.com/in/paudel01anurag/
    GitHub          : github.com/paudel01anurag
    Date Created    : 2026-11-29
    Last Modified   : 2026-11-29
    Version         : 1.0
    CVEs            : N/A
    Plugin IDs      : N/A
    STIG-ID         : WN11-SO-000190
    Documentation   : https://stigaview.com/products/win11/v2r7/WN11-SO-000190/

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
    PS C:\> .\WN11-SO-000190.ps1
#>

# Registry setting required by STIG WN11-SO-000190
# 0x7ffffff8 (2147483640) = AES128_HMAC_SHA1 + AES256_HMAC_SHA1 + future encryption types,
# with the DES and RC4 bits (0x1, 0x2, 0x4) cleared
$registryPath = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Kerberos\Parameters'
$valueName    = 'SupportedEncryptionTypes'
$valueData    = 0x7ffffff8

# Stop if the session is not elevated; HKLM policy keys need administrator rights
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
    Write-Error 'This script must be run from an elevated (Run as administrator) PowerShell session.'
    exit 1
}

# Create the registry key, including the parent Kerberos key, if it does not exist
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
    Write-Output ("PASS: {0} = 0x{1:x8} ({1}) (REG_DWORD) at {2}" -f $valueName, $currentData, $registryPath)
}
else {
    Write-Error "FAIL: $valueName is '$currentData' ($currentType) at $registryPath; expected $valueData (DWord)."
    exit 1
}
