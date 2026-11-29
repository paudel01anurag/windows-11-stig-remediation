<#
.SYNOPSIS
    This PowerShell script configures the system to audit Logon/Logoff - Account Lockout failures using the advanced audit policy.

.NOTES
    Author          : Anurag Paudel
    LinkedIn        : linkedin.com/in/paudel01anurag/
    GitHub          : github.com/paudel01anurag
    Date Created    : 2026-11-29
    Last Modified   : 2026-11-29
    Version         : 1.0
    CVEs            : N/A
    Plugin IDs      : N/A
    STIG-ID         : WN11-AU-000054
    Documentation   : https://stigaview.com/products/win11/v2r7/WN11-AU-000054/

.TESTED ON
    Date(s) Tested  : 2026-11-29
    Tested By       : Anurag Paudel
    Systems Tested  : Microsoft Windows 11 Pro 25H2 (Build 10.0.26200)
    PowerShell Ver. : 5.1.26100.9818

.USAGE
    Run from an elevated (Run as administrator) PowerShell session.
    The script enables Failure auditing for the Account Lockout subcategory, leaves the
    existing Success setting unchanged, and prints PASS or FAIL.
    No reboot is required for the setting to be detected by a compliance scan.
    Example syntax:
    PS C:\> .\WN11-AU-000054.ps1
#>

# Audit policy subcategory required by STIG WN11-AU-000054
# The GUID identifies Logon/Logoff >> Account Lockout and works on any display language
$subcategoryName = 'Account Lockout'
$subcategoryGuid = '{0CCE9217-69AE-11D9-BED3-505054503030}'

# Stop if the session is not elevated; changing audit policy needs administrator rights
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
    Write-Error 'This script must be run from an elevated (Run as administrator) PowerShell session.'
    exit 1
}

# Enable Failure auditing; the Success setting is not passed, so it stays as it is
auditpol.exe /set "/subcategory:$subcategoryGuid" /failure:enable | Out-Null
if ($LASTEXITCODE -ne 0) {
    Write-Error "FAIL: auditpol could not set the $subcategoryName subcategory (exit code $LASTEXITCODE)."
    exit 1
}

# Verify the result by reading the effective setting back as CSV
$current = auditpol.exe /get "/subcategory:$subcategoryGuid" /r |
    Where-Object { $_ } |
    ConvertFrom-Csv
$setting = $current.'Inclusion Setting'

if ($setting -match 'Failure') {
    Write-Output "PASS: Logon/Logoff >> $subcategoryName is audited for '$setting'"
}
else {
    Write-Error "FAIL: Logon/Logoff >> $subcategoryName is audited for '$setting'; expected Failure."
    exit 1
}
