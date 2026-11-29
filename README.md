# Windows 11 DISA STIG Remediation

PowerShell scripts that remediate individual DISA STIG findings on Windows 11.

Each finding here was identified with a credentialed Tenable compliance scan against the
DISA Microsoft Windows 11 STIG on a lab virtual machine, then fixed with the script listed
below. One script fixes one STIG ID, so every change can be reviewed, applied and rolled
back on its own.

## Remediations

| STIG ID | Severity | Requirement | Script |
|---|---|---|---|
| [WN11-EP-000310](https://stigaview.com/products/win11/v2r7/WN11-EP-000310/) | CAT II (medium) | Windows 11 Kernel (Direct Memory Access) DMA Protection must be enabled. | [WN11-EP-000310.ps1](remediations/WN11-EP-000310.ps1) |

## How the scripts are built

Every script follows the same structure:

1. **Header** with the STIG ID, a link to the requirement, and the system it was tested on.
2. **Elevation check** that stops with a clear message if the session is not running as
   administrator.
3. **Remediation** that creates the registry key or policy setting if it is missing and
   sets the required value.
4. **Verification** that reads the setting back and prints `PASS` or `FAIL`, returning a
   non-zero exit code on failure.

## Usage

Run from an elevated PowerShell session on the target machine:

```powershell
.\remediations\WN11-EP-000310.ps1
```

Expected output:

```text
PASS: DeviceEnumerationPolicy = 0 (REG_DWORD) at HKLM:\SOFTWARE\Policies\Microsoft\Windows\Kernel DMA Protection
```

Rescan the machine afterwards to confirm the finding is closed.

## Test environment

- Microsoft Windows 11 Pro 25H2 (build 10.0.26200), Azure virtual machine
- Windows PowerShell 5.1
- Tenable Vulnerability Management, credentialed scan with the DISA Windows 11 STIG audit

## Notes

These scripts were written and tested in a lab. Review each one and test it in a
non-production environment before applying it to systems you are responsible for.
