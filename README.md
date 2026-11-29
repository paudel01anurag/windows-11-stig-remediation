# Windows 11 DISA STIG Remediation

Ten PowerShell remediations for DISA STIG findings on Windows 11, each one identified by a
credentialed Tenable compliance scan, fixed with the script below, and confirmed closed by a
follow-up scan.

One script closes one STIG ID, so every change can be reviewed, applied and rolled back on
its own.

## Remediations

| STIG ID | Severity | Requirement | Script | Result |
|---|---|---|---|---|
| [WN11-EP-000310](https://stigaview.com/products/win11/v2r7/WN11-EP-000310/) | CAT II (medium) | Windows 11 Kernel (Direct Memory Access) DMA Protection must be enabled. | [WN11-EP-000310.ps1](remediations/WN11-EP-000310.ps1) | Passed on Tenable rescan |
| [WN11-CC-000204](https://stigaview.com/products/win11/v2r7/WN11-CC-000204/) | CAT II (medium) | Enhanced diagnostic data must be limited to the minimum required to support Windows Analytics. | [WN11-CC-000204.ps1](remediations/WN11-CC-000204.ps1) | Passed on Tenable rescan |
| [WN11-CC-000195](https://stigaview.com/products/win11/v2r7/WN11-CC-000195/) | CAT II (medium) | Enhanced anti-spoofing for facial recognition must be enabled on Windows 11. | [WN11-CC-000195.ps1](remediations/WN11-CC-000195.ps1) | Passed on Tenable rescan |
| [WN11-CC-000326](https://stigaview.com/products/win11/v2r7/WN11-CC-000326/) | CAT II (medium) | PowerShell script block logging must be enabled on Windows 11. | [WN11-CC-000326.ps1](remediations/WN11-CC-000326.ps1) | Passed on Tenable rescan |
| [WN11-CC-000310](https://stigaview.com/products/win11/v2r7/WN11-CC-000310/) | CAT II (medium) | Users must be prevented from changing installation options. | [WN11-CC-000310.ps1](remediations/WN11-CC-000310.ps1) | Passed on Tenable rescan |
| [WN11-CC-000110](https://stigaview.com/products/win11/v2r7/WN11-CC-000110/) | CAT II (medium) | Printing over HTTP must be prevented. | [WN11-CC-000110.ps1](remediations/WN11-CC-000110.ps1) | Passed on Tenable rescan |
| [WN11-CC-000090](https://stigaview.com/products/win11/v2r7/WN11-CC-000090/) | CAT II (medium) | Group Policy objects must be reprocessed even if they have not changed. | [WN11-CC-000090.ps1](remediations/WN11-CC-000090.ps1) | Passed on Tenable rescan |
| [WN11-AU-000054](https://stigaview.com/products/win11/v2r7/WN11-AU-000054/) | CAT II (medium) | The system must be configured to audit Logon/Logoff - Account Lockout failures. | [WN11-AU-000054.ps1](remediations/WN11-AU-000054.ps1) | Passed on Tenable rescan |
| [WN11-CC-000105](https://stigaview.com/products/win11/v2r7/WN11-CC-000105/) | CAT II (medium) | Web publishing and online ordering wizards must be prevented from downloading a list of providers. | [WN11-CC-000105.ps1](remediations/WN11-CC-000105.ps1) | Passed on Tenable rescan |
| [WN11-SO-000190](https://stigaview.com/products/win11/v2r7/WN11-SO-000190/) | CAT II (medium) | Kerberos encryption types must be configured to prevent the use of DES and RC4 encryption suites. | [WN11-SO-000190.ps1](remediations/WN11-SO-000190.ps1) | Passed on Tenable rescan |

## Method

1. **Scan.** A credentialed Tenable scan audits the host against the DISA Microsoft
   Windows 11 STIG and reports the failed checks.
2. **Remediate.** The script for the failed STIG ID applies the required setting.
3. **Verify on the host.** The script reads the setting back and reports `PASS` or `FAIL`.
4. **Rescan.** A second Tenable scan confirms the check now passes. Only remediations that
   passed the rescan are published here.

## How the scripts are built

Every script follows the same structure:

1. **Header** with the STIG ID, a link to the requirement, and the system it was tested on.
2. **Elevation check** that stops with a clear message if the session is not running as
   administrator.
3. **Remediation** that applies the required setting: a registry policy value, created
   with its key if missing, or an advanced audit policy subcategory set with `auditpol`.
4. **Verification** that reads the setting back and prints `PASS` or `FAIL`, returning a
   non-zero exit code on failure.

## Usage

Run the script for the STIG ID from an elevated PowerShell session on the target machine:

```powershell
.\remediations\WN11-EP-000310.ps1
```

Each script prints `PASS` with the setting it applied, or `FAIL` with the value it found.

## Environment

- Microsoft Windows 11 Pro 25H2 (build 10.0.26200), Azure virtual machine, LogN Pacific Cyber Range
- Windows PowerShell 5.1
- Tenable Vulnerability Management, credentialed scan with the DISA Microsoft Windows 11 STIG audit
