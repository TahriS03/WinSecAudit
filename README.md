# WinSecAudit (WSA)

[![CI](https://github.com/TahriS03/WinSecAudit/actions/workflows/ci.yml/badge.svg)](https://github.com/TahriS03/WinSecAudit/actions/workflows/ci.yml)

WinSecAudit is a PowerShell module that checks Windows machines in a domain against a baseline based on the CIS Benchmark for Windows 11 Enterprise v3.0.0.

WSA is **read-only**: it finds and reports problems, but never changes a setting on the machines it scans.

> **Only scan machines that you own or have written permission for.**

## What it does

- Runs 13 security checks on many machines at the same time, over WinRM
- Finds risky open ports with Nmap
- Shows attack chains: weak settings that are worse together
- Gives every machine a risk score from 0 (safe) to 100 (high risk)
- Compares every scan with the previous one: what is fixed, new or still open
- Writes an HTML report, a JSON file and a log for every scan

## What you need

**On the admin machine**

- PowerShell 7
- [Nmap](https://nmap.org/download) in the PATH. Without Nmap, the checks still run, but the ports are not scanned.

**On the machines you scan**

- Windows PowerShell 5.1, which is part of Windows
- WinRM turned on: run `Enable-PSRemoting` as administrator, or use a group policy
- An account that is local administrator there

## Install

```powershell
git clone https://github.com/TahriS03/WinSecAudit
cd WinSecAudit
Import-Module ./WinSecAudit.psd1
```

## Use

```powershell
# Scan two machines
Invoke-WsaScan -ComputerName CLIENT01, CLIENT02

# Scan all machines in a file, with another account
Invoke-WsaScan -Path ./targets.txt -Credential (Get-Credential)

# Open the report
$scan = Invoke-WsaScan -ComputerName CLIENT01
Invoke-Item $scan.ReportFile

# All help
Get-Help Invoke-WsaScan -Full
```

`targets.txt` has one computer name per line. A CSV file with a `ComputerName` column works too.

Every scan gets its own folder in `Reports`. The history for the comparison is in `History`. Both show the weak points of your machines, so they are in `.gitignore`: keep them private.

## The checks

| Id | Check | CIS number | Severity |
|---|---|---|---|
| WSA-001 | SMBv1 disabled | 18.4.4 | High |
| WSA-002 | LLMNR disabled | 18.6.4.3 | Medium |
| WSA-003 | Script block logging enabled | 18.10.86.1 | Medium |
| WSA-004 | AutoPlay disabled | 18.10.7.3 | Medium |
| WSA-005 | WDigest disabled | 18.4.8 | High |
| WSA-006 | RDP protected with NLA | 18.10.56.3.9.4 | High |
| WSA-007 | Firewall on for all profiles | 9.1.1, 9.2.1, 9.3.1 | High |
| WSA-008 | Guest account disabled | 2.3.1.2 | Medium |
| WSA-009 | Defender real-time protection on | 18.10.42.10.2 | High |
| WSA-010 | BitLocker on the Windows drive | 18.10.9 (section) | Medium |
| WSA-011 | Only allowed local administrators | own check | High |
| WSA-012 | Minimum password length | 1.1.4 | Medium |
| WSA-013 | SMB signing required | 2.3.9.2 | Medium |

Every check gives **Pass**, **Fail** or **Error**. Error means that the setting could not be read, so the result is unknown.

**Risk score:** every Fail adds points (High 10, Medium 5, Low 1), risky open ports included. The maximum is 100.

## The attack chains

Some weak settings are worse together. The rules are in `AttackChains` in `Config/Baseline.psd1`.

| Id | Attack chain | Parts | Severity |
|---|---|---|---|
| CHAIN-01 | NTLM relay | WSA-002 (LLMNR) + WSA-013 (SMB signing) | High |
| CHAIN-02 | Credential theft and lateral movement | WSA-005 (WDigest) + WSA-011 (local administrators) | High |
| CHAIN-03 | Exposed remote desktop | WSA-006 (NLA) + port 3389 open | High |

- **Found:** every part is a Fail.
- **Unknown:** a part could not be measured, and no part is a Pass. So it can be there.
- One Pass breaks the chain, and then it is not shown.

The chains do not change the risk score, because their parts are already counted. WSA looks at one machine at a time. In a real NTLM relay, the logon is captured on one machine and used on another, so also look at the parts on different machines.

## Add your own check

1. Make `Checks/Test-WsaMyCheck.ps1` with a function that takes `-ExpectedValue` and returns `Status`, `ActualValue` and `Reason`. It must work in Windows PowerShell 5.1.
2. Add one entry to `Config/Baseline.psd1`.

The next scan uses it automatically.

## What administrators and security tools will see

WSA runs PowerShell code on the target over WinRM (port 5985) and does not save files there. It only reads:

- The registry (LLMNR, script block logging, AutoPlay, WDigest, RDP)
- `Get-SmbServerConfiguration`, `Get-NetFirewallProfile`, `Get-MpComputerStatus`, `Get-BitLockerVolume`
- `Get-LocalUser`, `Get-LocalGroupMember` and the password policy of the computer

Nmap tries to connect to ports 21, 23, 139, 445, 3389 and 5900. A security tool can report this as a port scan.

## Tests

```powershell
Install-Module Pester -RequiredVersion 5.9.2 -Scope CurrentUser -Force -SkipPublisherCheck
Install-Module PSScriptAnalyzer -Scope CurrentUser

Invoke-Pester -Path ./Tests
Invoke-ScriptAnalyzer -Path . -Recurse
```

The tests replace remote connections with mocks, so they do not need a lab.

GitHub Actions runs the tests and the analyzer on every push and pull request. The build fails when a test fails or when the analyzer finds something. See `.github/workflows/ci.yml`.

## Sources

- [CIS Benchmarks](https://www.cisecurity.org/cis-benchmarks)
- [Wazuh: CIS Windows 11 Enterprise policy file](https://github.com/wazuh/wazuh/tree/main/ruleset/sca/windows), used to look up the CIS numbers
- [Microsoft Learn: Invoke-Command](https://learn.microsoft.com/powershell/module/microsoft.powershell.core/invoke-command)
- [Pester documentation](https://pester.dev/docs/quick-start)
- [PSScriptAnalyzer](https://learn.microsoft.com/powershell/utility-modules/psscriptanalyzer/overview)
- [Nmap XML output](https://nmap.org/book/output-formats-xml-output.html)
- [Claude (Anthropic)](https://claude.ai), AI assistant: helped with the design, the code, the tests and this README, and explained the concepts
