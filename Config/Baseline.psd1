@{
    # The CIS document that the check numbers come from
    CisBenchmark = 'CIS Microsoft Windows 11 Enterprise Benchmark'
    CisVersion   = 'CIS Windows 11 Enterprise v3.0.0'

    # One entry per check
    Checks       = @(
        @{
            CheckId        = 'WSA-001'
            Name           = 'SMBv1 disabled'
            Function       = 'Test-WsaSmb1'
            CisId          = '18.4.4'
            Severity       = 'High'
            ExpectedValue  = $false
            WhyItMatters   = 'SMBv1 is outdated and was abused by the WannaCry ransomware.'
            Recommendation = 'Run: Set-SmbServerConfiguration -EnableSMB1Protocol $false'
        }
        @{
            CheckId        = 'WSA-002'
            Name           = 'LLMNR disabled'
            Function       = 'Test-WsaLlmnr'
            CisId          = '18.6.4.3'
            Severity       = 'Medium'
            ExpectedValue  = 0
            WhyItMatters   = 'With LLMNR on, an attacker on the network can pretend to be a server and capture password hashes.'
            Recommendation = 'Set the group policy "Turn off multicast name resolution" to Enabled'
        }
        @{
            CheckId        = 'WSA-003'
            Name           = 'Script block logging enabled'
            Function       = 'Test-WsaScriptBlockLogging'
            CisId          = '18.10.86.1'
            Severity       = 'Medium'
            ExpectedValue  = 1
            WhyItMatters   = 'Without this logging, you cannot see afterwards which PowerShell code an attacker ran.'
            Recommendation = 'Set the group policy "Turn on PowerShell Script Block Logging" to Enabled'
        }
        @{
            CheckId        = 'WSA-004'
            Name           = 'AutoPlay disabled'
            Function       = 'Test-WsaAutoRun'
            CisId          = '18.10.7.3'
            Severity       = 'Medium'
            ExpectedValue  = 255
            WhyItMatters   = 'With AutoPlay on, a USB stick can start harmful software.'
            Recommendation = 'Set the group policy "Turn off Autoplay" to Enabled: All drives'
        }
        @{
            CheckId        = 'WSA-005'
            Name           = 'WDigest disabled'
            Function       = 'Test-WsaWDigest'
            CisId          = '18.4.8'
            Severity       = 'High'
            ExpectedValue  = 0
            WhyItMatters   = 'With WDigest on, Windows keeps passwords in memory as readable text, and tools like Mimikatz can steal them.'
            Recommendation = 'Set the group policy "WDigest Authentication" to Disabled'
        }
        @{
            CheckId        = 'WSA-006'
            Name           = 'RDP protected with NLA'
            Function       = 'Test-WsaRdpNla'
            CisId          = '18.10.56.3.9.4'
            Severity       = 'High'
            ExpectedValue  = 1
            WhyItMatters   = 'Without NLA, anyone can reach the logon screen before proving who they are. BlueKeep abused this.'
            Recommendation = 'Turn RDP off, or require Network Level Authentication for remote connections'
        }
        @{
            CheckId        = 'WSA-007'
            Name           = 'Firewall on for all profiles'
            Function       = 'Test-WsaFirewall'
            CisId          = '9.1.1, 9.2.1, 9.3.1'
            Severity       = 'High'
            ExpectedValue  = $true
            WhyItMatters   = 'Without the firewall, every service on the machine can be reached from the network.'
            Recommendation = 'Run: Set-NetFirewallProfile -All -Enabled True'
        }
        @{
            CheckId        = 'WSA-008'
            Name           = 'Guest account disabled'
            Function       = 'Test-WsaGuestAccount'
            CisId          = '2.3.1.2'
            Severity       = 'Medium'
            ExpectedValue  = $false
            WhyItMatters   = 'With the Guest account on, someone can use the machine without their own account, so you cannot see who it was.'
            Recommendation = 'Run: Get-LocalUser | Where-Object SID -Like "*-501" | Disable-LocalUser'
        }
        @{
            CheckId        = 'WSA-009'
            Name           = 'Defender real-time protection on'
            Function       = 'Test-WsaDefender'
            CisId          = '18.10.42.10.2'
            Severity       = 'High'
            ExpectedValue  = $true
            WhyItMatters   = 'Without real-time protection, malware is not stopped when it starts.'
            Recommendation = 'Run: Set-MpPreference -DisableRealtimeMonitoring $false'
        }
        @{
            CheckId        = 'WSA-010'
            Name           = 'BitLocker on the Windows drive'
            Function       = 'Test-WsaBitLocker'
            CisId          = '18.10.9 (section)'
            Severity       = 'Medium'
            ExpectedValue  = 'On'
            WhyItMatters   = 'Without BitLocker, anyone who steals the machine can read everything on the disk.'
            Recommendation = 'Turn on BitLocker for the Windows drive and store the recovery key safely'
        }
        @{
            CheckId        = 'WSA-011'
            Name           = 'Only allowed local administrators'
            Function       = 'Test-WsaLocalAdmin'
            CisId          = 'n/a'
            Severity       = 'High'
            ExpectedValue  = @('Administrator', 'Domain Admins')
            WhyItMatters   = 'A local administrator can turn off all security, so every extra one is a way in for an attacker.'
            Recommendation = 'Remove accounts that do not need it from the local Administrators group'
        }
        @{
            CheckId        = 'WSA-012'
            Name           = 'Minimum password length'
            Function       = 'Test-WsaPasswordLength'
            CisId          = '1.1.4'
            Severity       = 'Medium'
            ExpectedValue  = 14
            WhyItMatters   = 'Short passwords can be guessed or cracked quickly.'
            Recommendation = 'Set "Minimum password length" to 14 or more in the domain password policy'
        }
        @{
            CheckId        = 'WSA-013'
            Name           = 'SMB signing required'
            Function       = 'Test-WsaSmbSigning'
            CisId          = '2.3.9.2'
            Severity       = 'Medium'
            ExpectedValue  = $true
            WhyItMatters   = 'Without required signing, an attacker on the network can forward the logon of someone else to this machine and get in.'
            Recommendation = 'Set the group policy "Microsoft network server: Digitally sign communications (always)" to Enabled'
        }
    )

    # Weak settings that are worse together. A part is a CheckId or 'Port' with a number from RiskyPorts
    AttackChains = @(
        @{
            ChainId        = 'CHAIN-01'
            Name           = 'NTLM relay'
            Severity       = 'High'
            Parts          = @('WSA-002', 'WSA-013')
            Explanation    = 'With LLMNR on, an attacker on the network can capture a logon from this machine and forward it to another one. Without required SMB signing, this machine also accepts a logon that was captured somewhere else.'
            Recommendation = 'Require SMB signing (WSA-013), so a forwarded logon is refused. Turning off LLMNR (WSA-002) also breaks the chain.'
        }
        @{
            ChainId        = 'CHAIN-02'
            Name           = 'Credential theft and lateral movement'
            Severity       = 'High'
            Parts          = @('WSA-005', 'WSA-011')
            Explanation    = 'Every extra local administrator can read the memory of Windows. With WDigest on, passwords are in there as readable text. An attacker can use them to log on to other machines.'
            Recommendation = 'Turn off WDigest (WSA-005), so there are no readable passwords in memory. Removing the extra administrators (WSA-011) also breaks the chain.'
        }
        @{
            ChainId        = 'CHAIN-03'
            Name           = 'Exposed remote desktop'
            Severity       = 'High'
            Parts          = @('WSA-006', 'Port 3389')
            Explanation    = 'Port 3389 is open and NLA is off, so anyone who can reach this machine gets the logon screen without proving who they are. That helps to guess passwords and to abuse flaws in Remote Desktop.'
            Recommendation = 'Require NLA or turn off Remote Desktop (WSA-006). Closing port 3389 also breaks the chain.'
        }
    )

    # Ports that are risky when they are open
    RiskyPorts   = @(
        @{ Port = 21; Service = 'FTP'; Severity = 'High'; Recommendation = 'Use SFTP: FTP sends passwords as readable text' }
        @{ Port = 23; Service = 'Telnet'; Severity = 'High'; Recommendation = 'Use SSH: Telnet sends passwords as readable text' }
        @{ Port = 139; Service = 'NetBIOS'; Severity = 'Medium'; Recommendation = 'Turn off NetBIOS over TCP/IP' }
        @{ Port = 445; Service = 'SMB'; Severity = 'Medium'; Recommendation = 'Allow SMB only from machines that need it' }
        @{ Port = 3389; Service = 'RDP'; Severity = 'Medium'; Recommendation = 'Allow RDP only from the admin machine' }
        @{ Port = 5900; Service = 'VNC'; Severity = 'High'; Recommendation = 'Remove VNC or allow it only from the admin machine' }
    )
}
