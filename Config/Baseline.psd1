@{
    # The CIS document that the check numbers come from
    CisBenchmark = 'CIS Microsoft Windows 11 Enterprise Benchmark'
    CisVersion   = 'CIS Windows 11 Enteriprise v3.0.0'

    # One entry per check
    Checks       = @(
        @{
            CheckId        = 'WSA-001'
            Name           = 'SMBv1 disabled'
            Function       = 'Test-WsaSmb1'
            CisId          = '18.4.4'
            Severity       = 'High'
            ExpectedValue  = $false
            Recommendation = 'Run: Set-SmbServerConfiguration -EnableSMB1Protocol $false'
        }
        @{
            CheckId        = 'WSA-002'
            Name           = 'LLMNR disabled'
            Function       = 'Test-WsaLlmnr'
            CisId          = '18.6.4.3'
            Severity       = 'Medium'
            ExpectedValue  = 0
            Recommendation = 'Set the group policy "Turn off multicast name resolution" to Enabled'
        }
        @{
            CheckId        = 'WSA-003'
            Name           = 'Script block logging enabled'
            Function       = 'Test-WsaScriptBlockLogging'
            CisId          = '18.10.86.1'
            Severity       = 'Medium'
            ExpectedValue  = 1
            Recommendation = 'Set the group policy "Turn on PowerShell Script Block Logging" to Enabled'
        }
        @{
            CheckId        = 'WSA-004'
            Name           = 'AutoPlay disabled'
            Function       = 'Test-WsaAutoRun'
            CisId          = '18.10.7.3'
            Severity       = 'Medium'
            ExpectedValue  = 255
            Recommendation = 'Set the group policy "Turn off Autoplay" to Enabled: All drives'
        }
                @{
            CheckId        = 'WSA-005'
            Name           = 'WDigest disabled'
            Function       = 'Test-WsaWDigest'
            CisId          = '18.4.8'
            Severity       = 'High'
            ExpectedValue  = 0
            Recommendation = 'Set the group policy "WDigest Authentication" to Disabled'
        }
        @{
            CheckId        = 'WSA-006'
            Name           = 'RDP protected with NLA'
            Function       = 'Test-WsaRdpNla'
            CisId          = '18.10.56.3.9.4'
            Severity       = 'High'
            ExpectedValue  = 1
            Recommendation = 'Turn RDP off, or require Network Level Authentication for remote connections'
        }
        @{
            CheckId        = 'WSA-007'
            Name           = 'Firewall on for all profiles'
            Function       = 'Test-WsaFirewall'
            CisId          = '9.1.1, 9.2.1, 9.3.1'
            Severity       = 'High'
            ExpectedValue  = $true
            Recommendation = 'Run: Set-NetFirewallProfile -All -Enabled True'
        }
                @{
            CheckId        = 'WSA-008'
            Name           = 'Guest account disabled'
            Function       = 'Test-WsaGuestAccount'
            CisId          = '2.3.1.2'
            Severity       = 'Medium'
            ExpectedValue  = $false
            Recommendation = 'Run: Get-LocalUser | Where-Object SID -Like "*-501" | Disable-LocalUser'
        }
        @{
            CheckId        = 'WSA-009'
            Name           = 'Defender real-time protection on'
            Function       = 'Test-WsaDefender'
            CisId          = '18.10.42.10.2'
            Severity       = 'High'
            ExpectedValue  = $true
            Recommendation = 'Run: Set-MpPreference -DisableRealtimeMonitoring $false'
        }
        @{
            CheckId        = 'WSA-010'
            Name           = 'BitLocker on the Windows drive'
            Function       = 'Test-WsaBitLocker'
            CisId          = '18.10.9 (section)'
            Severity       = 'Medium'
            ExpectedValue  = 'On'
            Recommendation = 'Turn on BitLocker for the Windows drive and store the recovery key safely'
        }
                @{
            CheckId        = 'WSA-011'
            Name           = 'Only allowed local administrators'
            Function       = 'Test-WsaLocalAdmin'
            CisId          = 'n/a'
            Severity       = 'High'
            ExpectedValue  = @('Administrator', 'Domain Admins')
            Recommendation = 'Remove accounts that do not need it from the local Administrators group'
        }
        @{
            CheckId        = 'WSA-012'
            Name           = 'Minimum password length'
            Function       = 'Test-WsaPasswordLength'
            CisId          = '1.1.4'
            Severity       = 'Medium'
            ExpectedValue  = 14
            Recommendation = 'Set "Minimum password length" to 14 or more in the domain password policy'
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

