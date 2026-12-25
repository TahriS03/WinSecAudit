@{
    # The CIS document that the check numbers come from
    CisBenchmark = 'CIS Microsoft Windows 11 Enterprise Benchmark'
    CisVersion   = '3.0.0'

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
    )
}