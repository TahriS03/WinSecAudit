@{
    CisBenchmark = 'Cis microsoft windows 11 enterprise benchmark'
    CisVersion = '3.0.0'
    Checks           = @(
            @{
            CheckId = 'WSA-001'
            Name = 'SMBv1 disabled'
            Function = 'Test-WsaSmb1'
            CisId = '18.4.4'
            Severity = 'High'
            ExpectedValue = $false
            Recommendation = 'Run: Set-SmbServerConfiguration -EnableSMB1Protocol $false'
            }
        )
        

    }

