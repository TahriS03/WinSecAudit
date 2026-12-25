BeforeAll {
    . "$PSScriptRoot/../Checks/Test-WsaSmb1.ps1"
    . "$PSScriptRoot/../Private/ConvertTo-WsaCheckResult.ps1"
}

Describe 'Test-WsaSmb1' {
    It 'passes when SMBv1 is off' {
        Mock Get-SmbServerConfiguration { [pscustomobject]@{ EnableSMB1Protocol = $false } }

        $result = Test-WsaSmb1 -ExpectedValue $false
        $result.Status | Should -BeExactly 'pass'
        $result.ActualValue | Should -BeFalse
    }
        It 'fails when SMBv1 is on' {
        Mock Get-SmbServerConfiguration { [pscustomobject]@{ EnableSMB1Protocol = $true } }

        $result = Test-WsaSmb1 -ExpectedValue $false
        $result.Status | Should -BeExactly 'Fail'
        $result.ActualValue | Should -BeTrue
    }

    It 'gives an error when the setting cannot be read' {
        Mock Get-SmbServerConfiguration { throw 'Access is denied' }

        { Test-WsaSmb1 -ExpectedValue $false } | Should -Throw '*Access is denied*'
    }
    Describe 'ConvertTo-WsaCheckResult' {
    It 'returns exactly the 11 fields of the contract' {
        $computer = 'PC1'
        $check = @{ CheckId = 'T-1'; Name = 'Test'; CisId = '1.1'; Severity = 'High'; ExpectedValue = $false; Recommendation = 'Fix it' }
        $measurement = [pscustomobject]@{ Status = 'Fail'; ActualValue = $true; Reason = 'It is on.' }

        $result = ConvertTo-WsaCheckResult -Check $check -Measurement $measurement -CisVersion '3.0.0' -ComputerName $computer

        $expected = 'CheckId', 'Name', 'CisId', 'CisVersion', 'Severity', 'Status', 'ActualValue', 'ExpectedValue', 'Reason', 'Recommendation', 'ComputerName'
        $result.PSObject.Properties.Name | Should -Be $expected
        $result.ComputerName | Should -Be $computer
    }
}
}