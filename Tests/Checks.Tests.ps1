BeforeAll {
    . "$PSScriptRoot/../Checks/Test-WsaSmb1.ps1"
    . "$PSScriptRoot/../Checks/Test-WsaLlmnr.ps1"
    . "$PSScriptRoot/../Checks/Test-WsaScriptBlockLogging.ps1"
    . "$PSScriptRoot/../Checks/Test-WsaAutoRun.ps1"
    . "$PSScriptRoot/../Private/ConvertTo-WsaCheckResult.ps1"
}

Describe 'Test-WsaSmb1' {
    It 'passes when SMBv1 is off' {
        Mock Get-SmbServerConfiguration { [pscustomobject]@{ EnableSMB1Protocol = $false } }

        $result = Test-WsaSmb1 -ExpectedValue $false
        $result.Status | Should -BeExactly 'Pass'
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
}

Describe 'ConvertTo-WsaCheckResult' {
    It 'returns exactly the 11 fields of the contract' {
        $check = @{ CheckId = 'T-1'; Name = 'Test'; CisId = '1.1'; Severity = 'High'; ExpectedValue = $false; WhyItMatters = 'It is risky.'; Recommendation = 'Fix it' }
        $measurement = [pscustomobject]@{ Status = 'Fail'; ActualValue = $true; Reason = 'It is on.' }

        $computer = 'PC1'

        $result = ConvertTo-WsaCheckResult -Check $check -Measurement $measurement -CisVersion '3.0.0' -ComputerName $computer

        $expected = 'CheckId', 'Name', 'CisId', 'CisVersion', 'Severity', 'Status', 'ActualValue', 'ExpectedValue', 'Reason', 'Recommendation', 'ComputerName'
        $result.PSObject.Properties.Name | Should -Be $expected
        $result.ComputerName | Should -Be $computer
        $result.Reason | Should -Be 'It is on. It is risky.'
    }
}

Describe 'Test-WsaLlmnr' {
    It 'gives <Expected> when the registry value is <Value>' -ForEach @(
        @{ Value = 0; Expected = 'Pass' }
        @{ Value = 1; Expected = 'Fail' }
        @{ Value = $null; Expected = 'Fail' }
    ) {
        Mock Test-Path { $true }
        Mock Get-ItemProperty { [pscustomobject]@{ EnableMulticast = $Value } }

        (Test-WsaLlmnr -ExpectedValue 0).Status | Should -BeExactly $Expected
    }

    It 'fails when the policy key does not exist' {
        Mock Test-Path { $false }

        $result = Test-WsaLlmnr -ExpectedValue 0
        $result.Status | Should -BeExactly 'Fail'
        $result.ActualValue | Should -Be 'Not configured'
    }
}

Describe 'Test-WsaScriptBlockLogging' {
    It 'gives <Expected> when the registry value is <Value>' -ForEach @(
        @{ Value = 1; Expected = 'Pass' }
        @{ Value = 0; Expected = 'Fail' }
        @{ Value = $null; Expected = 'Fail' }
    ) {
        Mock Test-Path { $true }
        Mock Get-ItemProperty { [pscustomobject]@{ EnableScriptBlockLogging = $Value } }

        (Test-WsaScriptBlockLogging -ExpectedValue 1).Status | Should -BeExactly $Expected
    }

    It 'fails when the policy key does not exist' {
        Mock Test-Path { $false }

        $result = Test-WsaScriptBlockLogging -ExpectedValue 1
        $result.Status | Should -BeExactly 'Fail'
        $result.ActualValue | Should -Be 'Not configured'
    }
}

Describe 'Test-WsaAutoRun' {
    It 'gives <Expected> when the registry value is <Value>' -ForEach @(
        @{ Value = 255; Expected = 'Pass' }
        @{ Value = 145; Expected = 'Fail' }
        @{ Value = $null; Expected = 'Fail' }
    ) {
        Mock Test-Path { $true }
        Mock Get-ItemProperty { [pscustomobject]@{ NoDriveTypeAutoRun = $Value } }

        (Test-WsaAutoRun -ExpectedValue 255).Status | Should -BeExactly $Expected
    }

    It 'fails when the policy key does not exist' {
        Mock Test-Path { $false }

        $result = Test-WsaAutoRun -ExpectedValue 255
        $result.Status | Should -BeExactly 'Fail'
        $result.ActualValue | Should -Be 'Not configured'
    }
}
