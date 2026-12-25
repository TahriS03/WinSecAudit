BeforeAll {
    . "$PSScriptRoot/../Checks/Test-WsaDefender.ps1"
}

Describe 'Test-WsaDefender' {
    It 'gives <Expected> when real-time protection is <Value>' -ForEach @(
        @{ Value = $true; Expected = 'Pass' }
        @{ Value = $false; Expected = 'Fail' }
    ) {
        Mock Get-MpComputerStatus { [pscustomobject]@{ RealTimeProtectionEnabled = $Value } }

        (Test-WsaDefender -ExpectedValue $true).Status | Should -BeExactly $Expected
    }
}