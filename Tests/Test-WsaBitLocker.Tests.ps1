BeforeAll {
    . "$PSScriptRoot/../Checks/Test-WsaBitLocker.ps1"
}

Describe 'Test-WsaBitLocker' {
    It 'gives <Expected> when protection is <Value>' -ForEach @(
        @{ Value = 'On'; Expected = 'Pass' }
        @{ Value = 'Off'; Expected = 'Fail' }
        @{ Value = 'Unknown'; Expected = 'Fail' }
    ) {
        Mock Get-BitLockerVolume { [pscustomobject]@{ ProtectionStatus = $Value } }

        (Test-WsaBitLocker -ExpectedValue 'On').Status | Should -BeExactly $Expected
    }
}