BeforeAll {
    . "$PSScriptRoot/../Checks/Test-WsaWDigest.ps1"
}

Describe 'Test-WsaWDigest' {
    It 'gives <Expected> when the registry value is <Value>' -ForEach @(
        @{ Value = 0; Expected = 'Pass' }
        @{ Value = 1; Expected = 'Fail' }
        @{ Value = $null; Expected = 'Pass' }
    ) {
        Mock Test-Path { $true }
        Mock Get-ItemProperty { [pscustomobject]@{ UseLogonCredential = $Value } }

        (Test-WsaWDigest -ExpectedValue 0).Status | Should -BeExactly $Expected
    }
}