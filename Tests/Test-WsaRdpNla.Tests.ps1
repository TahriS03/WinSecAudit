BeforeAll {
    . "$PSScriptRoot/../Checks/Test-WsaRdpNla.ps1"
}

Describe 'Test-WsaRdpNla' {
    It 'gives <Expected> when RDP denied is <Denied> and NLA is <Nla>' -ForEach @(
        @{ Denied = 1; Nla = 0; Expected = 'Pass' }
        @{ Denied = 0; Nla = 1; Expected = 'Pass' }
        @{ Denied = 0; Nla = 0; Expected = 'Fail' }
    ) {
        Mock Test-Path { $false }
        Mock Get-ItemProperty { [pscustomobject]@{ fDenyTSConnections = $Denied; UserAuthentication = $Nla } }

        (Test-WsaRdpNla -ExpectedValue 1).Status | Should -BeExactly $Expected
    }

    It 'lets a group policy win from the normal settings' {
        Mock Test-Path { $true }
        Mock Get-ItemProperty { [pscustomobject]@{ fDenyTSConnections = 0; UserAuthentication = 1 } }
        Mock Get-ItemProperty { [pscustomobject]@{ UserAuthentication = 0 } } -ParameterFilter { $Path -like '*Policies*' }

        (Test-WsaRdpNla -ExpectedValue 1).Status | Should -BeExactly 'Fail'
    }
}