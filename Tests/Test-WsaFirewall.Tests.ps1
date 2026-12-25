BeforeAll {
    . "$PSScriptRoot/../Checks/Test-WsaFirewall.ps1"
}

Describe 'Test-WsaFirewall' {
    It 'passes when all profiles are on' {
        Mock Get-NetFirewallProfile {
            [pscustomobject]@{ Name = 'Domain'; Enabled = 'True' }
            [pscustomobject]@{ Name = 'Private'; Enabled = 'True' }
            [pscustomobject]@{ Name = 'Public'; Enabled = 'True' }
        }

        (Test-WsaFirewall -ExpectedValue $true).Status | Should -BeExactly 'Pass'
    }

    It 'fails and names the profile that is off' {
        Mock Get-NetFirewallProfile {
            [pscustomobject]@{ Name = 'Domain'; Enabled = 'True' }
            [pscustomobject]@{ Name = 'Private'; Enabled = 'True' }
            [pscustomobject]@{ Name = 'Public'; Enabled = 'False' }
        }

        $result = Test-WsaFirewall -ExpectedValue $true
        $result.Status | Should -BeExactly 'Fail'
        $result.ActualValue | Should -Be 'Off: Public'
    }
}