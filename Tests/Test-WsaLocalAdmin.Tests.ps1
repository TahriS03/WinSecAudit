BeforeAll {
    . "$PSScriptRoot/../Checks/Test-WsaLocalAdmin.ps1"
    $script:allowed = 'Administrator', 'Domain Admins'
}

Describe 'Test-WsaLocalAdmin' {
    It 'passes when only allowed accounts are administrator' {
        Mock Get-LocalGroupMember {
            [pscustomobject]@{ Name = 'CLIENT02\Administrator' }
            [pscustomobject]@{ Name = 'LAB\Domain Admins' }
        }

        (Test-WsaLocalAdmin -ExpectedValue $allowed).Status | Should -BeExactly 'Pass'
    }

    It 'fails and names the extra administrator' {
        Mock Get-LocalGroupMember {
            [pscustomobject]@{ Name = 'CLIENT01\Administrator' }
            [pscustomobject]@{ Name = 'CLIENT01\Bob' }
        }

        $result = Test-WsaLocalAdmin -ExpectedValue $allowed
        $result.Status | Should -BeExactly 'Fail'
        $result.Reason | Should -BeLike '*CLIENT01\Bob*'
    }
}