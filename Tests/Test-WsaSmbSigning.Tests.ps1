BeforeAll {
    . "$PSScriptRoot/../Checks/Test-WsaSmbSigning.ps1"
}

Describe 'Test-WsaSmbSigning' {
    It 'passes when signing is required' {
        Mock Get-SmbServerConfiguration { [pscustomobject]@{ RequireSecuritySignature = $true } }

        $result = Test-WsaSmbSigning -ExpectedValue $true
        $result.Status | Should -BeExactly 'Pass'
        $result.ActualValue | Should -BeTrue
        $result.Reason | Should -Be 'SMB signing is required.'
    }

    It 'fails when signing is enabled but not required' {
        Mock Get-SmbServerConfiguration { [pscustomobject]@{ EnableSecuritySignature = $true; RequireSecuritySignature = $false } }

        $result = Test-WsaSmbSigning -ExpectedValue $true
        $result.Status | Should -BeExactly 'Fail'
        $result.ActualValue | Should -BeFalse
        $result.Reason | Should -Be 'SMB signing is not required.'
    }

    It 'gives an error when the setting cannot be read' {
        Mock Get-SmbServerConfiguration { throw 'Access is denied' }

        { Test-WsaSmbSigning -ExpectedValue $true } | Should -Throw '*Access is denied*'
    }
}
