BeforeAll {
    . "$PSScriptRoot/../Checks/Test-WsaGuestAccount.ps1"
}

Describe 'Test-WsaGuestAccount' {
    It 'gives <Expected> when Guest enabled is <Enabled>' -ForEach @(
        @{ Enabled = $false; Expected = 'Pass' }
        @{ Enabled = $true; Expected = 'Fail' }
    ) {
        Mock Get-LocalUser {
            [pscustomobject]@{ Name = 'Administrator'; SID = 'S-1-5-21-1-2-3-500'; Enabled = $true }
            [pscustomobject]@{ Name = 'Gast'; SID = 'S-1-5-21-1-2-3-501'; Enabled = $Enabled }
        }

        (Test-WsaGuestAccount -ExpectedValue $false).Status | Should -BeExactly $Expected
    }

    It 'gives an error when there is no Guest account' {
        Mock Get-LocalUser { }

        { Test-WsaGuestAccount -ExpectedValue $false } | Should -Throw '*not found*'
    }
}
