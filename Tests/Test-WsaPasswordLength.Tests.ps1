BeforeAll {
    . "$PSScriptRoot/../Checks/Test-WsaPasswordLength.ps1"
}

Describe 'Test-WsaPasswordLength' {
    It 'gives <Expected> when the minimum length is <Length>' -ForEach @(
        @{ Length = 0; Expected = 'Fail' }
        @{ Length = 7; Expected = 'Fail' }
        @{ Length = 14; Expected = 'Pass' }
        @{ Length = 20; Expected = 'Pass' }
    ) {
        Mock New-Object { [pscustomobject]@{ MinPasswordLength = $Length } }

        (Test-WsaPasswordLength -ExpectedValue 14).Status | Should -BeExactly $Expected
    }

    It 'gives an error when the length cannot be read' {
        Mock New-Object { [pscustomobject]@{ MinPasswordLength = $null } }

        { Test-WsaPasswordLength -ExpectedValue 14 } | Should -Throw '*could not be read*'
    }
}