BeforeAll {
    # Load the function directly, because it is private
    . "$PSScriptRoot/../Private/Get-WsaConfig.ps1"

    # Writes a small baseline to a temporary file and returns its path
    function Save-TestBaseline ($Checks) {
        $path = Join-Path -Path $TestDrive -ChildPath 'Baseline.psd1'
        "@{ CisVersion = '3.0.0'; Checks = @( $Checks ) }" | Set-Content -Path $path
        $path
    }

    $script:goodCheck = "@{ CheckId = 'T-1'; Name = 'Test'; Function = 'Test-Something'; CisId = '1.1'; Severity = 'High'; ExpectedValue = `$false; WhyItMatters = 'It is risky'; Recommendation = 'Fix it' }"
}

Describe 'Get-WsaConfig' {
    It 'reads the real baseline' {
        $config = Get-WsaConfig
        $config.CisVersion | Should -Not -BeNullOrEmpty
        $config.Checks.CheckId | Should -Contain 'WSA-001'
    }

    It 'accepts a correct check' {
        $path = Save-TestBaseline $goodCheck
        { Get-WsaConfig -Path $path } | Should -Not -Throw
    }

    It 'refuses a file that does not exist' {
        { Get-WsaConfig -Path "$TestDrive/nothing.psd1" } | Should -Throw
    }

    It 'refuses a check with a missing setting' {
        $path = Save-TestBaseline ($goodCheck -replace "Severity = 'High';", '')
        { Get-WsaConfig -Path $path } | Should -Throw "*missing the setting 'Severity'*"
    }

    It 'refuses an unknown severity' {
        $path = Save-TestBaseline ($goodCheck -replace 'High', 'Critical')
        { Get-WsaConfig -Path $path } | Should -Throw '*invalid severity*'
    }

    It 'refuses a duplicate CheckId' {
        $path = Save-TestBaseline "$goodCheck; $goodCheck"
        { Get-WsaConfig -Path $path } | Should -Throw '*Duplicate CheckId*'
    }
}
