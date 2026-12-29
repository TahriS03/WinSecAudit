BeforeAll {
    # Load the function directly, because it is private
    . "$PSScriptRoot/../Private/Get-WsaConfig.ps1"

    # Writes a small baseline to a temporary file and returns its path
    function Save-TestBaseline ($Checks) {
        $path = Join-Path -Path $TestDrive -ChildPath 'Baseline.psd1'
        "@{ CisVersion = '3.0.0'; Checks = @( $Checks ) }" | Set-Content -Path $path
        $path
    }

    # The same, with one attack chain
    function Save-TestChain ($Chain) {
        $path = Join-Path -Path $TestDrive -ChildPath 'Baseline.psd1'
        "@{ CisVersion = '3.0.0'; Checks = @( $goodCheck ); RiskyPorts = @( @{ Port = 3389 } ); AttackChains = @( $Chain ) }" | Set-Content -Path $path
        $path
    }

    $script:goodChain = "@{ ChainId = 'C-1'; Name = 'Test'; Severity = 'High'; Parts = @('T-1', 'Port 3389'); Explanation = 'It is risky'; Recommendation = 'Fix it' }"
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

    It 'accepts a correct attack chain' {
        $path = Save-TestChain $goodChain
        { Get-WsaConfig -Path $path } | Should -Not -Throw
    }

    It 'refuses an attack chain with <Problem>' -ForEach @(
        @{ Problem = 'a missing setting'; Old = "Explanation = 'It is risky';"; New = ''; Message = "*missing the setting 'Explanation'*" }
        @{ Problem = 'no parts'; Old = "'T-1', 'Port 3389'"; New = ''; Message = "*missing the setting 'Parts'*" }
        @{ Problem = 'an unknown severity'; Old = 'High'; New = 'Critical'; Message = '*invalid severity*' }
        @{ Problem = 'an unknown check'; Old = 'T-1'; New = 'T-9'; Message = "*unknown part: 'T-9'*" }
        @{ Problem = 'a port that is not scanned'; Old = 'Port 3389'; New = 'Port 80'; Message = "*unknown part: 'Port 80'*" }
    ) {
        $path = Save-TestChain $goodChain.Replace($Old, $New)
        { Get-WsaConfig -Path $path } | Should -Throw $Message
    }
}
