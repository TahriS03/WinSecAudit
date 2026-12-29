BeforeAll {
    . "$PSScriptRoot/../Private/Get-WsaConfig.ps1"
    $script:checks = (Get-WsaConfig).Checks
}

Describe 'Baseline' {
    It 'has at least 12 checks' {
        $checks.Count | Should -BeGreaterOrEqual 12
    }

    It 'has a file for every check' {
        foreach ($check in $checks) {
            "$PSScriptRoot/../Checks/$($check.Function).ps1" | Should -Exist
        }
    }
}
