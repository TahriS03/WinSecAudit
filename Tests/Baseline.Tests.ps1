BeforeAll {
    . "$PSScriptRoot/../Private/Get-WsaConfig.ps1"
    $script:checks = (Get-WsaConfig).Checks
}

Describe 'Baseline' {
    It 'has 12 checks' {
        $checks.Count | Should -Be 12
    }

    It 'has a file for every check' {
        foreach ($check in $checks) {
            "$PSScriptRoot/../Checks/$($check.Function).ps1" | Should -Exist
        }
    }
}
