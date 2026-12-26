BeforeAll {
    . "$PSScriptRoot/../Private/Test-WsaPrerequisite.ps1"
}

Describe 'Test-WsaPrerequisite' {
    BeforeEach {
        Mock Get-Command { 'nmap' }
        $script:config = @{ Checks = @(@{ CheckId = 'WSA-001'; Function = 'Test-WsaSmb1' }) }
        $script:history = "$TestDrive/History"
    }

    It 'returns nothing when everything is ready' {
        Test-WsaPrerequisite -Config $config -HistoryPath $history | Should -BeNullOrEmpty
        Get-ChildItem -Path $history | Should -BeNullOrEmpty
    }

    It 'only warns when Nmap is missing' {
        Mock Get-Command { }
        $problem = Test-WsaPrerequisite -Config $config -HistoryPath $history
        $problem.Name | Should -Be 'Nmap'
        $problem.Required | Should -BeFalse
    }

    It 'reports a check without a file' {
        $config.Checks[0].Function = 'Test-WsaNothing'
        $problem = Test-WsaPrerequisite -Config $config -HistoryPath $history
        $problem.Name | Should -Be 'Config'
        $problem.Required | Should -BeTrue
    }

    It 'reports a history folder that cannot be written' {
        Mock Set-Content { throw 'Access is denied' }
        $problem = Test-WsaPrerequisite -Config $config -HistoryPath $history
        $problem.Name | Should -Be 'History'
        $problem.Message | Should -Match 'Access is denied'
    }
}
