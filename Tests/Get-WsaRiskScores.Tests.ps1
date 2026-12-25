BeforeAll {
    . "$PSScriptRoot/../Private/Get-WsaRiskScore.ps1"
}

Describe 'Get-WsaRiskScore' {
    It 'adds 10 for High, 5 for Medium and 1 for Low' {
        $results = @(
            [pscustomobject]@{ Status = 'Fail'; Severity = 'High' }
            [pscustomobject]@{ Status = 'Fail'; Severity = 'Medium' }
            [pscustomobject]@{ Status = 'Fail'; Severity = 'Low' }
        )
        Get-WsaRiskScore -Result $results | Should -Be 16
    }

    It 'does not count Pass and Error' {
        $results = @(
            [pscustomobject]@{ Status = 'Pass'; Severity = 'High' }
            [pscustomobject]@{ Status = 'Error'; Severity = 'High' }
        )
        Get-WsaRiskScore -Result $results | Should -Be 0
    }

    It 'never goes above 100' {
        $results = 1..15 | ForEach-Object { [pscustomobject]@{ Status = 'Fail'; Severity = 'High' } }
        Get-WsaRiskScore -Result $results | Should -Be 100
    }

    It 'gives 0 when there are no results' {
        Get-WsaRiskScore -Result @() | Should -Be 0
    }
}