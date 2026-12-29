BeforeAll {
    . "$PSScriptRoot/../Private/Compare-WsaScan.ps1"

    # Makes a fake machine with one check
    function Get-FakeMachine($Name, $Status, $Ports = @(), $Score = 0, $Reachable = $true) {
        [pscustomobject]@{
            ComputerName = $Name
            Reachable    = $Reachable
            Results      = @([pscustomobject]@{ CheckId = 'WSA-001'; Name = 'SMBv1'; Status = $Status })
            Ports        = $Ports
            RiskScore    = $Score
        }
    }
}

Describe 'Compare-WsaScan' {
    It 'calls <Before> to <After>: <State>' -ForEach @(
        @{ Before = 'Fail'; After = 'Pass'; State = 'Fixed' }
        @{ Before = 'Pass'; After = 'Fail'; State = 'New finding' }
        @{ Before = 'Fail'; After = 'Fail'; State = 'Open' }
        @{ Before = 'Error'; After = 'Pass'; State = 'Now measurable' }
        @{ Before = 'Error'; After = 'Fail'; State = 'Now measurable' }
        @{ Before = 'Fail'; After = 'Error'; State = 'Not measurable' }
    ) {
        $result = Compare-WsaScan -Previous (Get-FakeMachine 'PC1' $Before) -Current (Get-FakeMachine 'PC1' $After)
        $result.Changes.State | Should -Be $State
    }

    It 'reports nothing when a check still passes' {
        $result = Compare-WsaScan -Previous (Get-FakeMachine 'PC1' 'Pass') -Current (Get-FakeMachine 'PC1' 'Pass')
        $result.Changes.Count | Should -Be 0
    }

    It 'reports a new check and a missing check' {
        $old = Get-FakeMachine 'PC1' 'Pass'
        $new = Get-FakeMachine 'PC1' 'Pass'
        $new.Results[0].CheckId = 'WSA-013'

        $result = Compare-WsaScan -Previous $old -Current $new
        $result.Changes.State | Should -Be 'Missing', 'New'
    }

    It 'reports new and missing machines' {
        $old = (Get-FakeMachine 'PC1' 'Pass'), (Get-FakeMachine 'PC2' 'Pass')
        $new = (Get-FakeMachine 'PC1' 'Pass' -Reachable $false), (Get-FakeMachine 'PC2' 'Pass'), (Get-FakeMachine 'PC3' 'Pass')

        $result = Compare-WsaScan -Previous $old -Current $new
        $result.ComputerName | Should -Be 'PC1', 'PC2', 'PC3'
        $result.State | Should -Be 'Missing', 'Known', 'New'
    }

    It 'reports open, new and closed ports' {
        $old = Get-FakeMachine 'PC1' 'Pass' -Ports @{ Port = 445 }, @{ Port = 21 }
        $new = Get-FakeMachine 'PC1' 'Pass' -Ports @{ Port = 445 }, @{ Port = 3389 }

        $result = Compare-WsaScan -Previous $old -Current $new
        $result.Changes.Id | Should -Be 'Port 445', 'Port 3389', 'Port 21'
        $result.Changes.State | Should -Be 'Open', 'New port', 'Closed port'
    }

    It 'works with an old scan that has no attack chains' {
        $old = Get-FakeMachine 'PC1' 'Fail' -Score 10 | ConvertTo-Json -Depth 6 | ConvertFrom-Json
        $new = Get-FakeMachine 'PC1' 'Fail' -Score 10
        $new | Add-Member -NotePropertyName AttackChains -NotePropertyValue @([pscustomobject]@{ ChainId = 'CHAIN-01'; Status = 'Found' })

        $result = Compare-WsaScan -Previous $old -Current $new
        $result.Changes.State | Should -Be 'Open'
        $result.ScoreChange | Should -Be 0
    }

    It 'calculates the score change' {
        $result = Compare-WsaScan -Previous (Get-FakeMachine 'PC1' 'Fail' -Score 30) -Current (Get-FakeMachine 'PC1' 'Pass' -Score 20)
        $result.ScoreChange | Should -Be -10
    }

    It 'does not call a port closed when the port scan failed' {
        $old = Get-FakeMachine 'PC1' 'Pass' -Ports @(@{ Port = 445 }) -Score 5
        $new = Get-FakeMachine 'PC1' 'Pass' -Ports $null

        $result = Compare-WsaScan -Previous $old -Current $new
        $result.Changes.Count | Should -Be 0
        $result.ScoreChange | Should -BeNullOrEmpty
    }
}