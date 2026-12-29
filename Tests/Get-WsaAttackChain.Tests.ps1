BeforeAll {
    . "$PSScriptRoot/../Private/Get-WsaAttackChain.ps1"
    . "$PSScriptRoot/../Private/Get-WsaConfig.ps1"
    $script:realChains = (Get-WsaConfig).AttackChains

    $script:checkChain = @{ ChainId = 'T-1'; Name = 'Two checks'; Severity = 'High'; Parts = 'A', 'B'; Explanation = 'It is risky.'; Recommendation = 'Fix it' }
    $script:portChain = @{ ChainId = 'T-2'; Name = 'Check and port'; Severity = 'High'; Parts = 'A', 'Port 3389'; Explanation = 'It is risky.'; Recommendation = 'Fix it' }
    $script:openPort = [pscustomobject]@{ Port = 3389; Status = 'Fail' }

    # Makes a check result
    function Get-FakeResult($Id, $Status) { [pscustomobject]@{ CheckId = $Id; Status = $Status } }
}

Describe 'Get-WsaAttackChain' {
    It 'calls <A> and <B>: <Expected>' -ForEach @(
        @{ A = 'Fail'; B = 'Fail'; Expected = 'Found' }
        @{ A = 'Fail'; B = 'Error'; Expected = 'Unknown' }
        @{ A = 'Error'; B = 'Error'; Expected = 'Unknown' }
        @{ A = 'Fail'; B = 'Pass'; Expected = $null }
        @{ A = 'Error'; B = 'Pass'; Expected = $null }
        @{ A = 'Pass'; B = 'Pass'; Expected = $null }
    ) {
        $results = (Get-FakeResult 'A' $A), (Get-FakeResult 'B' $B)
        (Get-WsaAttackChain -Chain $checkChain -Result $results -Port @()).Status | Should -Be $Expected
    }

    It 'is found when the check fails and the port is open' {
        $chain = Get-WsaAttackChain -Chain $portChain -Result (Get-FakeResult 'A' 'Fail') -Port $openPort
        $chain.Status | Should -Be 'Found'
    }

    It 'is not there when the port was scanned and is closed' {
        Get-WsaAttackChain -Chain $portChain -Result (Get-FakeResult 'A' 'Fail') -Port @() | Should -BeNullOrEmpty
    }

    It 'is unknown when the ports were not scanned' {
        $chain = Get-WsaAttackChain -Chain $portChain -Result (Get-FakeResult 'A' 'Fail') -Port $null
        $chain.Status | Should -Be 'Unknown'
        $chain.Parts | Should -Be 'A: Fail', 'Port 3389: Error'
    }

    It 'is not there when the check passes, even if the ports were not scanned' {
        Get-WsaAttackChain -Chain $portChain -Result (Get-FakeResult 'A' 'Pass') -Port $null | Should -BeNullOrEmpty
    }

    It 'is unknown when there are no results at all' {
        (Get-WsaAttackChain -Chain $checkChain -Result @() -Port $null).Status | Should -Be 'Unknown'
    }

    It 'returns the name, severity, explanation and fix' {
        $chain = Get-WsaAttackChain -Chain $checkChain -Result (Get-FakeResult 'A' 'Fail') -Port @()
        $chain.ChainId | Should -Be 'T-1'
        $chain.Name | Should -Be 'Two checks'
        $chain.Severity | Should -Be 'High'
        $chain.Explanation | Should -Be 'It is risky.'
        $chain.Recommendation | Should -Be 'Fix it'
    }

    It 'returns nothing when the baseline has no chains' {
        Get-WsaAttackChain -Chain $null -Result (Get-FakeResult 'A' 'Fail') -Port @() | Should -BeNullOrEmpty
    }
}

Describe 'The attack chains in the baseline' {
    It 'finds <Name> with <Checks> and ports <Ports>' -ForEach @(
        @{ Name = 'NTLM relay'; Checks = 'WSA-002', 'WSA-013'; Ports = @() }
        @{ Name = 'Credential theft and lateral movement'; Checks = 'WSA-005', 'WSA-011'; Ports = @() }
        @{ Name = 'Exposed remote desktop'; Checks = @('WSA-006'); Ports = @(3389) }
    ) {
        $results = $Checks | ForEach-Object { Get-FakeResult $_ 'Fail' }
        $openPorts = @($Ports | ForEach-Object { [pscustomobject]@{ Port = $_; Status = 'Fail' } })

        $found = Get-WsaAttackChain -Chain $realChains -Result $results -Port $openPorts | Where-Object Status -EQ 'Found'
        $found.Name | Should -Be $Name
    }
}
