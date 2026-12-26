BeforeAll {
    . "$PSScriptRoot/../Private/Get-WsaConfig.ps1"
    . "$PSScriptRoot/../Private/ConvertTo-WsaCheckResult.ps1"
    . "$PSScriptRoot/../Private/Invoke-WsaRemoteCheck.ps1"

    $script:config = Get-WsaConfig
    $config.Checks = @($config.Checks[0])
}

Describe 'Invoke-WsaRemoteCheck' {
    BeforeEach {
        # Fake network: PC1 runs the code locally, every other machine is unreachable
        Mock Invoke-Command {
            foreach ($computer in $ComputerName) {
                if ($computer -eq 'PC1') {
                    & $ScriptBlock $ArgumentList[0] | Add-Member -NotePropertyName PSComputerName -NotePropertyValue $computer -PassThru
                }
                else {
                    Write-Error -Message 'Cannot connect' -TargetObject $computer
                }
            }
        }
        Mock Write-Warning { }
        Mock Get-SmbServerConfiguration { [pscustomobject]@{ EnableSMB1Protocol = $true } }
        $script:computers = 'PC1', 'PC2'
    }

    It 'returns the check results of a reachable machine' {
        $machine = Invoke-WsaRemoteCheck -ComputerName $computers -Config $config | Where-Object ComputerName -EQ 'PC1'
        $machine.Reachable | Should -BeTrue
        $machine.Results[0].CheckId | Should -Be 'WSA-001'
        $machine.Results[0].Status | Should -BeExactly 'Fail'
    }

    It 'skips an unreachable machine and gives a warning' {
        $machine = Invoke-WsaRemoteCheck -ComputerName $computers -Config $config | Where-Object ComputerName -EQ 'PC2'
        $machine.Reachable | Should -BeFalse
        $machine.Reason | Should -Be 'Cannot connect'
        Should -Invoke Write-Warning -Times 1 -Exactly
    }

    It 'gives status Error when a check breaks' {
        Mock Get-SmbServerConfiguration { throw 'Access is denied' }
        $machine = Invoke-WsaRemoteCheck -ComputerName $computers -Config $config | Where-Object ComputerName -EQ 'PC1'
        $machine.Results[0].Status | Should -BeExactly 'Error'
        $machine.Results[0].Reason | Should -Be 'Access is denied'
    }
}
