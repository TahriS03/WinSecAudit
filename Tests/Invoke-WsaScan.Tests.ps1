BeforeAll {
    Import-Module "$PSScriptRoot/../WinSecAudit.psd1" -Force
}

Describe 'Invoke-WsaScan' {
    BeforeEach {
        Mock Invoke-WsaRemoteCheck { } -ModuleName WinSecAudit
        Mock Invoke-WsaNmapScan { } -ModuleName WinSecAudit
        Mock Save-WsaScan { } -ModuleName WinSecAudit
        Mock Get-WsaLastScan { } -ModuleName WinSecAudit
        $names = 'PC1', 'PC2'
    }

    It 'scans the machines you name' {
        Invoke-WsaScan -ComputerName $names
        Should -Invoke Invoke-WsaRemoteCheck -ModuleName WinSecAudit -Times 1 -Exactly -ParameterFilter {
            "$ComputerName" -eq 'PC1 PC2' -and $ThrottleLimit -eq 32
        }
    }

    It 'scans the machines in a file' {
        $names | Set-Content -Path "$TestDrive/targets.txt"
        Invoke-WsaScan -Path "$TestDrive/targets.txt"
        Should -Invoke Invoke-WsaRemoteCheck -ModuleName WinSecAudit -Times 1 -Exactly -ParameterFilter {
            "$ComputerName" -eq 'PC1 PC2'
        }
    }

    It 'passes the credential on' {
        $account = [pscredential]::new('LAB\admin', [securestring]::new())
        Invoke-WsaScan -ComputerName $names -Credential $account
        Should -Invoke Invoke-WsaRemoteCheck -ModuleName WinSecAudit -Times 1 -Exactly -ParameterFilter {
            $Credential.UserName -eq 'LAB\admin'
        }
    }

    It 'refuses names and a file together' {
        { Invoke-WsaScan -ComputerName $names -Path 'targets.txt' } | Should -Throw
    }

    It 'adds a risk score, but not for an unreachable machine' {
        Mock Invoke-WsaRemoteCheck -ModuleName WinSecAudit {
            [pscustomobject]@{ ComputerName = 'PC1'; Reachable = $true; Results = @([pscustomobject]@{ Status = 'Fail'; Severity = 'High' }) }
            [pscustomobject]@{ ComputerName = 'PC2'; Reachable = $false; Results = @() }
        }

        $machines = (Invoke-WsaScan -ComputerName $names).Machines
        $machines[0].RiskScore | Should -Be 10
        $machines[1].RiskScore | Should -BeNullOrEmpty
    }

    It 'adds the open ports to the machine and to the score' {
        Mock Invoke-WsaRemoteCheck -ModuleName WinSecAudit {
            [pscustomobject]@{ ComputerName = 'PC1'; Reachable = $true; Results = @([pscustomobject]@{ Status = 'Fail'; Severity = 'High' }) }
        }
        Mock Invoke-WsaNmapScan -ModuleName WinSecAudit {
            [pscustomobject]@{ ComputerName = 'PC1'; Ports = @([pscustomobject]@{ Port = 3389; Status = 'Fail'; Severity = 'Medium' }) }
        }

        $machine = (Invoke-WsaScan -ComputerName $names).Machines
        $machine.Ports[0].Port | Should -Be 3389
        $machine.RiskScore | Should -Be 15
    }

    It 'gives a warning and continues when Nmap fails' {
        Mock Invoke-WsaRemoteCheck -ModuleName WinSecAudit {
            [pscustomobject]@{ ComputerName = 'PC1'; Reachable = $true; Results = @([pscustomobject]@{ Status = 'Fail'; Severity = 'High' }) }
        }
        Mock Invoke-WsaNmapScan -ModuleName WinSecAudit { throw 'Nmap is not installed' }
        Mock Write-Warning -ModuleName WinSecAudit { }

        $machine = (Invoke-WsaScan -ComputerName $names).Machines
        $machine.RiskScore | Should -Be 10
        Should -Invoke Write-Warning -ModuleName WinSecAudit -Times 1 -Exactly
    }

    It 'saves the scan in the history folder' {
        Invoke-WsaScan -ComputerName $names -HistoryPath 'TestHistory'
        Should -Invoke Save-WsaScan -ModuleName WinSecAudit -Times 1 -Exactly -ParameterFilter { $Path -eq 'TestHistory' }
    }

    It 'has no comparison on the first scan' {
        (Invoke-WsaScan -ComputerName $names).Comparison | Should -BeNullOrEmpty
    }

    It 'compares with the scan before this one' {
        Mock Get-WsaLastScan -ModuleName WinSecAudit {
            [pscustomobject]@{
                Machines = @([pscustomobject]@{ ComputerName = 'PC1'; Reachable = $true; Results = @([pscustomobject]@{ CheckId = 'WSA-001'; Status = 'Fail' }) })
            }
        }
        Mock Invoke-WsaRemoteCheck -ModuleName WinSecAudit {
            [pscustomobject]@{ ComputerName = 'PC1'; Reachable = $true; Results = @([pscustomobject]@{ CheckId = 'WSA-001'; Status = 'Pass' }) }
        }

        (Invoke-WsaScan -ComputerName $names).Comparison.Changes.State | Should -Be 'Fixed'
    }
}