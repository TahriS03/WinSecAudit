BeforeAll {
    Import-Module "$PSScriptRoot/../WinSecAudit.psd1" -Force
}

Describe 'Invoke-WsaScan' {
    BeforeEach {
        Mock Invoke-WsaRemoteCheck { } -ModuleName WinSecAudit
        Mock Invoke-WsaNmapScan { } -ModuleName WinSecAudit
        Mock Save-WsaScan { } -ModuleName WinSecAudit
        Mock Get-WsaLastScan { } -ModuleName WinSecAudit
        Mock Test-WsaPrerequisite { } -ModuleName WinSecAudit
        Mock Write-WsaSummary { } -ModuleName WinSecAudit
        $script:names = 'PC1', 'PC2'

        # Tests write their reports in a temporary folder
        $PSDefaultParameterValues = @{ 'Invoke-WsaScan:ReportPath' = "$TestDrive/Reports" }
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

    It 'adds the attack chains to the machine and the JSON, but not to the score' {
        Mock Invoke-WsaRemoteCheck -ModuleName WinSecAudit {
            [pscustomobject]@{ ComputerName = 'PC1'; Reachable = $true; Results = @(
                    [pscustomobject]@{ CheckId = 'WSA-002'; Status = 'Pass'; Severity = 'Medium' }
                    [pscustomobject]@{ CheckId = 'WSA-005'; Status = 'Fail'; Severity = 'High' }
                    [pscustomobject]@{ CheckId = 'WSA-006'; Status = 'Pass'; Severity = 'High' }
                    [pscustomobject]@{ CheckId = 'WSA-011'; Status = 'Fail'; Severity = 'High' }
                )
            }
        }

        $scan = Invoke-WsaScan -ComputerName $names -ReportPath "$TestDrive/Chains"
        $scan.Machines[0].AttackChains.ChainId | Should -Be 'CHAIN-02'
        $scan.Machines[0].AttackChains.Status | Should -Be 'Found'
        $scan.Machines[0].RiskScore | Should -Be 20

        $json = Get-Content -Path "$(Split-Path -Path $scan.ReportFile -Parent)/scan.json" -Raw | ConvertFrom-Json
        $json.Machines[0].AttackChains[0].Parts | Should -Be 'WSA-005: Fail', 'WSA-011: Fail'
    }

    It 'never calls an unreachable machine free of attack chains' {
        Mock Invoke-WsaRemoteCheck -ModuleName WinSecAudit {
            [pscustomobject]@{ ComputerName = 'PC1'; Reachable = $false; Reason = 'No answer'; Results = @() }
        }

        $chains = (Invoke-WsaScan -ComputerName $names).Machines[0].AttackChains
        $chains.Count | Should -Be 3
        $chains.Status | Sort-Object -Unique | Should -Be 'Unknown'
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
                ScanDate = '2026-12-18 18:00'
                Machines = @([pscustomobject]@{ ComputerName = 'PC1'; Reachable = $true; Results = @([pscustomobject]@{ CheckId = 'WSA-001'; Status = 'Fail' }) })
            }
        }
        Mock Invoke-WsaRemoteCheck -ModuleName WinSecAudit {
            [pscustomobject]@{ ComputerName = 'PC1'; Reachable = $true; Results = @([pscustomobject]@{ CheckId = 'WSA-001'; Severity = 'High'; Status = 'Pass' }) }
        }

        (Invoke-WsaScan -ComputerName $names).Comparison.Changes.State | Should -Be 'Fixed'
    }

    It 'writes the report, the JSON export and the log' {
        Mock Invoke-WsaRemoteCheck -ModuleName WinSecAudit {
            [pscustomobject]@{ ComputerName = 'PC1'; Reachable = $true; Results = @([pscustomobject]@{ CheckId = 'WSA-010'; Severity = 'High'; Status = 'Error'; Reason = 'No BitLocker here' }) }
            [pscustomobject]@{ ComputerName = 'PC2'; Reachable = $false; Reason = 'No answer'; Results = @() }
        }

        $scan = Invoke-WsaScan -ComputerName $names -ReportPath "$TestDrive/Export"
        $folder = Split-Path -Path $scan.ReportFile -Parent

        $scan.ReportFile | Should -Exist
        (Get-Content -Path "$folder/scan.json" -Raw | ConvertFrom-Json).SchemaVersion | Should -Be 1
        $log = Get-Content -Path "$folder/scan.log" -Raw
        $log | Should -Match '\[ERROR\] PC1 WSA-010: No BitLocker here'
        $log | Should -Match '\[WARNING\] PC2 skipped: No answer'
    }

    It 'stops before the scan when something required is missing' {
        Mock Test-WsaPrerequisite -ModuleName WinSecAudit {
            [pscustomobject]@{ Name = 'History'; Required = $true; Message = 'Cannot write' }
        }

        { Invoke-WsaScan -ComputerName $names } | Should -Throw '*Cannot write*'
        Should -Invoke Invoke-WsaRemoteCheck -ModuleName WinSecAudit -Times 0 -Exactly
    }

    It 'still runs the checks when Nmap is missing' {
        Mock Test-WsaPrerequisite -ModuleName WinSecAudit {
            [pscustomobject]@{ Name = 'Nmap'; Required = $false; Message = 'No Nmap' }
        }
        Mock Write-Warning -ModuleName WinSecAudit { }

        Invoke-WsaScan -ComputerName $names
        Should -Invoke Invoke-WsaRemoteCheck -ModuleName WinSecAudit -Times 1 -Exactly
        Should -Invoke Invoke-WsaNmapScan -ModuleName WinSecAudit -Times 0 -Exactly
        Should -Invoke Write-Warning -ModuleName WinSecAudit -Times 1 -Exactly
    }
}
