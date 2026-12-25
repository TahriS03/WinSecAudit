BeforeAll {
    Import-Module "$PSScriptRoot/../WinSecAudit.psd1" -Force
}

Describe 'Invoke-WsaScan' {
    BeforeEach {
        Mock Invoke-WsaRemoteCheck { } -ModuleName WinSecAudit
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

        $machines = Invoke-WsaScan -ComputerName $names
        $machines[0].RiskScore | Should -Be 10
        $machines[1].RiskScore | Should -BeNullOrEmpty
    }

}
