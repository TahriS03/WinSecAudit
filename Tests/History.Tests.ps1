BeforeAll {
    . "$PSScriptRoot/../Private/Save-WsaScan.ps1"
    . "$PSScriptRoot/../Private/Get-WsaLastScan.ps1"

    $script:machines = @(
        [pscustomobject]@{
            ComputerName = 'PC1'
            RiskScore    = 10
            Results      = @([pscustomobject]@{ CheckId = 'WSA-011'; Status = 'Fail'; ExpectedValue = @('Administrator', 'Domain Admins') })
        }
    )
}

Describe 'Scan history' {
    BeforeEach {
        $script:history = Join-Path -Path $TestDrive -ChildPath ([guid]::NewGuid())
    }

    It 'saves a scan and reads the same data back' {
        Save-WsaScan -Machine $machines -CisVersion 'CIS test' -Path $history | Should -Exist

        $scan = Get-WsaLastScan -Path $history
        $scan.SchemaVersion | Should -Be 1
        $scan.Machines[0].ComputerName | Should -Be 'PC1'
        $scan.Machines[0].Results[0].ExpectedValue | Should -Be 'Administrator', 'Domain Admins'
    }

    It 'returns nothing when there is no history yet' {
        Get-WsaLastScan -Path $history | Should -BeNullOrEmpty
    }

    It 'returns the newest scan' {
        New-Item -ItemType Directory -Path $history | Out-Null
        '{ "SchemaVersion": 1, "CisVersion": "old" }' | Set-Content -Path "$history/scan-20260101-120000.json"
        '{ "SchemaVersion": 1, "CisVersion": "new" }' | Set-Content -Path "$history/scan-20260201-120000.json"

        (Get-WsaLastScan -Path $history).CisVersion | Should -Be 'new'
    }

    It 'skips a broken file and an unknown version with a warning' {
        Mock Write-Warning { }
        New-Item -ItemType Directory -Path $history | Out-Null
        '{ "SchemaVersion": 1, "CisVersion": "good" }' | Set-Content -Path "$history/scan-20260101-120000.json"
        '{ "SchemaVersion": 99 }' | Set-Content -Path "$history/scan-20260201-120000.json"
        '{ this is broken' | Set-Content -Path "$history/scan-20260301-120000.json"

        (Get-WsaLastScan -Path $history).CisVersion | Should -Be 'good'
        Should -Invoke Write-Warning -Times 2 -Exactly
    }
}
