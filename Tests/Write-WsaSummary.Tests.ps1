BeforeAll {
    . "$PSScriptRoot/../Private/Write-WsaSummary.ps1"
}

Describe 'Write-WsaSummary' {
    It 'counts machines, findings and changes' {
        $scan = Get-Content -Path "$PSScriptRoot/SampleScan.json" -Raw | ConvertFrom-Json

        $text = Write-WsaSummary -Scan $scan 6>&1 | Out-String

        $text | Should -Match '2 machine\(s\), 1 not reachable'
        $text | Should -Match 'Failed checks: 1 \| Errors: 1 \| Risky ports: 1'
        $text | Should -Match '1 fixed, 2 new'
    }
}
