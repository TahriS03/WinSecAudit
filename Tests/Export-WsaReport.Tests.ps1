BeforeAll {
    . "$PSScriptRoot/../Private/Export-WsaReport.ps1"
}

Describe 'Export-WsaReport' {
    BeforeEach {
        $script:scan = Get-Content -Path "$PSScriptRoot/SampleScan.json" -Raw | ConvertFrom-Json
        $script:file = "$TestDrive/Reports/report.html"
    }

    It 'writes the file and returns the path' {
        Export-WsaReport -Scan $scan -Path $file | Should -Be $file
        $file | Should -Exist
    }

    It 'shows the machines, the changes and how to fix a problem' {
        Export-WsaReport -Scan $scan -Path $file
        $html = Get-Content -Path $file -Raw

        $html | Should -Match '<h2>CLIENT01</h2>'
        $html | Should -Match '<td class="good">Fixed</td>'
        $html | Should -Match '<td class="bad">New finding</td>'
        $html | Should -Match 'Turn on Network Level Authentication'
        $html | Should -Match 'Not reachable, so not checked: The machine does not answer'
    }

    It 'says so when there is no previous scan' {
        $scan.Comparison = $null
        Export-WsaReport -Scan $scan -Path $file
        Get-Content -Path $file -Raw | Should -Match 'no previous scan'
    }

    It 'says so when no machine could be compared' {
        $scan.Comparison = @()
        Export-WsaReport -Scan $scan -Path $file
        Get-Content -Path $file -Raw | Should -Match 'Nothing to compare'
    }

    It 'never puts code from a scanned machine in the report' {
        $scan.Machines[0].Results[0].Reason = '<b>hacked</b>'
        $scan.Machines[1].Reason = '<b>hacked</b>'
        Export-WsaReport -Scan $scan -Path $file
        Get-Content -Path $file -Raw | Should -Not -Match '<b>'
    }
}
