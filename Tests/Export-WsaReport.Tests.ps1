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

    It 'shows the attack chains above the check details, found before unknown' {
        Export-WsaReport -Scan $scan -Path $file
        $html = Get-Content -Path $file -Raw

        $html | Should -Match '<td class="bad">Found</td>'
        $html | Should -Match '<td class="unknown">Unknown</td>'
        $html | Should -Match 'WSA-006: Fail, Port 3389: Fail'
        $html.IndexOf('Exposed remote desktop') | Should -BeLessThan $html.IndexOf('NTLM relay')
        $html.IndexOf('NTLM relay') | Should -BeLessThan $html.IndexOf('<td>WSA-001</td><td>SMBv1 disabled</td><td>High</td>')
    }

    It 'only says that there are no chains when they were checked' {
        $scan.Machines[0].AttackChains = @()
        $scan.Machines[1].AttackChains = $null
        Export-WsaReport -Scan $scan -Path $file
        $html = Get-Content -Path $file -Raw

        $html | Should -Match '(?s)<h2>CLIENT01</h2>\s*<p>No attack chains found'
        $html | Should -Match '(?s)<h2>CLIENT02</h2>\s*<p>The attack chains were not checked'
    }

    It 'never puts code from a scanned machine in the report' {
        $scan.Machines[0].Results[0].Reason = '<b>hacked</b>'
        $scan.Machines[1].Reason = '<b>hacked</b>'
        Export-WsaReport -Scan $scan -Path $file
        Get-Content -Path $file -Raw | Should -Not -Match '<b>'
    }
}
