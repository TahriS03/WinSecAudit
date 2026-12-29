function Export-WsaReport {
    <#
    .SYNOPSIS
        Writes a scan to an HTML report and returns the path.
    .PARAMETER Scan
        The scan object from Invoke-WsaScan.
    .PARAMETER Path
        The HTML file to write.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)]
        [pscustomobject]$Scan,

        [Parameter(Mandatory)]
        [string]$Path
    )

    # 1. What changed since the previous scan
    $body = @('<h1>WinSecAudit report</h1>')
    $body += "<p>Scan of $(Get-Date -Date $Scan.ScanDate -Format 'yyyy-MM-dd HH:mm') | Baseline: $($Scan.CisVersion)</p>"
    $body += '<h2>What changed</h2>'

    if ($null -eq $Scan.Comparison) {
        $body += '<p>There is no previous scan to compare with.</p>'
    }
    elseif (@($Scan.Comparison).Count -eq 0) {
        $body += '<p>Nothing to compare: no machine was reachable in this scan or the previous one.</p>'
    }
    else {
        $body += "<p>Compared with the scan of $(Get-Date -Date $Scan.PreviousDate -Format 'yyyy-MM-dd HH:mm')</p>"
        $body += $Scan.Comparison | Select-Object ComputerName, State, ScoreChange,
            @{ Name = 'Fixed'; Expression = { @($_.Changes | Where-Object State -EQ 'Fixed').Count } },
            @{ Name = 'New findings'; Expression = { @($_.Changes | Where-Object State -EQ 'New finding').Count } },
            @{ Name = 'Still open'; Expression = { @($_.Changes | Where-Object State -EQ 'Open').Count } } |
            ConvertTo-Html -Fragment

        # Open is only counted above: those findings are in the details already
        $changes = foreach ($machine in $Scan.Comparison) {
            $machine.Changes | Where-Object State -NE 'Open' |
                Select-Object @{ Name = 'ComputerName'; Expression = { $machine.ComputerName } }, Id, Name, State
        }
        if ($changes) { $body += $changes | ConvertTo-Html -Fragment }
    }

    # 2. Overview: one row per machine, highest risk first
    $body += '<h2>Overview</h2>'
    $body += $Scan.Machines | Sort-Object -Property RiskScore -Descending | Select-Object ComputerName, Reachable, RiskScore,
        @{ Name = 'Failed checks'; Expression = { if ($_.Reachable) { @($_.Results | Where-Object Status -EQ 'Fail').Count } else { 'unknown' } } },
        @{ Name = 'Errors'; Expression = { if ($_.Reachable) { @($_.Results | Where-Object Status -EQ 'Error').Count } else { 'unknown' } } },
        @{ Name = 'Risky ports'; Expression = { if ($null -eq $_.Ports) { 'unknown' } else { @($_.Ports).Count } } } |
        ConvertTo-Html -Fragment

    # 3. Details per machine, problems first
    $statusOrder = @{ Found = 0; Unknown = 1; Fail = 0; Error = 1; Pass = 2 }
    $severityOrder = @{ High = 0; Medium = 1; Low = 2 }

    foreach ($machine in $Scan.Machines) {
        $body += "<h2>$([System.Net.WebUtility]::HtmlEncode($machine.ComputerName))</h2>"

        # Attack chains first: these are the most urgent
        if ($machine.AttackChains) {
            $body += '<h3>Attack chains</h3>'
            $body += $machine.AttackChains |
                Sort-Object -Property { $statusOrder[$_.Status] }, { $severityOrder[$_.Severity] } |
                Select-Object Name, Severity, Status,
                    @{ Name = 'Parts'; Expression = { $_.Parts -join ', ' } },
                    Explanation,
                    @{ Name = 'How to break it'; Expression = { $_.Recommendation } } |
                ConvertTo-Html -Fragment
        }
        elseif ($null -eq $machine.AttackChains) { $body += '<p>The attack chains were not checked.</p>' }
        else { $body += '<p>No attack chains found.</p>' }

        if ($machine.Reachable) {
            $body += $machine.Results |
                Sort-Object -Property { $statusOrder[$_.Status] }, { $severityOrder[$_.Severity] } |
                Select-Object CheckId, Name, Severity, Status,
                    @{ Name = 'Found'; Expression = { $_.ActualValue -join ', ' } },
                    @{ Name = 'Expected'; Expression = { $_.ExpectedValue -join ', ' } },
                    Reason,
                    @{ Name = 'How to fix'; Expression = { if ($_.Status -eq 'Fail') { $_.Recommendation } } },
                    CisId |
                ConvertTo-Html -Fragment
        }
        else {
            $body += "<p>Not reachable, so not checked: $([System.Net.WebUtility]::HtmlEncode($machine.Reason))</p>"
        }

        if ($machine.Ports) {
            $body += $machine.Ports | Select-Object Port, Service, Severity, Status, Recommendation | ConvertTo-Html -Fragment
        }
        elseif ($null -eq $machine.Ports) { $body += '<p>The ports were not scanned.</p>' }
        else { $body += '<p>No risky open ports found.</p>' }
    }

    # 4. Give every status a color
    $body = $body -replace '<td>(Fail|Found|New finding|New port)</td>', '<td class="bad">$1</td>'
    $body = $body -replace '<td>(Pass|Fixed|Closed port)</td>', '<td class="good">$1</td>'
    $body = $body -replace '<td>(Error|Missing|Not measurable)</td>', '<td class="unknown">$1</td>'
    # -creplace looks at capitals: only the status Unknown, not the word unknown in the overview
    $body = $body -creplace '<td>(Unknown)</td>', '<td class="unknown">$1</td>'

    # 5. Put it in one file. The CSS goes inside, so you can mail the report as one file
    $css = Get-Content -Path "$PSScriptRoot/../Config/Report.css" -Raw -ErrorAction Stop
    $folder = Split-Path -Path $Path -Parent
    if ($folder) { New-Item -ItemType Directory -Path $folder -Force | Out-Null }

    @"
<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8"><title>WinSecAudit report</title><style>$css</style></head>
<body>
$($body -join "`n")
</body>
</html>
"@ | Set-Content -Path $Path -Encoding utf8 -ErrorAction Stop

    $Path
}
