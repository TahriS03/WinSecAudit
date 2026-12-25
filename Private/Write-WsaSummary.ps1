function Write-WsaSummary {
    <#
    .SYNOPSIS
        Shows the result of a scan in a few lines.
    .PARAMETER Scan
        The scan object from Invoke-WsaScan.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [pscustomobject]$Scan
    )

    $machines = @($Scan.Machines)
    $reachable = @($machines | Where-Object { $_.Reachable })
    $results = @($reachable | ForEach-Object { $_.Results })
    $ports = @($machines | ForEach-Object { $_.Ports } | Where-Object { $_ })

    $lines = @(
        ''
        "Scan finished: $($machines.Count) machine(s), $($machines.Count - $reachable.Count) not reachable"
        "Failed checks: $(@($results | Where-Object Status -EQ 'Fail').Count) | Errors: $(@($results | Where-Object Status -EQ 'Error').Count) | Risky ports: $($ports.Count)"
    )

    if ($Scan.Comparison) {
        $changes = @($Scan.Comparison | ForEach-Object { $_.Changes })
        $fixed = @($changes | Where-Object State -In 'Fixed', 'Closed port').Count
        $new = @($changes | Where-Object State -In 'New finding', 'New port').Count
        $lines += "Since the last scan: $fixed fixed, $new new"
    }
    $lines += "Report: $($Scan.ReportFile)", ''

    # Information is meant for messages to the user. Continue makes it visible
    Write-Information -MessageData ($lines -join [Environment]::NewLine) -InformationAction Continue
}
