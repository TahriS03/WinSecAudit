function Get-WsaRiskScore {
    <#
    .SYNOPSIS
        Calculates the risk score of one machine, from 0 (safe) to 100 (high risk).
    .PARAMETER Result
        All check results of the machine.
    .EXAMPLE
        Get-WsaRiskScore -Result $machine.Results
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [object[]]$Result
    )

    $points = @{ High = 10; Medium = 5; Low = 1 }
    $score = 0

    # Only a Fail counts: a Pass is safe, and an Error is unknown
    foreach ($item in $Result) {
        if ($item.Status -eq 'Fail') { $score += $points[$item.Severity] }
    }

    # Never higher than 100
    [math]::Min($score, 100)
}