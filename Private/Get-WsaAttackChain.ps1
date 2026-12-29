function Get-WsaAttackChain {
    <#
    .SYNOPSIS
        Finds combinations of weak settings that an attacker can use together on one machine.
    .DESCRIPTION
        Found: every part of the chain is a Fail.
        Unknown: a part could not be measured, and no part is a Pass.
        A chain with a Pass is broken, so it is not returned.
    .PARAMETER Chain
        The attack chains from the baseline.
    .PARAMETER Result
        All check results of the machine.
    .PARAMETER Port
        The risky open ports of the machine. $null means that the ports were not scanned.
    .EXAMPLE
        Get-WsaAttackChain -Chain $config.AttackChains -Result $machine.Results -Port $machine.Ports
    #>
    [CmdletBinding()]
    param(
        [hashtable[]]$Chain,

        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [object[]]$Result,

        [Parameter(Mandatory)]
        [AllowNull()]
        [AllowEmptyCollection()]
        [object[]]$Port
    )

    # Put the status of every check and every open port in one list
    $statuses = @{}
    foreach ($check in $Result) { if ($check.CheckId) { $statuses[$check.CheckId] = $check.Status } }
    foreach ($item in $Port) { if ($item) { $statuses["Port $($item.Port)"] = $item.Status } }

    foreach ($rule in $Chain) {
        $parts = foreach ($id in $rule.Parts) {
            $status = $statuses[$id]

            # Not in the list: a scanned port is closed, everything else is not measured
            if (-not $status) {
                if ($id -like 'Port *' -and $null -ne $Port) { $status = 'Pass' } else { $status = 'Error' }
            }
            [pscustomobject]@{ Id = $id; Status = $status }
        }

        # One Pass breaks the chain
        if ($parts.Status -contains 'Pass') { continue }

        if ($parts.Status -contains 'Error') { $chainStatus = 'Unknown' } else { $chainStatus = 'Found' }

        [pscustomobject]@{
            ChainId        = $rule.ChainId
            Name           = $rule.Name
            Severity       = $rule.Severity
            Status         = $chainStatus
            Parts          = @($parts | ForEach-Object { "$($_.Id): $($_.Status)" })
            Explanation    = $rule.Explanation
            Recommendation = $rule.Recommendation
        }
    }
}
