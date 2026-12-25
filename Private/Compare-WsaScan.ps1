function Compare-WsaScan {
    <#
    .SYNOPSIS
        Compares two scans and returns what changed per machine.
    .PARAMETER Current
        The machines of the new scan.
    .PARAMETER Previous
        The machines of the previous scan.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [object[]]$Current,

        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [object[]]$Previous
    )

    # Old status + new status = what happened. Pass Pass is not in here: nothing to report
    $states = @{
        'Fail Pass'  = 'Fixed'
        'Pass Fail'  = 'New finding'
        'Fail Fail'  = 'Open'
        'Error Pass' = 'Now measurable'
        'Error Fail' = 'Now measurable'
        'Pass Error' = 'Not measurable'
        'Fail Error' = 'Not measurable'
    }

    # An unreachable machine has no results, so it counts as not there
    $newMachines = @($Current | Where-Object { $_.Reachable })
    $oldMachines = @($Previous | Where-Object { $_.Reachable })
    $names = $newMachines + $oldMachines | ForEach-Object { $_.ComputerName } | Sort-Object -Unique

    foreach ($name in $names) {
        $new = $newMachines | Where-Object { $_.ComputerName -eq $name }
        $old = $oldMachines | Where-Object { $_.ComputerName -eq $name }
        $scoreChange = $null
        $changes = @()

        if (-not $old) { $machineState = 'New' }
        elseif (-not $new) { $machineState = 'Missing' }
        else {
            $machineState = 'Known'

            # Compare the checks
            $checkIds = @($new.Results) + @($old.Results) | ForEach-Object { $_.CheckId } | Sort-Object -Unique
            $changes += foreach ($id in $checkIds) {
                $newCheck = $new.Results | Where-Object { $_.CheckId -eq $id }
                $oldCheck = $old.Results | Where-Object { $_.CheckId -eq $id }

                if (-not $oldCheck) { $state = 'New'; $checkName = $newCheck.Name }
                elseif (-not $newCheck) { $state = 'Missing'; $checkName = $oldCheck.Name }
                else { $state = $states["$($oldCheck.Status) $($newCheck.Status)"]; $checkName = $newCheck.Name }

                if ($state) { [pscustomobject]@{ Id = $id; Name = $checkName; State = $state } }
            }

            # Compare the ports, but only when both scans know them ($null = unknown)
            if ($null -ne $new.Ports -and $null -ne $old.Ports) {
                $changes += foreach ($port in $new.Ports) {
                    $state = if ($port.Port -in $old.Ports.Port) { 'Open' } else { 'New port' }
                    [pscustomobject]@{ Id = "Port $($port.Port)"; Name = $port.Service; State = $state }
                }
                $changes += foreach ($port in $old.Ports) {
                    if ($port.Port -notin $new.Ports.Port) {
                        [pscustomobject]@{ Id = "Port $($port.Port)"; Name = $port.Service; State = 'Closed port' }
                    }
                }
            }

            # Ports count in the score, so both scans must know them or both must not
            if (($null -eq $new.Ports) -eq ($null -eq $old.Ports)) {
                $scoreChange = $new.RiskScore - $old.RiskScore
            }
        }

        [pscustomobject]@{
            ComputerName = $name
            State        = $machineState
            ScoreChange  = $scoreChange
            Changes      = @($changes)
        }
    }
}