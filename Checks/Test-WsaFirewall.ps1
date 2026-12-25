    function Test-WsaFirewall {
    <#
    .SYNOPSIS
        Checks whether Windows Firewall is on for all three profiles.
    .PARAMETER ExpectedValue
        The safe value from the baseline.
    .EXAMPLE
        Test-WsaFirewall -ExpectedValue $true
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [bool]$ExpectedValue
    )

    # Measure: ActiveStore holds the settings that really apply, group policy included
    $profiles = Get-NetFirewallProfile -PolicyStore ActiveStore -ErrorAction Stop
    $wrong = @($profiles | Where-Object { "$($_.Enabled)" -ne "$ExpectedValue" })

    # Compare and explain
    if ($wrong.Count -eq 0) {
        $status = 'Pass'
        $actual = 'On for all profiles'
        $reason = 'The firewall is on for all profiles.'
    }
    else {
        $status = 'Fail'
        $actual = "Off: $($wrong.Name -join ', ')"
        $reason = "The firewall is off for $($wrong.Count) profile(s)."
    }

    # Report
    [pscustomobject]@{
        Status      = $status
        ActualValue = $actual
        Reason      = $reason
    }
}