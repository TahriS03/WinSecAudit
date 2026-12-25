function Test-WsaRdpNla {
    <#
    .SYNOPSIS
        Checks whether Remote Desktop is off, or protected with NLA.
    .PARAMETER ExpectedValue
        The safe value of UserAuthentication from the baseline.
    .EXAMPLE
        Test-WsaRdpNla -ExpectedValue 1
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [int]$ExpectedValue
    )

    # Measure: the normal settings
    $server = 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server'
    $rdpDenied = (Get-ItemProperty -Path $server -ErrorAction Stop).fDenyTSConnections
    $nla = (Get-ItemProperty -Path "$server\WinStations\RDP-Tcp" -ErrorAction Stop).UserAuthentication

    # Measure: a group policy wins from the normal settings
    $policyPath = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services'
    if (Test-Path -Path $policyPath) {
        $policy = Get-ItemProperty -Path $policyPath -ErrorAction Stop
        if ($null -ne $policy.fDenyTSConnections) { $rdpDenied = $policy.fDenyTSConnections }
        if ($null -ne $policy.UserAuthentication) { $nla = $policy.UserAuthentication }
    }

    # Compare and explain
    if ($rdpDenied -eq 1) {
        $status = 'Pass'
        $actual = 'RDP off'
        $reason = 'Remote Desktop is turned off.'
    }
    elseif ($nla -eq $ExpectedValue) {
        $status = 'Pass'
        $actual = 'RDP on, NLA on'
        $reason = 'Remote Desktop is on and asks for a login first (NLA).'
    }
    else {
        $status = 'Fail'
        $actual = 'RDP on, NLA off'
        $reason = 'Remote Desktop is on without NLA.'
    }

    # Report
    [pscustomobject]@{
        Status      = $status
        ActualValue = $actual
        Reason      = $reason
    }
}