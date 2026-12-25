function Test-WsaWDigest {
    <#
    .SYNOPSIS
        Checks whether WDigest keeps readable passwords in memory.
    .PARAMETER ExpectedValue
        The safe value of UseLogonCredential from the baseline.
    .EXAMPLE
        Test-WsaWDigest -ExpectedValue 0
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [int]$ExpectedValue
    )

    # Measure
    $path = 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest'
    $actual = $null
    if (Test-Path -Path $path) {
        $actual = (Get-ItemProperty -Path $path -ErrorAction Stop).UseLogonCredential
    }

    # Compare and explain
    if ($null -eq $actual) {
        $status = 'Pass'
        $actual = 'Not configured'
        $reason = 'Not set, and Windows 8.1 and newer keep WDigest off by default.'
    }
    elseif ($actual -eq $ExpectedValue) {
        $status = 'Pass'
        $reason = 'WDigest does not keep readable passwords in memory.'
    }
    else {
        $status = 'Fail'
        $reason = 'WDigest keeps readable passwords in memory.'
    }

    # Report
    [pscustomobject]@{
        Status      = $status
        ActualValue = $actual
        Reason      = $reason
    }
}
