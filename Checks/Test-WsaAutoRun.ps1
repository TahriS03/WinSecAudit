function Test-WsaAutoRun {
    <#
    .SYNOPSIS
        Checks whether AutoPlay is turned off for all drives by policy.
    .PARAMETER ExpectedValue
        The safe value of NoDriveTypeAutoRun from the baseline.
    .EXAMPLE
        Test-WsaAutoRun -ExpectedValue 255
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [int]$ExpectedValue
    )

    # Measure
    $path = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer'
    $actual = $null
    if (Test-Path -Path $path) {
        $actual = (Get-ItemProperty -Path $path -ErrorAction Stop).NoDriveTypeAutoRun
    }

    # Compare and explain
    if ($null -eq $actual) {
        $status = 'Fail'
        $actual = 'Not configured'
        $reason = 'No policy turns AutoPlay off.'
    }
    elseif ($actual -eq $ExpectedValue) {
        $status = 'Pass'
        $reason = 'AutoPlay is turned off for all drives.'
    }
    else {
        $status = 'Fail'
        $reason = 'AutoPlay is still turned on for some drives.'
    }

    # Report
    [pscustomobject]@{
        Status      = $status
        ActualValue = $actual
        Reason      = $reason
    }
}
