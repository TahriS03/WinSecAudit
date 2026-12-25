function Test-WsaLlmnr {
    <#
    .SYNOPSIS
        Checks whether LLMNR name resolution is turned off by policy.
    .PARAMETER ExpectedValue
        The safe value of EnableMulticast from the baseline.
    .EXAMPLE
        Test-WsaLlmnr -ExpectedValue 0
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [int]$ExpectedValue
    )

    # Measure
    $path = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient'
    $actual = $null
    if (Test-Path -Path $path) {
        $actual = (Get-ItemProperty -Path $path -ErrorAction Stop).EnableMulticast
    }

    # Compare and explain
    if ($null -eq $actual) {
        $status = 'Fail'
        $actual = 'Not configured'
        $reason = 'No policy turns LLMNR off, so Windows uses it.'
    }
    elseif ($actual -eq $ExpectedValue) {
        $status = 'Pass'
        $reason = 'LLMNR is turned off by policy.'
    }
    else {
        $status = 'Fail'
        $reason = 'LLMNR is turned on by policy.'
    }

    # Report
    [pscustomobject]@{
        Status      = $status
        ActualValue = $actual
        Reason      = $reason
    }
}
    