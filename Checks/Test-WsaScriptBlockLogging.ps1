function Test-WsaScriptBlockLogging {
    <#
    .SYNOPSIS
        Checks whether PowerShell script block logging is turned on by policy.
    .PARAMETER ExpectedValue
        The safe value of EnableScriptBlockLogging from the baseline.
    .EXAMPLE
        Test-WsaScriptBlockLogging -ExpectedValue 1
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [int]$ExpectedValue
    )

    # Measure
    $path = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging'
    $actual = $null
    if (Test-Path -Path $path) {
        $actual = (Get-ItemProperty -Path $path -ErrorAction Stop).EnableScriptBlockLogging
    }

    # Compare and explain
    if ($null -eq $actual) {
        $status = 'Fail'
        $actual = 'Not configured'
        $reason = 'No policy turns script block logging on.'
    }
    elseif ($actual -eq $ExpectedValue) {
        $status = 'Pass'
        $reason = 'Script block logging is turned on by policy.'
    }
    else {
        $status = 'Fail'
        $reason = 'Script block logging is turned off by policy.'
    }

    # Report
    [pscustomobject]@{
        Status      = $status
        ActualValue = $actual
        Reason      = $reason
    }
}