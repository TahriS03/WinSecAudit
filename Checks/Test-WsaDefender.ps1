function Test-WsaDefender {
    <#
    .SYNOPSIS
        Checks whether Microsoft Defender real-time protection is on.
    .PARAMETER ExpectedValue
        The safe value of RealTimeProtectionEnabled from the baseline.
    .EXAMPLE
        Test-WsaDefender -ExpectedValue $true
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [bool]$ExpectedValue
    )

    # Measure
    $actual = (Get-MpComputerStatus -ErrorAction Stop).RealTimeProtectionEnabled

    # Compare
    if ($actual -eq $ExpectedValue) { $status = 'Pass' } else { $status = 'Fail' }

    # Explain
    if ($actual) { $reason = 'Defender real-time protection is on.' } else { $reason = 'Defender real-time protection is off.' }

    # Report
    [pscustomobject]@{
        Status      = $status
        ActualValue = $actual
        Reason      = $reason
    }
}