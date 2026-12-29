function Test-WsaSmbSigning {
    <#
    .SYNOPSIS
        Checks whether the SMB server requires signed messages.
    .PARAMETER ExpectedValue
        The safe value of RequireSecuritySignature from the baseline.
    .EXAMPLE
        Test-WsaSmbSigning -ExpectedValue $true
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [bool]$ExpectedValue
    )

    # Measure: required is the safe setting. Only "enabled" is not enough, because then signing is optional
    $actual = (Get-SmbServerConfiguration -ErrorAction Stop).RequireSecuritySignature

    # Compare
    if ($actual -eq $ExpectedValue) { $status = 'Pass' } else { $status = 'Fail' }

    # Explain
    if ($actual) { $reason = 'SMB signing is required.' } else { $reason = 'SMB signing is not required.' }

    # Report
    [pscustomobject]@{
        Status      = $status
        ActualValue = $actual
        Reason      = $reason
    }
}
