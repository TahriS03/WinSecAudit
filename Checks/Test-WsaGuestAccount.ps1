function Test-WsaGuestAccount {
    <#
    .SYNOPSIS
        Checks whether the built-in Guest account is disabled.
    .PARAMETER ExpectedValue
        The safe value of Enabled from the baseline.
    .EXAMPLE
        Test-WsaGuestAccount -ExpectedValue $false
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [bool]$ExpectedValue
    )

    # Measure: the SID of Guest always ends in 501, in every language
    $guest = Get-LocalUser -ErrorAction Stop | Where-Object { "$($_.SID)" -like '*-501' }
    if (-not $guest) { throw 'The Guest account was not found.' }
    $actual = $guest.Enabled

    # Compare
    if ($actual -eq $ExpectedValue) { $status = 'Pass' } else { $status = 'Fail' }

    # Explain
    if ($actual) { $reason = "The account '$($guest.Name)' is enabled." } else { $reason = "The account '$($guest.Name)' is disabled." }

    # Report
    [pscustomobject]@{
        Status      = $status
        ActualValue = $actual
        Reason      = $reason
    }
}