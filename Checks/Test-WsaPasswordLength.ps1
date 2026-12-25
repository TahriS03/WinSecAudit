function Test-WsaPasswordLength {
    <#
    .SYNOPSIS
        Checks whether the minimum password length is long enough.
    .PARAMETER ExpectedValue
        The shortest allowed length from the baseline.
    .EXAMPLE
        Test-WsaPasswordLength -ExpectedValue 14
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [int]$ExpectedValue
    )

    # Measure: ask Windows for the account policy of this computer
    $computer = New-Object -TypeName System.DirectoryServices.DirectoryEntry -ArgumentList "WinNT://$env:COMPUTERNAME,computer"
    $value = "$($computer.MinPasswordLength)"
    if ($value -eq '') { throw 'The minimum password length could not be read.' }
    $actual = [int]$value

    # Compare: longer is fine too
    if ($actual -ge $ExpectedValue) { $status = 'Pass' } else { $status = 'Fail' }

    # Explain
    $reason = "Passwords need at least $actual characters, and the baseline asks for $ExpectedValue."

    # Report
    [pscustomobject]@{
        Status      = $status
        ActualValue = $actual
        Reason      = $reason
    }
}