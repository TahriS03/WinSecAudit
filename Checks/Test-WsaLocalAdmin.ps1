function Test-WsaLocalAdmin {
    <#
    .SYNOPSIS
        Checks whether only allowed accounts are local administrator.
    .PARAMETER ExpectedValue
        The allowed account names from the baseline.
    .EXAMPLE
        Test-WsaLocalAdmin -ExpectedValue 'Administrator', 'Domain Admins'
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string[]]$ExpectedValue
    )

    # Measure: this SID is the Administrators group, in every language
    $members = @((Get-LocalGroupMember -SID 'S-1-5-32-544' -ErrorAction Stop).Name)

    # Compare: 'CLIENT01\Bob' becomes 'Bob', and must be on the list
    $extra = @($members | Where-Object { ($_ -split '\\')[-1] -notin $ExpectedValue })

    # Explain
    if ($extra.Count -eq 0) {
        $status = 'Pass'
        $reason = 'Only allowed accounts are local administrator.'
    }
    else {
        $status = 'Fail'
        $reason = "Not allowed as local administrator: $($extra -join ', ')."
    }

    # Report
    [pscustomobject]@{
        Status      = $status
        ActualValue = $members -join ', '
        Reason      = $reason
    }
}