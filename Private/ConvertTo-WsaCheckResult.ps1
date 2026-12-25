function ConvertTo-WsaCheckResult {
    <#
    .SYNOPSIS
        Combines a baseline entry and a measurement into one complete result.
    .PARAMETER Check
        The entry of this check from the baseline.
    .PARAMETER Measurement
        What the check returned: Status, ActualValue and Reason.
    .PARAMETER CisVersion
        The version of the CIS benchmark.
    .PARAMETER ComputerName
        The machine that was checked.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [hashtable]$Check,

        [Parameter(Mandatory)]
        [pscustomobject]$Measurement,

        [Parameter(Mandatory)]
        [string]$CisVersion,

        [Parameter(Mandatory)]
        [string]$ComputerName
    )

    # A Fail also tells why it matters
    $reason = $Measurement.Reason
    if ($Measurement.Status -eq 'Fail') { $reason = "$reason $($Check.WhyItMatters)" }

    [pscustomobject]@{
        CheckId        = $Check.CheckId
        Name           = $Check.Name
        CisId          = $Check.CisId
        CisVersion     = $CisVersion
        Severity       = $Check.Severity
        Status         = $Measurement.Status
        ActualValue    = $Measurement.ActualValue
        ExpectedValue  = $Check.ExpectedValue
        Reason         = $reason
        Recommendation = $Check.Recommendation
        ComputerName   = $ComputerName
    }
}
