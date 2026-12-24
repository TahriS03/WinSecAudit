function ConvertTo-WsaCheckResult {
    [CmdletBinding()]
    param(
        [parameter(Mandatory)]
        [hashtable]$Check,
        [parameter(Mandatory)]
        [pscustomobject]$Measurement,
        [parameter(Mandatory)]
        [string]$CisVersion,
        [parameter(Mandatory)]
        [string]$ComputerName
    )
        [pscustomobject]@{
        CheckId        = $Check.CheckId
        Name           = $Check.Name
        CisId          = $Check.CisId
        CisVersion     = $CisVersion
        Severity       = $Check.Severity
        Status         = $Measurement.Status
        ActualValue    = $Measurement.ActualValue
        ExpectedValue  = $Check.ExpectedValue
        Reason         = $Measurement.Reason
        Recommendation = $Check.Recommendation
        ComputerName   = $ComputerName
    }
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

}