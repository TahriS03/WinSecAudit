function Invoke-WsaScan {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory, ParameterSetName = 'ByName')]
        [string[]]$ComputerName,

        [Parameter(Mandatory, ParameterSetName = 'ByFile')]
        [string]$Path,

        [pscredential]$Credential,

        [ValidateRange(1, 256)]
        [int]$ThrottleLimit = 32
    )
        # What do we check?
    $config = Get-WsaConfig

    # Which machines?
    if ($Path) {
        $targets = Get-WsaTarget -Path $Path
    }
    else {
        $targets = Get-WsaTarget -ComputerName $ComputerName
    }
    Write-Verbose "Scanning $(@($targets).Count) machine(s)."
        # Run the checks
    $parameters = @{
        ComputerName  = $targets
        Config        = $config
        ThrottleLimit = $ThrottleLimit
    }
    if ($Credential) { $parameters.Credential = $Credential }

        $machines = @(Invoke-WsaRemoteCheck @parameters)

    # Add the risk score, but not for a machine we could not reach
    foreach ($machine in $machines) {
        $score = $null
        if ($machine.Reachable) { $score = Get-WsaRiskScore -Result $machine.Results }
        $machine | Add-Member -NotePropertyName RiskScore -NotePropertyValue $score
    }

    $machines
        <#
    .SYNOPSIS
        Scans Windows machines against the CIS baseline. Only reads, never changes anything.
    .PARAMETER ComputerName
        One or more machines to scan.
    .PARAMETER Path
        A text or CSV file with the machines to scan.
    .PARAMETER Credential
        Optional account to connect with.
    .PARAMETER ThrottleLimit
        How many machines are scanned at the same time.
    .EXAMPLE
        Invoke-WsaScan -ComputerName CLIENT01, CLIENT02
    .EXAMPLE
        Invoke-WsaScan -Path ./targets.txt -Credential (Get-Credential)
    #>
    
}