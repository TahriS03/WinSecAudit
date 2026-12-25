function Invoke-WsaScan {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory, ParameterSetName = 'ByName')]
        [string[]]$ComputerName,

        [Parameter(Mandatory, ParameterSetName = 'ByFile')]
        [string]$Path,

        [pscredential]$Credential,

        [ValidateRange(1, 256)]
        [int]$ThrottleLimit = 32,
        [string]$HistoryPath = "$PSScriptRoot/../History"       
       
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

    # Scan the ports. If Nmap fails, the rest of the scan still counts
    $portScans = @()
    try {
        $portScans = @(Invoke-WsaNmapScan -ComputerName $targets -RiskyPort $config.RiskyPorts)
    }
    catch {
        Write-Warning "Port scan skipped: $($_.Exception.Message)"
    }

    # Add the open ports and the risk score to every machine
    foreach ($machine in $machines) {
        $ports = $null
        $score = $null
        $findings = @($machine.Results)

        $portScan = $portScans | Where-Object { $_.ComputerName -eq $machine.ComputerName }
        if ($portScan) {
            $ports = @($portScan.Ports)
            $findings += $ports
        }
        if ($machine.Reachable) { $score = Get-WsaRiskScore -Result $findings }

        $machine | Add-Member -NotePropertyMembers @{ Ports = $ports; RiskScore = $score }
    }
           # Compare with the previous scan. Read it before saving, or we compare the scan with itself
    $comparison = $null
    $previous = Get-WsaLastScan -Path $HistoryPath
    if ($previous) {
        $comparison = @(Compare-WsaScan -Current $machines -Previous @($previous.Machines))
    }

    # Save this scan for next time
    $file = Save-WsaScan -Machine $machines -CisVersion $config.CisVersion -Path $HistoryPath
    Write-Verbose "Scan saved in '$file'."

    [pscustomobject]@{
        ScanDate     = Get-Date
        PreviousDate = $previous.ScanDate
        CisVersion   = $config.CisVersion
        Machines     = $machines
        Comparison   = $comparison
    }
}