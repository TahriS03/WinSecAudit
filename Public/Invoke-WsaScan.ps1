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
        # Save this scan, so the next one can be compared with it
    $file = Save-WsaScan -Machine $machines -CisVersion $config.CisVersion -Path $HistoryPath
    Write-Verbose "Scan saved in '$file'."

    $machines
}