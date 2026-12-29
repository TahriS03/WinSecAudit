function Invoke-WsaScan {
    <#
    .SYNOPSIS
        Scans Windows machines against the CIS baseline. Only reads, never changes anything.
    .DESCRIPTION
        Runs all checks of Config/Baseline.psd1 on many machines at the same time over WinRM, and scans
        their risky ports with Nmap. Every machine gets a risk score from 0 (safe) to 100 (high risk).
        Weak settings that are worse together are shown as attack chains.
        The scan is compared with the previous one and written to an HTML report, a JSON file and a log.
        A machine that does not answer is skipped with a warning.
    .PARAMETER ComputerName
        One or more machines to scan.
    .PARAMETER Path
        A text or CSV file with the machines to scan.
    .PARAMETER Credential
        Optional account to connect with.
    .PARAMETER ThrottleLimit
        How many machines are scanned at the same time.
    .PARAMETER HistoryPath
        The folder where every scan is saved as JSON, to compare with next time.
    .PARAMETER ReportPath
        The folder for the reports. Every scan gets its own folder with report.html, scan.json and scan.log.
    .EXAMPLE
        Invoke-WsaScan -ComputerName CLIENT01, CLIENT02
        Scans two machines with your own account.
    .EXAMPLE
        Invoke-WsaScan -Path ./targets.txt -Credential (Get-Credential)
        Scans all machines in a file and asks for an account.
    .OUTPUTS
        One scan object with Machines, Comparison and ReportFile.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory, ParameterSetName = 'ByName')]
        [string[]]$ComputerName,

        [Parameter(Mandatory, ParameterSetName = 'ByFile')]
        [string]$Path,

        [pscredential]$Credential,

        [ValidateRange(1, 256)]
        [int]$ThrottleLimit = 32,

        [string]$HistoryPath = "$PSScriptRoot/../History",

        [string]$ReportPath = "$PSScriptRoot/../Reports"
    )

    # What do we check?
    $config = Get-WsaConfig

    # Is everything ready? Stop now, not after a long scan
    $problems = @(Test-WsaPrerequisite -Config $config -HistoryPath $HistoryPath)
    foreach ($problem in $problems) {
        if ($problem.Required) { throw $problem.Message }
        Write-Warning $problem.Message
    }

    # Which machines?
    if ($Path) {
        $targets = Get-WsaTarget -Path $Path
    }
    else {
        $targets = Get-WsaTarget -ComputerName $ComputerName
    }
    Write-Verbose "Scanning $(@($targets).Count) machine(s)."

    # Every scan gets its own report folder
    $scanDate = Get-Date
    $folder = Join-Path -Path $ReportPath -ChildPath "scan-$($scanDate.ToString('yyyyMMdd-HHmmss'))"
    $folder = (New-Item -ItemType Directory -Path $folder -Force -ErrorAction Stop).FullName
    $log = Join-Path -Path $folder -ChildPath 'scan.log'
    Write-WsaLog -Path $log -Message "Scan started: $($targets -join ', ')"
    foreach ($problem in $problems) { Write-WsaLog -Path $log -Level WARNING -Message $problem.Message }

    # Run the checks
    Write-Progress -Activity 'WinSecAudit' -Status "Step 1 of 3: checking $(@($targets).Count) machine(s)" -PercentComplete 10
    $parameters = @{
        ComputerName  = $targets
        Config        = $config
        ThrottleLimit = $ThrottleLimit
    }
    if ($Credential) { $parameters.Credential = $Credential }

    $machines = @(Invoke-WsaRemoteCheck @parameters)

    # Scan the ports. If Nmap fails, the rest of the scan still counts
    Write-Progress -Activity 'WinSecAudit' -Status 'Step 2 of 3: scanning ports' -PercentComplete 60
    $portScans = @()
    if ($problems.Name -notcontains 'Nmap') {
        try {
            $portScans = @(Invoke-WsaNmapScan -ComputerName $targets -RiskyPort $config.RiskyPorts)
        }
        catch {
            Write-Warning "Port scan skipped: $($_.Exception.Message)"
            Write-WsaLog -Path $log -Level WARNING -Message "Port scan skipped: $($_.Exception.Message)"
        }
    }

    Write-Progress -Activity 'WinSecAudit' -Status 'Step 3 of 3: writing the report' -PercentComplete 90

    # Add the open ports, the risk score and the attack chains to every machine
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

        # The chains do not count in the score, because their parts already do
        $chains = @(Get-WsaAttackChain -Chain $config.AttackChains -Result @($machine.Results) -Port $ports)

        $machine | Add-Member -NotePropertyMembers @{ Ports = $ports; RiskScore = $score; AttackChains = $chains }

        # Log what happened to this machine
        if ($machine.Reachable) {
            Write-WsaLog -Path $log -Message "$($machine.ComputerName) checked, risk score $score"
        }
        else {
            Write-WsaLog -Path $log -Level WARNING -Message "$($machine.ComputerName) skipped: $($machine.Reason)"
        }
        foreach ($check in $machine.Results | Where-Object Status -EQ 'Error') {
            Write-WsaLog -Path $log -Level ERROR -Message "$($machine.ComputerName) $($check.CheckId): $($check.Reason)"
        }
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

    $scan = [pscustomobject]@{
        SchemaVersion = 1
        ScanDate      = $scanDate
        PreviousDate  = $previous.ScanDate
        CisVersion    = $config.CisVersion
        Machines      = $machines
        Comparison    = $comparison
        ReportFile    = Join-Path -Path $folder -ChildPath 'report.html'
    }

    # Write the report, the JSON export and the last log line
    Export-WsaReport -Scan $scan -Path $scan.ReportFile | Out-Null
    $scan | ConvertTo-Json -Depth 6 | Set-Content -Path (Join-Path -Path $folder -ChildPath 'scan.json') -Encoding utf8 -ErrorAction Stop
    Write-WsaLog -Path $log -Message "Scan finished: $($scan.ReportFile)"

    Write-Progress -Activity 'WinSecAudit' -Completed
    Write-WsaSummary -Scan $scan

    $scan
}
