function Invoke-WsaRemoteCheck {
    [CmdletBinding()]
    param(
    [Parameter(Mandatory)]
    [string[]]$ComputerName,
    [Parameter(Mandatory)]
    [hashtable]$Config,
    [pscredential]$Credential,
    [ValidateRange(1, 256)]
    [int]$ThrottleLimit = 32
    )


    #stuffing the code of every check into one big chunk of text

    $package = foreach($check in $Config.Checks){
        [pscustomobject]@{
            CheckId         = $check.CheckId
            Function        = $check.Function
            ExpectedValue   = $check.ExpectedValue
            Code            = Get-Content -Path "$PSScriptRoot/../Checks/$($check.Function).ps1" -Raw -ErrorAction Stop
        }
    }
    $json= ConvertTo-Json -InputObject @($package)
        # 2. Unpack and run: this block runs on the target, in PowerShell 5.1


    $remoteCode = {
        param([string]$Json)
        $checks = ConvertFrom-Json -InputObject $Json

        foreach ($check in $checks) {
            try {
                . ([scriptblock]::Create($check.Code))
                $answer = & $check.Function -ExpectedValue $check.ExpectedValue
            }
            catch {
                $answer = [pscustomobject]@{ Status = 'Error'; ActualValue = $null; Reason = $_.Exception.Message }
            }

            [pscustomobject]@{
                CheckId     = $check.CheckId
                Status      = $answer.Status
                ActualValue = $answer.ActualValue
                Reason      = $answer.Reason
            }
        }
    }
            # 3. Send: all machines at once, and keep going if one does not answer
    $parameters = @{
        ComputerName  = $ComputerName
        ScriptBlock   = $remoteCode
        ArgumentList  = $json
        ThrottleLimit = $ThrottleLimit
        ErrorAction   = 'SilentlyContinue'
        ErrorVariable = 'connectionErrors'
    }
    if ($Credential) { $parameters.Credential = $Credential }

    $answers = Invoke-Command @parameters
        # 4. Sort: make one object per machine
    foreach ($computer in $ComputerName) {
        $machineAnswers = $answers | Where-Object { $_.PSComputerName -eq $computer }
        $results = @()
        $reason = $null

        if ($machineAnswers) {
            $results = foreach ($check in $Config.Checks) {
                $measurement = $machineAnswers | Where-Object { $_.CheckId -eq $check.CheckId }
                if (-not $measurement) {
                    $measurement = [pscustomobject]@{ Status = 'Error'; ActualValue = $null; Reason = 'No answer received.' }
                }
                ConvertTo-WsaCheckResult -Check $check -Measurement $measurement -CisVersion $Config.CisVersion -ComputerName $computer
            }
        }
        else {
            $connectionError = $connectionErrors | Where-Object { $_.TargetObject -eq $computer } | Select-Object -First 1
            $reason = "$($connectionError.Exception.Message)"
            Write-Warning "$computer is skipped: $reason"
        }

        [pscustomobject]@{
            ComputerName = $computer
            Reachable    = [bool]$machineAnswers
            Reason       = $reason
            Results      = @($results)
        }
    }
    }
        <#
    .SYNOPSIS
        Runs all checks of the baseline on many machines in parallel.
    .PARAMETER ComputerName
        The machines to check.
    .PARAMETER Config
        The baseline from Get-WsaConfig.
    .PARAMETER Credential
        Optional account to connect with.
    .PARAMETER ThrottleLimit
        How many machines are checked at the same time.
    #>

