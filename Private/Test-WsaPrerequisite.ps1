function Test-WsaPrerequisite {
    <#
    .SYNOPSIS
        Checks if everything is ready for a scan and returns what is missing.
    .PARAMETER Config
        The baseline from Get-WsaConfig.
    .PARAMETER HistoryPath
        The folder where the scans are saved.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [hashtable]$Config,

        [Parameter(Mandatory)]
        [string]$HistoryPath
    )

    # 1. Config: every check in the baseline needs its own file
    foreach ($check in $Config.Checks) {
        if (-not (Test-Path -Path "$PSScriptRoot/../Checks/$($check.Function).ps1")) {
            [pscustomobject]@{ Name = 'Config'; Required = $true; Message = "The file of $($check.CheckId) is missing: Checks/$($check.Function).ps1" }
        }
    }

    # 2. History: can we write in the folder? Try it with a small file
    try {
        New-Item -ItemType Directory -Path $HistoryPath -Force -ErrorAction Stop | Out-Null
        $testFile = Join-Path -Path $HistoryPath -ChildPath 'write-test.tmp'
        Set-Content -Path $testFile -Value 'test' -ErrorAction Stop
        Remove-Item -Path $testFile -ErrorAction Stop
    }
    catch {
        [pscustomobject]@{ Name = 'History'; Required = $true; Message = "Cannot write in the history folder: $($_.Exception.Message)" }
    }

    # 3. Nmap: useful, but the checks also work without it
    if (-not (Get-Command -Name nmap -ErrorAction SilentlyContinue)) {
        [pscustomobject]@{ Name = 'Nmap'; Required = $false; Message = 'Nmap is not installed or not in the PATH, so the ports are not scanned.' }
    }
}
