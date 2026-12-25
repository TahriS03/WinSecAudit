function Save-WsaScan {
    <#
    .SYNOPSIS
        Saves a scan as a JSON file in the history folder and returns the path.
    .PARAMETER Machine
        The scanned machines with their results, ports and score.
    .PARAMETER CisVersion
        The version of the CIS benchmark.
    .PARAMETER Path
        The history folder. It is created when it does not exist.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [object[]]$Machine,

        [Parameter(Mandatory)]
        [string]$CisVersion,

        [Parameter(Mandatory)]
        [string]$Path
    )

    $now = Get-Date
    $scan = [pscustomobject]@{
        SchemaVersion = 1
        ScanDate      = $now
        CisVersion    = $CisVersion
        Machines      = $Machine
    }

    New-Item -ItemType Directory -Path $Path -Force | Out-Null
    $file = Join-Path -Path $Path -ChildPath "scan-$($now.ToString('yyyyMMdd-HHmmss')).json"
    $scan | ConvertTo-Json -Depth 6 | Set-Content -Path $file -ErrorAction Stop

    $file
}