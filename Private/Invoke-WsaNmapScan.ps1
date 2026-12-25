function Invoke-WsaNmapScan {
    <#
    .SYNOPSIS
        Scans all machines for risky open ports in one Nmap run.
    .PARAMETER ComputerName
        The machines to scan.
    .PARAMETER RiskyPort
        The list of risky ports from the baseline.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string[]]$ComputerName,

        [Parameter(Mandatory)]
        [hashtable[]]$RiskyPort
    )

    if (-not (Get-Command -Name nmap -ErrorAction SilentlyContinue)) {
        throw 'Nmap is not installed, or not in the PATH.'
    }

    $ports = $RiskyPort.Port -join ','
    $file = New-TemporaryFile

    try {
        # -Pn: do not ping first, -sT: normal connection, -p: only these ports, -oX: write XML
        nmap -Pn -sT -p $ports -oX $file.FullName $ComputerName | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "Nmap stopped with error code $LASTEXITCODE." }

        [xml]$xml = Get-Content -Path $file.FullName -Raw
        ConvertFrom-WsaNmapXml -Xml $xml -RiskyPort $RiskyPort
    }
    finally {
        Remove-Item -Path $file.FullName
    }
}