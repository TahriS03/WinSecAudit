function ConvertFrom-WsaNmapXml {
    <#
    .SYNOPSIS
        Reads the XML of Nmap and returns the risky open ports per machine.
    .PARAMETER Xml
        The XML that Nmap made.
    .PARAMETER RiskyPort
        The list of risky ports from the baseline.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [xml]$Xml,

        [Parameter(Mandatory)]
        [hashtable[]]$RiskyPort
    )

    foreach ($node in $Xml.nmaprun.host) {
        # The name the user typed, or the IP address if there is none
        $name = ($node.hostnames.hostname | Where-Object { $_.type -eq 'user' }).name
        if (-not $name) { $name = @($node.address)[0].addr }

        # The numbers of all open ports
        $open = $node.ports.port | Where-Object { $_.state.state -eq 'open' } | ForEach-Object { [int]$_.portid }

        # Keep only the ports that the baseline calls risky
        $findings = foreach ($risk in $RiskyPort) {
            if ($risk.Port -in $open) {
                [pscustomobject]@{
                    Port           = $risk.Port
                    Service        = $risk.Service
                    Severity       = $risk.Severity
                    Status         = 'Fail'
                    Recommendation = $risk.Recommendation
                }
            }
        }

        [pscustomobject]@{
            ComputerName = $name
            Ports        = @($findings)
        }
    }
}