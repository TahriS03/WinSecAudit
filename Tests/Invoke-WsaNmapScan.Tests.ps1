BeforeAll {
    . "$PSScriptRoot/../Private/ConvertFrom-WsaNmapXml.ps1"
    . "$PSScriptRoot/../Private/Invoke-WsaNmapScan.ps1"

    $script:risky = @(@{ Port = 21; Service = 'FTP'; Severity = 'High'; Recommendation = 'Use SFTP' })
}

Describe 'Invoke-WsaNmapScan' {
    It 'gives a clear error when Nmap is not installed' {
        Mock Get-Command { }
        $computer = 'PC1'

        { Invoke-WsaNmapScan -ComputerName $computer -RiskyPort $risky } | Should -Throw '*not installed*'
    }
}
