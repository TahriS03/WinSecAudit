BeforeAll {
    . "$PSScriptRoot/../Private/ConvertFrom-WsaNmapXml.ps1"

    $script:risky = @(
        @{ Port = 21; Service = 'FTP'; Severity = 'High'; Recommendation = 'Use SFTP' }
        @{ Port = 3389; Service = 'RDP'; Severity = 'Medium'; Recommendation = 'Limit RDP' }
    )

    # A small piece of real Nmap output
    $script:xml = [xml]@'
<nmaprun>
  <host>
    <address addr="10.0.0.11" addrtype="ipv4"/>
    <hostnames><hostname name="CLIENT01" type="user"/><hostname name="client01.lab.local" type="PTR"/></hostnames>
    <ports>
      <port protocol="tcp" portid="21"><state state="closed"/></port>
      <port protocol="tcp" portid="3389"><state state="open"/></port>
      <port protocol="tcp" portid="8080"><state state="open"/></port>
    </ports>
  </host>
  <host>
    <address addr="10.0.0.12" addrtype="ipv4"/>
    <hostnames></hostnames>
    <ports><port protocol="tcp" portid="21"><state state="filtered"/></port></ports>
  </host>
</nmaprun>
'@
}

Describe 'ConvertFrom-WsaNmapXml' {
    It 'reports only ports that are open and risky' {
        $machine = ConvertFrom-WsaNmapXml -Xml $xml -RiskyPort $risky | Where-Object ComputerName -EQ 'CLIENT01'
        $machine.Ports.Port | Should -Be 3389
        $machine.Ports[0].Severity | Should -Be 'Medium'
    }

    It 'uses the IP address when there is no name, and an empty list when nothing is open' {
        $machine = ConvertFrom-WsaNmapXml -Xml $xml -RiskyPort $risky | Where-Object ComputerName -EQ '10.0.0.12'
        $machine | Should -Not -BeNullOrEmpty
        $machine.Ports.Count | Should -Be 0
    }
}