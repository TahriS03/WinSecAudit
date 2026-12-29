BeforeDiscovery {
    # Read the checks from the baseline, so a new check is tested automatically
    . "$PSScriptRoot/../Private/Get-WsaConfig.ps1"
    $script:checks = (Get-WsaConfig).Checks
}

Describe 'Every check gives an error when it cannot read the setting' {
    BeforeAll {
        # Windows Server does not always have this command, and Pester can only mock a command that exists
        function Get-BitLockerVolume { [CmdletBinding()] param($MountPoint) throw "Not mocked: $MountPoint" }

        # Every command that a check uses to measure is refused
        Mock Test-Path { $true }
        Mock Get-ItemProperty { throw 'Access is denied' }
        Mock Get-SmbServerConfiguration { throw 'Access is denied' }
        Mock Get-NetFirewallProfile { throw 'Access is denied' }
        Mock Get-LocalUser { throw 'Access is denied' }
        Mock Get-LocalGroupMember { throw 'Access is denied' }
        Mock Get-MpComputerStatus { throw 'Access is denied' }
        Mock Get-BitLockerVolume { throw 'Access is denied' }
        Mock New-Object { throw 'Access is denied' }
    }

    It '<_.CheckId> <_.Name>' -ForEach $checks {
        . "$PSScriptRoot/../Checks/$($_.Function).ps1"
        { & $_.Function -ExpectedValue $_.ExpectedValue } | Should -Throw '*Access is denied*'
    }
}
