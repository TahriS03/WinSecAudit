BeforeAll {
    . "$PSScriptRoot/../Checks/Test-WsaBitLocker.ps1"

    # Windows Server does not always have this command, and Pester can only mock a command that exists
    function Get-BitLockerVolume { [CmdletBinding()] param($MountPoint) throw "Not mocked: $MountPoint" }
}

Describe 'Test-WsaBitLocker' {
    It 'gives <Expected> when protection is <Value>' -ForEach @(
        @{ Value = 'On'; Expected = 'Pass' }
        @{ Value = 'Off'; Expected = 'Fail' }
        @{ Value = 'Unknown'; Expected = 'Fail' }
    ) {
        Mock Get-BitLockerVolume { [pscustomobject]@{ ProtectionStatus = $Value } }

        (Test-WsaBitLocker -ExpectedValue 'On').Status | Should -BeExactly $Expected
    }
}