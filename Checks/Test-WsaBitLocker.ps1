function Test-WsaBitLocker {
    <#
    .SYNOPSIS
        Checks whether BitLocker protects the Windows drive.
    .PARAMETER ExpectedValue
        The safe value of ProtectionStatus from the baseline.
    .EXAMPLE
        Test-WsaBitLocker -ExpectedValue 'On'
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$ExpectedValue
    )

    # Measure: the drive that Windows is installed on, usually C:
    $volume = Get-BitLockerVolume -MountPoint $env:SystemDrive -ErrorAction Stop
    $actual = "$($volume.ProtectionStatus)"

    # Compare
    if ($actual -eq $ExpectedValue) { $status = 'Pass' } else { $status = 'Fail' }

    # Explain
    $reason = "BitLocker protection of drive $env:SystemDrive is $($actual.ToLower())."

    # Report
    [pscustomobject]@{
        Status      = $status
        ActualValue = $actual
        Reason      = $reason
    }
}