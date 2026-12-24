Function Test-WsaSmb1{
    [CmdletBinding()]
    param([Parameter(Mandatory)]
    [bool]$ExpectedValue)
    $actual = (Get-SmbServerConfiguration -ErrorAction Stop ).EnableSMB1Protocol

    if ($actual -eq $ExpectedValue)
     {$status = 'pass'} 
     else{
        $status = 'fail'
     } 
     if($actual){
        $reason = 'Smbv1 is turned on.'
    }
         else
        { $reason = 'Smbv1 is turned off.'
    }
    [pscustomobject]@{
        status = $status
        ActualValue = $actual
        Reason = $reason   
     }
         <#
    .SYNOPSIS
        Checks whether the SMBv1 server protocol is turned off.
    .PARAMETER ExpectedValue
        The safe value from the baseline.
    .EXAMPLE
        Test-WsaSmb1 -ExpectedValue $false
    #>


}
