function Get-WsaTarget{
    [CmdletBinding()]
        param(
            [Parameter(Mandatory,ParameterSetName = 'ByName')]
            [string[]]$ComputerName,

            [Parameter(Mandatory, ParameterSetName = 'ByFile')]
            [string]$Path)

        
        if ($Path -like '*.csv'){
            $names = (Import-Csv -Path $Path -ErrorAction Stop).ComputerName
        }
        elseif( $Path){
            $names = Get-Content -Path  $Path -ErrorAction Stop
        }
        else{
            $names = $ComputerName 
        }
        $targets = $names |
        ForEach-Object { "$_".Trim() } |
        Where-Object { $_ -ne '' } |
        Sort-Object -Unique

    if (-not $targets) { throw 'No computer names found.' }
            # Remove spaces, empty lines and duplicates
    $targets
    }



        <#
    .SYNOPSIS
        Returns a clean list of computer names to scan.
    .PARAMETER ComputerName
        One or more computer names.
    .PARAMETER Path
        A text file with one name per line, or a CSV file with a ComputerName column.
    .EXAMPLE
        Get-WsaTarget -Path ./targets.txt
    #>
    

 