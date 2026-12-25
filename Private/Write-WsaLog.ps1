function Write-WsaLog {
    <#
    .SYNOPSIS
        Adds one line with date, time and level to the log file.
    .PARAMETER Path
        The log file.
    .PARAMETER Message
        What happened.
    .PARAMETER Level
        INFO, WARNING or ERROR.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$Path,

        [Parameter(Mandatory)]
        [string]$Message,

        [ValidateSet('INFO', 'WARNING', 'ERROR')]
        [string]$Level = 'INFO'
    )

    # One line per event, so replace line breaks inside the message
    $text = $Message -replace '\s*[\r\n]+\s*', ' '
    "$(Get-Date -Format 'yyyy-MM-dd HH:mm:ss') [$Level] $text" | Add-Content -Path $Path -Encoding utf8
}