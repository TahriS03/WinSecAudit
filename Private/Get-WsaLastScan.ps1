function Get-WsaLastScan {
    <#
    .SYNOPSIS
        Returns the newest usable scan from the history folder, or nothing.
    .PARAMETER Path
        The history folder.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$Path
    )

    if (-not (Test-Path -Path $Path)) { return }

    # The date is in the name, so the last name is the newest scan
    $files = Get-ChildItem -Path $Path -Filter 'scan-*.json' | Sort-Object -Property Name -Descending

    foreach ($file in $files) {
        try {
            $scan = Get-Content -Path $file.FullName -Raw -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop
            if ($scan.SchemaVersion -ne 1) { throw 'unknown SchemaVersion' }
            return $scan
        }
        catch {
            Write-Warning "History file $($file.Name) is skipped: $($_.Exception.Message)"
        }
    }
}