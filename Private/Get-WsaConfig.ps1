function Get-WsaConfig {
    <#
    .SYNOPSIS
        Reads the baseline file and checks that it is complete.
    .PARAMETER Path
        Path to the baseline. Uses Config/Baseline.psd1 of the module by default.
    .EXAMPLE
        Get-WsaConfig
    #>
    [CmdletBinding()]
    param(
        [ValidateNotNullOrEmpty()]
        [string]$Path = "$PSScriptRoot/../Config/Baseline.psd1"
    )

    # Reads the file as data only, so code inside it can never run
    $config = Import-PowerShellDataFile -Path $Path -ErrorAction Stop

    if (-not $config.CisVersion) { throw "Baseline '$Path' has no CisVersion." }
    if (-not $config.Checks) { throw "Baseline '$Path' has no checks." }

    $requiredKeys = 'CheckId', 'Name', 'Function', 'CisId', 'Severity', 'ExpectedValue', 'WhyItMatters', 'Recommendation'

    foreach ($check in $config.Checks) {
        foreach ($key in $requiredKeys) {
            if (-not $check.ContainsKey($key)) {
                throw "Check '$($check.CheckId)' is missing the setting '$key'."
            }
        }

        if ($check.Severity -notin 'High', 'Medium', 'Low') {
            throw "Check '$($check.CheckId)' has an invalid severity: '$($check.Severity)'."
        }
    }

    # Every CheckId must be unique, because we compare scans on it later
    $duplicates = $config.Checks.CheckId | Group-Object | Where-Object Count -GT 1
    if ($duplicates) { throw "Duplicate CheckId in baseline: $($duplicates.Name -join ', ')." }

    # A chain with a part that we never measure can never be found, so refuse it
    $knownParts = @($config.Checks.CheckId) + @($config.RiskyPorts | ForEach-Object { "Port $($_.Port)" })

    foreach ($chain in $config.AttackChains) {
        foreach ($key in 'ChainId', 'Name', 'Severity', 'Parts', 'Explanation', 'Recommendation') {
            if (-not $chain[$key]) { throw "Attack chain '$($chain.ChainId)' is missing the setting '$key'." }
        }
        if ($chain.Severity -notin 'High', 'Medium', 'Low') {
            throw "Attack chain '$($chain.ChainId)' has an invalid severity: '$($chain.Severity)'."
        }
        foreach ($part in $chain.Parts) {
            if ($part -notin $knownParts) { throw "Attack chain '$($chain.ChainId)' has an unknown part: '$part'." }
        }
    }

    Write-Verbose "Loaded $($config.Checks.Count) check(s) from '$Path'."
    $config
}
