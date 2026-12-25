@{
    # General information
    RootModule        = 'WinSecAudit.psm1'
    ModuleVersion     = '0.1.0'
    Author            = 'Tahri'
    CompanyName       = 'EhB'
    Description       = 'Read-only security audit of domain Windows machines against a CIS-based baseline.'
    PowerShellVersion = '7.0'

    # What users of the module can see
    FunctionsToExport = @('Invoke-WsaScan')
    CmdletsToExport   = @()
    VariablesToExport = @()
    AliasesToExport   = @()
}