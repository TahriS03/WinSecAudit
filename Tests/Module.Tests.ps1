BeforeAll{
    $script:root = Split-Path -Path $PSscriptRoot -Parent
    $script:manifestPath = Join-Path -Path $root -ChildPath 'WinSecAudit.psd1'
 }
 Describe 'WinSecAudit.psd1' {
    It 'should be a valid module manifest'{
    {Test-ModuleManifest -Path $manifestPath -ErrorAction Stop } | Should -Not -Throw
    }
    It 'imports without errors'{

   { Import-Module -Name $manifestPath -Force -ErrorAction Stop } | Should -Not -Throw
    }
   It 'has the folder <_>' -ForEach 'Public', 'Private', 'Checks', 'Config', 'Tests' {
    Join-Path -Path $root -ChildPath $_ | Should -Exist

}
it 'exports all public functions'{
$exptected = @((Get-ChildItem -Path "$root/Public" -Filter '*.ps1').BaseName|Sort-Object)
$actual = @((Get-Module -Name WinSecAudit).ExportedFunctions.Keys | Sort-Object)
$actual  -join ',' | Should -Be ($exptected -join ',') 
}
}

