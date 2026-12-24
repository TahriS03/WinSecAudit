BeforeAll {
    . "$PSScriptRoot/../Private/Get-WsaTarget.ps1"
}

Describe 'Get-WsaTarget' {
    It 'removes spaces and duplicates' {
        $names = 'CLIENT02', ' CLIENT01 ', 'client02'
        Get-WsaTarget -ComputerName $names | Should -Be 'CLIENT01', 'CLIENT02'
    }

    It 'reads a text file' {
        'CLIENT01', '', 'CLIENT02' | Set-Content -Path "$TestDrive/targets.txt"
        Get-WsaTarget -Path "$TestDrive/targets.txt" | Should -Be 'CLIENT01', 'CLIENT02'
    }

    It 'reads the ComputerName column of a CSV file' {
        'ComputerName,Room', 'CLIENT01,A1', 'CLIENT02,A2' | Set-Content -Path "$TestDrive/targets.csv"
        Get-WsaTarget -Path "$TestDrive/targets.csv" | Should -Be 'CLIENT01', 'CLIENT02'
    }

    It 'gives an error when a CSV file has no ComputerName column' {
        'Name', 'CLIENT01' | Set-Content -Path "$TestDrive/wrong.csv"
        { Get-WsaTarget -Path "$TestDrive/wrong.csv" } | Should -Throw '*No computer names*'
    }
}