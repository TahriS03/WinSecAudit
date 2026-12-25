
#find the files  
$functionFiles = @(
    Get-ChildItem -Path "$PSScriptRoot/Private" -Filter '*.ps1'
    Get-ChildItem -Path "$PSScriptRoot/Public" -Filter '*.ps1'
)
#load the files
foreach ($file in $functionFiles) {
    . $file.FullName
}  

#the dot makes it so that it's as if the code that's being loaded was copy pasted in the psm1file