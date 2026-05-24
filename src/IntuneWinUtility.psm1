Add-Type -AssemblyName 'System.IO.Compression.FileSystem'

Get-ChildItem -Path $PSScriptRoot -Include "*.ps1" -Recurse | ForEach-Object {
    . $_.FullName
    if ((Split-Path -Path $_.FullName -Parent) -match '\\public$') {
        Export-ModuleMember -Function $_.BaseName
    }
}
