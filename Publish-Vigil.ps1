<#
  Publish-Vigil.ps1 - builds vigil.exe: self-contained .NET 10, win-x64, one file (no .NET needs to be installed,
  so it runs in the Ianitor PE). Usage: & '.\Publish-Vigil.ps1' [-Out <folder>]
#>
param([string]$Out = (Join-Path $PSScriptRoot 'publish'))
$ErrorActionPreference = 'Stop'
& dotnet publish (Join-Path $PSScriptRoot 'src\Spoke.Vigil.Cli\Spoke.Vigil.Cli.csproj') -c Release -r win-x64 --self-contained true `
    -p:PublishSingleFile=true -p:EnableCompressionInSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true -o $Out
if ($LASTEXITCODE -ne 0) { throw "dotnet publish failed ($LASTEXITCODE)" }
Get-Item (Join-Path $Out 'vigil.exe') | Select-Object FullName, Length
