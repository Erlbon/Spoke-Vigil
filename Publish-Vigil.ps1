<#
  Publish-Vigil.ps1 - builds vigil.exe: self-contained .NET 10, win-x64, one file (no .NET needs to be installed,
  so it runs in the Ianitor PE). Usage: & '.\Publish-Vigil.ps1' [-Out <folder>] [-MaxCpu <n>]
  -MaxCpu caps the build's threads (0: no cap).
#>
param([string]$Out = (Join-Path $PSScriptRoot 'publish'), [int]$MaxCpu = 0)
$ErrorActionPreference = 'Stop'
$cap = if ($MaxCpu -gt 0) { @("-m:$MaxCpu", '-nr:false', '-p:UseSharedCompilation=false') } else { @() }
& dotnet publish (Join-Path $PSScriptRoot 'src\Spoke.Vigil.Cli\Spoke.Vigil.Cli.csproj') -c Release -r win-x64 --self-contained true `
    -p:PublishSingleFile=true -p:EnableCompressionInSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true -o $Out @cap
if ($LASTEXITCODE -ne 0) { throw "dotnet publish failed ($LASTEXITCODE)" }
Get-Item (Join-Path $Out 'vigil.exe') | Select-Object FullName, Length
