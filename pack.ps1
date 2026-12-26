# Packages Spoke-Vigil into release\Spoke-Vigil-<version>-win-x64.zip, which has .NET in it, and Spoke-Vigil-<version>-win-x64-net10.zip,
# for Roda, which gives its Spokes one .NET 10 to share; + SHA256SUMS. Roda's Spokes page reads these files.
# -MaxCpu caps the build's threads (0: no cap).
param([int]$MaxCpu = 0)
$ErrorActionPreference = 'Stop'
Set-Location $PSScriptRoot

$version = ([xml](Get-Content Directory.Build.props)).Project.PropertyGroup.Version
$name = "Spoke-Vigil-$version-win-x64"
if (Test-Path release) { Remove-Item release -Recurse -Force }

foreach ($withDotNet in $true, $false) {
    $zip = if ($withDotNet) { $name } else { "$name-net10" }
    $dir = Join-Path $PSScriptRoot "release\$zip"
    & .\Publish-Vigil.ps1 -Out $dir -MaxCpu $MaxCpu -NoDotNet:(-not $withDotNet)
    Get-ChildItem $dir -Filter *.pdb | Remove-Item
    Copy-Item LICENSE, THIRD-PARTY-NOTICES.md, README.md, part.json $dir
    Compress-Archive -Path "$dir\*" -DestinationPath "release\$zip.zip"
    Remove-Item $dir -Recurse -Force
}
Copy-Item part.json release   # Roda reads it from the release before it downloads the zip
$sums = Get-ChildItem release -File | ForEach-Object { "$((Get-FileHash $_.FullName -Algorithm SHA256).Hash.ToLowerInvariant())  $($_.Name)`n" }
[IO.File]::WriteAllText("$PSScriptRoot\release\SHA256SUMS", -join $sums)
Get-ChildItem release
