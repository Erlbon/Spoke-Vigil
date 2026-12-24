# Checks the packed program before a release, as Roda and Ianitor use it: this PC, its startup list, and a made-up
# switched-off Windows from the tests. Vigil only reads; this script writes to a temporary folder only.
param([Parameter(Mandatory)][string]$Zip, [Parameter(Mandatory)][string]$Version)
$ErrorActionPreference = 'Stop'

$dir = Join-Path ([IO.Path]::GetTempPath()) "vigil-$([guid]::NewGuid().ToString('N'))"
Expand-Archive $Zip $dir
$exe = Join-Path $dir 'vigil.exe'
$has = (Get-Item $exe).VersionInfo.FileVersion
if ($has -ne $Version) { throw "vigil.exe has version $has, not $Version" }

& $exe help
if ($LASTEXITCODE -ne 0) { throw "vigil help ended with code $LASTEXITCODE" }

function Get-Report([string[]]$Arguments) {
    $text = & $exe @Arguments
    $code = $LASTEXITCODE
    if ($code -notin 0, 1, 2) { throw "vigil $Arguments ended with code $code" }
    $report = ($text -join "`n") | ConvertFrom-Json
    if ($report.exitCode -ne $code) { throw "vigil $Arguments ended with code $code, but its answer says $($report.exitCode)" }
    foreach ($f in $report.findings) {
        if (-not $f.title -or -not $f.reasons -or ($f.reasons -join ' ') -ne $f.reason) { throw "A finding without its reasons: $($f | ConvertTo-Json)" }
    }
    Write-Host "vigil ${Arguments}: code $code, $(@($report.findings).Count) findings"
    $report.notes | ForEach-Object { Write-Host "  not read: $_" }
    $report
}

$check = Get-Report 'check', '--live'
$check.findings | Group-Object area, mark | ForEach-Object { Write-Host "  $($_.Name): $($_.Count)" }
$startup = Get-Report 'startup', '--live', '--no-boot'
if (@($startup.findings).Count -eq 0) { throw 'The startup list is empty.' }

# A made-up switched-off Windows with a monitoring program and a remote-control program (empty files with their names)
$windows = Join-Path $dir 'windows'
& powershell -NoProfile -ExecutionPolicy Bypass -File (Join-Path $PSScriptRoot 'Spoke.Vigil.Tests\TestData\Build-VigilTree.ps1') -Root $windows
if ($LASTEXITCODE -ne 0) { throw 'The test Windows was not made.' }
foreach ($program in 'AKProg\AKProg.exe', 'RustDesk\rustdesk.exe') {
    New-Item -ItemType File -Force (Join-Path $windows "Program Files\$program") | Out-Null
}
$off = Get-Report 'check', '--target', $windows, '--known', 'way.rustdesk'
if ($off.exitCode -ne 2) { throw 'The monitoring program was not marked as suspicious.' }
if (@($off.findings | Where-Object { $_.id -eq 'way.rustdesk' -and $_.mark -eq 'Known' }).Count -ne 1) { throw 'RustDesk was not marked as known.' }
$off.findings | ForEach-Object { Write-Host "  [$($_.mark)] $($_.title). $($_.reason)" }
exit 0   # not the code of the last vigil.exe
