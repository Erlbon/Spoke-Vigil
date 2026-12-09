<#
  Build-VigilTree.ps1 - TEST ONLY. Builds a fake OFFLINE Windows under -Root: folders, tiny files, and real registry
  hive files (SOFTWARE, SYSTEM, NTUSER.DAT) written by New-TestHive.ps1 (from Ianitor's tests, MIT).
  -Sample: put monitoring programs and open doors in; without it the tree is a clean one.
  -CertB64: a file holding a base64 certificate blob (written by the test) used for the added root certificates.
#>
param([string]$Root, [switch]$Sample, [string]$CertB64Dir)
$ErrorActionPreference = 'Stop'
. "$PSScriptRoot\New-TestHive.ps1"

function New-File([string]$Rel, [string]$Text = 'x') {
    $p = Join-Path $Root $Rel
    New-Item -ItemType Directory -Force -Path (Split-Path -Parent $p) | Out-Null
    Set-Content -LiteralPath $p -Value $Text -Encoding ascii
}

$cfg = Join-Path $Root 'Windows\System32\config'
New-Item -ItemType Directory -Force -Path $cfg | Out-Null
New-File 'Program Files\Mozilla Firefox\firefox.exe'
New-File 'Windows\System32\notepad.exe'
New-File 'Users\alice\Documents\notes.txt'
New-File 'Users\bob\Documents\notes.txt'

$software = @( @{ K = 'Microsoft\Windows\CurrentVersion\Run'; V = [ordered]@{ Dummy = @('SZ', 'x') } } )
$system = @(
    @{ K = 'Select'; V = [ordered]@{ Current = @('DWORD', 1) } },
    @{ K = 'ControlSet001\Services\Dnscache'; V = [ordered]@{ Start = @('DWORD', 2) } }
)
$alice = @( @{ K = 'Software\Dummy'; V = [ordered]@{ A = @('SZ', 'x') } } )
$bob = $alice

if ($Sample) {
    New-File 'Program Files\AKProg\AKProg.exe'                           # Actual Keylogger (listed)
    New-File 'Windows\winipbin\mrstch.exe'                               # InterGuard (listed): path from the root
    New-File 'Users\alice\AppData\Roaming\AnyDesk\ad.trace'              # remote control, in a user's AppData
    New-File 'Program Files\RustDesk\rustdesk.exe'                       # remote control the caller calls its own
    $system += @{ K = 'ControlSet001\Services\tsvchst'; V = [ordered]@{ Start = @('DWORD', 2) } }       # Teramind (listed)
    $system += @{ K = 'ControlSet001\Services\sshd'; V = [ordered]@{ Start = @('DWORD', 2) } }          # OpenSSH server on
    $system += @{ K = 'ControlSet001\Services\Tailscale'; V = [ordered]@{ Start = @('DWORD', 4) } }     # disabled: no finding
    $system += @{ K = 'ControlSet001\Control\Terminal Server'; V = [ordered]@{ fDenyTSConnections = @('DWORD', 0) } }
    $system += @{ K = 'ControlSet001\Services\LanmanServer\Shares'; V = [ordered]@{ Data = @('MULTI', [string[]]@('CSCFlags=0', 'Path=D:\Data')) } }
    $blobAdded = [Convert]::FromBase64String((Get-Content -LiteralPath (Join-Path $CertB64Dir 'added.b64') -Raw).Trim())
    $blobWin = [Convert]::FromBase64String((Get-Content -LiteralPath (Join-Path $CertB64Dir 'windows.b64') -Raw).Trim())
    $thumbAdded = (Get-Content -LiteralPath (Join-Path $CertB64Dir 'added.thumb') -Raw).Trim()
    $thumbWin = (Get-Content -LiteralPath (Join-Path $CertB64Dir 'windows.thumb') -Raw).Trim()
    $software += @{ K = "Microsoft\SystemCertificates\ROOT\Certificates\$thumbWin"; V = [ordered]@{ Blob = @('BINARY', $blobWin) } }
    $software += @{ K = "Microsoft\SystemCertificates\ROOT\Certificates\$thumbAdded"; V = [ordered]@{ Blob = @('BINARY', $blobAdded) } }
    $alice += @{ K = "Software\Microsoft\SystemCertificates\Root\Certificates\$thumbAdded"; V = [ordered]@{ Blob = @('BINARY', $blobAdded) } }
}

Write-TestHive -Path (Join-Path $cfg 'SOFTWARE') -Spec $software -FileName 'SOFTWARE'
Write-TestHive -Path (Join-Path $cfg 'SYSTEM') -Spec $system -FileName 'SYSTEM'
Write-TestHive -Path (Join-Path $Root 'Users\alice\NTUSER.DAT') -Spec $alice -FileName 'NTUSER.DAT'
Write-TestHive -Path (Join-Path $Root 'Users\bob\NTUSER.DAT') -Spec $bob -FileName 'NTUSER.DAT'
