# New-TestHive.ps1 - TEST ONLY: writes a small, structurally valid registry hive file (regf) from a list of keys and
# values, because this laptop's non-admin shell cannot run reg save. Used to build the fake offline Windows for the
# Startup doctor tests. One hbin, lh subkey lists sorted like Windows', one shared security cell. ASCII only.
# Dot-source, then:  Write-TestHive -Path <file> -Spec @( @{ K = 'Microsoft\Windows\CurrentVersion\Run'; V = [ordered]@{ Name = @('SZ', 'cmd') } } )
# Value types: SZ, EXPAND, DWORD, QWORD, BINARY (byte[]), MULTI (string[]).

function New-ThNode([string]$Name) { return @{ Name = $Name; Kids = [ordered]@{}; Vals = [ordered]@{}; Off = 0 } }

function Write-TestHive {
    # -RiAbove n: a key with more than n subkeys gets an ri list of lh leaves of n (Windows does this past ~1000), to
    # test that path of the reader. Values over 16344 bytes are written as big data (db), as Windows does.
    param([string]$Path, $Spec, [string]$FileName = 'test.hiv', [int]$RiAbove = 0)
    $script:ThRiAbove = $RiAbove
    $root = New-ThNode 'ROOT'
    foreach ($s in $Spec) {
        $n = $root
        foreach ($part in ($s.K -split '\\')) {
            if (-not $part) { continue }
            $key = $part.ToUpperInvariant()
            if (-not $n.Kids.Contains($key)) { $n.Kids[$key] = New-ThNode $part }
            $n = $n.Kids[$key]
        }
        if ($s.V) { foreach ($vn in $s.V.Keys) { $n.Vals[$vn] = $s.V[$vn] } }
    }
    $script:ThBuf = New-Object 'System.Collections.Generic.List[byte]'
    $script:ThBuf.AddRange((New-Object byte[] 0x20))     # hbin header, filled at the end
    # one security cell shared by every key
    $sd = New-Object System.Security.AccessControl.RawSecurityDescriptor 'O:BAG:SYD:(A;CI;KA;;;BA)(A;CI;KA;;;SY)(A;CI;KR;;;BU)'
    $sdb = New-Object byte[] $sd.BinaryLength; $sd.GetBinaryForm($sdb, 0)
    $skData = New-Object byte[] (0x14 + $sdb.Length)
    $skData[0] = 0x73; $skData[1] = 0x6b
    [Array]::Copy($sdb, 0, $skData, 0x14, $sdb.Length)
    $script:ThSk = Add-ThCell $skData
    Set-Th32 ($script:ThSk + 4 + 4) $script:ThSk; Set-Th32 ($script:ThSk + 4 + 8) $script:ThSk
    Set-Th32 ($script:ThSk + 4 + 0x10) ([uint32]$sdb.Length)
    $script:ThKeys = 0
    $rootOff = Write-ThKey $root ([uint32]::MaxValue) $true
    Set-Th32 ($script:ThSk + 4 + 0x0c) ([uint32]$script:ThKeys)   # reference count
    # pad the bin to 4 KB with one free cell
    $used = $script:ThBuf.Count
    $size = [int]([Math]::Ceiling(($used + 8) / 4096.0) * 4096)
    $free = $size - $used
    $script:ThBuf.AddRange([BitConverter]::GetBytes([int32]$free)); $script:ThBuf.AddRange((New-Object byte[] ($free - 4)))
    $bin = $script:ThBuf.ToArray()
    $bin[0] = 0x68; $bin[1] = 0x62; $bin[2] = 0x69; $bin[3] = 0x6e   # 'hbin'
    [Array]::Copy([BitConverter]::GetBytes([uint32]0), 0, $bin, 4, 4)
    [Array]::Copy([BitConverter]::GetBytes([uint32]$size), 0, $bin, 8, 4)
    # base block
    $base = New-Object byte[] 4096
    $base[0] = 0x72; $base[1] = 0x65; $base[2] = 0x67; $base[3] = 0x66   # 'regf'
    $put = { param($o, $v) [Array]::Copy([BitConverter]::GetBytes([uint32]$v), 0, $base, $o, 4) }
    & $put 0x04 1; & $put 0x08 1
    [Array]::Copy([BitConverter]::GetBytes([DateTime]::Now.ToFileTime()), 0, $base, 0x0c, 8)
    & $put 0x14 1; & $put 0x18 5; & $put 0x1c 0; & $put 0x20 1; & $put 0x24 $rootOff; & $put 0x28 $size; & $put 0x2c 1
    $fn = [Text.Encoding]::Unicode.GetBytes($FileName); [Array]::Copy($fn, 0, $base, 0x30, [Math]::Min(64, $fn.Length))
    $x = [uint32]0; for ($i = 0; $i -lt 0x1fc; $i += 4) { $x = $x -bxor [BitConverter]::ToUInt32($base, $i) }
    & $put 0x1fc $x
    $all = New-Object byte[] (4096 + $bin.Length)
    [Array]::Copy($base, 0, $all, 0, 4096); [Array]::Copy($bin, 0, $all, 4096, $bin.Length)
    [IO.File]::WriteAllBytes($Path, $all)
}

function Add-ThCell([byte[]]$Data) {
    # allocates a cell (negative size = in use, 8-byte aligned); returns its offset relative to the first hbin
    $off = [uint32]$script:ThBuf.Count
    $size = 4 + $Data.Length; if ($size % 8) { $size += 8 - ($size % 8) }
    $script:ThBuf.AddRange([BitConverter]::GetBytes([int32](-$size)))
    $script:ThBuf.AddRange($Data)
    for ($i = 4 + $Data.Length; $i -lt $size; $i++) { $script:ThBuf.Add(0) }
    return $off
}

function Set-Th32([int]$At, [uint32]$V) { $b = [BitConverter]::GetBytes($V); for ($i = 0; $i -lt 4; $i++) { $script:ThBuf[$At + $i] = $b[$i] } }
function Set-Th16([int]$At, [uint16]$V) { $b = [BitConverter]::GetBytes($V); for ($i = 0; $i -lt 2; $i++) { $script:ThBuf[$At + $i] = $b[$i] } }

function Get-ThHash([string]$Name) {
    [uint64]$h = 0
    foreach ($c in $Name.ToUpperInvariant().ToCharArray()) { $h = ($h * 37 + [uint64][int]$c) % [uint64]4294967296 }
    return [uint32]$h
}

function Get-ThValueBytes($T, $D) {
    switch ($T) {
        'SZ' { return @{ Type = 1; Bytes = [Text.Encoding]::Unicode.GetBytes([string]$D + [char]0) } }
        'EXPAND' { return @{ Type = 2; Bytes = [Text.Encoding]::Unicode.GetBytes([string]$D + [char]0) } }
        'DWORD' { return @{ Type = 4; Bytes = [BitConverter]::GetBytes([uint32]$D) } }
        'QWORD' { return @{ Type = 11; Bytes = [BitConverter]::GetBytes([uint64]$D) } }
        'BINARY' { return @{ Type = 3; Bytes = [byte[]]$D } }
        'MULTI' { return @{ Type = 7; Bytes = [Text.Encoding]::Unicode.GetBytes(((@($D) -join [char]0) + [char]0 + [char]0)) } }
    }
    throw "unknown test value type $T"
}

function Write-ThKey($Node, [uint32]$Parent, [bool]$IsRoot) {
    $nm = [Text.Encoding]::ASCII.GetBytes($Node.Name)
    $nk = New-Object byte[] (0x4c + $nm.Length)
    $nk[0] = 0x6e; $nk[1] = 0x6b
    $flags = $(if ($IsRoot) { 0x2c } else { 0x20 })
    [Array]::Copy([BitConverter]::GetBytes([uint16]$flags), 0, $nk, 2, 2)
    [Array]::Copy([BitConverter]::GetBytes([DateTime]::Now.ToFileTime()), 0, $nk, 4, 8)
    [Array]::Copy([BitConverter]::GetBytes([uint32]$Parent), 0, $nk, 0x10, 4)
    foreach ($o in 0x1c, 0x20, 0x28, 0x30) { [Array]::Copy([BitConverter]::GetBytes([uint32]::MaxValue), 0, $nk, $o, 4) }
    [Array]::Copy([BitConverter]::GetBytes([uint32]$script:ThSk), 0, $nk, 0x2c, 4)
    [Array]::Copy([BitConverter]::GetBytes([uint16]$nm.Length), 0, $nk, 0x48, 2)
    [Array]::Copy($nm, 0, $nk, 0x4c, $nm.Length)
    $off = Add-ThCell $nk
    $script:ThKeys++
    $f = [int]$off + 4
    # subkeys (sorted by upper-case name, as Windows keeps them), then the lh list
    $kids = @($Node.Kids.Keys | Sort-Object { $_ } -CaseSensitive)
    if ($kids.Count) {
        $refs = @(); $maxName = 0
        foreach ($k in $kids) {
            $c = $Node.Kids[$k]
            $refs += @{ Off = (Write-ThKey $c $off $false); Hash = (Get-ThHash $c.Name) }
            if ($c.Name.Length * 2 -gt $maxName) { $maxName = $c.Name.Length * 2 }
        }
        $chunk = $refs.Count; if ($script:ThRiAbove -gt 0 -and $refs.Count -gt $script:ThRiAbove) { $chunk = $script:ThRiAbove }
        $leaves = @()
        for ($s0 = 0; $s0 -lt $refs.Count; $s0 += $chunk) {
            $part = @($refs[$s0..([Math]::Min($refs.Count, $s0 + $chunk) - 1)])
            $lh = New-Object byte[] (4 + 8 * $part.Count)
            $lh[0] = 0x6c; $lh[1] = 0x68
            [Array]::Copy([BitConverter]::GetBytes([uint16]$part.Count), 0, $lh, 2, 2)
            for ($i = 0; $i -lt $part.Count; $i++) {
                [Array]::Copy([BitConverter]::GetBytes([uint32]$part[$i].Off), 0, $lh, 4 + 8 * $i, 4)
                [Array]::Copy([BitConverter]::GetBytes([uint32]$part[$i].Hash), 0, $lh, 8 + 8 * $i, 4)
            }
            $leaves += (Add-ThCell $lh)
        }
        if ($leaves.Count -eq 1) { $lo = $leaves[0] }
        else {
            $ri = New-Object byte[] (4 + 4 * $leaves.Count)
            $ri[0] = 0x72; $ri[1] = 0x69
            [Array]::Copy([BitConverter]::GetBytes([uint16]$leaves.Count), 0, $ri, 2, 2)
            for ($i = 0; $i -lt $leaves.Count; $i++) { [Array]::Copy([BitConverter]::GetBytes([uint32]$leaves[$i]), 0, $ri, 4 + 4 * $i, 4) }
            $lo = Add-ThCell $ri
        }
        Set-Th32 ($f + 0x14) ([uint32]$refs.Count); Set-Th32 ($f + 0x1c) $lo; Set-Th32 ($f + 0x34) ([uint32]$maxName)
    }
    if ($Node.Vals.Count) {
        $vks = @(); $maxVn = 0; $maxVd = 0
        foreach ($vn in $Node.Vals.Keys) {
            $spec = $Node.Vals[$vn]
            $vb = Get-ThValueBytes $spec[0] $spec[1]
            $vname = [Text.Encoding]::ASCII.GetBytes([string]$vn)
            $vk = New-Object byte[] (0x14 + $vname.Length)
            $vk[0] = 0x76; $vk[1] = 0x6b
            [Array]::Copy([BitConverter]::GetBytes([uint16]$vname.Length), 0, $vk, 2, 2)
            if ($vb.Bytes.Length -le 4) {
                [Array]::Copy([BitConverter]::GetBytes([uint32]([uint32]2147483648 + [uint32]$vb.Bytes.Length)), 0, $vk, 4, 4)
                [Array]::Copy($vb.Bytes, 0, $vk, 8, $vb.Bytes.Length)
            } elseif ($vb.Bytes.Length -gt 16344) {
                # big data: 'db' cell -> list of segment cells of up to 16344 bytes
                $segs = @()
                for ($s0 = 0; $s0 -lt $vb.Bytes.Length; $s0 += 16344) {
                    $n = [Math]::Min(16344, $vb.Bytes.Length - $s0); $seg = New-Object byte[] $n
                    [Array]::Copy($vb.Bytes, $s0, $seg, 0, $n); $segs += (Add-ThCell $seg)
                }
                $sl = New-Object byte[] (4 * $segs.Count)
                for ($i = 0; $i -lt $segs.Count; $i++) { [Array]::Copy([BitConverter]::GetBytes([uint32]$segs[$i]), 0, $sl, 4 * $i, 4) }
                $slo = Add-ThCell $sl
                $db = New-Object byte[] 8; $db[0] = 0x64; $db[1] = 0x62
                [Array]::Copy([BitConverter]::GetBytes([uint16]$segs.Count), 0, $db, 2, 2)
                [Array]::Copy([BitConverter]::GetBytes([uint32]$slo), 0, $db, 4, 4)
                $dOff = Add-ThCell $db
                [Array]::Copy([BitConverter]::GetBytes([uint32]$vb.Bytes.Length), 0, $vk, 4, 4)
                [Array]::Copy([BitConverter]::GetBytes([uint32]$dOff), 0, $vk, 8, 4)
            } else {
                $dOff = Add-ThCell $vb.Bytes
                [Array]::Copy([BitConverter]::GetBytes([uint32]$vb.Bytes.Length), 0, $vk, 4, 4)
                [Array]::Copy([BitConverter]::GetBytes([uint32]$dOff), 0, $vk, 8, 4)
            }
            [Array]::Copy([BitConverter]::GetBytes([uint32]$vb.Type), 0, $vk, 12, 4)
            [Array]::Copy([BitConverter]::GetBytes([uint16]1), 0, $vk, 16, 2)
            [Array]::Copy($vname, 0, $vk, 0x14, $vname.Length)
            $vks += (Add-ThCell $vk)
            if ($vname.Length * 2 -gt $maxVn) { $maxVn = $vname.Length * 2 }
            if ($vb.Bytes.Length -gt $maxVd) { $maxVd = $vb.Bytes.Length }
        }
        $vl = New-Object byte[] (4 * $vks.Count)
        for ($i = 0; $i -lt $vks.Count; $i++) { [Array]::Copy([BitConverter]::GetBytes([uint32]$vks[$i]), 0, $vl, 4 * $i, 4) }
        $vlo = Add-ThCell $vl
        Set-Th32 ($f + 0x24) ([uint32]$vks.Count); Set-Th32 ($f + 0x28) $vlo
        Set-Th32 ($f + 0x3c) ([uint32]$maxVn); Set-Th32 ($f + 0x40) ([uint32]$maxVd)
    }
    return $off
}

function Write-TestRegMirror {
    # TEST ONLY: the same keys under HKCU\<Base> (a test key of our own), so the Startup doctor's Turn off / Undo can be
    # tried here without reg load. Never touches anything outside <Base>.
    param([string]$Base, $Spec)
    $rk = [Microsoft.Win32.Registry]::CurrentUser.CreateSubKey($Base)
    try {
        foreach ($s in $Spec) {
            $k = $rk.CreateSubKey($s.K)
            try {
                if ($s.V) {
                    foreach ($vn in $s.V.Keys) {
                        $t = $s.V[$vn][0]; $d = $s.V[$vn][1]
                        switch ($t) {
                            'SZ' { $k.SetValue($vn, [string]$d, 'String') } 'EXPAND' { $k.SetValue($vn, [string]$d, 'ExpandString') }
                            'DWORD' { $k.SetValue($vn, [int]$d, 'DWord') } 'QWORD' { $k.SetValue($vn, [long]$d, 'QWord') }
                            'BINARY' { $k.SetValue($vn, [byte[]]$d, 'Binary') } 'MULTI' { $k.SetValue($vn, [string[]]$d, 'MultiString') }
                        }
                    }
                }
            } finally { $k.Close() }
        }
    } finally { $rk.Close() }
}
