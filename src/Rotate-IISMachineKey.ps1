<#
.SYNOPSIS
    Rotates ASP.NET machine keys on an IIS server after NemesIIS (CVE-2026-142748) or IIS2Bleed (CVE-2026-145705),
    with a verified backup of everything it changes and a rollback.
    Based on Rotate-IISMachineKey.ps1 1.2 from github.com/axoncs/IIS2heal, commit ad14cd5.
    MIT License, Copyright (c) 2026 Axon Consulting Services; see THIRD-PARTY-NOTICES.md.

.DESCRIPTION
    IIS2Bleed can leak web.config, including the machineKey, and patching doesn't invalidate a key that already
    leaked. Code that ran as the app pool (NemesIIS) could also read the auto-generated keys.

    Two ways to run it:
      - On its own (NinjaOne, a console): it needs no variables. In a console it shows what it found and asks
        "Rotate ... now? [y/N]"; unattended it rotates. Run it on servers where NemesIIS or IIS2Bleed was found, not
        across the fleet: every run signs users out. It does no detection of its own.
      - From Nemesiis-Tool.ps1, which dot-sources it with $NemesiisLibrary = $true and uses its functions for the
        guided rotation, the web farm check and the rollback.

    Stops (BLOCKED) when the NemesIIS fix (System.Web.dll from the .NET Framework update) or the IIS2Bleed fix (Windows
    build) isn't installed, or a reboot is pending: a key rotated while a hole is open can be read again. Windows
    versions with no NemesIIS fix (before Server 2016) are blocked too, unless Force = true. Also stops when a membership
    provider stores passwords encrypted with the machine key (passwordFormat="Encrypted"): those can't be read after
    a rotation, unless Force = true. Warns when dataProtectorType is set: sign-ins then don't use these keys.
    Also stops when a machine key is written into web.config and no web farm check was done (the tool does one), since
    other servers may share that key, unless Force = true.
    Rotating is not remediation: after attacker code ran, backdoors stay until the server is cleaned or rebuilt. Skips
    (ALREADY_DONE) when this server was rotated before, unless Force = true. Out of scope: client Windows, no IIS,
    SharePoint, Exchange.

    What it does:
      1. Backs up every web.config it will change to %ProgramData%\Dizparc-Nemesiis\Backups\<time>-<server>
         (Administrators and SYSTEM only) and checks each copy against the original's SHA-256 before changing
         anything. manifest.json in that folder records every file, hash and registry value for the rollback.
      2. Keys written into web.config: KeyMode = Replace (default) writes new random keys, and files that shared a
         key get the same new key. KeyMode = Remove sets them to AutoGenerate,IsolateApps.
         With web farm peers (from the tool), the same new keys go into the matching files on those servers too.
      3. Stops IIS, backs up and deletes the auto-generated keys of every application pool account (HKLM
         AutoGenKeys and the account's profile, .NET 2.0 and 4.x, 32- and 64-bit), starts IIS again. ASP.NET
         makes new keys on the next request. IIS is down for a few seconds.
      4. Records the rotation in HKLM\SOFTWARE\Axon\IISKeyRotate (IIS2heal's marker), which Detect-Nemesiis also reads.

    Never prints key values; farm checks compare a short SHA-256 fingerprint. Connection-string passwords are listed,
    not changed: change each at its source.

    Side effects: everyone signed in is signed out. Data an app encrypted with the machine key may become unreadable;
    the rollback brings the old keys back.

    Result         Exit  Meaning
    DONE           0     keys rotated on this run
    ALREADY_DONE   0     rotated before on this server (Force = true rotates again)
    FAILED         1     a step failed; IIS is started again either way, and the backup is kept
    PARTIAL        1     rotated, but some keys could not be (encrypted section, unreadable file, unknown account)
    BLOCKED        2     NemesIIS or IIS2Bleed patch missing, no fix for this OS, reboot pending, Shared Configuration, encrypted membership passwords,
                         or a key in web.config (possible web farm) without the tool's farm check
    OUT_OF_SCOPE   0     not Windows Server, no IIS, SharePoint or Exchange
    ERROR          4     could not run
    REPORT_ONLY    0     Apply = false: shows what would change

    Options (NinjaOne script variables, or $env:Name = 'value' before running in a console):
      Apply      = true|false      false: report only. Not set: a console asks, unattended rotates
      KeyMode    = Replace|Remove  keys written into web.config (default Replace)
      Force      = true            rotate again, despite encrypted membership passwords, or a key in web.config without a farm check
      BackupRoot = <folder>        where backups go (default %ProgramData%\Dizparc-Nemesiis\Backups)

.NOTES
    Dizparc version 2.1, 2026-12-11. Windows PowerShell 5.1 or later, as administrator or SYSTEM.
#>

$rotateVersion = '2.2'
# Local copy of the NinjaOne field nemesiisKeyRotation, which the rotation updates after a run
$stateKey   = 'HKLM:\SOFTWARE\Dizparc\Nemesiis'
# Own root, so it never meets folders other tools made under ProgramData
$toolkitRoot = Join-Path $env:ProgramData 'Dizparc-Nemesiis'
$backupRoot  = if ($env:BackupRoot) { $env:BackupRoot } else { Join-Path $toolkitRoot 'Backups' }
$sysDir     = if ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess) { "$env:windir\Sysnative" } else { "$env:windir\System32" }
$trustedOwners = 'S-1-5-32-544', 'S-1-5-18'   # Administrators, SYSTEM

function Get-RegValue {
    param([string]$Path, [string]$Name)
    $base = [Microsoft.Win32.RegistryKey]::OpenBaseKey('LocalMachine', 'Registry64')
    $key  = $base.OpenSubKey($Path)
    if ($null -eq $key) { return $null }
    try { $key.GetValue($Name) } finally { $key.Close() }
}

function Test-RegKey {
    param([string]$Path)
    $base = [Microsoft.Win32.RegistryKey]::OpenBaseKey('LocalMachine', 'Registry64')
    $key  = $base.OpenSubKey($Path)
    if ($null -eq $key) { return $false }
    $key.Close()
    $true
}

function Test-KBListed {
    param([string]$KB)
    [bool](Get-CimInstance -ClassName Win32_QuickFixEngineering -Filter "HotFixID='$KB'" -ErrorAction SilentlyContinue)
}

function Test-Truthy { param($Value) [string]$Value -match '^(1|true|yes)$' }

function Get-FileSha256 { param([string]$Path) (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash }

function Get-PatchGate {
    # Is the IIS2Bleed fix in effect? Same fixed builds as Verify-CVE-2026-145705.ps1.
    $cv    = 'SOFTWARE\Microsoft\Windows NT\CurrentVersion'
    $build = [int](Get-RegValue $cv 'CurrentBuildNumber')
    $ubr   = [int](Get-RegValue $cv 'UBR')
    $fix   = @{
        17763 = @{ UBR = 9623 }
        20348 = @{ UBR = 6016 }
        26100 = @{ UBR = 34029; Hotpatch = 'KB5134633' }
    }
    $reboot = (Test-RegKey 'SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') -or
              (Test-RegKey 'SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired')
    if (-not $fix.ContainsKey($build)) {
        return [pscustomobject]@{ Covered = $false; Ok = $false; Reboot = $reboot; Text = "build $build.$ubr" }
    }
    $f       = $fix[$build]
    $patched = ($ubr -ge $f.UBR) -or ([bool]$f.Hotpatch -and (Test-KBListed $f.Hotpatch))
    [pscustomobject]@{
        Covered = $true
        Ok      = $patched -and -not $reboot
        Reboot  = $reboot
        Text    = "build $build.$ubr (fix $build.$($f.UBR))"
    }
}

function Get-NemesiisPatch {
    # Is the NemesIIS fix (a .NET Framework update, separate from the Windows CU) on disk? Same check as Detect-Nemesiis.
    # Fixed builds from Tenable, not yet confirmed against Microsoft's file list.
    $fixed = { param([version]$v) if ($v.Major -eq 4 -and $v.Minor -eq 8 -and $v.Build -ge 9000) { [version]'4.8.9366.0' } elseif ($v.Major -eq 4 -and $v.Minor -eq 8) { [version]'4.8.4813.0' } else { [version]'4.7.4152.0' } }
    $fixed20 = @{ 14393 = 8990; 17763 = 9077; 20348 = 9192; 26100 = 9192 }
    $build = [int](Get-RegValue 'SOFTWARE\Microsoft\Windows NT\CurrentVersion' 'CurrentBuildNumber')
    $res = [pscustomobject]@{ Ok = $true; NoFix = $false; Text = @() }
    # Microsoft lists no fix before Server 2016
    if ($build -lt 14393) { $res.Ok = $false; $res.NoFix = $true; $res.Text += "no NemesIIS fix exists for build $build"; return $res }
    $sw = @("$env:windir\Microsoft.NET\Framework64\v4.0.30319\System.Web.dll", "$env:windir\Microsoft.NET\Framework\v4.0.30319\System.Web.dll") |
          Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1
    if ($sw -and ([Diagnostics.FileVersionInfo]::GetVersionInfo($sw).FileVersion -match '^(\d+\.\d+\.\d+\.\d+)')) {
        $v = [version]$Matches[1]; $need = & $fixed $v
        if ($v -lt $need) { $res.Ok = $false }
        $res.Text += "System.Web $v (fixed $need)"
    } else { $res.Text += 'System.Web 4.x not found' }
    $sw2 = @("$env:windir\Microsoft.NET\Framework64\v2.0.50727\System.Web.dll", "$env:windir\Microsoft.NET\Framework\v2.0.50727\System.Web.dll") |
           Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1
    if ($sw2 -and ([Diagnostics.FileVersionInfo]::GetVersionInfo($sw2).FileVersion -match '^2\.0\.50727\.(\d+)')) {
        $rev = [int]$Matches[1]
        if ($fixed20.ContainsKey($build)) {
            if ($rev -lt $fixed20[$build]) { $res.Ok = $false }
            $res.Text += "System.Web 2.0.50727.$rev (fixed .$($fixed20[$build]))"
        } else { $res.Text += "System.Web 2.0.50727.$rev (no fixed build known, check by hand)" }
    }
    $res.Text = $res.Text -join ', '
    $res
}

function Read-Xml {
    param([string]$Path)
    $doc = New-Object System.Xml.XmlDocument
    $doc.PreserveWhitespace = $true
    $doc.Load($Path)
    , $doc   # the comma stops PowerShell unrolling the document into its child nodes
}

function ConvertTo-RemotePath {
    # D:\site\web.config on SRV2 -> \\SRV2\D$\site\web.config; UNC content paths stay as they are
    param([string]$Path, [string]$ComputerName)
    if (-not $ComputerName) { return $Path }
    if ($Path -match '^([A-Za-z]):\\(.*)$') { "\\$ComputerName\$($Matches[1])`$\$($Matches[2])" } else { $Path }
}

function Get-ConfigFile {
    # web.config of every IIS site, application and virtual directory, plus the machine-wide web.config files.
    # With -ComputerName, the paths of that server's files over its admin shares.
    param([xml]$Ahc, [string]$ComputerName)
    # Paths are case-insensitive on Windows: two vdirs on the same folder are one file, not two to rotate
    $files = New-Object 'System.Collections.Generic.List[string]'
    $seen  = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    foreach ($vd in $Ahc.SelectNodes('//sites/site/application/virtualDirectory')) {
        $pp = $vd.GetAttribute('physicalPath')
        if (-not $pp) { continue }
        $wc = ConvertTo-RemotePath (Join-Path ([Environment]::ExpandEnvironmentVariables($pp)) 'web.config') $ComputerName
        if ($seen.Add($wc)) { $files.Add($wc) }
    }
    $fw = if ($ComputerName) { ConvertTo-RemotePath 'C:\Windows\Microsoft.NET' $ComputerName } else { "$env:windir\Microsoft.NET" }
    # machineKey is allowed down to the application root; machine.config and the root web.config cover every site
    foreach ($f in "$fw\Framework64\v4.0.30319\Config\web.config", "$fw\Framework\v4.0.30319\Config\web.config",
                   "$fw\Framework64\v4.0.30319\Config\machine.config", "$fw\Framework\v4.0.30319\Config\machine.config",
                   "$fw\Framework64\v2.0.50727\CONFIG\web.config", "$fw\Framework\v2.0.50727\CONFIG\web.config",
                   "$fw\Framework64\v2.0.50727\CONFIG\machine.config", "$fw\Framework\v2.0.50727\CONFIG\machine.config") {
        if ($seen.Add($f)) { $files.Add($f) }
    }
    $found = @($files | Where-Object { Test-Path -LiteralPath $_ })
    # <machineKey configSource="x.config"/> keeps the keys in that file, relative to the config file
    foreach ($f in $found) {
        try { $doc = Read-Xml $f } catch { continue }
        foreach ($mk in $doc.SelectNodes("//*[local-name()='machineKey'][@configSource]")) {
            $inc = Join-Path (Split-Path $f) $mk.GetAttribute('configSource')
            if ((Test-Path -LiteralPath $inc) -and $found -notcontains $inc) { $inc }
        }
    }
    $found
}

function Get-KeyFingerprint {
    # Short SHA-256 of the key pair: enough to tell whether two servers share a key, useless to an attacker
    param([string]$V, [string]$D)
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try { -join ($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes("$($V.ToUpper())|$($D.ToUpper())"))[0..5] | ForEach-Object { $_.ToString('x2') }) }
    finally { $sha.Dispose() }
}

function Get-ExplicitKey {
    # One row per machineKey written into a file, with its fingerprint. Never returns the key itself.
    param([string[]]$Files)
    foreach ($f in $Files) {
        try { $doc = Read-Xml $f } catch { continue }
        foreach ($mk in $doc.SelectNodes("//*[local-name()='machineKey']")) {
            if ($mk.GetAttribute('configProtectionProvider')) { continue }
            $v = $mk.GetAttribute('validationKey'); $d = $mk.GetAttribute('decryptionKey')
            if (($v -and $v -cnotlike 'AutoGenerate*') -or ($d -and $d -cnotlike 'AutoGenerate*')) {
                [pscustomobject]@{ File = $f; Fingerprint = Get-KeyFingerprint $v $d }
            }
        }
    }
}

function Get-KeyInventory {
    # One row per finding. Never reads out key or password values.
    param([string[]]$Files)
    foreach ($f in $Files) {
        try { $doc = Read-Xml $f }
        catch { [pscustomobject]@{ File = $f; Kind = 'unreadable'; Detail = 'could not read or parse; check by hand' }; continue }

        foreach ($mk in $doc.SelectNodes("//*[local-name()='machineKey']")) {
            $v = $mk.GetAttribute('validationKey')
            $d = $mk.GetAttribute('decryptionKey')
            if ($mk.GetAttribute('configProtectionProvider')) {
                [pscustomobject]@{ File = $f; Kind = 'encrypted'; Detail = 'encrypted machineKey section; rotate by hand' }
            } elseif (($v -and $v -cnotlike 'AutoGenerate*') -or ($d -and $d -cnotlike 'AutoGenerate*')) {
                [pscustomobject]@{ File = $f; Kind = 'explicit'; Detail = "machineKey written into the file (fingerprint $(Get-KeyFingerprint $v $d))" }
            }
            # With a data protector set, Forms auth, ViewState and MachineKey.Protect use it instead of these keys
            if ($mk.GetAttribute('dataProtectorType')) {
                [pscustomobject]@{ File = $f; Kind = 'protector'; Detail = "dataProtectorType $($mk.GetAttribute('dataProtectorType')): sign-ins use that protector's keys, rotate those separately" }
            }
        }
        # Membership passwords stored encrypted with the machine key can't be read after a rotation: lost for good
        foreach ($mp in $doc.SelectNodes("//*[local-name()='membership']/*[local-name()='providers']/*[local-name()='add']")) {
            if ($mp.GetAttribute('passwordFormat') -eq 'Encrypted') {
                [pscustomobject]@{ File = $f; Kind = 'stored'; Detail = "membership provider '$($mp.GetAttribute('name'))' stores passwords encrypted with the machine key: every user would be locked out" }
            }
        }
        foreach ($cs in $doc.SelectNodes("//*[local-name()='connectionStrings']")) {
            if ($cs.GetAttribute('configProtectionProvider')) {
                [pscustomobject]@{ File = $f; Kind = 'password'; Detail = 'encrypted connectionStrings section; check for passwords by hand' }
                continue
            }
            foreach ($add in $cs.SelectNodes("*[local-name()='add']")) {
                if ($add.GetAttribute('connectionString') -match '(?i)(^|;)\s*(password|pwd)\s*=') {
                    [pscustomobject]@{ File = $f; Kind = 'password'; Detail = "connection string '$($add.GetAttribute('name'))' contains a password" }
                }
            }
        }
    }
}

function Get-AppPoolAccount {
    # Application pools and the SID of the account each one runs as
    param([xml]$Ahc)
    $defType = 'ApplicationPoolIdentity'
    $defUser = $null
    $def = $Ahc.SelectSingleNode('//applicationPools/applicationPoolDefaults/processModel')
    if ($def) {
        if ($def.GetAttribute('identityType')) { $defType = $def.GetAttribute('identityType') }
        $defUser = $def.GetAttribute('userName')
    }
    foreach ($p in $Ahc.SelectNodes('//applicationPools/add')) {
        $name = $p.GetAttribute('name')
        $pm   = $p.SelectSingleNode('processModel')
        $type = $defType
        $user = $defUser
        if ($pm -and $pm.GetAttribute('identityType')) { $type = $pm.GetAttribute('identityType') }
        if ($pm -and $pm.GetAttribute('userName'))     { $user = $pm.GetAttribute('userName') }
        $sid = $null
        try {
            switch ($type) {
                'LocalSystem'    { $sid = 'S-1-5-18' }
                'LocalService'   { $sid = 'S-1-5-19' }
                'NetworkService' { $sid = 'S-1-5-20' }
                'SpecificUser'   { $acct = $user }
                default          { $acct = "IIS APPPOOL\$name" }
            }
            if (-not $sid) {
                $sid = (New-Object System.Security.Principal.NTAccount $acct).Translate([System.Security.Principal.SecurityIdentifier]).Value
            }
        } catch { $sid = $null }
        [pscustomobject]@{ Pool = $name; Identity = $type; Sid = $sid; KeysFound = 0; Cleared = '' }
    }
}

function Mount-ProfileHive {
    # Loads an account's NTUSER.DAT under HKU\IISKeyRotate_<sid>; returns that name, or $null
    param([string]$Sid)
    $prof = Get-RegValue "SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\$Sid" 'ProfileImagePath'
    if (-not $prof) { return $null }
    $hive = Join-Path ([Environment]::ExpandEnvironmentVariables($prof)) 'NTUSER.DAT'
    if (-not (Test-Path -LiteralPath $hive)) { return $null }
    $name = 'IISKeyRotate_' + ($Sid -replace '-', '_')
    # A mount left by an earlier run that stopped halfway would make the load fail
    $hku = [Microsoft.Win32.RegistryKey]::OpenBaseKey('Users', 'Registry64')
    $old = $hku.OpenSubKey($name)
    if ($old) { $old.Close(); Dismount-ProfileHive $name }
    & "$sysDir\reg.exe" load "HKU\$name" $hive 2>&1 | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "could not load the profile of $Sid (reg load exit $LASTEXITCODE); its stored key was not handled" }
    $name
}

function Dismount-ProfileHive {
    param([string]$Name)
    [GC]::Collect(); [GC]::WaitForPendingFinalizers()
    foreach ($i in 1..3) {
        & "$sysDir\reg.exe" unload "HKU\$Name" 2>&1 | Out-Null
        if ($LASTEXITCODE -eq 0) { return }
        Start-Sleep -Seconds 2
    }
    # Left loaded, the app pool can't load its own profile and its sites answer 503
    throw "the profile hive HKU\$Name is still loaded; run: reg unload HKU\$Name"
}

function Invoke-AutoGenValue {
    # Count, Backup (adds each value to $Store) or Delete the AutoGenKey* values under one registry key.
    # Values only: ASP.NET Core keeps its Data Protection keys in the DataProtection subkey, which must survive.
    param([Microsoft.Win32.RegistryKey]$Root, [string]$SubKey, [string]$Mode, $Store, [hashtable]$Where)
    $k = $Root.OpenSubKey($SubKey, $Mode -eq 'Delete')
    if ($null -eq $k) { return 0 }
    try {
        $names = @($k.GetValueNames() | Where-Object { $_ -like 'AutoGenKey*' })
        foreach ($v in $names) {
            if ($Mode -eq 'Backup') {
                $kind = $k.GetValueKind($v)
                $data = $k.GetValue($v, $null, 'DoNotExpandEnvironmentNames')
                $Store.Add([pscustomobject]@{
                    Scope = $Where.Scope; View = $Where.View; Sid = $Where.Sid; SubKey = $Where.SubKey; Name = $v; Kind = "$kind"
                    Data  = $(if ($kind -eq 'Binary') { [Convert]::ToBase64String([byte[]]$data) } else { "$data" })
                })
            } elseif ($Mode -eq 'Delete') { $k.DeleteValue($v) }
        }
        $names.Count
    } finally { $k.Close() }
}

function Invoke-AutoGenKey {
    # Count, Backup or Delete the auto-generated machine keys stored for one account SID.
    # Backup and Delete load an unloaded profile hive from disk, so its stored key isn't missed.
    param([string]$Sid, [ValidateSet('Count', 'Backup', 'Delete')][string]$Mode = 'Count', $Store)
    $n = 0
    $versions = '4.0.30319.0', '2.0.50727.0'
    foreach ($view in 'Registry64', 'Registry32') {
        $hklm = [Microsoft.Win32.RegistryKey]::OpenBaseKey('LocalMachine', $view)
        foreach ($ver in $versions) {
            $sub = "SOFTWARE\Microsoft\ASP.NET\$ver\AutoGenKeys\$Sid"
            $n += Invoke-AutoGenValue $hklm $sub $Mode $Store @{ Scope = 'HKLM'; View = $view; SubKey = $sub }
        }
    }

    $hku    = [Microsoft.Win32.RegistryKey]::OpenBaseKey('Users', 'Registry64')
    $root   = $null
    $loaded = $null
    $probe  = $hku.OpenSubKey($Sid)
    if ($probe) { $probe.Close(); $root = $Sid }
    elseif ($Mode -ne 'Count') { $loaded = Mount-ProfileHive $Sid; $root = $loaded }

    if ($root) {
        try {
            foreach ($ver in $versions) {
                foreach ($sw in 'Software', 'Software\WOW6432Node') {
                    $rel = "$sw\Microsoft\ASP.NET\$ver"
                    $n += Invoke-AutoGenValue $hku "$root\$rel" $Mode $Store @{ Scope = 'Profile'; Sid = $Sid; SubKey = $rel }
                }
            }
        } finally { if ($loaded) { Dismount-ProfileHive $loaded } }
    }
    $n
}

function Restore-AutoGenValue {
    # Puts backed-up AutoGenKey values back, replacing the ones ASP.NET made after the rotation
    param($Records)
    foreach ($g in @($Records | Group-Object { "$($_.Scope)|$($_.View)|$($_.Sid)|$($_.SubKey)" })) {
        $f = $g.Group[0]
        $loaded = $null
        if ($f.Scope -eq 'HKLM') {
            $root = [Microsoft.Win32.RegistryKey]::OpenBaseKey('LocalMachine', $f.View); $path = $f.SubKey
        } else {
            $root  = [Microsoft.Win32.RegistryKey]::OpenBaseKey('Users', 'Registry64')
            $probe = $root.OpenSubKey($f.Sid)
            if ($probe) { $probe.Close(); $path = "$($f.Sid)\$($f.SubKey)" }
            else {
                $loaded = Mount-ProfileHive $f.Sid
                if (-not $loaded) { throw "the profile of $($f.Sid) could not be loaded" }
                $path = "$loaded\$($f.SubKey)"
            }
        }
        try {
            $k = $root.CreateSubKey($path)
            try {
                foreach ($n in @($k.GetValueNames() | Where-Object { $_ -like 'AutoGenKey*' })) { $k.DeleteValue($n) }
                foreach ($v in $g.Group) {
                    $kind = [Microsoft.Win32.RegistryValueKind]$v.Kind
                    $data = switch ($kind) { 'Binary' { [Convert]::FromBase64String($v.Data) } 'DWord' { [int]$v.Data } default { $v.Data } }
                    $k.SetValue($v.Name, $data, $kind)
                }
            } finally { $k.Close() }
        } finally { if ($loaded) { Dismount-ProfileHive $loaded } }
    }
}

function New-HexKey {
    param([int]$Bytes)
    $b   = New-Object byte[] $Bytes
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    try { $rng.GetBytes($b) } finally { $rng.Dispose() }
    -join ($b | ForEach-Object { $_.ToString('X2') })
}

function Test-TrustedOwner {
    param([string]$Path)
    try { (Get-Acl -LiteralPath $Path).GetOwner([System.Security.Principal.SecurityIdentifier]).Value -in $trustedOwners } catch { $false }
}

function Test-SecureFolder {
    # Owned by Administrators or SYSTEM, only they have access, nothing inherited, and not a link to somewhere else
    param([string]$Path)
    try {
        $item = Get-Item -LiteralPath $Path -Force -ErrorAction Stop
        if (-not $item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) { return $false }
        $acl = Get-Acl -LiteralPath $Path
        if ($acl.GetOwner([System.Security.Principal.SecurityIdentifier]).Value -notin $trustedOwners) { return $false }
        if (-not $acl.AreAccessRulesProtected) { return $false }
        foreach ($rule in $acl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier])) {
            if ($rule.AccessControlType -eq 'Allow' -and $rule.IdentityReference.Value -notin $trustedOwners) { return $false }
        }
        $true
    } catch { $false }
}

function Set-SecureFolder {
    # Creates a folder for Administrators and SYSTEM only. An existing folder is used only if Test-SecureFolder passes,
    # and its permissions are never changed: one that someone else made first could be a link into the system or
    # hold their files. -New refuses an existing folder.
    param([string]$Path, [switch]$New)
    if (Test-Path -LiteralPath $Path) {
        if ($New) { throw "$Path already exists; not reusing it" }
        if (-not (Test-SecureFolder $Path)) { throw "$Path exists but is not limited to Administrators and SYSTEM, or is a link. Check who made it, remove it, and run this again." }
        return
    }
    $dir = New-Item -ItemType Directory -Path $Path -ErrorAction Stop
    $acl = New-Object System.Security.AccessControl.DirectorySecurity
    $acl.SetAccessRuleProtection($true, $false)
    foreach ($sid in $trustedOwners) {
        $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule(
            (New-Object System.Security.Principal.SecurityIdentifier $sid), 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow')))
    }
    $acl.SetOwner((New-Object System.Security.Principal.SecurityIdentifier 'S-1-5-32-544'))
    $dir.SetAccessControl($acl)
    if (-not (Test-SecureFolder $Path)) { throw "could not limit $Path to Administrators and SYSTEM" }
}

function Initialize-ToolkitFolder {
    # Secures every level from %ProgramData%\Dizparc-Nemesiis down to $Path, so nothing below can be planted
    param([string]$Path)
    $levels = @()
    $p = $Path
    while ($p -and $p.Length -ge $toolkitRoot.Length -and $p.StartsWith($toolkitRoot, [StringComparison]::OrdinalIgnoreCase)) { $levels = @($p) + $levels; $p = Split-Path $p }
    if (-not $levels.Count) { $levels = @($Path) }   # a BackupRoot outside the toolkit root: only that folder
    foreach ($l in $levels) { Set-SecureFolder $l }
}

function Save-Manifest {
    param([string]$Folder, $Manifest)
    $Manifest | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath (Join-Path $Folder 'manifest.json') -Encoding UTF8
}

function Get-IisRunning {
    @(Get-Service -Name 'WAS', 'W3SVC', 'AppHostSvc', 'IISADMIN', 'FTPSVC', 'W3LOGSVC', 'WMSVC' -ErrorAction SilentlyContinue |
      Where-Object { $_.Status -eq 'Running' } | ForEach-Object { $_.Name })
}

function Stop-Iis {
    & "$sysDir\iisreset.exe" /stop 2>&1 | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "iisreset /stop failed (exit $LASTEXITCODE)" }
}

function Start-Iis {
    # Starts every IIS service that was running before, even if iisreset /stop failed halfway; returns a problem or $null
    param([string[]]$WereRunning)
    # IIS that was stopped on purpose (a passive node) stays stopped
    if (-not @($WereRunning).Count) { return }
    & "$sysDir\iisreset.exe" /start 2>&1 | Out-Null
    $startExit = $LASTEXITCODE
    $down = @()
    foreach ($name in $WereRunning) {
        $svc = Get-Service -Name $name -ErrorAction SilentlyContinue
        if (-not $svc -or $svc.Status -eq 'Running') { continue }
        try { Start-Service -Name $name -ErrorAction Stop; $svc.WaitForStatus('Running', [TimeSpan]::FromSeconds(60)) }
        catch { $down += $name }
    }
    if ($down.Count) { "IIS did not start again ($($down -join ', ') not running; iisreset /start exit $startExit); start it by hand" }
}

function Set-RotationMarker {
    # IIS2heal's marker, local time. Empty RotatedAt removes it (a rollback to before the first rotation).
    param([string]$RotatedAt, [string]$KeyMode)
    $base = [Microsoft.Win32.RegistryKey]::OpenBaseKey('LocalMachine', 'Registry64')
    if (-not $RotatedAt) { try { $base.DeleteSubKeyTree('SOFTWARE\Axon\IISKeyRotate', $false) } catch { }; return }
    $key = $base.CreateSubKey('SOFTWARE\Axon\IISKeyRotate')
    try {
        $key.SetValue('RotatedAt', $RotatedAt, [Microsoft.Win32.RegistryValueKind]::String)
        if ($KeyMode) { $key.SetValue('KeyMode', $KeyMode, [Microsoft.Win32.RegistryValueKind]::String) }
    } finally { $key.Close() }
}

function Set-StateValue {
    # Registry copy, plus the NinjaOne field where the agent is present
    param([string]$Name, [string]$Value)
    try { if (-not (Test-Path $stateKey)) { New-Item -Path $stateKey -Force | Out-Null }; Set-ItemProperty -Path $stateKey -Name $Name -Value $Value }
    catch { Write-Output "Could not save $Name in the registry: $($_.Exception.Message)" }
    if ($Name -like 'nemesiis*' -and (Get-Command Ninja-Property-Set -ErrorAction SilentlyContinue)) {
        try { Ninja-Property-Set $Name $Value } catch { Write-Output "Could not write ${Name}: $($_.Exception.Message)" }
    }
}

# ---------------- web farm checks (read-only) ----------------
function Get-FarmSignal {
    # Signs on this server that another server runs the same sites. Hints, not proof.
    param([xml]$Ahc)
    $out = New-Object System.Collections.Generic.List[string]
    try {
        [xml]$redir = Get-Content -LiteralPath "$sysDir\inetsrv\config\redirection.config" -Raw -ErrorAction Stop
        $cr = $redir.SelectSingleNode('//configurationRedirection')
        if ($cr -and $cr.GetAttribute('enabled') -eq 'true') { $out.Add("IIS Shared Configuration from $($cr.GetAttribute('path')): every server using it runs the same sites") }
    } catch { }
    $unc = @($Ahc.SelectNodes('//sites/site/application/virtualDirectory') | ForEach-Object { $_.GetAttribute('physicalPath') } | Where-Object { $_ -like '\\*' } | Sort-Object -Unique)
    if ($unc.Count) { $out.Add("site content on a network share ($($unc[0])$(if ($unc.Count -gt 1) { " and $($unc.Count - 1) more" })): other servers may serve the same files") }
    $farms = @($Ahc.SelectNodes('//webFarms/webFarm') | ForEach-Object { $_.GetAttribute('name') })
    if ($farms.Count) { $out.Add("this server is an ARR load balancer for web farm(s) $($farms -join ', '); the farm members hold the keys") }
    try { if ((Get-WindowsFeature -Name NLB -ErrorAction Stop).Installed) { $out.Add('Network Load Balancing is installed') } } catch { }
    try {
        $roots = @($Ahc.SelectNodes('//sites/site/application/virtualDirectory') | ForEach-Object { [Environment]::ExpandEnvironmentVariables($_.GetAttribute('physicalPath')) })
        foreach ($rf in @(Get-CimInstance -Namespace 'root\MicrosoftDFS' -ClassName DfsrReplicatedFolderInfo -ErrorAction Stop)) {
            if ($roots | Where-Object { $_ -and ($_.StartsWith($rf.RootPath, 'OrdinalIgnoreCase') -or $rf.RootPath.StartsWith($_, 'OrdinalIgnoreCase')) }) {
                $out.Add("web content in $($rf.RootPath) is replicated to other servers with DFS-R"); break
            }
        }
    } catch { }
    , $out.ToArray()
}

function Get-PeerCandidate {
    # Domain computers whose name differs from this one only in the trailing number (WEB01 -> WEB02, WEB03)
    $prefix = $env:COMPUTERNAME -replace '\d+$', ''
    if ($prefix -eq $env:COMPUTERNAME -or $prefix.Length -lt 3) { return @() }
    try {
        $s = New-Object System.DirectoryServices.DirectorySearcher
        $s.Filter = "(&(objectCategory=computer)(name=$prefix*)(!(userAccountControl:1.2.840.113556.1.4.803:=2)))"
        $s.SizeLimit = 30
        $null = $s.PropertiesToLoad.Add('name')
        @($s.FindAll() | ForEach-Object { "$($_.Properties['name'][0])" } |
          Where-Object { $_ -ne $env:COMPUTERNAME -and $_ -match "^$([regex]::Escape($prefix))\d+$" } | Sort-Object)
    } catch { @() }
}

function Find-KeyPeer {
    # Reads the IIS configuration of other servers over their admin shares and finds files holding one of this
    # server's keys. Read-only. Returns one row per server, with the matching files.
    param([string[]]$ComputerName, [string[]]$LocalFiles)
    $local = @(Get-ExplicitKey -Files $LocalFiles)
    $fps   = @($local | ForEach-Object { $_.Fingerprint } | Sort-Object -Unique)
    foreach ($h in $ComputerName) {
        $row = [pscustomobject]@{ Host = $h; Result = ''; Files = @() }
        if (-not (Test-Path -LiteralPath "\\$h\C$\Windows")) { $row.Result = 'could not check (offline, or no admin access to C$)'; $row; continue }
        $ahcPath = "\\$h\C$\Windows\System32\inetsrv\config\applicationHost.config"
        if (-not (Test-Path -LiteralPath $ahcPath)) { $row.Result = 'no IIS'; $row; continue }
        try {
            [xml]$rAhc = Get-Content -LiteralPath $ahcPath -Raw
            $remote = @(Get-ExplicitKey -Files @(Get-ConfigFile -Ahc $rAhc -ComputerName $h))
            # The same file reached through a shared content path is one file, not a peer copy
            $hits = @($remote | Where-Object { $fps -contains $_.Fingerprint -and $LocalFiles -notcontains $_.File })
            $row.Files  = $hits
            $row.Result = if ($hits.Count) { "SAME KEY in $($hits.Count) file(s)" } else { "no shared key ($($remote.Count) file(s) with their own key)" }
        } catch { $row.Result = "could not read its IIS configuration: $($_.Exception.Message)" }
        $row
    }
}

# ---------------- rotation ----------------
function Invoke-Rotation {
    # -Peers: files on other servers (from Find-KeyPeer) that get the same new keys in the same run
    # -FarmChecked: the tool has checked for farm peers, so ROTATE MANUAL may go ahead
    param([switch]$Apply, $Peers = @(), [switch]$FarmChecked)
    $ErrorActionPreference = 'Stop'
    $force   = Test-Truthy $env:Force
    $keyMode = if ($env:KeyMode -match '^\s*remove\s*$') { 'Remove' } else { 'Replace' }

    $r = [pscustomobject]@{ Status = ''; Detail = ''; Gate = ''; KeyMode = $keyMode; Items = @(); Pools = @(); Backup = $null; RotatedAt = ''; FarmSignals = @(); PeerFiles = @() }

    if ((Get-RegValue 'SOFTWARE\Microsoft\Windows NT\CurrentVersion' 'InstallationType') -notlike 'Server*') {
        $r.Status = 'OUT_OF_SCOPE'; $r.Detail = 'not Windows Server'; return $r
    }
    if (-not (Get-Service -Name W3SVC -ErrorAction SilentlyContinue)) {
        $r.Status = 'OUT_OF_SCOPE'; $r.Detail = 'IIS is not installed; nothing to rotate'; return $r
    }
    if (Get-Service -Name SPTimerV4 -ErrorAction SilentlyContinue) {
        $r.Status = 'OUT_OF_SCOPE'; $r.Detail = "SharePoint server: use SharePoint's own machine key rotation"; return $r
    }
    # OWA and ECP keep their own keys in Exchange's web.config files; rotating them here can break Outlook on the web
    if (Get-Service -Name MSExchangeServiceHost, MSExchangeIS -ErrorAction SilentlyContinue) {
        $r.Status = 'OUT_OF_SCOPE'; $r.Detail = 'Exchange server: follow Microsoft Exchange guidance for machine keys, not this script'; return $r
    }

    $gate   = Get-PatchGate
    $nPatch = Get-NemesiisPatch
    $r.Gate = "NemesIIS: $($nPatch.Text) | IIS2Bleed: $($gate.Text)"
    $r | Add-Member -NotePropertyName Patch -NotePropertyValue ([pscustomobject]@{ NemesIIS = $nPatch; IIS2Bleed = $gate })
    $r.RotatedAt = "$((Get-ItemProperty -Path 'HKLM:\SOFTWARE\Axon\IISKeyRotate' -Name RotatedAt -ErrorAction SilentlyContinue).RotatedAt)".Trim()

    # With Shared Configuration, IIS runs from a copy elsewhere and the local file is stale
    try {
        [xml]$redir = Get-Content -LiteralPath "$sysDir\inetsrv\config\redirection.config" -Raw -ErrorAction Stop
        $cr = $redir.SelectSingleNode('//configurationRedirection')
        if ($cr -and $cr.GetAttribute('enabled') -eq 'true') {
            $r.Status = 'BLOCKED'; $r.Detail = "IIS Shared Configuration from $($cr.GetAttribute('path')): rotate by hand, on the shared configuration and on every server using it"; return $r
        }
    } catch { }
    [xml]$ahc      = Get-Content -LiteralPath "$sysDir\inetsrv\config\applicationHost.config" -Raw
    $r.Items       = @(Get-KeyInventory -Files @(Get-ConfigFile $ahc))
    $r.Pools       = @(Get-AppPoolAccount $ahc)
    $r.FarmSignals = @(Get-FarmSignal $ahc)
    foreach ($p in $r.Pools) {
        if (-not $p.Sid) { $p.KeysFound = 'account not found'; continue }
        try   { $p.KeysFound = Invoke-AutoGenKey -Sid $p.Sid }
        catch { $p.KeysFound = 'could not read' }
    }
    $explicitFiles = @($r.Items | Where-Object { $_.Kind -eq 'explicit' } | ForEach-Object { $_.File } | Sort-Object -Unique)
    $peerFiles     = @($Peers | ForEach-Object { $_.File } | Sort-Object -Unique)
    $r.PeerFiles   = $peerFiles

    # A second run would sign everyone out again for nothing, unless there was a new attack since
    if ($r.RotatedAt -and -not $force) {
        $r.Status = 'ALREADY_DONE'; $r.Detail = "rotated $($r.RotatedAt) (server time); Force = true rotates again"; return $r
    }
    # A key rotated while either hole is open can be stolen again
    if ($nPatch.NoFix -and -not $force) {
        $r.Status = 'BLOCKED'; $r.Detail = "$($nPatch.Text): new keys would not stay secret; isolate or retire the server (Force = true rotates anyway)"; return $r
    }
    if (-not $nPatch.Ok -and -not $nPatch.NoFix) {
        $r.Status = 'BLOCKED'; $r.Detail = "the NemesIIS fix (.NET Framework update) is not installed: $($nPatch.Text); patch and restart first"; return $r
    }
    if ($gate.Covered -and -not $gate.Ok) {
        $r.Status = 'BLOCKED'
        $r.Detail = $(if ($gate.Reboot) { 'a restart is pending; restart, then rotate' } else { 'the IIS2Bleed fix is not installed yet; patch and restart first' })
        return $r
    }
    $stored = @($r.Items | Where-Object { $_.Kind -eq 'stored' })
    if ($stored.Count -and -not $force) {
        $r.Status = 'BLOCKED'; $r.Detail = "$($stored[0].Detail) ($($stored[0].File)); decrypt and re-encrypt with the new key first, or Force = true"; return $r
    }
    if ($explicitFiles.Count -and -not $peerFiles.Count -and -not $FarmChecked -and -not $force) {
        $r.Status = 'BLOCKED'; $r.Detail = 'machine key written into web.config, and other servers may share it: use Nemesiis-Tool.ps1 (it checks for a web farm), or Force = true if none does'; return $r
    }
    if ($peerFiles.Count -and $keyMode -eq 'Remove') {
        $r.Status = 'BLOCKED'; $r.Detail = 'KeyMode = Remove would give each server its own key and break the web farm; use Replace'; return $r
    }
    if (-not $Apply) {
        $passCount = @($r.Items | Where-Object { $_.Kind -eq 'password' }).Count
        $r.Status  = 'REPORT_ONLY'
        $r.Detail  = 'explicit keys in {0} file(s), {1} file(s) on other servers, passwords in {2} connection string(s), {3} app pool(s); nothing changed' -f $explicitFiles.Count, $peerFiles.Count, $passCount, $r.Pools.Count
        return $r
    }

    # ---- 1. backup, verified before anything changes ----
    Initialize-ToolkitFolder $backupRoot
    # Time first, so names sort by age; the random part keeps two runs in the same second apart
    $r.Backup = Join-Path $backupRoot ((Get-Date -Format 'yyyyMMdd-HHmmss') + "-$env:COMPUTERNAME-" + [guid]::NewGuid().ToString('N').Substring(0, 6))
    Set-SecureFolder $r.Backup -New
    $manifest = [ordered]@{
        Tool = "Rotate-IISMachineKey $rotateVersion"; Host = $env:COMPUTERNAME; Started = (Get-Date).ToUniversalTime().ToString('yyyy-MM-dd HH\:mm\:ss')
        KeyMode = $keyMode; Status = 'backing up'; Files = @(); AutoGen = @()
        Marker = [ordered]@{ RotatedAt = Get-RegValue 'SOFTWARE\Axon\IISKeyRotate' 'RotatedAt'; KeyMode = Get-RegValue 'SOFTWARE\Axon\IISKeyRotate' 'KeyMode' }
        Restored = $null
    }
    $i = 0
    foreach ($f in @($explicitFiles) + @($peerFiles)) {
        $i++
        $copy = '{0:000}-{1}' -f $i, (($f -replace '^\\\\', '') -replace '[:\\/$]', '_')
        $dest = Join-Path $r.Backup $copy
        Copy-Item -LiteralPath $f -Destination $dest -Force
        $hash = Get-FileSha256 $f
        if ((Get-FileSha256 $dest) -ne $hash) { throw "backup of $f does not match the original; nothing was changed" }
        $manifest.Files += [pscustomobject]@{ Path = $f; Backup = $copy; HashBefore = $hash; HashAfter = $null; Peer = $peerFiles -contains $f }
    }
    Save-Manifest $r.Backup $manifest
    Set-StateValue 'LastBackup' $r.Backup

    $newKeys     = @{}   # old key pair -> new pair, so files that shared a key keep sharing one, on every server
    $written     = New-Object 'System.Collections.Generic.HashSet[string]'
    $stopTried   = $false
    $problem     = $null
    $partial     = @()
    $iisServices = Get-IisRunning
    try {
        # ---- 2. keys written into web.config, here and on the farm peers ----
        $manifest.Status = 'changing files'; Save-Manifest $r.Backup $manifest
        foreach ($f in @($explicitFiles) + @($peerFiles)) {
            $doc = Read-Xml $f
            $changed = 0
            foreach ($mk in $doc.SelectNodes("//*[local-name()='machineKey']")) {
                if ($mk.GetAttribute('configProtectionProvider')) { continue }
                $v = $mk.GetAttribute('validationKey')
                $d = $mk.GetAttribute('decryptionKey')
                $vSet = $v -and $v -cnotlike 'AutoGenerate*'
                $dSet = $d -and $d -cnotlike 'AutoGenerate*'
                if (-not ($vSet -or $dSet)) { continue }
                if ($keyMode -eq 'Remove') {
                    if ($vSet) { $mk.SetAttribute('validationKey', 'AutoGenerate,IsolateApps') }
                    if ($dSet) { $mk.SetAttribute('decryptionKey', 'AutoGenerate,IsolateApps') }
                } else {
                    $tag = "$v|$d"
                    if ($written.Contains(($v -replace ',.*$', ''))) { continue }
                    # A peer file gets only keys this server also had: anything else there is that server's own business
                    if (-not $newKeys.ContainsKey($tag)) {
                        if ($peerFiles -contains $f) { continue }
                        $dBytes = switch -Regex ($mk.GetAttribute('decryption')) { '^\s*3DES\s*$' { 24 } '^\s*DES\s*$' { 8 } default { 32 } }
                        $newKeys[$tag] = @{ V = New-HexKey 64; D = New-HexKey $dBytes }
                        $null = $written.Add($newKeys[$tag].V)
                    }
                    # A ",IsolateApps" or ",IsolateByAppId" after the key changes how ASP.NET derives it, so it stays
                    if ($vSet) { $mk.SetAttribute('validationKey', $newKeys[$tag].V + ($v -replace '^[^,]*', '')) }
                    if ($dSet) { $mk.SetAttribute('decryptionKey', $newKeys[$tag].D + ($d -replace '^[^,]*', '')) }
                }
                $changed++
            }
            if ($changed) { $doc.Save($f) }
            foreach ($it in $r.Items) { if ($it.File -eq $f -and $it.Kind -eq 'explicit') { $it.Detail = "machineKey written into the file: $(if ($keyMode -eq 'Remove') { 'now auto-generated' } else { 'replaced' })" } }
        }

        # ---- 3. auto-generated keys: backed up with IIS stopped, so none appear between backup and delete ----
        $stopTried = $true
        Stop-Iis
        $manifest.Status = 'backing up auto-generated keys'
        $store = New-Object System.Collections.Generic.List[object]
        foreach ($pool in $r.Pools) { if ($pool.Sid) { $null = Invoke-AutoGenKey -Sid $pool.Sid -Mode Backup -Store $store } }
        $manifest.AutoGen = $store.ToArray()
        Save-Manifest $r.Backup $manifest
        $manifest.Status = 'clearing auto-generated keys'; Save-Manifest $r.Backup $manifest
        foreach ($pool in $r.Pools) {
            if (-not $pool.Sid) { $pool.Cleared = 'account not found, skipped'; $partial += "app pool $($pool.Pool): account not found"; continue }
            try   { $null = Invoke-AutoGenKey -Sid $pool.Sid -Mode Delete; $pool.Cleared = 'yes' }
            catch { $pool.Cleared = "FAILED: $($_.Exception.Message)"; $problem = 'could not clear every auto-generated key' }
        }
    } catch {
        $problem = $_.Exception.Message
    } finally {
        if ($stopTried) {
            $down = Start-Iis $iisServices
            if ($down) { $problem = $(if ($problem) { "$problem; $down" } else { $down }) }
            elseif ($problem) { $problem += '; IIS was started again' }
        }
        foreach ($e in $manifest.Files) { if (Test-Path -LiteralPath $e.Path) { $e.HashAfter = Get-FileSha256 $e.Path } }
        $manifest.Status   = if ($problem) { "FAILED: $problem" } else { 'DONE' }
        $manifest.Finished = (Get-Date).ToUniversalTime().ToString('yyyy-MM-dd HH\:mm\:ss')
        Save-Manifest $r.Backup $manifest
    }

    # Files it could not rotate keep their old key: no marker, so the scan keeps saying ROTATE
    foreach ($it in @($r.Items | Where-Object { $_.Kind -in 'encrypted', 'unreadable' })) { $partial += "$($it.File): $($it.Detail)" }
    if ($problem) {
        $r.Status = 'FAILED'; $r.Detail = "$problem; backup in $($r.Backup)"
    } elseif ($partial.Count) {
        $r.Status = 'PARTIAL'; $r.Detail = "rotated, but not everything: $($partial -join '; ')"
    } else {
        Set-RotationMarker (Get-Date -Format 'yyyy-MM-dd HH\:mm') $keyMode
        $r.Status = 'DONE'
        $r.Detail = '{0} config file(s) changed here and {1} on other servers ({2}), auto-generated keys cleared for {3} app pool(s); users must sign in again' -f $explicitFiles.Count, $peerFiles.Count, $keyMode, $r.Pools.Count
    }
    $r
}

# ---------------- rollback ----------------
function Get-RotationBackup {
    # Backups of this server, newest first. Trusted only in admin-only folders with a manifest owned by Administrators
    # or SYSTEM: anyone else could have planted a manifest that "restores" their own file somewhere.
    if (-not (Test-Path -LiteralPath $backupRoot)) { return }
    foreach ($d in @(Get-ChildItem -LiteralPath $backupRoot -Directory | Sort-Object Name -Descending)) {
        $mf = Join-Path $d.FullName 'manifest.json'
        if (-not (Test-Path -LiteralPath $mf)) { continue }
        $m = $null
        try { $m = Get-Content -LiteralPath $mf -Raw | ConvertFrom-Json } catch { }
        [pscustomobject]@{ Folder = $d.FullName; Name = $d.Name; Manifest = $m; Trusted = (Test-SecureFolder $backupRoot) -and (Test-SecureFolder $d.FullName) -and (Test-TrustedOwner $mf) }
    }
}

function Test-RotationBackup {
    # What a rollback from this backup would do. Problems stop it; warnings need a person to agree.
    param($Backup)
    $t = [pscustomobject]@{ Problems = @(); Warnings = @(); Files = @() }
    $m = $Backup.Manifest
    if (-not $Backup.Trusted) { $t.Problems += 'the backup folder or its manifest is not owned by Administrators or SYSTEM; not trusted' }
    if (-not $m) { $t.Problems += 'manifest.json is missing or unreadable'; return $t }
    if ($m.Host -ne $env:COMPUTERNAME) { $t.Problems += "this backup was made on $($m.Host), not on $env:COMPUTERNAME" }
    if ($m.Status -ne 'DONE') { $t.Warnings += "the rotation did not finish ($($m.Status)); the rollback restores what was backed up" }
    if ($m.Restored) { $t.Warnings += "this backup was already restored $($m.Restored) UTC" }
    $newer = @(Get-RotationBackup | Where-Object { $_.Name -gt $Backup.Name -and $_.Manifest -and -not $_.Manifest.Restored })
    if ($newer.Count) { $t.Warnings += "a newer rotation ($($newer[-1].Name)) has not been rolled back: roll that one back first, or this brings back older auto-generated keys" }
    foreach ($e in @($m.Files)) {
        $copy  = Join-Path $Backup.Folder $e.Backup
        $state = if (-not (Test-Path -LiteralPath $copy)) { $t.Problems += "backup copy of $($e.Path) is missing"; 'backup missing' }
                 elseif ((Get-FileSha256 $copy) -ne $e.HashBefore) { $t.Problems += "backup copy of $($e.Path) was changed after the backup"; 'backup changed' }
                 elseif (-not (Test-Path -LiteralPath $e.Path)) {
                     # An offline farm peer must not stop this server's own rollback
                     if ($e.Peer) { $t.Warnings += "$($e.Path) cannot be reached: it is skipped; restore it by hand from $copy"; 'unreachable, skipped' }
                     else { $t.Problems += "$($e.Path) cannot be reached"; 'unreachable' }
                 }
                 else {
                     $now = Get-FileSha256 $e.Path
                     if ($now -eq $e.HashBefore) { 'already as before the rotation' }
                     elseif ($e.HashAfter -and $now -eq $e.HashAfter) { 'as the rotation left it' }
                     else { $t.Warnings += "$($e.Path) was changed after the rotation; the rollback overwrites those changes (the current file is saved first)"; 'CHANGED SINCE' }
                 }
        $t.Files += [pscustomobject]@{ File = $e.Path; Server = $(if ($e.Peer) { 'other server' } else { 'this server' }); State = $state }
    }
    $t
}

function Invoke-RotationRollback {
    # Restores the files, auto-generated keys and rotation marker from a backup. Saves the current files first,
    # so the rollback itself can be undone by hand.
    param($Backup)
    $ErrorActionPreference = 'Stop'
    $m = $Backup.Manifest
    $res = [pscustomobject]@{ Status = ''; Detail = ''; Saved = $null }
    $check = Test-RotationBackup $Backup
    if ($check.Problems.Count) { $res.Status = 'BLOCKED'; $res.Detail = $check.Problems -join '; '; return $res }

    $res.Saved = Join-Path $Backup.Folder ('before-rollback-' + (Get-Date -Format 'yyyyMMdd-HHmmss'))
    New-Item -ItemType Directory -Path $res.Saved -ErrorAction Stop | Out-Null
    $files = @($m.Files | Where-Object { -not $_.Peer -or (Test-Path -LiteralPath $_.Path) })
    foreach ($e in $files) { Copy-Item -LiteralPath $e.Path -Destination (Join-Path $res.Saved $e.Backup) -Force }

    $iisServices = Get-IisRunning
    $stopTried = $false
    $problem = $null
    try {
        foreach ($e in $files) {
            Copy-Item -LiteralPath (Join-Path $Backup.Folder $e.Backup) -Destination $e.Path -Force
            if ((Get-FileSha256 $e.Path) -ne $e.HashBefore) { throw "$($e.Path) does not match the backup after restoring it" }
        }
        if (@($m.AutoGen).Count) {
            $stopTried = $true
            Stop-Iis
            Restore-AutoGenValue @($m.AutoGen)
        }
    } catch { $problem = $_.Exception.Message }
    finally {
        if ($stopTried) { $down = Start-Iis $iisServices; if ($down) { $problem = $(if ($problem) { "$problem; $down" } else { $down }) } }
    }

    if (-not $problem) { Set-RotationMarker $m.Marker.RotatedAt $m.Marker.KeyMode }
    $now = (Get-Date).ToUniversalTime().ToString('yyyy-MM-dd HH\:mm\:ss')
    $m | Add-Member -NotePropertyName Restored -NotePropertyValue $(if ($problem) { "FAILED $now" } else { $now }) -Force
    Save-Manifest $Backup.Folder $m

    if ($problem) { $res.Status = 'FAILED'; $res.Detail = $problem; return $res }
    Set-StateValue 'nemesiisKeyRotation' "ROTATE - rolled back $($now.Substring(0, 16))Z: the old keys are back and may have leaked; rotate again once fixed"
    $res.Status = 'RESTORED'
    $res.Detail = "$($files.Count) of $(@($m.Files).Count) file(s) and $(@($m.AutoGen).Count) auto-generated key(s) restored; the files as they were before the rollback are in $($res.Saved)"
    $res
}

# ---------------- run on its own ----------------
function Test-Interactive {
    # True only where someone can answer: not an RMM script (SYSTEM service) and not a -NonInteractive run
    if (-not [Environment]::UserInteractive) { return $false }
    if ($Host.Name -notin 'ConsoleHost', 'Windows PowerShell ISE Host') { return $false }
    foreach ($a in [Environment]::GetCommandLineArgs()) { if ($a -match '^-noni') { return $false } }
    $true
}

function Show-Result {
    param($Res)
    if (-not $Res) { return }
    Write-Output ('RESULT: {0} | Host: {1} | {2} | key mode {3} | {4}' -f $Res.Status, $env:COMPUTERNAME, $(if ($Res.Gate) { $Res.Gate } else { 'n/a' }), $Res.KeyMode, $Res.Detail)
    if ($Res.RotatedAt) { Write-Output "Rotated before: $($Res.RotatedAt) (server time)" }
    $keyItems  = @($Res.Items | Where-Object { $_.Kind -notin 'password', 'stored', 'protector' })
    foreach ($it in @($Res.Items | Where-Object { $_.Kind -in 'stored', 'protector' })) { Write-Output "WARNING: $($it.Detail) - $($it.File)" }
    $passItems = @($Res.Items | Where-Object { $_.Kind -eq 'password' })
    if ($keyItems.Count) {
        Write-Output 'Config files with machine keys:'
        $keyItems | Format-Table File, Detail -AutoSize | Out-String -Width 250 | Write-Output
    } elseif ($Res.Status -ne 'OUT_OF_SCOPE') {
        Write-Output 'Config files: no machineKey written into any IIS site or machine-wide web.config.'
    }
    if ($Res.Pools.Count) {
        Write-Output 'Application pools (auto-generated keys):'
        $Res.Pools | Format-Table Pool, Identity, @{ n = 'Keys found'; e = { $_.KeysFound } }, @{ n = 'Cleared'; e = { $_.Cleared } } -AutoSize | Out-String -Width 250 | Write-Output
    }
    if ($passItems.Count) {
        Write-Output 'Connection strings with passwords (not changed; change each at its source and in web.config together):'
        $passItems | Format-Table File, Detail -AutoSize | Out-String -Width 250 | Write-Output
    }
    foreach ($s in $Res.FarmSignals) { Write-Output "WEB FARM SIGN: $s" }
    if ($Res.Backup) { Write-Output "Backup (old keys, Administrators and SYSTEM only; Nemesiis-Tool.ps1 rolls back from it): $($Res.Backup)" }
}

# Nemesiis-Tool.ps1 sets $NemesiisLibrary before dot-sourcing this file, to use the functions above without the run below
if (-not $NemesiisLibrary) {
    $exitCodes = @{ DONE = 0; ALREADY_DONE = 0; FAILED = 1; PARTIAL = 1; BLOCKED = 2; OUT_OF_SCOPE = 0; ERROR = 4; REPORT_ONLY = 0 }
    # Unattended runs rotate; a console without Apply set reports first and asks
    $ask   = [string]::IsNullOrWhiteSpace($env:Apply) -and (Test-Interactive)
    $apply = if ([string]::IsNullOrWhiteSpace($env:Apply)) { -not $ask } else { Test-Truthy $env:Apply }

    $res = $null
    try { $res = Invoke-Rotation -Apply:$apply; Show-Result $res }
    catch { Write-Output "RESULT: ERROR | Host: $env:COMPUTERNAME | $($_.Exception.Message)" }

    if ($ask -and $res -and $res.Status -eq 'REPORT_ONLY') {
        Write-Output ''
        $answer = Read-Host "Rotate the machine keys on $env:COMPUTERNAME now? IIS restarts for a few seconds and everyone signed in to these sites is signed out [y/N]"
        if ($answer -match '^\s*(y|yes)\s*$') {
            try { $res = Invoke-Rotation -Apply; Write-Output ''; Show-Result $res }
            catch { $res = $null; Write-Output "RESULT: ERROR | Host: $env:COMPUTERNAME | $($_.Exception.Message)" }
        } else { Write-Output 'Not rotated.' }
    }

    # Keeps the NinjaOne field (and its local copy) in step with the rotation
    if ($res -and $res.Status -in 'DONE', 'FAILED', 'PARTIAL') {
        $now   = (Get-Date).ToUniversalTime().ToString('yyyy-MM-dd HH\:mm')
        $field = if ($res.Status -eq 'DONE') { "DONE ${now}Z (rotated, key mode $($res.KeyMode)) - now change the web.config passwords and secrets at their source" }
                 else { "ROTATE - last attempt $($res.Status) ${now}Z: $($res.Detail)" }
        if ($field.Length -gt 150) { $field = $field.Substring(0, 147) + '...' }
        Set-StateValue 'nemesiisKeyRotation' $field
    }
    $code = if ($res) { $exitCodes[$res.Status] } else { 4 }
    # Exit code only when run as a script file, so pasting into a console doesn't close it
    if ($PSCommandPath) { exit $code }
}
