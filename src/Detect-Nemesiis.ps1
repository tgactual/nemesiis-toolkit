<#
.SYNOPSIS
    Fleet detection for Nemesiis (CVE-2026-142748, IIS/ASP.NET RCE via aspnet_webadmin path traversal). Read-only on the device,
    apart from its own result under HKLM\SOFTWARE\Dizparc\Nemesiis.
.DESCRIPTION
    Run as SYSTEM, as often as needed: from NinjaOne, another RMM, a scheduled task or by hand. The result is kept in
    HKLM\SOFTWARE\Dizparc\Nemesiis (one value per field below) and printed; where the NinjaOne agent exists it is also
    written to the custom fields. Each run reads the previous run's result first and reports what moved
    (new successful exploits, new attempts, status changes such as NOT PATCHED -> PATCHED).
    Writes these global custom fields (Automations: Read/Write):
      nemesiisStatus        Text      see Get-StatusText; the leading number sorts by urgency, the capitals are what groups filter on
      nemesiisExploitCount  Integer   exploit requests answered 200 (attacker code most likely ran)
      nemesiisAttemptCount  Integer   exploit requests seen in total
      nemesiisLastSeen      Text      UTC time of last successful exploit, else last attempt
      nemesiisDetails       Multi-line evidence summary; the first line says what changed since the previous run
    A failed run keeps a COMPROMISED or NOT PATCHED status from the previous run.
    Status codes other than 200 do not prove an attempt failed: a 500 can follow code that already ran, so attacked servers
    with 500s say "execution not ruled out" unless ASP.NET events show the 500s were compile errors.
    An ASP.NET event showing a WinSxS page ran, or a compiler started by w3wp at an exploit time, also overrides the status code.
    Requests match on shape, not only on aspnet_webadmin: any WinSxS page, Unicode quotes and line separators, VB directives,
    3+ dot path segments.
    Also reported, without changing the verdict: the IIS2Bleed log pattern and exposure (CVE-2026-145705), web.config files
    with an explicit machineKey (rotation targets), compatibility switches that weaken the patch, machine-key reads by w3wp
    children, HTTPERR rejects, and leads to review (new pages, tasks, startup files, Defender detections, DNS names).
    Server 2008 R2/2012/2012 R2 report "no fix for this OS"; .NET 3.5 app pools are checked against System.Web 2.0.50727.
    Patch state comes from System.Web.dll on disk and as loaded in running w3wp processes; the iisCveStatus field
    (written by "Detect IIS CVE-2026-12") is only a fallback when the file check is impossible.
    Script variables (optional): daysBack (default 30), patchStatusField (default iisCveStatus),
      fixed481, fixed48, fixed47 (override the fixed System.Web.dll builds, e.g. 4.8.9366.0).
#>
$ErrorActionPreference = 'Stop'
$version   = '1.12'
$daysBack  = if ($env:daysBack -match '^\d+$') { [int]$env:daysBack } else { 30 }
$patchFld  = if ($env:patchStatusField) { $env:patchStatusField } else { 'iisCveStatus' }
$since     = (Get-Date).AddDays(-$daysBack)
$nowUtc    = (Get-Date).ToUniversalTime().ToString('yyyy-MM-dd HH:mm:ss')

# Fixed builds per servicing branch. Source: Tenable; not yet confirmed against Microsoft's file list. Override via script variables.
$fixed481 = if ($env:fixed481 -match '^\d+(\.\d+){3}$') { [version]$env:fixed481 } else { [version]'4.8.9366.0' }
$fixed48  = if ($env:fixed48  -match '^\d+(\.\d+){3}$') { [version]$env:fixed48 }  else { [version]'4.8.4813.0' }
$fixed47  = if ($env:fixed47  -match '^\d+(\.\d+){3}$') { [version]$env:fixed47 }  else { [version]'4.7.4152.0' }
# .NET 3.5 (System.Web 2.0.50727) is affected too; its fixed build depends on the OS (Rapid7's MSRC matrix)
$fixed20ByOs = @{ 14393 = 8990; 17763 = 9077; 20348 = 9192; 26100 = 9192 }

# Censys found 55-65 usable WinSxS pages per OS, so aspnet_webadmin is only the public PoC's target. Match the request shape too:
# Unicode quotes/line separators (encoded or, since IIS logs decoded UTF-8, literal), VB compiler directives, 3+ dot segments.
$exploitRegex = '(?i)aspnet_webadmin|WebAdminFiles|NEMESIIS|WinSxS|Shared(\+|%20| )Sub(\+|%20| )New|%23(ExternalSource|If|Const)\b|' +
                '%E2%80%(9C|9D|A8|A9)|%EF%BC%82|%u(201C|201D|2028|2029|FF02)|[\u201C\u201D\u2028\u2029\uFF02]|/\.{3,}/'
# Generic traversal scanners also send 3+ dot segments and odd quotes. Before the disclosure only these specific markers count.
$strongRegex = '(?i)aspnet_webadmin|WebAdminFiles|NEMESIIS|WinSxS|Shared(\+|%20| )Sub(\+|%20| )New|%23(ExternalSource|If|Const)\b'
# Injected code that starts processes or shells, as opposed to probes that only echo a marker, machine name or identity.
$commandPattern = '(?i)WScript|CreateObject|Shell\.Application|\.Exec\b|Exec\(|Process\.Start|ProcessStartInfo|cmd\.exe|cmd\s*/c|powershell|X-Cmd'
# Host IOCs: VAKUUMSRV02 (inst.bat) plus public reporting (Huntress, Field Effect, Acronis, Rapid7): drops, GodPotato, miners, loaders.
$iocPaths = "$env:windir\Temp\EdgeComponentStaging", "$env:windir\Temp\inst.bat", "$env:windir\Temp\gp.exe",
            "$env:windir\Temp\svchost.exe", "$env:windir\Temp\nm-helper.exe", "$env:ProgramData\netsvc",
            "$env:windir\Temp\nw.exe", "$env:windir\Temp\svc.exe", "$env:windir\Temp\winsvc.exe", "$env:windir\Temp\s.b64",
            "$env:ProgramData\winsvc.exe", "$env:ProgramData\b\wx.exe", "$env:PUBLIC\AGHelper_x64.exe"
# Searched in every temp folder an app pool can use (Windows\Temp, each profile, NetworkService/LocalService)
$tempIocName  = '^(o_[a-z0-9]{6}\.txt|nmx_[0-9a-f]{8}\.txt|svchost\.exe_\d+\.b64|s\.b64|p\.ps1|biont_status\.log|hwa_status\.log|nms\d+\.txt|ps_[0-9a-f]{8}\.dat|config_oegzvp\.tmp)$'
$iocIPs   = '45.86.68.64', '68.164.5.179', '129.226.91.205', '38.102.85.181', '45.39.198.18', '179.43.175.22',
            '157.254.222.237', '206.189.117.150', '103.47.145.180', '70.34.214.250', '2.24.107.137', '185.213.154.167',
            '149.104.111.71', '45.248.9.172', '23.166.88.6', '38.114.120.119', '132.243.175.158', '134.255.225.217',
            '38.242.137.130', '180.71.194.241', '179.43.140.215', '38.33.137.165', '144.31.6.10', '2.57.122.129',
            '198.200.58.21', '38.76.210.37', '172.245.80.44', '5.253.57.10'
# Specific attacker infrastructure is an IOC; free wildcard-DNS and paste services are only leads
$iocDomains    = '(?i)moneroocean|888317\.xyz|f1push-eino|infraestrutura-dab|coral-86\.eu\.org|greedycat\.oss|kaquanhao\.oss|un\.info\.np'
$reviewDomains = '(?i)\.nip\.io$|\.sslip\.io$|filebin\.net'
# SHA-256 of published samples (Field Effect, Huntress, Rapid7); files in temp and ProgramData written since $attackStart are hashed
$iocHashes = '92e0ef107b8f1091b57d552075417d246cb2ece5abef48c85da58d63c4bb7bbd', 'f004643fe2538eae4051661e0a567498d46c81c934bf0e0a8ea2ed454e39cc41',
             '848b00a1917641c94c516f7df6f76cd15430067227fdcb8dbefb75645c8f2259', '64e12790ce9c2034a88f5ab07bbce5ff7f44a0709e06b908a52df239b0ab8cdb',
             '9783cdd475c54ec21a035b5035c80329fa14be830c71c7c133de06ed98ad86d8', 'a976f0d51770b827dc18a34203d5553d09c95834183e8a614b648ce5f8963e01',
             '1a7e72ba208a6bf250530ff5b7796fda7aa23fb7db9ddcde0f894675b48529c0', '1e2d3265e4b6eb47f79a5b0aa7c81e809aece78f302b328054dce44be4e11e96',
             '3759c83512fb5e5012177285393a5ddcc3b221ca426373da997d5dd7dc029adb', '5ca0e85ccae777ee3e0ffcf3588bc7fe03229753f4e9e49331426ef7a28c1257',
             '904f2ba6d5a4d7d1987170f87d21b6d8c2cb32dc17bb2a3576e168ea2fd6dbb9', '90a17fd47fe1042cd86ae32fba8d9a5ccdef6162578d9c384fe534112700fb64',
             '99d8cac47b4375cc521d625fdbb3ef80dd735fb0b698c79b5d43dac1fb974820', '9a8e9d587b570d4074f1c8317b163aa8d0c566efd88f294d9d85bc7776352a28',
             '9b37d451a5ff56a337a5398713326e98b07f70c672e3a1fd642dfc68a016d97b', 'a50d9954c0a50e5804065a8165b18571048160200249766bfa2f75d03c8cb6d0',
             '7ae476e5512cfc5a1b8e43047ffd4e9d04b0e5d4ba80db5e1c0f3c99f655ebfe', '0d3f761873a729132988c52770e8aa379724e582bf37fc917c07e05bed1a7fa3',
             '30f1d6969e87afd2412be26dcd1bf2327345a76f718c40bddd5691f6123d28a2', '29034afdc04c9ba19b0c14c4f62ac3adecebd161366f4dcb511f170b47bc4faa',
             '49802358d111c1e28a9919f50cc3e42f146381ec27bf3135c32035866ff3f377'
# Webshells: Huntress _vti_<6 hex>.aspx in writable subfolders, Field Effect w<8 hex>.aspx in the web root; zz_probe.txt is their write test
$webRootIocName = '^(_vti_[0-9a-f]{6}\.aspx|w[0-9a-f]{8}\.aspx|zz_probe\.txt|o_[a-z0-9]{6}\.txt|nmx_[0-9a-f]{8}\.txt)$'
$taskIocName  = '^(MicrosoftEdgeUpdateTask[0-9a-f]{4}|WinComponent|WinUpdate|WinWatchdog|ZV7HqjIjz5|ZV7HqjIjz5Svc)$'
$startupIoc   = '^(MicrosoftEdgeUpdate\.cmd|[0-9a-f]{8}_svc\.cmd|WinComponent\.lnk)$'
$runValueIoc  = '^(WinComponent|suFvKXWtWck)$'
$accountIoc   = '^(svc_iis[0-9a-f]{6}|svc32)$'
$exclusionIoc = '(?i)netsvc|EdgeComponentStaging|\\Windows\\Temp\\?$'
# Defender names for what these campaigns drop; other detections since $attackStart are listed for review
$defenderIoc  = '(?i)webshell|Backdoor:(ASP|MSIL)|Potato|CoinMiner|XMRig|Cobalt|ConPtyShell|NukeRAT|Mallox'
# Exploitation started after the 2026-12-08 disclosure; anything new since then in web roots, startup folders or tasks gets listed for review
$attackStart  = [datetime]'2026-12-08'
$attackDay    = $attackStart.ToString('yyyy-MM-dd')
$shellNames   = '^(cmd|powershell|pwsh|python|pythonw|whoami|hostname|ipconfig|tasklist|netstat|route|certutil|bitsadmin|curl|net|net1|systeminfo|nltest|reg|sc|schtasks|wmic|rundll32|mshta|cscript|wscript|arp|nslookup|quser|netsh|findstr|cmdkey)\.exe$'
# w3wp starts these itself when ASP.NET compiles pages or a process crashes
$benignChildren = '^(cvtres|conhost|WerFault|aspnet_compiler)\.exe$'
$compilers      = '^(csc|vbc)\.exe$'
# Attackers read the machine key from config and from the AutoGenKeys registry key (Rapid7, CrowdStrike, Field Effect)
$keyTheftPattern = '(?i)machineKey|AutoGenKeys|DecryptionKey|ValidationKey'
# TrustedSec: compatibility switches that turn the patched checks back off
$compatSwitches = 'Switch.System.Web.UseLegacySuspiciousPhysicalPathCheck', 'aspnet:UseLegacySuspiciousPhysicalPathCheck',
                  'Switch.System.CodeDom.Compiler.DoNotSanitizeCodeDomPragmaFileName'

# The local copy lets the scripts work without NinjaOne; the Ninja fields are a copy for groups and reports
$stateKey = 'HKLM:\SOFTWARE\Dizparc\Nemesiis'
$ninja    = [bool](Get-Command Ninja-Property-Set -ErrorAction SilentlyContinue)
function Set-Field([string]$Name, $Value) {
    try {
        if (-not (Test-Path $stateKey)) { New-Item -Path $stateKey -Force | Out-Null }
        Set-ItemProperty -Path $stateKey -Name $Name -Value "$Value"
    } catch { Write-Output "WARN: could not save '$Name' in the registry: $($_.Exception.Message)"; $script:fieldErrors++ }
    if ($ninja) {
        try { Ninja-Property-Set $Name $Value | Out-Null }
        catch { Write-Output "WARN: could not write field '$Name': $($_.Exception.Message)"; $script:fieldErrors++ }
    }
}
# Local value first; NinjaOne covers the first run after upgrading and fields other scripts write (iisCveStatus)
function Get-Field([string]$Name) {
    $v = "$((Get-ItemProperty -Path $stateKey -Name $Name -ErrorAction SilentlyContinue).$Name)".Trim()
    if ($v -or -not $ninja) { return $v }
    try { "$(Ninja-Property-Get $Name)".Trim() } catch { '' }
}

function Get-FixedBuild([version]$v) {
    if ($v.Major -eq 4 -and $v.Minor -eq 8 -and $v.Build -ge 9000) { $fixed481 }
    elseif ($v.Major -eq 4 -and $v.Minor -eq 8) { $fixed48 } else { $fixed47 }
}

# Status text. 0/1 = attacker code ran; the patch qualifier tells whether the hole is still open.
function Get-StatusText([string]$Kind, [string]$Patch, [string]$Why) {
    $q = switch ($Patch) { 'RESTART NEEDED' { ' (patched on disk, restart needed)' } 'UNKNOWN' { ' (patch state unknown)' } 'NO FIX' { ' (no fix for this OS)' } default { '' } }
    switch ($Kind) {
        'CompromisedOpen'   { "0 COMPROMISED, NOT PATCHED$q - $Why" }
        'CompromisedClosed' { "1 COMPROMISED, PATCHED - $Why" }
        'AttackedUnpatched' { "2 UNDER ATTACK, NOT PATCHED$q - $Why" }
        'Unpatched'         { "3 NOT PATCHED$q - IIS exposed, no attempts seen" }
        'AttackedPatched'   { "4 ATTACKED, PATCHED - $Why" }
        'Patched'           { 'OK PATCHED - IIS patched, no attempts seen' }
        'NoIis'             { 'OK NO IIS - not affected' }
        'Failed'            { 'SCAN FAILED - see details field' }
    }
}

# Written for PowerShell 2.0 as well (Server 2008 R2): no CIM cmdlets, [pscustomobject], -in, -Raw, -File/-Directory or member enumeration.
# Parses IIS W3C logs. Fields are counted from the end of the line, because the exploit URI itself contains spaces.
function Get-ExploitHits([System.IO.FileInfo[]]$Files) {
    foreach ($f in $Files) {
        $hits = Select-String -Path $f.FullName -Pattern $exploitRegex -Encoding UTF8
        if (-not $hits) { continue }
        $hdr = Select-String -Path $f.FullName -Pattern '^#Fields: ' | Select-Object -Last 1
        $fields = if ($hdr) { ($hdr.Line -replace '^#Fields: ', '').Trim() -split ' ' } else { @() }
        $stFromEnd = if ($fields -contains 'sc-status') { $fields.Count - [array]::IndexOf($fields, 'sc-status') } else { 0 }
        $ipFromEnd = if ($fields -contains 'c-ip')      { $fields.Count - [array]::IndexOf($fields, 'c-ip') }      else { 0 }
        # Attack tools put "NemesIIS" in their User-Agent: match only the request itself, never client-supplied headers
        $hdrFromEnd = @('cs(User-Agent)', 'cs(Referer)', 'cs(Cookie)', 'cs-host', 'cs-username') | Where-Object { $fields -contains $_ } |
                      ForEach-Object { $fields.Count - [array]::IndexOf($fields, $_) }
        foreach ($h in $hits) {
            if ($h.Line.StartsWith('#')) { continue }
            $t = $h.Line.TrimEnd() -split ' '
            $req = [string[]]$t.Clone()
            foreach ($e in $hdrFromEnd) { if ($req.Count -ge $e) { $req[$req.Count - $e] = '' } }
            $reqText = $req -join ' '
            if ($reqText -notmatch $exploitRegex) { continue }
            if ($t[0] -lt $attackDay -and $reqText -notmatch $strongRegex) { continue }
            $decoded = try { [uri]::UnescapeDataString($reqText) } catch { $reqText }
            $kind = if ($decoded -match 'NEMESIIS') { 'probe' } elseif ($decoded -match $commandPattern) { 'COMMAND' } else { 'code' }
            New-Object PSObject -Property @{
                Time   = "$($t[0]) $($t[1])"
                IP     = $(if ($ipFromEnd -and $t.Count -ge $ipFromEnd) { $t[$t.Count - $ipFromEnd] } else { '?' })
                Status = $(if ($stFromEnd -and $t.Count -ge $stFromEnd) { $t[$t.Count - $stFromEnd] } else { '?' })
                Kind   = $kind
                File   = $f.Name
            }
        }
    }
}

# IIS2Bleed (CVE-2026-145705) probing as Equixly, ThreatMon and CERT-EU describe it: 404s on 8.3 short names (WEB~1.CON),
# then 206 Partial Content to the same client "right after". Short-name 404s alone are common scanner noise, so a client
# counts only with a 206 within an hour after one of its short-name 404s. sc-win32-status 0 on that 404 means the short
# name exists on disk; 2 means a guess (ionsec).
function Get-BleedClients([System.IO.FileInfo[]]$Files) {
    $short = @{}; $exists = @{}; $partial = @{}; $fmt = @{}
    foreach ($f in $Files) {
        $hdr = Select-String -Path $f.FullName -Pattern '^#Fields: ' | Select-Object -Last 1
        $fields = if ($hdr) { ($hdr.Line -replace '^#Fields: ', '').Trim() -split ' ' } else { @() }
        if (-not ($fields -contains 'cs-uri-stem' -and $fields -contains 'sc-status' -and $fields -contains 'c-ip')) { continue }
        # Everything before cs-uri-stem is space-free, so the stem is counted from the start; status, win32 status and IP from the end
        $w32 = if ($fields -contains 'sc-win32-status') { $fields.Count - [array]::IndexOf($fields, 'sc-win32-status') } else { 0 }
        $fmt[$f.FullName] = @([array]::IndexOf($fields, 'cs-uri-stem'), ($fields.Count - [array]::IndexOf($fields, 'sc-status')), ($fields.Count - [array]::IndexOf($fields, 'c-ip')), $w32)
        $ix = $fmt[$f.FullName]
        foreach ($h in @(Select-String -Path $f.FullName -Pattern '~', '%7E' -SimpleMatch)) {
            $t = $h.Line.TrimEnd() -split ' '
            if ($h.Line.StartsWith('#') -or $t.Count -lt $ix[1] -or $t.Count -le $ix[0]) { continue }
            if ($t[$ix[0]] -match '(~|%7E)\d' -and $t[$t.Count - $ix[1]] -eq '404') {
                $ip = $t[$t.Count - $ix[2]]
                $tm = try { [datetime]::ParseExact("$($t[0]) $($t[1])", 'yyyy-MM-dd HH:mm:ss', $null) } catch { continue }
                if (-not $short.ContainsKey($ip)) { $short[$ip] = New-Object System.Collections.Generic.List[datetime] }
                $short[$ip].Add($tm)
                if ($ix[3] -and $t.Count -ge $ix[3] -and $t[$t.Count - $ix[3]] -eq '0') { $exists[$ip] = 1 + [int]$exists[$ip] }
            }
        }
    }
    if (-not $short.Count) { return }
    $ips = @($short.Keys)
    foreach ($f in $Files) {
        if (-not $fmt.ContainsKey($f.FullName)) { continue }
        $ix = $fmt[$f.FullName]
        foreach ($h in @(Select-String -Path $f.FullName -Pattern $ips -SimpleMatch)) {
            $t = $h.Line.TrimEnd() -split ' '
            if ($h.Line.StartsWith('#') -or $t.Count -lt $ix[1]) { continue }
            $ip = $t[$t.Count - $ix[2]]
            if (-not ($short.ContainsKey($ip) -and $t[$t.Count - $ix[1]] -eq '206')) { continue }
            $tm = try { [datetime]::ParseExact("$($t[0]) $($t[1])", 'yyyy-MM-dd HH:mm:ss', $null) } catch { continue }
            foreach ($s404 in $short[$ip]) { $gap = ($tm - $s404).TotalSeconds; if ($gap -ge 0 -and $gap -le 3600) { $partial[$ip] = 1 + [int]$partial[$ip]; break } }
        }
    }
    foreach ($ip in $partial.Keys) { New-Object PSObject -Property @{ IP = $ip; ShortName404 = $short[$ip].Count; NameExists = [int]$exists[$ip]; Partial206 = $partial[$ip] } }
}

function Get-EventData($Event) {
    $h = @{}
    foreach ($n in ([xml]$Event.ToXml()).Event.EventData.Data) { $h[$n.Name] = $n.'#text' }
    $h
}

# Processes w3wp started during the window, from Security 4688 (needs process-creation auditing; the parent name exists
# from Server 2016) and Sysmon event 1. Unlike the live process list, this still shows commands that have finished.
function Get-W3wpChildHistory {
    $ms = [int64]((Get-Date) - $since).TotalMilliseconds
    $parents = @("$env:windir\System32\inetsrv\w3wp.exe", "$env:windir\SysWOW64\inetsrv\w3wp.exe") | ForEach-Object { $_; $_.ToUpper(); $_.ToLower() } | Sort-Object -Unique
    $sources = @(
        @{ Log = 'Security'; Id = 4688; Parent = 'ParentProcessName'; Image = 'NewProcessName'; Name = '4688' },
        @{ Log = 'Microsoft-Windows-Sysmon/Operational'; Id = 1; Parent = 'ParentImage'; Image = 'Image'; Name = 'Sysmon' })
    foreach ($s in $sources) {
        $avail = @(try { Get-WinEvent -FilterHashtable @{ LogName = $s.Log; Id = $s.Id } -MaxEvents 1 -ErrorAction Stop } catch { }).Count -gt 0
        $noParent = $s.Name -eq '4688' -and [Environment]::OSVersion.Version.Build -lt 14393
        $script:procAudit.Add("$($s.Name) $(if (-not $avail) { 'off' } elseif ($noParent) { 'on, but no parent name before Server 2016' } else { 'on' })")
        if (-not $avail) { continue }
        $pf = ($parents | ForEach-Object { "Data[@Name='$($s.Parent)']='$_'" }) -join ' or '
        $xp = "*[System[EventID=$($s.Id) and TimeCreated[timediff(@SystemTime) <= $ms]]] and *[EventData[$pf]]"
        foreach ($e in @(try { Get-WinEvent -LogName $s.Log -FilterXPath $xp -ErrorAction Stop } catch { })) {
            $dt = Get-EventData $e
            New-Object PSObject -Property @{
                Time    = $e.TimeCreated.ToUniversalTime().ToString('yyyy-MM-dd HH:mm:ss')
                Name    = [IO.Path]::GetFileName("$($dt[$s.Image])")
                Command = "$(if ($dt['CommandLine']) { $dt['CommandLine'] } else { $dt[$s.Image] })"
                Source  = $s.Name
            }
        }
    }
}

$fieldErrors = 0
$d = New-Object System.Collections.Generic.List[string]
$procAudit = New-Object System.Collections.Generic.List[string]

# Previous run, read before anything can fail so the catch block can preserve it
$prev = @{}
foreach ($n in 'nemesiisStatus', 'nemesiisExploitCount', 'nemesiisAttemptCount', 'nemesiisDetails') { $prev[$n] = Get-Field $n }
$prevScan = ''
if ($prev['nemesiisDetails'] -match 'Scanned (\d{4}-\d\d-\d\d \d\d:\d\d(:\d\d)?)Z') { $prevScan = $matches[1] }

try {
    # --- Platform
    $os  = Get-WmiObject Win32_OperatingSystem
    $cv  = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
    $role = if ($os.ProductType -eq 1) { 'Workstation' } else { 'Server' }
    $rel = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full' -ErrorAction SilentlyContinue).Release
    $net = switch ($rel) { { $_ -ge 533320 } { '4.8.1'; break } { $_ -ge 528040 } { '4.8'; break } { $_ -ge 461808 } { '4.7.2'; break }
                           { $_ -ge 461308 } { '4.7.1'; break } { $_ -ge 460798 } { '4.7'; break } { $_ -ge 394802 } { '4.6.2'; break }
                           { $_ } { '<4.6.2'; break } default { 'none' } }
    $d.Add("$role | $($os.Caption) build $($cv.CurrentBuild).$($cv.UBR) | .NET Framework $net ($rel)")

    # --- IIS / ASP.NET
    $w3 = Get-Service W3SVC -ErrorAction SilentlyContinue
    $iisVer = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\InetStp' -ErrorAction SilentlyContinue).VersionString
    $webadmin = @(Get-ChildItem "$env:windir\WinSxS" -Filter '*netfx4-aspnet_webadmin_*' -ErrorAction SilentlyContinue | Where-Object { $_.PSIsContainer })
    $wa = ($webadmin | ForEach-Object { if ($_.Name -match '_(\d+\.\d+\.\d+\.\d+)_') { $matches[1] } } | Sort-Object { [version]$_ } -Unique) -join ', '

    $logDirs = New-Object System.Collections.Generic.List[string]
    $logDirs.Add("$env:SystemDrive\inetpub\logs\LogFiles")
    $ahc = "$env:windir\System32\inetsrv\config\applicationHost.config"
    $net4Pools = 0; $net2Pools = 0; $siteCount = 0
    $appRoots = New-Object System.Collections.Generic.List[string]
    if (Test-Path $ahc) {
        [xml]$cfg = [IO.File]::ReadAllText($ahc)
        $sites = $cfg.configuration.'system.applicationHost'.sites
        $siteCount = @($sites.site).Count
        foreach ($s in @($sites.site)) { foreach ($app in @($s.application)) { foreach ($vd in @($app.virtualDirectory)) {
            if ($vd -and $vd.physicalPath) { $appRoots.Add([Environment]::ExpandEnvironmentVariables($vd.physicalPath).TrimEnd('\')) } } } }
        foreach ($dir in @($sites.siteDefaults.logFile.directory) + @(@($sites.site) | ForEach-Object { $_.logFile.directory })) {
            if ($dir) { $logDirs.Add([Environment]::ExpandEnvironmentVariables($dir)) }
        }
        $pools = $cfg.configuration.'system.applicationHost'.applicationPools
        # IIS treats a missing managedRuntimeVersion as the pool default, and a missing default as v4.0
        $defRt = if ($pools.applicationPoolDefaults -and $pools.applicationPoolDefaults.HasAttribute('managedRuntimeVersion')) { $pools.applicationPoolDefaults.managedRuntimeVersion } else { 'v4.0' }
        $net4Pools = @($pools.add | Where-Object { $(if ($_.HasAttribute('managedRuntimeVersion')) { $_.managedRuntimeVersion } else { $defRt }) -eq 'v4.0' }).Count
        $net2Pools = @($pools.add | Where-Object { $(if ($_.HasAttribute('managedRuntimeVersion')) { $_.managedRuntimeVersion } else { $defRt }) -eq 'v2.0' }).Count
    }
    if ($w3) { $d.Add("IIS $iisVer | W3SVC $($w3.Status) | sites $siteCount | .NET v4.0 app pools $net4Pools$(if ($net2Pools) { " | .NET v2.0 (3.5) app pools $net2Pools" })") } else { $d.Add('IIS: not installed') }
    $d.Add("aspnet_webadmin in WinSxS: $($webadmin.Count) $(if ($wa) { "($wa)" })")

    # --- Patch state. The fix ships as a .NET Framework update, separate from the Windows CU, so check System.Web.dll itself.
    $patchState = 'UNKNOWN'
    $sw = @("$env:windir\Microsoft.NET\Framework64\v4.0.30319\System.Web.dll", "$env:windir\Microsoft.NET\Framework\v4.0.30319\System.Web.dll") |
          Where-Object { Test-Path -ErrorAction SilentlyContinue -LiteralPath $_ } | Select-Object -First 1
    $swv = $null
    if ($sw -and ([Diagnostics.FileVersionInfo]::GetVersionInfo($sw).FileVersion -match '^(\d+\.\d+\.\d+\.\d+)')) { $swv = [version]$matches[1] }
    if ($swv) {
        $need = Get-FixedBuild $swv
        if ($swv -lt $need) {
            $patchState = 'NOT PATCHED'
            $d.Add("System.Web.dll $swv on disk (fixed from $need): UNPATCHED")
        } else {
            # Running worker processes keep the old assembly until they recycle; a pending reboot can still hold the new files back.
            $stale = New-Object System.Collections.Generic.List[string]
            foreach ($wp in @(Get-Process w3wp -ErrorAction SilentlyContinue)) {
                try {
                    foreach ($m in $wp.Modules) {
                        if ($m.ModuleName -eq 'System.Web.dll' -and $m.FileVersionInfo.FileVersion -match '^(\d+\.\d+\.\d+\.\d+)') {
                            $lv = [version]$matches[1]
                            if ($lv -lt (Get-FixedBuild $lv)) { $stale.Add("PID $($wp.Id) $lv") }
                        }
                    }
                } catch { }
            }
            $rebootPending = Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending'
            if ($stale.Count -or $rebootPending) { $patchState = 'RESTART NEEDED' } else { $patchState = 'PATCHED' }
            $d.Add("System.Web.dll $swv on disk (fixed from $need): patched on disk" +
                   $(if ($stale.Count) { " | w3wp still running old build: $($stale -join ', ')" }) +
                   $(if ($rebootPending) { ' | Windows reboot pending' }))
        }
    }

    # .NET 3.5 pools run System.Web 2.0.50727, patched separately with a per-OS fixed build
    $osBuild = [int]$cv.CurrentBuild
    if ($net2Pools) {
        $sw2 = @("$env:windir\Microsoft.NET\Framework64\v2.0.50727\System.Web.dll", "$env:windir\Microsoft.NET\Framework\v2.0.50727\System.Web.dll") |
               Where-Object { Test-Path -ErrorAction SilentlyContinue -LiteralPath $_ } | Select-Object -First 1
        $need2 = $fixed20ByOs[$osBuild]
        if ($sw2 -and $need2 -and ([Diagnostics.FileVersionInfo]::GetVersionInfo($sw2).FileVersion -match '^2\.0\.50727\.(\d+)')) {
            $rev2 = [int]$matches[1]
            $d.Add("System.Web.dll 2.0.50727.$rev2 (fixed from 2.0.50727.$need2): $(if ($rev2 -ge $need2) { 'patched on disk' } else { 'UNPATCHED' })")
            if ($rev2 -lt $need2) { $patchState = 'NOT PATCHED' }
        } elseif ($sw2) { $d.Add('System.Web.dll 2.0.50727: no fixed build known for this OS, check manually') }
    }
    # Microsoft lists no fix before Server 2016; Censys exploited 2012 R2 in a lab
    if ($osBuild -lt 14393 -and $patchState -ne 'PATCHED') { $patchState = 'NO FIX' }

    $patchField = Get-Field $patchFld
    # Only the two definite values count; anything else (EJ_I_TABELL etc.) leaves the state UNKNOWN
    if ($patchState -eq 'UNKNOWN') { if ($patchField -eq 'SARBAR_IIS') { $patchState = 'NOT PATCHED' } elseif ($patchField -eq 'PATCHAD') { $patchState = 'PATCHED' } }
    $fieldNote = if (-not $patchField) { 'empty' } elseif ($swv -and $patchField -match '^(SARBAR_IIS|PATCHAD)$' -and (($patchField -eq 'SARBAR_IIS') -ne ($patchState -ne 'PATCHED'))) { "$patchField (disagrees with file check, file check wins)" } else { $patchField }
    $d.Add("Patch state: $patchState | ${patchFld}: $fieldNote")
    $vulnerable = $w3 -and $patchState -ne 'PATCHED'

    # --- IIS logs
    $hits = @(); $files = @(); $bleed = @()
    if ($w3 -or (Test-Path "$env:SystemDrive\inetpub\logs\LogFiles")) {
        $files = @($logDirs | Sort-Object -Unique | Where-Object { Test-Path $_ } |
                   ForEach-Object { Get-ChildItem $_ -Recurse -Filter '*.log' -ErrorAction SilentlyContinue } |
                   Where-Object { -not $_.PSIsContainer -and $_.LastWriteTime -gt $since })
        $hits = @(Get-ExploitHits $files | Sort-Object Time)
        $bleed = @(Get-BleedClients $files | Sort-Object Partial206 -Descending)
        $d.Add("Logs scanned: $($files.Count) files in $(@($logDirs | Sort-Object -Unique | Where-Object { Test-Path $_ }).Count) dir(s)")
    }
    $ok   = @($hits | Where-Object { $_.Status -eq '200' })
    $okCmd = @($ok | Where-Object { $_.Kind -eq 'COMMAND' })
    $byStatus = ($hits | Group-Object Status | Sort-Object Name | ForEach-Object { "$($_.Name)=$($_.Count)" }) -join ' '
    $d.Add("Exploit requests: $($hits.Count) $(if ($hits) { "[$byStatus] first $($hits[0].Time) last $($hits[-1].Time) UTC" })")
    if ($ok) {
        $byKind = ($ok | Group-Object Kind | Sort-Object Name | ForEach-Object { "$($_.Name)=$($_.Count)" }) -join ' '
        $d.Add("SUCCESSFUL (HTTP 200, code most likely ran): $($ok.Count) [$byKind]")
        $ok | Sort-Object Time | Select-Object -Last 15 | ForEach-Object { $d.Add("  $($_.Time) UTC  $($_.IP)  $($_.Kind)  $($_.File)") }
    }
    $err500 = @($hits | Where-Object { $_.Status -eq '500' })
    if ($err500) {
        $d.Add("HTTP 500 on exploit requests: $($err500.Count) (reached ASP.NET; compare these times with EDR)")
        $err500 | Select-Object -Last 10 | ForEach-Object { $d.Add("  $($_.Time) UTC  $($_.IP)  $($_.Kind)  $($_.File)") }
    }
    if ($hits) { $d.Add('Top sources: ' + (($hits | Group-Object IP | Sort-Object Count -Descending | Select-Object -First 8 | ForEach-Object { "$($_.Name)($($_.Count))" }) -join ' ')) }

    # --- ASP.NET errors that mention the exploit path (catches attempts when logs rolled or logging is off)
    # Get-WinEvent throws "The parameter is incorrect" past -ErrorAction when the ASP.NET provider is not registered
    $aspEv = @(try { Get-WinEvent -FilterHashtable @{LogName = 'Application'; ProviderName = 'ASP.NET 4.0.30319.0'; StartTime = $since } -ErrorAction Stop |
               Where-Object { $_.Message -match 'aspnet_webadmin|WebAdminFiles|NEMESIIS|WinSxS' } } catch { })
    # The "leading .." exception is raised after the page was compiled and instantiated, and a static constructor (.cctor) of a
    # WinSxS page in the stack means injected code ran (Searchlight, Unit 42). A failed compile produces no assembly, so injected
    # code cannot have run; request-validation rejections never reach the page. Anything else is unexplained.
    $execRx = 'leading \.\. to exit above the top directory|\.cctor'
    $compRx = 'HttpCompileException|HttpParseException|error (CS|BC)\d{4}'
    $rejRx  = 'potentially dangerous|HttpRequestValidationException'
    $aspExec = @($aspEv | Where-Object { $_.Message -match $execRx })
    $aspCompile = @($aspEv | Where-Object { $_.Message -notmatch $execRx -and $_.Message -match $compRx })
    $aspRejected = @($aspEv | Where-Object { $_.Message -notmatch $execRx -and $_.Message -match $rejRx })
    $aspOther = @($aspEv | Where-Object { $_.Message -notmatch "$execRx|$compRx|$rejRx" })
    if ($aspEv) { $d.Add("ASP.NET events mentioning exploit path: $($aspEv.Count) [page ran $($aspExec.Count), compile errors $($aspCompile.Count), rejected by validation $($aspRejected.Count), other $($aspOther.Count)], last $($aspEv[0].TimeCreated.ToUniversalTime().ToString('yyyy-MM-dd HH:mm'))Z") }

    # --- HTTPERR: requests http.sys rejected before IIS (e.g. path segments over 260 characters). These never ran.
    $httpErr = @(Get-ChildItem "$env:windir\System32\LogFiles\HTTPERR" -Filter '*.log' -ErrorAction SilentlyContinue |
                 Where-Object { -not $_.PSIsContainer -and $_.LastWriteTime -gt $since } |
                 ForEach-Object { Select-String -Path $_.FullName -Pattern $exploitRegex -Encoding UTF8 } |
                 Where-Object { $_.Line -notmatch '^#' -and ($_.Line.Substring(0, [math]::Min(10, $_.Line.Length)) -ge $attackDay -or $_.Line -match $strongRegex) })
    if ($httpErr) { $d.Add("HTTPERR exploit-shaped requests rejected by http.sys: $($httpErr.Count) (did not reach IIS)") }

    # --- IIS2Bleed: leaked web.config (machineKey, connection strings) needs no NemesIIS attempt at all
    if ($bleed) {
        $d.Add("IIS2BLEED PATTERN (404 on 8.3 short name, then 206 to the same client): $($bleed.Count) client(s); web.config may have leaked")
        $d.Add('  ' + (($bleed | Select-Object -First 8 | ForEach-Object { "$($_.IP)(404=$($_.ShortName404) name-exists=$($_.NameExists) 206=$($_.Partial206))" }) -join ' '))
    }
    # Rotation targets and config that weakens the patch. Key values are never printed; auto-generated keys live in the registry.
    $fwConfigs = 'Framework64', 'Framework' | ForEach-Object { "$env:windir\Microsoft.NET\$_\v4.0.30319\Config\web.config"; "$env:windir\Microsoft.NET\$_\v4.0.30319\Config\machine.config" }
    $explicitKey = New-Object System.Collections.Generic.List[string]; $encryptedKey = 0
    $compatOn = New-Object System.Collections.Generic.List[string]; $shortNamed = 0; $runAllMods = 0; $pwConn = 0
    $otherSecret = New-Object System.Collections.Generic.List[string]
    $fso = try { New-Object -ComObject Scripting.FileSystemObject } catch { $null }
    foreach ($cf in @(@($appRoots | Sort-Object -Unique | ForEach-Object { "$_\web.config" }) + $fwConfigs)) {
        if (-not (Test-Path -ErrorAction SilentlyContinue -LiteralPath $cf)) { continue }
        $txt = try { [IO.File]::ReadAllText($cf) } catch { '' }
        if (-not $txt) { continue }
        # A machineKey kept in another file (configSource) counts as this file's
        if ($txt -match '<machineKey[^>]*configSource\s*=\s*"([^"]+)"') { $inc = Join-Path (Split-Path $cf) $Matches[1]; $txt += try { [IO.File]::ReadAllText($inc) } catch { '' } }
        if ($txt -match '<machineKey[^>]*validationKey\s*=\s*"(?!AutoGenerate)[0-9A-Fa-f]{16,}') { $explicitKey.Add($cf) }
        elseif ($txt -match '<machineKey[^>]*configProtectionProvider') { $encryptedKey++ }
        foreach ($sw in $compatSwitches) { if ($txt -match ([regex]::Escape($sw) + '"?\s*(=|value\s*=\s*")\s*true')) { $compatOn.Add("$sw in $cf") } }
        if ($cf -like '*\web.config' -and $fwConfigs -notcontains $cf) {
            # IIS2Bleed reaches web.config only through its 8.3 name, and not when every request goes through managed modules
            if ($fso) { try { if ($fso.GetFile($cf).ShortName -match '~\d') { $shortNamed++ } } catch { } }
            if ($txt -match 'runAllManagedModulesForAllRequests\s*=\s*"true"') { $runAllMods++ }
            $pwConn += [regex]::Matches($txt, '(?i)connectionString\s*=\s*"[^"]*\b(password|pwd)\s*=').Count
            # Other secrets IIS2Bleed or injected code could read. Names only, never values.
            # Settings about secrets (PasswordChangeEnabled, TokenLifetime, CredentialType) hold flags, numbers and names, not secrets
            foreach ($m in [regex]::Matches($txt, '(?i)<add\s+key\s*=\s*"([^"]*(secret|passw|pwd|token|api.?key|access.?key|client.?key|private.?key|credential|(?<![a-z])sas(?![a-su-z]))[^"]*)"\s+value\s*=\s*"(?<val>[^"]+)"')) {
                if ($m.Groups[1].Value -match '(?i)(Enabled|Lifetime|Minutes|Seconds|Timeout|Timout|Type|Source|Status|Mode|Length|Count|Expir\w*|Url|Path|File|Assembly|Cookie)$') { continue }
                if ($m.Groups['val'].Value -match '^(?i)(true|false|yes|no|none|\d+)$') { continue }
                $otherSecret.Add("appSetting '$($m.Groups[1].Value)'")
            }
            foreach ($m in [regex]::Matches($txt, '(?i)\b(AccountKey|SharedAccessKey|SharedSecret)\s*=|(\?|&amp;|&)sig=')) { $otherSecret.Add("$($m.Groups[1].Value -replace '^$', 'SAS signature') in a value") }
            if ($txt -match '(?i)<network\b[^>]*\bpassword\s*=\s*"[^"]+"') { $otherSecret.Add('SMTP password (mailSettings)') }
            if ($txt -match '(?i)<identity\b[^>]*\bpassword\s*=\s*"[^"]+"') { $otherSecret.Add('impersonation account password (identity)') }
            if ($txt -match '(?i)<(appSettings|connectionStrings)\b[^>]*configProtectionProvider') { $otherSecret.Add('encrypted section (check by hand)') }
        }
    }
    $d.Add("Secrets in web.config (names only): connection strings with a password $pwConn | other $($otherSecret.Count)$(if ($otherSecret.Count) { ' - ' + (($otherSecret | Group-Object | ForEach-Object { if ($_.Count -gt 1) { "$($_.Name) x$($_.Count)" } else { $_.Name } } | Select-Object -First 10) -join ', ') })")
    $d.Add("Explicit machineKey: $($explicitKey.Count) config file(s)$(if ($encryptedKey) { ", encrypted: $encryptedKey" })$(if ($explicitKey.Count) { ' - ' + (($explicitKey | Select-Object -First 5) -join ', ') })")
    if ($compatOn.Count) { $d.Add("PATCH WEAKENED - compatibility switch set to true: " + (($compatOn | Select-Object -First 5) -join '; ')) }

    # --- IIS2Bleed exposure. A missing EnableHttp* value means enabled (ionsec); sslFlags 4 disables HTTP/2 on a binding.
    $httpPar = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\HTTP\Parameters' -ErrorAction SilentlyContinue
    $h2 = -not ($httpPar -and $httpPar.EnableHttp2Tls -eq 0)
    $httpsBind = 0; $h2Off = 0
    if ($cfg) {
        foreach ($b in @(@($sites.site) | ForEach-Object { @($_.bindings.binding) }) | Where-Object { $_ -and $_.protocol -eq 'https' }) {
            $httpsBind++
            if ($b.HasAttribute('sslFlags') -and ([int]$b.sslFlags -band 4)) { $h2Off++ }
        }
    }
    $crash3B = @(try { Get-WinEvent -FilterHashtable @{ LogName = 'System'; ProviderName = 'Microsoft-Windows-WER-SystemErrorReporting'; Id = 1001; StartTime = $since } -ErrorAction Stop |
                Where-Object { $_.Message -match '0x0000003b|0x000000000000003b' } } catch { })
    if ($w3) { $d.Add("IIS2Bleed exposure: HTTP/2 over TLS $(if ($h2) { 'on' } else { 'off' }) | HTTPS bindings $httpsBind (HTTP/2 disabled on $h2Off) | web.config with 8.3 name $shortNamed | runAllManagedModules=true $runAllMods$(if ($crash3B) { " | bugcheck 0x3B crashes: $($crash3B.Count)" })") }

    # --- Host IOCs
    $ioc = New-Object System.Collections.Generic.List[string]
    foreach ($p in $iocPaths) { if (Test-Path -ErrorAction SilentlyContinue -LiteralPath $p) { $ioc.Add("$p (created $((Get-Item -LiteralPath $p -Force).CreationTimeUtc.ToString('yyyy-MM-dd HH:mm'))Z)") } }
    # Temp folders an app pool can write to: Windows\Temp, every profile (pools with a loaded profile), NetworkService, LocalService
    $tempDirs = @("$env:windir\Temp", "$env:windir\ServiceProfiles\NetworkService\AppData\Local\Temp", "$env:windir\ServiceProfiles\LocalService\AppData\Local\Temp") +
                @(Get-ChildItem "$env:SystemDrive\Users" -Force -ErrorAction SilentlyContinue | Where-Object { $_.PSIsContainer } | ForEach-Object { "$($_.FullName)\AppData\Local\Temp" })
    $tempDirs = @($tempDirs | Where-Object { Test-Path -ErrorAction SilentlyContinue -LiteralPath $_ })
    $toHash = New-Object System.Collections.Generic.List[System.IO.FileInfo]
    foreach ($td in $tempDirs) {
        foreach ($f in @(Get-ChildItem -LiteralPath $td -Force -ErrorAction SilentlyContinue | Where-Object { -not $_.PSIsContainer -and $_.LastWriteTime -gt $attackStart })) {
            $when = $f.LastWriteTimeUtc.ToString('yyyy-MM-dd HH:mm')
            if ($f.Name -match $tempIocName) { $ioc.Add("$($f.FullName) (written ${when}Z)") }
            # Acronis: payload tmp*.tmp of exactly 1,629,184 bytes; Field Effect: whoami output in KB<digits>.tmp, %TEMP%\o with ENDNMSS
            elseif ($f.Name -match '^tmp[0-9A-F]+\.tmp$' -and $f.Length -eq 1629184) { $ioc.Add("$($f.FullName) 1629184 bytes (written ${when}Z)") }
            elseif ($f.Name -match '^KB\d+\.tmp$' -and $f.Length -lt 512 -and ((Get-Content -LiteralPath $f.FullName -TotalCount 2) -join ' ') -match '\\') { $ioc.Add("$($f.FullName) looks like whoami output (written ${when}Z)") }
            elseif ($f.Name -eq 'o' -and $f.Length -lt 1MB -and (Select-String -Path $f.FullName -Pattern 'ENDNMSS' -SimpleMatch -Quiet)) { $ioc.Add("$($f.FullName) command output with ENDNMSS (written ${when}Z)") }
            if ($f.Extension -match '^\.(exe|dll|ps1|tmp|b64|cs|gz|json|bat|cmd)$' -and $f.Length -lt 20MB) { $toHash.Add($f) }
        }
        # Zoom side-load: zoom.exe next to WINMM.dll in a %TEMP%\W<digits> folder
        Get-ChildItem -LiteralPath $td -Force -ErrorAction SilentlyContinue | Where-Object { $_.PSIsContainer -and $_.Name -match '^W\d+$' } |
            Where-Object { Test-Path -LiteralPath "$($_.FullName)\WINMM.dll" } | ForEach-Object { $ioc.Add("$($_.FullName)\WINMM.dll (zoom.exe side-load folder)") }
    }
    foreach ($f in @(Get-ChildItem -LiteralPath $env:ProgramData -Force -ErrorAction SilentlyContinue | Where-Object { -not $_.PSIsContainer -and $_.LastWriteTime -gt $attackStart -and $_.Length -lt 20MB })) { $toHash.Add($f) }
    # Get-FileHash is missing on PowerShell 2.0
    $sha = [Security.Cryptography.SHA256]::Create()
    foreach ($f in $toHash) {
        $hx = try { $st = [IO.File]::OpenRead($f.FullName); try { ([BitConverter]::ToString($sha.ComputeHash($st)) -replace '-', '').ToLower() } finally { $st.Close() } } catch { '' }
        if ($hx -and $iocHashes -contains $hx) { $ioc.Add("known sample $($f.FullName) sha256 $hx") }
    }
    # Only an exploit compiles a WinSxS page: generated source and .compiled files in Temporary ASP.NET Files name that path
    $tmpAsp = @("$env:windir\Microsoft.NET\Framework64\v4.0.30319\Temporary ASP.NET Files", "$env:windir\Microsoft.NET\Framework\v4.0.30319\Temporary ASP.NET Files") |
              Where-Object { Test-Path -ErrorAction SilentlyContinue -LiteralPath $_ }
    if ($tmpAsp) {
        $gen = @($tmpAsp | ForEach-Object { Get-ChildItem $_ -Recurse -Include '*.vb', '*.cs', '*.compiled', '*.cmdline' -Force -ErrorAction SilentlyContinue } |
                 Where-Object { -not $_.PSIsContainer -and $_.LastWriteTime -gt $since -and $_.Length -lt 5MB })
        $genHits = @($gen | Where-Object { Select-String -Path $_.FullName -Pattern 'WinSxS' -SimpleMatch -Quiet })
        if ($genHits) { $ioc.Add("Temporary ASP.NET Files compiled from a WinSxS page: $($genHits.Count) file(s), latest $(($genHits | Sort-Object LastWriteTime)[-1].FullName)") }
    }
    $procs = @(Get-WmiObject Win32_Process)
    $procs | Where-Object { $_.ExecutablePath -match '\\Windows\\Temp\\' -and $_.Name -match 'python|cmd|powershell|wscript|cscript|mshta|rundll32' } |
        ForEach-Object { $ioc.Add("running from Windows\Temp: PID $($_.ProcessId) $($_.ExecutablePath)") }
    $procs | Where-Object { $_.Name -match $shellNames } | ForEach-Object {
        $ppid = $_.ParentProcessId
        $par = $procs | Where-Object { $_.ProcessId -eq $ppid } | Select-Object -First 1
        if ($par -and $par.Name -eq 'w3wp.exe') { $ioc.Add("child of w3wp: PID $($_.ProcessId) $($_.CommandLine)") } }
    # Get-NetTCPConnection is missing on Server 2008 R2 / Windows 7; fall back to netstat there
    $conns = if (Get-Command Get-NetTCPConnection -ErrorAction SilentlyContinue) { Get-NetTCPConnection -ErrorAction SilentlyContinue } else {
        netstat -ano | Select-String '^\s*TCP' | ForEach-Object { $c = ($_.Line.Trim() -split '\s+'); New-Object PSObject -Property @{RemoteAddress = ($c[2] -replace ':\d+$', ''); RemotePort = ($c[2] -replace '^.*:', ''); State = $c[3]; OwningProcess = [int]$c[4]} } }
    $conns | Where-Object { $iocIPs -contains $_.RemoteAddress } |
        ForEach-Object { $ioc.Add("connection to IOC IP $($_.RemoteAddress):$($_.RemotePort) $($_.State) from $((Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue).Path)") }
    # Windows PowerShell event 400 keeps the full command line; the stage-2 loader was an encoded DownloadString
    $psEv = @(try { Get-WinEvent -FilterHashtable @{LogName = 'Windows PowerShell'; Id = 400; StartTime = $since } -ErrorAction Stop } catch { })
    $psEv | ForEach-Object {
        $cmd = ($_.Message -split "`n" | Where-Object { $_ -match 'HostApplication=' }) -replace '^\s*HostApplication=', ''
        $plain = $cmd
        if ($cmd -match '-e(nc|ncodedcommand)?\s+([A-Za-z0-9+/=]{20,})') { try { $plain = [Text.Encoding]::Unicode.GetString([Convert]::FromBase64String($matches[2])) } catch {} }
        if ($plain -match 'DownloadString|DownloadFile|Invoke-WebRequest|iwr |Start-BitsTransfer' -and ($plain -match ($iocIPs -join '|' -replace '\.', '\.') -or $plain -match 'https?://\d{1,3}(\.\d{1,3}){3}')) {
            $ioc.Add("download cradle $($_.TimeCreated.ToUniversalTime().ToString('yyyy-MM-dd HH:mm'))Z: $($plain.Substring(0, [math]::Min(200, $plain.Length)))") } }
    # Review items are leads, not proof: they go in the details but leave the verdict alone
    $review = New-Object System.Collections.Generic.List[string]

    # Web roots: keyed webshells by name, plus any page created since exploitation began (deployments show up here too)
    # Field Effect saw write tests under the Essentials dashboard site too
    $roots = @(@($appRoots) + "$env:SystemDrive\inetpub\wwwroot" + "$env:ProgramFiles\Windows Server\Bin\WebApps\Site" | Sort-Object -Unique | Where-Object { Test-Path -ErrorAction SilentlyContinue -LiteralPath $_ })
    $newPages = New-Object System.Collections.Generic.List[string]
    foreach ($r in $roots) {
        foreach ($p in @(Get-ChildItem -LiteralPath $r -Recurse -Force -ErrorAction SilentlyContinue | Where-Object { -not $_.PSIsContainer })) {
            if ($p.Name -match $webRootIocName) { $ioc.Add("web root file $($p.FullName) (created $($p.CreationTimeUtc.ToString('yyyy-MM-dd HH:mm'))Z)") }
            elseif ($p.Extension -match '^\.(aspx|ashx|asmx|asp|cshtml|svc)$' -and $p.CreationTime -gt $attackStart) { $newPages.Add("$($p.FullName) ($($p.CreationTimeUtc.ToString('yyyy-MM-dd HH:mm'))Z)") }
        }
    }
    if ($newPages.Count) { $review.Add("pages created in web roots since $($attackStart.ToString('yyyy-MM-dd')): $($newPages.Count) - " + (($newPages | Select-Object -First 10) -join '; ')) }

    # Scheduled tasks: the lookalike Edge task is an IOC; other tasks written since exploitation began that run scripts are leads
    $taskDir = "$env:windir\System32\Tasks"
    foreach ($t in @(Get-ChildItem -LiteralPath $taskDir -Recurse -Force -ErrorAction SilentlyContinue | Where-Object { -not $_.PSIsContainer })) {
        $isIoc = $t.Name -match $taskIocName
        if (-not $isIoc -and $t.LastWriteTime -le $attackStart) { continue }
        $x = try { [IO.File]::ReadAllText($t.FullName) } catch { '' }
        $cmdLine = if ($x -match '<Command>([^<]+)</Command>') { $matches[1] + $(if ($x -match '<Arguments>([^<]+)</Arguments>') { ' ' + $matches[1] } else { '' }) } else { '' }
        # The command goes with the name: WinUpdate and friends are generic enough to need a human look
        if ($isIoc) { $ioc.Add("scheduled task $($t.FullName.Substring($taskDir.Length)) (written $($t.LastWriteTimeUtc.ToString('yyyy-MM-dd HH:mm'))Z): $($cmdLine.Substring(0, [math]::Min(150, $cmdLine.Length)))"); continue }
        if ($cmdLine) {
            if ($cmdLine -match '(?i)\\Temp\\|\\AppData\\|pythonw?\.exe|mshta|wscript|cscript|\.(cmd|bat|vbs|ps1)\b|-e(nc|ncodedcommand)?\s+[A-Za-z0-9+/=]{20}|DownloadString') {
                $review.Add("task written $($t.LastWriteTimeUtc.ToString('yyyy-MM-dd HH:mm'))Z $($t.FullName.Substring($taskDir.Length)): $($cmdLine.Substring(0, [math]::Min(150, $cmdLine.Length)))") }
        }
    }

    # Startup folders: all users, every profile (app pool identities have their own), and SYSTEM's
    $startupDirs = @("$env:ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp",
                     "$env:windir\System32\config\systemprofile\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup") +
                   @(Get-ChildItem "$env:SystemDrive\Users" -Force -ErrorAction SilentlyContinue | Where-Object { $_.PSIsContainer } |
                     ForEach-Object { "$($_.FullName)\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup" })
    foreach ($sd in $startupDirs) {
        foreach ($sf in @(Get-ChildItem -LiteralPath $sd -Force -ErrorAction SilentlyContinue | Where-Object { -not $_.PSIsContainer })) {
            if ($sf.Name -match $startupIoc) { $ioc.Add("startup file $($sf.FullName) (written $($sf.LastWriteTimeUtc.ToString('yyyy-MM-dd HH:mm'))Z)") }
            elseif ($sf.LastWriteTime -gt $attackStart -and $sf.Name -ne 'desktop.ini') { $review.Add("startup file $($sf.FullName) (written $($sf.LastWriteTimeUtc.ToString('yyyy-MM-dd HH:mm'))Z)") }
        }
    }

    # Defender exclusions the attackers add for their miner and staging folders
    foreach ($k in 'HKLM:\SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths', 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender\Exclusions\Paths') {
        $ex = Get-Item -LiteralPath $k -ErrorAction SilentlyContinue
        if ($ex) { $ex.GetValueNames() | Where-Object { $_ -match $exclusionIoc } | ForEach-Object { $ioc.Add("Defender exclusion $_") } }
    }

    # Run keys (HKLM and every loaded user hive) and the local accounts Acronis saw created
    $runKeys = @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run') +
               @(Get-ChildItem 'Registry::HKEY_USERS' -ErrorAction SilentlyContinue | ForEach-Object { "Registry::$($_.Name)\Software\Microsoft\Windows\CurrentVersion\Run" })
    foreach ($rk in $runKeys) {
        $k = Get-Item -LiteralPath $rk -ErrorAction SilentlyContinue
        if ($k) { $k.GetValueNames() | Where-Object { $_ -match $runValueIoc } | ForEach-Object { $ioc.Add("Run value $_ in $rk = $($k.GetValue($_))") } }
    }
    # Domain controllers list the whole domain through the WinNT provider, so only member servers are checked
    if ($os.ProductType -ne 2) {
        try { ([ADSI]"WinNT://$env:COMPUTERNAME").Children | Where-Object { $_.SchemaClassName -eq 'User' -and "$($_.Name)" -match $accountIoc } |
              ForEach-Object { $ioc.Add("local account $($_.Name)") } } catch { }
    }

    # Defender detections since exploitation began: webshells, potato tools, miners and C2 implants are IOCs, the rest leads
    $mpEv = @(try { Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-Windows Defender/Operational'; Id = 1116, 1117; StartTime = $attackStart } -ErrorAction Stop } catch { })
    $mpSeen = @{}
    foreach ($e in $mpEv) {
        $dt = Get-EventData $e
        $name = "$($dt['Threat Name'])"; $path = "$($dt['Path'])"
        if (-not $name -or $mpSeen.ContainsKey("$name|$path")) { continue }
        $mpSeen["$name|$path"] = 1
        $line = "Defender $name at $($e.TimeCreated.ToUniversalTime().ToString('yyyy-MM-dd HH:mm'))Z: $($path.Substring(0, [math]::Min(150, $path.Length)))"
        if ($name -match $defenderIoc -or $path -match '(?i)inetpub|Temporary ASP\.NET|\\Windows\\Temp\\|w3wp') { $ioc.Add($line) } else { $review.Add($line) }
    }

    # DNS cache: what the server resolved recently (Get-DnsClientCache is missing before Server 2012)
    if (Get-Command Get-DnsClientCache -ErrorAction SilentlyContinue) {
        foreach ($n in @(Get-DnsClientCache -ErrorAction SilentlyContinue | ForEach-Object { $_.Entry } | Sort-Object -Unique)) {
            if ($n -match $iocDomains) { $ioc.Add("DNS cache: $n") } elseif ($n -match $reviewDomains) { $review.Add("DNS cache: $n") }
        }
    }

    # PowerShell logs suspicious script blocks as 4104 warnings by default, so loaders show up even without logging policy.
    # This detector and other RMM scripts contain the same IOC strings and get logged too: skip every part of a script block
    # that names one of this toolkit's scripts or runs from the NinjaOne or toolkit folder (large blocks are split over several events).
    # IIS2heal's scripts (axoncs) carry the same strings: its wrapper saves each step as %windir%\Temp\IISSecure\<step>.ps1.
    $sbEv = @(try { Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-PowerShell/Operational'; Id = 4104; Level = 3; StartTime = $attackStart } -ErrorAction Stop } catch { })
    $ipRx = ($iocIPs | ForEach-Object { [regex]::Escape($_) }) -join '|'
    $sbParts = @($sbEv | ForEach-Object { $dt = Get-EventData $_; New-Object PSObject -Property @{ Id = "$($dt['ScriptBlockId'])"; Path = "$($dt['Path'])"; Text = "$($dt['ScriptBlockText'])"; Time = $_.TimeCreated } })
    $ownIds = @{}
    $sbParts | Where-Object { $_.Text -match 'Detect-Nemesiis|Investigate-NemesiisHost|Rotate-IISMachineKey|Nemesiis-Tool|nemesiisDetails' -or $_.Path -match '(?i)NinjaRMMAgent|\\Dizparc-Nemesiis\\|\\Windows\\Temp\\IISSecure\\(FixNemesIIS|CheckBleed|FixBleed|CheckBypass|FixBypass|RotateKeys|Hunt)\.ps1$|\\(Secure-IISServer|Rotate-IISMachineKey|Find-IISCompromise)\.ps1$' } | ForEach-Object { $ownIds[$_.Id] = 1 }
    foreach ($sb in ($sbParts | Where-Object { -not $ownIds.ContainsKey($_.Id) })) {
        if ($sb.Text -match $ipRx -or $sb.Text -match $iocDomains -or $sb.Text -match 'EdgeComponentStaging|Invoke-ConPtyShell|AutoGenKeys|\[char\]47') {
            $first = (($sb.Text -split "`r?`n" | Where-Object { $_.Trim() } | Select-Object -First 3) -join ' ') -replace '\s+', ' '
            $ioc.Add("PowerShell 4104 $($sb.Time.ToUniversalTime().ToString('yyyy-MM-dd HH:mm'))Z$(if ($sb.Path) { " $($sb.Path)" }): $($first.Substring(0, [math]::Min(200, $first.Length)))")
        }
    }

    # Process history: shells and discovery tools under w3wp are IOCs, anything else w3wp started is a lead.
    # A compiler started by w3wp within 15 s of an exploit request means the attempt reached compilation (not that it ran).
    $allChildren = @(Get-W3wpChildHistory | Where-Object { $_.Name -notmatch $benignChildren } | Sort-Object Time)
    $children = @($allChildren | Where-Object { $_.Name -notmatch $compilers })
    $hitTimes = @($hits | ForEach-Object { try { [datetime]::ParseExact($_.Time, 'yyyy-MM-dd HH:mm:ss', $null) } catch { } })
    $compileAtHit = @($allChildren | Where-Object { $_.Name -match $compilers } | Where-Object {
        $ct = [datetime]::ParseExact($_.Time, 'yyyy-MM-dd HH:mm:ss', $null)
        @($hitTimes | Where-Object { [math]::Abs(($ct - $_).TotalSeconds) -le 15 }).Count -gt 0 })
    $d.Add("Process history: $($procAudit -join ', ') | w3wp children in window: $($children.Count) | compiler runs at exploit times: $($compileAtHit.Count)")
    foreach ($c in ($children | Where-Object { $_.Name -match $shellNames } | Select-Object -Last 10)) {
        $ioc.Add("w3wp started $($c.Name) at $($c.Time) UTC ($($c.Source)): $($c.Command.Substring(0, [math]::Min(200, $c.Command.Length)))") }
    $keyTheft = @($children | Where-Object { $_.Command -match $keyTheftPattern })
    if ($keyTheft) { $d.Add("KEY THEFT: $($keyTheft.Count) w3wp child command(s) read machineKey/AutoGenKeys - rotate keys even after patching") }
    $otherChildren = @($children | Where-Object { $_.Name -notmatch $shellNames })
    if ($otherChildren) { $review.Add("other processes started by w3wp: " + (($otherChildren | Group-Object Name | Sort-Object Count -Descending | Select-Object -First 8 | ForEach-Object { "$($_.Name)($($_.Count))" }) -join ' ')) }

    if ($aspExec) { $ioc.Add("ASP.NET logged a WinSxS page running ('leading ..' exception or static constructor): $($aspExec.Count) event(s), last $($aspExec[0].TimeCreated.ToUniversalTime().ToString('yyyy-MM-dd HH:mm'))Z") }
    if ($ioc) { $d.Add('HOST IOC:'); $ioc | ForEach-Object { $d.Add("  $_") } }
    if ($review.Count) { $d.Add('REVIEW (leads, not proof):'); $review | ForEach-Object { $d.Add("  $_") } }

    # --- Verdict
    $why = if ($ioc) { 'attacker files or activity on host' } elseif ($okCmd) { "commands executed ($($okCmd.Count))" }
           elseif ($ok) { 'code executed, probes only' }
           elseif ($compileAtHit) { "compiler ran at $($compileAtHit.Count) exploit times, execution not ruled out - check EDR" }
           elseif ($err500 -and ($aspOther -or -not $aspCompile)) { "HTTP 500 on $($err500.Count) attempts, execution not ruled out - check EDR" }
           elseif ($err500) { 'no evidence of execution (500s were compile errors)' }
           else { 'no evidence of execution' }
    $kind =
        if ($ok -or $ioc)                    { if ($vulnerable) { 'CompromisedOpen' } else { 'CompromisedClosed' } }
        elseif (($hits -or $aspEv) -and $vulnerable) { 'AttackedUnpatched' }
        elseif ($hits -or $aspEv)            { 'AttackedPatched' }
        elseif (-not $w3)                    { 'NoIis' }
        elseif ($vulnerable)                 { 'Unpatched' }
        else                                 { 'Patched' }
    $status = Get-StatusText $kind $patchState $why
    # Suffix rather than a new number, so existing groups and conditions keep matching
    if ($bleed) { $status += ' | IIS2BLEED PATTERN' }
    $last = if ($ok) { ($ok | Sort-Object Time)[-1].Time } elseif ($hits) { $hits[-1].Time } else { '' }

    # --- Machine key advice for Rotate-IISMachineKey.ps1, which only acts on ROTATE. Its marker is local time.
    $rotatedUtc = ''
    $rk = Get-ItemProperty 'HKLM:\SOFTWARE\Axon\IISKeyRotate' -ErrorAction SilentlyContinue
    if ($rk.RotatedAt) { try { $rotatedUtc = ([datetime]::ParseExact($rk.RotatedAt, 'yyyy-MM-dd HH:mm', $null)).ToUniversalTime().ToString('yyyy-MM-dd HH:mm') } catch { } }
    $cfgSecrets = "$pwConn password(s) + $($otherSecret.Count) other secret(s) in web.config"
    $secrets = "$(if ($explicitKey.Count) { "$($explicitKey.Count) explicit key(s)" } else { 'auto-generated keys' }), $cfgSecrets"
    $keyAdvice =
        if (-not $w3) { 'n/a - IIS not installed' }
        elseif ($kind -like 'Compromised*') { "ROTATE ALL - code ran: machine keys, $cfgSecrets and every secret the app pool could read; consider rebuild" }
        elseif ($bleed) { "ROTATE - IIS2Bleed leak: machine keys + $cfgSecrets" }
        elseif ($kind -like 'Attacked*') { "ROTATE - attacked: machine keys ($secrets)" }
        elseif ($explicitKey.Count -or $pwConn -or $otherSecret.Count) { "OPTIONAL - no attempts seen; $secrets (CISA: rotate on internet-facing servers)" }
        else { 'NOT NEEDED - no attempts seen, no keys, passwords or other secrets in web.config' }
    # A key written into web.config may be shared by a web farm, so a person checks before Rotate-IISMachineKey runs
    if ($explicitKey.Count -and $keyAdvice -match '^ROTATE') { $keyAdvice = $keyAdvice -replace '^(ROTATE( ALL)?) - ', '$1 MANUAL (key in web.config: check for web farm) - ' }
    # A key rotated while the hole is open can be read again, so the patch comes first
    if ($keyAdvice -match '^(ROTATE|OPTIONAL)') {
        if ($patchState -eq 'NO FIX') { $keyAdvice = "NO FIX FOR THIS OS - isolate or retire, then $keyAdvice" }
        elseif ($vulnerable) { $keyAdvice = "PATCH FIRST ($patchState), then $keyAdvice" }
        elseif ($rotatedUtc -and -not ($ok | Where-Object { $_.Time -gt $rotatedUtc })) {
            $keyAdvice = "DONE ${rotatedUtc}Z (no successful exploit since) - was: $keyAdvice"
        }
    }
    # Ninja Text fields take under 200 characters; reports have failed on values at that limit
    if ($keyAdvice.Length -gt 150) { $keyAdvice = $keyAdvice.Substring(0, 147) + '...' }
    $d.Insert(0, "Machine keys: $keyAdvice")

    # --- What moved since the previous run. Log times and the scan stamp are both UTC 'yyyy-MM-dd HH:mm[:ss]', so string order is time order.
    $changes = New-Object System.Collections.Generic.List[string]
    if (-not $prevScan) { $changes.Add('first run on this device') }
    else {
        $newOk   = @($ok   | Where-Object { $_.Time -gt $prevScan })
        $newHits = @($hits | Where-Object { $_.Time -gt $prevScan })
        if ($newOk)   { $changes.Add("NEW SUCCESSFUL EXPLOITS: $($newOk.Count) (commands $(@($newOk | Where-Object { $_.Kind -eq 'COMMAND' }).Count)) from $((($newOk | Select-Object -ExpandProperty IP -Unique) -join ', '))") }
        if ($newHits) { $changes.Add("new attempts: $($newHits.Count)") }
    }
    if ($prev['nemesiisStatus'] -and $prev['nemesiisStatus'] -ne $status) { $changes.Add("status: '$($prev['nemesiisStatus'])' -> '$status'") }
    $changed = $changes.Count -gt 0
    $d.Insert(0, "Scanned ${nowUtc}Z | window ${daysBack}d | Detect-Nemesiis v$version")
    $d.Insert(1, "Since previous run ($(if ($prevScan) { "$prevScan UTC" } else { 'none' })): $(if ($changed) { $changes -join '; ' } else { 'no change' })")

    Set-Field nemesiisStatus $status
    Set-Field nemesiisExploitCount $ok.Count
    Set-Field nemesiisAttemptCount $hits.Count
    Set-Field nemesiisLastSeen $(if ($last) { "$last UTC" } else { '-' })
    Set-Field nemesiisKeyRotation $keyAdvice
    $text = $d -join "`n"
    if ($text.Length -gt 9900) { $text = $text.Substring(0, 9900) + "`n[truncated]" }
    Set-Field nemesiisDetails $text

    # First line is the one to filter on in the activity feed
    Write-Output "$(if ($changed) { 'CHANGED' } else { 'UNCHANGED' }) | $status | exploit=$($ok.Count) commands=$($okCmd.Count) attempts=$($hits.Count) | patch=$(if ($w3) { $patchState } else { 'n/a' })"
    Write-Output $text
    if ($fieldErrors) { exit 1 }
    exit 0
}
catch {
    $msg = "ERROR at line $($_.InvocationInfo.ScriptLineNumber): $($_.Exception.Message)"
    Write-Output "FAILED | $msg"
    Write-Output ($d -join "`n")
    # Keep a worse previous verdict rather than hiding it behind SCAN FAILED; the error goes on top of the old evidence.
    if ($prev['nemesiisStatus'] -notmatch 'COMPROMISED|NOT PATCHED') { Set-Field nemesiisStatus (Get-StatusText 'Failed' '' '') }
    $text = "LAST RUN FAILED ${nowUtc}Z (v$version): $msg`n" + $prev['nemesiisDetails']
    if ($text.Length -gt 9900) { $text = $text.Substring(0, 9900) + "`n[truncated]" }
    Set-Field nemesiisDetails $text
    exit 1
}
