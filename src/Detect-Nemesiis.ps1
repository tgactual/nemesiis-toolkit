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
      nemesiisExploitCount  Integer   exploit requests that most likely ran code (200 on an exploit-shaped request)
      nemesiisAttemptCount  Integer   exploit requests seen in total
      nemesiisLastSeen      Text      '<time> UTC (last successful attack)', '<time> UTC (last attack attempt)' or 'no attacks seen'
      nemesiisDetails       Multi-line evidence summary; the first line says what changed since the previous run
      nemesiisKeyRotation   Text      machine key advice for the rotation tool (ROTATE, ROTATE ALL, OPTIONAL, NOT NEEDED, DONE)
      nemesiisInternet      Text      REACHABLE / LIKELY / BEHIND PROXY? / NOT SEEN / UNKNOWN, from logs, adapters and live connections
                                      (optional: the run does not fail while the field is missing)
    A failed run keeps a COMPROMISED or NOT PATCHED status from the previous run.
    Status codes other than 200 do not prove an attempt failed: a 500 can follow code that already ran, so attacked servers
    with 500s say "execution not ruled out" unless ASP.NET events show the 500s were compile errors.
    An ASP.NET event showing a WinSxS page ran, or a compiler started by w3wp at an exploit time, also overrides the status code.
    Requests match on shape, not only on aspnet_webadmin: any WinSxS page, the logged /:",1) stem, Unicode quotes and line
    separators, VB directives, 3+ dot path segments. A 200 counts as an exploit only on an exploit-shaped request (WinSxS or
    webadmin target, VB directive, or a "..." traversal with an odd quote); a 500 with win32 status 1236 after 15+ s is flagged as a
    possible command sent in a request header (check EDR). Known checker/PoC user agents are reported, not counted.
    Internet reachability is weighed from public client IPs in the site and HTTPERR logs (IIS binding ports only), a public IP
    on an adapter IIS is bound to, live connections and X-Forwarded-For columns; client IPs are counted, never written out.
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
$version   = '1.15'
$daysBack  = if ($env:daysBack -match '^\d+$') { [int]$env:daysBack } else { 30 }
$patchFld  = if ($env:patchStatusField) { $env:patchStatusField } else { 'iisCveStatus' }
$since     = (Get-Date).AddDays(-$daysBack)
$nowUtc    = (Get-Date).ToUniversalTime().ToString('yyyy-MM-dd HH\:mm\:ss')

# Fixed builds per servicing branch. Source: Tenable; not yet confirmed against Microsoft's file list. Override via script variables.
$fixed481 = if ($env:fixed481 -match '^\d+(\.\d+){3}$') { [version]$env:fixed481 } else { [version]'4.8.9366.0' }
$fixed48  = if ($env:fixed48  -match '^\d+(\.\d+){3}$') { [version]$env:fixed48 }  else { [version]'4.8.4813.0' }
$fixed47  = if ($env:fixed47  -match '^\d+(\.\d+){3}$') { [version]$env:fixed47 }  else { [version]'4.7.4152.0' }
# .NET 3.5 (System.Web 2.0.50727) is affected too; its fixed build depends on the OS (Rapid7's MSRC matrix)
$fixed20ByOs = @{ 14393 = 8990; 17763 = 9077; 20348 = 9192; 26100 = 9192 }

# Censys found 55-65 usable WinSxS pages per OS, so aspnet_webadmin is only the public PoC's target. Match the request shape too:
# Unicode quotes/line separators (encoded or, since IIS logs decoded UTF-8, literal), VB compiler directives, 3+ dot segments.
$exploitRegex = '(?i)aspnet_webadmin|WebAdminFiles|NEMESIIS|WinSxS|Shared(\+|%20| )Sub(\+|%20| )New|(%23|#)(ExternalSource|If|Const)\b|Sub(\+|%20| )R\(__ctrl\)| /:\\?",1\)|' +
                '%E2%80%(9C|9D|A8|A9)|%EF%BC%82|%u(201C|201D|2028|2029|FF02)|[\u201C\u201D\u2028\u2029\uFF02]|/\.{3,}/'
# Generic traversal scanners also send 3+ dot segments and odd quotes. Before the disclosure only these specific markers count.
# Huntress, Field Effect: IIS logs the stem as /:",1)... (cookieless /(X(A))/ segment stripped, spaces as +)
$strongRegex = '(?i)aspnet_webadmin|WebAdminFiles|NEMESIIS|WinSxS|Shared(\+|%20| )Sub(\+|%20| )New|(%23|#)(ExternalSource|If|Const)\b|Sub(\+|%20| )R\(__ctrl\)| /:\\?",1\)'
# Public checkers and PoCs announce themselves (Previdian, TrustedSec): testing, not an attack
$scannerUa = '(?i)nemesiis-cve-2026-142748-poc|Nemesiis-Auditor|exposure-check'
# Odd quotes and VB directives are the injection itself; together with a 3+ dot traversal they make a request exploit-shaped
$shapeRegex = '(?i)%E2%80%(9C|9D|A8|A9)|%EF%BC%82|%u(201C|201D|2028|2029|FF02)|[\u201C\u201D\u2028\u2029\uFF02]|%23(ExternalSource|If|Const)\b'
# Injected code that starts processes or shells, as opposed to probes that only echo a marker, machine name or identity.
$commandPattern = '(?i)WScript|CreateObject|Shell\.Application|\.Exec\b|Exec\(|Process\.Start|ProcessStartInfo|cmd\.exe|cmd\s*/c|powershell|X-Cmd'
# Host IOCs: our first confirmed case (inst.bat) plus public reporting (Huntress, Field Effect, Acronis, Rapid7): drops, GodPotato, miners, loaders.
$iocPaths = "$env:windir\Temp\EdgeComponentStaging", "$env:windir\Temp\inst.bat", "$env:windir\Temp\gp.exe",
            "$env:windir\Temp\svchost.exe", "$env:windir\Temp\nm-helper.exe", "$env:ProgramData\netsvc",
            "$env:windir\Temp\nw.exe", "$env:windir\Temp\svc.exe", "$env:windir\Temp\winsvc.exe", "$env:windir\Temp\s.b64",
            "$env:ProgramData\winsvc.exe", "$env:ProgramData\b\wx.exe", "$env:PUBLIC\AGHelper_x64.exe",
            "$env:ProgramData\pwsh.exe", "$env:ProgramData\WinHost", "$env:PUBLIC\ws.b64", "$env:PUBLIC\pot.ps1",
            "$env:PUBLIC\Music\6666.msi", "$env:PUBLIC\Music\sspicli.dll"
# Searched in every temp folder an app pool can use (Windows\Temp, each profile, NetworkService/LocalService)
$tempIocName  = '^(o_[a-z0-9]{6}\.txt|nmx_[0-9a-f]{8}\.txt|svchost\.exe_\d+\.b64|s\.b64|biont_status\.log|hwa_status\.log|nms\d+\.txt|ps_[0-9a-f]{8}\.dat|config_oegzvp\.tmp|nem_[0-9a-f]{8}\.txt|nemesis_part_\d+\.txt)$'
$iocIPs   = '45.86.68.64', '68.164.5.179', '129.226.91.205', '38.102.85.181', '45.39.198.18', '179.43.175.22',
            '157.254.222.237', '206.189.117.150', '103.47.145.180', '70.34.214.250', '2.24.107.137', '185.213.154.167',
            '149.104.111.71', '45.248.9.172', '23.166.88.6', '38.114.120.119', '132.243.175.158', '134.255.225.217',
            '38.242.137.130', '180.71.194.241', '179.43.140.215', '38.33.137.165', '144.31.6.10', '2.57.122.129',
            '198.200.58.21', '38.76.210.37', '172.245.80.44', '5.253.57.10'
# Specific attacker infrastructure is an IOC; free wildcard-DNS and paste services are only leads
$iocDomains    = '(?i)moneroocean|888317\.xyz|f1push-eino|infraestrutura-dab|coral-86\.eu\.org|greedycat\.oss|kaquanhao\.oss|un\.info\.np|nemesis-relay\.|downlsrv\.com'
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
# Huntress, Talos: default_jsbg.ashx (POST + X-Correlation-ID, fake 404), lib_/svc_ pages, in-memory shell loader
$webRootIocName = '^(_vti_[0-9a-f]{6}\.aspx|w[0-9a-f]{8}\.aspx|zz_probe\.txt|o_[a-z0-9]{6}\.txt|nmx_[0-9a-f]{8}\.txt|nem_[0-9a-f]{8}\.txt|default_jsbg\.ashx|lib_[a-z0-9]{4,12}\.aspx|svc_[a-z0-9]{6}\.aspx|inject_memshell\.aspx)$'
$taskIocName  = '^(MicrosoftEdgeUpdateTask[0-9a-f]{4}|WinComponent|WinUpdate|WinWatchdog|ZV7HqjIjz5|ZV7HqjIjz5Svc|npp_\d+)$'
$startupIoc   = '^(MicrosoftEdgeUpdate\.cmd|[0-9a-f]{8}_svc\.cmd|WinComponent\.lnk)$'
$runValueIoc  = '^(WinComponent|suFvKXWtWck)$'
$accountIoc   = '^(svc_iis[0-9a-f]{6}|svc32)$'
$exclusionIoc = '(?i)netsvc|EdgeComponentStaging|\\Windows\\Temp\\?$'
# Defender names for what these campaigns drop; other detections since $attackStart are listed for review
$defenderIoc  = '(?i)webshell|Backdoor:(ASP|MSIL)|Potato|CoinMiner|XMRig|Cobalt|ConPtyShell|NukeRAT|Mallox'
# Exploitation started after the 2026-12-08 disclosure; anything new since then in web roots, startup folders or tasks gets listed for review
$attackStart  = [datetime]'2026-12-08'
$attackDay    = $attackStart.ToString('yyyy-MM-dd')
$shellNames   = '^(cmd|powershell|pwsh|python|pythonw|whoami|hostname|ipconfig|tasklist|netstat|route|certutil|bitsadmin|curl|net|net1|systeminfo|nltest|reg|sc|schtasks|wmic|rundll32|mshta|cscript|wscript|arp|nslookup|quser|netsh|findstr|cmdkey|fltmc|msbuild|appcmd|aspnet_regiis)\.exe$'
# w3wp starts these itself when ASP.NET compiles pages or a process crashes
$benignChildren = '^(cvtres|conhost|WerFault|aspnet_compiler)\.exe$'
$compilers      = '^(csc|vbc)\.exe$'
# Attackers read the machine key from config and from the AutoGenKeys registry key (Rapid7, CrowdStrike, Field Effect)
$keyTheftPattern = '(?i)machineKey|AutoGenKeys|DecryptionKey|ValidationKey|MachineKeySection'
# TrustedSec: compatibility switches that turn the patched checks back off
$compatSwitches = 'Switch.System.Web.UseLegacySuspiciousPhysicalPathCheck', 'aspnet:UseLegacySuspiciousPhysicalPathCheck',
                  'Switch.System.CodeDom.Compiler.DoNotSanitizeCodeDomPragmaFileName'

# The local copy lets the scripts work without NinjaOne; the Ninja fields are a copy for groups and reports
$stateKey = 'HKLM:\SOFTWARE\Dizparc\Nemesiis'
$ninja    = [bool](Get-Command Ninja-Property-Set -ErrorAction SilentlyContinue)
# -Optional: a field added in a later version may not exist in NinjaOne yet; that is a note, not a failed run
function Set-Field([string]$Name, $Value, [switch]$Optional) {
    try {
        if (-not (Test-Path $stateKey)) { New-Item -Path $stateKey -Force | Out-Null }
        Set-ItemProperty -Path $stateKey -Name $Name -Value "$Value"
    } catch { Write-Output "WARN: could not save '$Name' in the registry: $($_.Exception.Message)"; $script:fieldErrors++ }
    if ($ninja) {
        try { Ninja-Property-Set $Name $Value | Out-Null }
        catch { Write-Output "WARN: could not write field '$Name': $($_.Exception.Message)"; if (-not $Optional) { $script:fieldErrors++ } }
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

# Status text: number (sorts by urgency) and capitals first, which groups filter on, then what it means in plain words.
# 0/1 = attacker code ran; the patch qualifier tells whether the hole is still open.
function Get-StatusText([string]$Kind, [string]$Patch, [string]$Why) {
    $q = switch ($Patch) { 'RESTART NEEDED' { ' (fix installed, restart needed)' } 'UNKNOWN' { ' (patch state unknown)' } 'NO FIX' { ' (no fix exists for this Windows version)' } default { '' } }
    switch ($Kind) {
        'CompromisedOpen'   { "0 COMPROMISED, NOT PATCHED$q - $Why" }
        'CompromisedClosed' { "1 COMPROMISED, PATCHED - $Why" }
        'AttackedUnpatched' { "2 UNDER ATTACK, NOT PATCHED$q - $Why" }
        'Unpatched'         { "3 NOT PATCHED$q - IIS installed, no attacks seen in the logs" }
        'AttackedPatched'   { "4 ATTACKED, PATCHED - $Why" }
        'Patched'           { 'OK PATCHED - fix installed, no attacks seen in the logs' }
        'NoIis'             { 'OK NO IIS - IIS is not installed, not affected' }
        'Failed'            { 'SCAN FAILED - the scan stopped with an error, see scan details' }
    }
}

# IIS writes a new #Fields header after a restart or a logging change, so each line is read with the header above it
function Get-Headers([string]$Path) {
    @(Select-String -Path $Path -Pattern '^#Fields: ' | ForEach-Object { New-Object PSObject -Property @{ Line = $_.LineNumber; Fields = @(($_.Line -replace '^#Fields: ', '').Trim() -split ' ') } })
}
function Get-HeaderFor($Headers, [int]$LineNumber) {
    $h = $null; foreach ($x in $Headers) { if ($x.Line -lt $LineNumber) { $h = $x } else { break } }
    if ($h) { $h.Fields } else { @() }
}

# Written for PowerShell 2.0 as well (Server 2008 R2): no CIM cmdlets, [pscustomobject], -in, -Raw, -File/-Directory or member enumeration.
# Parses IIS W3C logs. Fields are counted from the end of the line, because the exploit URI itself contains spaces.
function Get-ExploitHits([System.IO.FileInfo[]]$Files) {
    foreach ($f in $Files) {
        $hits = Select-String -Path $f.FullName -Pattern $exploitRegex -Encoding UTF8
        if (-not $hits) { continue }
        $headers = Get-Headers $f.FullName
        $fields = $null
        foreach ($h in $hits) {
            if ($h.Line.StartsWith('#')) { continue }
            $hf = Get-HeaderFor $headers $h.LineNumber
            if (-not $fields -or ($hf -join ' ') -ne ($fields -join ' ')) {
                $fields = $hf
                $stFromEnd = if ($fields -contains 'sc-status') { $fields.Count - [array]::IndexOf($fields, 'sc-status') } else { 0 }
                $ipFromEnd = if ($fields -contains 'c-ip')      { $fields.Count - [array]::IndexOf($fields, 'c-ip') }      else { 0 }
                # Attack tools put "NemesIIS" in their User-Agent: match only the request itself, never client-supplied headers
                $hdrFromEnd = @(@('cs(User-Agent)', 'cs(Referer)', 'cs(Cookie)', 'cs-host', 'cs-username') | Where-Object { $fields -contains $_ } |
                              ForEach-Object { $fields.Count - [array]::IndexOf($fields, $_) })
                $uaFromEnd  = if ($fields -contains 'cs(User-Agent)')  { $fields.Count - [array]::IndexOf($fields, 'cs(User-Agent)') } else { 0 }
                $w32FromEnd = if ($fields -contains 'sc-win32-status') { $fields.Count - [array]::IndexOf($fields, 'sc-win32-status') } else { 0 }
                $ttFromEnd  = if ($fields -contains 'time-taken')      { $fields.Count - [array]::IndexOf($fields, 'time-taken') } else { 0 }
            }
            $t = $h.Line.TrimEnd() -split ' '
            $req = [string[]]$t.Clone()
            foreach ($e in $hdrFromEnd) { if ($req.Count -ge $e) { $req[$req.Count - $e] = '' } }
            $reqText = $req -join ' '
            if ($reqText -notmatch $exploitRegex) { continue }
            if ($t[0] -lt $attackDay -and $reqText -notmatch $strongRegex) { continue }
            $decoded = try { [uri]::UnescapeDataString($reqText) } catch { $reqText }
            $kind = if ($decoded -match 'NEMESIIS') { 'probe' } elseif ($decoded -match $commandPattern) { 'COMMAND' } else { 'code' }
            # A 200 on a request with only an odd quote or a "..." segment is ordinary traffic as often as not (search boxes, SPAs)
            $strong = $reqText -match $strongRegex -or $decoded -match $strongRegex -or ($reqText -match '/\.{3,}/' -and $reqText -match $shapeRegex)
            $status = if ($stFromEnd -and $t.Count -ge $stFromEnd) { $t[$t.Count - $stFromEnd] } else { '?' }
            $w32 = if ($w32FromEnd -and $t.Count -ge $w32FromEnd) { $t[$t.Count - $w32FromEnd] } else { '' }
            $ms  = if ($ttFromEnd -and $t.Count -ge $ttFromEnd) { [int64]("0$($t[$t.Count - $ttFromEnd])" -replace '\D', '') } else { 0 }
            # Since Dec 11 commands ride in X-NT/X-C/X-Cmd headers IIS does not log. Field Effect: a command that ran ends as
            # a 500 with win32 status 1236 (connection aborted) after about 22 s.
            if ($strong -and $status -eq '500' -and $w32 -eq '1236' -and $ms -ge 15000) { $kind = 'COMMAND-HEADER' }
            New-Object PSObject -Property @{
                Strong  = $strong
                Scanner = [bool]($uaFromEnd -and $t.Count -ge $uaFromEnd -and $t[$t.Count - $uaFromEnd] -match $scannerUa)
                Ms      = $ms
                Time   = "$($t[0]) $($t[1])"
                IP     = $(if ($ipFromEnd -and $t.Count -ge $ipFromEnd) { $t[$t.Count - $ipFromEnd] } else { '?' })
                Status = $status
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
function Get-BleedIndex($Fields) {
    if (-not ($Fields -contains 'cs-uri-stem' -and $Fields -contains 'sc-status' -and $Fields -contains 'c-ip')) { return $null }
    # Everything before cs-uri-stem is space-free, so the stem is counted from the start; status, win32 status and IP from the end
    $w32 = if ($Fields -contains 'sc-win32-status') { $Fields.Count - [array]::IndexOf($Fields, 'sc-win32-status') } else { 0 }
    ,@([array]::IndexOf($Fields, 'cs-uri-stem'), ($Fields.Count - [array]::IndexOf($Fields, 'sc-status')), ($Fields.Count - [array]::IndexOf($Fields, 'c-ip')), $w32)
}
function Get-BleedClients([System.IO.FileInfo[]]$Files) {
    $short = @{}; $exists = @{}; $partial = @{}; $hdrs = @{}
    foreach ($f in $Files) {
        $hdrs[$f.FullName] = Get-Headers $f.FullName
        foreach ($h in @(Select-String -Path $f.FullName -Pattern '~', '%7E' -SimpleMatch)) {
            if ($h.Line.StartsWith('#')) { continue }
            $ix = Get-BleedIndex (Get-HeaderFor $hdrs[$f.FullName] $h.LineNumber)
            $t = $h.Line.TrimEnd() -split ' '
            if (-not $ix -or $t.Count -lt $ix[1] -or $t.Count -le $ix[0]) { continue }
            if ($t[$ix[0]] -match '(~|%7E)\d' -and $t[$t.Count - $ix[1]] -eq '404') {
                $ip = $t[$t.Count - $ix[2]]
                $tm = try { [datetime]::ParseExact("$($t[0]) $($t[1])", 'yyyy-MM-dd HH\:mm\:ss', $null) } catch { continue }
                if (-not $short.ContainsKey($ip)) { $short[$ip] = New-Object System.Collections.Generic.List[datetime] }
                $short[$ip].Add($tm)
                if ($ix[3] -and $t.Count -ge $ix[3] -and $t[$t.Count - $ix[3]] -eq '0') { $exists[$ip] = 1 + [int]$exists[$ip] }
            }
        }
    }
    if (-not $short.Count) { return }
    $ips = @($short.Keys)
    foreach ($f in $Files) {
        foreach ($h in @(Select-String -Path $f.FullName -Pattern $ips -SimpleMatch)) {
            if ($h.Line.StartsWith('#')) { continue }
            $ix = Get-BleedIndex (Get-HeaderFor $hdrs[$f.FullName] $h.LineNumber)
            $t = $h.Line.TrimEnd() -split ' '
            if (-not $ix -or $t.Count -lt $ix[1]) { continue }
            $ip = $t[$t.Count - $ix[2]]
            if (-not ($short.ContainsKey($ip) -and $t[$t.Count - $ix[1]] -eq '206')) { continue }
            $tm = try { [datetime]::ParseExact("$($t[0]) $($t[1])", 'yyyy-MM-dd HH\:mm\:ss', $null) } catch { continue }
            foreach ($s404 in $short[$ip]) { $gap = ($tm - $s404).TotalSeconds; if ($gap -ge 0 -and $gap -le 3600) { $partial[$ip] = 1 + [int]$partial[$ip]; break } }
        }
    }
    foreach ($ip in $partial.Keys) { New-Object PSObject -Property @{ IP = $ip; ShortName404 = $short[$ip].Count; NameExists = [int]$exists[$ip]; Partial206 = $partial[$ip] } }
}

# Only global unicast counts as an internet source: not private, loopback, link-local, CGNAT, multicast, IPv6 ULA or link-local.
function Test-PublicIp([string]$Ip) {
    $Ip = $Ip.Trim('[', ']') -replace '%.*$', ''
    if ($Ip -match '^::ffff:(\d+\.\d+\.\d+\.\d+)$') { $Ip = $matches[1] }
    $a = $null
    if (-not [Net.IPAddress]::TryParse($Ip, [ref]$a)) { return $false }
    $b = $a.GetAddressBytes()
    if ($b.Length -eq 16) { return ($b[0] -band 0xE0) -eq 0x20 }
    # Azure load balancer probes and the platform DNS/metadata address look public but never come from the internet
    if ("$a" -eq '168.63.129.16') { return $false }
    -not ($b[0] -eq 10 -or $b[0] -eq 127 -or $b[0] -eq 0 -or $b[0] -ge 224 -or ($b[0] -eq 172 -and $b[1] -ge 16 -and $b[1] -le 31) -or
          ($b[0] -eq 192 -and $b[1] -eq 168) -or ($b[0] -eq 169 -and $b[1] -eq 254) -or ($b[0] -eq 100 -and $b[1] -ge 64 -and $b[1] -le 127))
}
function Get-Net24([string]$Ip) { if ($Ip -match '^(\d+\.\d+\.\d+)\.\d+$') { $matches[1] } else { ($Ip -split ':')[0..2] -join ':' } }

# Who reaches IIS: client IPs from W3C site logs and HTTPERR, only on IIS binding ports (http.sys also serves WinRM, WSUS, ADFS).
# X-Forwarded-For style columns are read when logged. Newest files first; stops once enough public sources are found or
# the byte budget is spent, so busy internet-facing servers stay quick. The column map is rebuilt at every #Fields line.
function Get-LogSources([System.IO.FileInfo[]]$Files, [string[]]$Ports) {
    $r = @{ Public = @{}; Private = @{}; Xff = @{}; Lines = 0; Last = ''; Bytes = 0; Cut = $false; Oldest = '' }
    foreach ($f in @($Files | Sort-Object LastWriteTime -Descending)) {
        if ($r.Public.Count -ge 50 -or $r.Bytes -gt 200MB) { $r.Cut = $true; break }
        $r.Bytes += $f.Length
        $nf = 0; $ipIx = -1; $xIx = -1; $spIx = -1
        $sr = try { New-Object IO.StreamReader($f.FullName) } catch { continue }
        try {
            while ($null -ne ($line = $sr.ReadLine())) {
                if ($line.StartsWith('#')) {
                    if ($line.StartsWith('#Fields: ')) {
                        $fl = $line.Substring(9).Trim() -split ' '
                        $nf = $fl.Count; $ipIx = [array]::IndexOf($fl, 'c-ip'); $spIx = [array]::IndexOf($fl, 's-port'); $xIx = -1
                        for ($i = 0; $i -lt $nf; $i++) { if ($fl[$i] -match '(?i)x-forwarded-for|x-real-ip|true-client-ip|x-client-ip') { $xIx = $i } }
                    }
                    continue
                }
                if ($ipIx -lt 0) { continue }
                $t = $line.Split(' ')
                if ($t.Count -lt $nf) { continue }
                # The URI may hold spaces, so fields after it are counted from the end
                $ip = $t[$t.Count - ($nf - $ipIx)]
                if ($spIx -ge 0 -and $Ports -and $Ports -notcontains $t[$t.Count - ($nf - $spIx)]) { continue }
                $r.Lines++
                $when = "$($t[0]) $($t[1])"
                if (-not $r.Oldest -or $when -lt $r.Oldest) { $r.Oldest = $when }
                # Most lines repeat a known client, so the address is only parsed the first time
                if ($r.Public.ContainsKey($ip) -or (-not $r.Private.ContainsKey($ip) -and (Test-PublicIp $ip))) { $r.Public[$ip] = 1 + [int]$r.Public[$ip]; if ($when -gt $r.Last) { $r.Last = $when } }
                else { $r.Private[$ip] = 1 + [int]$r.Private[$ip] }
                if ($xIx -ge 0) {
                    foreach ($xi in ($t[$t.Count - ($nf - $xIx)] -split ',')) {
                        $xi = $xi.Trim() -replace '^\[([^\]]+)\](:\d+)?$', '$1' -replace '^(\d+\.\d+\.\d+\.\d+):\d+$', '$1'
                        if ($xi -and $xi -ne '-' -and (Test-PublicIp $xi)) { $r.Xff[$xi] = 1 + [int]$r.Xff[$xi] }
                    }
                }
            }
        } finally { $sr.Close() }
    }
    $r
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
                Time    = $e.TimeCreated.ToUniversalTime().ToString('yyyy-MM-dd HH\:mm\:ss')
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
    # A 32-bit agent PowerShell sees SysWOW64 instead of System32 and would find no IIS config
    $inetsrv = if ([IntPtr]::Size -eq 4 -and (Test-Path "$env:windir\Sysnative")) { "$env:windir\Sysnative\inetsrv" } else { "$env:windir\System32\inetsrv" }
    $ahc = "$inetsrv\config\applicationHost.config"
    $net4Pools = 0; $net2Pools = 0; $siteCount = 0
    $appRoots = New-Object System.Collections.Generic.List[string]
    $bindPorts = New-Object System.Collections.Generic.List[string]; $bindIps = New-Object System.Collections.Generic.List[string]
    $logGaps = New-Object System.Collections.Generic.List[string]
    if (Test-Path $ahc) {
        [xml]$cfg = [IO.File]::ReadAllText($ahc)
        $sites = $cfg.configuration.'system.applicationHost'.sites
        $siteCount = @($sites.site).Count
        foreach ($s in @($sites.site)) { foreach ($app in @($s.application)) { foreach ($vd in @($app.virtualDirectory)) {
            if ($vd -and $vd.physicalPath) { $appRoots.Add([Environment]::ExpandEnvironmentVariables($vd.physicalPath).TrimEnd('\')) } } } }
        foreach ($dir in @($sites.siteDefaults.logFile.directory) + @(@($sites.site) | ForEach-Object { $_.logFile.directory })) {
            if ($dir) { $logDirs.Add([Environment]::ExpandEnvironmentVariables($dir)) }
        }
        $logCfg = $cfg.configuration.'system.applicationHost'.log
        if ($logCfg -and $logCfg.centralLogFileMode -and $logCfg.centralLogFileMode -ne 'Site') {
            $logGaps.Add("central logging $($logCfg.centralLogFileMode)")
            if ($logCfg.centralW3CLogFile.directory) { $logDirs.Add([Environment]::ExpandEnvironmentVariables($logCfg.centralW3CLogFile.directory)) }
        }
        $defLf = $sites.siteDefaults.logFile
        foreach ($s in @($sites.site)) {
            foreach ($b in @($s.bindings.binding) | Where-Object { $_ -and $_.protocol -match '^https?$' }) {
                $bi = "$($b.bindingInformation)" -split ':'
                if ($bi.Count -ge 3) { $bindPorts.Add($bi[-2]); $bindIps.Add((($bi[0..($bi.Count - 3)]) -join ':').Trim('[', ']')) }
            }
            # Site setting first, then siteDefaults, then the schema default
            $lf = $s.logFile
            $en  = if ($lf -and $lf.HasAttribute('enabled')) { $lf.enabled } elseif ($defLf -and $defLf.HasAttribute('enabled')) { $defLf.enabled } else { 'true' }
            $fmt = if ($lf -and $lf.HasAttribute('logFormat')) { $lf.logFormat } elseif ($defLf -and $defLf.HasAttribute('logFormat')) { $defLf.logFormat } else { 'W3C' }
            $tgt = if ($lf -and $lf.HasAttribute('logTargetW3C')) { $lf.logTargetW3C } elseif ($defLf -and $defLf.HasAttribute('logTargetW3C')) { $defLf.logTargetW3C } else { 'File' }
            if ($en -eq 'false') { $logGaps.Add("logging off: $($s.name)") }
            elseif ($fmt -ne 'W3C') { $logGaps.Add("$fmt log format: $($s.name)") }
            elseif ($tgt -notmatch 'File') { $logGaps.Add("ETW-only logging: $($s.name)") }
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
    $scan = @($hits | Where-Object { $_.Scanner })
    $ok   = @($hits | Where-Object { -not $_.Scanner -and $_.Status -eq '200' -and $_.Strong })
    # A slow 500 with an aborted connection matches Field Effect's header-command pattern, but a client that gives up looks
    # the same: it rules execution in for EDR to check, it does not prove it
    $hdrCmd = @($hits | Where-Object { -not $_.Scanner -and $_.Kind -eq 'COMMAND-HEADER' })
    $weak200 = @($hits | Where-Object { -not $_.Scanner -and $_.Status -eq '200' -and -not $_.Strong })
    $okCmd = @($ok | Where-Object { $_.Kind -like 'COMMAND*' })
    $byStatus = ($hits | Group-Object Status | Sort-Object Name | ForEach-Object { "$($_.Name)=$($_.Count)" }) -join ' '
    $d.Add("Exploit requests: $($hits.Count) $(if ($hits) { "[$byStatus] first $($hits[0].Time) last $($hits[-1].Time) UTC" })")
    if ($ok) {
        $byKind = ($ok | Group-Object Kind | Sort-Object Name | ForEach-Object { "$($_.Name)=$($_.Count)" }) -join ' '
        $d.Add("SUCCESSFUL (HTTP 200 on an exploit-shaped request, code most likely ran): $($ok.Count) [$byKind]")
        $ok | Sort-Object Time | Select-Object -Last 15 | ForEach-Object { $d.Add("  $($_.Time) UTC  $($_.IP)$(if (-not (Test-PublicIp $_.IP)) { ' (private)' })  $($_.Kind)  $($_.File)") }
        if (-not @($ok | Where-Object { Test-PublicIp $_.IP }).Count) { $d.Add('  ALL FROM INTERNAL ADDRESSES: the own vulnerability scanner (possible false positive), a proxy in front (its logs show the real client), or lateral movement') }
    }
    if ($hdrCmd) {
        $d.Add("POSSIBLE HEADER COMMANDS (HTTP 500 after 15+ s, connection aborted: Field Effect's sign of a command sent in a header): $($hdrCmd.Count) - check EDR at these times")
        $hdrCmd | Select-Object -Last 10 | ForEach-Object { $d.Add("  $($_.Time) UTC  $($_.IP)  $([int]($_.Ms / 1000)) s  $($_.File)") }
    }
    if ($scan) { $d.Add("Known checker/PoC user agents: $($scan.Count) request(s), $(@($scan | Where-Object { $_.Status -eq '200' }).Count) answered 200 (testing, not counted as exploits)") }
    if ($weak200) { $d.Add("HTTP 200 on requests with only an odd quote or '...' segment: $($weak200.Count) (not counted as exploits; no WinSxS or webadmin target)") }
    $err500 = @($hits | Where-Object { $_.Status -eq '500' })
    if ($err500) {
        $d.Add("HTTP 500 on exploit requests: $($err500.Count) (reached ASP.NET; compare these times with EDR)")
        $err500 | Select-Object -Last 10 | ForEach-Object { $d.Add("  $($_.Time) UTC  $($_.IP)  $($_.Kind)  $($_.File)") }
    }
    if ($hits) {
        $pubN = @($hits | Where-Object { Test-PublicIp $_.IP }).Count
        $d.Add("Attack sources: $pubN request(s) from internet addresses, $($hits.Count - $pubN) from internal addresses$(if (-not $pubN) { ' (ALL INTERNAL: own scanner or proxy? possible false positive)' })")
        $d.Add('Top sources: ' + (($hits | Group-Object IP | Sort-Object Count -Descending | Select-Object -First 8 | ForEach-Object { "$($_.Name)$(if (-not (Test-PublicIp $_.Name)) { '[internal]' })($($_.Count))" }) -join ' '))
    }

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
    if ($aspEv) { $d.Add("ASP.NET events mentioning exploit path: $($aspEv.Count) [page ran $($aspExec.Count), compile errors $($aspCompile.Count), rejected by validation $($aspRejected.Count), other $($aspOther.Count)], last $($aspEv[0].TimeCreated.ToUniversalTime().ToString('yyyy-MM-dd HH\:mm'))Z") }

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
    $q7x = New-Object System.Collections.Generic.List[string]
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
            # Huntress: a handler for the made-up .q7x extension serves the attackers' shell
            if ($txt -match '(?i)path\s*=\s*"[^"]*\.q7x"') { $q7x.Add($cf) }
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

    # --- Host IOCs. Review items are leads, not proof: they go in the details but leave the verdict alone.
    $ioc = New-Object System.Collections.Generic.List[string]
    $review = New-Object System.Collections.Generic.List[string]
    foreach ($c in $q7x) { $ioc.Add(".q7x handler mapping in $c") }
    foreach ($p in $iocPaths) { if (Test-Path -ErrorAction SilentlyContinue -LiteralPath $p) { $ioc.Add("$p (created $((Get-Item -LiteralPath $p -Force).CreationTimeUtc.ToString('yyyy-MM-dd HH\:mm'))Z)") } }
    # Temp folders an app pool can write to: Windows\Temp, every profile (pools with a loaded profile), NetworkService, LocalService
    $tempDirs = @("$env:windir\Temp", "$env:windir\ServiceProfiles\NetworkService\AppData\Local\Temp", "$env:windir\ServiceProfiles\LocalService\AppData\Local\Temp") +
                @(Get-ChildItem "$env:SystemDrive\Users" -Force -ErrorAction SilentlyContinue | Where-Object { $_.PSIsContainer } | ForEach-Object { "$($_.FullName)\AppData\Local\Temp" })
    $tempDirs = @($tempDirs | Where-Object { Test-Path -ErrorAction SilentlyContinue -LiteralPath $_ })
    $toHash = New-Object System.Collections.Generic.List[System.IO.FileInfo]
    foreach ($td in $tempDirs) {
        foreach ($f in @(Get-ChildItem -LiteralPath $td -Force -ErrorAction SilentlyContinue | Where-Object { -not $_.PSIsContainer -and $_.LastWriteTime -gt $attackStart })) {
            $when = $f.LastWriteTimeUtc.ToString('yyyy-MM-dd HH\:mm')
            if ($f.Name -match $tempIocName) { $ioc.Add("$($f.FullName) (written ${when}Z)") }
            # Field Effect's p.ps1 has a name admins use too
            elseif ($f.Name -eq 'p.ps1') { $review.Add("$($f.FullName) (written ${when}Z; name used by one loader)") }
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
        netstat -ano | Select-String '^\s*TCP' | ForEach-Object { $c = ($_.Line.Trim() -split '\s+'); New-Object PSObject -Property @{RemoteAddress = ($c[2] -replace ':\d+$', '').Trim('[', ']'); RemotePort = ($c[2] -replace '^.*:', ''); LocalPort = ($c[1] -replace '^.*:', ''); State = $c[3]; OwningProcess = [int]$c[4]} } }
    $conns | Where-Object { $iocIPs -contains $_.RemoteAddress } |
        ForEach-Object { $ioc.Add("connection to IOC IP $($_.RemoteAddress):$($_.RemotePort) $($_.State) from $((Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue).Path)") }
    # Windows PowerShell event 400 keeps the full command line; the stage-2 loader was an encoded DownloadString
    $psEv = @(try { Get-WinEvent -FilterHashtable @{LogName = 'Windows PowerShell'; Id = 400; StartTime = $since } -ErrorAction Stop } catch { })
    $psEv | ForEach-Object {
        $cmd = ($_.Message -split "`n" | Where-Object { $_ -match 'HostApplication=' }) -replace '^\s*HostApplication=', ''
        $plain = $cmd
        if ($cmd -match '-e(nc|ncodedcommand)?\s+([A-Za-z0-9+/=]{20,})') { try { $plain = [Text.Encoding]::Unicode.GetString([Convert]::FromBase64String($matches[2])) } catch {} }
        if ($plain -match 'DownloadString|DownloadFile|Invoke-WebRequest|iwr |Start-BitsTransfer' -and ($plain -match ($iocIPs -join '|' -replace '\.', '\.') -or $plain -match 'https?://\d{1,3}(\.\d{1,3}){3}')) {
            $ioc.Add("download cradle $($_.TimeCreated.ToUniversalTime().ToString('yyyy-MM-dd HH\:mm'))Z: $($plain.Substring(0, [math]::Min(200, $plain.Length)))") } }
    # --- Internet reachability: only an outside test proves it, so this weighs the evidence on the host (counts, never client IPs)
    $internet = ''
    if ($w3) {
        $ports = @($bindPorts | Sort-Object -Unique)
        $src = Get-LogSources $files $ports
        $errDir = "$((Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\HTTP\Parameters' -ErrorAction SilentlyContinue).ErrorLoggingDir)"
        $errDir = if ($errDir) { Join-Path ([Environment]::ExpandEnvironmentVariables($errDir)) 'HTTPERR' } else { "$env:windir\System32\LogFiles\HTTPERR" }
        $errFiles = @(Get-ChildItem -LiteralPath $errDir -Filter '*.log' -ErrorAction SilentlyContinue | Where-Object { -not $_.PSIsContainer -and $_.LastWriteTime -gt $since })
        $esrc = Get-LogSources $errFiles $ports
        $pub = @{}; foreach ($k in @($src.Public.Keys) + @($esrc.Public.Keys)) { $pub[(Get-Net24 $k)] = 1 }
        $xff = @{}; foreach ($k in @($src.Xff.Keys)) { $xff[(Get-Net24 $k)] = 1 }
        $nicPub = @(Get-WmiObject Win32_NetworkAdapterConfiguration -Filter 'IPEnabled = TRUE' -ErrorAction SilentlyContinue | ForEach-Object { @($_.IPAddress) } | Where-Object { $_ -and (Test-PublicIp $_) })
        $nicBound = @($nicPub | Where-Object { $bindIps -contains $_ -or $bindIps -contains '*' -or $bindIps -contains '' })
        $livePub = @($conns | Where-Object { $_.State -match '^(Established|ESTABLISHED|5)$' -and $ports -contains "$($_.LocalPort)" -and (Test-PublicIp "$($_.RemoteAddress)") })
        $livePub24 = @{}; foreach ($c in $livePub) { $livePub24[(Get-Net24 "$($c.RemoteAddress)")] = 1 }
        $span = if ($src.Oldest) { try { [int]((Get-Date).ToUniversalTime() - [datetime]::ParseExact($src.Oldest, 'yyyy-MM-dd HH\:mm\:ss', $null)).TotalDays } catch { 0 } } else { 0 }
        $topPriv = @($src.Private.GetEnumerator() | Sort-Object Value -Descending | Select-Object -First 3)
        $topShare = if ($src.Lines) { (($topPriv | Measure-Object Value -Sum).Sum) / $src.Lines } else { 0 }
        $proxyCol = @($src.Xff.Keys).Count -gt 0
        # Attacks that keep arriving through an internal address for hours are internet traffic passed on by a proxy or NAT
        $intHits = @($hits | Where-Object { -not (Test-PublicIp $_.IP) })
        $intSpan = if ($intHits.Count -gt 1) { try { ([datetime]::ParseExact($intHits[-1].Time, 'yyyy-MM-dd HH\:mm\:ss', $null) - [datetime]::ParseExact($intHits[0].Time, 'yyyy-MM-dd HH\:mm\:ss', $null)).TotalHours } catch { 0 } } else { 0 }
        $intTop = (($intHits | Group-Object IP | Sort-Object Count -Descending | Select-Object -First 3 | ForEach-Object { $_.Name }) -join ', ')
        $internet =
            if ($pub.Count -ge 5 -or $livePub24.Count) { "REACHABLE - internet clients from $($pub.Count) networks in the logs$(if ($livePub.Count) { ", $($livePub.Count) connected now" })$(if ($src.Last) { ", last $($src.Last) UTC" })" }
            elseif ($xff.Count -ge 5) { "REACHABLE via proxy - the proxy in front forwards internet clients from $($xff.Count) networks" }
            elseif ($intSpan -ge 6) { "REACHABLE via proxy - internet attacks arrive through $intTop (a proxy or NAT in front)" }
            elseif ($pub.Count) { "LIKELY - internet clients from only $($pub.Count) network(s): VPN users or partners, or a narrow firewall opening" }
            elseif ($nicBound.Count) { "LIKELY - public IP on the server itself with IIS listening on it, but no internet clients in the logs" }
            elseif ($xff.Count) { "LIKELY via proxy - the proxy in front forwards internet clients from $($xff.Count) network(s)" }
            elseif ($src.Lines -and $topShare -ge 0.95 -and $topPriv.Count -le 3 -and ($proxyCol -or $intHits.Count)) { "BEHIND PROXY? - $([int]($topShare * 100))% of traffic comes from $(($topPriv | ForEach-Object { $_.Key }) -join ', '); check what sits in front" }
            elseif ($src.Lines -and $span -ge 7 -and -not $logGaps.Count) { "NOT SEEN - only internal clients in $span days of logs: probably not reachable from the internet" }
            else { "UNKNOWN - $(if (-not $src.Lines) { 'no IIS log lines to read' } elseif ($span -lt 7) { "logs cover only $span day(s), too short to tell" } else { 'some sites do not log to W3C files' })" }
        $d.Add("Internet: $internet")
        $d.Add("  site logs: $($src.Lines) requests over $span day(s), public sources $(@($src.Public.Keys).Count) in $(@($src.Public.Keys | ForEach-Object { Get-Net24 $_ } | Sort-Object -Unique).Count) /24, private sources $(@($src.Private.Keys).Count)$(if ($src.Cut) { ' (stopped early)' })" +
               " | HTTPERR public sources $(@($esrc.Public.Keys).Count) | NIC public IP $(if ($nicPub.Count) { "yes$(if ($nicBound.Count) { ', IIS bound' })" } else { 'no' })" +
               " | live public connections $($livePub.Count)$(if ($proxyCol) { " | X-Forwarded-For public $($xff.Count) /24" })$(if ($logGaps.Count) { ' | ' + (($logGaps | Select-Object -First 4) -join ', ') })")
    }


    # Web roots: keyed webshells by name, plus any page created since exploitation began (deployments show up here too)
    # Field Effect saw write tests under the Essentials dashboard site too
    $roots = @(@($appRoots) + "$env:SystemDrive\inetpub\wwwroot" + "$env:ProgramFiles\Windows Server\Bin\WebApps\Site" | Sort-Object -Unique | Where-Object { Test-Path -ErrorAction SilentlyContinue -LiteralPath $_ })
    $newPages = New-Object System.Collections.Generic.List[string]
    foreach ($r in $roots) {
        foreach ($p in @(Get-ChildItem -LiteralPath $r -Recurse -Force -ErrorAction SilentlyContinue | Where-Object { -not $_.PSIsContainer })) {
            if ($p.Name -match $webRootIocName) { $ioc.Add("web root file $($p.FullName) (created $($p.CreationTimeUtc.ToString('yyyy-MM-dd HH\:mm'))Z)") }
            elseif ($p.Extension -match '^\.(aspx|ashx|asmx|asp|cshtml|svc)$' -and $p.CreationTime -gt $attackStart) { $newPages.Add("$($p.FullName) ($($p.CreationTimeUtc.ToString('yyyy-MM-dd HH\:mm'))Z)") }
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
        if ($isIoc) { $ioc.Add("scheduled task $($t.FullName.Substring($taskDir.Length)) (written $($t.LastWriteTimeUtc.ToString('yyyy-MM-dd HH\:mm'))Z): $($cmdLine.Substring(0, [math]::Min(150, $cmdLine.Length)))"); continue }
        if ($cmdLine) {
            if ($cmdLine -match '(?i)\\Temp\\|\\AppData\\|pythonw?\.exe|mshta|wscript|cscript|\.(cmd|bat|vbs|ps1)\b|-e(nc|ncodedcommand)?\s+[A-Za-z0-9+/=]{20}|DownloadString') {
                $review.Add("task written $($t.LastWriteTimeUtc.ToString('yyyy-MM-dd HH\:mm'))Z $($t.FullName.Substring($taskDir.Length)): $($cmdLine.Substring(0, [math]::Min(150, $cmdLine.Length)))") }
        }
    }

    # Startup folders: all users, every profile (app pool identities have their own), and SYSTEM's
    $startupDirs = @("$env:ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp",
                     "$env:windir\System32\config\systemprofile\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup") +
                   @(Get-ChildItem "$env:SystemDrive\Users" -Force -ErrorAction SilentlyContinue | Where-Object { $_.PSIsContainer } |
                     ForEach-Object { "$($_.FullName)\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup" })
    foreach ($sd in $startupDirs) {
        foreach ($sf in @(Get-ChildItem -LiteralPath $sd -Force -ErrorAction SilentlyContinue | Where-Object { -not $_.PSIsContainer })) {
            if ($sf.Name -match $startupIoc) { $ioc.Add("startup file $($sf.FullName) (written $($sf.LastWriteTimeUtc.ToString('yyyy-MM-dd HH\:mm'))Z)") }
            elseif ($sf.LastWriteTime -gt $attackStart -and $sf.Name -ne 'desktop.ini') { $review.Add("startup file $($sf.FullName) (written $($sf.LastWriteTimeUtc.ToString('yyyy-MM-dd HH\:mm'))Z)") }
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
        $line = "Defender $name at $($e.TimeCreated.ToUniversalTime().ToString('yyyy-MM-dd HH\:mm'))Z: $($path.Substring(0, [math]::Min(150, $path.Length)))"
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
    # Any other hunting or remediation script also lists IOC IPs and folder names, while a loader names one or two: a script block
    # holding three or more different indicators is a defender's tool. machineKey/AutoGenKeys reads alone are what rotation tools do.
    $toolIds = @{}
    foreach ($g in @($sbParts | Group-Object Id)) {
        $all = ($g.Group | ForEach-Object { $_.Text }) -join "`n"
        $n = @([regex]::Matches($all, $ipRx) | ForEach-Object { $_.Value } | Sort-Object -Unique).Count +
             @([regex]::Matches($all, $iocDomains) | ForEach-Object { $_.Value.ToLower() } | Sort-Object -Unique).Count +
             @([regex]::Matches($all, '(?i)EdgeComponentStaging|Invoke-ConPtyShell|GodPotato|_vti_|nmx_|ENDNMSS') | ForEach-Object { $_.Value.ToLower() } | Sort-Object -Unique).Count
        if ($n -ge 3) { $toolIds[$g.Name] = 1 }
    }
    $reviewedIds = @{}
    foreach ($sb in ($sbParts | Where-Object { -not $ownIds.ContainsKey($_.Id) })) {
        $first = (($sb.Text -split "`r?`n" | Where-Object { $_.Trim() } | Select-Object -First 3) -join ' ') -replace '\s+', ' '
        $line = "PowerShell 4104 $($sb.Time.ToUniversalTime().ToString('yyyy-MM-dd HH\:mm'))Z$(if ($sb.Path) { " $($sb.Path)" }): $($first.Substring(0, [math]::Min(200, $first.Length)))"
        $hasIoc = $sb.Text -match $ipRx -or $sb.Text -match $iocDomains -or $sb.Text -match 'EdgeComponentStaging|Invoke-ConPtyShell|\[char\]47'
        # Large blocks are logged in parts: one review line per script block is enough
        if ($toolIds.ContainsKey($sb.Id)) { if ($hasIoc -and -not $reviewedIds[$sb.Id]) { $reviewedIds[$sb.Id] = 1; $review.Add("security script with an IOC list (not counted): $line") } }
        elseif ($hasIoc) { $ioc.Add($line) }
        elseif ($sb.Text -match 'AutoGenKeys' -and -not $reviewedIds[$sb.Id]) { $reviewedIds[$sb.Id] = 1; $review.Add("machine key read: $line") }
    }

    # Process history: shells and discovery tools under w3wp are IOCs, anything else w3wp started is a lead.
    # A compiler started by w3wp within 15 s of an exploit request means the attempt reached compilation (not that it ran).
    $allChildren = @(Get-W3wpChildHistory | Where-Object { $_.Name -notmatch $benignChildren } | Sort-Object Time)
    $children = @($allChildren | Where-Object { $_.Name -notmatch $compilers })
    $hitTimes = @($hits | ForEach-Object { try { [datetime]::ParseExact($_.Time, 'yyyy-MM-dd HH\:mm\:ss', $null) } catch { } })
    $compileAtHit = @($allChildren | Where-Object { $_.Name -match $compilers } | Where-Object {
        $ct = [datetime]::ParseExact($_.Time, 'yyyy-MM-dd HH\:mm\:ss', $null)
        @($hitTimes | Where-Object { [math]::Abs(($ct - $_).TotalSeconds) -le 15 }).Count -gt 0 })
    $d.Add("Process history: $($procAudit -join ', ') | w3wp children in window: $($children.Count) | compiler runs at exploit times: $($compileAtHit.Count)")
    foreach ($c in ($children | Where-Object { $_.Name -match $shellNames } | Select-Object -Last 10)) {
        $ioc.Add("w3wp started $($c.Name) at $($c.Time) UTC ($($c.Source)): $($c.Command.Substring(0, [math]::Min(200, $c.Command.Length)))") }
    $keyTheft = @($children | Where-Object { $_.Command -match $keyTheftPattern })
    if ($keyTheft) { $d.Add("KEY THEFT: $($keyTheft.Count) w3wp child command(s) read machineKey/AutoGenKeys - rotate keys even after patching") }
    $otherChildren = @($children | Where-Object { $_.Name -notmatch $shellNames })
    if ($otherChildren) { $review.Add("other processes started by w3wp: " + (($otherChildren | Group-Object Name | Sort-Object Count -Descending | Select-Object -First 8 | ForEach-Object { "$($_.Name)($($_.Count))" }) -join ' ')) }

    if ($aspExec) { $ioc.Add("ASP.NET logged a WinSxS page running ('leading ..' exception or static constructor): $($aspExec.Count) event(s), last $($aspExec[0].TimeCreated.ToUniversalTime().ToString('yyyy-MM-dd HH\:mm'))Z") }
    if ($ioc) { $d.Add('HOST IOC:'); $ioc | ForEach-Object { $d.Add("  $_") } }
    if ($review.Count) { $d.Add('REVIEW (leads, not proof):'); $review | ForEach-Object { $d.Add("  $_") } }

    # --- Verdict
    # Internal-only sources are often the customer's own vulnerability scanner or a proxy hiding the real client: a possible
    # false positive, or lateral movement. Said in the status so nobody acts on it without checking the source.
    # A burst within a few hours looks like the customer's own scanner (a possible false positive); attacks spread over longer
    # come from the internet through a proxy or NAT that hides the real source. Said in the status so nobody acts unchecked.
    $intNote = ''
    if ($hits -and -not @($hits | Where-Object { Test-PublicIp $_.IP }).Count) {
        $burst = try { ([datetime]::ParseExact($hits[-1].Time, 'yyyy-MM-dd HH\:mm\:ss', $null) - [datetime]::ParseExact($hits[0].Time, 'yyyy-MM-dd HH\:mm\:ss', $null)).TotalHours -lt 6 } catch { $true }
        $intNote = if ($burst) { ' - ONLY INTERNAL SOURCE, SHORT BURST: own scanner? possible false positive' } else { ' - VIA INTERNAL ADDRESS: a proxy or NAT hides the real attacker' }
    }
    $okSrc = $intNote; $hitSrc = $intNote
    $why = if ($ioc) { 'attacker files or activity found on the server' } elseif ($okCmd) { "attacker ran commands ($($okCmd.Count) requests)$okSrc" }
           elseif ($ok) { "attacker code ran, test payloads only, no commands seen$okSrc" }
           elseif ($hdrCmd) { "$($hdrCmd.Count) attacks look like header commands that ran (HTTP 500 after 15+ s) - check EDR$hitSrc" }
           elseif ($compileAtHit) { "$($compileAtHit.Count) attacks reached compilation, cannot rule out that code ran - check EDR$hitSrc" }
           elseif ($err500 -and ($aspOther -or -not $aspCompile)) { "$($err500.Count) attacks got HTTP 500, cannot rule out that code ran - check EDR$hitSrc" }
           elseif ($err500) { "attacks failed (HTTP 500 compile errors), no sign that code ran$hitSrc" }
           else { "attacks failed, no sign that code ran$hitSrc" }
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
    # Text fields hold under 200 characters; the full reasoning is in the details
    if ($status.Length -gt 190) { $status = $status.Substring(0, 187) + '...' }
    $last = if ($ok) { ($ok | Sort-Object Time)[-1].Time } elseif ($hits) { $hits[-1].Time } else { '' }

    # --- Machine key advice for Rotate-IISMachineKey.ps1, which only acts on ROTATE. Its marker is local time.
    $rotatedUtc = ''
    $rk = Get-ItemProperty 'HKLM:\SOFTWARE\Axon\IISKeyRotate' -ErrorAction SilentlyContinue
    # Rotations before the separator fix wrote the server's own time separator, a dot in some locales
    if ($rk.RotatedAt) { try { $rotatedUtc = ([datetime]::ParseExact(($rk.RotatedAt -replace '^(\S+ \d\d)\.(\d\d)$', '$1:$2'), 'yyyy-MM-dd HH\:mm', $null)).ToUniversalTime().ToString('yyyy-MM-dd HH\:mm') } catch { } }
    $cfgSecrets = "$pwConn password(s) + $($otherSecret.Count) other secret(s) in web.config"
    $secrets = "$(if ($explicitKey.Count) { "key written in $($explicitKey.Count) config file(s)" } else { 'auto-generated keys' }), $cfgSecrets"
    $keyAdvice =
        if (-not $w3) { 'n/a - IIS is not installed, nothing to rotate' }
        elseif ($kind -like 'Compromised*') { "ROTATE ALL - code ran: change machine keys, $cfgSecrets, all app pool secrets; consider rebuild" }
        elseif ($bleed) { "ROTATE - web.config may have leaked: change machine keys and $cfgSecrets" }
        elseif ($kind -like 'Attacked*') { "ROTATE - attacked: change the machine keys ($secrets)" }
        elseif ($explicitKey.Count -or $pwConn -or $otherSecret.Count) { "OPTIONAL - not attacked; advised if internet-facing (CISA): $secrets" }
        else { 'NOT NEEDED - not attacked, and no keys, passwords or secrets in web.config' }
    # A key written into web.config may be shared by a web farm, so a person checks before Rotate-IISMachineKey runs
    if ($explicitKey.Count -and $keyAdvice -match '^ROTATE') { $keyAdvice = $keyAdvice -replace '^(ROTATE( ALL)?) - ', '$1 MANUAL (key written in web.config: check for a web farm first) - ' }
    # A key rotated while the hole is open can be read again, so the patch comes first
    if ($keyAdvice -match '^(ROTATE|OPTIONAL)') {
        if ($patchState -eq 'NO FIX') { $keyAdvice = "NO FIX FOR THIS OS - isolate or retire the server, then $keyAdvice" }
        elseif ($vulnerable) { $keyAdvice = "PATCH FIRST ($(switch ($patchState) { 'RESTART NEEDED' { 'restart to finish the fix' } 'UNKNOWN' { 'patch state unknown' } default { 'fix missing' } })), then $keyAdvice" }
        elseif ($rotatedUtc -and -not ($ok | Where-Object { $_.Time -gt $rotatedUtc })) {
            $keyAdvice = "DONE - keys rotated $rotatedUtc UTC, no successful attack since (was: $keyAdvice)"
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
        if ($newOk)   { $changes.Add("NEW SUCCESSFUL EXPLOITS: $($newOk.Count) (commands $(@($newOk | Where-Object { $_.Kind -like 'COMMAND*' }).Count)) from $((($newOk | Select-Object -ExpandProperty IP -Unique) -join ', '))") }
        if ($newHits) { $changes.Add("new attempts: $($newHits.Count)") }
    }
    if ($prev['nemesiisStatus'] -and $prev['nemesiisStatus'] -ne $status) { $changes.Add("status: '$($prev['nemesiisStatus'])' -> '$status'") }
    $changed = $changes.Count -gt 0
    $d.Insert(0, "Scanned ${nowUtc}Z | window ${daysBack}d | Detect-Nemesiis v$version")
    $d.Insert(1, "Since previous run ($(if ($prevScan) { "$prevScan UTC" } else { 'none' })): $(if ($changed) { $changes -join '; ' } else { 'no change' })")

    Set-Field nemesiisStatus $status
    Set-Field nemesiisExploitCount $ok.Count
    Set-Field nemesiisAttemptCount $hits.Count
    Set-Field nemesiisLastSeen $(if ($ok) { "$last UTC (last successful attack)" } elseif ($last) { "$last UTC (last attack attempt)" } else { 'no attacks seen' })
    Set-Field nemesiisKeyRotation $keyAdvice
    if ($internet) { Set-Field nemesiisInternet $(if ($internet.Length -gt 150) { $internet.Substring(0, 147) + '...' } else { $internet }) -Optional }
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
