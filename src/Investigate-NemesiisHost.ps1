<#
.SYNOPSIS
    Read-only follow-up on one server flagged by Detect-Nemesiis: what did the attacker run, and what could have leaked.
.DESCRIPTION
    1. Decodes the injected payload of every exploit request in the IIS logs and lists everything else the same IPs requested.
    2. IIS2Bleed: lists 8.3-name 404s followed by 206s, and inventories what the web.config files hold (names only, never values).
    3. Processes started by w3wp, services installed, accounts created, and how far back the Security log reaches.
    4. Files created in web roots and temp folders since the first hit, and live w3wp network connections.
    Changes nothing on the server. Run as SYSTEM or local admin.
#>
param([string]$Since = '2026-12-08')
$ErrorActionPreference = 'SilentlyContinue'
$sinceDt = [datetime]$Since
$exploitRx = '(?i)aspnet_webadmin|WebAdminFiles|NEMESIIS|WinSxS|Shared(\+|%20| )Sub(\+|%20| )New|%23(ExternalSource|If|Const)\b|' +
             '%E2%80%(9C|9D|A8|A9)|%EF%BC%82|%u(201C|201D|2028|2029|FF02)|[\u201C\u201D\u2028\u2029\uFF02]|/\.{3,}/'
function Decode([string]$s) { try { [uri]::UnescapeDataString(($s -replace '\+', ' ')) } catch { $s } }
function Section([string]$t) { Write-Output ''; Write-Output "===== $t =====" }

$ahc = [xml](Get-Content "$env:windir\System32\inetsrv\config\applicationHost.config" -Raw)
$sites = @($ahc.configuration.'system.applicationHost'.sites.site)
$defLog = $ahc.configuration.'system.applicationHost'.sites.siteDefaults.logFile.directory
$pools = @{}; foreach ($p in $ahc.configuration.'system.applicationHost'.applicationPools.add) { $pools[$p.name] = $p }

# ---------- 1. IIS logs ----------
$logRoots = @($sites | ForEach-Object { if ($_.logFile.directory) { $_.logFile.directory } else { $defLog } }) + '%SystemDrive%\inetpub\logs\LogFiles' |
    ForEach-Object { [Environment]::ExpandEnvironmentVariables($_) } | Sort-Object -Unique
$logs = @($logRoots | ForEach-Object { Get-ChildItem -Path $_ -Recurse -Filter 'u_ex*.log' } | Where-Object { $_.LastWriteTime -ge $sinceDt })
$rows = New-Object System.Collections.Generic.List[object]
foreach ($lf in $logs) {
    $cols = @()
    foreach ($line in [IO.File]::ReadLines($lf.FullName)) {
        if ($line.StartsWith('#Fields:')) { $cols = $line.Substring(9).Split(' '); continue }
        if ($line.StartsWith('#') -or -not $cols) { continue }
        $v = $line.Split(' '); $f = @{}; for ($i = 0; $i -lt [math]::Min($cols.Count, $v.Count); $i++) { $f[$cols[$i]] = $v[$i] }
        if ("$($f['date'])" -lt $Since) { continue }
        $rows.Add([pscustomobject]@{ Time = "$($f['date']) $($f['time'])"; Site = $lf.Directory.Name; IP = $f['c-ip']; Method = $f['cs-method']
            Stem = $f['cs-uri-stem']; Query = $f['cs-uri-query']; Status = $f['sc-status']; Win32 = $f['sc-win32-status']; Bytes = $f['sc-bytes'] })
    }
}
$hits = @($rows | Where-Object { "$($_.Stem)?$($_.Query)" -match $exploitRx })
$ips = @($hits | Select-Object -ExpandProperty IP -Unique)

Section "Exploit requests that got HTTP 200 or 500, payload decoded ($(@($hits).Count) exploit requests in total, from $($ips.Count) IPs)"
foreach ($h in ($hits | Where-Object { $_.Status -in '200', '500' } | Sort-Object Time)) {
    $p = Decode "$($h.Stem)?$($h.Query)"
    Write-Output "$($h.Time) $($h.IP) $($h.Status) $($h.Site) bytes=$($h.Bytes)"
    Write-Output "    $($p.Substring(0, [math]::Min(1500, $p.Length)))"
}

Section 'Other requests from the same IPs (webshell use or follow-up shows up here)'
$rows | Where-Object { $ips -contains $_.IP -and "$($_.Stem)?$($_.Query)" -notmatch $exploitRx } |
    Group-Object Stem, Status | Sort-Object Count -Descending | Select-Object -First 40 |
    ForEach-Object { $g = $_.Group | Sort-Object Time; Write-Output ("{0,5}x {1}  first {2} last {3}" -f $_.Count, $_.Name, $g[0].Time, $g[-1].Time) }

# ---------- 2. IIS2Bleed ----------
Section 'IIS2Bleed: 404 on an 8.3 name, then 206 to the same client within an hour'
foreach ($n in ($rows | Where-Object { $_.Status -eq '404' -and $_.Stem -match '~\d' })) {
    $t0 = [datetime]$n.Time
    $r206 = @($rows | Where-Object { $_.IP -eq $n.IP -and $_.Status -eq '206' -and ([datetime]$_.Time - $t0).TotalSeconds -ge 0 -and ([datetime]$_.Time - $t0).TotalSeconds -le 3600 })
    if ($r206) { Write-Output "$($n.Time) $($n.IP) $($n.Site) 404 $($n.Stem) (win32=$($n.Win32), 0 = name exists) -> $($r206.Count) x 206, bytes: $(($r206 | ForEach-Object { $_.Bytes }) -join ',')" }
}

Section 'What the web.config files hold (names only). A leak exposes whatever is listed here.'
$fso = New-Object -ComObject Scripting.FileSystemObject
foreach ($s in $sites) {
    $pool = $s.application[0].applicationPool; if (-not $pool) { $pool = 'DefaultAppPool' }
    $pi = $pools[$pool]; $idType = if ($pi.processModel.identityType) { $pi.processModel.identityType } else { 'ApplicationPoolIdentity' }
    Write-Output "Site '$($s.name)' (W3SVC$($s.id)) pool '$pool' runs as $idType$(if ($pi.processModel.userName) { " ($($pi.processModel.userName))" })"
    foreach ($app in $s.application) {
        if ($app.applicationPool -and $app.applicationPool -ne $pool) { $ap = $pools[$app.applicationPool]; Write-Output "  app $($app.path) has its own pool '$($app.applicationPool)' running as $(if ($ap.processModel.identityType) { $ap.processModel.identityType } else { 'ApplicationPoolIdentity' })$(if ($ap.processModel.userName) { " ($($ap.processModel.userName))" })" }
        foreach ($vd in $app.virtualDirectory) {
            $cf = Join-Path ([Environment]::ExpandEnvironmentVariables($vd.physicalPath)) 'web.config'
            if (-not (Test-Path -LiteralPath $cf)) { continue }
            $short = try { Split-Path -Leaf $fso.GetFile($cf).ShortPath } catch { '?' }
            Write-Output "  $($app.path)$($vd.path) -> $cf (8.3 name: $short)"
            $x = try { [xml](Get-Content -LiteralPath $cf -Raw) } catch { $null }
            if (-not $x) { Write-Output '    could not parse'; continue }
            $mk = $x.SelectSingleNode('//system.web/machineKey')
            if ($mk) { Write-Output "    machineKey: validationKey=$(if ($mk.validationKey -match '^[0-9A-Fa-f]{16,}') { 'EXPLICIT' } else { $mk.validationKey }) decryption=$($mk.decryption) validation=$($mk.validation)" }
            foreach ($ext in $x.SelectNodes('//*[@configSource] | //appSettings[@file]')) { Write-Output "    $($ext.Name) is in a separate file: $($ext.configSource)$($ext.file) (not inventoried, check it by hand)" }
            $cs = $x.SelectSingleNode('//connectionStrings')
            if ($cs -and $cs.configProtectionProvider) { Write-Output "    connectionStrings: encrypted ($($cs.configProtectionProvider))" }
            foreach ($c in $x.SelectNodes('//connectionStrings/add')) {
                $b = New-Object System.Data.Common.DbConnectionStringBuilder
                try { $b.ConnectionString = $c.connectionString } catch { }
                $get = { param($k) foreach ($n in $k) { if ($b.ContainsKey($n)) { return $b[$n] } } }
                $pw = [bool](& $get @('password', 'pwd'))
                Write-Output ("    conn '{0}': server={1} db={2} user={3} integrated={4} password-in-file={5}" -f $c.name, (& $get @('data source', 'server', 'address')),
                    (& $get @('initial catalog', 'database')), (& $get @('user id', 'uid', 'user')), (& $get @('integrated security', 'trusted_connection')), $pw)
            }
            foreach ($a in $x.SelectNodes('//appSettings/add')) {
                if ($a.key -match '(?i)key|secret|pass|pwd|token|conn|api|sas|cred') { Write-Output "    appSetting '$($a.key)' (value length $("$($a.value)".Length))" }
            }
        }
    }
}

# ---------- 3. Processes, services, accounts ----------
Section 'Event log coverage'
foreach ($ln in 'Security', 'System', 'Application') {
    $o = Get-WinEvent -LogName $ln -MaxEvents 1 -Oldest
    Write-Output "$ln oldest event: $($o.TimeCreated)"
}
Section 'Processes started by w3wp (Security 4688)'
$xp = "*[System[(EventID=4688) and TimeCreated[@SystemTime>='$($sinceDt.ToUniversalTime().ToString('s'))Z']]] and *[EventData[Data[@Name='ParentProcessName']='C:\Windows\System32\inetsrv\w3wp.exe' or Data[@Name='ParentProcessName']='C:\WINDOWS\system32\inetsrv\w3wp.exe']]"
Get-WinEvent -LogName Security -FilterXPath $xp | ForEach-Object {
    $e = [xml]$_.ToXml(); $d = @{}; $e.Event.EventData.Data | ForEach-Object { $d[$_.Name] = $_.'#text' }
    Write-Output "$($_.TimeCreated) $($d['NewProcessName']) | $($d['CommandLine'])"
}
Section 'Services installed (System 7045) and accounts created or added to groups (4720, 4732)'
Get-WinEvent -FilterHashtable @{ LogName = 'System'; Id = 7045; StartTime = $sinceDt } | ForEach-Object { Write-Output "$($_.TimeCreated) service: $((($_.Message -split "`r?`n")[1..3] | ForEach-Object { $_.Trim() }) -join ' | ')" }
Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4720, 4732; StartTime = $sinceDt } | ForEach-Object { Write-Output "$($_.TimeCreated) $($_.Id): $((($_.Message -split "`r?`n") | Where-Object { $_ -match 'Account Name|Group Name' }) -join ' ' -replace '\s+', ' ')" }
Section 'ASP.NET events (1309/1310) since the first hit'
Get-WinEvent -FilterHashtable @{ LogName = 'Application'; ProviderName = 'ASP.NET 4.0.30319.0'; StartTime = $sinceDt } |
    Where-Object { $_.Message -match 'WinSxS|leading \.\.|\.cctor|BC\d{5}' } | Select-Object -First 30 |
    ForEach-Object { Write-Output "$($_.TimeCreated) $($_.Id): $((($_.Message -split "`r?`n") | Where-Object { $_ -match 'Exception message|Request URL|WinSxS' } | ForEach-Object { $_.Trim() } | Select-Object -First 3) -join ' | ')" }

# ---------- 4. Files and connections ----------
$first = if ($hits) { [datetime](($hits | Sort-Object Time)[0].Time) } else { $sinceDt }
Section "Files created since the first exploit request ($first UTC)"
$roots = @($sites | ForEach-Object { $_.application } | ForEach-Object { $_.virtualDirectory } | ForEach-Object { [Environment]::ExpandEnvironmentVariables($_.physicalPath) }) +
         "$env:windir\Temp", "$env:ProgramData", "$env:windir\Microsoft.NET\Framework64\v4.0.30319\Temporary ASP.NET Files", "$env:windir\Microsoft.NET\Framework\v4.0.30319\Temporary ASP.NET Files"
$roots | Sort-Object -Unique | ForEach-Object { Get-ChildItem -LiteralPath $_ -Recurse -File -Force } |
    Where-Object { $_.CreationTimeUtc -ge $first -and $_.FullName -notmatch '(?i)NinjaRMMAgent|\\Microsoft\\(Windows |Microsoft )?Defender|Windows Defender Advanced Threat Protection|\\Microsoft\\Diagnosis\\|\\Group Policy\\' } |
    Sort-Object CreationTimeUtc | Select-Object -First 300 |
    ForEach-Object { Write-Output ("{0:yyyy-MM-dd HH\:mm}Z {1,10} {2}" -f $_.CreationTimeUtc, $_.Length, $_.FullName) }
Section 'Live network connections of w3wp'
$w3 = @(Get-Process w3wp | Select-Object -ExpandProperty Id)
Get-NetTCPConnection | Where-Object { $w3 -contains $_.OwningProcess -and $_.RemoteAddress -notmatch '^(0\.0\.0\.0|::|127\.|::1)' } |
    ForEach-Object { Write-Output "$($_.State) $($_.LocalPort) -> $($_.RemoteAddress):$($_.RemotePort) pid $($_.OwningProcess)" }
