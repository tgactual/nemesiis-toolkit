<#
.SYNOPSIS
    Guided NemesIIS (CVE-2026-142748) and IIS2Bleed (CVE-2026-145705) check, machine key rotation and rollback for one
    IIS server. Started by Nemesiis.ps1, which downloads and verifies the current version.
.DESCRIPTION
    Menu:
      1. Check this server and fix what is needed:
           checks before anything runs -> scan (read-only) -> investigation (read-only, when attacked) ->
           web farm check -> site check -> rotation with a verified backup -> site check again -> what is left.
           Stops and explains when something is wrong; asks before every change; offers the rollback when a site
           stops answering after the rotation.
      2. Roll back a machine key rotation from one of this server's backups.
      3. List the backups.
    Logs go to %ProgramData%\Dizparc-Nemesiis\Logs\<server>-<time> and backups to %ProgramData%\Dizparc-Nemesiis\Backups,
    both Administrators and SYSTEM only.
#>
$ErrorActionPreference = 'Stop'
$toolDir = $PSScriptRoot
$toolManifest = try { Get-Content -LiteralPath (Join-Path $toolDir 'manifest.json') -Raw | ConvertFrom-Json } catch { $null }
$toolkitVersion = if ($toolManifest) { $toolManifest.version } else { 'dev' }

# ---------------- console helpers ----------------
function Write-Title([string]$Text) { Write-Host ''; Write-Host "==== $Text ====" -ForegroundColor Cyan }
function Write-Ok([string]$Text)    { Write-Host "  OK    $Text" -ForegroundColor Green }
function Write-Warn([string]$Text)  { Write-Host "  WARN  $Text" -ForegroundColor Yellow }
function Write-Stop([string]$Text)  { Write-Host "  STOP  $Text" -ForegroundColor Red }
function Write-Info([string]$Text)  { Write-Host "        $Text" }
function Read-YesNo([string]$Question, [bool]$Default) {
    while ($true) {
        $a = Read-Host "$Question $(if ($Default) { '[Y/n]' } else { '[y/N]' })"
        if ([string]::IsNullOrWhiteSpace($a)) { return $Default }
        if ($a -match '^\s*(y|yes|j|ja)\s*$') { return $true }
        if ($a -match '^\s*(n|no|nej)\s*$') { return $false }
    }
}
function Read-Typed([string]$Question, [string]$Word) {
    # A typed word for the steps that change things, so a stray Enter can't confirm them
    $a = Read-Host "$Question Type $Word to go ahead, anything else stops"
    $a.Trim() -ceq $Word
}

function Assert-ToolFile([string]$Name) {
    # Checked again right before use, against the manifest the bootstrap verified at download
    $p = Join-Path $toolDir $Name
    if (-not $toolManifest) { return $p }
    $e = @($toolManifest.files | Where-Object { $_.name -eq $Name })[0]
    if (-not $e -or -not (Test-Path -LiteralPath $p) -or (Get-FileHash -LiteralPath $p -Algorithm SHA256).Hash -ne $e.sha256.ToUpper()) {
        throw "$Name is missing or was changed since it was downloaded; run Nemesiis.ps1 again (antivirus may have removed it)"
    }
    $p
}

# ---------------- checks ----------------
function Test-Preflight {
    $stop = $false
    $me = New-Object Security.Principal.WindowsPrincipal ([Security.Principal.WindowsIdentity]::GetCurrent())
    if ($me.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { Write-Ok 'running as administrator' }
    else { Write-Stop 'not running as administrator: start PowerShell with "Run as administrator"'; $stop = $true }
    if ($PSVersionTable.PSVersion -ge [version]'5.1') { Write-Ok "PowerShell $($PSVersionTable.PSVersion)" }
    else { Write-Stop "PowerShell $($PSVersionTable.PSVersion): 5.1 or later is needed"; $stop = $true }
    $os = Get-CimInstance Win32_OperatingSystem
    Write-Ok "$($os.Caption) build $($os.BuildNumber)"
    $free = [math]::Round((Get-PSDrive -Name $env:SystemDrive.TrimEnd(':')).Free / 1GB, 1)
    if ($free -ge 1) { Write-Ok "$free GB free on $env:SystemDrive" } else { Write-Warn "only $free GB free on $env:SystemDrive; logs and backups need some room" }
    if (Get-Service -Name W3SVC -ErrorAction SilentlyContinue) { Write-Ok 'IIS is installed' }
    else { Write-Ok 'IIS is not installed: this server is not affected by NemesIIS or IIS2Bleed'; $script:noIis = $true }
    if ((Test-RegKey 'SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') -or
        (Test-RegKey 'SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired')) {
        Write-Warn 'a restart is pending: updates may be installed but not loaded; rotation waits until after the restart'
    }
    if (Get-Service -Name SPTimerV4 -ErrorAction SilentlyContinue) { Write-Warn 'SharePoint server: the scan runs, but rotate keys with Update-SPMachineKey, not this tool' }
    if (Get-Service -Name MSExchangeServiceHost, MSExchangeIS -ErrorAction SilentlyContinue) { Write-Warn 'Exchange server: the scan runs, but this tool does not rotate Exchange keys' }
    -not $stop
}

function Get-SiteHealth {
    # One local request per site, to see whether it still answers after a change. A status below 500 counts as up.
    param([int]$TimeoutSec = 20)
    [xml]$ahc = Get-Content -LiteralPath "$sysDir\inetsrv\config\applicationHost.config" -Raw
    $old = [Net.ServicePointManager]::ServerCertificateValidationCallback
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
    # Local check of our own sites by name, so a certificate made for the public name must not stop it
    [Net.ServicePointManager]::ServerCertificateValidationCallback = { $true }
    try {
        foreach ($site in $ahc.SelectNodes('//sites/site')) {
            $b = @($site.SelectNodes('bindings/binding') | Where-Object { $_.GetAttribute('protocol') -in 'http', 'https' }) | Select-Object -First 1
            if (-not $b) { continue }
            $parts = $b.GetAttribute('bindingInformation').Split(':')
            $url = '{0}://localhost:{1}/' -f $b.GetAttribute('protocol'), $parts[1]
            $code = 'no answer'
            try {
                $req = [Net.HttpWebRequest]::Create($url)
                if ($parts.Count -ge 3 -and $parts[2]) { $req.Host = $parts[2] }
                $req.AllowAutoRedirect = $false; $req.Timeout = $TimeoutSec * 1000; $req.Method = 'GET'
                $resp = $req.GetResponse(); $code = [int]$resp.StatusCode; $resp.Close()
            } catch [Net.WebException] {
                if ($_.Exception.Response) { $code = [int]$_.Exception.Response.StatusCode; $_.Exception.Response.Close() }
            } catch { }
            [pscustomobject]@{ Site = $site.GetAttribute('name'); Url = $url; Code = $code }
        }
    } finally { [Net.ServicePointManager]::ServerCertificateValidationCallback = $old }
}

function Compare-SiteHealth {
    # Sites that answered below 500 before and don't now. First requests after an IIS restart compile, so retry.
    param($Before)
    $after = @()
    foreach ($try in 1..3) {
        $after = @(Get-SiteHealth -TimeoutSec 60)
        $bad = @($Before | Where-Object { $_.Code -is [int] -and $_.Code -lt 500 } | Where-Object {
            $s = $_.Site; $a = $after | Where-Object { $_.Site -eq $s }
            -not $a -or -not ($a.Code -is [int]) -or $a.Code -ge 500 })
        if (-not $bad.Count) { break }
        Start-Sleep -Seconds 10
    }
    foreach ($b in $Before) {
        $a = $after | Where-Object { $_.Site -eq $b.Site }
        [pscustomobject]@{ Site = $b.Site; Before = $b.Code; After = $(if ($a) { $a.Code } else { 'no answer' })
            Broken = ($b.Code -is [int] -and $b.Code -lt 500) -and (-not $a -or -not ($a.Code -is [int]) -or $a.Code -ge 500) }
    }
}

function Show-SiteHealth($Rows) {
    if (-not @($Rows).Count) { Write-Info 'no HTTP sites to check'; return }
    foreach ($r in $Rows) {
        $line = "$($r.Site): $(if ($r.PSObject.Properties['After']) { "$($r.Before) -> $($r.After)" } else { $r.Code })"
        if ($r.PSObject.Properties['Broken'] -and $r.Broken) { Write-Warn "$line  STOPPED ANSWERING" }
        elseif (($r.PSObject.Properties['Before'] -and $r.Before -eq 'no answer') -or ($r.PSObject.Properties['Code'] -and $r.Code -eq 'no answer')) { Write-Info "$line  (not checked: no local answer, e.g. HTTPS that needs the site name)" }
        else { Write-Info $line }
    }
}

# ---------------- 1. check and fix ----------------
function Invoke-CheckAndFix {
    Write-Title 'Step 1 of 6: checks before anything runs'
    $script:noIis = $false
    if (-not (Test-Preflight)) { Write-Host ''; Write-Host 'Stopped: fix the STOP items above and run it again. Nothing was changed.' -ForegroundColor Red; return }
    if ($script:noIis) { Write-Host ''; Write-Host 'Nothing to do on this server.' -ForegroundColor Green; return }

    Write-Title 'Step 2 of 6: scan (read-only, usually 1-5 minutes)'
    $started = (Get-Date).ToUniversalTime().ToString('yyyy-MM-dd HH:mm:ss')
    foreach ($v in 'Apply', 'Force', 'KeyMode', 'daysBack', 'BackupRoot') { Remove-Item "Env:$v" -ErrorAction SilentlyContinue }
    & (Assert-ToolFile 'Detect-Nemesiis.ps1') *>&1 | Tee-Object -FilePath (Join-Path $logDir 'scan.txt') | Out-Host
    $state   = Get-ItemProperty -Path $stateKey -ErrorAction SilentlyContinue
    $status  = "$($state.nemesiisStatus)"
    $advice  = "$($state.nemesiisKeyRotation)"
    $details = "$($state.nemesiisDetails)"
    $scanned = if ($details -match '^Scanned (\d{4}-\d\d-\d\d \d\d:\d\d:\d\d)Z') { $Matches[1] } else { '' }
    if (-not $scanned -or $scanned -lt $started -or $status -like 'SCAN FAILED*') {
        Write-Stop "the scan did not finish; see the output above and $logDir\scan.txt. Nothing was changed."
        return
    }
    Write-Host ''
    $color = if ($status -match '^[01] ') { 'Red' } elseif ($status -match '^(2|3|4)') { 'Yellow' } else { 'Green' }
    Write-Host "  Status:       $status" -ForegroundColor $color
    Write-Host "  Machine keys: $advice" -ForegroundColor $color
    switch -Regex ($status) {
        '^[01] '  { Write-Info 'Attacker code most likely ran on this server. Treat it as an incident: do not wipe anything, keep the logs.' }
        '^2 '     { Write-Info 'Exploit attempts while the server was not patched. Whether code ran is not proven either way.' }
        '^3 '     { Write-Info 'No attempts seen, but the server is not patched (or not restarted after patching).' }
        '^4 '     { Write-Info 'Exploit attempts were seen, but the server was patched and nothing shows that code ran.' }
        '^OK'     { Write-Info 'Patched and no attempts seen.' }
    }

    Write-Title 'Step 3 of 6: investigation (read-only)'
    if ($status -match 'COMPROMISED|ATTACK|IIS2BLEED') {
        if (Read-YesNo 'Decode what the attacker sent and check what could have leaked (1-10 minutes)?' $true) {
            & (Assert-ToolFile 'Investigate-NemesiisHost.ps1') *>&1 | Tee-Object -FilePath (Join-Path $logDir 'investigation.txt') | Out-Host
            Write-Info "Saved in $logDir\investigation.txt"
        } else { Write-Info 'Skipped.' }
    } else { Write-Info 'Not needed: no exploit attempts seen.' }

    Write-Title 'Step 4 of 6: machine keys - what would change'
    $plan = Invoke-Rotation
    Show-Result $plan | Out-Host
    switch ($plan.Status) {
        'OUT_OF_SCOPE' { Write-Info "Not rotated here: $($plan.Detail)."; Show-Left $status $advice $details; return }
        'ALREADY_DONE' { Write-Ok 'Already rotated, and no successful exploit since.'; Show-Left $status $advice $details; return }
        'BLOCKED'      { Write-Stop "$($plan.Detail). Nothing was changed."; Show-Left $status $advice $details; return }
    }
    if ($advice -match '^ROTATE') { Write-Info 'Rotation is needed on this server.' }
    elseif ($advice -match '^OPTIONAL') {
        if (-not (Read-YesNo 'No attempts seen, so rotating is optional (CISA advises it on internet-facing servers). Rotate anyway?' $false)) { Show-Left $status $advice $details; return }
        $env:Force = 'true'
    } else {
        Write-Info 'The scan says rotation is not needed.'
        if (-not (Read-YesNo 'Rotate anyway?' $false)) { Show-Left $status $advice $details; return }
        $env:Force = 'true'
    }

    # Web farm: a key written into web.config may be shared with other servers, which then need the same new key
    $explicit = @($plan.Items | Where-Object { $_.Kind -eq 'explicit' } | ForEach-Object { $_.File } | Sort-Object -Unique)
    $peerFiles = @()
    if ($explicit.Count) {
        Write-Title 'Step 4b: web farm check (read-only)'
        Write-Info "$($explicit.Count) web.config file(s) here have a machine key written into them. If another server runs the same"
        Write-Info 'site with the same key, it has to get the same new key in the same run, or sign-ins fail between servers.'
        foreach ($s in $plan.FarmSignals) { Write-Warn $s }
        $cands = @(Get-PeerCandidate)
        if ($cands.Count) { Write-Info "Servers in the domain with a similar name: $($cands -join ', ')" }
        $extra = Read-Host 'Other servers that may run the same sites (names separated by commas; Enter for none)'
        # This server under another name would show its own files as a "peer"
        $self = @($env:COMPUTERNAME, 'localhost', '.', '127.0.0.1', "$env:COMPUTERNAME.$env:USERDNSDOMAIN")
        try { $self += [Net.Dns]::GetHostEntry($env:COMPUTERNAME).HostName } catch { }
        $hosts = @(@($cands) + @($extra -split '[,; ]+' | Where-Object { $_ }) | Where-Object { $self -notcontains $_ } | Sort-Object -Unique)
        $peerRows = @()
        if ($hosts.Count -and (Read-YesNo "Compare key fingerprints with $($hosts.Count) server(s) over the admin share (read-only)?" $true)) {
            $peerRows = @(Find-KeyPeer -ComputerName $hosts -LocalFiles $explicit)
            foreach ($p in $peerRows) { if ($p.Files.Count) { Write-Warn "$($p.Host): $($p.Result)"; $p.Files | ForEach-Object { Write-Info "    $($_.File)" } } else { Write-Info "$($p.Host): $($p.Result)" } }
        }
        $peerFiles = @($peerRows | ForEach-Object { $_.Files })
        $unknown   = @($peerRows | Where-Object { $_.Result -like 'could not*' })
        if ($peerFiles.Count) {
            Write-Info ''
            Write-Info "These servers share the key. The tool writes the same new key into those $($peerFiles.Count) file(s) in the same run,"
            Write-Info "backs them up into this server's backup first, and the rollback restores them too."
            if (-not (Read-YesNo 'Include them?' $true)) {
                Write-Stop 'Rotating only this server would break sign-in across the farm. Stopped; nothing was changed.'
                return
            }
        } elseif ($plan.FarmSignals.Count -or $unknown.Count -or -not $hosts.Count) {
            Write-Warn 'A web farm could not be ruled out: there are farm signs, servers that could not be checked, or none were checked.'
            if (-not (Read-Typed 'If you are sure no other server uses these keys,' 'NOFARM')) { Write-Stop 'Stopped; nothing was changed.'; return }
        } else { Write-Ok 'no other server shares these keys' }
        $plan = Invoke-Rotation -Peers $peerFiles -FarmChecked
        if ($plan.Status -ne 'REPORT_ONLY') { Write-Stop "$($plan.Detail). Nothing was changed."; return }
    }

    Write-Title 'Step 5 of 6: rotate'
    Write-Info 'Checking that the sites answer now, to compare afterwards...'
    $before = @(Get-SiteHealth)
    Show-SiteHealth $before
    $files = @($plan.Items | Where-Object { $_.Kind -eq 'explicit' } | ForEach-Object { $_.File } | Sort-Object -Unique)
    Write-Host ''
    Write-Info 'What happens now:'
    Write-Info "- every file below is copied to $backupRoot\<time>-$env:COMPUTERNAME and checked against the original first"
    Write-Info "- new keys in $($files.Count) web.config file(s) here$(if ($peerFiles.Count) { " and $($peerFiles.Count) on other servers" })"
    Write-Info "- auto-generated keys of $(@($plan.Pools).Count) app pool(s) backed up and cleared; IIS stops and starts (a few seconds)"
    Write-Info '- everyone signed in to these sites is signed out'
    if (-not (Read-Typed 'Rotate now?' 'ROTATE')) { Write-Info 'Not rotated. Nothing was changed.'; Remove-Item Env:Force -ErrorAction SilentlyContinue; return }

    $res = Invoke-Rotation -Apply -Peers $peerFiles -FarmChecked
    Remove-Item Env:Force -ErrorAction SilentlyContinue
    Write-Host ''
    Show-Result $res | Out-Host
    if ($res.Backup) { Write-Host "  Backup: $($res.Backup)" -ForegroundColor Cyan }
    $now = (Get-Date).ToUniversalTime().ToString('yyyy-MM-dd HH:mm')
    if ($res.Status -eq 'DONE') { Set-StateValue 'nemesiisKeyRotation' "DONE ${now}Z (rotated, key mode $($res.KeyMode)) - now change the web.config passwords and secrets at their source" }
    elseif ($res.Status -in 'FAILED', 'PARTIAL') {
        $f = "ROTATE - last attempt $($res.Status) ${now}Z: $($res.Detail)"
        Set-StateValue 'nemesiisKeyRotation' $(if ($f.Length -gt 150) { $f.Substring(0, 147) + '...' } else { $f })
    }

    Write-Title 'Step 6 of 6: do the sites still answer?'
    $cmp = @(Compare-SiteHealth $before)
    Show-SiteHealth $cmp
    $broken = @($cmp | Where-Object { $_.Broken })
    if ($res.Status -in 'FAILED', 'PARTIAL' -or $broken.Count) {
        Write-Host ''
        if ($res.Status -ne 'DONE') { Write-Warn "the rotation did not finish completely: $($res.Detail)" }
        if ($broken.Count) { Write-Warn "$($broken.Count) site(s) stopped answering after the rotation. An app that encrypted data with the old key can fail like this." }
        if ($res.Backup -and (Read-YesNo 'Roll back to the old keys now?' $false)) {
            $b = Get-RotationBackup | Where-Object { $_.Folder -eq $res.Backup }
            Invoke-Rollback $b
            return
        }
        Write-Info "Roll back later with menu option 2 (backup $($res.Backup))."
    } elseif ($res.Status -eq 'DONE') { Write-Ok 'every site that answered before still answers' }
    Show-Left $status "$((Get-ItemProperty -Path $stateKey -ErrorAction SilentlyContinue).nemesiisKeyRotation)" $details
}

function Show-Left([string]$Status, [string]$Advice, [string]$Details) {
    Write-Title 'What is left'
    $todo = New-Object System.Collections.Generic.List[string]
    if ($Status -match '^[01] ') { $todo.Add('COMPROMISED: attacker code ran. New keys do not remove backdoors: handle it as an incident (isolate, keep the logs) and consider rebuilding the server.') }
    if ($Status -match 'restart needed') { $todo.Add('Restart the server: the patch is installed but not loaded yet. Then run this again.') }
    elseif ($Status -match 'no fix for this OS') { $todo.Add('No fix exists for this Windows version: take it off the internet or retire it.') }
    elseif ($Status -match 'NOT PATCHED') { $todo.Add('Install the December .NET Framework and Windows updates, restart, then run this again.') }
    if ($Advice -match '^(ROTATE|PATCH FIRST)') { $todo.Add("Machine keys: $Advice") }
    if ($Details -match 'Secrets in web.config \(names only\): connection strings with a password (\d+) \| other (\d+)' -and ([int]$Matches[1] + [int]$Matches[2])) {
        $todo.Add("Change the $([int]$Matches[1] + [int]$Matches[2]) password(s)/secret(s) in web.config at their source (database, storage, API); names in $logDir\scan.txt.")
    }
    if ($todo.Count) { $todo | ForEach-Object { Write-Host "  - $_" -ForegroundColor Yellow } } else { Write-Ok 'nothing: patched, and nothing needs rotating' }
    Write-Info "Output saved in $logDir"
}

# ---------------- 2. rollback ----------------
function Select-Backup {
    $list = @(Get-RotationBackup)
    if (-not $list.Count) { Write-Info "No backups on this server ($backupRoot)."; return $null }
    for ($i = 0; $i -lt $list.Count; $i++) {
        $m = $list[$i].Manifest
        $line = '{0,2}. {1}  {2}  {3} file(s), {4} auto-generated key(s){5}{6}' -f ($i + 1), $list[$i].Name, $(if ($m) { $m.Status } else { 'no manifest' }),
                @($m.Files).Count, @($m.AutoGen).Count, $(if ($m.Restored) { "  restored $($m.Restored)" }), $(if (-not $list[$i].Trusted) { '  NOT TRUSTED' })
        Write-Info $line
    }
    $n = Read-Host 'Number of the backup (Enter to cancel)'
    if ($n -notmatch '^\d+$' -or [int]$n -lt 1 -or [int]$n -gt $list.Count) { return $null }
    $list[[int]$n - 1]
}

function Invoke-Rollback($Backup) {
    if (-not $Backup) { return }
    Write-Title "Roll back from $($Backup.Name)"
    $t = Test-RotationBackup $Backup
    $t.Files | Format-Table Server, State, File -AutoSize | Out-String -Width 250 | Out-Host
    if (@($Backup.Manifest.AutoGen).Count) { Write-Info "$(@($Backup.Manifest.AutoGen).Count) auto-generated key(s) will be put back; IIS stops and starts." }
    foreach ($p in $t.Problems) { Write-Stop $p }
    if ($t.Problems.Count) { Write-Host 'Stopped; nothing was changed.' -ForegroundColor Red; return }
    foreach ($w in $t.Warnings) { Write-Warn $w }
    Write-Warn 'the old keys come back, and they may be the ones that leaked: rotate again once the app is fixed'
    $before = @(Get-SiteHealth)
    if (-not (Read-Typed 'Roll back now?' 'ROLLBACK')) { Write-Info 'Not rolled back.'; return }
    $res = Invoke-RotationRollback $Backup
    if ($res.Status -eq 'RESTORED') { Write-Ok $res.Detail } else { Write-Stop "$($res.Status): $($res.Detail)" }
    if ($res.Saved) { Write-Info "Files as they were before the rollback: $($res.Saved)" }
    Write-Info 'Checking the sites...'
    Show-SiteHealth @(Compare-SiteHealth $before)
}

# ---------------- main ----------------
try {
    $NemesiisLibrary = $true
    . (Assert-ToolFile 'Rotate-IISMachineKey.ps1')
} catch {
    Write-Host "Could not load Rotate-IISMachineKey.ps1 from ${toolDir}: $($_.Exception.Message)" -ForegroundColor Red
    Write-Host 'If antivirus removed it, exclude that folder and run Nemesiis.ps1 again.' -ForegroundColor Red
    exit 1
}
try {
    Initialize-ToolkitFolder (Join-Path $toolkitRoot 'Logs')
    $logDir = Join-Path $toolkitRoot ('Logs\' + "$env:COMPUTERNAME-" + (Get-Date -Format 'yyyyMMdd-HHmmss'))
    Set-SecureFolder $logDir -New
} catch {
    Write-Host "Stopped: $($_.Exception.Message)" -ForegroundColor Red
    exit 1
}
try { Start-Transcript -LiteralPath (Join-Path $logDir 'session.txt') | Out-Null } catch { }
try {
    while ($true) {
        Write-Host ''
        Write-Host "NemesIIS / IIS2Bleed toolkit $toolkitVersion on $env:COMPUTERNAME" -ForegroundColor Cyan
        Write-Host '  1  Check this server and fix what is needed (guided; asks before every change)'
        Write-Host '  2  Roll back a machine key rotation'
        Write-Host '  3  List the backups'
        Write-Host '  Q  Quit'
        switch -Regex (Read-Host 'Choice') {
            '^\s*1\s*$' { try { Invoke-CheckAndFix } catch { Write-Stop "unexpected error: $($_.Exception.Message)"; Write-Info "Details in $logDir\session.txt. IIS: $((Get-Service W3SVC -ErrorAction SilentlyContinue).Status)" } }
            '^\s*2\s*$' { try { Invoke-Rollback (Select-Backup) } catch { Write-Stop "unexpected error: $($_.Exception.Message)"; Write-Info "IIS: $((Get-Service W3SVC -ErrorAction SilentlyContinue).Status)" } }
            '^\s*3\s*$' { Get-RotationBackup | ForEach-Object { Write-Info "$($_.Folder)  $($_.Manifest.Status)$(if ($_.Manifest.Restored) { "  restored $($_.Manifest.Restored)" })" } }
            '^\s*[qQ]\s*$' { return }
        }
    }
} finally {
    try { Stop-Transcript | Out-Null } catch { }
    Remove-Item Env:Force -ErrorAction SilentlyContinue
}
