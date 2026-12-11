<#
.SYNOPSIS
    Downloads the current NemesIIS / IIS2Bleed toolkit from GitHub, checks every file against the release manifest,
    and starts the guided tool.
.DESCRIPTION
    Run it in Windows PowerShell started as administrator:
        irm https://github.com/tgactual/nemesiis-toolkit/releases/latest/download/Nemesiis.ps1 | iex
    or, saved as a file:
        powershell -ExecutionPolicy Bypass -File .\Nemesiis.ps1

    1. Reads manifest.json of the latest release of github.com/tgactual/nemesiis-toolkit.
    2. Downloads the files to %ProgramData%\Dizparc-Nemesiis\app\<version> (Administrators and SYSTEM only) and checks
       each file's SHA-256 against that manifest. A file that doesn't match stops it; nothing runs.
    3. Without internet it uses the newest copy already on the server, after checking its hashes again.
    4. Starts Nemesiis-Tool.ps1 from that folder, in this PowerShell window.
    It refuses folders that already exist with other permissions or that are links, and says which.
    Antivirus that removes a toolkit file is reported by name; exclude %ProgramData%\Dizparc-Nemesiis.
#>
$bootstrapVersion = '1.1'
$repo   = 'tgactual/nemesiis-toolkit'
$root   = Join-Path $env:ProgramData 'Dizparc-Nemesiis'
$appDir = Join-Path $root 'app'
$trusted = 'S-1-5-32-544', 'S-1-5-18'   # Administrators, SYSTEM

function Write-Fail([string]$Text) { Write-Host $Text -ForegroundColor Red }
function Get-Sha256([string]$Path) { (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLower() }

function Test-SecureFolder {
    # Owned by Administrators or SYSTEM, only they have access, nothing inherited, and not a link
    param([string]$Path)
    try {
        $item = Get-Item -LiteralPath $Path -Force -ErrorAction Stop
        if (-not $item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) { return $false }
        $acl = Get-Acl -LiteralPath $Path
        if ($acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -notin $trusted) { return $false }
        if (-not $acl.AreAccessRulesProtected) { return $false }
        foreach ($rule in $acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])) {
            if ($rule.AccessControlType -eq 'Allow' -and $rule.IdentityReference.Value -notin $trusted) { return $false }
        }
        $true
    } catch { $false }
}

function Set-SecureFolder {
    # Same rule as the toolkit: create admin-only, or accept an existing folder only if it already is
    param([string]$Path)
    if (Test-Path -LiteralPath $Path) {
        if (-not (Test-SecureFolder $Path)) { throw "$Path exists but is not limited to Administrators and SYSTEM, or is a link. Check who made it, remove it, and run this again." }
        return
    }
    $dir = New-Item -ItemType Directory -Path $Path -ErrorAction Stop
    $acl = New-Object Security.AccessControl.DirectorySecurity
    $acl.SetAccessRuleProtection($true, $false)
    foreach ($sid in $trusted) {
        $acl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule(
            (New-Object Security.Principal.SecurityIdentifier $sid), 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow')))
    }
    $acl.SetOwner((New-Object Security.Principal.SecurityIdentifier 'S-1-5-32-544'))
    $dir.SetAccessControl($acl)
    if (-not (Test-SecureFolder $Path)) { throw "could not limit $Path to Administrators and SYSTEM" }
}

function Test-Files {
    # Every file the manifest lists is present in $Dir with its hash
    param([string]$Dir, $Manifest)
    foreach ($f in $Manifest.files) {
        if ($f.name -notmatch '^[\w.-]+$') { return $false }
        $p = Join-Path $Dir $f.name
        if (-not (Test-Path -LiteralPath $p) -or (Get-Sha256 $p) -ne $f.sha256.ToLower()) { return $false }
    }
    $true
}

$me = New-Object Security.Principal.WindowsPrincipal ([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $me.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Fail 'Start PowerShell with "Run as administrator" and run this again.'
    return
}
try { Set-SecureFolder $root; Set-SecureFolder $appDir }
catch { Write-Fail "Stopped: $($_.Exception.Message)"; return }

$runDir = $null
$m = $null
try {
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
    [Net.WebRequest]::DefaultWebProxy.Credentials = [Net.CredentialCache]::DefaultNetworkCredentials
    $ProgressPreference = 'SilentlyContinue'
    Write-Host 'Checking for the latest version...'
    $mText = (Invoke-WebRequest -Uri "https://github.com/$repo/releases/latest/download/manifest.json" -UseBasicParsing -TimeoutSec 30 -ErrorAction Stop).Content
    if ($mText -is [byte[]]) { $mText = [Text.Encoding]::UTF8.GetString($mText) }
    $m = $mText | ConvertFrom-Json
    if ($m.version -notmatch '^\d+(\.\d+){1,3}$') { throw "unexpected version '$($m.version)' in the manifest" }
    foreach ($f in $m.files) { if ($f.name -notmatch '^[\w.-]+$') { throw "unexpected file name '$($f.name)' in the manifest" } }
    $dir = Join-Path $appDir $m.version
    # The cached copy is checked against the manifest just downloaded, not against one stored next to it
    if (-not ((Test-Path -LiteralPath $dir) -and (Test-Files $dir $m))) {
        Write-Host "Downloading version $($m.version)..."
        if (Test-Path -LiteralPath $dir) { Remove-Item -LiteralPath $dir -Recurse -Force -ErrorAction Stop }
        $tmp = Join-Path $appDir ("download-" + [guid]::NewGuid().ToString('N'))
        Set-SecureFolder $tmp
        foreach ($f in $m.files) {
            Invoke-WebRequest -Uri "https://github.com/$repo/releases/download/v$($m.version)/$($f.name)" -OutFile (Join-Path $tmp $f.name) -UseBasicParsing -TimeoutSec 60 -ErrorAction Stop
        }
        if (-not (Test-Files $tmp $m)) { Remove-Item -LiteralPath $tmp -Recurse -Force; throw 'a downloaded file does not match the release manifest; nothing was run' }
        [IO.File]::WriteAllText((Join-Path $tmp 'manifest.json'), $mText)
        Move-Item -LiteralPath $tmp -Destination $dir -ErrorAction Stop
    }
    $runDir = $dir
    if ($m.bootstrapVersion -and [version]$m.bootstrapVersion -gt [version]$bootstrapVersion) {
        Write-Host "A newer Nemesiis.ps1 ($($m.bootstrapVersion)) exists: download it again from https://github.com/$repo/releases/latest/download/Nemesiis.ps1" -ForegroundColor Yellow
    }
    # Keep the three newest versions, for running offline
    Get-ChildItem -LiteralPath $appDir -Directory | Where-Object { $_.Name -match '^\d+(\.\d+){1,3}$' } |
        Sort-Object { [version]$_.Name } -Descending | Select-Object -Skip 3 | Remove-Item -Recurse -Force -ErrorAction SilentlyContinue
    Get-ChildItem -LiteralPath $appDir -Directory -Filter 'download-*' | Remove-Item -Recurse -Force -ErrorAction SilentlyContinue
} catch {
    Write-Host "Could not update from GitHub: $($_.Exception.Message)" -ForegroundColor Yellow
    $m = $null
    foreach ($d in @(Get-ChildItem -LiteralPath $appDir -Directory -ErrorAction SilentlyContinue | Where-Object { $_.Name -match '^\d+(\.\d+){1,3}$' } | Sort-Object { [version]$_.Name } -Descending)) {
        $cm = try { Get-Content -LiteralPath (Join-Path $d.FullName 'manifest.json') -Raw | ConvertFrom-Json } catch { $null }
        if ($cm -and (Test-Files $d.FullName $cm)) { $runDir = $d.FullName; $m = $cm; break }
    }
    if (-not $runDir) { Write-Fail 'No verified copy on this server either. Check internet access to github.com and run this again.'; return }
    Write-Host "Using the copy already on this server, version $($m.version)." -ForegroundColor Yellow
}

# Hashes again right before running: antivirus may have removed or cleaned a file since the download
foreach ($f in $m.files) {
    $p = Join-Path $runDir $f.name
    if (-not (Test-Path -LiteralPath $p)) { Write-Fail "$($f.name) is gone from $runDir; antivirus probably removed it. Exclude $root and run this again."; return }
    if ((Get-Sha256 $p) -ne $f.sha256.ToLower()) { Write-Fail "$($f.name) in $runDir does not match the release. Nothing was run. Delete $runDir and run this again."; return }
}
# Run through irm | iex the tool files still meet the execution policy; this window only, verified files only
try { Set-ExecutionPolicy -ExecutionPolicy Bypass -Scope Process -Force -ErrorAction Stop } catch { }
& (Join-Path $runDir 'Nemesiis-Tool.ps1')
