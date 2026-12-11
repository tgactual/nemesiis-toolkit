<#
.SYNOPSIS
    Downloads the current NemesIIS / IIS2Bleed toolkit from GitHub, checks every file against the release manifest,
    and starts the guided tool. Keep this file; it fetches updates by itself each time it runs.
.DESCRIPTION
    Run it in Windows PowerShell started as administrator:
        powershell -ExecutionPolicy Bypass -File .\Nemesiis.ps1

    1. Reads manifest.json of the latest release of github.com/tgactual/nemesiis-toolkit.
    2. Downloads any file whose version it doesn't have yet to %ProgramData%\Dizparc\Nemesiis\app\<version>
       (Administrators and SYSTEM only) and checks each file's SHA-256 against the manifest. A file that doesn't
       match is deleted and nothing runs.
    3. Without internet it uses the last verified version, after checking its hashes again.
    4. Starts Nemesiis-Tool.ps1 from that folder, in this PowerShell window.
    Antivirus that removes a toolkit file is reported by name; exclude %ProgramData%\Dizparc\Nemesiis.
#>
$bootstrapVersion = '1.0'
$repo   = 'tgactual/nemesiis-toolkit'
$appDir = Join-Path $env:ProgramData 'Dizparc\Nemesiis\app'
$sysDir = if ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess) { "$env:windir\Sysnative" } else { "$env:windir\System32" }

function Write-Fail([string]$Text) { Write-Host $Text -ForegroundColor Red }
function Get-Sha256([string]$Path) { (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLower() }

function Test-Version {
    # True when every file of the manifest in $Dir is present and has its hash
    param([string]$Dir)
    $mf = Join-Path $Dir 'manifest.json'
    if (-not (Test-Path -LiteralPath $mf)) { return $false }
    try { $m = Get-Content -LiteralPath $mf -Raw | ConvertFrom-Json } catch { return $false }
    foreach ($f in $m.files) {
        $p = Join-Path $Dir $f.name
        if (-not (Test-Path -LiteralPath $p) -or (Get-Sha256 $p) -ne $f.sha256.ToLower()) { return $false }
    }
    $true
}

function Set-AdminOnly {
    param([string]$Path)
    & "$sysDir\icacls.exe" $Path /setowner '*S-1-5-32-544' /T /C /Q 2>&1 | Out-Null
    & "$sysDir\icacls.exe" $Path /inheritance:r /grant:r '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-18:(OI)(CI)F' /T /C /Q 2>&1 | Out-Null
}

$me = New-Object Security.Principal.WindowsPrincipal ([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $me.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Fail 'Start PowerShell with "Run as administrator" and run this again.'
    return
}

# A folder someone else created first could hold their files: start over unless Administrators or SYSTEM own it
if (Test-Path -LiteralPath $appDir) {
    $owner = try { (Get-Acl -LiteralPath $appDir).GetOwner([Security.Principal.SecurityIdentifier]).Value } catch { '' }
    if ($owner -notin 'S-1-5-32-544', 'S-1-5-18') { Remove-Item -LiteralPath $appDir -Recurse -Force }
}
New-Item -ItemType Directory -Path $appDir -Force | Out-Null
Set-AdminOnly (Split-Path $appDir)

$runDir = $null
try {
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
    [Net.WebRequest]::DefaultWebProxy.Credentials = [Net.CredentialCache]::DefaultNetworkCredentials
    $ProgressPreference = 'SilentlyContinue'
    Write-Host 'Checking for the latest version...'
    $mText = (Invoke-WebRequest -Uri "https://github.com/$repo/releases/latest/download/manifest.json" -UseBasicParsing -TimeoutSec 30).Content
    if ($mText -is [byte[]]) { $mText = [Text.Encoding]::UTF8.GetString($mText) }
    $m = $mText | ConvertFrom-Json
    if ($m.version -notmatch '^\d+(\.\d+){1,3}$') { throw "unexpected version '$($m.version)' in the manifest" }
    $dir = Join-Path $appDir $m.version
    if (-not (Test-Version $dir)) {
        Write-Host "Downloading version $($m.version)..."
        $tmp = "$dir.download"
        if (Test-Path -LiteralPath $tmp) { Remove-Item -LiteralPath $tmp -Recurse -Force }
        New-Item -ItemType Directory -Path $tmp -Force | Out-Null
        foreach ($f in $m.files) {
            if ($f.name -notmatch '^[\w.-]+$') { throw "unexpected file name '$($f.name)' in the manifest" }
            $p = Join-Path $tmp $f.name
            Invoke-WebRequest -Uri "https://github.com/$repo/releases/download/v$($m.version)/$($f.name)" -OutFile $p -UseBasicParsing -TimeoutSec 60
            if ((Get-Sha256 $p) -ne $f.sha256.ToLower()) { Remove-Item -LiteralPath $tmp -Recurse -Force; throw "$($f.name) does not match the release manifest; nothing was run" }
        }
        [IO.File]::WriteAllText((Join-Path $tmp 'manifest.json'), $mText)
        if (Test-Path -LiteralPath $dir) { Remove-Item -LiteralPath $dir -Recurse -Force }
        Move-Item -LiteralPath $tmp -Destination $dir
        Set-AdminOnly $dir
    }
    $runDir = $dir
    if ($m.bootstrapVersion -and [version]$m.bootstrapVersion -gt [version]$bootstrapVersion) {
        Write-Host "A newer Nemesiis.ps1 ($($m.bootstrapVersion)) exists: download it again from https://github.com/$repo/releases/latest/download/Nemesiis.ps1" -ForegroundColor Yellow
    }
    # Keep the three newest versions, for running offline
    Get-ChildItem -LiteralPath $appDir -Directory | Where-Object { $_.Name -match '^\d+(\.\d+){1,3}$' } |
        Sort-Object { [version]$_.Name } -Descending | Select-Object -Skip 3 | Remove-Item -Recurse -Force -ErrorAction SilentlyContinue
} catch {
    Write-Host "Could not update from GitHub: $($_.Exception.Message)" -ForegroundColor Yellow
    $last = Get-ChildItem -LiteralPath $appDir -Directory -ErrorAction SilentlyContinue | Where-Object { $_.Name -match '^\d+(\.\d+){1,3}$' } |
            Sort-Object { [version]$_.Name } -Descending | Where-Object { Test-Version $_.FullName } | Select-Object -First 1
    if (-not $last) { Write-Fail 'No verified copy on this server either. Check internet access to github.com and run this again.'; return }
    Write-Host "Using the last verified version, $($last.Name)." -ForegroundColor Yellow
    $runDir = $last.FullName
}

# Hashes again right before running: antivirus may have removed or cleaned a file since the download
$m = Get-Content -LiteralPath (Join-Path $runDir 'manifest.json') -Raw | ConvertFrom-Json
foreach ($f in $m.files) {
    $p = Join-Path $runDir $f.name
    if (-not (Test-Path -LiteralPath $p)) { Write-Fail "$($f.name) is gone from $runDir; antivirus probably removed it. Exclude $(Split-Path $appDir) and run this again."; return }
    if ((Get-Sha256 $p) -ne $f.sha256.ToLower()) { Write-Fail "$($f.name) in $runDir was changed after the download. Nothing was run. Delete $runDir and run this again."; return }
}
& (Join-Path $runDir 'Nemesiis-Tool.ps1')
