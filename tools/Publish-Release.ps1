<#
.SYNOPSIS
    Publishes a toolkit release: checks the scripts, writes manifest.json with each file's SHA-256, tags the commit and
    creates the GitHub Release that Nemesiis.ps1 downloads from. Run from a clean, committed main branch.
.EXAMPLE
    pwsh tools/Publish-Release.ps1 -Version 1.1 -Notes 'Rotation: machine.config keys'
#>
param(
    [Parameter(Mandatory)][ValidatePattern('^\d+(\.\d+){1,3}$')][string]$Version,
    [string]$Notes = ''
)
$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot
Set-Location $root
$repo = 'tgactual/nemesiis-toolkit'

if (git status --porcelain) { throw 'Uncommitted changes: commit them first, so the release matches a commit.' }
if ((git rev-parse --abbrev-ref HEAD) -ne 'main') { throw 'Releases are made from main.' }
if (git tag --list "v$Version") { throw "v$Version already exists." }

# Detection scripts stay in src/ for NinjaOne; the downloadable tool only rotates
$toolFiles = 'Nemesiis-Tool.ps1', 'Rotate-IISMachineKey.ps1'
$all = @($toolFiles | ForEach-Object { Join-Path $root "src/$_" }) + (Join-Path $root 'Nemesiis.ps1')
foreach ($f in $all) {
    $errs = $null; $tok = $null
    [void][System.Management.Automation.Language.Parser]::ParseFile($f, [ref]$tok, [ref]$errs)
    if ($errs) { throw "$f does not parse: $($errs[0].Message) (line $($errs[0].Extent.StartLineNumber))" }
    # Windows PowerShell 5.1 reads files without a BOM as ANSI, so anything outside ASCII would be garbled
    if ([IO.File]::ReadAllBytes($f) | Where-Object { $_ -gt 127 } | Select-Object -First 1) { throw "$f contains non-ASCII characters" }
}
$bootVersion = [regex]::Match((Get-Content (Join-Path $root 'Nemesiis.ps1') -Raw), "bootstrapVersion = '([\d.]+)'").Groups[1].Value

$out = Join-Path ([IO.Path]::GetTempPath()) "nemesiis-release-$Version"
if (Test-Path $out) { Remove-Item $out -Recurse -Force }
New-Item -ItemType Directory $out | Out-Null
$entries = foreach ($n in $toolFiles) {
    Copy-Item (Join-Path $root "src/$n") (Join-Path $out $n)
    [ordered]@{ name = $n; sha256 = (Get-FileHash (Join-Path $out $n) -Algorithm SHA256).Hash.ToLower() }
}
Copy-Item (Join-Path $root 'Nemesiis.ps1') (Join-Path $out 'Nemesiis.ps1')
[ordered]@{ version = $Version; bootstrapVersion = $bootVersion; released = (Get-Date).ToUniversalTime().ToString('yyyy-MM-dd HH:mm:ss'); files = @($entries) } |
    ConvertTo-Json -Depth 4 | Set-Content (Join-Path $out 'manifest.json') -Encoding ascii

function Invoke-Native([scriptblock]$Command, [string]$What) {
    & $Command
    if ($LASTEXITCODE -ne 0) { throw "$What failed (exit $LASTEXITCODE)" }
}
Invoke-Native { git tag -a "v$Version" -m "v$Version" } 'git tag'
try {
    Invoke-Native { git push origin main "v$Version" } 'git push'
    Invoke-Native { gh release create "v$Version" (Get-ChildItem $out).FullName --repo $repo --title "v$Version" --notes $(if ($Notes) { $Notes } else { "v$Version" }) --latest } 'gh release create'
} catch {
    # A tag that never reached a release would block publishing this version again
    git tag -d "v$Version" | Out-Null
    throw
}

# What the servers will see
# A new release takes a few seconds to be served
$live = $null
foreach ($i in 1..12) {
    try { $live = Invoke-RestMethod "https://github.com/$repo/releases/latest/download/manifest.json" } catch { }
    if ($live.version -eq $Version) { break }
    Start-Sleep -Seconds 5
}
if ($live.version -ne $Version) { throw "GitHub serves version $($live.version) as latest, not $Version" }
Write-Output "Released v$Version. Download link: https://github.com/$repo/releases/latest/download/Nemesiis.ps1"
