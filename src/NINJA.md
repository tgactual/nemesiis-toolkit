# Nemesiis fleet detection (NinjaOne)

Read-only detection of Nemesiis exploitation (IIS/ASP.NET RCE via path traversal to a WinSxS page, in the public PoC
`aspnet_webadmin\default.aspx`) and of IIS2Bleed (CVE-2026-145705) probing. One run per device writes five global custom fields, which drive a
device group and a report.

| File | Runs on | Run as |
|---|---|---|
| `Detect-Nemesiis.ps1` | Windows workstations and servers | SYSTEM |
| `detect-nemesiis.sh` | Linux (reverse proxies / web servers) | root |

## Custom fields

Create them as **global** device custom fields, so every device type can be written without adding
them to a role tab. Permissions: Automations Read/Write, Technician Read-only, API Read.

The name is what the scripts write to; the label is what technicians see in columns and reports.

Rename existing labels in NinjaOne to the ones below (the names stay, so scripts, groups and reports keep working).

| Name | Label | Type | Content |
|---|---|---|---|
| `nemesiisStatus` | NemesIIS: verdict | Text | Urgency number, keywords and a plain-language reason, see Status values |
| `nemesiisExploitCount` | NemesIIS: successful attacks | Integer | Attack requests that most likely ran code: an exploit-shaped request answered 200 |
| `nemesiisAttemptCount` | NemesIIS: attack attempts | Integer | All exploit-shaped requests in the IIS logs, failed or not |
| `nemesiisLastSeen` | NemesIIS: last attack (UTC) | Text | `<time> UTC (last successful attack)`, `<time> UTC (last attack attempt)` or `no attacks seen` |
| `nemesiisKeyRotation` | NemesIIS: machine key action | Text | What to do about the machine keys and web.config secrets; the rotation writes its outcome here (see Machine key rotation) |
| `nemesiisInternet` | NemesIIS: reachable from internet | Text | Whether IIS is reachable from the internet, see Internet reachability. Optional: until the field exists the run only warns |
| `nemesiisDetails` | NemesIIS: scan details | Multi-line | Evidence: OS, .NET and patch build, IIS, internet reachability, log stats, attack sources (internet or internal), 200 and 500 requests, ASP.NET events, IIS2Bleed pattern, secrets in web.config, w3wp process history, attacker files, review leads |

Limits that matter: Text 200 characters, Multi-line 10,000 (the scripts cut details at 9,900).

### Status values

The number sorts the list by urgency; device groups filter on the capitals.

| Status | Means | Action |
|---|---|---|
| `0 COMPROMISED, NOT PATCHED - ...` / `1 COMPROMISED, PATCHED - ...` | IIS answered an exploit request with 200, or attacker traces were found (files in `Windows\Temp`/`ProgramData`, `o_??????.txt` command output, compiled `aspnet_webadmin` page in `Temporary ASP.NET Files`, `_vti_<6 hex>.aspx` webshell in a web root, `MicrosoftEdgeUpdateTask<4 hex>` scheduled task, `MicrosoftEdgeUpdate.cmd` in a startup folder, Defender exclusion for `netsvc`/`EdgeComponentStaging`/`Windows\Temp`, process from `Windows\Temp`, shell or discovery command started by `w3wp` now or in Security 4688/Sysmon history, connection to a known attacker IP, encoded download command). `0` means the hole is still open | Incident: isolate, investigate, rebuild or clean, rotate machineKey and secrets |
| `1 COMPROMISED BACKEND - ...` (Linux) | A proxy forwarded an exploit and the IIS server behind it answered 200 | Find the backend in the details, treat it as compromised |
| `2 UNDER ATTACK, NOT PATCHED - attacks failed, no sign that code ran` | Exploit attempts seen, no 200 and no host traces, server unpatched | Patch today |
| `2 UNDER ATTACK, NOT PATCHED - N attacks got HTTP 500, cannot rule out that code ran - check EDR` | As above, but exploit requests got 500 and ASP.NET events do not show they were compile errors. Injected code can run before the error | Patch today; check EDR for `w3wp` child processes at the 500 times in the details |
| `3 NOT PATCHED - IIS installed, no attacks seen in the logs` | IIS installed and unpatched, no attempts seen. Says nothing about internet exposure: see `nemesiisInternet` | Patch |
| `4 ATTACKED, PATCHED - attacks failed, no sign that code ran` | Attempts seen, no 200 and no host traces, server patched now. It may not have been patched when the attempts came | Rotate machineKey; watch |
| `4 ATTACKED, PATCHED - N attacks got HTTP 500, cannot rule out that code ran - check EDR` | As above, with unexplained 500s | Check EDR at the 500 times before closing |
| `... - ONLY INTERNAL SOURCE, SHORT BURST: own scanner? possible false positive` | Every exploit request came from a private address within 6 hours: usually the customer's own vulnerability scanner, a possible false positive. The details mark the addresses `[internal]` | Find out what the address is before acting: scanner = a test; unknown = treat as real |
| `... - VIA INTERNAL ADDRESS: a proxy or NAT hides the real attacker` | Every exploit request came from a private address, spread over more than 6 hours: internet attacks passed on by a proxy, load balancer or firewall NAT | Treat as real; the device in front has the real source addresses |
| `... \| IIS2BLEED PATTERN` (suffix on any status) | A client got 404 on an 8.3 short name (`WEB~1.CON`) and then 206 Partial Content: IIS2Bleed (CVE-2026-145705) probing. web.config, with any explicit machineKey and connection strings, may have leaked | Check the Windows CU (`iisCveStatus`), rotate machineKey and web.config secrets |
| `4 ATTACKED VIA PROXY - ...` (Linux) | Exploit requests passed the proxy, none answered 200 | Check that the backend is patched |
| `OK PATCHED - fix installed, no attacks seen in the logs` | IIS patched, no attempts seen | None |
| `OK NO IIS - IIS is not installed, not affected` | No IIS (Linux: no exploit traffic) | None |
| `SCAN FAILED - the scan stopped with an error, see scan details` | The script crashed; the error is in the details field | Fix and rerun |

COMPROMISED reasons: `attacker files or activity found on the server`, `attacker ran commands (N requests)`, or
`attacker code ran, test payloads only, no commands seen`. Status values are cut at 190 characters; the details hold
the full evidence.

A status can carry a patch qualifier: `(fix installed, restart needed)`, `(patch state unknown)` or
`(no fix exists for this Windows version)`
(Server 2008 R2, 2012, 2012 R2: Microsoft lists no fix, so isolate or retire them).

Unpatched means either of:

- `iisCveStatus` (written by "Detect IIS CVE-2026-12") is `SARBAR_IIS`, or
- IIS is running and `System.Web.dll` is older than the fixed .NET build: 4.7.4152 for 4.6.2-4.7.2,
  4.8.4813 for 4.8, 4.8.9366 for 4.8.1. Microsoft ships the fix as a .NET Framework update separate from
  the Windows cumulative update, so a server can be current on the CU and still be vulnerable.
- a `.NET v2.0` (3.5) app pool exists and `System.Web.dll` 2.0.50727 is older than the per-OS fixed build:
  .8990 on 2016, .9077 on 2019, .9192 on 2022/2025 (Rapid7's copy of the MSRC table; confirm against MSRC).
  `nemesiisDetails` says when the file is patched on disk but a reboot is pending.

Server 2012/2012 R2 has no fix; with IIS it stays `3 NOT PATCHED`. A 200 from an internal address
usually means a reverse proxy or load balancer; find the real source in the proxy's logs.

## Script variables (optional)

| Variable | Default | Effect |
|---|---|---|
| `daysBack` | 30 | How far back to read logs and events |
| `patchStatusField` | `iisCveStatus` | Field holding the patch verdict (Windows only) |

## Rollout

1. Create the five fields.
2. Add both scripts to the Automation Library (Windows: PowerShell, Linux: ShellScript), run as
   SYSTEM / root, timeout 10 minutes.
3. Run once now on all Windows and Linux devices, then schedule daily in the server and workstation
   policies.
4. Device groups (dynamic filter on the custom field):
   - `NemesIIS - Compromised`: `nemesiisStatus` contains `COMPROMISED`
   - `NemesIIS - Needs action`: match any of `COMPROMISED`, `NOT PATCHED`
   - `NemesIIS - Scan failed`: `nemesiisStatus` contains `SCAN FAILED`
   - `NemesIIS - Execution not ruled out`: `nemesiisStatus` contains `NOT RULED OUT`
   - `NemesIIS - IIS2Bleed`: `nemesiisStatus` contains `IIS2BLEED`
5. Report: a custom-fields device report with organization, device, `nemesiisStatus`,
   `nemesiisExploitCount`, `nemesiisAttemptCount`, `nemesiisLastSeen`, sorted by exploit count.
6. Alerting: a custom-field policy condition on `nemesiisStatus` contains `COMPROMISED` that creates a
   ticket.

The filter, report and condition steps were not checked against the NinjaOne UI; the menu names may differ.

## IOCs

From our first confirmed case (2026-12-10) and public reporting (Huntress, Blackpoint, Field Effect, Acronis, Talos).
Extend `$iocPaths`, `$iocGlobs` and `$iocIPs` in `Detect-Nemesiis.ps1` as new cases appear.

- Request shape (CERT-EU, TrustedSec, Censys): any `WinSxS` page (Censys found 55-65 usable pages per OS, so
  `aspnet_webadmin` is only the PoC's choice); Unicode quotes and line separators encoded (`%E2%80%9C`, `%E2%80%9D`,
  `%E2%80%A8`, `%E2%80%A9`, `%EF%BC%82`, `%u201D`...) or literal, since IIS logs decoded UTF-8; VB directives
  `Shared Sub New`, `Sub R(__ctrl)`, `#If`/`%23If`, `#Const`, `#ExternalSource`; 3+ dot path segments `/.../`; the stem
  `/:",1)` IIS logs once it strips the cookieless `/(X(A))/` segment (Huntress, Field Effect). Probes echo `NEMESIIS-RCE`.
  The User-Agent and other client headers are never matched. Before 2026-12-08 only the specific markers (WinSxS,
  aspnet_webadmin, VB directives) count, since generic traversal scanners also send `/.../` and odd quotes.
- Execution evidence that overrides the status code: an ASP.NET event for a WinSxS page with the `Cannot use a leading ..
  to exit above the top directory` exception or a `.cctor` frame (raised after the page ran; Searchlight, Unit 42), and
  `csc.exe`/`vbc.exe` started by `w3wp` within 15 seconds of an exploit request (reached compilation)
- `C:\Windows\Temp\EdgeComponentStaging\python-3.11.7-embed-amd64\pythonw.exe`
- `C:\Windows\Temp\inst.bat` (GravityZone `CMD:Heur.BZC.ONG.Pantera.218`)
- `45.86.68.64` (stage-2 `1.ps1` download), `68.164.5.179:443` (C2 from `pythonw.exe`)
- Public reporting: `C:\Windows\Temp\o_??????.txt` (command output), `gp.exe` (GodPotato), `svchost.exe` and
  `nm-helper.exe` in `Windows\Temp`, `C:\ProgramData\netsvc` (miner); IPs `129.226.91.205`, `38.102.85.181`,
  `45.39.198.18`, `179.43.175.22`
- Field Effect: `w<8 hex>.aspx` webshell and `zz_probe.txt` write tests in web roots (also the Essentials `WebApps\Site`);
  `o_<6>.txt`, `nmx_<8 hex>.txt`, `KB<digits>.tmp` (whoami output), `%TEMP%\o` with `ENDNMSS`, `svchost.exe_<n>.b64`,
  `s.b64`, `p.ps1`, `winsvc.exe`, `nw.exe`, `svc.exe`, zoom.exe + `WINMM.dll` in `%TEMP%\W<digits>`; tasks `WinComponent`,
  `WinUpdate`, `WinWatchdog`; Run value and startup `WinComponent`; checked in every temp folder an app pool can use
- Acronis: `tmp*.tmp` of exactly 1,629,184 bytes, `C:\ProgramData\winsvc.exe`, `b\wx.exe`, tasks `ZV7HqjIjz5`(`Svc`),
  Run value `suFvKXWtWck`, local accounts `svc_iis<6 hex>` and `svc32`
- 21 SHA-256 sample hashes (Field Effect, Huntress, Rapid7), compared against exe/dll/script files written since
  2026-12-08 in temp folders and the `ProgramData` root
- Network: 28 attacker IPs (live connections, PowerShell 4104/400), attacker domains in the DNS cache (`moneroocean`,
  `888317.xyz`, `f1push-eino.workers.dev`...); `nip.io`, `sslip.io` and `filebin.net` are review leads only
- Defender detections (events 1116/1117) since 2026-12-08: webshell, potato, miner, Cobalt Strike, ConPtyShell, NukeRAT,
  Mallox names, or any detection under `inetpub`, `Temporary ASP.NET Files` or `Windows\Temp`, are IOCs
- Huntress: `_vti_<6 hex>.aspx` webshells in `aspnet_client`, `system_web`, `Config`, `App_Start`; scheduled task
  `MicrosoftEdgeUpdateTask<4 hex>`; `%Startup%\MicrosoftEdgeUpdate.cmd`; Defender exclusion for `C:\ProgramData\netsvc`
- Field Effect, from 2026-12-11: commands ride in `X-NT`, `X-C` or `X-Cmd` request headers, which IIS does not log. A
  command that ran ends as a 500 with `sc-win32-status` 1236 after about 22 seconds. A client that gives up looks the same,
  so such requests are listed as `POSSIBLE HEADER COMMANDS` and the status says "look like header commands that ran -
  check EDR"; they do not count as successful. Needs the `time-taken` and `sc-win32-status` log fields (on by default).
- Huntress, Talos: `default_jsbg.ashx`, `lib_<rand>.aspx`, `svc_<6>.aspx`, `inject_memshell.aspx` and `nem_<8 hex>.txt` in
  web roots; a `.q7x` handler mapping in web.config; `nemesis_part_<n>.txt` in temp folders; `C:\ProgramData\pwsh.exe`,
  `ProgramData\WinHost`, `Public\ws.b64`, `Public\pot.ps1`, `Public\Music\6666.msi` and `sspicli.dll`; task `npp_<n>`;
  domains `nemesis-relay.*.workers.dev`, `downlsrv.com`; `fltmc`, `msbuild`, `appcmd` and `aspnet_regiis` under `w3wp`
- Not counted as exploits: user agents `nemesiis-cve-2026-142748-poc`, `Nemesiis-Auditor` and `exposure-check`
  (public checkers; Previdian, TrustedSec), and 200s on requests whose only match is an odd quote or a `...` segment
- IIS2Bleed (Equixly, ThreatMon): 404 on an 8.3 short name such as `WEB~1.CON`, then 206 to the same client
- Attackers search for `machineKey`. Patching does not invalidate a stolen key, so rotate it (and
  web.config secrets) on any `COMPROMISED` server, even after patching.

## Limits

- A success means HTTP 200 on an exploit-shaped request. Status codes prove neither
  way: a 200 can come back without execution (Field Effect), and a 500 can
  follow code that already ran (Huntress), so unexplained 500s say `execution not ruled out`. A 500 that
  ASP.NET logged as a compile error is counted as not executed, since a failed compile leaves nothing to run.
- Requests that leave no IIS log (logging off, logs older than `daysBack` or deleted) are missed; the
  host-IOC checks cover part of that gap.
- Process history needs process-creation auditing (Security 4688 with command line) or Sysmon. 4688 has the
  parent process name from Server 2016; the details say per device whether either source is on.
- `REVIEW` lines in the details are leads, not proof, and do not change the status: pages created in web roots
  since 2026-12-08 (deployments show up too), new scheduled tasks that run scripts, new startup files, and
  other processes `w3wp` started.
- `Explicit machineKey` counts app-root web.config files and the framework web.config/machine.config with a
  hard-coded key. Key values are never written to the fields. Auto-generated keys live in the registry and
  are not counted, but still need rotating on a compromised server.
- The web-root scan recurses every site's physical path; a site rooted at a large data folder makes the run slower.
- `PATCH WEAKENED` in the details means `Switch.System.Web.UseLegacySuspiciousPhysicalPathCheck`,
  `aspnet:UseLegacySuspiciousPhysicalPathCheck` or `Switch.System.CodeDom.Compiler.DoNotSanitizeCodeDomPragmaFileName`
  is set to true in a web.config or machine.config (TrustedSec: they turn protections back off). Remove it.
- `KEY THEFT` in the details means a `w3wp` child command read `machineKey` or `AutoGenKeys`: rotate keys.
- IIS2Bleed: a client counts when a 206 follows one of its short-name 404s within an hour. `name-exists` counts 404s with
  `sc-win32-status` 0, meaning the short name exists on disk (ionsec). The exposure line shows HTTP/2 (a missing
  `EnableHttp2Tls` means on), HTTPS bindings with `sslFlags` 4 (HTTP/2 off), app web.config files that have an 8.3 name,
  `runAllManagedModulesForAllRequests="true"` (closes the web.config route), and bugcheck 0x3B crashes (failed attempts).
  Microsoft does not list Server 2016 as affected.
- PowerShell 4104 warnings are matched against attacker IPs, domains and loader strings. Script blocks that name this
  detector or run from the NinjaOne agent's scripting folder are skipped, since they contain the same strings. So are
  IIS2heal's scripts (`Secure-IISServer.ps1`, `Rotate-IISMachineKey.ps1`, `Find-IISCompromise.ps1`, and the steps its
  wrapper saves in `%windir%\Temp\IISSecure`), which otherwise show up as a false COMPROMISED verdict after a rotation.
  Any other script block with three or more different indicators is a hunting or remediation tool, not a loader: it is
  listed under REVIEW instead. Reads of `AutoGenKeys` alone are REVIEW too, since rotation tools do the same.
- Successful exploits from private addresses only get "from internal address" in the status: usually the customer's own
  vulnerability scanner, or a proxy in front that hides the real client (check its logs).
- In-memory payloads leave no process, file or 4688 event; a clean result is not proof. Security 4663 on the WinSxS page
  (Huntress, Field Effect) is the high-fidelity signal but needs a SACL set beforehand; this script does not set one.
- The Windows script runs on PowerShell 2.0 (Server 2008 R2) and later.
- The IIS log parser reads every line with the `#Fields:` header above it (IIS writes a new one after a restart or a
  logging change) and counts columns from the end of the line.
- The Linux script reads combined/common log format for the status code. A HAProxy or custom format
  still counts attempts, but `answered 200` stays 0.

## Internet reachability

Only a test from outside proves a server is reachable. The detector weighs what the server itself shows and writes the
verdict to `nemesiisInternet` and the `Internet:` line in the details. It counts addresses and never writes client IPs.

- Sources: client IPs in the site logs and HTTPERR (only on IIS binding ports, since http.sys also serves WinRM, WSUS and
  ADFS), X-Forwarded-For style log columns, a public IP on a network adapter IIS is bound to, and live connections to IIS
  from public addresses. Azure's 168.63.129.16 probe address and CGNAT count as private.
- `REACHABLE`: public clients from 5 or more /24 networks, or a live connection from a public address now.
  `REACHABLE via proxy`: the same, seen in X-Forwarded-For, or exploit attempts arriving through an internal address
  over 6 hours or more (a proxy, load balancer or NAT passing internet traffic on).
- `LIKELY`: public clients from fewer than 5 /24 networks (VPN users or partners can cause this), or a public IP on an
  adapter IIS listens on, or public addresses in X-Forwarded-For only.
- `BEHIND PROXY?`: no public client, 95% of requests come from up to three private addresses, and either an
  X-Forwarded-For column or exploit attempts from those addresses. Check what is in front. Internal servers with a few
  internal users count as `NOT SEEN` instead.
- `NOT SEEN`: only private clients in at least 7 days of logs. Strong evidence, not proof.
- `UNKNOWN`: no readable log lines, less than 7 days of logs, or sites that log off, ETW-only, central binary or a
  non-W3C format.
- The site logs are read newest first and the reader stops after 50 public clients or 200 MB, so busy servers stay quick.

## Machine key rotation

Detect-Nemesiis writes its advice to the Text field `nemesiisKeyRotation` (also a line near the top of the details). The
leading keyword is what to filter on:

| Value | Means |
|---|---|
| `ROTATE ALL - code ran: change machine keys, N password(s) + N other secret(s) in web.config, all app pool secrets; consider rebuild` | status COMPROMISED: change everything the attacker could read |
| `ROTATE - web.config may have leaked: change machine keys and ...` | IIS2Bleed pattern in the logs |
| `ROTATE - attacked: change the machine keys (...)` | exploit attempts or ASP.NET exploit events, no evidence that code ran |
| `ROTATE MANUAL (key written in web.config: check for a web farm first) - ...` / `ROTATE ALL MANUAL (...)` | any ROTATE where a machineKey is written into web.config: other servers may share it |
| `OPTIONAL - not attacked; advised if internet-facing (CISA): ...` | keys or secrets in web.config, no attempts |
| `NOT NEEDED - not attacked, and no keys, passwords or secrets in web.config` / `n/a - IIS is not installed, nothing to rotate` | nothing to do |
| `PATCH FIRST (fix missing \| restart to finish the fix \| patch state unknown), then ...` | any of the above while the NemesIIS fix isn't in effect: a key rotated now can be read again |
| `NO FIX FOR THIS OS - isolate or retire the server, then ...` | 2008 R2, 2012, 2012 R2 |
| `DONE - keys rotated <time> UTC, no successful attack since (was: ...)` | rotated (registry marker), and no successful exploit since |

For a person on the server, use the interactive toolkit (see the main README): it adds the web farm check, the site
check and the rollback menu. `src/Rotate-IISMachineKey.ps1` also runs on its own from NinjaOne, on each server
Detect-Nemesiis flagged; it needs no variables and rotates whenever it runs, except:

- BLOCKED when the NemesIIS fix (`System.Web.dll`) or the IIS2Bleed fix (Windows build) is missing, a reboot is
  pending, or the OS has no NemesIIS fix: a key rotated while a hole is open can be read again.
- BLOCKED when a membership provider stores passwords encrypted with the machine key (`Force = true` overrides).
- BLOCKED when a machine key is written into web.config, since other servers may share it: use the toolkit, which
  checks for a web farm (`Force = true` overrides when you know there is none).
- ALREADY_DONE when the server was rotated before (`Force = true` rotates again).
It doesn't read the detector's advice; the rotation marker it writes is what turns the advice into `DONE`.
- OUT_OF_SCOPE on SharePoint, Exchange, a client OS or a server without IIS.

Don't run it across the fleet: every run signs users out. It backs up every file and registry value it changes to
`%ProgramData%\Dizparc-Nemesiis\Backups\<time>-<server>` and verifies the copies before changing anything; roll back
with the toolkit's menu option 2.
After DONE, FAILED or PARTIAL it writes the outcome to `nemesiisKeyRotation`. Optional variables: `Apply = false` (dry run),
`KeyMode` (Replace or Remove), `Force`, `BackupRoot`.

Both scripts keep their result in `HKLM\SOFTWARE\Dizparc\Nemesiis` (one value per field) and print it, so they work
without NinjaOne. Where the NinjaOne agent exists they also write the custom fields, which are a copy for groups and
reports.

Rotating signs every user out, restarts IIS for a few seconds, and can make data an app encrypted with the machine
key unreadable. Web farms need the same key on every node, and SharePoint and Exchange have their own key setup (the script
refuses both). Passwords and other secrets in web.config are listed by name in `nemesiisDetails` ("Secrets in web.config":
connection-string passwords, appSettings whose name looks like a key, token or password, storage and Service Bus keys,
SAS signatures, SMTP and impersonation passwords). Rotation doesn't change them: change each one at its source.
