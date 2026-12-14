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

| Name | Label | Type | Content |
|---|---|---|---|
| `nemesiisStatus` | NemesIIS: status | Text | Plain-language verdict, see below |
| `nemesiisExploitCount` | NemesIIS: successful exploits | Integer | Exploit requests IIS answered with HTTP 200 (attacker code most likely ran) |
| `nemesiisAttemptCount` | NemesIIS: exploit attempts | Integer | All exploit requests found in IIS logs |
| `nemesiisLastSeen` | NemesIIS: last hit (UTC) | Text | Time of the last successful exploit, else the last attempt |
| `nemesiisDetails` | NemesIIS: scan details | Multi-line | Evidence: OS, .NET and patch build, IIS, log stats, 200 and 500 requests, sources, ASP.NET events, IIS2Bleed pattern, explicit machineKey files, w3wp process history, attacker files, review leads |
| `nemesiisKeyRotation` | Nemes IIS: Key Rotation | Text | Rotation advice from the detector; the rotation writes its outcome here (see Machine key rotation) |

Limits that matter: Text 200 characters, Multi-line 10,000 (the scripts cut details at 9,900).

### Status values

The number sorts the list by urgency; device groups filter on the capitals.

| Status | Means | Action |
|---|---|---|
| `0 COMPROMISED, NOT PATCHED - ...` / `1 COMPROMISED, PATCHED - ...` | IIS answered an exploit request with 200, or attacker traces were found (files in `Windows\Temp`/`ProgramData`, `o_??????.txt` command output, compiled `aspnet_webadmin` page in `Temporary ASP.NET Files`, `_vti_<6 hex>.aspx` webshell in a web root, `MicrosoftEdgeUpdateTask<4 hex>` scheduled task, `MicrosoftEdgeUpdate.cmd` in a startup folder, Defender exclusion for `netsvc`/`EdgeComponentStaging`/`Windows\Temp`, process from `Windows\Temp`, shell or discovery command started by `w3wp` now or in Security 4688/Sysmon history, connection to a known attacker IP, encoded download command). `0` means the hole is still open | Incident: isolate, investigate, rebuild or clean, rotate machineKey and secrets |
| `1 COMPROMISED BACKEND - ...` (Linux) | A proxy forwarded an exploit and the IIS server behind it answered 200 | Find the backend in the details, treat it as compromised |
| `2 UNDER ATTACK, NOT PATCHED - no evidence of execution` | Exploit attempts seen, no 200 and no host traces, server unpatched | Patch today |
| `2 UNDER ATTACK, NOT PATCHED - HTTP 500 on N attempts, execution not ruled out - check EDR` | As above, but exploit requests got 500 and ASP.NET events do not show they were compile errors. Injected code can run before the error | Patch today; check EDR for `w3wp` child processes at the 500 times in the details |
| `3 NOT PATCHED - ...` | IIS running and unpatched, no attempts seen | Patch |
| `4 ATTACKED, PATCHED - no evidence of execution` | Attempts seen, no 200 and no host traces, server patched now. It may not have been patched when the attempts came | Rotate machineKey; watch |
| `4 ATTACKED, PATCHED - HTTP 500 on N attempts, execution not ruled out - check EDR` | As above, with unexplained 500s | Check EDR at the 500 times before closing |
| `... \| IIS2BLEED PATTERN` (suffix on any status) | A client got 404 on an 8.3 short name (`WEB~1.CON`) and then 206 Partial Content: IIS2Bleed (CVE-2026-145705) probing. web.config, with any explicit machineKey and connection strings, may have leaked | Check the Windows CU (`iisCveStatus`), rotate machineKey and web.config secrets |
| `4 ATTACKED VIA PROXY - ...` (Linux) | Exploit requests passed the proxy, none answered 200 | Check that the backend is patched |
| `OK PATCHED - ...` | IIS patched, no attempts seen | None |
| `OK NO IIS - not affected` | No IIS (Linux: no exploit traffic) | None |
| `SCAN FAILED - see details field` | The script crashed; the error is in the details field | Fix and rerun |

A status can carry a patch qualifier: `(patched on disk, restart needed)`, `(patch state unknown)` or `(no fix for this OS)`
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

From the first confirmed case (VAKUUMSRV02, 2026-12-10) and public reporting (Huntress, Blackpoint).
Extend `$iocPaths`, `$iocGlobs` and `$iocIPs` in `Detect-Nemesiis.ps1` as new cases appear.

- Request shape (CERT-EU, TrustedSec, Censys): any `WinSxS` page (Censys found 55-65 usable pages per OS, so
  `aspnet_webadmin` is only the PoC's choice); Unicode quotes and line separators encoded (`%E2%80%9C`, `%E2%80%9D`,
  `%E2%80%A8`, `%E2%80%A9`, `%EF%BC%82`, `%u201D`...) or literal, since IIS logs decoded UTF-8; VB directives
  `Shared Sub New`, `%23If`, `%23Const`, `%23ExternalSource`; 3+ dot path segments `/.../`. Probes echo `NEMESIIS-RCE`.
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
- IIS2Bleed (Equixly, ThreatMon): 404 on an 8.3 short name such as `WEB~1.CON`, then 206 to the same client
- Attackers search for `machineKey`. Patching does not invalidate a stolen key, so rotate it (and
  web.config secrets) on any `COMPROMISED` server, even after patching.

## Limits

- A success means HTTP 200 on an exploit request. No status code proves an attempt failed: a 500 can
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
- In-memory payloads leave no process, file or 4688 event; a clean result is not proof. Security 4663 on the WinSxS page
  (Huntress, Field Effect) is the high-fidelity signal but needs a SACL set beforehand; this script does not set one.
- The Windows script runs on PowerShell 2.0 (Server 2008 R2) and later.
- The IIS log parser reads each file's last `#Fields:` header and counts columns from the end of the line.
- The Linux script reads combined/common log format for the status code. A HAProxy or custom format
  still counts attempts, but `answered 200` stays 0.

## Machine key rotation

Detect-Nemesiis 1.10 writes its advice to the Text field `nemesiisKeyRotation` (also the third line of the details):

| Advice | When |
|---|---|
| `ROTATE ALL - code ran ...` | status COMPROMISED: machine keys, web.config passwords and other secrets, and every secret the app pool could read; consider a rebuild |
| `ROTATE - IIS2Bleed leak ...` | IIS2Bleed pattern in the logs: machine keys, web.config passwords and other secrets |
| `ROTATE - attacked ...` | exploit attempts or ASP.NET exploit events, no evidence that code ran |
| `ROTATE MANUAL (...) - ...` / `ROTATE ALL MANUAL (...) - ...` | any ROTATE where a machineKey is written into web.config: check whether other servers share it (web farm) before rotating |
| `OPTIONAL - no attempts seen ...` | explicit keys or passwords in web.config, no attempts (CISA rotates on every internet-facing server) |
| `NOT NEEDED ...` / `n/a ...` | no attempts and nothing in web.config, or no IIS |
| `PATCH FIRST (...), then ...` | any of the above while the NemesIIS fix isn't in effect: rotating now doesn't hold |
| `NO FIX FOR THIS OS ...` | 2008 R2, 2012, 2012 R2: isolate or retire |
| `DONE <time>Z ...` | rotated (registry marker), and no HTTP 200 exploit since |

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
