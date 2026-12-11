# NemesIIS / IIS2Bleed machine key rotation

Rotates the ASP.NET machine keys on an IIS server after NemesIIS (CVE-2026-142748) or IIS2Bleed (CVE-2026-145705),
with a verified backup and a rollback. It does no detection: run it where the attack was found, or on any exposed
server you decide to rotate. Detection runs from NinjaOne (see below).

## Run it on a server

In Windows PowerShell started as administrator:
```
irm https://github.com/tgactual/nemesiis-toolkit/releases/latest/download/Nemesiis.ps1 | iex
```
If that fails with "Could not create SSL/TLS secure channel", the server's PowerShell doesn't use TLS 1.2 by default:
run `[Net.ServicePointManager]::SecurityProtocol = 'Tls12'` first, then the line above.

`Nemesiis.ps1` fetches the latest release each time, checks every file's SHA-256 against the release manifest, and
starts the guided tool. Without internet access it uses the last verified copy on the server.

Menu option 1 runs these steps, stops with an explanation when a check fails, and asks before every change:

1. Checks: administrator, PowerShell 5.1, IIS present, free disk space, pending restart, SharePoint or Exchange, and
   that both fixes are installed: NemesIIS (`System.Web.dll` from the December .NET Framework update) and IIS2Bleed
   (Windows build). Keys rotated while either hole is open can be stolen again, so it stops there.
2. Machine keys: what would change. A server rotated before is only
   rotated again if you say so. When a key is written into web.config, a web farm check compares key
   fingerprints with similarly named domain servers and any you name, read-only over the admin share. Servers that
   share the key get the same new key in the same run.
3. Rotation: backs up every file and registry value it will change and verifies the copies first. Type `ROTATE` to go
   ahead.
4. Site check: each site is requested locally before and after the rotation. If one stops answering, the tool offers
   the rollback right away.

Menu option 2 rolls back from a backup: files on this server and the farm peers, the auto-generated keys and the
rotation marker. The files as they were just before the rollback are saved first. Type `ROLLBACK` to go ahead.

## Where things are

| What | Where |
|---|---|
| Toolkit files | `%ProgramData%\Dizparc-Nemesiis\app\<version>` |
| Backups (they hold the old keys) | `%ProgramData%\Dizparc-Nemesiis\Backups\<time>-<server>` |
| Session logs | `%ProgramData%\Dizparc-Nemesiis\Logs\<server>-<time>` |
| Last result | `HKLM\SOFTWARE\Dizparc\Nemesiis` |

Every folder above is Administrators and SYSTEM only. The toolkit refuses to use one that already exists with other
permissions, or that is a link, and says so: check who made it, remove it, run again. The backup and log folders hold
old keys and hostnames: delete them once the incident is closed.

## Guardrails

- It never prints key values. Farm checks compare a 12-character SHA-256 fingerprint.
- It won't rotate while the NemesIIS or IIS2Bleed fix is missing or a restart is pending, on Windows versions with no
  NemesIIS fix (before Server 2016), on SharePoint or Exchange, with IIS Shared Configuration, or when a
  membership provider stores passwords encrypted with the machine key (those would be lost). Run on its own, it won't
  rotate a key written into web.config (possible web farm) without the tool's farm check or `Force = true`.
- When some keys can't be rotated (encrypted section, unreadable file, unknown app pool account) it reports PARTIAL
  and doesn't mark the server as done.
- It warns when `dataProtectorType` is set (sign-ins then use other keys), keeps `,IsolateApps` suffixes, follows
  `configSource`, includes `machine.config`, and leaves ASP.NET Core Data Protection keys alone.
- It only trusts backups whose folder and manifest belong to Administrators or SYSTEM.
- Antivirus may flag the scripts. Exclude
  `%ProgramData%\Dizparc-Nemesiis`. The bootstrap reports a removed file by name.

Rotating keys is not remediation. After attacker code ran, backdoors stay until the server is cleaned or rebuilt.

## NinjaOne

`src/Detect-Nemesiis.ps1` and `src/Investigate-NemesiisHost.ps1` run from NinjaOne and are not part of the download.
`src/Rotate-IISMachineKey.ps1` can also run per server from NinjaOne. See
[src/NINJA.md](src/NINJA.md) for the custom fields, groups and statuses.

## Releasing

```
pwsh tools/Publish-Release.ps1 -Version 1.1 -Notes 'What changed'
```

This checks that the scripts parse and are pure ASCII, writes `manifest.json` with SHA-256 hashes, tags the commit and
publishes the GitHub Release. Servers pick it up the next time someone runs `Nemesiis.ps1`. Pushing to `main` alone
changes nothing on the servers.
