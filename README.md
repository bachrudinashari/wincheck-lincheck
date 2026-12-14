# wincheck / lincheck

Two single-file scripts for local privilege escalation triage, written for OSCP exam preparation.

| Script | Target | Needs |
|---|---|---|
| `wincheck.ps1` | Windows | PowerShell 2.0 or newer (tested on 4.0 and 5.1) |
| `lincheck.sh` | Linux | POSIX `sh` (tested with `sh`, `bash`, `dash`, `busybox sh`) |

**Enumeration only.** The scripts read the host and print what they find, with the command you could try next.
They exploit nothing, change nothing on the host, and never try a password, hash or key they found.
`wincheck.ps1` also opens the passwords that programs saved for the account it runs as, and prints them (see below).

## Usage

Windows:

```powershell
powershell -ep bypass -File .\wincheck.ps1
```

Linux:

```bash
sh lincheck.sh
```

No flags. The plain run does every check. Triage takes about 2 minutes on Windows and about 30 seconds on Linux,
then a 70 second watch for processes that start and files that change.

## Reading the output

| Tag | Meaning |
|---|---|
| `[VULN] [type]` (wincheck), `[!!] [type]` (lincheck) | a route to try now; the words in `[ ]` name the technique |
| `[+]` | worth a look |
| `[k]` | version in a vulnerable range, patch level unknown: last resort |

Read the numbered summary at the end first. The screen and the report file hold the findings only.
Under the summary, wincheck lists every saved secret it found and did not open, each with the one way that opens it.
Every long list (services, ports, folders, more password lines) goes to a second file, `*-lists.txt`.

## What it does and what it never does

| Does | Never |
|---|---|
| reads files, registry, ACLs, services, tasks, cron, units, processes, ports | writes outside its report folder |
| asks LDAP with the identity of the shell (domain member) | changes a service, task, account, group or file mode |
| prints the command for the next step | runs that command |
| lists every password candidate with its source | tries a password, hash or key it found |
| opens saved passwords of the account it runs as (wincheck) | reads LSASS, SAM or LSA secrets, or the DPAPI keys of another user |
| names GTFOBins binaries in sudo rules, SUID files, capabilities | runs a command through a sudo rule, SUID file, doas or pkexec |

Besides reads, `lincheck.sh` runs the probes that linPEAS and LinEnum-ng also run in a plain run: `sudo -n -l`,
`sudoedit -n -s /` and `sudo -n -R woot woot` (no payload), one MySQL login as `root` and one PostgreSQL login as
`postgres` (no password, then the vendor default, followed by `select 1`), and `sg <group> -c id`.
`wincheck.ps1` logs in to a local SQL Server with the token of the shell and runs `SELECT` on system views only.

## Saved passwords that wincheck opens

Run it again in every new shell: each account opens its own saved passwords. What is printed in clear:

| Source | How it is opened |
|---|---|
| Chrome, Edge, Brave, Opera, Vivaldi saved logins | profile key through DPAPI of the account, then AES-GCM |
| Credential Manager, generic credentials | `CredEnumerateW`, as any program of that user may |
| `.rdp` files, RDCMan `.rdg`, DPAPI values in config files | DPAPI of the account |
| mRemoteNG `confCons.xml` | the default master password |
| WinSCP (registry and `WinSCP.ini`), FileZilla, CoreFTP, HeidiSQL, DBeaver, VNC | the fixed key or encoding of the vendor |
| Outlook mail accounts | DPAPI of the account |
| Pidgin, Maven and similar client files in the own profile | clear text in the file |
| Wi-Fi keys, IIS app pool and virtual directory accounts | `netsh` and `appcmd`, from an admin shell only |

What stays closed, and is listed with the way to open it: secrets of another user, domain passwords in Credential
Manager, browser logins bound to the browser program (prefix `v20`), Firefox, a custom master password, KeePass
databases, and everything in a ConstrainedLanguage shell or a network logon where DPAPI is not available.
SAM, LSA secrets and LSASS are never read: the report prints the command and you run it.

## Compared with winPEAS and linPEAS

| | wincheck / lincheck | winPEAS / linPEAS |
|---|---|---|
| Goal | short first pass: what to try now | complete dump of everything readable |
| Screen output | findings only, about 100 to 200 lines | thousands of lines, colour coded |
| A finding | tagged, typed, with the next command | highlighted line, you connect the dots |
| Passwords | found ones are listed with their source, saved ones of the own account are opened (wincheck), none is tried | linPEAS `-a` tries `su` with common passwords |
| Acting checks | none beyond the probes listed above | some (bug probes, mount tests, DB logins) |
| Coverage | host privilege escalation, AD reads from a domain member | wider: cloud, containers, browsers, many products |

### What gets detected

`yes` = flagged as a route to try (`[VULN]`, `[!!]`, or a PEASS line highlighted as a finding).
`shown` = the fact is somewhere in the output, but not flagged: you have to connect it yourself. `no` = not in the output.

Windows:

| Technique | wincheck | winPEAS.ps1 |
|---|---|---|
| Writable service binary, unquoted service path with a writable folder | yes | yes |
| Service DACL lets you change the config | yes | shown |
| Service registry key writable, or create-subkey only (Performance DLL) | yes | shown |
| Service `FailureCommand` program writable | yes | shown |
| Disabled service that you may reconfigure, trigger-start service with a writable binary | yes | shown / yes |
| SYSTEM task whose script you can write, task itself not readable | yes | no |
| SYSTEM task with a COM handler, class DLL writable | yes | no |
| `Run` program writable / `RunOnceEx` program writable | yes | yes / no |
| Writable folder in the system PATH, with the missing DLL names that fit the build | yes | shown |
| AlwaysInstallElevated | yes | yes |
| Winlogon `DefaultPassword` | yes | no |
| `Unattend.xml` password (base64 decoded), `sysprep.inf` password | yes | shown / no |
| GPP `cpassword` | yes | shown |
| McAfee `SiteList.xml`, cloud credential files of another user | yes | yes |
| TightVNC password in the registry, WinSCP stored password (both decoded) | yes | no |
| PuTTY session with a proxy password | yes | shown |
| Openfire embedded database | yes | no |
| KeePass `.kdbx`, `id_rsa`, `.rdp`, PSCredential Clixml of another user | yes | no |
| Readable copies of the SAM / SYSTEM hives | yes | no |
| Admin password in a program `.config`, machine `web.config`, IIS log query string | yes | no |
| Writable web root served by another account | yes | no |
| Password in the Recycle Bin, saved `cmdkey` credential, transcript folder | shown | shown |
| PowerShell history of another user, `RunMRU` line, alternate data stream, password in a registry value | shown | no |
| Port bound to 127.0.0.1 by SYSTEM, static route to another network | shown | shown |

Also in wincheck: token privileges with the matching technique, UAC level, Service Control Manager DACL, JEA role
files, Point and Print, SecureString files, a local SQL Server (sysadmin, impersonation, linked servers), a debug
port on localhost, and from a domain member over LDAP: Kerberoast and AS-REP accounts, delegation, passwords in
attributes, object rights of the account, DCSync rights, gMSA readers, writable GPOs and logon scripts, AD CS
templates (ESC1 to ESC4).

Linux:

| Technique | lincheck | linPEAS `-a` |
|---|---|---|
| sudo rule on a GTFOBins binary | yes | shown |
| sudo keeps `LD_PRELOAD` | yes | yes |
| SUID GTFOBins binary | yes | yes |
| Custom SUID binary that calls a command without a path (static binary too) | yes | shown |
| SUID binary with a RUNPATH into a writable folder | yes | shown |
| Capability `cap_setuid` on an interpreter | yes | yes |
| Root cron job runs a script you can write | yes | shown |
| Root cron job with a `tar` wildcard in a writable folder (payload named) | yes | shown |
| `/etc/crontab` PATH holds a writable folder | yes | yes |
| Writable folder above a script of a root timer or unit | yes | shown |
| Root Python script that imports from a writable folder | yes | shown |
| Writable `/etc/passwd` | yes | yes |
| NFS export with `no_root_squash` | yes | yes |
| Password on the command line of a root cron job or process | yes | shown |
| Readable private key of another account, root key in a backup folder | yes | shown |
| Password in git history (a removed line counts) | yes | shown |
| Password in `.env` or `config.php` (paired with the account the file names) | shown | shown |
| doas rule when the config is not readable | shown | shown |
| Root web application on 127.0.0.1 (page title printed) | shown | shown |

Also in lincheck: capability bits decoded without `capsh`, systemd units, sockets, D-Bus and polkit, Python `.pth`
and `__pycache__` hijack, writable `php.ini`, container and group routes (docker, lxd, disk), `core_pattern`,
restricted shells, and one list of every password candidate with its source.

From one run of each tool as a low-privilege user. winPEAS.ps1 was stopped after 3 minutes, so `no` means "not in that run".

## Running PEASS next to it

Put `winPEASx64.exe` (or `winPEASany.exe`, `winPEAS.bat`, `winPEAS.ps1`) or `linpeas.sh` in the same folder as the script.
It is then started in the background and its report is written next to the others.
lincheck starts linPEAS without the checks that act (bug probe, mount test, database logins, `su` tries).
Nothing from PEASS is included in this repository.

## OSCP exam

Built to stay inside the published exam rules as I read them: enumeration, no exploitation by the tool, no restricted tool is started.
Opening the saved passwords of the account the shell already runs as is a read with the keys of that account; no other account or host is touched.
This is my reading, not an approval from OffSec. Read the current exam guide yourself before you rely on any tool.

Use only on machines you are allowed to test.

## Credits

Binary tables from [GTFOBins](https://gtfobins.github.io/), default name lists and ideas from
[PEASS-ng](https://github.com/peass-ng/PEASS-ng), [PrivescCheck](https://github.com/itm4n/PrivescCheck),
LinEnum-ng and [HackTricks](https://book.hacktricks.wiki/).
