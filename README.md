# wincheck / lincheck

Two single-file scripts for local privilege escalation triage, written for OSCP exam preparation.

| Script | Target | Needs |
|---|---|---|
| `wincheck.ps1` | Windows | PowerShell 2.0 or newer (tested on 4.0 and 5.1) |
| `lincheck.sh` | Linux | POSIX `sh` (tested with `sh`, `bash`, `dash`, `busybox sh`) |

**Enumeration only.** The scripts read the host and print what they find, with the command you could try next.
They exploit nothing, change nothing on the host, and never try a password, hash or key they found.

## Usage

On Kali, in the folder that holds the scripts:

```bash
python3 -m http.server 80
```

Windows target:

```powershell
iwr http://<KALI_IP>/wincheck.ps1 -OutFile wincheck.ps1
powershell -ep bypass -File .\wincheck.ps1
```

Linux target:

```bash
cd /dev/shm && wget http://<KALI_IP>/lincheck.sh && sh lincheck.sh
```

No flags. The plain run does every check. Triage takes about 100 seconds on Windows and about 30 seconds on Linux,
then a 70 second watch for processes that start and files that change.

## Reading the output

| Tag | Meaning |
|---|---|
| `[VULN] [type]` (wincheck), `[!!] [type]` (lincheck) | a route to try now; the words in `[ ]` name the technique |
| `[+]` | worth a look |
| `[k]` | version in a vulnerable range, patch level unknown: last resort |

Read the numbered summary at the end first. The screen and the report file hold the findings only.
Every long list (services, ports, folders, more password lines) goes to a second file, `*-lists.txt`.

## What it does and what it never does

| Does | Never |
|---|---|
| reads files, registry, ACLs, services, tasks, cron, units, processes, ports | writes outside its report folder |
| asks LDAP with the identity of the shell (domain member) | changes a service, task, account, group or file mode |
| prints the command for the next step | runs that command |
| lists every password candidate with its source | tries a password, hash or key it found |
| names GTFOBins binaries in sudo rules, SUID files, capabilities | runs a command through a sudo rule, SUID file, doas or pkexec |

Besides reads, `lincheck.sh` runs the probes that linPEAS and LinEnum-ng also run in a plain run: `sudo -n -l`,
`sudoedit -n -s /` and `sudo -n -R woot woot` (no payload), one MySQL login as `root` and one PostgreSQL login as
`postgres` (no password, then the vendor default, followed by `select 1`), and `sg <group> -c id`.
`wincheck.ps1` logs in to a local SQL Server with the token of the shell and runs `SELECT` on system views only.

## Compared with winPEAS and linPEAS

| | wincheck / lincheck | winPEAS / linPEAS |
|---|---|---|
| Goal | short first pass: what to try now | complete dump of everything readable |
| Screen output | findings only, about 100 to 200 lines | thousands of lines, colour coded |
| A finding | tagged, typed, with the next command | highlighted line, you connect the dots |
| Passwords | found ones are listed with their source, none is tried | linPEAS `-a` tries `su` with common passwords |
| Acting checks | none beyond the probes listed above | some (bug probes, mount tests, DB logins) |
| Coverage | host privilege escalation, AD reads from a domain member | wider: cloud, containers, browsers, many products |

Lab numbers (my own VMs with planted weaknesses, low-privilege user, one run each):

| Lab | Tool | Marked as a route | Shown only | Missed | Wrong marks | Time |
|---|---|---|---|---|---|---|
| Windows Server 2012 R2, 55 weaknesses, 7 decoys | wincheck | 35 | 20 | 0 | 0 | about 100 s |
| | winPEAS.ps1 | 9 | 16 | 30 | 1 | stopped after 180 s |
| Ubuntu 24.04, 21 weaknesses, 4 decoys | lincheck | 17 | 4 | 0 | 0 | about 40 s |
| | linPEAS `-a` | 6 | 15 | 0 | 4 | 708 s |

"Shown only" means the fact is in the output but not marked as a route. winPEAS was cut at 3 minutes while it was
still searching files, so part of its misses come from that. The wincheck counts are from an earlier build; the time is
that of the current one. These are small labs built by the author of the scripts: treat the numbers as an indication,
not a benchmark. The tools complement each other: run wincheck or lincheck first, then PEASS.

## Running PEASS next to it

Put `winPEASx64.exe` (or `winPEASany.exe`, `winPEAS.bat`, `winPEAS.ps1`) or `linpeas.sh` in the same folder as the script.
It is then started in the background and its report is written next to the others.
lincheck starts linPEAS without the checks that act (bug probe, mount test, database logins, `su` tries).
Nothing from PEASS is included in this repository.

## OSCP exam

Built to stay inside the published exam rules as I read them: enumeration, no exploitation by the tool, no restricted tool is started.
This is my reading, not an approval from OffSec. Read the current exam guide yourself before you rely on any tool.

Use only on machines you are allowed to test.

## Credits

Binary tables from [GTFOBins](https://gtfobins.github.io/), default name lists and ideas from
[PEASS-ng](https://github.com/peass-ng/PEASS-ng), [PrivescCheck](https://github.com/itm4n/PrivescCheck),
LinEnum-ng and [HackTricks](https://book.hacktricks.wiki/).
