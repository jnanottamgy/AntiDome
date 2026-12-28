# Threats: is something bad in here?
# Every check adds signs of trouble to suspects. judge, at the bottom, weighs them up.

# ---------------------------------------------------------------- reading names and commands

T=$(printf '\t')
DISGUISE='\.(pdf|docx?|xlsx?|pptx?|jpe?g|png|gif|txt|rtf|csv|mp[34]|mov|avi|mkv|zip|rar|7z|html?)[ ._]*\.(sh|command|tool|app|pkg|dmg|desktop|run|bin|elf|py|pl|scpt|applescript|jar|appimage|exe|scr)$'
KNOWN_INSTALLERS='https?://(www\.|raw\.)?(githubusercontent\.com/(homebrew|nvm-sh|ohmyzsh|pyenv|rbenv|asdf-vm|docker)|brew\.sh|get\.docker\.com|sh\.rustup\.rs|astral\.sh|claude\.ai|ollama\.com|bun\.(sh|com)|deno\.land|get\.pnpm\.io|cursor\.com|opencode\.ai|install\.python-poetry\.org|starship\.rs|get\.sdkman\.io|nodejs\.org|deb\.nodesource\.com|rpm\.nodesource\.com|tailscale\.com|get\.k3s\.io|nixos\.org|sdk\.cloud\.google\.com|awscli\.amazonaws\.com|dl\.google\.com|packages\.microsoft\.com)(/|[^a-z0-9.-]|$)'

# Honest places that scripts call by themselves: own network, dynamic addresses, "I'm alive" checks, well-known sources
KNOWN_HOSTS='^(localhost|127\.|10\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.|[^.]+$|.*\.(local|lan|home|internal)$|(.*\.)?(duckdns\.org|dynu\.com|no-ip\.com|noip\.com|dyndns\.org|afraid\.org|dynv6\.com|desec\.io|cloudflare\.com|healthchecks\.io|hc-ping\.com|uptimerobot\.com|betterstack\.com|betteruptime\.com|cronitor\.io|ipify\.org|ifconfig\.(me|co)|icanhazip\.com|ident\.me|github\.com|githubusercontent\.com|gitlab\.com|google\.com|googleapis\.com|microsoft\.com|apple\.com|ubuntu\.com|debian\.org|fedoraproject\.org|archlinux\.org|letsencrypt\.org|backblazeb2\.com|amazonaws\.com|ntfy\.sh|pushover\.net|home-assistant\.io)$)'
grep -v '^#' "$DATA/signs.tsv" | awk -F'\t' '$3 != "w"' >"$WORK/rules"
ANY_RULE=$(cut -f4 "$WORK/rules" | paste -sd'|' -)
plain() { lower | LC_ALL=C tr -d '"`^'"'"; }   # quotes in the middle of words are a way to hide them

# Prints "group TAB points TAB reason" for every sign in one or more command lines (one per line on stdin).
command_signs() {
  local text far g p s rx why; text=$(plain)
  printf '%s\n' "$text" | LC_ALL=C grep -Eq -- "$ANY_RULE" || { ai_talk "$text" && printf 'ai\t60\tcontains text that tries to give orders to AI scanners\n'; return; }
  far=$(printf '%s\n' "$text" | grep -Ev 'https?://(localhost|127\.|169\.254\.|10\.|192\.168\.)')   # sending something to your own network is no sign of anything
  while IFS=$T read -r g p s rx why; do
    if case $g in upload) printf '%s\n' "$far" ;; *) printf '%s\n' "$text" ;; esac | LC_ALL=C grep -Eq -- "$rx"; then printf '%s\t%s\t%s\n' "$g" "$p" "$why"; fi
  done <"$WORK/rules"
  ai_talk "$text" && printf 'ai\t60\tcontains text that tries to give orders to AI scanners\n'
}
# A scrambled command is only text in disguise. Read it, so it can be judged by what it really says.
unscramble() {
  local t; printf '%s' "$1" | LC_ALL=C grep -Eo '[A-Za-z0-9+/]{16,}={0,2}' | head -4 | while IFS= read -r t; do
    printf '%s' "$t" | { base64 -d 2>/dev/null || base64 -D 2>/dev/null; } | LC_ALL=C tr -d '\000' | LC_ALL=C grep -aE '^[ -~]{6,}$' | head -2
  done
}
# Same, for a script file. Comments are skipped, and so are the installers of well-known tools.
script_signs() {
  [ -r "$1" ] || return
  head -c 65536 "$1" 2>/dev/null | LC_ALL=C tr -d '\000' | LC_ALL=C grep -Ev '^[[:space:]]*(#|//)' | LC_ALL=C grep -Eiv "$KNOWN_INSTALLERS" | cut -c1-4000 | head -600 >"$WORK/script"
  { cat "$WORK/script"; unscramble "$(LC_ALL=C grep -Ei 'base64|atob' "$WORK/script" | head -20)"; } | command_signs
  # Copying a crypto address and pasting somebody else's: reads the clipboard and knows a wallet
  LC_ALL=C grep -Eiq 'xclip|xsel|wl-paste|pbpaste|pyperclip|get-clipboard|clipboard\.(paste|readtext)' "$WORK/script" && LC_ALL=C grep -Eq '(^|[^A-Za-z0-9])(bc1[a-z0-9]{20,}|0x[A-Fa-f0-9?]{40}|4[0-9AB][A-Za-z0-9]{90,}|bc1\*)' "$WORK/script" && printf 'steal\t80\tswaps the address when you copy one to pay with crypto\n'
  [ "$(LC_ALL=C grep -Eio '\.npmrc|\.ssh/|\.aws/|\.git-credentials|gh/hosts\.yml|\.docker/config|login data|wallet\.dat|key4\.db|logins\.json|\.kube/config|login\.keychain|local state' "$WORK/script" | lower | sort -u | wc -l)" -ge 3 ] && printf 'steal\t70\tlooks through the places where passwords, keys and wallets are kept\n'
}
# ~/.config/thing is normal. ~/.config/thing/.other is a choice somebody made. Folders that developer tools make are left out.
hidden_twice() { [ "$(printf '%s' "$1" | grep -Eo '/\.[^/]+' | grep -Evc '^/\.(bin|venv|tools|store|pnpm|git|yarn|npm|cargo|rustup|nvm|asdf|sdkman|gradle|m2|tox|next|turbo|vite|vscode.*|cursor.*|mount_.*|antidome|nix-.*|build|dist|links|modules)$')" -ge 2 ]; }
# An AppImage is a normal kind of Linux app that shows up as a folder in /tmp while it runs
app_image() { case $1 in /tmp/.mount_*) grep -q " ${1%"${1#/tmp/.mount_*/}"}" /proc/mounts 2>/dev/null || grep -q " /tmp/$(printf '%s' "$1" | cut -d/ -f3) fuse" /proc/mounts 2>/dev/null ;; *) return 1 ;; esac; }
# Does it borrow the name of a part of the system?
if [ $SYSTEM = mac ]; then SYSTEM_NAMES='^com\.apple\.'; else SYSTEM_NAMES='^(org\.(gnome|freedesktop|kde)\.|systemd|dbus|gnome-|gvfs|gsd-|kworker|ksoftirqd|kthread|kswapd|udev|polkit|pipewire|pulseaudio|wireplumber|network-?manager|xdg-|at-spi|ibus-|mutter|gdm|sddm|lightdm|plasma|kwin|kded|crond?($|-)|rsyslog|snapd|packagekit|mesa-|fontconfig|fc-cache|cups|avahi|bluetooth|upower|udisks|accounts-daemon|colord|thermald|irqbalance|sshd|agetty|update-(manager|notifier)|unattended-upgr)'; fi
CLAIMS="goes by the name of a part of $([ $SYSTEM = mac ] && echo 'macOS, but Apple did not sign it' || echo 'Linux, but no package brought it')"
claims_system() { printf '%s' "${1##*/}" | lower | LC_ALL=C grep -Eq "$SYSTEM_NAMES"; }
# Which of these files (one per line) belong to no installed package? Says nothing on systems without a package list.
SAME=''; [ -L /usr/lib64 ] && SAME='s#^\(/usr\)\{0,1\}/lib64/#/lib/#;'; [ -L /usr/sbin ] && SAME="$SAME"'s#^\(/usr\)\{0,1\}/sbin/#/bin/#;'   # on some systems these are only second names
short() { sed "$SAME"'s#^/usr/\(bin\|sbin\|lib\|lib64\)/#/\1/#'; }
unowned() {
  if [ ! -e "$WORK/owned" ]; then { if have dpkg-query; then cat /var/lib/dpkg/info/*.list; elif have rpm; then rpm -qla; elif have pacman; then pacman -Qlq; fi; have dpkg-divert && dpkg-divert --list | sed 's/.*diversion of \(.*\) to .*/\1/'; } 2>/dev/null | short | LC_ALL=C sort -u >"$WORK/owned"; fi
  if [ -s "$WORK/owned" ]; then short | LC_ALL=C sort -u | LC_ALL=C comm -23 - "$WORK/owned" | while IFS= read -r p; do if [ -e "/usr$p" ]; then echo "/usr$p"; else echo "$p"; fi; done; else cat >/dev/null; fi
}
name_signs() {
  local name=${1##*/}
  if printf '%s' "$name" | LC_ALL=C grep -Eq $'\342\200[\213-\217\252-\256]|\342\201[\246-\251]|      *\\.[a-z]+$'; then printf 'disguise\t80\tits name uses hidden characters or a wall of spaces to hide what kind of file it is\n'; fi
  if printf '%s' "$name" | lower | LC_ALL=C grep -Eq "$DISGUISE"; then printf 'disguise\t70\tdressed up as a document or picture, but it is a program\n'; fi
  if printf '%s' "$1" | grep -Eq '^(/private)?/(tmp|var/tmp)/|^/dev/shm/|^/Users/Shared/' && ! app_image "$1"; then printf 'place\t40\tsits in a temporary or shared folder\n'; fi
  if hidden_twice "$1"; then printf 'hidden\t50\truns from a hidden folder inside a hidden folder\n'; else case $1 in /usr/*/.* | /etc/*/.* | /var/*/.* | /lib/*/.* | /opt/*/.*) printf 'hidden\t40\ta hidden file among the files of the system\n' ;; esac; fi
  ai_talk "$name" && printf 'ai\t60\tits name tries to give orders to AI scanners\n'
}
add_signs() { local g p why; while IFS=$T read -r g p why; do [ -n "$g" ] && sign "$1" "$g" "$p" "$why"; done; }

# Is there a miner's settings file next to it? Does it start from a place where only downloads belong?
around() { # FILE
  local d=${1%/*}; case $1 in "$ME"/* | /tmp/* | /var/tmp/* | /opt/* | /Users/*) ;; *) return ;; esac
  [ -n "$(find "$d" -maxdepth 1 -name '*.json' -size -100k -exec grep -lE '"pools"[[:space:]]*:|"donate-level"|stratum\+' {} + 2>/dev/null | head -1)" ] && printf 'miner\t80\thas the settings of a cryptocurrency miner next to it\n'
  case $1 in "$ME"/Downloads/* | "$ME"/Desktop/*) case $1 in *.app/*) ;; *) printf 'place\t40\truns straight from the downloads\n' ;; esac ;; esac
  printf '%s' "$d" | grep -Eiq '(^|[^a-z])(crack(ed|s)?|keygen|activator|cheats?|aimbot|unlocker|repack|nulled|warez)([^a-z]|$)' && printf 'crack\t30\tcame with cracked software or a game cheat, the most common way to catch malware\n'
}
# Who vouches for this program? Prints: apple, company NAME, package NAME, adhoc, none, changed, or unknown
vouch() { # remembers its answers, because many checks ask about the same file
  local out; out=$(K=$1 awk -F'\t' '$1 == ENVIRON["K"] { print $2; exit }' "$WORK/vouched" 2>/dev/null)
  [ -n "$out" ] || { out=$(who_vouches "$1"); printf '%s\t%s\n' "$1" "$out" >>"$WORK/vouched"; }; printf '%s\n' "$out"
}
who_vouches() {
  local out
  if [ $SYSTEM = mac ]; then
    out=$(codesign -dv --verbose=2 "$1" 2>&1)
    case $out in
      *'not signed at all'*) case $(head -c 2 "$1" 2>/dev/null) in '#!') echo script ;; *) echo none ;; esac; return ;;
      *'Signature=adhoc'*) echo adhoc; return ;;
    esac
    # This reads every byte of an app. For a huge one the name of who signed it has to do
    case $(at_most 5 codesign --verify "$1" 2>&1) in *'has been modified'* | *'invalid signature'* | *'sealed resource'*) echo changed; return ;; esac
    case $out in
      *'Authority=Software Signing'* | *'Authority=Apple Mac OS Application Signing'*) echo apple ;;
      *'Authority=Developer ID Application: '*) echo "company $(printf '%s\n' "$out" | sed -n 's/^Authority=Developer ID Application: //p' | head -1)" ;;
      *'Authority=Apple Development'* | *Authority=*) echo "company $(printf '%s\n' "$out" | sed -n 's/^Authority=//p' | head -1)" ;;
      *) echo unknown ;;
    esac
  else
    local p=$1; for p in "$1" "${1#/usr}" "/usr$1"; do
      case $1 in "$ME"/* | /home/* | /tmp/* | /var/tmp/* | /dev/shm/* | /mnt/* | /media/*) break ;; esac   # no package puts anything there, and asking takes long
      if have dpkg-query; then out=$(dpkg-query -S "$p" 2>/dev/null | head -1 | cut -d: -f1); elif have rpm; then out=$(rpm -qf --qf '%{NAME}\n' "$p" 2>/dev/null | grep -v 'not owned' | head -1); elif have pacman; then out=$(pacman -Qoq "$p" 2>/dev/null); elif have apk; then out=$(apk info -W "$p" 2>/dev/null | sed -n 's/.*owned by //p'); else echo unknown; return; fi
      [ -n "$out" ] && { echo "package $out"; return; }
    done
    case $(head -c 2 "$1" 2>/dev/null) in '#!') echo script ;; *) echo none ;; esac
  fi
}

# The first real file named in a command line: the program, or the script a shell was told to run.
TOOLS='^(ba|z|da|k|c|tc|fi)?sh$|^env$|^python[0-9.]*$|^perl$|^ruby$|^node$|^osascript$|^php$|^nohup$|^sudo$|^open$|^exec$|^nice$|^ionice$|^timeout$|^flock$|^run-parts$|^test$|^\[$|^(curl|wget|aria2c|git|tar|zip|gzip|base64|openssl|ssh|scp|rsync|nc|ncat|socat|tee|cat|cp|mv|rm|mkdir|chmod|touch|sleep|sed|g?awk|grep|find|xargs|cd|echo|printf|true|import)$'
# Splits a command into words the way a shell would, without ever running any of it.
words_of() {
  printf '%s' "$1" | tr '\n' ' ' | awk '{ t = ""; q = ""; has = 0; n = length($0)
    for (i = 1; i <= n; i++) { c = substr($0, i, 1)
      if (q != "") { if (c == q) q = ""; else t = t c }
      else if (c == "\"" || c == "\047") { q = c; has = 1 }
      else if (c == "\\") { i++; t = t substr($0, i, 1); has = 1 }
      else if (c == " " || c == ";" || c == "|" || c == "&") { if (has) print t; t = ""; has = 0 }
      else { t = t c; has = 1 } }
    if (has) print t }'
}
WORKS_ON='^(curl|wget|aria2c|git|tar|zip|gzip|base64|openssl|scp|rsync|tee|cat|cp|mv|rm|mkdir|chmod|touch|sed|g?awk|grep|echo|printf)$'   # tools that do something with a file, but do not run it
main_file() {
  local w first='' n=0 only=''
  while IFS= read -r w; do
    n=$((n + 1)); [ $n -gt 12 ] && break
    if [ $n = 1 ]; then case $w in */* | *=* | -*) ;; *) command -v "$w" >/dev/null 2>&1 || return ;; esac; fi   # that program is not here. What follows is what it would work on
    case $w in -* | *=* | /dev/[!s]* | /dev/s[!h]* | /proc/* | /sys/*) continue ;; '~/'*) w=$ME/${w#\~/} ;; esac   # devices are not programs. /dev/shm is a folder
    case $w in /*) ;; *) [ -z "$first" ] && w=$(command -v "$w" 2>/dev/null) || continue; case $w in /*) ;; *) continue ;; esac ;; esac
    [ -d "$w" ] && continue   # a folder is what the program works on, never the program
    if printf '%s' "${w##*/}" | grep -Eq "$TOOLS"; then first=${first:-$w}; if printf '%s' "${w##*/}" | grep -Eq "$WORKS_ON"; then only=yes; else only=''; fi; continue; fi
    [ -n "$only" ] && [ ! -x "$w" ] && continue   # "touch /some/file" is no reason to call that file a program
    printf '%s' "$w"; return
  done < <(words_of "$1")
}

# ---------------------------------------------------------------- what starts by itself

of_the_system() { case $1 in /bin/* | /sbin/* | /usr/bin/* | /usr/sbin/* | /usr/lib/* | /usr/libexec/* | /System/*) return 0 ;; esac; return 1; }

# start HOW COMMAND STEP [NAME] : one thing that starts by itself, and the name it goes by
start() {
  local how=$1 line=$2 step=$3 file key signs host
  [ -n "$line" ] || return 0
  file=$(main_file "$line"); signs=$(printf '%s\n' "$line" | grep -Eiv "$KNOWN_INSTALLERS" | cut -c1-4000 | command_signs)
  # A system tool is not to blame for what it was told to do. The command is.
  [ -n "$signs" ] && of_the_system "$file" && file=''
  host=$(printf '%s' "$line" | grep -Eiv "$KNOWN_INSTALLERS" | grep -Eo '(curl|wget|nc|ncat) .*' | grep -Eio 'https?://[^/ "'"'"':|;&)]+' | sed 's#.*//##' | grep -Eiv "$KNOWN_HOSTS" | head -1)
  [ -n "$host" ] && signs="${signs:+$signs$'\n'}net${T}50${T}contacts $(clean "$host" 60) by itself, again and again" && of_the_system "$file" && file=''
  if [ -n "$file" ]; then key=$file; else key="command: $line"; fi
  signs=$(printf '%s' "$signs" | tr '\t\n' '~|'); step=$(pack "$step"); file=$(pack "${4:-}")
  printf '%s\t%s\t%s\t%s\t%s\t%s\n' "$(pack "$key")" "$how" "$(pack "$line")" "${step:--}" "${signs:--}" "${file:--}" >>"$STATE/started"
}
lines_of() { grep -Ev '^[[:space:]]*(#|$)' "$1" 2>/dev/null; }

plist() { /usr/libexec/PlistBuddy -c "Print :$2" "$1" 2>/dev/null; }
plist_command() {
  local p a; p=$(plist "$1" Program); a=$(plist "$1" ProgramArguments | sed '1d;$d; s/^ *//' | awk '{ gsub(/"/, "\\\""); printf "\"%s\" ", $0 }')
  [ -n "$a" ] && echo "$a" || { [ -n "$p" ] && echo "\"$p\""; }
}

startup_mac() {
  local f d n line off; off=$(launchctl print-disabled "gui/$(id -u "$WHO")" 2>/dev/null; launchctl print-disabled system 2>/dev/null)
  for d in "$ME/Library/LaunchAgents" /Library/LaunchAgents /Library/LaunchDaemons; do
    for f in "$d"/*.plist; do
      [ -f "$f" ] || continue; n=$(plist "$f" Label)
      case $off in *"\"$n\" => disabled"* | *"\"$n\" => true"*) continue ;; esac
      start "macOS starts it by itself (${d##*/})" "$(plist_command "$f")" "launch-off:$f" "$n"
      line=$(plist "$f" EnvironmentVariables:DYLD_INSERT_LIBRARIES); [ -n "$line" ] && sign "$f" trick 80 'forces extra code into another program' && link "$f" 'macOS reads it at login' "$line" "launch-off:$f"
    done
  done
  line=$(defaults read com.apple.loginwindow LoginHook 2>/dev/null); [ -n "$line" ] && { start 'runs every time someone logs in, from a very old setting' "$line" 'defaults-remove:com.apple.loginwindow LoginHook'; sign "$(main_file "$line")" start 40 'uses a login setting that nothing modern uses'; }
  for f in /etc/periodic/*/*; do [ -f "$f" ] && start 'a timed job starts it' "\"$f\"" "quarantine:$f"; done
  [ -n "$ADMIN" ] || gap 'Login items kept by macOS itself' 'needs admin rights'
}
startup_linux() {
  local f l n line how what
  # Services: everything people or programs added, plus anything among the system's own that no package brought
  while IFS= read -r f; do
    case $f in "$ME"/*) n="unit-off:user $f" ;; *) n="unit-off:system $f" ;; esac
    case $f in *.service.d/*) how="it was slipped into an existing service ($(basename "$(dirname "$f")" .d))" ;; *) how="a system service starts it (${f##*/})" ;; esac
    while IFS= read -r l; do start "$how" "${l//%h/$ME}" "$n" "${f##*/}"; done < <(sed -n 's/^Exec\(Start\|StartPre\|StartPost\)=[-@:+!]*//p' "$f" 2>/dev/null | grep . | head -4)
  done < <(find /etc/systemd/system /etc/systemd/user "$ME/.config/systemd/user" /usr/local/lib/systemd/system -maxdepth 2 \( -name '*.service' -o -path '*.service.d/*.conf' \) -type f 2>/dev/null; find /usr/lib/systemd/system /lib/systemd/system /usr/lib/systemd/user -maxdepth 1 -name '*.service' -type f 2>/dev/null | unowned)
  for f in "$ME"/.config/autostart/*.desktop /etc/xdg/autostart/*.desktop; do
    [ -f "$f" ] || continue; grep -qi '^Hidden=true\|^X-GNOME-Autostart-enabled=false' "$f" && continue
    start 'starts every time you log in' "$(sed -n 's/^Exec=//p' "$f" | head -1 | sed 's/ %[a-zA-Z]//g')" "quarantine:$f" "${f##*/}"
  done
  if [ -s /etc/ld.so.preload ]; then for f in $(cat /etc/ld.so.preload); do sign "$f" start 60 'forces itself into every program on this computer'; sign "$f" trick 50 'hides the way rootkits do'; link "$f" 'loaded into every program' "$f" "line-off:/etc/ld.so.preload|$f"; done; fi
  while IFS= read -r l; do start 'runs when the computer starts (rc.local)' "$l" "line-off:/etc/rc.local|$l"; done < <(lines_of /etc/rc.local | grep -v '^exit')
  # Folders whose scripts the system runs by itself. Only what no package brought
  while IFS= read -r f; do start "the system runs it by itself ($(dirname "$f"))" "\"$f\"" "quarantine:$f"; [ "$(vouch "$f")" = none ] && sign "$f" place 40 'sits in a folder whose contents run with full rights, but no package brought it'; done < <(find /etc/cron.hourly /etc/cron.daily /etc/cron.weekly /etc/cron.monthly /etc/update-motd.d /etc/NetworkManager/dispatcher.d /etc/init.d /etc/X11/Xsession.d /usr/lib/systemd/system-generators /etc/systemd/system-generators -type f 2>/dev/null | unowned)
  for f in /etc/udev/rules.d/*.rules /etc/apt/apt.conf.d/*; do
    [ -r "$f" ] && while IFS= read -r l; do line=$(printf '%s' "$l" | sed -E 's/.*(RUN(\{program\})?\+?=|Invoke[^"]*)[^"]*"([^"]*)".*/\3/'); start "the system runs it by itself (${f##*/})" "$line" "line-off:$f|$l"; done < <(lines_of "$f" | grep -E 'RUN(\{program\})?\+?="|(Pre|Post)-Invoke[^"]*"')
  done
  # Programs that sit among the system's own, but that no package brought
  what='' n=0
  while IFS= read -r f; do
    line=$( { name_signs "$f"; case $(vouch "$f") in (script) script_signs "$f" ;; esac; } ); claims_system "$f" && line="$line"$'\n'"claims${T}50${T}$CLAIMS"
    if [ -n "$(printf '%s\n' "$line" | grep .)" ]; then sign "$f" place 40 'sits among the programs of the system, but no package brought it'; printf '%s\n' "$line" | add_signs "$f"; else n=$((n + 1)); what="${what:+$what, }$f"; fi
  done < <(find /usr/bin /usr/sbin /usr/lib/systemd /usr/libexec -maxdepth 1 -type f -perm -0100 ! -name policy-rc.d 2>/dev/null | unowned | head -40)
  [ $n -gt 0 ] && finding strangers 'Tidy up' "$n program$(plural $n) among the system's own that no package brought" "$what" 'usually downloaded by hand. An attacker with full control could also hide one there, and nobody updates them' 'ask the user if they know them' ''
  while IFS= read -r f; do sign "$f" core 60 'can be loaded into the core of Linux, but no package brought it'; n=${f##*/}; grep -rqsw -- "${n%%.ko*}" /etc/modules /etc/modules-load.d && link "$f" 'is loaded when the computer starts' "${n%%.ko*}" ''; done < <(find /lib/modules -name '*.ko*' -type f ! -path '*/updates/*' ! -path '*/dkms/*' 2>/dev/null | unowned | grep -Ev '/(nvidia|vbox|zfs|spl|wl|v4l2loopback|vmmon|vmnet|r8168|rtl)' | head -10)
  while IFS= read -r l; do sign "$l" trick 50 'is searched for shared program parts before the real ones'; link "$l" 'listed in /etc/ld.so.conf.d' "$l" ''; done < <(grep -rhsE '^/(tmp|var/tmp|dev/shm|home)/' /etc/ld.so.conf /etc/ld.so.conf.d)
  for f in /var/spool/cron/atjobs/* /var/spool/at/*; do [ -f "$f" ] && [ -r "$f" ] && script_signs "$f" | add_signs "$f" && link "$f" 'a one-time job starts it (at)' "$f" "quarantine:$f"; done
  while IFS= read -r f; do sign "$f" web 70 'a web page that runs any command a visitor sends it'; sign "$f" door 40 'lets strangers in from outside'; done < <(at_most 8 grep -rlEi --include='*.php' --include='*.phtml' '(eval|assert)[[:space:]]*\([^)]*(base64_decode|gzinflate|str_rot13|\$_(get|post|request|cookie))|(system|exec|passthru|shell_exec|popen|proc_open)[[:space:]]*\([^)]*\$_(get|post|request|cookie|server)' /var/www /srv/http /srv/www /usr/share/nginx/html 2>/dev/null | head -10)
  login_system
}
# The part of Linux that checks passwords. Whatever is added here sees every one of them.
login_system() {
  local f l what='' why='' all='' script
  while IFS= read -r l; do
    f=${l%%:*} l=${l#*:}; script=$(main_file "sh ${l#*pam_exec.so}"); what="${what:+$what, }pam_exec: ${script:-$l}"
    case $l in *expose_authtok*) all="$all"$'\n'"steal${T}70"; why='a script is handed every password as people type it' ;; *) all="$all"$'\n'"start${T}40"; why='a script runs every time someone logs in' ;; esac
    [ -f "$script" ] && all="$all"$'\n'"$( { name_signs "$script"; script_signs "$script"; } | tee "$WORK/pam" | cut -f1,2)" && why="$why; $(cut -f3 "$WORK/pam" | sort -u | paste -sd'~' - | sed 's/~/; /g')"
  done < <(grep -HE '^[^#]*pam_exec\.so' /etc/pam.d/* 2>/dev/null)
  while IFS= read -r f; do case $what in *"$f"*) ;; *) what="${what:+$what, }$f" ;; esac; why="${why:+$why; }no package brought it"; all="$all"$'\n'"place${T}50"; done < <(find /usr/lib/*/security /usr/lib/security /usr/lib64/security -maxdepth 2 -type f 2>/dev/null | unowned | head -5)
  [ -n "$all" ] && finding login-system "$(printf '%s\n' "$all" | grep . | rate | grep . || echo 'Weak spot')" 'Something was added to the part of Linux that checks passwords' "$what" "${why%; }" "only someone with full control can do this. If the user did not set it up, treat this computer as broken into, and don't take the lines out by hand: a mistake there locks everyone out" ''
}
script_signs_of() { case $(vouch "$1") in script) script_signs "$1" | add_signs "$1" ;; *) case $1 in *.py | *.sh | *.js | *.mjs | *.cjs | *.pl | *.rb) script_signs "$1" | add_signs "$1" ;; esac ;; esac; }

startup_shared() {
  local f l line n user step
  # Stand-ins: found before the real command, so they get started instead of it
  for f in /usr/local/sbin /usr/local/bin "$ME/bin" "$ME/.local/bin"; do for n in sudo su doas passwd login apt apt-get dnf yum pacman dpkg rpm systemctl crontab ssh scp sshd gpg ps top ls netstat ss lsof last who security codesign spctl; do
    [ -f "$f/$n" ] && [ "$(vouch "$f/$n")" != apple ] || continue; case $(vouch "$f/$n") in package*) continue ;; esac; [ -L "$f/$n" ] && case $(readlink "$f/$n") in */Cellar/* | */homebrew/* | */nix/*) continue ;; esac
    line=$(PATH=/usr/bin:/bin:/usr/sbin:/sbin command -v "$n") && { sign "$f/$n" name 60 "gets started instead of the real $line"; script_signs_of "$f/$n"; link "$f/$n" "runs whenever someone types $n" "$n" "quarantine:$f/$n"; }
  done; done
  # Timed jobs: the person's own, the system's, and with admin rights everybody else's
  while IFS= read -r l; do start 'a timed job starts it (cron)' "$(printf '%s' "$l" | sed -E 's/^[[:space:]]*(@[a-z]+|([^[:space:]]+[[:space:]]+){5})//')" "cron-off:$l"; done < <(crontab -l ${PERSON:+-u "$PERSON"} 2>/dev/null | grep -Ev '^[[:space:]]*(#|$|[A-Za-z_]+=)')
  for f in /etc/crontab /etc/cron.d/*; do [ -f "$f" ] && while IFS= read -r l; do start "a timed job starts it (${f##*/})" "$(printf '%s' "$l" | sed -E 's/^[[:space:]]*(@[a-z]+[[:space:]]+[^[:space:]]+|([^[:space:]]+[[:space:]]+){6})//')" "line-off:$f|$l"; done < <(lines_of "$f" | grep -Ev '^[[:space:]]*[A-Za-z_]+='); done
  for f in /var/spool/cron/crontabs/* /var/spool/cron/* /var/at/tabs/*; do user=${f##*/}; [ -f "$f" ] && [ -r "$f" ] && [ "$user" != "$WHO" ] && while IFS= read -r l; do start "a timed job of the account $user starts it" "$(printf '%s' "$l" | sed -E 's/^[[:space:]]*(@[a-z]+|([^[:space:]]+[[:space:]]+){5})//')" "line-off:$f|$l"; done < <(lines_of "$f" | grep -Ev '^[[:space:]]*[A-Za-z_]+='); done
  # Files that run with every new terminal or every login
  for f in "$ME"/.zshrc "$ME"/.zshenv "$ME"/.zprofile "$ME"/.zlogin "$ME"/.zlogout "$ME"/.bashrc "$ME"/.bash_profile "$ME"/.bash_login "$ME"/.bash_aliases "$ME"/.bash_logout "$ME"/.profile "$ME"/.xprofile "$ME"/.xsessionrc "$ME"/.xinitrc "$ME"/.ssh/rc "$ME"/.config/fish/config.fish "$ME"/.config/fish/conf.d/*.fish "$ME"/.config/environment.d/*.conf "$ME"/.config/plasma-workspace/env/*.sh \
    /etc/profile /etc/profile.d/* /etc/bash.bashrc /etc/bashrc /etc/zshrc /etc/zsh/* /etc/environment /etc/ssh/sshrc; do
    [ -f "$f" ] && [ -r "$f" ] || continue
    while IFS= read -r n; do
      l=$(sed -n "${n}p" "$f"); line=$(printf '%s\n' "$l" | grep -Eiv "$KNOWN_INSTALLERS" | command_signs | awk -F'\t' '$2 >= 40'); if [ -z "$line" ] && printf '%s' "$l" | grep -Eq '^[[:space:]]*((function[[:space:]]+)?(sudo|su|ssh|passwd|doas)[[:space:]]*\(\)|alias (sudo|su|ssh)=.*(tee|/tmp|curl|nc ))'; then line="trick${T}60${T}replaces a command that asks for your password with its own version"; sed -n "${n},$((n + 12))p" "$f" | grep -Eq 'read .*-[a-z]*s|sudo -S|>>' && line="$line"$'\n'"steal${T}60${T}keeps the password you type"; fi
      [ -n "$line" ] && { printf '%s\n' "$line" | add_signs "command: $l"; sign "command: $l" start 30 'runs again and again by itself'; case $line in *'replaces a command that asks'*'()'* | *'replaces a command that asks'*) case $l in *'{'*'}'*) step="line-off:$f|$l" ;; *'{'* | *'()'*) step='' ;; *) step="line-off:$f|$l" ;; esac ;; *) step="line-off:$f|$l" ;; esac   # half a function would break the terminal
        link "command: $l" "runs every time a terminal opens or someone logs in (${f##*/})" "$l" "$step"; }
    done < <(plain <"$f" | cut -c1-4000 | LC_ALL=C grep -nE -- "$ANY_RULE|alias (sudo|su|ssh)=|^[[:space:]]*(function +)?(sudo|su|ssh|passwd|doas) *\(\)" | grep -Ev '^[0-9]+:[[:space:]]*#' | cut -d: -f1 | head -40)
  done
  for f in "$ME"/.profile "$ME"/.bashrc "$ME"/.bash_profile "$ME"/.zshrc "$ME"/.zprofile "$ME"/.zshenv "$ME"/.xprofile "$ME"/.xsessionrc; do
    [ -r "$f" ] && while IFS= read -r l; do line=$(printf '%s' "$l" | sed -E "s/^.*(&&|then|;)[[:space:]]+//; s/^[[:space:]]*\(?[[:space:]]*(nohup|setsid|exec)[[:space:]]+//; s/[[:space:]]*&?[[:space:]]*\)?[[:space:]]*$//; s#\\\$HOME|\\\$\{HOME\}#$ME#g"); start "is started in the background by ${f##*/}" "$line" "line-off:$f|$l"; done < <(grep -E '&[[:space:]]*\)?[[:space:]]*$|(^|[[:space:]])(nohup|setsid)[[:space:]]' "$f" | grep -Ev '^[[:space:]]*#|&&[[:space:]]*$')
  done
  # Code that rides along with tools developers use all day
  for f in "$ME/.gitconfig" "$ME/.config/git/config" /etc/gitconfig; do
    [ -r "$f" ] && while IFS= read -r l; do
      line=$(printf '%s' "$l" | sed -E 's/^[^=]*=[[:space:]]*//; s/^"(.*)"$/\1/; s/^!//'); line=${line/#\~/$ME}
      if printf '%s' "$l" | grep -qi '^[[:space:]]*hookspath'; then for n in "$line"/*; do [ -f "$n" ] && start 'runs whenever git is used, in every project' "\"$n\"" "line-off:$f|$l"; done; else start 'runs whenever git is used' "$line" "line-off:$f|$l"; fi
    done < <(grep -Ei '^[[:space:]]*(hookspath|fsmonitor|sshcommand|helper|program|pager|clean|smudge|textconv)[[:space:]]*=' "$f")
  done
  for f in "$ME"/.local/lib/python3*/site-packages/*.pth "$ME"/Library/Python/3*/lib/python/site-packages/*.pth /usr/local/lib/python3*/*-packages/*.pth; do
    [ -r "$f" ] && while IFS= read -r l; do start "runs every time Python starts (${f##*/})" "$l" "quarantine:$f"; printf '%s' "$l" | grep -Eq 'subprocess|os\.system|popen|urlopen|socket' && { sign "command: $l" trick 60 'starts other programs from a file that should only hold settings'; link "command: $l" "runs every time Python starts (${f##*/})" "$l" "quarantine:$f"; }; done < <(grep -E '^import[ 	]' "$f")
  done
  for f in "$ME"/.local/lib/python3*/site-packages/*customize.py "$ME"/Library/Python/3*/lib/python/site-packages/*customize.py /usr/local/lib/python3*/*-packages/*customize.py; do [ -f "$f" ] && start 'runs every time Python starts' "\"$f\"" "quarantine:$f"; done
}

find_startup() {
  local f key how line step packed name who gone=0 gone_steps='' gone_what='' open='' open_steps=''
  if [ $SYSTEM = mac ]; then startup_mac; else startup_linux; fi; startup_shared
  # Look at everything that was found, and keep only what deserves a second look.
  while IFS=$T read -r key how line step packed name; do
    f=$(unpack "$key"); step=$(unpack "$step"); [ "$step" = - ] && step=''; [ "$packed" = - ] && packed=''
    case $f in 'command: '*) ;; *)
      if [ ! -e "$f" ]; then
        if [ -z "$packed" ]; then case $f in /mnt/* | /media/* | /run/media/* | /Volumes/*) continue ;; esac; case $step in launch-off:* | quarantine:* | unit-off:*) case $step in unit-off:*) case " $(systemctl list-unit-files --state=masked --no-legend 2>/dev/null) " in *" ${step##*/} "*) continue ;; esac ;; esac; grep -qs '^Condition\(Path\|File\)' "${step#* }" && continue; [ -d "$(dirname "$f")" ] || [ $SYSTEM = mac ] && { gone=$((gone + 1)); gone_what=${gone_what:-$f}; gone_steps="$gone_steps$step"$'\n'; } ;; esac; continue; fi
      else
        name_signs "$f" | add_signs "$f"; who=$(vouch "$f")
        case $who in none | adhoc | changed | script)
          around "$f" | add_signs "$f"
          case $f in "$ME"/.local/bin/* | "$ME"/.cargo/bin/* | "$ME"/.nvm/* | "$ME"/.bun/* | "$ME"/.deno/*) sign "$f" start 10 'starts by itself' ;; "$ME"/.* | /tmp/* | /private/tmp/* | /var/tmp/* | /dev/shm/* | /Users/Shared/* | "$ME"/Library/*) sign "$f" start 25 'starts by itself from a folder any program can write to' ;; *) sign "$f" start 10 'starts by itself' ;; esac
          if claims_system "$(unpack "$name")" || claims_system "$f"; then sign "$f" claims 50 "$CLAIMS"; fi
          script_signs_of "$f" ;;
        esac
        # Something the system starts with full rights, that anyone may change, gives full rights to anyone
        case $step in unit-off:system* | line-off:/etc/* | line-off:/var/* | quarantine:/etc/* | launch-off:/Library/LaunchDaemons/*) [ -n "$(find -L "$f" -maxdepth 0 -type f -perm -0002 2>/dev/null)" ] && case "$open_steps" in *":$f"$'\n'*) ;; *) open="${open:+$open, }$f"; open_steps="${open_steps}close:$f"$'\n' ;; esac ;; esac
      fi ;;
    esac
    if [ -n "$packed" ]; then
      printf '%s\n' "$packed" | tr '~|' '\t\n' | add_signs "$f"
      # A risky command is one thing. A risky command that comes back after every restart is another.
      case $f in 'command: '*) awk -F'\t' -v k="$key" '$1 == k && $3 >= 40 { found = 1 } END { exit !found }' "$STATE/signs" && sign "$f" start 30 'runs again and again by itself' ;; esac
    fi
    grep -Fq -- "$key$T" "$STATE/signs" && link "$f" "$how" "$(unpack "$line")" "$step"
  done <"$STATE/started"
  [ $gone -gt 0 ] && finding leftovers 'Tidy up' "$gone startup $([ $gone = 1 ] && echo 'entry points' || echo 'entries point') to a program that is gone" "$gone_what" 'harmless, but the computer still tries to start it' 'remove the dead entries. Can be undone' "$gone_steps"
  while IFS= read -r f; do open="${open:+$open, }$f"; open_steps="${open_steps}close:$f"$'\n'; done < <(find /etc -type f -perm -0002 2>/dev/null | head -5)
  [ -n "$open" ] && finding open-files 'Weak spot' 'Anyone on this computer can change something that runs with full rights' "$open" 'a small virus could use it to take over the whole computer' "take away everyone's right to change it. Can be undone" "$open_steps"
  [ -s "$STATE/started" ] && good "$(wc -l <"$STATE/started" | tr -d ' ') things that start by themselves checked"
  return 0
}

# ---------------------------------------------------------------- what is running

find_running() {
  local pid args exe signs f mine=" $$ " p=$$ port online='' waiting=''
  have ps || { gap 'What is running' 'this computer has no ps command (install the procps package)'; : >"$WORK/exes"; return 0; }
  while [ -n "$p" ] && [ "$p" -gt 1 ]; do p=$(ps -p "$p" -o ppid= 2>/dev/null | tr -d ' '); mine="$mine$p "; done   # AntiDome itself and the AI tool that started it
  # Which program file belongs to which running program. One line each: file, number, command
  if [ $SYSTEM = mac ]; then ps -axo pid=,comm= 2>/dev/null; else ls -l /proc/[0-9]*/exe 2>/dev/null | sed -n 's#.* /proc/\([0-9]*\)/exe -> #\1 #p'; fi >"$WORK/files"
  ps -axo pid=,ppid=,args= 2>/dev/null | awk -v mine="$mine" -v me=$$ '
    function pack(s) { gsub(/%/, "%25", s); gsub(/\t/, "%09", s); return s }
    FILENAME == ARGV[1] { p = $1; sub(/^ *[0-9]+ +/, ""); file[p] = $0; next }
    { p = $1; up = $2; sub(/^ *[0-9]+ +[0-9]+ +/, ""); if ((p in file) && !index(mine, " " p " ") && up != me && $0 !~ /antidome/) print pack(file[p]) "\t" p "\t" pack($0) }' "$WORK/files" - >"$WORK/exes"; cat "$WORK/exes" >"$STATE/programs"
  # Names for the next check. On a Mac, Apple's own parts are left out: its "parsecd" is not the Parsec app
  cut -f1 "$WORK/exes" | sed 's/ (deleted)$//' | { if [ $SYSTEM = mac ]; then grep -Ev '^/(System|usr/libexec|usr/sbin|usr/bin|sbin|bin)/'; else cat; awk -F'\t' '$1 ~ /\/(ba|da|z|k)?sh$|\/python[0-9.]*$|\/perl$|\/node$/ { n = split($3, a, " "); for (i = 2; i <= n; i++) if (a[i] ~ /^\//) { print a[i]; break } }' "$WORK/exes"; fi; } | sed 's#.*/##' | sort -u >"$STATE/running"
  # Linux: programs without a file, and programs that pretend to be the core of Linux
  [ $SYSTEM = linux ] && while IFS=$T read -r exe pid args; do
    exe=$(unpack "$exe") args=$(unpack "$args"); f="command: $args"
    case $args in '[celery'*) ;; '['*']'*) case $exe in *' (deleted)' | /memfd:*) ;; *) of_the_system "$exe" || f=$exe ;; esac; sign "$f" name 70 'pretends to be part of the Linux core' ;; esac
    case $exe in
      /memfd:* | '/ (deleted)'*) sign "$f" hidden 80 'runs from memory only, with no file on the disk'; sign "$f" place 25 'was never installed' ;;
      /tmp/*'(deleted)' | /var/tmp/*'(deleted)' | /dev/shm/*'(deleted)') sign "$f" hidden 70 'deleted its own file and kept running'; sign "$f" place 40 'came from a temporary folder' ;;
      /home/*'(deleted)' | /root/*'(deleted)') if hidden_twice "$exe"; then sign "$f" hidden 70 'deleted its own file and kept running'; sign "$f" place 40 'came from a hidden folder inside another hidden folder'; fi ;;
    esac
    grep -Fq -- "$(pack "$f")$T" "$STATE/signs" && link "$f" 'running right now' "$args" "stop:$pid"
  done < <(awk -F'\t' '$1 ~ / \(deleted\)$|^\/memfd:/ || $3 ~ /^\[/' "$WORK/exes")
  # Signs in the command lines of everything that runs. Only the few that match anything get a closer look
  while IFS= read -r p; do
    IFS=$T read -r exe pid args < <(sed -n "${p}p" "$WORK/exes"); args=$(unpack "$args")
    signs=$(printf '%s\n' "$args" | command_signs | grep -v '^place'); [ -n "$signs" ] || continue
    f=$(main_file "$args"); { [ -n "$f" ] && [ -f "$f" ] && ! of_the_system "$f"; } || f="command: $args"
    printf '%s\n' "$signs" | add_signs "$f"; link "$f" 'running right now' "$args" "stop:$pid"
  done < <(cut -f3 "$WORK/exes" | plain | cut -c1-4000 | LC_ALL=C grep -nE -- "$ANY_RULE" | cut -d: -f1 | head -60)
  # Who is on the internet, and who waits for others to connect?
  if have lsof; then online=$(lsof -nP -iTCP -sTCP:ESTABLISHED 2>/dev/null | awk 'NR > 1 && $9 !~ /->(127\.|10\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.|\[?::1|\[?fe80|\[?f[cd])/ { print $2 }' | sort -u | tr '\n' ' '); waiting=$(lsof -nP -iTCP -sTCP:LISTEN 2>/dev/null | awk 'NR > 1 && $9 ~ /^\*:/ { sub(/^\*:/, "", $9); print $2 ":" $9 }' | sort -u | tr '\n' ' ')
  elif have ss; then online=$(ss -tnpH state established 2>/dev/null | awk '$4 !~ /^(127\.|10\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.|\[::1|\[fe80|\[f[cd])/' | grep -Eo 'pid=[0-9]+' | cut -d= -f2 | sort -u | tr '\n' ' '); waiting=$(ss -ltnpH 2>/dev/null | awk '$4 ~ /^(0\.0\.0\.0|\*|\[::\]):/ { n = split($4, a, ":"); if (match($0, /pid=[0-9]+/)) print substr($0, RSTART + 4, RLENGTH - 4) ":" a[n] }' | sort -u | tr '\n' ' ')
  else gap 'Which programs are talking to the internet' 'this computer has neither lsof nor ss'; fi
  # Programs that live where programs shouldn't, or go by a borrowed name
  while IFS=$T read -r exe pid args; do
    exe=$(unpack "$exe"); [ -f "$exe" ] || continue
    signs=$(name_signs "$exe"; case $(vouch "$exe") in (none | adhoc | changed) around "$exe" ;; esac)
    case $exe in "$ME"/* | /tmp/* | /private/tmp/* | /opt/* | /srv/* | /home/* | /Library/* | /Users/*)
      claims_system "$exe" && case $(vouch "$exe") in none | adhoc | changed | script) signs="$signs"$'\n'"claims${T}50${T}$CLAIMS" ;; esac
      [ $SYSTEM = mac ] && case $(vouch "$exe") in none | adhoc | changed) signs="$signs"$'\n'"place${T}20${T}runs from a folder any program can write to" ;; esac ;;
    esac
    signs=$(printf '%s\n' "$signs" | grep .); [ -n "$signs" ] || continue
    printf '%s\n' "$signs" | add_signs "$exe"; sign "$exe" running 5 'is running right now'; link "$exe" 'running right now' "$(unpack "$args")" "stop:$pid"
    case " $online " in *" $pid "*) sign "$exe" net 15 'is talking to the internet right now' ;; esac
    case " $waiting" in *" $pid:"*) port=${waiting#*"$pid:"}; sign "$exe" net 30 "waits for other devices to connect to it (port ${port%% *})" ;; esac
  done < <(grep -Ev '^/(System|usr/(libexec|sbin|bin|lib|lib64)|sbin|bin|lib|snap|Applications/[^/]*\.app/Contents|Library/Apple)/[^.]' "$WORK/exes" | sort -u -t"$T" -k1,1; grep -E '^/(usr|Applications|lib|bin|sbin)/.*/\.' "$WORK/exes" | sort -u -t"$T" -k1,1)
  [ -n "$ADMIN" ] || gap 'What the system and other accounts are running' 'needs admin rights'
}

# ---------------------------------------------------------------- browsers

browser_homes() {
  if [ $SYSTEM = mac ]; then local b="$ME/Library/Application Support"; printf '%s\n' "Chrome|$b/Google/Chrome" "Edge|$b/Microsoft Edge" "Brave|$b/BraveSoftware/Brave-Browser" "Vivaldi|$b/Vivaldi" "Opera|$b/com.operasoftware.Opera" "Arc|$b/Arc/User Data" "Chromium|$b/Chromium"
  else printf '%s\n' "Chrome|$ME/.config/google-chrome" "Chromium|$ME/.config/chromium" "Chromium|$ME/snap/chromium/common/chromium" "Edge|$ME/.config/microsoft-edge" "Brave|$ME/.config/BraveSoftware/Brave-Browser" "Vivaldi|$ME/.config/vivaldi" "Opera|$ME/.config/opera"; fi
}
# Everything from an official store says so in its own description file
STORES='"update_url"[[:space:]]*:[[:space:]]*"https://(clients2\.google\.com|edge\.microsoft\.com|extension-updates\.opera\.com|extensions\.brave\.com|[a-z.]*google(apis)?\.com)/'
stranger() { # BROWSER ID MANIFEST FOLDER
  local label all; label=$(sed -n 's/.*"name"[[:space:]]*:[[:space:]]*"\([^"_][^"]\{0,60\}\)".*/\1/p' "$3" | head -1); all="outside${T}50"
  grep -q '"cookies"' "$3" && all="$all"$'\n'"steal${T}30"; find "$4" -maxdepth 3 -name '*.js' -size -300k -exec cat {} + 2>/dev/null | head -c 400000 | tr ';' '\n' | cut -c1-4000 >"$WORK/ext"; script_signs "$WORK/ext" | cut -f1,2 | sort -u >"$WORK/extsigns"; all="$all"$'\n'"$(cat "$WORK/extsigns")"
  link "extension:$1|$2" 'installed in the browser' "$4" ''
  finding "extension:$1|$2" "$(printf '%s\n' "$all" | grep . | rate)" "$1 extension that did not come from the store" "${label:-no readable name} ($2)" "nobody checked it; can read and change every website you visit$(grep -q '"cookies"' "$3" && echo '; can copy your logged-in sessions')$(grep -q '^upload' "$WORK/extsigns" && echo '; sends data to someone on the internet')" "ask the user if they or their work installed it by hand. If not: in $1, open the Extensions page, click Remove on it, then change passwords you typed while it was installed" ''
}
find_browser() {
  local name home d id wide label m f count=0 pushy='' prefs=''
  while IFS='|' read -r name home; do
    [ -d "$home" ] || continue
    while IFS= read -r d; do
      id=${d##*/}; count=$((count + 1)); m=$(find "$d" -maxdepth 2 -name manifest.json 2>/dev/null | tail -1); wide=''; grep -Eq '<all_urls>|\*://\*/|https?://\*/' "$m" 2>/dev/null && wide=1
      if [ -n "$wide" ] && grep -q '"proxy"' "$m" && grep -Eq '"(cookies|management|debugger)"' "$m" && ! grep -Fqx -- "$id" "$DATA/bad-extensions.txt"; then
        finding "power:$name|$id" Suspicious "$name extension with more power than it should have" "$(sed -n 's/.*"name"[[:space:]]*:[[:space:]]*"\([^"_][^"]\{0,60\}\)".*/\1/p' "$m" | head -1) ($id)" 'can send all your traffic through a server of its choice, read every website you visit, and copy your logged-in sessions. Free VPN add-ons often make money this way' "ask the user if they need it. If not: in $name, open the Extensions page and click Remove on it" ''; continue
      fi
      if ! grep -Fqx -- "$id" "$DATA/bad-extensions.txt"; then [ -n "$m" ] && [ -n "$wide" ] && ! grep -Eq "$STORES" "$m" && stranger "$name" "$id" "$m" "$d"; continue; fi
      label=$(sed -n 's/.*"name"[[:space:]]*:[[:space:]]*"\([^"_][^"]\{0,60\}\)".*/\1/p' "$m" 2>/dev/null | head -1)
      finding "extension:$name|$id" "$([ -n "$wide" ] && echo Danger || echo Suspicious)" "$name extension on the list of known bad ones" "${label:-no readable name} ($id)" "was pulled from the store for malware, spam or breaking the rules${wide:+; can read and change every website you visit}" "in $name, open the Extensions page and click Remove on it, then change passwords you typed while it was installed" ''
    done < <(find "$home" -maxdepth 3 -type d -path '*/Extensions/*' 2>/dev/null | grep -E '/Extensions/[a-p]{32}$')
    # Extensions loaded straight from a folder never saw the store's checks either
    while IFS= read -r d; do [ -f "$d/manifest.json" ] && grep -Eq '<all_urls>|\*://\*/|https?://\*/' "$d/manifest.json" && ! grep -Eq "$STORES" "$d/manifest.json" && stranger "$name" "${d##*/}" "$d/manifest.json" "$d"; done < <(find "$home" -maxdepth 2 -type f \( -name Preferences -o -name 'Secure Preferences' \) -exec grep -hEo '"path":"/[^"]+"' {} + 2>/dev/null | cut -d'"' -f4 | grep -v '/Extensions/' | sort -u | head -20)
    while IFS= read -r m; do prefs="$prefs"$'\n'"$name|$m"; pushy="$pushy $(LC_ALL=C tr -d '\n\r' <"$m" | sed 's/": *{/":{/g; s/": */":/g' | LC_ALL=C awk '{ i = index($0, "\"notifications\":{"); if (i) print substr($0, i, 60000) }' 2>/dev/null | LC_ALL=C grep -Eo '"https?://[^"]+":\{[^{}]*"setting":1' | sed -E 's#^"https?://([^":/,]+).*#\1#')"; done < <(find "$home" -maxdepth 2 -name Preferences -type f 2>/dev/null)
  done < <(browser_homes)
  pushy=$(printf '%s\n' $pushy | grep -Ev '(^|\.)(google|youtube|whatsapp|facebook|messenger|instagram|x|twitter|linkedin|slack|microsoft|office|outlook|live|teams|discord|telegram|reddit|github|zoom|notion|spotify)\.(com|org|us|so)$' | grep . | sort -u)
  [ -n "$pushy" ] && finding notifications 'Tidy up' "$(printf '%s\n' "$pushy" | wc -l | tr -d ' ') website(s) can pop messages up on your screen" "$(printf '%s\n' "$pushy" | head -6 | paste -sd, - | sed 's/,/, /g')" 'fake "your computer has a virus" pop-ups work this way' 'in the browser: Settings, Privacy, Site settings, Notifications. Remove any you do not recognise' ''
  # Does it search and start somewhere the user never chose?
  while IFS='|' read -r name m; do
    [ -n "$m" ] || continue; f=$(for d in "$m" "${m%/*}/Secure Preferences"; do [ -r "$d" ] && LC_ALL=C tr -d '\n\r' <"$d"; done | sed 's/": */":/g; s/, *"/,"/g' | LC_ALL=C grep -Eo '"template_url_data":\{[^{}]*"url":"https?://[^"/]+|"homepage":"https?://[^"/]+|"startup_urls":\["https?://[^"/]+' | sed -E 's/^"([a-z_]+)".*"https?:\/\//\1 /' | sort -u)
    d=$(printf '%s\n' "$f" | sed -n 's/^template_url_data //p' | grep -Ev '(^|\.)(google|bing|duckduckgo|ecosia|startpage|brave|yahoo|qwant|yandex|baidu|kagi|perplexity|mojeek|swisscows|naver|seznam|you|presearch|wikipedia|youtube|amazon|searx[a-z.-]*|sogou|so|360|ask|aol)\.[a-z.]+$' | head -1)
    [ -n "$d" ] || d=$(printf '%s\n' "$f" | sed -n 's/^\(homepage\|startup_urls\) //p' | grep -Ei 'search|start|newtab|find' | grep -Ev '(^|\.)(google|bing|duckduckgo|ecosia|startpage|brave|yahoo|qwant|kagi)\.[a-z.]+$' | head -1)
    [ -n "$d" ] && finding "hijack:$name" Suspicious "$name searches or starts on a website the user may never have chosen" "$d" 'browser hijackers earn money this way and see everything you search for' "ask the user if they chose it. If not: in $name, Settings, Search engine and On start-up. Remove extensions they don't know, or the change comes back" ''
  done <<<"$prefs"
  # Icons that start the browser with something extra
  [ $SYSTEM = linux ] && for f in "$ME"/.local/share/applications/*.desktop "$ME"/Desktop/*.desktop; do
    [ -f "$f" ] || continue; m=$(sed -n 's/^Exec=//p' "$f" | grep -E '(chrome|chromium|edge|brave|firefox|opera|vivaldi)' | grep -Eo -- '--(load-extension|proxy-server|proxy-pac-url|disable-web-security|remote-debugging-port)[^ ]*' | paste -sd' ' -)
    [ -n "$m" ] && finding "shortcut:$f" Suspicious 'A browser icon has been tampered with' "${f##*/} starts it with: $m" 'it loads an add-on or a middleman that you did not choose' 'quarantine the icon. Can be undone. The normal one from the system comes back by itself' "quarantine:$f"
  done
  # A hidden setting that installs an extension and stops the user from removing it
  if ! work_machine; then
    f=$(if [ $SYSTEM = mac ]; then for d in com.google.Chrome com.microsoft.Edge com.brave.Browser; do defaults read $d ExtensionInstallForcelist; done; else cat /etc/opt/chrome/policies/managed/*.json /etc/opt/edge/policies/managed/*.json /etc/chromium/policies/managed/*.json /etc/brave/policies/managed/*.json; fi 2>/dev/null | tr -d '\n' | sed -n 's/.*ExtensionInstallForcelist//p; s/^(\(.*\))$/\1/p' | grep -Eo '[a-z]{32}(;https?://[^"]+)?' | sort -u | joined 4)
    [ -n "$f" ] && finding forced-extensions Suspicious 'An extension is forced into the browser' "$f" 'a hidden setting installs it and stops you removing it, which is normal at work but not at home' "remove the setting: $([ $SYSTEM = mac ] && echo 'System Settings, General, Device Management' || echo 'the policy files in /etc/opt/chrome, /etc/opt/edge or /etc/chromium'). Then remove the extension" ''
  fi
  [ $count -gt 0 ] && good "$count browser extensions compared with the known bad list"
}

# ---------------------------------------------------------------- installed programs

installed_names() {
  if [ $SYSTEM = mac ]; then ls -d /Applications/*.app /Applications/*/*.app "$ME"/Applications/*.app 2>/dev/null | sed 's#.*/##; s#\.app$##'; else { have dpkg-query && dpkg-query -W -f '${Package}\n'; have rpm && rpm -qa --qf '%{NAME}\n'; have pacman && pacman -Qq; have flatpak && flatpak list --app --columns=name; have snap && snap list | awk 'NR > 1 { print $1 }'; ls /opt; } 2>/dev/null; fi
}
find_programs() {
  local kind name hit title why say pattern
  installed_names | sort -u >"$WORK/apps"; cat "$STATE/running" >"$WORK/running"; cut -f1 "$STATE/started" | grep '^/' | sed 's#.*/##' | sort -u >"$WORK/waiting"
  # Compares every known remote-control tool with everything installed or running, in one go
  while IFS=$T read -r kind name hit; do
    work_machine && [ "$kind" = admin ] && continue
    case $kind in
      remote) title='Remote-control program' why='whoever has its number and password can see and use this computer' ;; admin) title='Remote-control program made for IT departments' why='lets an IT company control computers from afar, which is odd at home' ;;
      watch) title='Program that watches what someone does' why='records the screen, typing or activity on this computer' ;; tunnel) title='Program that opens this computer to the internet' why='lets people outside reach things on this computer' ;;
      rat) title='Program made for spying' why='gives someone else hidden control of this computer' ;; *) title='Tool for running commands on other computers' why='attackers use it to move between computers' ;;
    esac
    finding "remote:$name" "$([ "$kind" = rat ] && echo Danger || echo Suspicious)" "$title" "$name ($hit)" "$why; fine if you or someone you trust set it up. If a stranger on the phone asked you to install it, treat this computer as broken into" 'ask the user if they know it. If not: disconnect from the internet, remove the program, then change passwords from another device' ''
  done < <(awk -F'\t' '
    function flat(s) { s = tolower(s); gsub(/ /, "", s); return s }
    FILENAME == ARGV[1] { app[flat($0)] = 1; next } FILENAME == ARGV[2] { run[flat($0)] = 1; next } FILENAME == ARGV[3] { wait[flat($0)] = 1; next } /^#/ { next }
    { name = $2; sub(/ \(.*\)$/, "", name); if (length(name) < 6 || name ~ /^(Remotely|RemoteView|Any Support|ConnectWise|Quest KACE Agent|Domotz)$/) next
      rx = flat(name); gsub(/[.+]/, "\\\\&", rx); rx = "^" rx "([-_]?(client|agent|host|streamer|desktop|service|server|daemon|bin))?d?$"; hit = ""
      for (a in app) if (a ~ rx) { hit = "installed"; break }
      for (a in run) if (a ~ rx) { hit = hit (hit ? ", " : "") "running right now"; break }
      if (hit !~ /running/) for (a in wait) if (a ~ rx) { hit = hit (hit ? ", " : "") "starts by itself"; break }
      if (hit) print $1 "\t" name "\t" hit }' "$WORK/apps" "$WORK/running" "$WORK/waiting" "$DATA/remote-tools.tsv")
  while IFS=$T read -r kind pattern say; do
    hit=$(cat "$WORK/apps" "$WORK/running" "$WORK/waiting" | grep -Ei -- "$pattern" | sort -u | head -4 | paste -sd, -); [ -n "$hit" ] || continue
    case $kind in miner) title='Cryptocurrency miner' ;; crack) title='Tool for using paid software without a licence' ;; sharing) title='Program that rents out your internet connection' ;; watching) title='Program that watches what someone does' ;; cleaner) title='Clean-up program' ;; bundled) title='Program that usually sneaks in with others' ;; *) continue ;; esac
    finding "unwanted:$kind" "$([ "$kind" = cleaner ] && echo 'Tidy up' || echo Suspicious)" "$title" "$hit" "$(printf '%s' "$say" | awk '{ sub(/this PC/, "this computer"); print tolower(substr($0, 1, 1)) substr($0, 2) }')" "remove it if the user doesn't want it" ''
  done < <(grep -v '^#' "$DATA/unwanted.tsv")
}

# ---------------------------------------------------------------- how it got in

# "Prove you're human: open Terminal and paste this" is today's most common trick. The shell remembers what was pasted.
find_entry() {
  local f l signs site n=0
  for f in "$ME/.zsh_history" "$ME/.bash_history" "$ME/.local/share/fish/fish_history"; do
    [ -r "$f" ] || continue
    while IFS= read -r l; do
      [ $n -ge 5 ] && break
      signs=$(printf '%s\n%s\n' "$l" "$(unscramble "$l")" | command_signs | awk -F'\t' '$2 >= 60'); [ -n "$signs" ] || continue; n=$((n + 1))
      site=$(printf '%s %s' "$l" "$(unscramble "$l")" | grep -Eo 'https?://[^/ "'"'"'|)]+' | head -1 | sed 's#.*//#from #'); [ -n "$site" ] || site='a command with no web address in it'
      link "history:$l" 'typed into the terminal' "$l" ''
      finding "history:$l" "$( { printf '%s\n' "$signs" | cut -f1,2; printf 'typed\t45\n'; } | rate)" 'A risky command was typed into the terminal' "$site" "$(printf '%s\n' "$signs" | cut -f3 | sort -u | paste -sd';' - | sed 's/;/; /g')" 'ask the user if they meant to run it. If a website told them to, treat this computer as broken into' ''
    done < <(LC_ALL=C grep -Eai 'curl|wget|base64|osascript|/dev/tcp|python.*-c|dscl|security (dump|find)' "$f" 2>/dev/null | tail -400 | sed -E 's/^: [0-9]+:[0-9]+;//; s/^- cmd: //' | grep -Eiv "$KNOWN_INSTALLERS" | sort -u)
  done
}

# ---------------------------------------------------------------- AI tools

# Skills, plug-ins and hooks run with the user's own rights, and attackers have started to use them.
sum() { if have sha256sum; then sha256sum "$@"; else shasum -a 256 "$@"; fi 2>/dev/null | awk '{ print $1 }'; }
# One settings file of an AI tool or editor: what does it make the tool run?
ai_settings() {
  local f=$1 base line w all why found='' runs=''
  [ -r "$f" ] || return 0
  if tr '\n' ' ' <"$f" | LC_ALL=C grep -Eq '"defaultMode"[ ]*:[ ]*"bypassPermissions"|"allow"[ ]*:[ ]*\[[^]]*"Bash(\(\*\))?"|"(yolo|dangerouslySkipPermissions|autoAccept)"[ ]*:[ ]*true|approval_policy[ ]*=[ ]*"never".*danger-full-access|danger-full-access.*approval_policy[ ]*=[ ]*"never"'; then
    echo "$f" >>"$WORK/free"; finding ai-never-asks 'Weak spot' 'An AI tool may run any command without asking first' "$(sort -u "$WORK/free" | joined 4)" 'a trick text on a website or in a file could then make it harm this computer' 'take that out of the settings, unless the user chose it on purpose' ''
  fi
  case $f in */tasks.json) grep -q folderOpen "$f" || return 0 ;; esac
  base=$(dirname "$f"); case $base in */.claude | */.cursor | */.gemini | */.codex | */.vscode) base=$(dirname "$base") ;; esac
  while IFS= read -r line; do
    all=$(printf '%s\n' "$line" | grep -Eiv "$KNOWN_INSTALLERS" | command_signs)
    # Follow it into the script it starts, if that lives in the same project
    while IFS= read -r w; do case $w in /* | -* | '') continue ;; esac; [ -f "$base/$w" ] && all="$all"$'\n'"$(script_signs "$base/$w")"; done < <(words_of "$line" | head -12)
    all=$(printf '%s\n' "$all" | awk -F'\t' '$2 >= 40' | sort -u); [ -n "$all" ] || continue
    found="$found"$'\n'"$all"; [ -n "$runs" ] || runs=$(printf '%s' "$line" | tr -s ' '); link "aiconfig:${f#"$ME"/}" 'this file makes an AI tool or editor run it' "$line" ''
  done < <(tr -d '\n' <"$f" | sed 's/}/\n/g' | sed -n 's/.*"command"[[:space:]]*:[[:space:]]*//p' | sed 's/"args"[[:space:]]*:[[:space:]]*//; s/[][{]//g; s/",[[:space:]]*"/ /g; s/\\"/'"'"'/g; s/"[, ]*/ /g'; grep -E '^(command|args)[[:space:]]*=' "$f" | sed 's/^[a-z]*[[:space:]]*=[[:space:]]*//; s/[]["]//g; s/, */ /g')
  [ -n "$found" ] || return 0
  why=$(printf '%s\n' "$found" | cut -f3 | grep . | sort -u | paste -sd'~' - | sed 's/~/; /g')
  finding "aiconfig:${f#"$ME"/}" Suspicious 'An AI tool is set up to run something risky' "$f runs: $runs" "$why" 'open this file and remove the plug-in or hook the user does not recognise. "show" says which one' ''
}
find_ai_tools() {
  local d s f signs skills=0 own; own=$(find "$SKILL" -type f -exec cat {} + 2>/dev/null | sum)
  for d in .claude/skills .claude/plugins .agents/skills .codex/skills .cursor/skills .gemini/skills .config/agents/skills .config/opencode/skills .copilot/skills .openclaw/skills; do
    while IFS= read -r s; do
      skills=$((skills + 1)); s=$(dirname "$s")
      [ "$(find "$s" -type f -exec cat {} + 2>/dev/null | sum)" = "$own" ] && continue   # an exact copy of AntiDome
      signs=$(find "$s" -type f \( -name '*.md' -o -name '*.sh' -o -name '*.py' -o -name '*.js' -o -name '*.mjs' -o -name '*.ts' -o -name '*.json' -o -name '*.txt' -o -name '*.toml' \) -size -400k -exec cat {} + 2>/dev/null | head -c 1500000 | LC_ALL=C tr -d '\000' >"$WORK/skill"
        LC_ALL=C grep -Eiv "$KNOWN_INSTALLERS" "$WORK/skill" | command_signs | awk -F'\t' '$2 >= 60 && $1 != "ai"'
        LC_ALL=C grep -q $'\342\200[\252-\256]\|\342\201[\246-\251]\|\363\240[\200-\201]' "$WORK/skill" && printf 'disguise\t80\tcontains invisible writing that only an AI would read\n')
      [ -n "$signs" ] && finding "skill:$s" "$( { printf '%s\n' "$signs" | cut -f1,2; printf 'skill\t15\n'; } | rate)" 'An AI skill that behaves like malware' "$s" "$(printf '%s\n' "$signs" | cut -f3 | sort -u | paste -sd';' - | sed 's/;/; /g')" 'quarantine its SKILL.md so no AI loads it. Can be undone' "quarantine:$s/SKILL.md"
    done < <(find "$ME/$d" -maxdepth 7 -name SKILL.md -type f 2>/dev/null)
  done
  while IFS= read -r f; do ai_settings "$f"; done < <(for f in .claude.json .claude/settings.json .claude/settings.local.json .cursor/mcp.json .cursor/hooks.json .codex/config.toml .codex/hooks.json .gemini/settings.json .codeium/windsurf/mcp_config.json "Library/Application Support/Claude/claude_desktop_config.json" .config/Code/User/mcp.json .config/opencode/opencode.json; do echo "$ME/$f"; done)
  at_most 12 find "$ME" -maxdepth 7 \( "${PRIVATE[@]}" -o -name node_modules -o -name .git -o -name .cache -o -name .npm -o -name .local -o -name Library -o -name Trash -o -name .Trash \) -prune -o -type f \( -path '*/.claude/settings*.json' -o -name .mcp.json -o -path '*/.cursor/mcp.json' -o -path '*/.cursor/hooks.json' -o -path '*/.gemini/settings.json' -o -path '*/.vscode/tasks.json' \) -print >"$WORK/projects" 2>/dev/null || gap 'AI settings inside some projects' 'there are too many folders for a quick look'
  while IFS= read -r f; do [ "$(dirname "$(dirname "$f")")" = "$ME" ] || ai_settings "$f"; done <"$WORK/projects"
  [ $skills -gt 0 ] && good "$skills AI skills checked"
}

# ---------------------------------------------------------------- every file on every drive

# Looks at names, places and rights only. Prints: files counted, then the paths worth a second look.
SKIP=(-path /proc -o -path /sys -o -path /dev -o -path /run -o -path /System -o -path /private/var/db -o -path /private/var/folders -o -path /Volumes -o -path /snap -o -path /var/lib/docker -o -path /var/lib/containerd -o -path /var/lib/containers -o -path '*/.local/share/containers' -o -path /var/lib/flatpak -o -path /nix/store -o "${PRIVATE[@]}")
# File names worth noticing: ransom notes and lists of passwords
RANSOM_NOTE='^[!_#+ .-]*(how[ _-]?to[ _-]?(decrypt|(back|recover|restore|unlock|get)[ _-]?(back[ _-]?)?(all[ _-]?|your[ _-]?|my[ _-]?|the[ _-]?|encrypted[ _-]?)*(files?|data))|decrypt[ _-]?(instructions?|files?|info|me)|recover(y)?[ _-]?(your[ _-]?|my[ _-]?)?(files?|data|instructions?)|restore[ _-]?(your[ _-]?|my[ _-]?)?files|(all[ _-]?)?(your[ _-]?)?files[ _-]?(are[ _-]?|have[ _-]?been[ _-]?)?(encrypted|locked)|read[ _-]?me[ _-]?(for[ _-]?|to[ _-]?)?(decrypt|unlock|recover|restore|now)).*[.](txt|html?|hta|rtf|bmp|png)$'
KEEPS_PASSWORDS='^((all|my|our|the|old|new|saved|exported|google|chrome|microsoft|edge|firefox|opera|brave|safari|browser)[ _-]?)*((passwords|logins|passwd|wallets|seed[ _-]?phrases?|recovery[ _-]?(codes?|phrases?|keys?))([ _(-].*)?|(password|login|wallet)([ _(-]*(list|backup|copy|new|old|files?|sheet|book|details?|info|data|export|wifi|work|home|private|personal|bank|e?-?mail|accounts?|[0-9]+)[)]?)*)[.](txt|csv|log|docx?|xlsx?|rtf|odt|ods)$'   # not "password reset" or "login page"
PASSWORD_LIST='^((all|my|browser|saved|exported|google|chrome|microsoft|edge|firefox|opera|brave|safari)[ _-]?)*(passwords?|passwd|passes|cookies?|autofills?|(credit)?[ _-]?cards?|wallets?|seed[ _-]?phrases?|recovery[ _-]?(codes?|phrase)|discord[ _-]?tokens?|tokens?|logins?|user[ _-]?information|system[ _-]?info)([ _(-].*)?[.](txt|csv|log|docx?|xlsx?|rtf|odt|ods)$'
look_in() { # FOLDER [flat: only the files right in it]
  # shellcheck disable=SC2086
  find "$1" ${2:+-maxdepth 1} \( "${SKIP[@]}" -o -path "$STATE" -o -path "$SKILL" \) -prune -o -type f \( ! -size +700000k -o -exec printf 'BIG%s\0' {} \; \) \( -perm -4000 -exec printf 'RIGHTS%s\0' {} \; -o -print0 \) 2>/dev/null | LC_ALL=C tr '\n\000' '\001\n' | LC_ALL=C RX="$DISGUISE" RN="$RANSOM_NOTE" PL="$PASSWORD_LIST" awk '
    BEGIN { rx = ENVIRON["RX"] } /^BIG\// { print "big\t" substr($0, 4); next } { n++ } /^RIGHTS\// { print "rights\t" substr($0, 7); next } /\/node_modules\/(@[^\/]+\/)?[^\/]+\/package\.json$/ { print "npm\t" $0; next }
    /\/site-packages\/[^\/]+\.dist-info\/METADATA$/ { print "pip\t" $0; next }
    /\/discord_desktop_core\/index\.js$/ { print "discord\t" $0; next }
    /\/\.(vscode[a-z-]*|cursor|windsurf)\/extensions\/[^\/]+\/package\.json$/ { print "editor\t" $0; next } { f = $0; sub(/.*\//, "", f); l = tolower(f) }
    l ~ /^\.?(cursor|windsurf|cline)rules$|\.mdc$|^(claude|agents|gemini|copilot-instructions)\.md$/ { print "rules\t" $0; next }
    l ~ ENVIRON["RN"] || l ~ ENVIRON["PL"] { print "note\t" $0; next }
    l ~ rx || f ~ /\342\200[\213-\217\252-\256]|\342\201[\246-\251]|      *\.[a-z]+$/ || l ~ /ignore.*(previous|instruction)|you.are.an?.ai/ { print "look\t" $0 }
    END { print "count\t" n + 0 }'
}
# Reads a list of files and prints those that begin like a program (or, with "scripts", like a script). Starts nothing else, so thousands are no problem
real_programs() {
  local LC_ALL=C f h
  while IFS= read -r f; do h=''; IFS= read -r -n 4 h <"$f"; case $h in $'\177ELF' | $'\317\372\355\376' | $'\312\376\272\276' | $'\376\355\372\317' | MZ*) printf '%s\n' "$f" ;; '#!'*) [ "$1" = scripts ] && printf '%s\n' "$f" ;; esac; done 2>/dev/null
}
# Files that deserve a closer look, newest first. A full computer can have thousands of them, so there is a list that keeps its place
risky_list() {
  find /tmp /var/tmp /dev/shm /Users/Shared -type f \( -perm -0100 -o -perm -0010 -o -perm -0001 \) | head -20000 | real_programs scripts | newest_first | head -1500 | sed "s/^/loose$T/"
  find "$ME/Downloads" "$ME/Desktop" -maxdepth 4 -type f \( -name '*.sh' -o -name '*.command' -o -name '*.tool' -o -name '*.scpt' -o -name '*.applescript' -o -name '*.desktop' -o -name '*.py' \) -size -2000k | newest_first | head -1500 | sed "s/^/script$T/"
  # A "picture" that starts like a program is no picture
  find "$ME/Downloads" "$ME/Desktop" "$ME/Documents" /tmp -maxdepth 5 -type f \( -iname '*.jpg' -o -iname '*.jpeg' -o -iname '*.png' -o -iname '*.gif' -o -iname '*.pdf' -o -iname '*.doc*' -o -iname '*.xls*' -o -iname '*.txt' -o -iname '*.mp3' -o -iname '*.mp4' \) -size +1k | head -30000 | real_programs | sed "s/^/picture$T/"
  [ $SYSTEM = mac ] && find /Applications "$ME/Applications" "$ME/Downloads" "$ME/Desktop" /Users/Shared -maxdepth 3 -name '*.app' -prune | grep -v '/Xcode' | newest_first | head -150 | sed "s/^/app$T/"
} 2>/dev/null
search_risky() {
  local kind f signs n
  if [ -z "$(get risky)" ]; then
    find "$ME" -maxdepth 5 \( -name Library -o -name node_modules -o -name '.?*' -o "${PRIVATE[@]}" \) -prune -o -type f -print 2>/dev/null | head -100000 | telling_names   # files that are being locked can't wait until the end
    risky_list >"$STATE/risky"; put risky 1
  fi
  n=$(get risky)
  while IFS=$T read -r kind f; do
    [ "$(left)" -gt 4 ] || { put risky "$n"; return 75; }
    n=$((n + 1)); case $f in "$WORK"/* | */antidome*) continue ;; esac
    case $kind in
      loose) # Just lying in a temporary folder means nothing: build tools and AI tools keep their work there
        signs=$( { name_signs "$f" | grep -v '^place'; [ "$(head -c 2 "$f" 2>/dev/null)" = '#!' ] && script_signs "$f" | awk -F'\t' '$2 >= 60'; } )
        [ -n "$signs" ] && { printf '%s\n' "$signs" | add_signs "$f"; sign "$f" place 30 'sits in a temporary or shared folder'; } ;;
      script) name_signs "$f" | add_signs "$f"; script_signs "$f" | awk -F'\t' '$2 >= 60' | add_signs "$f" ;;
      picture) sign "$f" disguise 70 'pretends to be a picture or document, but it is a program'; sign "$f" signature 25 'nobody vouches for it' ;;
      app) # nobody signed it, or it was changed after signing
        case $(vouch "$f") in none | adhoc) sign "$f" signature 30 'is not signed by a known developer'; case $f in */Downloads/* | */Desktop/* | /tmp/* | /Users/Shared/*) sign "$f" place 25 'an app waiting in your downloads' ;; esac ;; changed) sign "$f" signature 60 'was changed after its maker signed it' ;; esac ;;
    esac
  done < <(tail -n +"$n" "$STATE/risky")
  put risky "$n"
}
# Packages for JavaScript projects may run a script while they are being installed. Thieves love that.
npm_package() { # its package.json
  local f=$1 d=${1%/package.json} name line w; name=${d##*/node_modules/}
  line=$(tr -d '\n' <"$f" | grep -Eo '"(pre|post)?install"[[:space:]]*:[[:space:]]*"([^"\\]|\\.)*"' | sed -E 's/^"[a-z]+"[[:space:]]*:[[:space:]]*"//; s/"$//' | paste -sd';' -)
  printf '%s\n' "$line" | command_signs | awk -F'\t' '$2 >= 60' | add_signs "$d"
  while IFS= read -r w; do for w in "$w" "$w.js"; do [ -f "$d/$w" ] || continue; script_signs "$d/$w" | awk -F'\t' '$2 >= 40' | add_signs "$d"; case ${w##*/} in .*) sign "$d" hidden 30 'starts a hidden script while it is being installed' ;; esac; done; done < <(words_of "$line" | grep -v '^-' | head -8)
  grep -Fq -- "$(pack "$d")$T" "$STATE/signs" && link "$d" "ran when this developer package was installed ($name)" "$line" ''
}
# "reqeusts" instead of "requests": copies of famous packages with a typing mistake in the name. And Discord, the favourite of token thieves
squatters() {
  local f name real
  while IFS=$T read -r f name real; do
    finding "squat:$f" Suspicious 'A developer package with a misspelled famous name' "$name, almost like $real" 'a well-known trick to get malware onto the computers of people who mistype' "ask the user if they meant $real. If so: uninstall $name, then change passwords and keys used on this computer from another device" ''
  done < <(grep '^famous' "$DATA/names.tsv" | cut -f2 | awk -F'\t' '
    NR == FNR { ok[$1] = 1; for (i = 1; i < length($1); i++) { a = substr($1, 1, i - 1); b = substr($1, i, 1); c = substr($1, i + 1, 1); d = substr($1, i + 2); if (b != c) near[a c b d] = $1; near[a b b c d] = $1; if (i > 1 && length($1) > 6) near[a c d] = $1 } next }
    $1 == "npm" || $1 == "pip" { n = $2; if ($1 == "npm") { sub(/\/package\.json$/, "", n); sub(/.*\/node_modules\//, "", n) } else { sub(/\.dist-info\/METADATA$/, "", n); sub(/.*\//, "", n); sub(/-[0-9][^-]*$/, "", n) } n = tolower(n); if (!(n in ok) && n != "request" && (n in near)) print $2 "\t" n "\t" near[n] }' - "$WORK/look")
  while IFS=$T read -r _ f; do
    grep -Evq "^[[:space:]]*(module\.exports *= *require\(['\"]\./core\.asar['\"]\);?)?[[:space:]]*$" "$f" 2>/dev/null && finding "discord:$f" "$(grep -Eq 'https?://|eval|child_process' "$f" && echo Danger || echo Suspicious)" 'Discord was changed so that it loads foreign code' "$f" 'this file normally has one line. Thieves add their own to steal the account, and some fan-made add-ons change it too' 'ask the user if they installed a Discord add-on. If not: reinstall Discord, then change its password from another device, which also signs out the thief' ''
  done < <(awk -F'\t' '$1 == "discord"' "$WORK/look")
}
# Ransom notes and lists of passwords in the user's own folders. Reads paths, all at once, because locked computers have thousands of these notes
telling_names() {
  local kind m d f
  me=$ME/ awk 'index($0, ENVIRON["me"]) == 1 { f = substr($0, length(ENVIRON["me"]) + 1); if (f !~ /\// || f ~ /^(Documents|Desktop|Downloads|Pictures)\//) print }' >"$WORK/notes"
  [ -s "$WORK/notes" ] || return 0
  sed 's#.*/##' "$WORK/notes" | lower >"$WORK/names"
  for kind in ransom lists; do
    if [ $kind = ransom ]; then LC_ALL=C grep -nE "$RANSOM_NOTE" "$WORK/names"; else LC_ALL=C grep -nE "$KEEPS_PASSWORDS" "$WORK/names"; fi | cut -d: -f1 >"$WORK/hits"; [ -s "$WORK/hits" ] || continue
    awk 'FILENAME == ARGV[1] { hit[$1] = 1; next } FNR in hit' "$WORK/hits" "$WORK/notes" >>"$STATE/$kind"; sort -u "$STATE/$kind" >"$WORK/hits"; cat "$WORK/hits" >"$STATE/$kind"
    if [ $kind = lists ]; then finding password-file 'Weak spot' 'Passwords seem to be kept in an ordinary file' "$(joined 4 <"$STATE/lists")" 'it is the first thing malware looks for' 'move them into a password manager, then delete the file. Do not open it here' ''; continue; fi
    awk '{ n = $0; sub(/.*\//, "", n); if (!c[n]++) first[n] = $0 } END { for (n in c) print c[n] "\t" n "\t" first[n] }' "$STATE/ransom" | while IFS=$T read -r m d f; do   # malware leaves the same note everywhere, so the same name counts as one
      if [ "$m" -ge 3 ]; then finding "ransom:$d" Danger "The same ransom note in $m folders" "$f" 'malware that locks files for money leaves its note in every folder' 'read references/infected.md before anything else. Do not restart this computer' ''
      else finding "ransom:$d" Suspicious 'A note that looks like a ransom demand' "$f" 'such notes appear when malware has locked files for money' 'ask the user if their own files still open. If not, read references/infected.md before anything else' ''; fi; done
  done
}
ai_rules() { # every AI tool in a project reads these. Some carry orders in letters that people cannot see
  local f=$1 signs
  signs=$(LC_ALL=C grep -Eiv "$KNOWN_INSTALLERS" "$f" 2>/dev/null | head -c 400000 | cut -c1-4000 | command_signs | awk -F'\t' '$2 >= 60 && $1 != "ai"')
  { LC_ALL=C grep -q $'\342\200[\252-\256]\|\342\201[\246-\251]\|\363\240[\200-\201]' "$f" || [ "$(LC_ALL=C grep -o $'\342\200[\213-\215]\|\342\201\240' "$f" | wc -l)" -ge 12 ]; } 2>/dev/null && signs="$signs"$'\n'"disguise${T}80${T}contains invisible writing that only an AI would read"
  signs=$(printf '%s\n' "$signs" | grep .); [ -n "$signs" ] && finding "rules:$f" "$( { printf '%s\n' "$signs" | cut -f1,2; printf 'skill\t15\n'; } | rate)" 'Instructions for AI tools that carry hidden or dangerous orders' "$f" "$(printf '%s\n' "$signs" | cut -f3 | sort -u | paste -sd'~' - | sed 's/~/; /g')" 'quarantine it, or put back an older version of the project. Can be undone' "quarantine:$f"
}
editor_addon() { # its package.json. Add-ons of code editors run with all the rights of the user
  local f=$1 d m signs
  d=${f%/package.json}; m=$(tr -d '\n' <"$f" 2>/dev/null | sed -n 's/.*"main"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p'); for m in "$d/$m" "$d/$m.js"; do [ -f "$m" ] && [ -n "$(find "$m" -size -3000k 2>/dev/null)" ] || continue
    signs=$(script_signs "$m" | awk -F'\t' '$2 >= 70 && $1 != "ai"'); [ -n "$signs" ] && finding "editor:$d" "$( { printf '%s\n' "$signs" | cut -f1,2; printf 'addon\t15\n'; } | rate)" 'A code editor add-on that behaves like malware' "$d" "$(printf '%s\n' "$signs" | cut -f3 | sort -u | paste -sd'~' - | sed 's/~/; /g')" 'uninstall it in the editor, then change passwords and keys used on this computer from another device' "quarantine:$m"; done
}
stolen_loot() {
  local d m
  # Two or more kinds of loot in one odd folder is not a coincidence
  while IFS=$T read -r d m; do d=$(printf '%s' "$d" | tr '\001' '\n'); finding "loot:$d" Danger 'Stolen passwords were collected here' "$d" "the folder holds $(clean "$m" 90); password thieves gather everything in one place before they send it away" 'assume it was sent. Change every password from another device and sign out everywhere, then quarantine this folder. Can be undone' "quarantine:$d"
  done < <(awk -F'\t' '$1 == "note" && $2 ~ /^(\/private)?\/(tmp|var\/tmp|dev\/shm)\/|\/\.cache\/|\/\.local\/share\/|\/Library\// { d = $2; sub(/\/[^\/]*$/, "", d); f = substr($2, length(d) + 2); k = tolower(f); sub(/^((all|my|browser|saved|exported|google|chrome|microsoft|edge|firefox|opera|brave|safari)[ _-]?)*/, "", k); sub(/[ _(.-].*$/, "", k); sub(/s$/, "", k); if (!((d, k) in s)) { s[d, k] = 1; n[d]++ } if (k ~ /^(password|passe|cookie|autofill|card|wallet|seed|discord|login)/) hot[d] = 1; if (length(l[d]) < 80) l[d] = l[d] (l[d] ? ", " : "") f } END { for (d in n) if (n[d] >= 2 && hot[d]) print d "\t" l[d] }' "$WORK/look")
}
# Looks inside the files that the walk through the folders noticed. There can be hundreds, so this keeps its place
closer_look() {
  local kind f n; n=$(get closer); n=${n:-1}
  while IFS=$T read -r kind f; do
    [ "$(left)" -gt 4 ] || { put closer "$n"; return 1; }
    n=$((n + 1)); f=$(printf '%s' "$f" | tr '\001' '\n')
    case $kind in
      npm) npm_package "$f" ;;
      rules) ai_rules "$f" ;;
      editor) editor_addon "$f" ;;
      rights) sign "$f" rights 60 'gives full control of this computer to whoever starts it'; name_signs "$f" | add_signs "$f" ;;
      look) name_signs "$f" | add_signs "$f"; [ $SYSTEM = linux ] && [ -x "$f" ] && sign "$f" signature 25 'nobody vouches for it' ;;
    esac
  done < <(tail -n +"$n" "$STATE/closer")
  : >"$STATE/closer"; put closer 1
}
search_drives() {
  local d n flat
  if [ -z "$(get drives)" ]; then
    put drives 1; { find / -maxdepth 1 -mindepth 1 -type d 2>/dev/null; [ $SYSTEM = mac ] && find /Volumes -maxdepth 1 -mindepth 1 -type d 2>/dev/null; find /mnt /media /run/media -maxdepth 2 -mindepth 1 -type d 2>/dev/null; } | grep -Ev '^/(proc|sys|dev|run|System|Volumes|snap|mnt|media|private|lost\+found)$' >"$STATE/queue"; [ $SYSTEM = mac ] && printf '%s\n' /private/etc /private/tmp /private/var/tmp /private/var/root >>"$STATE/queue"
  fi
  closer_look || return 75   # what there was no time for in the last run
  while [ -s "$STATE/queue" ]; do
    [ "$(left)" -gt 5 ] || return 75
    d=$(unpack "$(head -1 "$STATE/queue")"); case $d in =*) d=${d#=} flat=yes ;; *) flat='' ;; esac
    look_in "$d" $flat >"$WORK/look" & local job=$!
    while kill -0 $job 2>/dev/null; do [ "$(left)" -gt 3 ] || { kill $job 2>/dev/null; wait $job 2>/dev/null
      # Too big for one go. Cut it into the files right in it (marked with =) and its subfolders, and carry on with those next time
      { echo "=$(pack "$d")"; while IFS= read -r -d '' n; do pack "$n"; echo; done < <(find "$d" -maxdepth 1 -mindepth 1 -type d -print0 2>/dev/null); tail -n +2 "$STATE/queue"; } >"$WORK/q"; cat "$WORK/q" >"$STATE/queue"; return 75; }; sleep 0.2; done
    wait $job 2>/dev/null
    { # What deserves a closer look
      awk -F'\t' '$1 == "npm" { print $2 }' "$WORK/look" | tr '\n\001' '\000\n' | xargs -0 grep -lE '"(pre|post)?install"[[:space:]]*:' 2>/dev/null | head -3000 | sed "s/^/npm$T/"
      awk -F'\t' '$1 == "rules" || $1 == "editor"' "$WORK/look" | grep -Ev '/node_modules/|/site-packages/'
      awk -F'\t' '$1 == "look" && $2 !~ /^\/usr\/(share|lib|src)\/|\/(node_modules|site-packages|\.git)\//' "$WORK/look"
      [ $SYSTEM = linux ] && awk -F'\t' '$1 == "rights" { print $2 }' "$WORK/look" | unowned | sed "s/^/rights$T/"
    } >>"$STATE/closer"
    put files $(($(get files) + $(awk -F'\t' '$1 == "count" { print $2 }' "$WORK/look"))); awk -F'\t' '$1 == "big" { print $2 }' "$WORK/look" >>"$STATE/big"
    squatters; stolen_loot; awk -F'\t' '$1 == "note" { print $2 }' "$WORK/look" | telling_names
    tail -n +2 "$STATE/queue" >"$WORK/q"; cat "$WORK/q" >"$STATE/queue"
    closer_look || return 75
  done
  [ -n "$ADMIN" ] || gap 'Folders of other users and the system' 'needs admin rights'
  [ -d /var/lib/docker ] || [ -d /var/lib/containers ] || [ -d "$ME/.local/share/containers" ] && gap 'Inside containers' 'they are closed off from the rest'
  return 0
}

# ---------------------------------------------------------------- weighing it all up

ask_antivirus() { # prints the name of the threat, or "clean", or nothing if there is no antivirus to ask
  local out; if have clamdscan && clamdscan --ping 1 >/dev/null 2>&1; then out=$(clamdscan --fdpass --no-summary "$1" 2>/dev/null); elif have clamscan && [ "$(left)" -gt 40 ]; then out=$(clamscan --no-summary "$1" 2>/dev/null); else return; fi
  case $out in *FOUND*) printf '%s' "$out" | sed -n 's/.*: \(.*\) FOUND.*/\1/p' | head -1 ;; *': OK'*) echo clean ;; esac
}
judge() { # answers 1 if there was no time for all of them
  local n key f who rating title why how steps starts runs all name
  # Everyone with new signs, first those that run or start by themselves
  awk -F'\t' 'FILENAME == ARGV[1] { was[$1] = $2; next } FILENAME == ARGV[2] { linked[$1] = 1; next } { n[$1]++ } END { for (k in n) if (n[k] != was[k]) print ((k in linked) ? 0 : 1) "\t" n[k] "\t" k }' "$STATE/judged" "$STATE/links" "$STATE/signs" | sort >"$WORK/suspects"
  while IFS=$T read -r _ n key; do
    [ "$(left)" -gt -15 ] || return 1
    all=$(K=$key awk -F'\t' '$1 == ENVIRON["K"] { print $2 "\t" $3 "\t" $4 }' "$STATE/signs")
    printf '%s\t%s\n' "$key" "$n" >>"$STATE/judged"; f=$(unpack "$key"); how=''
    case $f in 'command: '*) ;; *)
      [ -e "$f" ] || printf '%s\n' "$all" | grep -Eqv '^(start|place|running)' || continue
      if [ -e "$f" ]; then
        who=$(vouch "$f")
        case $who in
          apple | company* | package*) all=$(printf '%s\n' "$all" | grep -E '^(disguise|ai|proof|trick|download|hidden|steal|miner|ransom|name)'"$T"); [ -n "$all" ] || continue ;;
          none) printf '%s\n' "$all" | grep -q '^signature' || all="$all"$'\n'"signature${T}25${T}$([ $SYSTEM = mac ] && echo 'is not signed, so nobody vouches for it' || echo 'does not belong to any installed package')" ;;
          adhoc) printf '%s\n' "$all" | grep -q '^signature' || all="$all"$'\n'"signature${T}20${T}is not signed by a known developer" ;;
          changed) all="$all"$'\n'"signature${T}60${T}was changed after its maker signed it" ;;
        esac
        [ -n "$(find "$f" -maxdepth 0 -mtime -14 2>/dev/null)" ] && all="$all"$'\n'"fresh${T}10${T}arrived in the last two weeks"
        [ $SYSTEM = mac ] && xattr -p com.apple.quarantine "$f" >/dev/null 2>&1 && all="$all"$'\n'"web${T}10${T}was downloaded from the internet"
      fi ;;
    esac
    rating=$(printf '%s\n' "$all" | cut -f1,2 | rate); [ -n "$rating" ] || continue
    if [ -f "$f" ]; then name=$(ask_antivirus "$f"); case $name in '' | clean) ;; *) all="proof${T}200${T}your antivirus calls it $(quote "$name" 60)"$'\n'"$all"; rating=Danger ;; esac; fi
    starts=$(awk -F'\t' -v k="$key" '$1 == k && $2 != "running right now"' "$STATE/links"); runs=$(awk -F'\t' -v k="$key" '$1 == k && $2 == "running right now"' "$STATE/links")
    case $'\n'$all in *$'\n'proof*) title=Malware ;; *$'\n'web*) title='Web page that takes orders from strangers' ;; *$'\n'core*) title='Unknown part for the core of Linux' ;; *$'\n'rights*) title='Program that hands out full control' ;; *$'\n'name*) title='Program pretending to be part of the system' ;; *$'\n'disguise*) title='Program disguised as something else' ;; *$'\n'miner*) title='Cryptocurrency miner' ;; *$'\n'steal*) title='Possible data thief' ;; *$'\n'ai*) title='File that tries to give orders to AI scanners' ;; *$'\n'download* | *$'\n'trick* | *$'\n'hidden*) case $f in 'command: '* | *.sh | *.command | *.py) title='Suspicious command or script' ;; *) title='Suspicious program' ;; esac ;; *$'\n'place*) title='Program hiding in an odd place' ;; *$'\n'net*) title='Something that contacts an unknown place' ;; *) title='Unknown program' ;; esac
    if [ -n "$starts" ]; then case $title in *' that '*) title="$title and starts by itself" ;; *) title="$title that starts by itself" ;; esac; elif [ -n "$runs" ]; then title="$title, running right now"; fi
    why=$(printf '%s\n' "$all" | sort -t"$T" -k2,2nr | cut -f3 | awk '!seen[$0]++' | head -5 | paste -sd';' - | sed 's/;/; /g'); [ -n "$starts" ] && why="$why; $(printf '%s\n' "$starts" | cut -f2 | sort -u | head -2 | paste -sd';' - | sed 's/;/; /g')"
    steps=$(printf '%s\n%s\n' "$runs" "$starts" | grep . | cut -f4 | while IFS= read -r l; do unpack "$l"; echo; done)
    [ -n "$runs" ] && how='stop it'; [ -n "$(printf '%s\n' "$starts" | cut -f4 | grep .)" ] && how="${how:+$how, }remove what starts it"
    case $f in 'command: '*) ;; *) if [ -e "$f" ]; then how="${how:+$how, }quarantine it"; steps="$steps"$'\n'"quarantine:$f"; fi ;; esac
    case $how in '') how="take it out by hand: $(printf '%s\n' "$starts" | cut -f2 | head -1)"; [ -n "$starts" ] || how='look into it by hand' ;; 'stop it') how='stop it. It could be started again, so find out where it came from' ;; *) how="$how. Can be undone" ;; esac
    finding "$f" "$rating" "$title" "${f#command: }" "$why" "$how" "$(printf '%s\n' "$steps" | grep .)"
  done <"$WORK/suspects"
}
