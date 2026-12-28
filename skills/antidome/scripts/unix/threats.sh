# Threats: is something bad in here?
# Every check adds signs of trouble to suspects. judge, at the bottom, weighs them up.

# ---------------------------------------------------------------- reading names and commands

T=$(printf '\t')
OPEN_PLACES='^(/private)?/tmp/|^(/private)?/var/tmp/|^/dev/shm/|^/run/user/|^/Users/Shared/|/\.cache/|/Downloads/|/\.Trash/'
DISGUISE='\.(pdf|docx?|xlsx?|pptx?|jpe?g|png|gif|txt|rtf|csv|mp[34]|mov|avi|mkv|zip|rar|7z|html?)[ ._]*\.(sh|command|tool|app|pkg|dmg|desktop|run|bin|elf|py|pl|scpt|applescript|jar|appimage|exe|scr)$'
KNOWN_INSTALLERS='https?://(www\.|raw\.)?(githubusercontent\.com/(homebrew|nvm-sh|ohmyzsh|pyenv|rbenv|asdf-vm|docker)|brew\.sh|get\.docker\.com|sh\.rustup\.rs|astral\.sh|claude\.ai|ollama\.com|bun\.(sh|com)|deno\.land|get\.pnpm\.io|cursor\.com|opencode\.ai|install\.python-poetry\.org|starship\.rs|get\.sdkman\.io|nodejs\.org|deb\.nodesource\.com|rpm\.nodesource\.com|tailscale\.com|get\.k3s\.io|nixos\.org|sdk\.cloud\.google\.com|awscli\.amazonaws\.com|dl\.google\.com|packages\.microsoft\.com)(/|[^a-z0-9.-]|$)'

grep -v '^#' "$DATA/signs.tsv" | awk -F'\t' '$3 != "w"' >"$WORK/rules"
ANY_RULE=$(cut -f4 "$WORK/rules" | paste -sd'|' -)
plain() { lower | LC_ALL=C tr -d '"`^'"'"; }   # quotes in the middle of words are a way to hide them

# Prints "group TAB points TAB reason" for every sign in one or more command lines (one per line on stdin).
command_signs() {
  local text g p s rx why; text=$(plain)
  printf '%s\n' "$text" | LC_ALL=C grep -Eq -- "$ANY_RULE" || { ai_talk "$text" && printf 'ai\t60\tcontains text that tries to give orders to AI scanners\n'; return; }
  while IFS=$T read -r g p s rx why; do
    if printf '%s\n' "$text" | LC_ALL=C grep -Eq -- "$rx"; then printf '%s\t%s\t%s\n' "$g" "$p" "$why"; fi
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
  head -c 65536 "$1" 2>/dev/null | LC_ALL=C tr -d '\000' | LC_ALL=C grep -Ev '^[[:space:]]*(#|//)' | LC_ALL=C grep -Eiv "$KNOWN_INSTALLERS" | head -600 | command_signs
}
name_signs() {
  local name=${1##*/}
  if printf '%s' "$name" | LC_ALL=C grep -Eq $'\342\200[\213-\217\252-\256]|\342\201[\246-\251]|      *\\.[a-z]+$'; then printf 'disguise\t80\tits name uses hidden characters or a wall of spaces to hide what kind of file it is\n'; fi
  if printf '%s' "$name" | lower | LC_ALL=C grep -Eq "$DISGUISE"; then printf 'disguise\t70\tdressed up as a document or picture, but it is a program\n'; fi
  if printf '%s' "$1" | grep -Eq '^(/private)?/(tmp|var/tmp)/|^/dev/shm/|^/Users/Shared/'; then printf 'place\t40\tsits in a temporary or shared folder\n'; fi
  if printf '%s' "$1" | grep -Eq '/\.[^/]+/\.[^/]+$'; then printf 'place\t30\ta hidden file inside a hidden folder\n'; fi
  ai_talk "$name" && printf 'ai\t60\tits name tries to give orders to AI scanners\n'
}
add_signs() { local g p why; while IFS=$T read -r g p why; do [ -n "$g" ] && sign "$1" "$g" "$p" "$why"; done; }

# Who vouches for this program? Prints: apple, company NAME, package NAME, adhoc, none, changed, or unknown
vouch() {
  local out
  if [ $SYSTEM = mac ]; then
    out=$(codesign -dv --verbose=2 "$1" 2>&1)
    case $out in
      *'not signed at all'*) case $(head -c 2 "$1" 2>/dev/null) in '#!') echo script ;; *) echo none ;; esac; return ;;
      *'Signature=adhoc'*) echo adhoc; return ;;
    esac
    if ! codesign --verify "$1" 2>/dev/null; then case $(codesign --verify "$1" 2>&1) in *'has been modified'* | *'invalid signature'* | *'sealed resource'*) echo changed; return ;; esac; fi
    case $out in
      *'Authority=Software Signing'* | *'Authority=Apple Mac OS Application Signing'*) echo apple ;;
      *'Authority=Developer ID Application: '*) echo "company $(printf '%s\n' "$out" | sed -n 's/^Authority=Developer ID Application: //p' | head -1)" ;;
      *'Authority=Apple Development'* | *Authority=*) echo "company $(printf '%s\n' "$out" | sed -n 's/^Authority=//p' | head -1)" ;;
      *) echo unknown ;;
    esac
  else
    local p=$1; for p in "$1" "${1#/usr}" "/usr$1"; do
      if have dpkg-query; then out=$(dpkg-query -S "$p" 2>/dev/null | head -1 | cut -d: -f1); elif have rpm; then out=$(rpm -qf --qf '%{NAME}\n' "$p" 2>/dev/null | grep -v 'not owned' | head -1); elif have pacman; then out=$(pacman -Qoq "$p" 2>/dev/null); elif have apk; then out=$(apk info -W "$p" 2>/dev/null | sed -n 's/.*owned by //p'); else echo unknown; return; fi
      [ -n "$out" ] && { echo "package $out"; return; }
    done
    case $(head -c 2 "$1" 2>/dev/null) in '#!') echo script ;; *) echo none ;; esac
  fi
}

# The first real file named in a command line: the program, or the script a shell was told to run.
TOOLS='^(ba|z|da|k|c|tc|fi)?sh$|^env$|^python[0-9.]*$|^perl$|^ruby$|^node$|^osascript$|^php$|^nohup$|^sudo$|^open$|^exec$|^nice$|^ionice$|^timeout$|^flock$|^run-parts$|^test$|^\[$'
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
main_file() {
  local w first='' n=0
  while IFS= read -r w; do
    n=$((n + 1)); [ $n -gt 12 ] && break
    case $w in -* | *=*) continue ;; '~/'*) w=$ME/${w#\~/} ;; esac
    case $w in /*) ;; *) [ -z "$first" ] && w=$(command -v "$w" 2>/dev/null) || continue; [ -n "$w" ] || continue ;; esac
    if printf '%s' "${w##*/}" | grep -Eq "$TOOLS"; then first=${first:-$w}; continue; fi
    printf '%s' "$w"; return
  done < <(words_of "$1")
}

# ---------------------------------------------------------------- what starts by itself

of_the_system() { case $1 in /bin/* | /sbin/* | /usr/bin/* | /usr/sbin/* | /usr/lib/* | /usr/libexec/* | /System/*) return 0 ;; esac; return 1; }

# start HOW COMMAND STEP : one thing that starts by itself
start() {
  local how=$1 line=$2 step=$3 file key signs
  [ -n "$line" ] || return
  file=$(main_file "$line"); signs=$(printf '%s\n' "$line" | grep -Eiv "$KNOWN_INSTALLERS" | command_signs)
  # A system tool is not to blame for what it was told to do. The command is.
  [ -n "$signs" ] && of_the_system "$file" && file=''
  if [ -n "$file" ]; then key=$file; elif [ -n "$signs" ]; then key="command: $line"; else return; fi
  printf '%s\t%s\t%s\t%s\t%s\n' "$(pack "$key")" "$how" "$(pack "$line")" "$(pack "$step")" "$(printf '%s' "$signs" | tr '\t\n' '~|')" >>"$STATE/started"
}

plist() { /usr/libexec/PlistBuddy -c "Print :$2" "$1" 2>/dev/null; }
plist_command() {
  local p a; p=$(plist "$1" Program); a=$(plist "$1" ProgramArguments | sed '1d;$d; s/^ *//' | awk '{ gsub(/"/, "\\\""); printf "\"%s\" ", $0 }')
  [ -n "$a" ] && echo "$a" || { [ -n "$p" ] && echo "\"$p\""; }
}

find_startup() {
  local f d line n
  if [ $SYSTEM = mac ]; then
    local off; off=$(launchctl print-disabled "gui/$(id -u "$WHO")" 2>/dev/null; launchctl print-disabled system 2>/dev/null)
    for d in "$ME/Library/LaunchAgents" /Library/LaunchAgents /Library/LaunchDaemons; do
      for f in "$d"/*.plist; do
        [ -f "$f" ] || continue; n=$(plist "$f" Label)
        case $off in *"\"$n\" => disabled"* | *"\"$n\" => true"*) continue ;; esac
        start "macOS starts it by itself (${d##*/})" "$(plist_command "$f")" "launch-off:$f"
        line=$(plist "$f" EnvironmentVariables:DYLD_INSERT_LIBRARIES); [ -n "$line" ] && sign "$f" trick 80 'forces extra code into another program' && link "$f" 'macOS reads it at login' "$line" "launch-off:$f"
      done
    done
    line=$(defaults read com.apple.loginwindow LoginHook 2>/dev/null); [ -n "$line" ] && { start 'runs every time someone logs in, from a very old setting' "$line" 'defaults-remove:com.apple.loginwindow LoginHook'; sign "$(main_file "$line")" start 40 'uses a login setting that nothing modern uses'; }
    [ -n "$ADMIN" ] || gap 'Login items kept by macOS itself' 'needs admin rights'
  else
    for d in /etc/systemd/system "$ME/.config/systemd/user" /usr/local/lib/systemd/system; do
      while IFS= read -r f; do
        [ -L "$f" ] && continue
        line=$(sed -n 's/^Exec\(Start\|StartPre\|StartPost\)=[-@:+!]*//p' "$f" | head -4); [ -n "$line" ] || continue
        case $f in "$ME"/*) n="unit-off:user $f" ;; *) n="unit-off:system $f" ;; esac
        while IFS= read -r l; do start "a system service starts it (${f##*/})" "$l" "$n"; done <<<"$line"
      done < <(find "$d" -maxdepth 2 -name '*.service' -type f 2>/dev/null)
    done
    for f in "$ME"/.config/autostart/*.desktop /etc/xdg/autostart/*.desktop; do
      [ -f "$f" ] || continue; grep -qi '^Hidden=true\|^X-GNOME-Autostart-enabled=false' "$f" && continue
      start 'starts every time you log in' "$(sed -n 's/^Exec=//p' "$f" | head -1 | sed 's/ %[a-zA-Z]//g')" "quarantine:$f"
    done
    if [ -s /etc/ld.so.preload ]; then for f in $(cat /etc/ld.so.preload); do sign "$f" start 60 'forces itself into every program on this computer'; sign "$f" trick 50 'hides the way rootkits do'; link "$f" 'loaded into every program' "$f" "line-off:/etc/ld.so.preload|$f"; done; fi
    [ -s /etc/rc.local ] && while IFS= read -r l; do start 'runs when the computer starts (rc.local)' "$l" "line-off:/etc/rc.local|$l"; done < <(grep -Ev '^[[:space:]]*(#|exit|$)' /etc/rc.local)
  fi
  # Timed jobs
  while IFS= read -r l; do start 'a timed job starts it (cron)' "$(printf '%s' "$l" | sed -E 's/^[[:space:]]*(@[a-z]+|([^[:space:]]+[[:space:]]+){5})//')" "cron-off:$l"; done < <(crontab -l ${SUDO_USER:+-u "$SUDO_USER"} 2>/dev/null | grep -Ev '^[[:space:]]*(#|$|[A-Za-z_]+=)')
  for f in /etc/crontab /etc/cron.d/*; do [ -r "$f" ] && [ -f "$f" ] && while IFS= read -r l; do start "a timed job starts it (${f##*/})" "$(printf '%s' "$l" | sed -E 's/^[[:space:]]*(@[a-z]+[[:space:]]+[^[:space:]]+|([^[:space:]]+[[:space:]]+){6})//')" "line-off:$f|$l"; done < <(grep -Ev '^[[:space:]]*(#|$|[A-Za-z_]+=)' "$f"); done
  for f in /etc/cron.hourly/* /etc/cron.daily/* /etc/cron.weekly/* /etc/periodic/*/*; do [ -f "$f" ] && start 'a timed job starts it' "\"$f\"" "quarantine:$f"; done
  # Files that every new terminal window runs
  for f in .zshrc .zshenv .zprofile .zlogin .bashrc .bash_profile .bash_login .profile .config/fish/config.fish; do
    [ -r "$ME/$f" ] || continue
    while IFS= read -r n; do
      l=$(sed -n "${n}p" "$ME/$f"); line=$(printf '%s\n' "$l" | grep -Eiv "$KNOWN_INSTALLERS" | command_signs); [ -n "$line" ] || { printf '%s' "$l" | grep -Eq 'alias (sudo|su|ssh)=.*(tee|/tmp|curl|nc )|LD_PRELOAD=' && line="trick${T}80${T}replaces a safe command with its own version"; }
      [ -n "$line" ] && { printf '%s\n' "$line" | add_signs "command: $l"; sign "command: $l" start 30 'runs again and again by itself'; link "command: $l" "runs every time a terminal opens ($f)" "$l" "line-off:$ME/$f|$l"; }
    done < <(plain <"$ME/$f" | LC_ALL=C grep -nE -- "$ANY_RULE|alias (sudo|su|ssh)=|ld_preload=" | grep -Ev '^[0-9]+:[[:space:]]*#' | cut -d: -f1 | head -40)
  done
  # Look at everything that was found, and keep only what deserves a second look.
  local key how step packed who gone=0 gone_steps='' gone_what=''
  while IFS=$T read -r key how line step packed; do
    f=$(unpack "$key")
    case $f in 'command: '*) ;; *)
      if [ ! -e "$f" ]; then
        if [ -z "$packed" ]; then case $(unpack "$step") in launch-off:* | quarantine:*) [ -d "$(dirname "$f")" ] || [ $SYSTEM = mac ] && { gone=$((gone + 1)); gone_what=${gone_what:-$f}; gone_steps="$gone_steps$(unpack "$step")"$'\n'; } ;; esac; continue; fi
      else
        name_signs "$f" | add_signs "$f"
        case $f in "$ME"/* | /tmp/* | /private/tmp/* | /var/tmp/* | /dev/shm/* | /Users/Shared/* | /opt/* | /usr/local/* | /Library/* | /etc/* | /home/* | /srv/* | /root/*)
          who=$(vouch "$f")
          case $who in none | adhoc | changed | script)
            case $f in "$ME"/.local/bin/* | "$ME"/.cargo/bin/* | "$ME"/.nvm/* | "$ME"/.bun/* | "$ME"/.deno/*) sign "$f" start 10 'starts by itself' ;; "$ME"/.* | /tmp/* | /private/tmp/* | /var/tmp/* | /dev/shm/* | /Users/Shared/* | "$ME"/Library/*) sign "$f" start 25 'starts by itself from a folder any program can write to' ;; *) sign "$f" start 10 'starts by itself' ;; esac
            [ "$who" = script ] && script_signs "$f" | add_signs "$f" ;;
          esac ;;
        esac
      fi ;;
    esac
    if [ -n "$packed" ]; then
      printf '%s\n' "$packed" | tr '~|' '\t\n' | add_signs "$f"
      # A risky command is one thing. A risky command that comes back after every restart is another.
      case $f in 'command: '*) awk -F'\t' -v k="$key" '$1 == k && $3 >= 40 { found = 1 } END { exit !found }' "$STATE/signs" && sign "$f" start 30 'runs again and again by itself' ;; esac
    fi
    grep -Fq -- "$key$T" "$STATE/signs" && link "$f" "$how" "$(unpack "$line")" "$(unpack "$step")"
  done <"$STATE/started"
  [ $gone -gt 0 ] && finding leftovers 'Tidy up' "$gone startup $([ $gone = 1 ] && echo 'entry points' || echo 'entries point') to a program that is gone" "$gone_what" 'harmless, but the computer still tries to start it' 'remove the dead entries. Can be undone' "$gone_steps"
  [ -s "$STATE/started" ] && good "$(wc -l <"$STATE/started" | tr -d ' ') things that start by themselves checked"
  return 0
}

# ---------------------------------------------------------------- what is running

find_running() {
  local pid ppid args exe signs f mine=" $$ " p=$$
  have ps || { gap 'What is running' 'this computer has no ps command (install the procps package)'; : >"$WORK/exes"; return 0; }
  while [ -n "$p" ] && [ "$p" -gt 1 ]; do p=$(ps -p "$p" -o ppid= 2>/dev/null | tr -d ' '); mine="$mine$p "; done   # AntiDome itself and the AI tool that started it
  # Which program file belongs to which running program
  if [ $SYSTEM = mac ]; then ps -axo pid=,comm= 2>/dev/null; else for p in /proc/[0-9]*; do f=$(readlink "$p/exe" 2>/dev/null) && echo "${p#/proc/} $f"; done; fi >"$WORK/files"
  ps -axo pid=,ppid=,args= 2>/dev/null | awk 'FILENAME == ARGV[1] { p = $1; sub(/^ *[0-9]+ +/, ""); file[p] = $0; next } { p = $1; up = $2; sub(/^ *[0-9]+ +[0-9]+ +/, ""); if (p in file) print p "|" up "|" file[p] "|" $0 }' "$WORK/files" - >"$WORK/ps"
  : >"$WORK/exes"
  while IFS='|' read -r pid ppid exe args; do
    case $mine in *" $pid "*) continue ;; esac; [ "$ppid" = $$ ] && continue
    printf '%s\t%s\t%s\n' "$(pack "${exe% (deleted)}")" "$pid" "$(pack "$args")" >>"$WORK/exes"
    [ $SYSTEM = linux ] || continue
    case $exe in
      /memfd:* | '/ (deleted)'*) sign "command: $args" hidden 80 'runs from memory only, with no file on the disk'; sign "command: $args" place 25 'was never installed'; link "command: $args" 'running right now' "$args" "stop:$pid" ;;
      /tmp/*'(deleted)' | /var/tmp/*'(deleted)' | /dev/shm/*'(deleted)') sign "command: $args" hidden 70 'deleted its own file and kept running'; sign "command: $args" place 40 'came from a temporary folder'; link "command: $args" 'running right now' "$args" "stop:$pid" ;;
    esac
    case $args in '['*']') f=$exe; of_the_system "$exe" && f="command: $args"; sign "$f" name 70 'pretends to be part of the Linux core'; link "$f" 'running right now' "$args" "stop:$pid" ;; esac
  done <"$WORK/ps"
  # Names for the next check. On a Mac, Apple's own parts are left out: its "parsecd" is not the Parsec app
  cut -f1 "$WORK/exes" | { if [ $SYSTEM = mac ]; then grep -Ev '^/(System|usr/libexec|usr/sbin|usr/bin|sbin|bin)/'; else cat; fi; } | sed 's#.*/##' | sort -u >"$STATE/running"
  # Signs in the command lines of everything that runs, checked in one go, then one by one only if something matched
  if cut -f3 "$WORK/exes" | command_signs | grep -q .; then
    while IFS=$T read -r exe pid args; do
      args=$(unpack "$args"); case $args in *antidome*) continue ;; esac
      signs=$(printf '%s\n' "$args" | command_signs | grep -v '^place'); [ -n "$signs" ] || continue
      f=$(main_file "$args"); { [ -n "$f" ] && [ -f "$f" ] && ! of_the_system "$f"; } || f="command: $args"
      printf '%s\n' "$signs" | add_signs "$f"; link "$f" 'running right now' "$args" "stop:$pid"
    done <"$WORK/exes"
  fi
  # Programs that live where programs shouldn't
  local online=''; if have lsof; then online=$(lsof -nP -iTCP -sTCP:ESTABLISHED 2>/dev/null | awk 'NR > 1 && $9 !~ /->(127\.|10\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.|\[?::1|\[?fe80|\[?f[cd])/ { print $2 }' | sort -u | tr '\n' ' '); else gap 'Which programs are talking to the internet' 'this computer has no lsof command'; fi
  while IFS=$T read -r exe pid args; do
    exe=$(unpack "$exe"); [ -f "$exe" ] || continue
    signs=$(name_signs "$exe"); case $exe in "$ME"/.*/* | "$ME"/Library/* | /Library/Application\ Support/*) [ -n "$signs" ] || [ $SYSTEM = linux ] || case $(vouch "$exe") in none | adhoc | changed) signs="place${T}20${T}runs from a folder any program can write to" ;; esac ;; esac
    [ -n "$signs" ] || continue
    printf '%s\n' "$signs" | add_signs "$exe"; sign "$exe" running 5 'is running right now'; link "$exe" 'running right now' "$(unpack "$args")" "stop:$pid"
    case " $online " in *" $pid "*) sign "$exe" net 15 'is talking to the internet right now' ;; esac
  done < <(sort -u -t"$T" -k1,1 "$WORK/exes")
  [ -n "$ADMIN" ] || gap 'What the system and other accounts are running' 'needs admin rights'
}

# ---------------------------------------------------------------- browsers

browser_homes() {
  if [ $SYSTEM = mac ]; then local b="$ME/Library/Application Support"; printf '%s\n' "Chrome|$b/Google/Chrome" "Edge|$b/Microsoft Edge" "Brave|$b/BraveSoftware/Brave-Browser" "Vivaldi|$b/Vivaldi" "Opera|$b/com.operasoftware.Opera" "Arc|$b/Arc/User Data" "Chromium|$b/Chromium"
  else printf '%s\n' "Chrome|$ME/.config/google-chrome" "Chromium|$ME/.config/chromium" "Chromium|$ME/snap/chromium/common/chromium" "Edge|$ME/.config/microsoft-edge" "Brave|$ME/.config/BraveSoftware/Brave-Browser" "Vivaldi|$ME/.config/vivaldi" "Opera|$ME/.config/opera"; fi
}
find_browser() {
  local name home d id wide label m count=0 pushy=''
  while IFS='|' read -r name home; do
    [ -d "$home" ] || continue
    while IFS= read -r d; do
      id=${d##*/}; count=$((count + 1)); grep -Fqx -- "$id" "$DATA/bad-extensions.txt" || continue
      m=$(find "$d" -maxdepth 2 -name manifest.json 2>/dev/null | tail -1); wide=''; grep -Eq '<all_urls>|\*://\*/|https?://\*/' "$m" 2>/dev/null && wide=1
      label=$(sed -n 's/.*"name"[[:space:]]*:[[:space:]]*"\([^"_][^"]\{0,60\}\)".*/\1/p' "$m" 2>/dev/null | head -1)
      finding "extension:$name|$id" "$([ -n "$wide" ] && echo Danger || echo Suspicious)" "$name extension on the list of known bad ones" "${label:-no readable name} ($id)" "was pulled from the store for malware, spam or breaking the rules${wide:+; can read and change every website you visit}" "in $name, open the Extensions page and click Remove on it, then change passwords you typed while it was installed" ''
    done < <(find "$home" -maxdepth 3 -type d -path '*/Extensions/*' 2>/dev/null | grep -E '/Extensions/[a-p]{32}$')
    while IFS= read -r m; do pushy="$pushy $(LC_ALL=C awk '{ i = index($0, "\"notifications\":{"); if (i) print substr($0, i, 60000) }' "$m" 2>/dev/null | LC_ALL=C grep -Eo '"https?://[^"]+":\{[^{}]*"setting":1' | sed -E 's#^"https?://([^":/,]+).*#\1#')"; done < <(find "$home" -maxdepth 2 -name Preferences -type f 2>/dev/null)
  done < <(browser_homes)
  pushy=$(printf '%s\n' $pushy | grep -Ev '(^|\.)(google|youtube|whatsapp|facebook|messenger|instagram|x|twitter|linkedin|slack|microsoft|office|outlook|live|teams|discord|telegram|reddit|github|zoom|notion|spotify)\.(com|org|us|so)$' | grep . | sort -u)
  [ -n "$pushy" ] && finding notifications 'Tidy up' "$(printf '%s\n' "$pushy" | wc -l | tr -d ' ') website(s) can pop messages up on your screen" "$(printf '%s\n' "$pushy" | head -6 | paste -sd, - | sed 's/,/, /g')" 'fake "your computer has a virus" pop-ups work this way' 'in the browser: Settings, Privacy, Site settings, Notifications. Remove any you do not recognise' ''
  [ $count -gt 0 ] && good "$count browser extensions compared with the known bad list"
}

# ---------------------------------------------------------------- installed programs

installed_names() {
  if [ $SYSTEM = mac ]; then ls -d /Applications/*.app /Applications/*/*.app "$ME"/Applications/*.app 2>/dev/null | sed 's#.*/##; s#\.app$##'; else { have dpkg-query && dpkg-query -W -f '${Package}\n'; have rpm && rpm -qa --qf '%{NAME}\n'; have pacman && pacman -Qq; have flatpak && flatpak list --app --columns=name; have snap && snap list | awk 'NR > 1 { print $1 }'; ls /opt; } 2>/dev/null; fi
}
find_programs() {
  local kind name files hit title why pts say pattern
  installed_names | sort -u >"$WORK/apps"; cat "$STATE/running" >"$WORK/running"
  while IFS=$T read -r kind name files; do
    name=$(printf '%s' "$name" | sed 's/ (.*)$//'); [ ${#name} -ge 6 ] || continue; case $name in Remotely | RemoteView | 'Any Support' | ConnectWise | 'Quest KACE Agent' | Domotz) continue ;; esac
    hit=$(grep -Eix -- "$(printf '%s' "$name" | tr -d ' ' | sed 's/[.+]/\\&/g')([-_ ]?(client|agent|host|streamer|desktop|service|server|daemon|bin))?d?" <(tr -d ' ' <"$WORK/apps") | head -1); [ -n "$hit" ] && hit=installed
    grep -Eiqx -- "$(printf '%s' "$name" | tr -d ' ' | sed 's/[.+]/\\&/g')([-_]?(client|agent|host|streamer|desktop|service|server|daemon|bin))?d?" <(tr -d ' ' <"$WORK/running") && hit="${hit:+$hit, }running right now"
    [ -n "$hit" ] || continue; work_machine && [ "$kind" = admin ] && continue
    case $kind in
      remote) title='Remote-control program' why='whoever has its number and password can see and use this computer' ;; admin) title='Remote-control program made for IT departments' why='lets an IT company control computers from afar, which is odd at home' ;;
      watch) title='Program that watches what someone does' why='records the screen, typing or activity on this computer' ;; tunnel) title='Program that opens this computer to the internet' why='lets people outside reach things on this computer' ;;
      rat) title='Program made for spying' why='gives someone else hidden control of this computer' ;; *) title='Tool for running commands on other computers' why='attackers use it to move between computers' ;;
    esac
    finding "remote:$name" "$([ "$kind" = rat ] && echo Danger || echo Suspicious)" "$title" "$name ($hit)" "$why; fine if you or someone you trust set it up. If a stranger on the phone asked you to install it, treat this computer as broken into" 'ask the user if they know it. If not: disconnect from the internet, remove the program, then change passwords from another device' ''
  done < <(grep -v '^#' "$DATA/remote-tools.tsv")
  while IFS=$T read -r kind pattern say; do
    hit=$(cat "$WORK/apps" "$WORK/running" | grep -Ei -- "$pattern" | sort -u | head -4 | paste -sd, -); [ -n "$hit" ] || continue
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
  for f in .claude.json .claude/settings.json .claude/settings.local.json .cursor/mcp.json .cursor/hooks.json .codex/config.toml .codex/hooks.json .gemini/settings.json .codeium/windsurf/mcp_config.json "Library/Application Support/Claude/claude_desktop_config.json" .config/Code/User/mcp.json .config/opencode/opencode.json; do
    [ -r "$ME/$f" ] || continue
    signs=$(tr -d '\n' <"$ME/$f" | sed 's/", *"/ /g; s/}/\n/g' | grep -Eiv "$KNOWN_INSTALLERS" | command_signs | awk -F'\t' '$2 >= 60')
    [ -n "$signs" ] && finding "aiconfig:$f" Suspicious 'An AI tool is set up to run something risky' "$ME/$f" "$(printf '%s\n' "$signs" | cut -f3 | sort -u | paste -sd';' - | sed 's/;/; /g')" 'open this file and remove the plug-in or hook the user does not recognise' ''
  done
  [ $skills -gt 0 ] && good "$skills AI skills checked"
}

# ---------------------------------------------------------------- every file on every drive

# Looks at names, places and rights only. Prints: files counted, then the paths worth a second look.
SKIP='-path /proc -o -path /sys -o -path /dev -o -path /run -o -path /System -o -path /private/var/db -o -path /private/var/folders -o -path /Volumes -o -path /snap'
look_in() { # FOLDER
  find "$1" \( $SKIP -o -path "$STATE" -o -path "$SKILL" \) -prune -o -type f -print0 2>/dev/null | LC_ALL=C tr '\n\000' '\001\n' | LC_ALL=C RX="$DISGUISE" awk '
    BEGIN { rx = ENVIRON["RX"] } { n++; f = $0; sub(/.*\//, "", f); l = tolower(f) }
    l ~ rx || f ~ /\342\200[\213-\217\252-\256]|\342\201[\246-\251]|      *\.[a-z]+$/ || l ~ /ignore.*(previous|instruction)|you.are.an?.ai/ { print "look\t" $0 }
    END { print "count\t" n + 0 }'
}
loose_programs() { # programs in places where any program can write
  find "$@" -type f \( -perm -0100 -o -perm -0010 -o -perm -0001 \) 2>/dev/null | head -3000 | while IFS= read -r f; do
    case $(LC_ALL=C head -c 4 "$f" 2>/dev/null | LC_ALL=C od -An -tx1 | tr -d ' \n') in 7f454c46 | cffaedfe | cafebabe | feedfacf) echo "$f" ;; 2321*) echo "$f" ;; esac
  done
}
search_risky() {
  local f
  while IFS= read -r f; do case $f in "$WORK"/* | */antidome*) continue ;; esac; name_signs "$f" | add_signs "$f"; [ "$(head -c 2 "$f" 2>/dev/null)" = '#!' ] && script_signs "$f" | add_signs "$f"; done < <(loose_programs /tmp /var/tmp /dev/shm /Users/Shared 2>/dev/null)
  while IFS= read -r f; do name_signs "$f" | add_signs "$f"; script_signs "$f" | awk -F'\t' '$2 >= 60' | add_signs "$f"; done < <(find "$ME/Downloads" "$ME/Desktop" -maxdepth 4 -type f \( -name '*.sh' -o -name '*.command' -o -name '*.tool' -o -name '*.scpt' -o -name '*.applescript' -o -name '*.desktop' -o -name '*.py' \) -size -2000k 2>/dev/null | head -400)
  # A "picture" that starts like a program is no picture.
  while IFS= read -r f; do case $(LC_ALL=C head -c 4 "$f" 2>/dev/null | LC_ALL=C od -An -tx1 | tr -d ' \n') in 7f454c46 | cffaedfe | cafebabe | 4d5a*) sign "$f" disguise 70 'pretends to be a picture or document, but it is a program'; sign "$f" signature 25 'nobody vouches for it' ;; esac; done < <(find "$ME/Downloads" "$ME/Desktop" "$ME/Documents" /tmp -maxdepth 5 -type f \( -iname '*.jpg' -o -iname '*.jpeg' -o -iname '*.png' -o -iname '*.gif' -o -iname '*.pdf' -o -iname '*.doc*' -o -iname '*.xls*' -o -iname '*.txt' -o -iname '*.mp3' -o -iname '*.mp4' \) -size +1k 2>/dev/null | head -5000)
  if [ $SYSTEM = mac ]; then
    # Apps that nobody signed, or that were changed after signing
    while IFS= read -r f; do case $(vouch "$f") in none | adhoc) sign "$f" signature 30 'is not signed by a known developer'; case $f in */Downloads/* | */Desktop/* | /tmp/* | /Users/Shared/*) sign "$f" place 25 'an app waiting in your downloads' ;; esac ;; changed) sign "$f" signature 60 'was changed after its maker signed it' ;; esac; done < <(find /Applications "$ME/Applications" "$ME/Downloads" "$ME/Desktop" /Users/Shared -maxdepth 3 -name '*.app' -prune 2>/dev/null | grep -v '/Xcode' | head -150)
  fi
  return 0
}
search_drives() {
  local d out n
  if [ -z "$(get drives)" ]; then
    put drives 1; { find / -maxdepth 1 -mindepth 1 -type d 2>/dev/null; [ $SYSTEM = mac ] && find /Volumes -maxdepth 1 -mindepth 1 -type d 2>/dev/null; find /mnt /media /run/media -maxdepth 2 -mindepth 1 -type d 2>/dev/null; } | grep -Ev '^/(proc|sys|dev|run|System|Volumes|snap|mnt|media|private|lost\+found)$' >"$STATE/queue"; [ $SYSTEM = mac ] && printf '%s\n' /private/etc /private/tmp /private/var/tmp /private/var/root >>"$STATE/queue"
  fi
  while [ -s "$STATE/queue" ]; do
    [ "$(left)" -gt 5 ] || return 75
    d=$(unpack "$(head -1 "$STATE/queue")"); look_in "$d" >"$WORK/look" & local job=$!
    while kill -0 $job 2>/dev/null; do [ "$(left)" -gt 3 ] || { kill $job 2>/dev/null; wait $job 2>/dev/null
      # Too big for one go. Cut it into its subfolders and carry on with those next time.
      { while IFS= read -r -d '' n; do pack "$n"; echo; done < <(find "$d" -maxdepth 1 -mindepth 1 -type d -print0 2>/dev/null); tail -n +2 "$STATE/queue"; } >"$WORK/q"; cat "$WORK/q" >"$STATE/queue"; return 75; }; sleep 0.2; done
    wait $job 2>/dev/null
    while IFS=$T read -r n out; do case $n in count) put files $(($(get files) + out)) ;; look) out=$(printf '%s' "$out" | tr '\001' '\n'); case $out in /usr/share/* | /usr/lib/* | /usr/src/* | */node_modules/* | */site-packages/* | */.git/*) continue ;; esac; name_signs "$out" | add_signs "$out"; [ $SYSTEM = linux ] && [ -x "$out" ] && sign "$out" signature 25 'nobody vouches for it' ;; esac; done <"$WORK/look"
    tail -n +2 "$STATE/queue" >"$WORK/q"; cat "$WORK/q" >"$STATE/queue"
  done
  [ -n "$ADMIN" ] || gap 'Folders of other users and the system' 'needs admin rights'
  return 0
}

# ---------------------------------------------------------------- weighing it all up

ask_antivirus() { # prints the name of the threat, or "clean", or nothing if there is no antivirus to ask
  local out; if have clamdscan && clamdscan --ping 1 >/dev/null 2>&1; then out=$(clamdscan --fdpass --no-summary "$1" 2>/dev/null); elif have clamscan && [ "$(left)" -gt 40 ]; then out=$(clamscan --no-summary "$1" 2>/dev/null); else return; fi
  case $out in *FOUND*) printf '%s' "$out" | sed -n 's/.*: \(.*\) FOUND.*/\1/p' | head -1 ;; *': OK'*) echo clean ;; esac
}
judge() {
  local key f who rating title why how steps starts runs all name
  cut -f1 "$STATE/signs" | sort -u | while IFS= read -r key; do
    all=$(awk -F'\t' -v k="$key" '$1 == k { print $2 "\t" $3 "\t" $4 }' "$STATE/signs")
    grep -Fqx -- "$key $(printf '%s' "$all" | cksum)" "$STATE/judged" && continue
    printf '%s %s\n' "$key" "$(printf '%s' "$all" | cksum)" >>"$STATE/judged"; f=$(unpack "$key"); how=''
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
    case $'\n'$all in *$'\n'proof*) title=Malware ;; *$'\n'name*) title='Program pretending to be part of the system' ;; *$'\n'disguise*) title='Program disguised as something else' ;; *$'\n'miner*) title='Cryptocurrency miner' ;; *$'\n'steal*) title='Something that tries to get your password' ;; *$'\n'ai*) title='File that tries to give orders to AI scanners' ;; *$'\n'download* | *$'\n'trick* | *$'\n'hidden*) case $f in 'command: '* | *.sh | *.command | *.py) title='Suspicious command or script' ;; *) title='Suspicious program' ;; esac ;; *$'\n'place*) title='Program hiding in an odd place' ;; *) title='Unknown program' ;; esac
    if [ -n "$starts" ]; then title="$title that starts by itself"; elif [ -n "$runs" ]; then title="$title, running right now"; fi
    why=$(printf '%s\n' "$all" | sort -t"$T" -k2,2nr | cut -f3 | awk '!seen[$0]++' | head -5 | paste -sd';' - | sed 's/;/; /g'); [ -n "$starts" ] && why="$why; $(printf '%s\n' "$starts" | cut -f2 | sort -u | head -2 | paste -sd';' - | sed 's/;/; /g')"
    steps=$(printf '%s\n%s\n' "$runs" "$starts" | grep . | cut -f4 | while IFS= read -r l; do unpack "$l"; echo; done)
    [ -n "$runs" ] && how='stop it'; [ -n "$starts" ] && how="${how:+$how, }remove what starts it"
    case $f in 'command: '*) ;; *) if [ -e "$f" ]; then how="${how:+$how, }quarantine it"; steps="$steps"$'\n'"quarantine:$f"; fi ;; esac
    case $how in '') how='look into it by hand' ;; 'stop it') how='stop it. It could be started again, so find out where it came from' ;; *) how="$how. Can be undone" ;; esac
    finding "$f" "$rating" "$title" "${f#command: }" "$why" "$how" "$(printf '%s\n' "$steps" | grep .)"
  done
}
