# Fixing, undoing and showing the evidence.
# Every step says what it will do, keeps what it needs to go back, and is checked afterwards.
# Nothing is ever deleted here. Files are moved into quarantine and can be moved back.
# Lines in settings files are switched off with a "# AntiDome:" in front, so anyone can see what happened.

VAULT=${STATE:?}/quarantine
field() { awk -F'\t' -v n="$1" -v c="$2" '$2 == n { print $c; exit }' "$STATE/findings" "$STATE/others"; }
steps_of() { unpack "$(field "$1" 8)" | grep .; }
mode_of() { stat -c %a "$1" 2>/dev/null || stat -f %Lp "$1" 2>/dev/null; }
cron() { if [ -n "$PERSON" ]; then crontab -u "$PERSON" "$@"; else crontab "$@"; fi; }
unit() { local whose=$1; shift; if [ "$whose" = user ]; then systemctl --user "$@"; else systemctl "$@"; fi 2>/dev/null; }
# mark on|off LINE < file : puts the mark in front of one exact line, or takes it away. Everything else stays as it is.
mark() { WHICH=$1 LINE=$2 HASH=${3:-#} awk 'BEGIN { l = ENVIRON["LINE"]; m = " AntiDome: " l } ENVIRON["WHICH"] == "on" && $0 == l { print ENVIRON["HASH"] m; next } ENVIRON["WHICH"] == "off" && ($0 == "#" m || $0 == ": #" m || $0 == "//" m) { print l; next } { print }'; }
# Would the shell still understand this startup file?
reads_well() { # NAME-OF-THE-REAL-FILE FILE-TO-CHECK
  case $1 in */.zsh* | */.zprofile | */.zlog* | /etc/zsh*) have zsh || return 0; zsh -n "$2" 2>/dev/null ;; */.bash* | */.profile | */.xprofile | */.xsessionrc | */.xinitrc | */.ssh/rc | /etc/profile* | /etc/bash* | /etc/rc.local | *.sh) bash -n "$2" 2>/dev/null ;; *) return 0 ;; esac
}
mark_file() { # on|off FILE LINE
  local size hash
  for hash in '#' ': #'; do
    case $2 in /etc/apt/*) hash=// ;; esac
    mark "$1" "$3" "$hash" <"$2" >"$WORK/file" || return 1
    if [ -n "$(tail -c 1 "$2")" ]; then size=$(wc -c <"$WORK/file"); head -c $((size - 1)) "$WORK/file" >"$WORK/file2"; cat "$WORK/file2" >"$WORK/file"; fi   # no line break at the end before, none after
    # A line in the middle of an "if" or a function cannot simply go. ":" is the shell's word for "do nothing"
    if [ "$1" = off ] || reads_well "$2" "$WORK/file" || ! reads_well "$2" "$2"; then cat "$WORK/file" >"$2"; return; fi
  done
  echo 'it is part of something bigger in that file, so it has to be taken out by hand' >&2; return 1
}
alive() { kill -0 "$1" 2>/dev/null && case $(ps -p "$1" -o stat= 2>/dev/null) in Z* | '') return 1 ;; esac; }   # a finished program can linger in the list. It does nothing
new_place() { mkdir -p "$VAULT" && mktemp -d "$VAULT/$(date +%Y%m%d)-XXXXXX"; }

step_text() {
  local a=${1#*:}
  case $1 in
    stop:*) echo "stop the running program $(quote "$(ps -p "$a" -o args= 2>/dev/null || echo "number $a")" 90)" ;;
    quarantine:*) echo "move $(quote "$a" 110) into quarantine, where it cannot run" ;;
    launch-off:*) echo "stop macOS from starting it, and move $(quote "$a" 110) into quarantine" ;;
    unit-off:*) echo "switch off the service and move $(quote "${a#* }" 100) into quarantine" ;;
    cron-off:*) echo "switch off the timed job $(quote "$a" 110)" ;;
    close:*) echo "stop others from changing $(quote "$a" 110)" ;;
    line-off:*) echo "switch off one line in $(clean "${a%%|*}" 80): $(quote "${a#*|}" 110)" ;;
    defaults-remove:*) echo "remove the hidden login setting $(quote "$a" 60)" ;;
    mac-firewall:*) echo 'turn on the Mac firewall' ;;
  esac
}
needs_admin() {
  [ -z "$ADMIN" ] || return 1
  local a=${1#*:}
  case $1 in
    stop:*) ps -p "$a" >/dev/null 2>&1 && ! kill -0 "$a" 2>/dev/null ;;
    quarantine:* | launch-off:*) [ -e "$a" ] && [ ! -w "$(dirname "$a")" ] ;;
    line-off:*) [ ! -w "${a%%|*}" ] ;;
    close:*) [ ! -O "$a" ] ;;
    unit-off:system* | mac-firewall:*) return 0 ;;
    *) return 1 ;;
  esac
}
# Things AntiDome refuses to touch, whatever a list or an AI says.
precious() {
  case $1 in /dev/shm/*) ;; /dev | /dev/* | /proc | /proc/* | /sys | /sys/*) echo 'the system itself needs it'; return ;; esac
  if [ -e "$1" ] && [ ! -f "$1" ] && [ ! -d "$1" ] && [ ! -L "$1" ]; then echo 'it is not an ordinary file'; return; fi
  case $1 in
    /System/* | /boot/* | */security/* | /etc/pam.d/*) echo 'it is part of the system' ;;
    /bin/* | /sbin/* | /lib/* | /lib64/* | /usr/bin/* | /usr/sbin/* | /usr/lib/* | /usr/libexec/*) [ -n "$(printf '%s\n' "$1" | unowned)" ] || echo 'it is part of the system' ;;   # a stranger among them may go
    "$SKILL" | "$SKILL"/*) echo 'it is part of AntiDome' ;;
    "$ME" | "$ME"/Library | "$ME"/Library/* | "$ME"/Documents | "$ME"/Desktop | "$ME"/Downloads | "$ME"/Pictures | "$ME"/Music | "$ME"/Videos | "$ME"/Movies | "$ME"/Applications | "$ME"/.config | "$ME"/.config/autostart | "$ME"/.config/systemd | "$ME"/.local | "$ME"/.local/share | "$ME"/.local/bin | "$ME"/.cache | "$ME"/.ssh | "$ME"/bin)
      if [ -d "$1" ] && case $1 in "$ME"/Library/*/*/*) false ;; esac; then echo 'it is a whole personal folder'; else case $(vouch "$1") in apple) echo 'Apple signed it as part of macOS' ;; esac; fi ;;
    /*/*) case $(vouch "$1") in package*) echo 'it belongs to an installed package. Remove the package instead' ;; apple) echo 'Apple signed it as part of macOS' ;; esac ;;
    *) echo 'it is a main folder of this computer' ;;
  esac
}

# Does one step. Prints what is needed to go back.
do_step() {
  local a=${1#*:} place why label file line mode on
  case $1 in
    stop:*)
      kill "$a" 2>/dev/null; sleep 1; alive "$a" && { kill -9 "$a" 2>/dev/null; sleep 1; }; echo none ;;
    quarantine:* | launch-off:*)
      [ -e "$a" ] || [ -L "$a" ] || { echo none; return 0; }
      why=$(precious "$a"); [ -z "$why" ] || { echo "left where it is, because $why" >&2; return 1; }
      case $1 in launch-off:*)
        label=$(plist "$a" Label); launchctl bootout "gui/$(id -u "$WHO")/$label" 2>/dev/null; [ -n "$ADMIN" ] && launchctl bootout "system/$label" 2>/dev/null ;;
      esac
      place=$(new_place) || { echo 'there is no room for quarantine, so nothing was moved' >&2; return 1; }
      mode=$(mode_of "$a"); mv -- "$a" "$place/item" || return 1
      [ -L "$place/item" ] || chmod 000 "$place/item"   # nobody can open or run it now
      echo "restore:$place|${mode:-644}|$a" ;;
    unit-off:*)
      label=${a%% *} file=${a#* }; on=$(unit "$label" is-enabled "${file##*/}" 2>/dev/null); unit "$label" disable --now "${file##*/}"
      place=$(new_place) || return 1; mv -- "$file" "$place/item" || return 1; unit "$label" daemon-reload; echo "unit-on:$place|$label|${on:-no}|$file" ;;
    cron-off:*) cron -l 2>/dev/null >"$WORK/cron" && mark on "$a" <"$WORK/cron" | cron - || return 1; echo "cron-on:$a" ;;
    close:*) [ -f "$a" ] && [ ! -L "$a" ] || { echo 'left as it is, because it is not an ordinary file' >&2; return 1; }; mode=$(mode_of "$a"); chmod o-w "$a" || return 1; echo "open:$mode|$a" ;;
    line-off:*) mark_file on "${a%%|*}" "${a#*|}" || return 1; echo "line-on:$a" ;;
    defaults-remove:*) line=$(defaults read "${a% *}" "${a##* }" 2>/dev/null); defaults delete "${a% *}" "${a##* }" || return 1; echo "defaults-back:$a|$line" ;;
    mac-firewall:*) /usr/libexec/ApplicationFirewall/socketfilterfw --setglobalstate on >/dev/null || return 1; echo mac-firewall-off: ;;
  esac
}
undo_step() {
  local a=${1#*:} place mode rest on
  case $1 in
    none | '') ;;
    restore:*)
      place=${a%%|*} rest=${a#*|}; mode=${rest%%|*} a=${rest#*|}
      [ ! -e "$a" ] || { echo "something new is already at $(quote "$a")" >&2; return 1; }
      mkdir -p "$(dirname "$a")"; [ -L "$place/item" ] || chmod "$mode" "$place/item"; mv -- "$place/item" "$a" && rmdir "$place"
      case $a in */LaunchAgents/*.plist) launchctl bootstrap "gui/$(id -u "$WHO")" "$a" 2>/dev/null ;; */LaunchDaemons/*.plist) [ -n "$ADMIN" ] && launchctl bootstrap system "$a" 2>/dev/null ;; esac
      [ -e "$a" ] || [ -L "$a" ] ;;
    unit-on:*)
      IFS='|' read -r place mode on rest <<<"$a"; mv -- "$place/item" "$rest" || return 1; rmdir "$place"; unit "$mode" daemon-reload
      [ "$on" = enabled ] && unit "$mode" enable --now "${rest##*/}"; [ -e "$rest" ] ;;
    cron-on:*) cron -l 2>/dev/null >"$WORK/cron" && mark off "$a" <"$WORK/cron" | cron - ;;
    open:*) chmod "${a%%|*}" "${a#*|}" ;;
    line-on:*) mark_file off "${a%%|*}" "${a#*|}" ;;
    defaults-back:*) rest=${a%%|*}; defaults write "${rest% *}" "${rest##* }" "${a#*|}" ;;
    mac-firewall-off:*) /usr/libexec/ApplicationFirewall/socketfilterfw --setglobalstate off >/dev/null ;;
  esac
}
still_there() {
  local a=${1#*:}
  case $1 in
    stop:*) alive "$a" ;;
    quarantine:* | launch-off:*) [ -e "$a" ] ;;
    unit-off:*) [ -e "${a#* }" ] ;;
    cron-off:*) cron -l 2>/dev/null | grep -Fxq -- "$a" ;;
    close:*) [ -n "$(find "$a" -maxdepth 0 -type f -perm -0002)" ] ;;
    line-off:*) grep -Fxq -- "${a#*|}" "${a%%|*}" ;;
    *) return 1 ;;
  esac
}
# Run the same command again with admin rights, if this computer allows that without a password.
as_admin() { sudo -n true 2>/dev/null || return 1; unlock; sudo bash "$here/antidome.sh" "$@" --home "$STATE"; }

do_fix() {
  local n=$1 title how steps s i=0 back admin='' bad=0 id f
  title=$(field "$n" 4) how=$(field "$n" 7) steps=$(steps_of "$n") id=$(field "$n" 1)
  [ -n "$steps" ] || { echo "Item $n needs a person: $how"; return; }
  while IFS= read -r s; do needs_admin "$s" && admin=1; done <<<"$steps"
  if [ -z "$YES" ]; then
    echo "PLAN for item $n: $title"
    while IFS= read -r s; do i=$((i + 1)); echo "  $i. $(step_text "$s")"; done <<<"$steps"
    if printf '%s\n' "$steps" | grep -qv '^stop:'; then echo "  Can be undone with: undo $n"; else echo '  Stopping a program cannot be undone, but it can be opened again.'; fi; [ -n "$admin" ] && echo '  Needs admin rights.'
    echo "Nothing has changed yet. If the user says yes to this item, run: fix $n --yes"; return
  fi
  if [ -n "$admin" ]; then NEED_ADMIN="$NEED_ADMIN $n"; echo "Item $n needs admin rights."; return; fi
  : >"$WORK/back"
  while IFS= read -r s; do
    i=$(step_text "$s")
    if back=$(do_step "$s" 2>"$WORK/err"); then echo "  done: $i"; { pack "$back"; echo; cat "$WORK/back"; } >"$WORK/back2"; cat "$WORK/back2" >"$WORK/back"; else bad=$((bad + 1)); echo "  FAILED: $i. $(cat "$WORK/err")"; fi
  done <<<"$steps"
  printf '%s\t%s\topen\t%s\t%s\n' "$n" "$(now)" "$(sed 's/ /%20/g' "$WORK/back" | paste -sd' ' -)" "$(pack "$(awk -F'\t' -v n="$n" '$2 == n { print; exit }' "$STATE/findings" "$STATE/others")")" >>"$STATE/actions"
  # Prove it: look again at every part of this item.
  while IFS= read -r s; do still_there "$s" && bad=$((bad + 1)); done <<<"$steps"
  if [ $bad -gt 0 ]; then echo "NOT FIXED COMPLETELY: item $n. $bad part(s) are still there. Tell the user, and don't call this clean."; return; fi
  for f in findings others signs links judged; do K=$id awk -F'\t' '$1 != ENVIRON["K"]' "$STATE/$f" >"$WORK/f"; cat "$WORK/f" >"$STATE/$f"; done
  echo "FIXED and checked: item $n, $title."
}

undo_fix() {
  local n=$1 id row s bad=0 admin='' rest
  id=$(awk -F'\t' -v n="$n" '$2 == n { print $1 }' "$STATE/numbers")
  if [ -n "$id" ] && grep -Fxq -- "$id" "$STATE/left"; then grep -Fxv -- "$id" "$STATE/left" >"$WORK/l"; cat "$WORK/l" >"$STATE/left"; echo "Item $n will show up in the list again."; return; fi
  row=$(awk -F'\t' -v n="$n" '$1 == n && $3 == "open"' "$STATE/actions" | tail -1); [ -n "$row" ] || { echo "There is nothing to undo for item $n."; return; }
  printf '%s' "$row" | cut -f4 | tr ' ' '\n' | sed 's/%20/ /g' >"$WORK/back"; echo >>"$WORK/back"
  if [ -z "$ADMIN" ]; then
    while IFS= read -r s; do s=$(unpack "$s"); case $s in unit-on:*'|system|'* | mac-firewall-off:*) admin=1 ;; open:*) [ -O "${s#*|}" ] || admin=1 ;; restore:*) rest=${s#*|}; [ -w "$(dirname "${rest#*|}")" ] || admin=1 ;; line-on:*) rest=${s#*:}; [ -w "${rest%%|*}" ] || admin=1 ;; esac; done <"$WORK/back"
    if [ -n "$admin" ]; then NEED_ADMIN="$NEED_ADMIN $n"; echo "Item $n needs admin rights."; return; fi
  fi
  if ! grep -qv '^none$' "$WORK/back"; then echo "Item $n was a one-way fix. There is nothing to put back."; return; fi
  while IFS= read -r s; do undo_step "$(unpack "$s")" 2>"$WORK/err" || { bad=$((bad + 1)); echo "  FAILED: $(cat "$WORK/err")"; }; done <"$WORK/back"
  if [ $bad -gt 0 ]; then echo "Item $n could not be put back completely."; return; fi
  awk -F'\t' -v OFS='\t' -v n="$n" '$1 == n && $3 == "open" { $3 = "undone" } { print }' "$STATE/actions" >"$WORK/a"; cat "$WORK/a" >"$STATE/actions"
  { unpack "$(printf '%s' "$row" | cut -f5)"; echo; } >>"$STATE/findings"
  echo "PUT BACK: item $n. Everything is as it was before the fix."
}

show_finding() {
  local n=$1 id what f who how line
  id=$(field "$n" 1) what=$(unpack "$(field "$n" 5)") f=$(unpack "$id")
  [ "$(field "$n" 3)" != 'Not judged' ] || { echo "ITEM $n: $(field "$n" 4)."; printf '%s\n' "$(field "$n" 6)" | grep . | sed 's/^/how it runs: /'; if [ -e "$f" ]; then read_path "$f"; else echo "what: $(quote "$what" 400)"; fi; return; }
  echo "ITEM $n: $(field "$n" 3 | tr '[:lower:]' '[:upper:]'). $(field "$n" 4)"
  [ -n "$what" ] && echo "what: $(quote "$what" 400)"
  echo 'why:'; field "$n" 6 | awk '{ gsub(/; /, "\n  - "); print "  - " $0 }'
  awk -F'\t' -v k="$id" '$1 == k' "$STATE/links" | while IFS=$T read -r _ how line _; do
    line=$(unpack "$line"); echo "how it runs: $how"; echo "    command: $(quote "$line" 400)"; line=$(unscramble "$line" | paste -sd' ' -); [ -n "$line" ] && echo "    unscrambled: $(quote "$line" 400)"
  done
  case $f in /*)
    if [ -e "$f" ]; then
      echo "file: $(ls -ld "$f" 2>/dev/null | awk '{ print $1, "owner " $3 ", " $5 " bytes, changed " $6, $7, $8 }')"; echo "who vouches for it: $(clean "$(vouch "$f")" 80)"
      if [ $SYSTEM = mac ]; then who=$(xattr -p com.apple.metadata:kMDItemWhereFroms "$f" 2>/dev/null | xxd -r -p 2>/dev/null | LC_ALL=C grep -Eao 'https?://[^/ ]+' | head -1); [ -n "$who" ] && echo "downloaded from: $(quote "$who" 80)"; fi
      [ -f "$f" ] && echo "fingerprint (SHA-256): $(sum "$f")"
    fi ;;
  esac
  echo "fix: $(field "$n" 7)"
}
