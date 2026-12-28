# Health: is something broken or slow?

# The last 30 days of messages from the core of the system
core_log() {
  if [ ! -e "$WORK/log" ]; then { journalctl -k --since '-30 days' --no-pager; journalctl -t smartd --since '-30 days' --no-pager; [ -n "$(journalctl -k -n 1 --no-pager 2>/dev/null | grep -v '^-- ')" ] || for f in /var/log/syslog /var/log/messages /var/log/kern.log; do [ -r "$f" ] && tail -n 200000 "$f" | grep -E 'kernel:|smartd'; done; } >"$WORK/log" 2>/dev/null; fi
  cat "$WORK/log"
}
test_drivers() {
  local n what
  if [ $SYSTEM = mac ]; then
    what=$( { kmutil showloaded --list-only 2>/dev/null || kextstat 2>/dev/null; } | grep -Ev 'com\.apple\.|^Index|^No variant|Executing' | awk '{ print $6 }' | grep '\.' | sort -u | joined 5)
    [ -n "$what" ] && finding old-kexts 'Tidy up' 'Old-style system add-ons are loaded' "$what" 'Apple is retiring these. They are a common cause of crashes' 'update the programs they belong to, or remove them' ''
    n=$(find /Library/Logs/DiagnosticReports -name '*.panic' -mtime -30 2>/dev/null | grep -c .)
    [ "$n" -gt 0 ] && finding panics 'Weak spot' "This Mac crashed and restarted $n time$(plural "$n") in 30 days" '' 'usually an add-on, sometimes failing hardware' 'remove recently added system add-ons. If it goes on, run Apple Diagnostics' ''
    return 0
  fi
  if have lspci; then
    what=$(lspci -k 2>/dev/null | awk '/^[0-9a-f]/ { if (dev != "" && !drv) print dev; dev = $0; sub(/^[^ ]+ /, "", dev); drv = ($0 !~ /VGA|3D|Network|Ethernet|Wireless|Audio|Multimedia|Bluetooth/) } /Kernel driver in use/ { drv = 1 } END { if (dev != "" && !drv) print dev }' | joined 4)
    [ -n "$what" ] && finding device-driver 'Weak spot' 'A part of this computer has no working driver' "$what" 'it does nothing until it has one' "$(have ubuntu-drivers && echo 'sudo ubuntu-drivers install' || echo 'look for a driver or firmware package for it in your software center')" ''
  fi
  what=$( { journalctl -k -b --no-pager 2>/dev/null || dmesg 2>/dev/null; } | grep -Eio 'failed to load [^ ]+\.(bin|fw|ucode)|possible missing firmware [^ ]+' | sort -u | joined 3)
  [ -n "$what" ] && finding firmware 'Weak spot' 'A device is missing part of its driver (firmware)' "$what" 'Wi-Fi, Bluetooth or graphics may work badly' 'install the linux-firmware package and restart' ''
  # Parts of the kernel that did not come with this Linux
  what=$(for n in /sys/module/*/taint; do grep -qs '[OE]' "$n" && { n=${n%/taint}; echo "${n##*/}"; }; done | grep -Ev '^(nvidia|nv_|vbox|zfs|spl$|z(common|nvpair|unicode|avl|lua|std)|icp$|wl$|v4l2loopback|vm(w|mon|net|ci)|r8168|r8125|88|evdi|acpi_call|wireguard|tuxedo|system76|displaylink|razer|openrazer)' | joined 5)
  [ -n "$what" ] && finding odd-modules Suspicious 'The Linux core is running parts from outside' "$what" 'they did not come with this Linux. Rootkits hide this way, and so do some honest hardware drivers' 'look up each name. If the user does not know it, treat this computer as broken into' ''
  if have systemctl; then
    what=$(systemctl --failed --no-legend --plain 2>/dev/null | awk '{ print $1 }' | joined 6)
    if [ -n "$what" ]; then finding failed-services 'Tidy up' 'Some system services keep failing' "$what" 'they tried to start and could not' 'systemctl status NAME says why' ''; else good 'no failing services'; fi
  fi
  return 0
}

test_hardware() {
  local line free share full was n
  if [ $SYSTEM = mac ]; then
    line=$(diskutil info disk0 2>/dev/null | sed -n 's/.*SMART Status: *//p')
    case $line in *Fail*) finding disk-failing 'Weak spot' 'A disk is failing' "$line" 'the disk itself reports trouble' 'copy important files somewhere else today, then have the disk replaced' '' ;; Verified) good 'disk healthy' ;; esac
    if laptop; then
      line=$(system_profiler SPPowerDataType 2>/dev/null)
      printf '%s' "$line" | grep -Eq 'Condition: (Service|Replace)' && finding battery 'Tidy up' 'The battery needs service' "$(printf '%s\n' "$line" | sed -n 's/^ *\(Cycle Count: .*\)/\1/p' | head -1)" 'the Mac runs shorter and may slow itself down' 'have the battery replaced' ''
    fi
    line=$(df -k /System/Volumes/Data 2>/dev/null | awk 'NR == 2 { print int($4 / 1048576), int(100 * $4 / $2) }')
  else
    if [ -n "$ADMIN" ] && have smartctl; then
      line=$(lsblk -dno NAME,TYPE 2>/dev/null | awk '$2 == "disk" { print $1 }' | while read -r n; do smartctl -H "/dev/$n" 2>/dev/null | grep -Eq 'FAILED|FAILING' && echo "$n"; done | joined)
      [ -n "$line" ] && finding disk-failing 'Weak spot' 'A disk is failing' "$line" 'the disk itself reports trouble' 'copy important files somewhere else today, then replace the disk' ''
    else gap 'Disk health' "$(have smartctl && echo 'needs admin rights' || echo 'needs the smartmontools package and admin rights')"; fi
    n=$(core_log | grep -Eci 'I/O error|medium error|ata[0-9.]+: (failed|exception|hard resetting)|EXT4-fs error|remounting filesystem read-only|BTRFS.*(corrupt|error)'); was=$(core_log | grep -Eci 'unreadable \(pending\)|offline uncorrectable|FAILED SMART|Current_Pending_Sector')
    if [ "${was:-0}" -gt 0 ]; then finding disk-errors 'Weak spot' 'The disk reports that parts of it can no longer be read' "$(core_log | grep -Eio '[0-9]+ (Currently unreadable \(pending\)|Offline uncorrectable) sectors' | tail -1)" 'this is how a dying disk begins' 'copy important files somewhere else today, then replace the disk' ''
    elif [ "${n:-0}" -ge 3 ]; then finding disk-errors 'Weak spot' "The disk had $n errors in 30 days" '' 'a loose cable, or a disk that is wearing out' 'copy important files somewhere else, then check the disk' ''; fi
    n=$(core_log | grep -Eci 'temperature above threshold|thermal.*(critical|shutdown)'); [ "$(core_log | grep -Eci 'critical temperature')" -gt 0 ] && n=99; [ "${n:-0}" -ge 3 ] && finding overheating 'Weak spot' 'The processor keeps getting too hot' "$([ "$n" = 99 ] && echo 'it even had to switch itself off' || echo "$n times in 30 days")" 'dust, a blocked vent or a tired fan' 'clean the vents and check the fan' ''
    # Every disk, not only the main one. A full /boot stops updates
    while read -r share line; do [ -n "$line" ] && finding "space:$line" 'Weak spot' "The disk part $line is nearly full" "$share% used" 'updates or programs fail when it runs out' 'see what is using it: the Disk Usage app, or sudo du -xh --max-depth=1 FOLDER | sort -h' ''; done < <(df -kPl 2>/dev/null | awk 'NR > 1 && $1 ~ /^\/dev\// && $1 !~ /loop/ && $6 != "/" && $6 !~ /^\/(snap|run|etc)/ && $2 > 100000 { sub(/%/, "", $5); if ($5 >= 95) print $5, $6 }' | head -3)
    full=$(cat /sys/class/power_supply/BAT*/energy_full /sys/class/power_supply/BAT*/charge_full 2>/dev/null | head -1); was=$(cat /sys/class/power_supply/BAT*/energy_full_design /sys/class/power_supply/BAT*/charge_full_design 2>/dev/null | head -1)
    [ "${was:-0}" -gt 0 ] && [ $((100 * ${full:-0} / was)) -lt 60 ] && finding battery 'Tidy up' 'The battery is worn out' "holds $((100 * full / was))% of what it did when new" 'the laptop runs shorter' 'have the battery replaced' ''
    line=$(df -kP / | awk 'NR == 2 { print int($4 / 1048576), int(100 * $4 / $2) }')
  fi
  free=${line%% *} share=${line##* }
  if [ "${share:-100}" -lt 5 ] || { [ "${share:-100}" -lt 10 ] && [ "${free:-100}" -lt 25 ]; }; then
    finding space 'Weak spot' 'The disk is nearly full' "$free GB free ($share%)" 'everything slows down and updates fail when space runs out' "$([ $SYSTEM = mac ] && echo 'System Settings, General, Storage shows what is using it' || echo 'the Disk Usage app shows what is using it')" ''
  fi
  return 0
}

test_speed() {
  local n p; read -r n p < <(ps -axo ppid=,stat= 2>/dev/null | awk '$2 ~ /^Z/ { n[$1]++ } END { for (p in n) if (n[p] > m) { m = n[p]; w = p } if (m >= 20) print m, w }')
  [ -n "$n" ] && finding dead-processes 'Tidy up' 'A program keeps leaving dead processes behind' "$(ps -p "$p" -o args= 2>/dev/null)" "$n of them so far. They do nothing, but at some point no new program can start" 'close that program, update it or uninstall it' ''
  local at gap busy mem big days n cores what
  # Two looks at every program, some seconds apart, show who is really busy.
  have ps || { gap 'What keeps this computer busy' 'this computer has no ps command (install the procps package)'; return 0; }
  cores=$(nproc 2>/dev/null || sysctl -n hw.ncpu 2>/dev/null)
  ps -axo pid=,time= 2>/dev/null >"$WORK/t1"; at=$(now); sleep 5; ps -axo pid=,time=,rss=,comm= 2>/dev/null >"$WORK/t2"; gap=$(($(now) - at)); [ "$gap" -gt 0 ] || gap=5
  busy=$(awk -v gap="$gap" -v cores="${cores:-1}" 'function secs(t,  a, n, d) { d = 0; if (index(t, "-")) { split(t, a, "-"); d = a[1] * 86400; t = a[2] } n = split(t, a, ":"); return d + (n == 3 ? a[1] * 3600 + a[2] * 60 + a[3] : a[1] * 60 + a[2]) }
    NR == FNR { was[$1] = secs($2); next }
    ($1 in was) { c = (secs($2) - was[$1]) / gap / cores * 100; name = $4; sub(/.*\//, "", name); if (c >= 15 && name !~ /^(ps|bash|awk|kernel_task|find|mds|mds_stores|mdworker.*|clamd|XprotectService)$/) printf "%d %s %d%%\n", c, name, c }' "$WORK/t1" "$WORK/t2" | sort -rn | cut -d' ' -f2- | joined 3)
  [ -n "$busy" ] && finding busy-cpu 'Tidy up' 'Some programs are keeping the processor busy' "$busy" "measured over $gap seconds" 'if the user is not using them, close them. If one always does this, update or reinstall it' ''
  big=$(awk '{ n = $4; sub(/.*\//, "", n); r[n] += $3 } END { for (n in r) printf "%d %s %.1f GB\n", r[n], n, r[n] / 1048576 }' "$WORK/t2" | sort -rn | cut -d' ' -f2- | joined 4)
  if [ $SYSTEM = mac ]; then mem=$(memory_pressure -Q 2>/dev/null | sed -n 's/.*free percentage: *\([0-9]*\)%.*/\1/p'); mem=$((100 - ${mem:-100})); else mem=$(awk '/MemTotal/ { t = $2 } /MemAvailable/ { a = $2 } END { print int(100 * (t - a) / t) }' /proc/meminfo); fi
  if [ "${mem:-0}" -ge 85 ]; then finding memory 'Tidy up' "Memory is $mem% full" "biggest: $big" 'when it runs out, everything slows down' 'close what is not needed, or restart the program that uses the most' ''; else good "memory ${mem:-?}% used"; fi
  if [ $SYSTEM = mac ]; then days=$((($(now) - $(sysctl -n kern.boottime | sed 's/.*{ sec = \([0-9]*\).*/\1/')) / 86400)); else days=$(awk '{ print int($1 / 86400) }' /proc/uptime); fi
  [ "${days:-0}" -ge 30 ] && finding uptime 'Tidy up' "This computer has not been restarted for $days days" '' 'updates to the core of the system wait for a restart' 'restart it' ''
  [ $SYSTEM = linux ] || return 0
  n=$(core_log | grep -c 'Out of memory: Killed')
  [ "${n:-0}" -gt 0 ] && finding out-of-memory 'Weak spot' "Memory ran out $n time$(plural "$n") in 30 days" '' 'Linux had to stop programs to keep going' 'close what is not needed, add swap space, or add memory' ''
  what=$( { ls /var/crash/*.crash 2>/dev/null | sed 's#.*/_##; s#\.[0-9]*\.crash$##; s#.*_##'; coredumpctl list --since '-30 days' --no-legend 2>/dev/null | awk '{ n = $NF; if (n ~ /^[0-9.]+[KMGB]*$/) n = $(NF - 1); sub(/.*\//, "", n); print n }'; } | sort | uniq -c | sort -rn | awk '$1 >= 3 { print $2 " (" $1 "x)" }' | joined 3)
  [ -n "$what" ] && finding crashing-programs 'Tidy up' 'Some programs keep crashing' "$what" 'in the last 30 days' 'update or reinstall them' ''
  if have systemd-analyze; then
    n=$(systemd-analyze 2>/dev/null | sed -n 's/.*= //p' | head -1 | awk '{ t = 0; for (i = 1; i <= NF; i++) { if ($i ~ /min$/) t += 60 * $i; else if ($i ~ /[0-9]s$/ && $i !~ /ms$/) t += $i } print int(t) }')
    [ "${n:-0}" -ge 90 ] && finding slow-boot 'Tidy up' "Start-up takes $n seconds" "slowest: $(systemd-analyze blame 2>/dev/null | awk '{ print $NF }' | joined 4)" 'measured at the last start' 'turn off services that are not needed, starting with the slowest' ''
  fi
  return 0
}

size_of() { du -sk "$@" 2>/dev/null | awk '{ t += $1 } END { print int(t / 1024) }'; }
test_clutter() {
  local m what='' t=0
  if [ $SYSTEM = mac ]; then
    m=$(size_of "$ME/.Trash" "$ME/Library/Caches")
    [ "${m:-0}" -ge 5000 ] && finding junk 'Tidy up' "$((m / 1024)) GB sits in the Trash and in leftover app files" '' 'apps rebuild what they need' 'empty the Trash. System Settings, General, Storage has more' ''
    return 0
  fi
  m=$(size_of /var/cache/apt/archives /var/cache/dnf /var/cache/pacman/pkg); [ "${m:-0}" -ge 1000 ] && what="downloaded packages $m MB" t=$m
  m=$(size_of /var/log/journal); [ "${m:-0}" -ge 2000 ] && what="${what:+$what, }old logs $m MB" t=$((t + m))
  while read -r m; do [ -n "$m" ] && what="${what:+$what, }$m" t=$((t + ${m##* })); done < <(find /var/log -type f -size +200000k -exec du -sm {} + 2>/dev/null | sort -rn | awk '{ print $2, $1 }' | head -3)
  m=$(size_of "$ME/.local/share/Trash"); [ "${m:-0}" -ge 1000 ] && what="${what:+$what, }Trash $m MB" t=$((t + m))
  [ -n "$what" ] && finding junk 'Tidy up' "$([ $t -ge 1024 ] && echo "$((t / 1024)) GB" || echo "$t MB") of leftover files can be cleared" "$what" 'none of it is needed. A log file that grows this big also means a program keeps complaining' 'empty the Trash, then: sudo apt clean (or dnf clean all), sudo journalctl --vacuum-size=500M' ''
  if have dpkg; then
    m=$(dpkg --audit 2>/dev/null | grep -c '^ '); [ "$m" -gt 0 ] && finding broken-packages 'Weak spot' "$m program$(plural "$m") only half installed" '' 'updates fail until this is repaired' 'sudo dpkg --configure -a && sudo apt -f install' ''
  fi
  return 0
}
