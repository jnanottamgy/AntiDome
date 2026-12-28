# Loopholes: is a door open?

system_name() { if [ $SYSTEM = mac ]; then echo "macOS $(sw_vers -productVersion)"; else (. /etc/os-release 2>/dev/null; echo "${PRETTY_NAME:-Linux}"); fi; }
laptop() { if [ $SYSTEM = mac ]; then sysctl -n hw.model | grep -q Book || pmset -g batt 2>/dev/null | grep -q InternalBattery; else ls -d /sys/class/power_supply/BAT* >/dev/null 2>&1; fi; }
work_machine() { # managed by a company?
  local w; w=$(get work)
  if [ -z "$w" ]; then
    w=no
    if [ $SYSTEM = mac ]; then profiles status -type enrollment 2>/dev/null | grep -qi 'MDM enrollment: Yes' && w=yes; elif [ -e /etc/sssd/sssd.conf ] || [ -e /etc/krb5.keytab ]; then w=yes; fi
    put work $w
  fi
  [ "$w" = yes ]
}
pref() { defaults read "$1" "$2" 2>/dev/null; }
days_since() {
  local t
  t=$(date -d "$1" +%s 2>/dev/null || date -j -f '%Y-%m-%d' "$(printf '%s' "$1" | cut -c1-10)" +%s 2>/dev/null) || return
  [ -n "$t" ] && echo $((($(now) - t) / 86400))
}
plural() { [ "$1" = 1 ] || echo s; }
joined() { head -"${1:-4}" | paste -sd'~' - | sed 's/~/, /g'; }

# macOS asks the user before an app may open some folders. Better right away, while they are looking, than in the middle of a check
can_open() { : >"$WORK/opened"; at_most "$2" sh -c 'ls "$1" >/dev/null 2>&1 && echo yes >"$2"' - "$1" "$WORK/opened"; [ -s "$WORK/opened" ]; }
mac_folders() {
  local f no=''; for f in Downloads Desktop Documents; do [ ! -d "$ME/$f" ] || can_open "$ME/$f" 25 || no="${no:+$no, }$f"; done
  [ -n "$no" ] && gap "The folders $no" 'macOS did not let this app look there. To allow it: System Settings, Privacy & Security, Files and Folders'
  [ ! -d "$ME/Library/Safari" ] || can_open "$ME/Library/Safari" 5 || gap 'Mail, Safari and other things that macOS keeps private' 'to include them: System Settings, Privacy & Security, Full Disk Access, switch on the app this AI runs in, then restart it'
}
test_protection() {
  [ $SYSTEM = mac ] && mac_folders
  local weak='' n=0
  add() { n=$((n + 1)); weak="${weak:+$weak; }$1"; }
  if [ $SYSTEM = mac ]; then
    local su=/Library/Preferences/com.apple.SoftwareUpdate
    spctl --status 2>/dev/null | grep -q disabled && add 'the check on downloaded apps (Gatekeeper) is off: System Settings, Privacy and Security'
    csrutil status 2>/dev/null | grep -q disabled && add 'the lock on system files (System Integrity Protection) is off: it can only be turned on from Recovery'
    [ "$(pref $su ConfigDataInstall)" = 0 ] && add 'new virus definitions are not installed by themselves: System Settings, General, Software Update'
    [ "$(pref $su CriticalUpdateInstall)" = 0 ] && add 'urgent security fixes are not installed by themselves: System Settings, General, Software Update'
    [ $n -gt 0 ] && finding safety-settings 'Weak spot' "$n Mac safety $([ $n = 1 ] && echo 'setting is' || echo 'settings are') off" '' "$weak" 'turn them back on in the places named above' ''
    if /usr/libexec/ApplicationFirewall/socketfilterfw --getglobalstate 2>/dev/null | grep -q disabled; then
      finding firewall 'Weak spot' 'The firewall is off' '' 'other devices on the network can reach into this Mac' 'turn it on. Can be undone' 'mac-firewall:on'
    else good 'firewall on'; fi
    if fdesetup status 2>/dev/null | grep -q 'is Off'; then
      laptop && finding encryption 'Weak spot' 'The disk is not encrypted' '' 'whoever steals this Mac can read everything on it' 'System Settings, Privacy and Security, FileVault. Save the recovery key first' ''
    else good 'disk encrypted'; fi
  else
    if systemctl is-active -q firewalld nftables 2>/dev/null || grep -qsi '^ENABLED=yes' /etc/ufw/ufw.conf; then good 'firewall on'
    elif [ -r /etc/ufw/ufw.conf ]; then finding firewall 'Weak spot' 'The firewall is off' '' 'other devices on the network can reach every service on this computer' 'sudo ufw enable (if this computer is used over SSH, first run: sudo ufw allow ssh)' ''; fi
    if laptop; then
      if lsblk -rno TYPE 2>/dev/null | grep -q crypt; then good 'disk encrypted'
      else finding encryption 'Weak spot' 'The disk is not encrypted' '' 'whoever steals this laptop can read everything on it' 'Linux can only add this while installing. Back up, then reinstall with disk encryption ticked' ''; fi
    fi
  fi
}

test_updates() {
  local id ver row ends age count sec found=''
  if [ $SYSTEM = mac ]; then id=macos ver=$(sw_vers -productVersion | cut -d. -f1); else id=$(. /etc/os-release 2>/dev/null; echo "$ID") ver=$(. /etc/os-release 2>/dev/null; echo "$VERSION_ID"); fi
  row=$(awk -F'\t' -v s="$id" -v v="$ver" '$1 == s && $2 == v' "$DATA/support-dates.tsv" | head -1); ends=$(printf '%s' "$row" | cut -f5)
  case $ends in [0-9]*)
    age=$(days_since "$ends"); [ "${age:-0}" -gt 0 ] && found=1 && finding system-ended 'Weak spot' "This version of $([ $SYSTEM = mac ] && echo macOS || echo Linux) no longer gets security fixes" "$(printf '%s' "$row" | cut -f4), ended $ends" 'every new hole stays open for good' 'move to a version that is still supported' '' ;;
  esac
  if [ $SYSTEM = mac ]; then
    local su=/Library/Preferences/com.apple.SoftwareUpdate
    count=$(pref $su RecommendedUpdates | grep -c '"Display Name"')
    [ "$count" -gt 0 ] && found=1 && finding updates-waiting 'Weak spot' "$count Apple update$(plural "$count") waiting to be installed" "$(pref $su RecommendedUpdates | sed -n 's/.*"Display Name" = "\{0,1\}\([^";]*\).*/\1/p' | joined 3)" 'they fix known holes' 'System Settings, General, Software Update' ''
    age=$(days_since "$(pref $su LastSuccessfulDate)"); [ "${age:-0}" -gt 45 ] && found=1 && finding updates-stale 'Weak spot' "This Mac has not looked for updates for $age days" '' 'fixes come out every few weeks' 'System Settings, General, Software Update' ''
  else
    if have apt-get; then
      apt-get -s -o Debug::NoLocking=true upgrade 2>/dev/null | grep '^Inst' >"$WORK/apt"; count=$(grep -c . "$WORK/apt"); sec=$(grep -ci security "$WORK/apt")
      if [ "$count" -gt 0 ]; then
        found=1; finding updates-waiting "$([ "$sec" -gt 0 ] && echo 'Weak spot' || echo 'Tidy up')" "$count update$(plural "$count") waiting$([ "$sec" -gt 0 ] && echo ", $sec for security")" "$(awk '{ print $2 }' "$WORK/apt" | joined 6)" 'they fix known problems' 'sudo apt update && sudo apt upgrade' ''
      elif [ -n "$(find /var/lib/apt/lists -maxdepth 0 -mtime +30 2>/dev/null)" ]; then
        found=1; finding updates-stale 'Weak spot' 'This computer has not looked for updates for over a month' '' 'fixes come out every week' 'sudo apt update && sudo apt upgrade' ''
      fi
    elif have dnf; then
      count=$(dnf -q -C updateinfo list --security 2>/dev/null | grep -c .); [ "$count" -gt 0 ] && found=1 && finding updates-waiting 'Weak spot' "$count security update$(plural "$count") waiting" '' 'they fix known holes' 'sudo dnf upgrade' ''
    else found=1; gap 'Waiting updates' 'AntiDome does not know the update tool of this Linux'; fi
    [ -e /var/run/reboot-required ] && finding restart 'Tidy up' 'A restart is needed to finish the updates' '' 'until then the fixes are not in place' 'restart the computer' ''
  fi
  if [ $SYSTEM = linux ]; then
    id=$( { grep -rhsE '^[^#]*(trusted=yes|allow-insecure=yes)' /etc/apt/sources.list /etc/apt/sources.list.d; grep -rhsiE '^Trusted: *yes' /etc/apt/sources.list.d; grep -rlsE '^gpgcheck *= *0' /etc/yum.repos.d; grep -hsE '^SigLevel *= *(Never|TrustAll)' /etc/pacman.conf; } | grep -Eo 'https?://[^ ]+|/etc/[^ ]+|SigLevel.*|Trusted.*' | joined 3)
    if have apt-config && apt-config dump 2>/dev/null | grep -q 'APT::Periodic::Unattended-Upgrade "0"'; then finding updates-off 'Weak spot' 'Automatic security updates are switched off' '' 'fixes for known holes wait until someone remembers them' 'Software & Updates, Updates, install security updates automatically. Or: sudo dpkg-reconfigure -plow unattended-upgrades' ''; fi
    [ -n "$id" ] && finding unsigned-source 'Weak spot' 'Software is installed from a source nobody checks' "$id" 'the check on who made it is switched off, so whoever runs or copies that source can put anything on this computer, with full rights' 'remove the source in /etc/apt/sources.list.d (or /etc/yum.repos.d), unless the user knows and trusts it' ''
  fi
  [ -n "$found" ] || good 'no updates waiting'
}

listening() { # prints: address port program
  if have ss; then ss -ltnpH 2>/dev/null | awk '{ a = $4; n = split(a, x, ":"); p = x[n]; sub(/:[0-9]+$/, "", a); prog = "?"; if (match($0, /\(\("[^"]+/)) prog = substr($0, RSTART + 3, RLENGTH - 3); print a, p, prog }'
  elif have lsof; then lsof -nP -iTCP -sTCP:LISTEN 2>/dev/null | awk 'NR > 1 { a = $9; n = split(a, x, ":"); p = x[n]; sub(/:[0-9]+$/, "", a); print a, p, $1 }'; fi
}
test_ways_in() {
  local open='' a p prog say n=0 f u
  have ss || have lsof || gap 'Services other devices can reach' 'this computer has neither ss nor lsof'
  while read -r a p prog; do
    case $a in '*' | 0.0.0.0 | '[::]' | '::') ;; *) continue ;; esac
    case $p in
      21) say='file transfer (FTP)' ;; 22) say='SSH, a remote command line' ;; 23) say='Telnet, a remote command line without encryption' ;; 5900) say='screen sharing (VNC)' ;; 2375) say='Docker, with full control' ;;
      1433 | 3306 | 5432 | 27017 | 6379 | 9200) say='a database' ;; 11434) say='Ollama, a local AI' ;; 1234) say='LM Studio, a local AI' ;; 18789) say='OpenClaw, an AI agent' ;; 7860) say='an AI web page' ;; 8188) say='ComfyUI, an AI tool' ;; *) continue ;;
    esac
    case $open in *"(port $p)"*) continue ;; esac
    n=$((n + 1)); open="${open:+$open, }$say (port $p)"
  done < <(listening)
  [ -n "$open" ] && finding open-doors 'Weak spot' "$n $([ $n = 1 ] && echo 'service accepts' || echo 'services accept') connections from other devices" "$open" 'anyone on the same network may be able to reach them' 'close the ones the user does not need, or set them to accept this computer only' ''
  if [ $SYSTEM = linux ] || case $open in *'port 22'*) true ;; *) false ;; esac; then
    # The first mention of a setting is the one that counts, and the extra files are read first
    f=$(cat /etc/ssh/sshd_config.d/*.conf /etc/ssh/sshd_config 2>/dev/null | awk 'tolower($1) == "match" { exit } NF > 1 && $1 !~ /^#/ { k = tolower($1); if (!(k in seen)) { seen[k] = 1; print k, tolower($2) } }')
    ssh() { printf '%s\n' "$f" | grep -qx "$1"; }
    say=''; ssh 'permitemptypasswords yes' && say='accounts without a password can be used'
    ssh 'permitrootlogin yes' && ! ssh 'passwordauthentication no' && say="${say:+$say; }the all-powerful root account can be tried with a password"
    [ -n "$say" ] && finding ssh-settings 'Weak spot' 'The settings for logging in from outside (SSH) are too open' "$(grep -hiE '^[[:space:]]*Permit(RootLogin|EmptyPasswords)[[:space:]]+yes' /etc/ssh/sshd_config.d/*.conf /etc/ssh/sshd_config 2>/dev/null | sort -u | joined)" "$say; attackers try this around the clock" 'in /etc/ssh/sshd_config (and the files in sshd_config.d) set PermitRootLogin and PermitEmptyPasswords to no, then restart ssh' ''
    f=$(for p in "$ME/.ssh/authorized_keys" "$ME/.ssh/authorized_keys2" /root/.ssh/authorized_keys; do [ -r "$p" ] && grep -E '^[^#]' "$p" | sed "s#\$# ($( [ "$p" = /root/.ssh/authorized_keys ] && echo root || echo "$WHO"))#"; done 2>/dev/null)
    n=$(printf '%s\n' "$f" | grep -c .); [ "$n" -gt 0 ] && finding ssh-keys 'Weak spot' "$n key$(plural "$n") can open this computer from outside without a password" "$(printf '%s\n' "$f" | sed -E 's/.*(ssh-|ecdsa-|sk-)[^ ]+ +[^ ]+ *//' | sed 's/^(/no name (/' | joined 6)" 'whoever holds one of them gets in, and attackers add their own' 'ask the user which names they know, and take the others out of ~/.ssh/authorized_keys' ''
  fi
  # Everyone who can take full control
  f=$(if [ $SYSTEM = mac ]; then dscl . -read /Groups/admin GroupMembership 2>/dev/null | cut -d: -f2-; else for u in sudo wheel admin; do getent group $u 2>/dev/null | cut -d: -f4 | tr ',' ' '; done; fi | tr ' ' '\n' | sort -u | me=$WHO awk '$0 != "" && $0 != "root" && $0 != ENVIRON["me"]' | joined 6)
  [ -n "$f" ] && finding admins 'Tidy up' 'Other accounts have admin rights on this computer' "$f" 'normal for a family member or the person who set it up. Attackers also add such accounts' 'ask the user if they know them' ''
  if [ -n "$ADMIN" ]; then
    f=$( { grep -rlE '^[^#]*NOPASSWD:[[:space:]]*ALL' /etc/sudoers /etc/sudoers.d /private/etc/sudoers.d; for p in /etc/polkit-1/rules.d/*.rules; do [ "$(printf '%s\n' "$p" | unowned)" ] && grep -q 'Result\.YES' "$p" && ! grep -q 'action\.id' "$p" && echo "$p"; done; } 2>/dev/null | joined 4)
  elif id -nG 2>/dev/null | grep -Eqw 'sudo|wheel|admin' || [ -e "$ME/.sudo_as_admin_successful" ] || grep -qs '^sudo ' "$ME/.bash_history" "$ME/.zsh_history"; then f=$(sudo -n -l 2>/dev/null | grep -q 'NOPASSWD: ALL' && echo 'sudo settings'); else f=''; fi
  [ -n "$f" ] && finding sudo-free 'Weak spot' 'Programs can take full control without asking' "$f" 'admin rights are given without a password, so anything that runs as this user can do anything' 'take NOPASSWD or the "always yes" rule out of these files. For sudo, use: sudo visudo -f FILE' ''
  if [ -n "$ADMIN" ] && [ -r /etc/shadow ]; then
    f=$(awk -F: '$2 == "" { print $1 }' /etc/shadow | joined); [ -n "$f" ] && finding no-password 'Weak spot' 'An account has no password at all' "$f" 'anyone who can reach this computer can use it' 'sudo passwd NAME sets one' ''
    f=$(awk -F: 'NR == FNR { if ($2 ~ /^[$]/) pw[$1] = 1; next } $3 > 0 && $3 < 1000 && ($1 in pw) && $7 !~ /(nologin|false|sync)$/ { print $1 }' /etc/shadow /etc/passwd | joined); [ -n "$f" ] && finding system-login Suspicious 'An account made for a program can be logged into' "$f" 'such accounts normally have no password. Attackers give them one to keep a quiet way in' 'ask the user if they did this. If not: sudo passwd -l NAME locks it' ''
  fi
  if [ $SYSTEM = linux ]; then
    f=$(grep -hsiE '^[[:space:]]*AutomaticLogin[[:space:]]*=[[:space:]]*[a-z]|^[[:space:]]*(autologin-user|User)[[:space:]]*=[[:space:]]*[a-z]' /etc/gdm3/custom.conf /etc/gdm/custom.conf /etc/lightdm/lightdm.conf /etc/sddm.conf /etc/sddm.conf.d/*.conf | sed 's/.*= *//' | sort -u | joined 2)
    [ -n "$f" ] && finding auto-login 'Weak spot' 'This computer logs in without a password' "$f" 'anyone who opens it is in' 'Settings, Users, Automatic Login: off' ''
    # Folders that the whole network may change
    f=$( { awk -F= '/^[[:space:]]*\[/ { if (g && w && s !~ /global|print/) print s; s = $0; gsub(/[][ \t]/, "", s); g = 0; w = 0 } { k = tolower($1); v = tolower($2); gsub(/[ \t]/, "", k); gsub(/[ \t]/, "", v) } (k == "guestok" || k == "public") && v ~ /^(yes|true|1)/ { g = 1 } (k == "writable" || k == "writeable" || k == "writeok") && v ~ /^(yes|true|1)/ { w = 1 } k == "readonly" && v ~ /^(no|false|0)/ { w = 1 } END { if (g && w && s !~ /global|print/) print s }' /etc/samba/smb.conf; grep -E '^[^#]*[[:space:]](\*|0\.0\.0\.0/0)\([^)]*rw' /etc/exports | awk '{ print $1 }'; } 2>/dev/null | sort -u | joined 4)
    [ -n "$f" ] && finding shares 'Weak spot' 'Folders on this computer can be changed by anyone on the network' "$f" 'ransomware on another computer could reach them' 'in /etc/samba/smb.conf (or /etc/exports) choose who may use them' ''
    # Is the guard switched off that keeps programs in their place?
    if [ -r /sys/fs/selinux/enforce ]; then [ "$(cat /sys/fs/selinux/enforce)" = 0 ] && f=SELinux || f=''; elif [ -r /sys/module/apparmor/parameters/enabled ]; then [ "$(cat /sys/module/apparmor/parameters/enabled)" = N ] && f=AppArmor || f=''; else f=''; fi
    [ -n "$f" ] && finding guard-off 'Weak spot' "The guard that keeps programs in their place is off ($f)" '' 'a program that gets broken into can then reach everything' "$([ "$f" = SELinux ] && echo 'in /etc/selinux/config set SELINUX=enforcing and restart' || echo 'sudo systemctl enable --now apparmor, then restart')" ''
  fi
  # A second all-powerful account is how an attacker keeps a way back in
  f=$(awk -F: '$3 == 0 && $1 != "root" && $1 !~ /^#/ { print $1 }' /etc/passwd 2>/dev/null | joined)
  [ -n "$f" ] && finding second-root Danger 'A second all-powerful account exists' "$f" 'it has the same number as root, which almost never happens by accident; attackers do this to keep a way back in' 'ask the user if they made it. If not, treat this computer as broken into' ''
  if [ $SYSTEM = mac ]; then
    local lw=/Library/Preferences/com.apple.loginwindow
    [ -n "$(pref $lw autoLoginUser)" ] && finding auto-login 'Weak spot' 'This Mac logs in without a password' '' 'anyone who opens it is in' 'System Settings, Users and Groups, Automatically log in as: Off' ''
    [ "$(pref $lw GuestEnabled)" = 1 ] && finding guest 'Tidy up' 'The Guest account is on' '' 'anyone can use this Mac without a password' 'System Settings, Users and Groups, Guest User: off' ''
    f=$(dscl . -list /Users IsHidden 2>/dev/null | awk '$2 == 1 || $2 == "YES" { print $1 }' | while read -r u; do case $u in (_* | root | daemon | nobody) continue ;; esac; dseditgroup -o checkmember -m "$u" admin >/dev/null 2>&1 && echo "$u"; done | joined)
    [ -n "$f" ] && finding "hidden-user:$f" Suspicious 'A hidden account has admin rights' "$f" 'attackers do this to keep a way back in. A few company tools do it too' 'ask the user if they know it. If not, remove it in System Settings, Users and Groups' ''
  fi
}

# ---------------------------------------------------------------- internet settings

GUARDED='(microsoft|windowsupdate|bing|live|office|google|gstatic|youtube|facebook|instagram|whatsapp|apple|icloud|paypal|amazon|bank|virustotal|malwarebytes|kaspersky|avast|bitdefender|eset|norton|mcafee|sophos|avira|trendmicro)[a-z0-9-]*\.'
PROTECTORS='update|virustotal|malwarebytes|kaspersky|avast|bitdefender|eset|norton|mcafee|sophos|avira|trendmicro'
KNOWN_DNS='^(168\.63\.129\.16|1\.1\.1\.[123]|1\.0\.0\.[123]|8\.8\.8\.8|8\.8\.4\.4|9\.9\.9\.(9|10|11)|149\.112\.112\.[0-9]+|208\.67\.2(22|20)\.[0-9]+|94\.140\.1[45]\.[0-9]+|76\.76\.(2|10)\.[0-9]+|185\.228\.16[89]\.[0-9]+|100\.100\.100\.100|45\.90\.(28|30)\.[0-9]+|169\.254\..*|10\..*|192\.168\..*|172\.(1[6-9]|2[0-9]|3[01])\..*|127\..*|::1|fe80.*|f[cd].*|2606:4700.*|2001:4860.*|2620:fe.*)$'

test_internet() {
  # Keys and passwords that lie around in plain files
  local keys=''; [ -s "$ME/.git-credentials" ] && keys="$ME/.git-credentials"
  keys="$keys$(find "$ME" -maxdepth 6 \( "${PRIVATE[@]}" -o -name node_modules -o -name .cache -o -name Library -o -name .local \) -prune -o -type f -name '.env*' ! -name '*.example' ! -name '*.sample' \( -path '*/public/*' -o -path '*/public_html/*' -o -path '*/www/*' -o -path '*/htdocs/*' -o -path '*/static/*' -o -path '*/dist/*' \) -print 2>/dev/null | head -5 | sed 's/^/, /' | tr -d '\n')"; keys=${keys#, }
  [ -n "$keys" ] && finding plain-keys 'Weak spot' 'Keys or passwords lie in ordinary files' "$keys" "any program can read them$(case $keys in (*.env*) echo '; a folder like "public" gets copied to the website, where everybody can download them' ;; esac)" 'replace these keys, then keep them in a password manager or outside the published folder. Do not open the files here' ''
  local line ip names bad='' steps='' blocked='' bsteps='' odd s
  while IFS= read -r line; do
    set -f; set -- ${line%%#*}; set +f; ip=${1:-} names=''; [ $# -gt 1 ] && { shift; names=$*; }
    printf '%s' "$names" | grep -Eiq "$GUARDED" || continue
    case $ip in
      0.0.0.0 | 127.* | ::1 | ::) if printf '%s' "$names" | grep -Eiq "$PROTECTORS"; then blocked="${blocked:+$blocked, }$ip $names"; bsteps="${bsteps}line-off:/etc/hosts|$line"$'\n'; fi ;;
      [0-9a-fA-F]*) bad="${bad:+$bad, }$ip $names"; steps="${steps}line-off:/etc/hosts|$line"$'\n' ;;
    esac
  done <"${ANTIDOME_HOSTS:-/etc/hosts}"
  [ -n "$bad" ] && finding hosts-redirect Danger 'Well-known websites are being sent to the wrong place' "$bad" "the hosts file sends real web addresses to someone else's computer; this is how fake login pages are done" 'switch those lines off. Can be undone' "$steps"
  [ -n "$blocked" ] && finding hosts-block Suspicious 'Security websites are blocked on this computer' "$blocked" 'malware does this so protection cannot update or be downloaded' 'switch those lines off. Can be undone' "$bsteps"
  work_machine && return 0
  if [ $SYSTEM = mac ]; then
    odd=$(networksetup -listallnetworkservices 2>/dev/null | tail -n +2 | grep -v '^\*' | while IFS= read -r s; do networksetup -getdnsservers "$s" 2>/dev/null; done | grep -E '^[0-9a-f:.]+$' | sort -u | grep -Ev "$KNOWN_DNS" | joined)
    [ -n "$odd" ] && finding dns Suspicious 'This Mac asks an unknown server where websites are' "$odd" 'the address was set by hand and is not a well-known one; whoever runs it can send you to fake websites' 'System Settings, Network, your connection, Details, DNS: remove it' ''
    s=$(scutil --proxy 2>/dev/null); odd=$(printf '%s\n' "$s" | awk '$1 ~ /^(HTTP|HTTPS|SOCKS)Enable$/ && $3 == 1 { on[substr($1, 1, length($1) - 6)] = 1 } $1 ~ /^(HTTP|HTTPS|SOCKS)Proxy$/ { at[substr($1, 1, length($1) - 5)] = $3 } $1 == "ProxyAutoConfigEnable" && $3 == 1 { pac = 1 } $1 == "ProxyAutoConfigURLString" { url = $3 } END { for (k in on) print at[k]; if (pac) print url }' | sort -u | joined)
    [ -n "$odd" ] && finding proxy Suspicious 'Your internet traffic goes through a middleman (proxy)' "$odd" 'everything you do online passes through it first' 'System Settings, Network, your connection, Details, Proxies: turn it off, unless the user set it up' ''
    odd=$( { security dump-trust-settings; security dump-trust-settings -d; } 2>/dev/null | sed -n 's/^Cert [0-9]*: //p' | sort -u | joined)
    [ -n "$odd" ] && finding root-certificates Suspicious 'Extra security certificates are trusted for every website' "$odd" 'someone added them by hand; whoever made one could read traffic that should be private' 'open Keychain Access, find them, and delete the ones the user or their work does not recognise' ''
  else
    odd=$( { sed -n 's/^DNS=//p' /etc/systemd/resolved.conf /etc/systemd/resolved.conf.d/*.conf | tr ' ' '\n' | sed 's/#.*//'; [ -L /etc/resolv.conf ] || grep -qi 'generated by\|docker' /etc/resolv.conf || sed -n 's/^nameserver *//p' /etc/resolv.conf; grep -hs '^dns=' /etc/NetworkManager/system-connections/* | cut -d= -f2 | tr ';,' '\n\n'; } 2>/dev/null | grep -E '^[0-9a-f:.]+$' | sort -u | grep -Ev "$KNOWN_DNS" | joined)
    [ -n "$odd" ] && finding dns Suspicious 'This computer asks an unknown server where websites are' "$odd" 'the address was set by hand and is not a well-known one; whoever runs it can send you to fake websites' 'network settings, your connection, IPv4: set DNS back to automatic' ''
    odd=$( { grep -rhsiE '^[^#]*(https?|all|socks|ftp)_?(proxy)?[[:space:]]*[= ][^=]*://[^[:space:]]+:[0-9]+' /etc/environment /etc/profile.d /etc/apt/apt.conf.d /etc/NetworkManager/system-connections "$ME/.profile" "$ME/.bashrc" "$ME/.zshrc" "$ME/.config/environment.d"; have gsettings && case $(XDG_CACHE_HOME="$WORK" XDG_RUNTIME_DIR="$WORK" gsettings get org.gnome.system.proxy mode) in (*manual*) for s in http https socks; do echo "x://$(XDG_CACHE_HOME="$WORK" XDG_RUNTIME_DIR="$WORK" gsettings get org.gnome.system.proxy.$s host | tr -d "'"):$(XDG_CACHE_HOME="$WORK" XDG_RUNTIME_DIR="$WORK" gsettings get org.gnome.system.proxy.$s port)"; done ;; (*auto*) XDG_CACHE_HOME="$WORK" XDG_RUNTIME_DIR="$WORK" gsettings get org.gnome.system.proxy autoconfig-url ;; esac; } 2>/dev/null | grep -Eo '://[^/"[:space:]]+:[0-9]+' | sed 's#://##; s#.*@##' | grep -Ev '^(localhost|127\.|:)' | sort -u | joined 3)
    [ -n "$odd" ] && finding proxy Suspicious 'Your internet traffic goes through a middleman (proxy)' "$odd" 'everything you do online passes through it first' 'network settings, Proxy: off, unless the user set it up. It can also be set in /etc/environment or the network profile' ''
    odd=$(find /usr/local/share/ca-certificates /etc/pki/ca-trust/source/anchors -type f 2>/dev/null | sed 's#.*/##' | joined)
    [ -n "$odd" ] && finding root-certificates Suspicious 'Extra security certificates are trusted for every website' "$odd" 'someone added them by hand; whoever made one could read traffic that should be private' 'take the ones the user or their work does not recognise out of /usr/local/share/ca-certificates, then run: sudo update-ca-certificates --fresh' ''
  fi
  return 0
}
