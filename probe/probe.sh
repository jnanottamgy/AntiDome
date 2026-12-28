#!/bin/bash
# facts about Mac and Linux machines
t(){ local n="$1"; shift; local s=$(date +%s); echo "=== $n"; { eval "$*"; } 2>&1 | head -${MAX:-25} | cut -c1-200 | sed 's/^/   /'; echo "   [$(( $(date +%s) - s ))s]"; }
t who 'id -un; echo "sudo: $(sudo -n true 2>/dev/null && echo yes || echo no)"; echo "shell $BASH_VERSION"; /bin/bash --version | head -1; uname -a'
t tools 'for c in jq python3 perl awk gawk plutil osascript shasum sha256sum codesign spctl clamscan fwupdmgr smartctl lsof ss systemctl brew timeout gtimeout; do printf "%s=%s " $c "$(command -v $c || echo -)"; done; echo; awk --version 2>&1 | head -1'
t walk 'find / \( -path /proc -o -path /sys -o -path /dev -o -path /System/Volumes/Data -o -path /private/var/folders \) -prune -o -type f -print 2>/dev/null | wc -l'
if [ "$(uname)" = Darwin ]; then
t os 'sw_vers; sysctl -n hw.model hw.memsize machdep.cpu.brand_string'
t executables 'find /Applications /Users /usr/local /opt -type f -perm +111 2>/dev/null | wc -l'
t codesign 'n=0; for f in /Applications/*.app; do codesign --verify --no-strict "$f" >/dev/null 2>&1; echo "$? $f $(codesign -dv --verbose=2 "$f" 2>&1 | grep -m1 ^Authority)"; n=$((n+1)); [ $n -ge 8 ] && break; done'
t spctl 'spctl --status; spctl -a -vv /Applications/Safari.app 2>&1; ls /Applications | head -12'
t protection 'csrutil status; fdesetup status; /usr/libexec/ApplicationFirewall/socketfilterfw --getglobalstate; defaults read /Library/Preferences/com.apple.SoftwareUpdate 2>&1 | head -20'
t xprotect 'defaults read /Library/Apple/System/Library/CoreServices/XProtect.bundle/Contents/Info.plist CFBundleShortVersionString; command -v xprotect && xprotect version; xprotect status 2>&1; ls -la /Library/Apple/System/Library/CoreServices/ | head'
t launch 'ls /Library/LaunchAgents /Library/LaunchDaemons ~/Library/LaunchAgents /Library/StartupItems 2>&1'
t plist 'f=$(ls /Library/LaunchDaemons/*.plist 2>/dev/null | head -1); echo "$f"; plutil -convert json -o - "$f" 2>&1 | head -c 600; echo; /usr/libexec/PlistBuddy -c "Print :ProgramArguments" "$f" 2>&1 | head -5'
t btm 'sudo -n sfltool dumpbtm 2>&1 | head -20'
t loginitems 'osascript -e "tell application \"System Events\" to get the name of every login item" 2>&1 | head -3'
t profiles 'profiles list 2>&1 | head -5; sudo -n profiles list 2>&1 | head -5'
t sysext 'systemextensionsctl list 2>&1 | head; kextstat 2>/dev/null | grep -v com.apple | head -5'
t trust 'security dump-trust-settings 2>&1 | head -4; security dump-trust-settings -d 2>&1 | head -8'
t net 'scutil --proxy | head -20; scutil --dns | grep nameserver | sort -u; grep -v "^#" /etc/hosts; sudo -n lsof -nP -iTCP -sTCP:LISTEN 2>/dev/null | head -12'
t sharing 'launchctl print-disabled system 2>/dev/null | grep -Ei "ssh|screensharing|smbd|ard" | head; systemsetup -getremotelogin 2>&1'
t updates 'softwareupdate --history 2>&1 | head -6'
t disk 'df -k / /System/Volumes/Data | cat; diskutil info / | grep -Ei "SMART|Solid|Free|FileVault|Name" ; tmutil listlocalsnapshots / | head -3'
t health 'pmset -g batt | head -3; memory_pressure -Q 2>/dev/null | tail -2; ls /Library/Logs/DiagnosticReports 2>/dev/null | head -8; uptime'
t users 'dscl . list /Users UniqueID | awk "\$2>=500"; dscl . read /Groups/admin GroupMembership; defaults read /Library/Preferences/com.apple.loginwindow 2>&1 | head -12'
t quarantine 'sqlite3 ~/Library/Preferences/com.apple.LaunchServices.QuarantineEventsV2 "select count(*) from LSQuarantineEvent" 2>&1'
t chrome 'ls -d ~/Library/Application\ Support/Google/Chrome ~/Library/Application\ Support/*/ 2>&1 | head -12'
fi
