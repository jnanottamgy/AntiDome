# Loopholes: is a door open?

function Test-Protection {
    Use Defender; $work = $State.machine.work; $mp = Get-MpComputerStatus
    $products = @(Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct)
    $live = @($products | Where-Object { $_.productState -band 0x1000 } | ForEach-Object { $_.displayName } | Select-Object -Unique)
    $defender = $mp -and $mp.AntivirusEnabled -and $mp.RealTimeProtectionEnabled
    if ($defender -and $live -notmatch 'Defender') { $live += 'Microsoft Defender' }
    $State.antivirus = @($live)

    if (-not $live -and ($mp -or $products)) {
        Add-Finding 'antivirus-off' 'Weak spot' 'No antivirus is guarding this PC' '' @('nothing stops a virus at the moment it arrives') 'turn Microsoft Defender back on. If it refuses, something may be holding it off' @(@{ type = 'defender-on' }) @{ first = 1 }
    }
    elseif ($defender -and $mp.AntivirusSignatureAge -gt 7) { Add-Finding 'antivirus-old' 'Weak spot' "The antivirus has not learned anything new for $($mp.AntivirusSignatureAge) days" '' @('it cannot recognise newer viruses') 'in Windows Security, open Virus and threat protection and check for updates' @() @{ first = 1 } }
    elseif ($live) { Add-Good "antivirus on ($($live -join ', '))" }
    else { Add-Gap 'Antivirus' 'Windows would not say which one is running' }

    foreach ($p in 'HKLM\SOFTWARE\Policies\Microsoft\Windows Defender|DisableAntiSpyware', 'HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection|DisableRealtimeMonitoring', 'HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection|DisableBehaviorMonitoring') {
        $k, $n = $p -split '\|'; if ([int](Get-Reg $k $n) -eq 1 -and -not $work) { Add-Finding "policy:$n" 'Suspicious' 'A hidden setting holds the antivirus down' $n @('malware sets this. So do some tools for "speeding up" Windows') 'remove the hidden setting. Can be undone' @(@{ type = 'reg-remove'; key = $k; name = $n }) }
    }
    foreach ($t in @(Get-MpThreat | Where-Object { $_.IsActive })) { Add-Finding "threat:$($t.ThreatID)" 'Danger' 'The antivirus found something that is still there' "$($t.ThreatName) $(@($t.Resources)[0])" @('Microsoft Defender has not finished removing it') 'open Windows Security, Virus and threat protection, and choose Start actions' }

    # Places the antivirus has been told not to look
    if ($IsAdmin) {
        $pref = Get-MpPreference
        $holes = @(@($pref.ExclusionPath) + @($pref.ExclusionExtension | ForEach-Object { if ($_) { "*.$($_.TrimStart('.'))" } }) + @($pref.ExclusionProcess) | Where-Object { $_ })
        if ($holes) {
            $wide = @($holes | Where-Object { $_ -match '(?i)^[a-z]:\\?$|\\(users|appdata|temp|downloads|programdata|windows|system32|public|roaming|local)\\?\*?$|^\*\.(exe|dll|scr|ps1|bat|vbs|js|cmd|sys)$|(powershell|cmd|wscript|cscript|mshta|rundll32|regsvr32)\.exe$' })
            $do = @(@($pref.ExclusionPath | Where-Object { $_ } | ForEach-Object { @{ type = 'exclusion-remove'; kind = 'ExclusionPath'; value = $_ } }) + @($pref.ExclusionExtension | Where-Object { $_ } | ForEach-Object { @{ type = 'exclusion-remove'; kind = 'ExclusionExtension'; value = $_ } }) + @($pref.ExclusionProcess | Where-Object { $_ } | ForEach-Object { @{ type = 'exclusion-remove'; kind = 'ExclusionProcess'; value = $_ } }))
            Add-Finding 'exclusions' $(if ($wide) { 'Suspicious' } else { 'Weak spot' }) "The antivirus is told to ignore $($holes.Count) $(if ($holes.Count -eq 1) { 'place' } else { 'places' })" (($holes | Select-Object -First 5) -join ', ') @($(if ($wide) { 'some of these are places where viruses live, and malware adds them to hide' } else { 'a virus in these places would not be seen' })) 'remove them, unless the user added them on purpose. Can be undone' $do @{ list = $holes }
        }
    }
    else { Add-Gap 'Places the antivirus is told to ignore' 'needs admin rights' }

    # Firewall
    $fw = 'HKLM\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy'; $off = @()
    foreach ($p in @('StandardProfile', 'Private'), @('PublicProfile', 'Public'), @('DomainProfile', 'Domain')) { if ([int](Get-Reg "$fw\$($p[0])" 'EnableFirewall') -eq 0) { $off += $p[1] } }
    $other = @(Get-CimInstance -Namespace root/SecurityCenter2 -ClassName FirewallProduct | Where-Object { $_.productState -band 0x1000 })
    if ($off -and -not $other) { Add-Finding 'firewall' 'Weak spot' 'The firewall is off' ($off -join ', ') @('other devices on the network can reach into this PC') 'turn it back on. Can be undone' @(@{ type = 'firewall-on'; profiles = $off }) @{ first = 1 } } else { Add-Good 'firewall on' }

    # Programs in throw-away folders that the firewall lets in
    $let = @(foreach ($v in Get-Values "$fw\FirewallRules") { if ($v.Data -match 'Action=Allow\|Active=TRUE\|Dir=In\|' -and $v.Data -match '\|App=([^|]+)\|') { $a = [Environment]::ExpandEnvironmentVariables($Matches[1]); if ($a -match '(?i)\\(temp|downloads)\\|\\users\\public\\|^[a-z]:\\programdata\\[^\\]+\.exe$' -and [IO.File]::Exists($a)) { $a } } }) | Select-Object -Unique
    if ($let) { Add-Finding 'firewall-holes' 'Suspicious' 'The firewall lets others reach a program in an odd place' (($let | Select-Object -First 4) -join ', ') @('programs that belong here do not live in temporary or shared folders') 'ask the user if they know it. If not, quarantine it and remove its rule in Windows Security, Firewall, Allow an app' }

    # Safety settings, all in one item
    $weak = @(); $do = @(); $hand = @(); $pol = 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'; $exp = 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer'
    if ((Get-Reg $pol 'EnableLUA') -eq 0) { $weak += 'Windows does not ask before a program gets admin rights'; $do += @{ type = 'reg-set'; key = $pol; name = 'EnableLUA'; value = 1 } }
    elseif ((Get-Reg $pol 'ConsentPromptBehaviorAdmin') -eq 0) { $weak += 'programs can take admin rights without asking'; $do += @{ type = 'reg-set'; key = $pol; name = 'ConsentPromptBehaviorAdmin'; value = 5 } }
    if ((Get-Reg $exp 'SmartScreenEnabled') -eq 'Off') { $weak += 'no warning before running unknown downloads (SmartScreen)'; $do += @{ type = 'reg-set'; key = $exp; name = 'SmartScreenEnabled'; value = 'Warn' } }
    if ((Get-Reg 'HKLM\SOFTWARE\Policies\Microsoft\Windows\System' 'EnableSmartScreen') -eq 0 -and -not $work) { $weak += 'the download warning (SmartScreen) is blocked by a hidden setting'; $do += @{ type = 'reg-remove'; key = 'HKLM\SOFTWARE\Policies\Microsoft\Windows\System'; name = 'EnableSmartScreen' } }
    if ((Get-Reg 'HKLM\SYSTEM\CurrentControlSet\Control\CI\Config' 'VulnerableDriverBlocklistEnable') -eq 0) { $weak += 'the block on known dangerous drivers is off'; $do += @{ type = 'reg-set'; key = 'HKLM\SYSTEM\CurrentControlSet\Control\CI\Config'; name = 'VulnerableDriverBlocklistEnable'; value = 1 } }
    if ((Get-Reg 'HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest' 'UseLogonCredential') -eq 1) { $weak += 'Windows keeps your password readable in memory (WDigest), where thieves look first'; $do += @{ type = 'reg-set'; key = 'HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest'; name = 'UseLogonCredential'; value = 0 } }
    if ((Get-Reg 'HKLM\SYSTEM\CurrentControlSet\Control\Lsa' 'LimitBlankPasswordUse') -eq 0) { $weak += 'accounts without a password can be used from other computers'; $do += @{ type = 'reg-set'; key = 'HKLM\SYSTEM\CurrentControlSet\Control\Lsa'; name = 'LimitBlankPasswordUse'; value = 1 } }
    $msi = 'SOFTWARE\Policies\Microsoft\Windows\Installer'; if ((Get-Reg "HKLM\$msi" 'AlwaysInstallElevated') -eq 1 -and (Get-Reg "HKCU\$msi" 'AlwaysInstallElevated') -eq 1) { $weak += 'any installer gets full rights without asking'; $do += @{ type = 'reg-remove'; key = "HKLM\$msi"; name = 'AlwaysInstallElevated' } }
    $run = 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer'; if ((Get-Reg $run 'NoDriveTypeAutoRun') -eq 0) { $weak += 'USB sticks may start programs by themselves (AutoRun)'; $do += @{ type = 'reg-remove'; key = $run; name = 'NoDriveTypeAutoRun' } }
    if ($IsAdmin) { $copy = Join-Path $StateDir 'audit.csv'; & "$Win\System32\auditpol.exe" /backup "/file:$copy" 2>&1 | Out-Null; if ([IO.File]::Exists($copy)) { if (@([IO.File]::ReadAllLines($copy) | Where-Object { $_ -match '0CCE9215-69AE-11D9-BED3-505054503030' -and $_ -match ',0\s*$' })) { $weak += 'Windows does not write down who logs in, which hides what happened'; $hand += 'in Terminal (Admin): auditpol /set /subcategory:"{0CCE9215-69AE-11D9-BED3-505054503030}" /success:enable /failure:enable' }; [IO.File]::Delete($copy) } }
    if ([int](Get-Reg 'HKLM\SYSTEM\CurrentControlSet\Services\EventLog' 'Start') -eq 4) { $weak += 'Windows keeps no log, which hides what happened'; $do += @{ type = 'service-on'; name = 'EventLog'; start = 2 } }
    if ($defender -and -not $mp.IsTamperProtected -and -not $State.machine.server) { $weak += 'tamper protection is off, so malware can switch the antivirus off'; $hand += 'tamper protection: Windows Security, Virus and threat protection, Manage settings' }
    if ($weak) { Add-Finding 'safety-settings' 'Weak spot' "$($weak.Count) Windows safety $(if ($weak.Count -eq 1) { 'setting is' } else { 'settings are' }) off or weakened" '' $weak ((@($(if ($do) { 'turn them back on. Can be undone. Needs a restart' })) + @($hand | ForEach-Object { "by hand: $_" }) | Where-Object { $_ }) -join '. ') $do }

    # A stolen laptop
    if ($State.machine.laptop) {
        $lock = try { [int](New-Object -ComObject Shell.Application).NameSpace("$($env:SystemDrive)\").Self.ExtendedProperty('System.Volume.BitLockerProtection') } catch { 0 }
        if ($lock -eq 2) { Add-Finding 'encryption' 'Weak spot' 'The disk is not encrypted' '' @('whoever steals this laptop can read everything on it') 'Settings, Privacy and security, Device encryption (or BitLocker). Save the recovery key first' } elseif ($lock -in 1, 3, 6) { Add-Good 'disk encrypted' } else { Add-Gap 'Disk encryption' 'needs admin rights' }
    }
}

# ---------------------------------------------------------------- updates

# What Windows Update already knows, without going online. Some PCs have no such list yet
function Search-Updates([string]$What) {
    try { $s = (New-Object -ComObject Microsoft.Update.Session).CreateUpdateSearcher(); $s.Online = $false; $s.Search($What).Updates } catch { Add-Gap 'Waiting updates' 'Windows Update keeps no list here yet. Open Settings, Windows Update, Check for updates' }
}
function Test-Updates {
    $m = $State.machine; $today = Get-Date
    $searcher = (New-Object -ComObject Microsoft.Update.Session).CreateUpdateSearcher(); $searcher.Online = $false   # what Windows already knows. No internet needed
    $total = $searcher.GetTotalHistoryCount(); $history = @(if ($total) { $searcher.QueryHistory(0, [Math]::Min(150, $total)) })
    $real = @($history | Where-Object { $_.Title -match 'KB\d+' -and $_.Title -notmatch 'KB(2267602|4052623|5007651)|Defender|\.NET|Driver' })
    $last = $real | Where-Object { $_.ResultCode -in 2, 3 } | Sort-Object Date -Descending | Select-Object -First 1
    if (-not $last) { $fix = @(Get-CimInstance Win32_QuickFixEngineering | Where-Object { $_.InstalledOn } | Sort-Object InstalledOn -Descending)[0]; if ($fix) { $last = @{ Date = $fix.InstalledOn } } }
    $age = if ($last) { [int]($today - $last.Date).TotalDays } else { $null }

    if (-not $m.server) {
        $class = if ($m.edition -match '^(Core|Professional)') { 'home-pro' } else { 'business' }
        $row = Read-List 'support-dates.tsv' | Where-Object { $_[0] -eq 'windows' -and $_[1] -eq [string]$m.build -and $_[2] -in $class, 'any' } | Select-Object -First 1
        if ($row -and [DateTime]$row[4] -lt $today) {
            if ($m.build -lt 22000 -and $null -ne $age -and $age -lt 60) { Add-Good 'Windows 10 is still getting its extra security updates' }
            else { Add-Finding 'windows-ended' 'Weak spot' 'This version of Windows no longer gets security fixes' "$($row[3]), ended $($row[4])" @('every new hole stays open for good') $(if ($m.build -lt 22000) { 'move to Windows 11, or sign up for extra updates in Settings, Windows Update' } else { 'Settings, Windows Update: install the newest version. It is free' }) @() @{ first = 1 } }
        }
    }
    if ($null -eq $age) { Add-Gap 'When Windows was last updated' 'Windows keeps no record of it here' }
    elseif ($age -gt 45) { Add-Finding 'windows-stale' 'Weak spot' "Windows has not installed a security update for $age days" '' @('fixes come out every month') 'Settings, Windows Update, Check for updates' @() @{ first = 1 } } else { Add-Good "Windows updated $age days ago" }

    $waiting = @(Search-Updates "IsInstalled=0 and IsHidden=0 and Type='Software'" | Where-Object { $_.Title -notmatch 'KB(2267602|4052623)|Defender' })
    if ($waiting) { Add-Finding 'updates-waiting' 'Weak spot' "$($waiting.Count) Windows $(if ($waiting.Count -eq 1) { 'update is' } else { 'updates are' }) waiting to be installed" (($waiting | Select-Object -First 3 | ForEach-Object { $_.Title }) -join '; ') @('they fix known holes') 'install from Windows Update. Cannot be undone from here' @(@{ type = 'update-install'; ids = @($waiting | ForEach-Object { $_.Identity.UpdateID }) }) }
    if ((Open-Key 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired') -or (Open-Key 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending')) { Add-Finding 'restart' 'Tidy up' 'Windows needs a restart to finish its updates' '' @('until then the fixes are not in place') 'restart the PC (Restart, not Shut down)' }

    $off = @(); $do = @(); $au = 'HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU'
    if ([int](Get-Reg 'HKLM\SYSTEM\CurrentControlSet\Services\wuauserv' 'Start') -eq 4) { $off += 'the update service is disabled'; $do += @{ type = 'service-on'; name = 'wuauserv'; start = 3 } }
    if ([int](Get-Reg $au 'NoAutoUpdate') -eq 1 -and -not $m.work -and -not $m.server) { $off += 'a hidden setting stops automatic updates'; $do += @{ type = 'reg-remove'; key = $au; name = 'NoAutoUpdate' } }
    $ux = 'HKLM\SOFTWARE\Microsoft\WindowsUpdate\UX\Settings'; $until = [DateTime]::MinValue
    if ([DateTime]::TryParse([string](Get-Reg $ux 'PauseUpdatesExpiryTime'), [ref]$until) -and $until -gt $today.AddDays(40)) { $off += "updates are paused until $($until.ToString('MMMM yyyy', [Globalization.CultureInfo]::InvariantCulture)). Windows itself allows five weeks"; $do += @(Get-Values $ux | Where-Object { $_.Name -like 'Pause*' } | ForEach-Object { @{ type = 'reg-remove'; key = $ux; name = $_.Name } }) }
    if ($off) { Add-Finding 'updates-off' 'Weak spot' 'Windows Update is switched off' '' $off 'switch it back on. Can be undone' $do @{ first = 1 } }

    # The same update failing again and again
    $stuck = @($real | Group-Object Title | Where-Object { @($_.Group | Where-Object { $_.ResultCode -in 4, 5 }).Count -ge 3 -and -not @($_.Group | Where-Object { $_.ResultCode -eq 2 }).Count })
    if ($stuck) { Add-Finding 'updates-stuck' 'Weak spot' 'A Windows update keeps failing' $stuck[0].Name @("it has failed $($stuck[0].Count) times, error 0x$('{0:X8}' -f $stuck[0].Group[0].HResult)") 'look the error code up on support.microsoft.com, or run Settings, System, Troubleshoot, Windows Update' }

    # The certificates that let Windows prove it has not been tampered with at start-up ran out during 2026
    $sb = 'HKLM\SYSTEM\CurrentControlSet\Control\SecureBoot'; $on = Get-Reg "$sb\State" 'UEFISecureBootEnabled'
    if ($on -eq 1) { $s2 = Get-Reg "$sb\Servicing" 'UEFICA2023Status'; if ($s2 -and $s2 -notin 'Updated', 'InProgress') { Add-Finding 'secureboot-old' 'Weak spot' 'The start-up security certificates have expired' "status: $s2" @('they ran out in 2026 and this PC has not picked up the new ones, so start-up fixes no longer arrive') 'install every Windows update and restart twice. If it stays, get the newest BIOS from the PC maker' } else { Add-Good 'Secure Boot on' } }
    elseif ($on -eq 0 -and -not $m.server) { Add-Finding 'secureboot-off' 'Weak spot' 'Secure Boot is off' '' @('malware could load before Windows does') 'turn it on in the BIOS. Look up the steps for this PC model first' }
}

# Everyday apps with holes that attackers are known to use
function Test-Apps($Apps) {
    foreach ($r in Read-List 'apps.tsv') {
        $rx, $name, $attacked, $flaw, $safe, $where = $r
        foreach ($a in @($Apps | Where-Object { $_.name -match $rx } | Select-Object -First 1)) {
            if ($safe -eq 'gone') { Add-Finding "app:$name" 'Weak spot' "$name should be removed" $a.name @('its maker stopped fixing it', $(if ($flaw) { "attackers are known to use its holes ($flaw)" })) 'uninstall it in Settings, Apps. If it is still needed, replace it with a current version'; continue }
            if ($a.version -notmatch '^\D*(\d+(\.\d+){1,3})') { continue }
            $has = [version]$Matches[1]
            if ($attacked -and $has -lt [version]$attacked) { Add-Finding "app:$name" 'Weak spot' "$name has a hole that attackers use" "$($a.name) $($a.version)" @("known flaw $flaw, fixed in $attacked") "update to $safe or newer: $where" @() @{ first = 1 } }
            elseif ($has -lt [version]$safe) { Add-Finding "app:$name" 'Weak spot' "$name is out of date" "$($a.name) $($a.version)" @($(if ($attacked) { 'this version has a known security hole' } else { 'it has stopped updating itself, and browsers get security fixes every few weeks' })) "update to $safe or newer: $where" }
        }
    }
}

# ---------------------------------------------------------------- ways in

$Doors = @{ 21 = 'file transfer (FTP)'; 22 = 'SSH, a remote command line'; 23 = 'Telnet, a remote command line without encryption'; 5900 = 'VNC screen sharing'; 5985 = 'Windows remote management'; 5986 = 'Windows remote management'; 2375 = 'Docker, with full control'; 1433 = 'a database'; 3306 = 'a database'; 5432 = 'a database'; 27017 = 'a database'; 6379 = 'a database'; 9200 = 'a database'; 11434 = 'Ollama, a local AI'; 1234 = 'LM Studio, a local AI'; 18789 = 'OpenClaw, an AI agent'; 7860 = 'an AI web page'; 8188 = 'ComfyUI, an AI tool' }

function Test-WaysIn {
    Use NetTCPIP, SmbShare, Microsoft.PowerShell.LocalAccounts
    $ts = 'HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server'
    $tries = $null   # how many wrong passwords Windows allows. 0 means any number
    if ($IsAdmin -and (Get-Reg $ts 'fDenyTSConnections') -eq 0) {
        $copy = Join-Path $StateDir 'policy.txt'; & "$Win\System32\secedit.exe" /export /cfg $copy /areas SECURITYPOLICY /log "$copy.log" /quiet 2>&1 | Out-Null
        if ([IO.File]::Exists($copy) -and [IO.File]::ReadAllText($copy) -match 'LockoutBadCount\s*=\s*(\d+)') { $tries = [int]$Matches[1] }; [IO.File]::Delete($copy); [IO.File]::Delete("$copy.log")
    }
    if ([int](Get-Reg $ts 'fDenyTSConnections') -eq 0 -and $null -ne (Get-Reg $ts 'fDenyTSConnections') -and $State.machine.edition -notmatch '^Core') { Add-Finding 'remote-desktop' 'Weak spot' 'Remote Desktop is on' '' @('someone who learns your password can use this PC from anywhere it can be reached', $(if ((Get-Reg "$ts\WinStations\RDP-Tcp" 'UserAuthentication') -eq 0) { 'and it does not check who they are before showing the login screen' }), $(if ($tries -is [int] -and $tries -eq 0) { 'and nothing stops them from trying passwords for ever' })) 'turn it off if nobody uses it. Can be undone' @(@{ type = 'reg-set'; key = $ts; name = 'fDenyTSConnections'; value = 1 }) }
    $smb = 'HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters'
    if ((Get-Reg $smb 'SMB1') -eq 1) { Add-Finding 'smb1' 'Weak spot' 'A dangerously old kind of file sharing is on (SMB 1)' '' @('the WannaCry worm spread through it') 'turn it off. Can be undone. Needs a restart' @(@{ type = 'reg-set'; key = $smb; name = 'SMB1'; value = 0 }) }

    $open = @(Get-NetTCPConnection -State Listen | Where-Object { $_.LocalAddress -in '0.0.0.0', '::' -and $Doors.ContainsKey([int]$_.LocalPort) } | Sort-Object LocalPort -Unique)
    if ($open) { Add-Finding 'open-doors' 'Weak spot' "$($open.Count) $(if ($open.Count -eq 1) { 'service accepts' } else { 'services accept' }) connections from other devices" ((@($open | ForEach-Object { "$($Doors[[int]$_.LocalPort]) (port $($_.LocalPort))" })) -join '; ') @('anyone on the same network may be able to reach them') 'close the ones the user does not need, or set them to accept this PC only' }
    $everyone = @(if ($IsAdmin) { Get-SmbShare -Special $false | Where-Object { $_.Path } | ForEach-Object { $n = $_.Name; Get-SmbShareAccess -Name $n | Where-Object { $_.AccountName -match '(?i)^(everyone|.*\\guests?)$' -and $_.AccessRight -in 'Full', 'Change' -and $_.AccessControlType -eq 'Allow' } | ForEach-Object { $n } } }) | Select-Object -Unique
    if ($everyone) { Add-Finding 'shares' 'Weak spot' 'Folders on this PC can be changed by anyone on the network' ($everyone -join ', ') @('ransomware on another PC could reach them') 'right-click each folder, Properties, Sharing, and choose who may use it' }

    # Keys that open this PC from outside without a password
    $keys = @(foreach ($f in "$env:ProgramData\ssh\administrators_authorized_keys", "$env:USERPROFILE\.ssh\authorized_keys") { if ([IO.File]::Exists($f)) { foreach ($l in @(try { [IO.File]::ReadAllLines($f) } catch { })) { if ($l -match '(ssh-|ecdsa-|sk-)\S+\s+\S+\s*(.*)$') { "$(if ($Matches[2].Trim()) { $Matches[2].Trim() } else { 'no name' })$(if ($f -like '*administrators_*') { ' (with admin rights)' })" } } } })
    if ($keys) { Add-Finding 'ssh-keys' 'Weak spot' "$($keys.Count) $(if ($keys.Count -eq 1) { 'key' } else { 'keys' }) can open this PC from outside without a password" (($keys | Select-Object -First 6) -join ', ') @('whoever holds one of them gets in, and attackers add their own') "ask the user which names they know, and take the others out of administrators_authorized_keys in $env:ProgramData\ssh and authorized_keys in the .ssh folder" }
    if (-not $IsAdmin -and (Open-Key 'HKLM\SYSTEM\CurrentControlSet\Services\sshd')) { Add-Gap 'Keys that open this PC from outside with admin rights' 'needs admin rights' }

    # Accounts
    $me = "$([Security.Principal.WindowsIdentity]::GetCurrent().User)"; $on = @(Get-LocalUser | Where-Object { $_.Enabled } | ForEach-Object { "$($_.SID)" })
    $bosses = @(Get-LocalGroupMember -SID 'S-1-5-32-544' | Where-Object { "$($_.ObjectClass)" -eq 'User' -or $_.PrincipalSource -eq 'Local' } | Where-Object { "$($_.SID)" -ne $me -and "$($_.SID)" -notmatch '-500$' -and $on -contains "$($_.SID)" } | ForEach-Object { Leaf "\$($_.Name)" })
    if ($bosses -and -not $State.machine.work) { Add-Finding 'admins' 'Tidy up' 'Other accounts have admin rights on this PC' (($bosses | Select-Object -First 6) -join ', ') @('normal for a family member or the person who set it up. Attackers also add such accounts') 'ask the user if they know them' }
    $hidden = @(Get-Values "$NT\Winlogon\SpecialAccounts\UserList" | Where-Object { $_.Data -eq 0 } | ForEach-Object { $_.Name })
    foreach ($u in @(Get-LocalUser | Where-Object { $_.Enabled })) {
        if ($hidden -contains $u.Name -or $u.Name -match '\$$') { Add-Finding "hidden-user:$($u.Name)" 'Suspicious' 'A user account is hidden from the login screen' $u.Name @('attackers do this to keep a way back in. A few programs do it too') 'ask the user if they know it. If not, switch the account off. Can be undone' @(@{ type = 'user-off'; name = $u.Name }) }
        elseif ("$($u.SID)" -match '-501$') { Add-Finding 'guest' 'Weak spot' 'The Guest account is on' '' @('anyone can use this PC without a password') 'switch it off. Can be undone' @(@{ type = 'user-off'; name = $u.Name }) }
    }
    $w = "$NT\Winlogon"
    if ((Get-Reg $w 'AutoAdminLogon') -eq '1' -and (Get-Reg $w 'DefaultPassword')) { Add-Finding 'saved-password' 'Weak spot' 'Your Windows password is stored in plain text' '' @('this PC logs in by itself, and any program can read the password it uses') 'delete the stored password and ask for it at login again. Cannot be undone' @(@{ type = 'reg-remove'; key = $w; name = 'DefaultPassword'; secret = 1 }, @{ type = 'reg-set'; key = $w; name = 'AutoAdminLogon'; value = '0' }) }
}

# ---------------------------------------------------------------- internet settings

$Guarded = '(?i)(microsoft|windowsupdate|windows|bing|live|office|google|gstatic|youtube|facebook|instagram|whatsapp|apple|icloud|paypal|amazon|bank|virustotal|malwarebytes|kaspersky|avast|avg|bitdefender|eset|norton|mcafee|sophos|avira|trendmicro|f-secure|drweb)[a-z0-9-]*\.'
$KnownDns = '^(168\.63\.129\.16|1\.1\.1\.[123]|1\.0\.0\.[123]|8\.8\.8\.8|8\.8\.4\.4|9\.9\.9\.(9|10|11)|149\.112\.112\.\d+|208\.67\.2(22|20)\.\d+|94\.140\.1[45]\.\d+|76\.76\.(2|10)\.\d+|185\.228\.16[89]\.\d+|64\.6\.6[45]\.6|4\.2\.2\.[1-6]|156\.154\.7[01]\.\d+|194\.242\.2\.\d+|45\.90\.(28|30)\.\d+)$'

function Test-Internet {
    Use NetTCPIP
    # Keys and passwords that lie around in plain files
    $keys = @(@("$env:USERPROFILE\.git-credentials") + @(foreach ($d in 'Projects', 'source\repos', 'Documents', 'Desktop', 'Downloads') { Get-ChildItem -Path "$env:USERPROFILE\$d\*\public\.env*", "$env:USERPROFILE\$d\*\wwwroot\.env*", "$env:USERPROFILE\$d\*\dist\.env*" -File -Force | ForEach-Object { $_.FullName } }) | Where-Object { [IO.File]::Exists($_) -and $_ -notmatch 'example|sample' })
    if ($keys) { Add-Finding 'plain-keys' 'Weak spot' 'Keys or passwords lie in ordinary files' (($keys | Select-Object -First 5) -join ', ') @('any program can read them', $(if ($keys -match '\.env') { 'a folder like "public" gets copied to the website, where everybody can download them' })) 'replace these keys, then keep them in a password manager or outside the published folder. Do not open the files here' }
    # The hosts file can quietly send web addresses to the wrong place
    $path = "$Win\System32\drivers\etc\hosts"; $bad = @(); $blocked = @()
    foreach ($l in @(try { [IO.File]::ReadAllLines($path) } catch { })) {
        if ($l -notmatch '^\s*([0-9a-fA-F:.]+)\s+([^#]+)') { continue }; $ip = $Matches[1]; $names = $Matches[2]
        if ($names -notmatch $Guarded) { continue }
        if ($ip -match '^(0\.0\.0\.0|127\.|::1?$)') { if ($names -match '(?i)(windowsupdate|update\.microsoft|defender|smartscreen|virustotal|malwarebytes|kaspersky|avast|avg|bitdefender|eset|norton|mcafee|sophos|avira|trendmicro|f-secure|drweb)') { $blocked += $l.Trim() } } else { $bad += $l.Trim() }
    }
    if ($bad) { Add-Finding 'hosts-redirect' 'Danger' 'Well-known websites are being sent to the wrong place' (($bad | Select-Object -First 4) -join '; ') @('the hosts file sends real web addresses to someone else''s computer', 'this is how fake login pages are done') 'switch those lines off. Can be undone' @(@{ type = 'hosts-off'; lines = $bad }) }
    if ($blocked) { Add-Finding 'hosts-block' 'Suspicious' 'Security websites are blocked on this PC' (($blocked | Select-Object -First 4) -join '; ') @('malware does this so the antivirus cannot update or be downloaded') 'switch those lines off. Can be undone' @(@{ type = 'hosts-off'; lines = $blocked }) }

    foreach ($id in Get-SubKeys 'HKLM\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces') {
        $k = "HKLM\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\$id"
        $odd = @(([string](Get-Reg $k 'NameServer')) -split '[ ,]' | Where-Object { $_ -and (Test-Outside $_) -and $_ -notmatch $KnownDns })
        if ($odd -and -not $State.machine.work) { Add-Finding "dns:$id" 'Suspicious' 'This PC asks an unknown server where websites are' ($odd -join ', ') @('the address was set by hand and is not a well-known one', 'whoever runs it can send you to fake websites') 'go back to automatic. Can be undone' @(@{ type = 'reg-set'; key = $k; name = 'NameServer'; value = '' }) }
    }
    # Rules that send only certain websites, such as one bank, to a different server
    if (-not $State.machine.work) {
        foreach ($k in 'HKLM\SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig', 'HKLM\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient\DnsPolicyConfig') {
            foreach ($n in Get-SubKeys $k) {
                $to = [string](Get-Reg "$k\$n" 'GenericDNSServers'); $odd = @($to -split '[;, ]' | Where-Object { $_ -and (Test-Outside $_) -and $_ -notmatch $KnownDns }); if (-not $odd) { continue }
                Add-Finding "dns-rule:$n" 'Suspicious' 'A hidden rule sends some websites to an unknown server' "$(@(Get-Reg "$k\$n" 'Name') -join ', ') -> $($odd -join ', ')" @('whoever runs that server can send you to a fake copy of these websites', 'meant for companies, and odd on a home PC') 'remove the rule. Can be undone' @(@{ type = 'key-remove'; key = "$k\$n" })
            }
        }
        foreach ($v in Get-Values 'HKLM\SYSTEM\CurrentControlSet\Services\PortProxy\v4tov4\tcp') { if (Test-Outside ([string]$v.Data -split '/')[0]) { Add-Finding "relay:$($v.Name)" 'Suspicious' 'This PC passes connections on to another computer' "port $(($v.Name -split '/')[-1]) -> $(([string]$v.Data).Replace('/', ':'))" @('attackers use this to hide behind someone else''s PC') 'remove it, unless the user set it up. Can be undone' @(@{ type = 'reg-remove'; key = 'HKLM\SYSTEM\CurrentControlSet\Services\PortProxy\v4tov4\tcp'; name = $v.Name }) } }
    }
    $i = 'HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings'; $pac = Get-Reg $i 'AutoConfigURL'
    if ([int](Get-Reg $i 'ProxyEnable') -eq 1 -and -not $State.machine.work) {
        $server = [string](Get-Reg $i 'ProxyServer'); $why = @('everything you do online passes through it first')
        if ($server -match '(127\.0\.0\.1|localhost):(\d+)') { $c = Get-NetTCPConnection -State Listen -LocalPort ([int]$Matches[2]) | Select-Object -First 1; $owner = if ($c) { (Get-Process -Id $c.OwningProcess).Name }; $why += $(if ($owner) { "it is run by $(Quote $owner 40) on this PC" } else { 'nothing on this PC answers at that address, so it is probably left over from something removed' }) }
        Add-Finding 'proxy' 'Suspicious' 'Your internet traffic goes through a middleman (proxy)' $server $why 'turn it off, unless the user set it up for work, a VPN or an ad blocker. Can be undone' @(@{ type = 'reg-set'; key = $i; name = 'ProxyEnable'; value = 0 })
    }
    if ($pac -and -not $State.machine.work) { Add-Finding 'proxy-script' 'Suspicious' 'A script from elsewhere decides where your internet traffic goes' $pac @('malware uses this to slip in fake websites') 'remove it, unless the user set it up. Can be undone' @(@{ type = 'reg-remove'; key = $i; name = 'AutoConfigURL' }) }

    # Certificates that let somebody pretend to be any website. Microsoft publishes the list of good ones.
    $list = Get-Reg 'HKLM\SOFTWARE\Microsoft\SystemCertificates\AuthRoot\AutoUpdate' 'EncodedCtl'
    if (-not $list) { Add-Gap 'Security certificates' 'Windows has no list of the good ones to compare with'; return }
    $good = [BitConverter]::ToString($list).Replace('-', ''); $microsoft = '7F88CD7223F3C813818C994614A89C99FA3B5247|245C97DF7514E7CF2DF8BE72AE957B9E04741E85|F8DB7E1C16F1FFD4AAAD4AAD8DFF0F2445184AEB|6CA22E5501CC80885FF281DD8B3338E89398EE18|A4B37F4F6DE956922273D5CB8E7E0AAFB7033B90|8A334AA8052DD244A647306A76B8178FA215F344|2BD63D28D7BCD0E251195AEB519243C13142EBC3'
    $odd = @(foreach ($s in 'LocalMachine', 'CurrentUser') { Get-ChildItem "Cert:\$s\Root" | Where-Object { -not $good.Contains($_.Thumbprint) -and $_.Thumbprint -notmatch $microsoft -and $_.NotAfter -gt (Get-Date) } | ForEach-Object { @{ store = $s; id = $_.Thumbprint; name = $(if ($_.Subject -match 'CN="?([^",]+)') { $Matches[1] } else { $_.Subject }); key = $_.HasPrivateKey } } } ) | Group-Object { $_.id } | ForEach-Object { $_.Group[0] }
    $odd = @($odd | Where-Object { $_.name -notmatch "(?i)^(localhost|$([regex]::Escape($env:COMPUTERNAME)))$" })
    if ($odd -and -not $State.machine.work) {
        $known = '(?i)mkcert|fiddler|charles|burp|portswigger|mitmproxy|caddy|asp\.net|avast|avg|kaspersky|eset|bitdefender|adguard|norton|sophos|zscaler|nextdns|docker|vmware|hyper-v|windows azure'
        $strange = @($odd | Where-Object { $_.name -notmatch $known })
        if ($strange) { Add-Finding 'root-certificates' 'Suspicious' "$($strange.Count) unknown security $(if ($strange.Count -eq 1) { 'certificate is' } else { 'certificates are' }) trusted for every website" (($strange | Select-Object -First 4 | ForEach-Object { $_.name }) -join ', ') @('not on Microsoft''s list of good ones', 'whoever made one could read traffic that should be private') 'remove the ones the user or their work does not recognise. Can be undone' @($strange | ForEach-Object { @{ type = 'cert-remove'; store = $_.store; id = $_.id } }) }
    }
}
