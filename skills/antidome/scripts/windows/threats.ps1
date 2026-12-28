# Threats: is something bad in here?
# Every check adds signs of trouble to suspects. Invoke-Judge, at the bottom, weighs them up.

# ---------------------------------------------------------------- reading names and commands

# Read once per scan. The other commands don't need them, and start faster without.
function Import-Rules {
    $rows = @(Read-List 'signs.tsv' | Where-Object { $_[2] -ne 'u' }); $limit = [TimeSpan]::FromMilliseconds(500)
    $script:Rules = @($rows | ForEach-Object { @{ g = $_[0]; p = [int]$_[1]; rx = New-Object regex $_[3], 'Compiled', $limit; t = $_[4] } })
    $script:AnyRule = New-Object regex (($rows | ForEach-Object { "(?:$($_[3]))" }) -join '|'), 'Compiled', ([TimeSpan]::FromSeconds(3))
    $script:RealNames = New-Object 'Collections.Generic.HashSet[string]'; $script:FakeNames = New-Object 'Collections.Generic.HashSet[string]'
    $script:Famous = @{}; $script:NearFamous = @{}
    foreach ($r in Read-List 'names.tsv') {
        $n = $r[1]
        switch ($r[0]) {
            'real' { [void]$RealNames.Add($n) } 'fake' { [void]$FakeNames.Add($n) }
            'famous' { $Famous[$n] = 1; for ($i = 0; $i -lt $n.Length - 1; $i++) { $a = $n.Substring(0, $i); $b = $n[$i]; $c = $n[$i + 1]; $d = $n.Substring($i + 2); if ($b -ne $c) { $NearFamous["$a$c$b$d"] = $n }; $NearFamous["$a$b$b$c$d"] = $n; if ($i -gt 0 -and $n.Length -gt 6) { $NearFamous["$a$c$d"] = $n } } }   # the usual typing mistakes
        }
    }
}

$Programs = '^(exe|dll|sys|scr|com|pif|cpl|ocx|msi)$'
$Scripts = '^(ps1|vbs|vbe|js|jse|wsf|hta|bat|cmd|lnk|jar|chm|url|xll|wll)$'
$Tools = '^(cmd|powershell|pwsh|wscript|cscript|mshta|rundll32|regsvr32|msiexec|pythonw?|py|node|javaw?|bash|wsl|conhost|forfiles|installutil|regasm|regsvcs|msbuild|autoit3?|control)(\.exe)?$'
$Disguise = '(?i)\.(pdf|docx?|xlsx?|pptx?|jpe?g|png|gif|bmp|txt|rtf|csv|mp[34]|avi|mkv|mov|zip|rar|7z|html?)[ ._]*\.(exe|scr|com|pif|cpl|msi|bat|cmd|vbs|vbe|jse?|wsf|hta|ps1|jar)$'
$HiddenChars = '[\u200B-\u200F\u202A-\u202E\u2060-\u2069]| {5,}\.\w+$'
$OddPlaces = '(?i)^[a-z]:\\(perflogs|recovery)(\\|$)|\\windows\\(fonts|debug|help|media|tasks|web|cursors|tracing)(\\|$)|\\windows\\temp$|^[a-z]:\\programdata$|\\users\\public(\\(music|pictures|videos|documents|libraries))?$|\\appdata\\(roaming|local|locallow)$|\\users\\[^\\]+\\(music|pictures|videos|links|contacts|searches|favorites|saved games)(\\|$)|\\start menu\\programs\\startup$'
$Locked = '(?i)^(' + ((@($Win, $env:ProgramFiles, ${env:ProgramFiles(x86)}, $env:ProgramW6432) | Where-Object { $_ } | Select-Object -Unique | ForEach-Object { [regex]::Escape($_) }) -join '|') + ')\\'

# Can any program write here, or does it take admin rights?
function Test-Open([string]$Path) { $Path -match '^[a-zA-Z]:\\' -and ($Path -notmatch $Locked -or $Path -match '(?i)\\windows\\(temp|tasks|tracing|debug)\\') }
function Test-InWindows([string]$Path) { $Path -like "$Win\*" -or $Path -match '(?i)^[a-z]:\\(windows\.old|\$windows\.~\w+|\$winreagent)\\|\\windows defender\\|\\windowsapps\\microsoft\.|\\containers\\' }

# A whole copy of Windows: an old drive, a backup, a virtual disk. The programs in it have real names, and don't run here
$script:Copies = @{}
function Test-WindowsCopy([string]$Path) {
    if ($Path -notmatch '(?i)^(.+?\\windows)\\.+\\' -or $Matches[1] -eq $Win) { return $false }
    $root = $Matches[1]; if (-not $Copies.ContainsKey($root)) { $Copies[$root] = [IO.Directory]::Exists("$root\WinSxS") -and [IO.File]::Exists("$root\System32\ntoskrnl.exe") }
    $Copies[$root]
}
function Limit-Lines([string]$Text) { if ($Text.Length -gt 4000) { [regex]::Replace($Text, '[^\r\n]{4000}', "`$0`n") } else { $Text } }   # patterns get very slow on endless lines, so those are cut up
function Get-CommandSigns([string]$Line) {
    if (-not $Line) { return }
    $low = (Limit-Lines $Line).ToLowerInvariant() -replace '["''^`]', ''
    $near = $low -match 'https?://(localhost|127\.|169\.254\.|10\.|192\.168\.)'   # sending something to your own network is no sign of anything
    foreach ($r in $script:Rules) { if ($near -and $r.g -eq 'upload') { continue }; try { if ($r.rx.IsMatch($low)) { @{ g = $r.g; p = $r.p; t = $r.t } } } catch { } }
    if (Test-AiTalk $Line) { @{ g = 'ai'; p = 60; t = 'contains text that tries to give orders to AI scanners' } }
}

# A scrambled command is only text in disguise. Read it, and judge what it really says.
function Expand-Command([string]$Line) {
    if ($Line -match '(?i)\s[-/]e[a-z]*\s+["'']?([a-z0-9+/]{16,}={0,2})') { try { $t = [Text.Encoding]::Unicode.GetString([Convert]::FromBase64String($Matches[1])); if ($t -match '^[\x09-\x7e]') { return $t } } catch { } }
}

function Get-NameSigns([string]$Path) {
    $name = Leaf $Path; $low = $name.ToLowerInvariant(); $dir = $Path.Substring(0, [Math]::Max(0, $Path.Length - $name.Length - 1))
    if ($name -match $HiddenChars) { @{ g = 'disguise'; p = 80; t = 'its name uses hidden characters or a wall of spaces to hide what kind of file it is' } }
    if ($name -match $Disguise) { @{ g = 'disguise'; p = 70; t = 'dressed up as a document or picture, but it is a program' } }
    if ($RealNames.Contains($low) -and -not (Test-InWindows $Path)) { @{ g = 'name'; p = 60; t = 'uses the name of a Windows program but sits outside the Windows folder' } }
    if ($FakeNames.Contains($low)) { @{ g = 'name'; p = 50; t = 'its name is a near-copy of a Windows program' } }
    if ($dir -match $OddPlaces -and -not ($dir -match '(?i)\\startup$' -and $low -match '\.(bat|cmd|ps1|vbs|lnk|ahk)$')) { @{ g = 'place'; p = 30; t = 'sits in a folder where programs do not belong' } }
    if (Test-AiTalk $name) { @{ g = 'ai'; p = 60; t = 'its name tries to give orders to AI scanners' } }
}

# Turn a command line into: the program, the rest, and the file that really matters.
function Read-Command([string]$Line) {
    $c = [Environment]::ExpandEnvironmentVariables($Line).Trim() -replace '^\\\?\?\\', '' -replace '(?i)^\\?systemroot\\', "$Win\" -replace '(?i)^(system32|syswow64)\\', "$Win\`$1\"
    $exe = $null; $rest = ''
    if ($c -match '^"([^"]+)"?\s*(.*)$') { $exe = $Matches[1]; $rest = $Matches[2] }
    elseif ($c -match '^[a-zA-Z]:\\') {
        $at = 0
        do {
            $at = $c.IndexOf(' ', $at + 1); $try = if ($at -lt 0) { $c } else { $c.Substring(0, $at) }
            foreach ($t in $try, "$try.exe") { if ([IO.File]::Exists($t)) { $exe = $t; $rest = if ($at -lt 0) { '' } else { $c.Substring($at + 1) }; break } }
        } while (-not $exe -and $at -ge 0)
        if (-not $exe -and $c -match '(?i)^(.+?\.(exe|com|bat|cmd|vbs|ps1|scr|dll|sys))(\s+(.*))?$') { $exe = $Matches[1]; $rest = [string]$Matches[4] }
    }
    if (-not $exe) { $exe, $rest = $c -split '\s+', 2 }
    if ($exe -and $exe -notmatch '[\\/]') {
        foreach ($d in "$Win\System32", $Win, "$Win\System32\WindowsPowerShell\v1.0") { foreach ($t in "$d\$exe", "$d\$exe.exe") { if ([IO.File]::Exists($t)) { $exe = $t; break } }; if ($exe -match '\\') { break } }
        if ($exe -notmatch '\\') { $app = Get-Reg "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\$($exe -replace '(\.exe)?$', '.exe')" ''; if ($app) { $exe = $app.Trim('"') } }
    }
    $tool = (Leaf ([string]$exe)) -match $Tools
    $file = $exe
    if ($tool) { $file = $null; if ("$rest" -match '(?i)([a-z]:\\[^"<>|*?,]+?\.(vbs|vbe|js|jse|wsf|hta|ps1|bat|cmd|pyw?|jar|dll|ocx|cpl|a3x|au3|exe|msi|lnk|scr|txt|dat|log|tmp|jpg|png))(?=$|["'',\s])') { $file = $Matches[1] } }
    @{ exe = $exe; rest = [string]$rest; file = $file; tool = $tool }
}

# Where does a shortcut lead? Windows has a part for this, but malware can swap that part, so there is a plain way too.
function Read-Shortcut([string]$Path) {
    try { $l = (New-Object -ComObject WScript.Shell -ErrorAction Stop).CreateShortcut($Path); if ($l.TargetPath) { return @{ target = [string]$l.TargetPath; args = [string]$l.Arguments } } } catch { }
    try {
        $text = [Text.Encoding]::Unicode.GetString([IO.File]::ReadAllBytes($Path)) + ' ' + [Text.Encoding]::Unicode.GetString([IO.File]::ReadAllBytes($Path), 1, [int]([IO.FileInfo]$Path).Length - 1)
        $target = if ($text -match '(?i)[a-z]:\\[\x20-\x7e]+?\.(exe|com|bat|cmd|scr|hta|vbs|js|ps1)') { $Matches[0] } else { '' }
        $rest = ([regex]::Matches($text, '[\x20-\x7e]{6,}') | ForEach-Object { $_.Value }) -join ' '; if ($target) { $rest = $rest.Replace($target, ' ') }
        return @{ target = $target; args = $rest }
    }
    catch { @{ target = ''; args = '' } }
}

# ---------------------------------------------------------------- what starts by itself

$Started = @{}
# $Say: how it starts, in plain words. $Do: the fix step that would stop it.
$Borrowed = '(?i)^(google|chrome|gupdate|microsoft|onedrive|(ms)?edge|windows|office|outlook|teams|skype|adobe|acrobat|nvidia|intel|amd|realtek|java|dropbox|zoom|discord|spotify|steam)'
function Add-Start([string]$Say, [string]$Line, [hashtable]$Do, [int]$Points = 0, [string]$Text = '', [string]$Group = 'start', [string]$Name = '') {
    if (-not $Line -or -not $Line.Trim()) { return }
    $cmd = Read-Command $Line; $found = @(Get-CommandSigns $Line)
    $plain = Expand-Command $Line; if ($plain) { $found += @(Get-CommandSigns $plain) }
    # A risky command is one thing. A risky command that comes back after every restart is another.
    if (@($found | Where-Object { $_.p -ge 40 -and $_.g -ne 'place' })) { $found += @{ g = 'start'; p = 30; t = 'runs again and again by itself' } }
    $told = [bool]$found -or $Group -ne 'start'
    if ($Points) { $found += @{ g = $Group; p = $Points; t = $Text } }
    $loud = @($found | Where-Object { $_.p -ge 40 }).Count
    if ($found -and $told -and $cmd.file -and (Test-InWindows $cmd.file)) { $cmd.file = $null }   # a Windows tool is not to blame for what it was told to do. The command is
    $key = if ($cmd.file -and $cmd.file -match '^[a-zA-Z]:\\') { $cmd.file } elseif ($found) { "command: $Line" } else { return }
    if (-not $Started.ContainsKey($key)) { $Started[$key] = @{ signs = @(); links = @(); names = @() } }
    if ($Name -match $Borrowed) { if ($key -like 'command: *') { if ($loud) { $found += @{ g = 'claims'; p = 30; t = 'goes by the name of a well-known program' } } } else { $Started[$key].names += $Name } }
    $Started[$key].signs += $found; $Started[$key].links += @{ say = $Say; line = $Line; do = $Do }
}

# Microsoft's own parts, started the way Microsoft set them up, are nothing to judge
function Test-Ordinary([string]$Key, $Link, $Sig) {
    if (-not ($Sig.windows -or ($Sig.status -eq 'Valid' -and $Sig.signer -like 'Microsoft*'))) { return $false }
    if ($Link.line -match '(?i)\\users\\|appdata|\\temp|://|\\\\\w') { return $false }   # but not when they are told to do something with the user's files or the internet
    $Link.say -match 'Windows service|\\Microsoft\\|first time each user' -or $Key -match '^[a-zA-Z]:\\Program Files( \(x86\))?\\' -or $Link.line.Trim().Trim('"') -eq $Key
}
function Find-Startup {
    $script:FullRights = @(); $Started.Clear()
    $cv = 'SOFTWARE\Microsoft\Windows\CurrentVersion'; $wow = 'SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion'

    # Startup lists in the registry. Windows notes which ones the user has switched off.
    $off = @{}
    foreach ($h in 'HKCU', 'HKLM') { foreach ($l in 'Run', 'Run32', 'StartupFolder') { foreach ($v in Get-Values "$h\$cv\Explorer\StartupApproved\$l") { if ($v.Data -is [byte[]] -and $v.Data.Count -and ($v.Data[0] -band 1)) { $off["$h|$l|$($v.Name)"] = $true } } } }
    foreach ($k in "HKCU\$cv\Run", "HKCU\$cv\RunOnce", "HKLM\$cv\Run", "HKLM\$cv\RunOnce", "HKLM\$wow\Run", "HKLM\$wow\RunOnce", "HKCU\$cv\Policies\Explorer\Run", "HKLM\$cv\Policies\Explorer\Run") {
        $list = if ($k -match 'WOW6432') { 'Run32' } else { 'Run' }
        foreach ($v in Get-Values $k) { if (-not $off["$($k.Substring(0,4))|$list|$($v.Name)"]) { Add-Start 'starts every time you log in' ([string]$v.Data) @{ type = 'reg-remove'; key = $k; name = $v.Name } -Name $v.Name } }
    }
    foreach ($n in 'Load', 'Run') { Add-Start 'starts every time you log in, from a very old setting' (Get-Reg 'HKCU\Software\Microsoft\Windows NT\CurrentVersion\Windows' $n) @{ type = 'reg-remove'; key = 'HKCU\Software\Microsoft\Windows NT\CurrentVersion\Windows'; name = $n } 40 'uses a startup setting that nothing modern uses' }

    # Startup folders
    foreach ($d in [Environment]::GetFolderPath('Startup'), [Environment]::GetFolderPath('CommonStartup')) {
        if (-not $d) { continue }
        foreach ($f in @(Get-ChildItem -LiteralPath $d -File -Force | Where-Object { $_.Name -ne 'desktop.ini' })) {
            if ($off["HKCU|StartupFolder|$($f.Name)"] -or $off["HKLM|StartupFolder|$($f.Name)"]) { continue }
            $line = if ($f.Extension -eq '.lnk') { $l = Read-Shortcut $f.FullName; "`"$($l.target)`" $($l.args)" } else { "`"$($f.FullName)`"" }
            Add-Start 'starts every time you log in (Startup folder)' $line @{ type = 'quarantine'; path = $f.FullName }
        }
    }

    # Scheduled tasks, straight from the Task Scheduler
    $service = New-Object -ComObject Schedule.Service; $service.Connect()
    $folders = New-Object Collections.Queue; $folders.Enqueue($service.GetFolder('\'))
    while ($folders.Count) {
        $folder = $folders.Dequeue(); foreach ($x in $folder.GetFolders(0)) { $folders.Enqueue($x) }
        foreach ($t in $folder.GetTasks(1)) {
            if (-not $t.Enabled) { continue }
            foreach ($a in ([xml]$t.Xml).Task.Actions.Exec) {
                if (-not $a.Command) { continue }
                $cmd = Read-Command "`"$($a.Command.Trim('"'))`" $($a.Arguments)"; $extra = 0; $text = ''
                if ($t.Path -like '\Microsoft\Windows\*' -and $cmd.exe -match '^[a-zA-Z]:\\' -and (Test-Open $cmd.exe) -and -not (Test-InWindows $cmd.exe)) { $extra = 40; $text = 'its scheduled task pretends to be part of Windows' }
                Add-Start "a scheduled task starts it: $(Quote $t.Path 80)" "`"$($a.Command.Trim('"'))`" $($a.Arguments)" @{ type = 'task-off'; path = $t.Path } $extra $text 'claims' -Name $t.Name
                if ($cmd.exe -match '^[a-zA-Z]:\\' -and ([xml]$t.Xml).Task.Principals.Principal.UserId -match '^(S-1-5-18|SYSTEM)$') { $script:FullRights += $(if ($cmd.file) { $cmd.file } else { $cmd.exe }) }
            }
        }
    }

    # Services and drivers. What runs with full rights must not be open for everyone to change
    foreach ($n in Get-SubKeys 'HKLM\SYSTEM\CurrentControlSet\Services') {
        $k = "HKLM\SYSTEM\CurrentControlSet\Services\$n"; $type = [int](Get-Reg $k 'Type'); $image = [string](Get-Reg $k 'ImagePath')
        if (-not $image -or [int](Get-Reg $k 'Start') -eq 4 -or ($type -band 3)) { if (-not ($type -band 3) -or $image -match '(?i)system32\\(drivers|driverstore)\\' -or -not $image) { continue } }
        $do = @{ type = 'service-off'; name = $n }
        Add-Start "runs as a Windows service: $(Quote $n 60)" $image $do -Name $n
        $script:FullRights += (Read-Command $image).exe
        $fail = [string](Get-Reg $k 'FailureCommand'); if ($fail) { Add-Start "runs whenever the Windows service $(Quote $n 60) fails" $fail @{ type = 'reg-remove'; key = $k; name = 'FailureCommand' } 30 'uses the failure of a service to start itself' }
        $dll = [string](Get-Reg "$k\Parameters" 'ServiceDll'); if ($dll) { Add-Start "runs inside a Windows service: $(Quote $n 60)" "`"$dll`"" $do }
    }

    # Deep hiding places. Almost nothing honest uses these.
    foreach ($h in 'HKLM', 'HKCU') {
        $w = "$h\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon"
        foreach ($p in ([string](Get-Reg $w 'Shell')) -split ',') { if ($p.Trim() -and $p.Trim() -notmatch '(?i)^("?[a-z]:\\windows\\)?explorer\.exe"?$') { Add-Start 'runs in place of, or next to, the Windows desktop' $p @{ type = 'reg-set'; key = $w; name = 'Shell'; value = 'explorer.exe' } 50 'changes what Windows starts as your desktop' 'trick' } }
        foreach ($p in ([string](Get-Reg $w 'Userinit')) -split ',') { if ($p.Trim() -and $p.Trim() -notmatch '(?i)^"?([a-z]:\\windows\\system32\\)?userinit(\.exe)?"?$') { Add-Start 'runs as part of logging in' $p @{ type = 'reg-set'; key = $w; name = 'Userinit'; value = "$Win\system32\userinit.exe," } 50 'adds itself to the Windows login' 'trick' } }
        $a = "$h\SOFTWARE\Microsoft\Command Processor"; Add-Start 'runs whenever a command window opens' (Get-Reg $a 'AutoRun') @{ type = 'reg-remove'; key = $a; name = 'AutoRun' } 10 'runs whenever a command window opens'
    }
    $ifeo = "$NT\Image File Execution Options"
    foreach ($n in Get-SubKeys $ifeo) {
        $d = Get-Reg "$ifeo\$n" 'Debugger'
        if ($d) { $door = $n -match '(?i)^(sethc|utilman|osk|magnify|narrator|displayswitch|atbroker)\.exe$'; Add-Start "runs instead of $n" $d @{ type = 'reg-remove'; key = "$ifeo\$n"; name = 'Debugger' } $(if ($door) { 200 } else { 40 }) $(if ($door) { 'opens from the login screen without a password, a known break-in trick' } else { "takes over when $n is started" }) $(if ($door) { 'door' } else { 'start' }) }
        $m = Get-Reg "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SilentProcessExit\$n" 'MonitorProcess'
        if ($m) { Add-Start "runs whenever $n closes" $m @{ type = 'reg-remove'; key = "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SilentProcessExit\$n"; name = 'MonitorProcess' } 60 'uses a debugging feature to start itself' }
    }
    if ([int](Get-Reg "$NT\Windows" 'LoadAppInit_DLLs') -eq 1) { foreach ($p in ([string](Get-Reg "$NT\Windows" 'AppInit_DLLs')) -split '[ ,]') { Add-Start 'is loaded into every program' "`"$p`"" @{ type = 'reg-set'; key = "$NT\Windows"; name = 'LoadAppInit_DLLs'; value = 0 } 50 'forces itself into every program that opens' } }
    foreach ($v in Get-Values 'HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\AppCertDlls') { Add-Start 'is loaded into every program' "`"$($v.Data)`"" @{ type = 'reg-remove'; key = 'HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\AppCertDlls'; name = $v.Name } 60 'forces itself into every program that opens' }
    foreach ($l in @(Get-Reg 'HKLM\SYSTEM\CurrentControlSet\Control\Session Manager' 'BootExecute')) { if ($l -and $l -notmatch '(?i)^autocheck autochk') { Add-Start 'runs before Windows has started' "$Win\System32\$l" @{ type = 'none' } 30 'runs before Windows has started' } }
    foreach ($s in @(@('Authentication Packages', 'Security Packages', 'Notification Packages') | ForEach-Object { $list = $_; @(Get-Reg 'HKLM\SYSTEM\CurrentControlSet\Control\Lsa' $list) })) { if ($s -and $s -notmatch '^(""|msv1_0|scecli|rassfm|kerberos|schannel|wdigest|tspkg|pku2u|cloudap|livessp|negoexts)$') { Add-Start 'sees your password when you log in' "`"$(if ($s -match '\\') { $s } else { "$Win\System32\$($s -replace '\.dll$','').dll" })`"" @{ type = 'none' } 40 'sees your password when you log in' } }
    foreach ($n in ([string](Get-Reg 'HKLM\SYSTEM\CurrentControlSet\Control\NetworkProvider\Order' 'ProviderOrder')) -split ',') { if ($n) { $p = Get-Reg "HKLM\SYSTEM\CurrentControlSet\Services\$n\NetworkProvider" 'ProviderPath'; if ($p) { Add-Start 'sees your password when you log in' "`"$([Environment]::ExpandEnvironmentVariables($p))`"" @{ type = 'none' } } } }
    foreach ($n in Get-SubKeys 'HKLM\SYSTEM\CurrentControlSet\Control\Print\Monitors') { $p = Get-Reg "HKLM\SYSTEM\CurrentControlSet\Control\Print\Monitors\$n" 'Driver'; if ($p) { Add-Start "is loaded by the printing service: $(Quote $n 50)" "`"$(if ($p -match '\\') { $p } else { "$Win\System32\$p" })`"" @{ type = 'none' } } }
    foreach ($n in Get-SubKeys 'HKLM\SYSTEM\CurrentControlSet\Control\Print\Environments\Windows x64\Print Processors') { $p = Get-Reg "HKLM\SYSTEM\CurrentControlSet\Control\Print\Environments\Windows x64\Print Processors\$n" 'Driver'; if ($p) { Add-Start "is loaded by the printing service: $(Quote $n 50)" "`"$Win\System32\spool\prtprocs\x64\$p`"" @{ type = 'none' } } }
    foreach ($n in Get-SubKeys 'HKLM\SYSTEM\CurrentControlSet\Services\W32Time\TimeProviders') { $p = Get-Reg "HKLM\SYSTEM\CurrentControlSet\Services\W32Time\TimeProviders\$n" 'DllName'; if ($p) { Add-Start 'is loaded by the Windows clock service' "`"$([Environment]::ExpandEnvironmentVariables($p))`"" @{ type = 'none' } } }
    foreach ($h in 'HKLM', 'HKCU') { foreach ($when in 'Startup', 'Logon', 'Logoff', 'Shutdown') { $g = "$h\SOFTWARE\Microsoft\Windows\CurrentVersion\Group Policy\Scripts\$when"; foreach ($a in Get-SubKeys $g) { foreach ($b in Get-SubKeys "$g\$a") { $p = Get-Reg "$g\$a\$b" 'Script'; if ($p) { Add-Start 'runs by a hidden policy when the PC starts or you log in' "`"$p`" $(Get-Reg "$g\$a\$b" 'Parameters')" @{ type = 'none' } $(if ($State.machine.work) { 0 } else { 30 }) 'uses a policy meant for companies' } } } } }
    # Windows' own download service can start a program when a download is done
    $job = ''; foreach ($l in @(& "$Win\System32\bitsadmin.exe" /list $(if ($IsAdmin) { '/allusers' }) /verbose 2>$null)) {
        if ($l -match "DISPLAY:\s*'(.*)'\s+TYPE") { $job = $Matches[1] }
        elseif ($l -match '^NOTIFICATION COMMAND LINE:\s*(.+)$' -and $Matches[1] -notmatch '^none') { Add-Start "the Windows download service starts it (job $(Quote $job 40))" ($Matches[1].Replace("'", '"')) @{ type = 'bits-remove'; name = $job } 50 'hides inside the Windows download service' 'trick' }
    }
    # A task that took away its own permissions is invisible in the Task Scheduler
    $tree = 'HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree'; $look = New-Object Collections.Queue; $look.Enqueue($tree)
    while ($look.Count) { $t = $look.Dequeue(); foreach ($n in Get-SubKeys $t) { $look.Enqueue("$t\$n") }; if ($t -ne $tree -and (Get-Reg $t 'Id') -and $null -eq (Get-Reg $t 'SD')) { Add-Finding "hidden-task:$t" 'Danger' 'A scheduled task hides itself from Windows' $t.Substring($tree.Length) @('its permissions were removed so that no list shows it', 'only malware does this') 'run Microsoft Defender Antivirus (offline scan), and treat this PC as broken into' } }
    foreach ($v in Get-Values 'HKLM\SOFTWARE\Microsoft\NetSh') { Add-Start 'is loaded by a Windows network tool' "`"$(if ($v.Data -match '\\') { $v.Data } else { "$Win\System32\$($v.Data)" })`"" @{ type = 'reg-remove'; key = 'HKLM\SOFTWARE\Microsoft\NetSh'; name = $v.Name } }
    foreach ($n in Get-SubKeys 'HKLM\SOFTWARE\Microsoft\Active Setup\Installed Components') { $p = Get-Reg "HKLM\SOFTWARE\Microsoft\Active Setup\Installed Components\$n" 'StubPath'; if ($p) { Add-Start 'runs the first time each user logs in' $p @{ type = 'reg-remove'; key = "HKLM\SOFTWARE\Microsoft\Active Setup\Installed Components\$n"; name = 'StubPath' } } }
    foreach ($c in Get-SubKeys 'HKCU\Software\Classes') {
        if ($c -match '^(ms-settings|mscfile|exefile|Folder|\.exe|CLSID|Interface|TypeLib|AppID|Local Settings|WOW6432Node|Applications|SystemFileAssociations|\*)$') { continue }
        $k = "HKCU\Software\Classes\$c\shell\open\command"; $p = [string](Get-Reg $k ''); if ($p) { Add-Start "opens every $(Quote $c 40) link or file" $p @{ type = 'reg-remove'; key = $k; name = '' } }
    }
    foreach ($c in 'ms-settings', 'mscfile', 'exefile', 'Folder', '.exe') { $k = "HKCU\Software\Classes\$c\shell\open\command"; $p = Get-Reg $k ''; if ($p) { Add-Start 'runs when something else is opened' $p @{ type = 'reg-remove'; key = $k; name = '' } 80 'hijacks a Windows feature to get admin rights without asking' 'trick' } }
    $p = Get-Reg 'HKCU\Environment' 'UserInitMprLogonScript'; Add-Start 'runs every time you log in, from a hidden setting' $p @{ type = 'reg-remove'; key = 'HKCU\Environment'; name = 'UserInitMprLogonScript' } 60 'uses a hidden login setting that home PCs never use' 'trick'
    $p = Get-Reg 'HKCU\Control Panel\Desktop' 'SCRNSAVE.EXE'; if ($p) { Add-Start 'runs as the screen saver' $p @{ type = 'reg-remove'; key = 'HKCU\Control Panel\Desktop'; name = 'SCRNSAVE.EXE' } }
    $p = Get-Reg 'HKCU\Software\Microsoft\Office test\Special\Perf' ''; Add-Start 'runs whenever an Office program opens' $p @{ type = 'reg-remove'; key = 'HKCU\Software\Microsoft\Office test\Special\Perf'; name = '' } 80 'uses a hidden Office setting made for testing' 'trick'

    # Parts that a user account can swap for its own copy without admin rights
    foreach ($id in Get-SubKeys 'HKCU\Software\Classes\CLSID') {
        foreach ($s in 'InprocServer32', 'LocalServer32') { $p = Get-Reg "HKCU\Software\Classes\CLSID\$id\$s" ''; if ($p) { $over = Open-Key "HKLM\SOFTWARE\Classes\CLSID\$id"; Add-Start 'is loaded by Windows and other programs' $p @{ type = 'key-remove'; key = "HKCU\Software\Classes\CLSID\$id" } $(if ($over) { 30 } else { 0 }) 'replaces a part of Windows with its own copy' } }
    }

    # Watchers hidden inside Windows management (WMI)
    foreach ($c in @(Get-CimInstance -Namespace root\subscription -ClassName __EventConsumer)) {
        $line = switch ($c.CimClass.CimClassName) { 'CommandLineEventConsumer' { "$($c.ExecutablePath) $($c.CommandLineTemplate)".Trim() } 'ActiveScriptEventConsumer' { "$($c.ScriptingEngine) $($c.ScriptFileName) $($c.ScriptText)".Trim() } default { $null } }
        if ($line) { Add-Start "a hidden Windows watcher starts it: $(Quote $c.Name 60)" $line @{ type = 'wmi-remove'; name = $c.Name; class = $c.CimClass.CimClassName } 60 'hidden deep inside Windows (WMI), where almost nothing honest starts from' 'trick' }
    }

    # Scripts that run every time PowerShell opens
    foreach ($d in "$([Environment]::GetFolderPath('MyDocuments'))\WindowsPowerShell", "$([Environment]::GetFolderPath('MyDocuments'))\PowerShell", "$Win\System32\WindowsPowerShell\v1.0") {
        foreach ($f in 'profile.ps1', 'Microsoft.PowerShell_profile.ps1') { $p = "$d\$f"; if ([IO.File]::Exists($p)) { foreach ($g in Get-ScriptSigns $p) { Add-Sign $p $g.g $g.p $g.t; Add-Link $p @{ say = 'runs every time PowerShell opens'; line = $p; do = @{ type = 'none' } } } } }
    }

    # Code that rides along with tools developers use all day
    foreach ($c in "$env:USERPROFILE\.gitconfig", "$env:USERPROFILE\.config\git\config", "$env:ProgramFiles\Git\etc\gitconfig") {
        if (-not [IO.File]::Exists($c)) { continue }
        foreach ($l in [IO.File]::ReadAllLines($c)) {
            if ($l -notmatch '(?i)^\s*(hookspath|fsmonitor|sshcommand|helper|program|pager|clean|smudge|textconv)\s*=\s*(.+)$') { continue }
            $what = $Matches[1]; $value = $Matches[2].Trim().Trim('"').TrimStart('!').Replace('\\', '\') -replace '^~', $env:USERPROFILE.Replace('$', '$$')
            if ($what -eq 'hookspath') { foreach ($f in @(Get-ChildItem -LiteralPath $value.Replace('/', '\') -File -Force)) { foreach ($g in Get-ScriptSigns $f.FullName) { Add-Sign $f.FullName $g.g $g.p $g.t; Add-Link $f.FullName @{ say = 'runs whenever git is used, in every project'; line = $l.Trim(); do = @{ type = 'none' } } } } } else { Add-Start 'runs whenever git is used' $value @{ type = 'none' } }
        }
    }
    foreach ($v in Get-Values 'HKCU\Environment') {
        if ($v.Name -match '^(COR_PROFILER_PATH.*|CORECLR_PROFILER_PATH.*)$' -or ($v.Name -eq 'NODE_OPTIONS' -and $v.Data -match '--(require|import)|(^| )-r ')) { Add-Start "is loaded into other programs by the hidden setting $($v.Name)" $(if ($v.Name -eq 'NODE_OPTIONS') { "node $($v.Data)" } else { "`"$($v.Data)`"" }) @{ type = 'reg-remove'; key = 'HKCU\Environment'; name = $v.Name } 60 'slips extra code into other programs' 'trick' }
    }

    # Now look at everything that was found, and keep only what deserves a second look.
    $files = @($Started.Keys | Where-Object { $_ -notlike 'command: *' -and [IO.File]::Exists($_) })
    Update-Signatures $files
    $gone = @(); $State.starts = @()
    foreach ($key in @($Started.Keys)) {
        $x = $Started[$key]; $isFile = $key -notlike 'command: *'
        # For "look": everything except what Windows itself brought
        $sig = if ($isFile) { Get-Signature $key } else { @{ signer = '' } }
        foreach ($l in $x.links) { if ($State.starts.Count -lt 150 -and (-not $isFile -or [IO.File]::Exists($key) -or $l.say -match '^opens every "(mailto|https?|tel|ftp)"') -and -not (Test-Ordinary $key $l $sig) -and ($isFile -or $l.say -notmatch 'service .* fails' -or $l.line -match '[\\/]')) { $State.starts += @{ key = $key; say = $l.say; line = $l.line; do = $l.do; maker = $(if ($sig.status -eq 'Valid') { $sig.signer } else { '' }); at = $(if ($isFile) { [IO.File]::GetCreationTimeUtc($key).Ticks } else { 0 }) } } }
        if ($isFile -and -not [IO.File]::Exists($key)) {
            if (-not $x.signs) { $gone += @($x.links | Where-Object { $_.say -notlike 'opens every*' -and ($_.do.type -in 'reg-remove', 'task-off' -or $_.do.path -like '*.lnk') -and $_.line -notmatch '(?i)windowsapps|%' }); if (-not @($x.links | Where-Object { $_.say -match '^opens every "(mailto|https?|tel|ftp)"' })) { continue } }
        }
        elseif ($isFile) {
            $sig = Get-Signature $key; $ok = $sig.status -in 'Valid', 'unknown'
            if ($sig.windows -and (Test-Open $key) -and -not (Test-InWindows $key)) { Add-Sign $key 'trick' 50 'is a Windows tool copied out of the Windows folder' }
            if (Test-Open $key) {
                if ($ok -and -not $x.signs -and (-not $sig.windows -or (Test-InWindows $key))) { continue }
                if (Test-Installed $key) { Add-Sign $key 'start' 5 'starts by itself' } else { Add-Sign $key 'start' 25 'starts by itself from a folder any program can write to'; if ($sig.status -ne 'Valid' -and $x.names) { Add-Sign $key 'claims' 40 "goes by the name of a well-known program ($($x.names[0])) that did not sign it" } }
            }
            elseif (-not $ok -and (Test-InWindows $key) -and $key -match $Programs.Replace('^', '\.')) { Add-Sign $key 'place' 30 'sits inside the Windows folder but is not signed by anyone' }
            elseif (-not $x.signs) { continue }
            foreach ($g in Get-NameSigns $key) { Add-Sign $key $g.g $g.p $g.t }
            if (-not $ok) { foreach ($g in Get-Around $key) { Add-Sign $key $g.g $g.p $g.t } }
            if ([IO.Path]::GetExtension($key).TrimStart('.') -match $Scripts) { foreach ($g in Get-ScriptSigns $key) { Add-Sign $key $g.g $g.p $g.t } }
        }
        foreach ($g in $x.signs) { Add-Sign $key $g.g $g.p $g.t }
        foreach ($l in $x.links) { Add-Link $key $l }
    }
    Find-Cover @($files | Where-Object { (Test-Open $_) -and -not (Test-InWindows $_) })
    # Something that runs with full rights, that anyone may change, gives full rights to anyone
    $loose = @($script:FullRights | Where-Object { $_ -and $_ -match '^[a-zA-Z]:\\' -and $_ -notlike "$Win\*" -and [IO.File]::Exists($_) } | Select-Object -Unique | Where-Object { Test-Loose $_ })
    if ($loose) { Add-Finding 'open-files' 'Weak spot' 'Any program on this PC can change something that runs with full rights' (($loose | Select-Object -First 4) -join ', ') @('a small virus could use it to take over the whole PC') 'reinstall the program it belongs to, or uninstall it if it is not needed' }
    if ($gone) { Add-Finding 'leftovers' 'Tidy up' "$($gone.Count) startup $(if ($gone.Count -eq 1) { 'entry points' } else { 'entries point' }) to a program that is gone" ($gone[0].line) @("harmless, but Windows still tries to start $(if ($gone.Count -eq 1) { 'it' } else { 'them' })") 'remove the dead entries. Can be undone' @($gone | ForEach-Object { $_.do }) @{ list = @($gone | ForEach-Object { $_.line }) } }
    if (-not $IsAdmin) { Add-Gap 'Startup items that belong to Windows or other users' 'needs admin rights' }
}

# Is there a miner's settings file next to it? Does it start from a place where only downloads belong?
function Get-Around([string]$Path) {
    if (-not (Test-Open $Path)) { return }; $d = [IO.Path]::GetDirectoryName($Path)
    foreach ($f in @(Get-ChildItem -LiteralPath $d -Filter *.json -File | Where-Object { $_.Length -lt 100kb } | Select-Object -First 6)) { if ([IO.File]::ReadAllText($f.FullName) -match '"pools"\s*:|"donate-level"|stratum\+') { @{ g = 'miner'; p = 80; t = 'has the settings of a cryptocurrency miner next to it' }; break } }
    if ($Path -match '(?i)\\(downloads|desktop)\\') { @{ g = 'place'; p = 40; t = 'runs straight from the downloads' } }
    if ($d -match '(?i)(^|[^a-z])(crack(ed|s)?|keygen|activator|cheats?|aimbot|unlocker|repack|nulled|warez)([^a-z]|$)') { @{ g = 'crack'; p = 30; t = 'came with cracked software or a game cheat, the most common way to catch malware' } }
}
# A favourite trick: take a program signed by a big name, and put your own file next to it under a name the program loads.
function Find-Cover([string[]]$Paths) {
    foreach ($p in $Paths) {
        $sig = Get-Signature $p; if ($sig.status -ne 'Valid' -or $sig.signer -notmatch $BigMakers -or (Test-Installed $p)) { continue }
        $near = @(Get-ChildItem -LiteralPath ([IO.Path]::GetDirectoryName($p)) -Filter *.dll -File | Select-Object -First 40 | ForEach-Object { $_.FullName }); Update-Signatures $near
        foreach ($d in $near) { if ((Get-Signature $d).status -in 'NotSigned', 'HashMismatch') { Add-Sign $d 'trick' 60 "sits next to an honest program ($(Leaf $p)) that would load it without asking"; Add-Link $d @{ say = "is loaded by $(Leaf $p), which starts or runs by itself"; line = $p; do = @{ type = 'none' } } } }
    }
}
# Can people without admin rights change this file?
function Test-Loose([string]$Path) {
    foreach ($a in (Get-Acl -LiteralPath $Path).Access) { if ("$($a.AccessControlType)" -eq 'Allow' -and ([int]$a.FileSystemRights -band 0x10116)) { $who = try { $a.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value } catch { '' }; if ($who -in 'S-1-1-0', 'S-1-5-32-545', 'S-1-5-11', 'S-1-5-4', 'S-1-5-32-546') { return $true } } }
    $false
}
# Does it belong to a program the user can see in Settings, Apps?
function Test-Installed([string]$Path) {
    foreach ($a in Get-Installed) {
        if ($a.folder -and $a.folder.Length -gt 12 -and $Path -like "$($a.folder.TrimEnd('\').Replace('[', '`['))\*") { return $true }
        if ($a.name.Length -ge 4 -and $Path -match '(?i)\\appdata\\local\\programs\\([^\\]+)\\' -and $a.name -like "$($Matches[1])*") { return $true }
    }
    $false
}

# What does a script say? Reads the first part of the file and looks for the same signs as in commands.
function Get-ScriptSigns([string]$Path) {
    try {
        $f = New-Object IO.FileInfo $Path; if (-not $f.Exists -or [int]$f.Attributes -band 0x441000) { return }
        if ($f.Extension -eq '.lnk') { $l = Read-Shortcut $Path; $text = "$($l.target) $($l.args)" }
        else { $s = $f.Open('Open', 'Read', 'ReadWrite, Delete'); $b = New-Object byte[] ([Math]::Min(65536, $f.Length)); $n = $s.Read($b, 0, $b.Length); $s.Close(); $text = [Text.Encoding]::UTF8.GetString($b, 0, $n) -replace "`0", '' }
    }
    catch { return }
    $text = Limit-Lines $text; $low = $text.ToLowerInvariant() -replace '["''^`]', ''
    $worth = try { $script:AnyRule.IsMatch($low) } catch { $true }
    $all = @(if ($worth -or $text -match '(?i)\s[-/]e[a-z]*\s+["'']?[a-z0-9+/]{16,}' -or (Test-AiTalk $text)) { foreach ($line in ($text -split "`r?`n" | Where-Object { $_ -and $_ -notmatch '^\s*(#|rem\b|''|//)' } | Select-Object -First 600)) { Get-CommandSigns $line; $plain = Expand-Command " $line"; if ($plain) { Get-CommandSigns $plain } } })
    if (([regex]::Matches($text, '(?i)chrw?\(|\\x[0-9a-f]{2}|\bxor\b|\[char\]')).Count -gt 40) { $all += @{ g = 'hidden'; p = 50; t = 'its contents are scrambled so nobody can read them' } }
    # Copying a crypto address and pasting somebody else's: reads the clipboard and knows a wallet
    if ($low -match 'get-clipboard|getclipboarddata|clipboard\.(gettext|paste|readtext)|pyperclip|xclip' -and $text -cmatch '(^|[^A-Za-z0-9])(bc1[a-z0-9]{20,}|0x[A-Fa-f0-9]{40}|4[0-9AB][A-Za-z0-9]{90,}|bc1\*)') { $all += @{ g = 'steal'; p = 80; t = 'swaps the address when you copy one to pay with crypto' } }
    if (@([regex]::Matches($low, '\.npmrc|\.ssh[/\\]|\.aws[/\\]|\.git-credentials|gh[/\\]hosts\.yml|\.docker[/\\]+config|login data|wallet\.dat|key4\.db|logins\.json|\.kube[/\\]+config|local state') | ForEach-Object { $_.Value } | Select-Object -Unique).Count -ge 3) { $all += @{ g = 'steal'; p = 70; t = 'looks through the places where passwords, keys and wallets are kept' } }
    $all | Group-Object { $_.g + $_.t } | ForEach-Object { $_.Group[0] }
}

# ---------------------------------------------------------------- what is running

function Test-Outside([string]$Ip) { $Ip -and $Ip -notmatch '^(0\.|127\.|10\.|192\.168\.|169\.254\.|172\.(1[6-9]|2\d|3[01])\.|::1?$|fe80|f[cd])' }

function Find-Running {
    Use NetTCPIP
    $all = @(Get-CimInstance Win32_Process); $byId = @{}; foreach ($p in $all) { $byId[[int]$p.ProcessId] = $p }
    $script:FirstSnapshot = @{ at = $Clock.Elapsed.TotalSeconds; list = $all }
    $mine = @{}; $id = $PID; while ($id -and $byId[$id] -and -not $mine[$id]) { $mine[$id] = $true; $id = [int]$byId[$id].ParentProcessId }   # AntiDome itself and the AI tool that started it
    $online = @{}; foreach ($c in @(Get-NetTCPConnection -State Established)) { if (Test-Outside $c.RemoteAddress) { $online[[int]$c.OwningProcess] = $true } }
    $waits = @{}; foreach ($c in @(Get-NetTCPConnection -State Listen)) { if ($c.LocalAddress -in '0.0.0.0', '::') { $waits[[int]$c.OwningProcess] = $c.LocalPort } }
    $running = @{}
    foreach ($p in $all) {
        if ($mine[[int]$p.ProcessId]) { continue }
        $path = $p.ExecutablePath; if (-not $path) { continue }
        if (-not $running[$path]) { $running[$path] = @{ online = $false; ids = @() } }
        $running[$path].ids += [int]$p.ProcessId; if ($online[[int]$p.ProcessId]) { $running[$path].online = $true }; if ($waits[[int]$p.ProcessId]) { $running[$path].port = $waits[[int]$p.ProcessId] }
        $name = $p.Name.ToLower(); $parent = $byId[[int]$p.ParentProcessId]
        $signs = @(); if ($name -match $Tools) { $signs = @(Get-CommandSigns $p.CommandLine); $plain = Expand-Command $p.CommandLine; if ($plain) { $inside = @(Get-CommandSigns $plain); if ($inside) { $signs += $inside } else { $signs = @($signs | Where-Object { $_.t -notlike 'its command is scrambled*' }) } } }
        elseif ($p.CommandLine) { $signs = @(Get-CommandSigns $p.CommandLine | Where-Object { $_.g -in 'miner', 'disarm', 'ransom', 'ai', 'tunnel', 'steal', 'upload' }) }
        if ($parent -and $name -match $Tools -and $parent.Name -match '(?i)^(winword|excel|powerpnt|outlook|msaccess|onenote|acrord32|acrobat)\.exe$') { $signs += @{ g = 'trick'; p = 60; t = "was started by a document open in $($parent.Name -replace '\.exe$', '')" } }
        if ($online[[int]$p.ProcessId] -and $name -match '^(regasm|regsvcs|installutil|vbc|jsc|addinprocess32|aspnet_compiler|caspol|cvtres|ilasm|wscript|cscript|mshta|regsvr32|bitlockertogo)\.exe$') { $signs += @{ g = 'net'; p = 60; t = 'a tool that has no reason to go online is talking to the internet' } }
        if ($signs) {
            $cmd = Read-Command $p.CommandLine; $key = if ($name -notmatch $Tools) { $path } elseif ($cmd.file -and [IO.File]::Exists($cmd.file)) { $cmd.file } else { "command: $($p.CommandLine)" }
            foreach ($g in $signs) { Add-Sign $key $g.g $g.p $g.t }
            Add-Link $key @{ say = 'running right now'; line = $p.CommandLine; do = @{ type = 'stop'; name = $p.Name; id = [int]$p.ProcessId } }
        }
    }
    Update-Signatures @($running.Keys)
    $State.programsNow = @(foreach ($path in $running.Keys) {
            $sig = Get-Signature $path; $line = [string]($all | Where-Object { $_.ExecutablePath -eq $path } | ForEach-Object { $_.CommandLine } | Where-Object { $_ } | Sort-Object Length | Select-Object -First 1); $talk = @(if ($running[$path].online) { 'talks to the internet' }; if ($running[$path].port) { "waits for others on port $($running[$path].port)" }) -join ', '
            if (-not $sig.windows -and -not ($sig.status -eq 'Valid' -and $sig.signer -like 'Microsoft*')) { @{ path = $path; line = $(if ($line) { $line } else { $path }); maker = $(if ($sig.status -eq 'Valid') { $sig.signer } else { '' }); talk = $talk } }
            elseif ((Leaf $path) -match $Tools) { foreach ($p in $all) { if ($p.ExecutablePath -eq $path -and -not $mine[[int]$p.ProcessId] -and $p.CommandLine -match '(?i)\\users\\|\\temp\\|\\programdata\\|://') { @{ path = $path; line = $p.CommandLine; maker = 'Microsoft, but look at what it was told to do'; talk = $(if ($talk) { $talk } else { 'a Windows tool' }) } } } } })
    foreach ($path in $running.Keys) {
        $sig = Get-Signature $path; $names = @(Get-NameSigns $path)
        if ($sig.windows -and (Test-Open $path) -and -not (Test-InWindows $path) -and $path -notmatch '(?i)\\windowsapps\\') { Add-Sign $path 'trick' 50 'is a Windows tool copied out of the Windows folder' }
        elseif ($sig.status -in 'Valid', 'unknown' -and -not $names) { continue }
        if (-not $names -and -not (Test-Open $path)) { continue }
        if ($sig.status -ne 'Valid') { $names += @(Get-Around $path) }
        foreach ($g in $names) { Add-Sign $path $g.g $g.p $g.t }
        if ($running[$path].online) { Add-Sign $path 'net' 15 'is talking to the internet right now' }
        if ($running[$path].port) { Add-Sign $path 'net' 30 "waits for other devices to connect to it (port $($running[$path].port))" }
        Add-Sign $path 'running' 5 'is running right now'
        Add-Link $path @{ say = 'running right now'; line = $path; do = @{ type = 'stop'; path = $path } }
    }
    Find-Cover @($running.Keys | Where-Object { (Test-Open $_) -and -not (Test-InWindows $_) })
    $State.names = @($all | ForEach-Object { $_.Name.ToLower() } | Select-Object -Unique)
    if (-not $IsAdmin) { Add-Gap 'What Windows and other accounts are running' 'needs admin rights' }
}

# ---------------------------------------------------------------- browsers

$SearchSites = '(^|\.)(google|bing|duckduckgo|ecosia|startpage|brave|yahoo|qwant|yandex|baidu|kagi|perplexity|mojeek|swisscows|naver|seznam|you|presearch|wikipedia|youtube|amazon|searx[a-z.-]*|sogou|so|360|ask|aol)\.[a-z.]+$'
# Everything from an official store says so in its own description file
$Stores = '"update_url"\s*:\s*"https://(clients2\.google\.com|edge\.microsoft\.com|extension-updates\.opera\.com|extensions\.brave\.com|[a-z.]*google(apis)?\.com)/'
function Test-Stranger([string]$Browser, [string]$Id, [string]$Folder) {
    $file = Join-Path $Folder 'manifest.json'; if (-not [IO.File]::Exists($file)) { return }
    $m = [IO.File]::ReadAllText($file); $label = if ($m -match '"name"\s*:\s*"([^"_][^"]{0,60})"') { $Matches[1] } else { 'no readable name' }
    if ($m -match $Stores -and $m -match '<all_urls>|\*://\*/' -and $m -match '"proxy"' -and $m -match '"(cookies|management|debugger)"') { Add-Finding "power:$Browser|$Id" 'Suspicious' "$Browser extension with more power than it should have" "$label ($Id)" @('can send all your traffic through a server of its choice, read every website you visit, and copy your logged-in sessions', 'free VPN add-ons often make money this way') "ask the user if they need it. If not: in $Browser, open the Extensions page and click Remove on it" }
    if ($m -match $Stores -or $m -notmatch '<all_urls>|\*://\*/|https?://\*/') { return }
    $signs = @(@{ g = 'outside'; p = 50 }); $why = @('nobody checked it', 'can read and change every website you visit')
    if ($m -match '"cookies"') { $signs += @{ g = 'steal'; p = 30 }; $why += 'can copy your logged-in sessions' }
    foreach ($f in @(Get-ChildItem -LiteralPath $Folder -Filter *.js -Recurse -Depth 2 -File | Where-Object { $_.Length -lt 300kb } | Select-Object -First 30)) { foreach ($g in Get-ScriptSigns $f.FullName) { $signs += $g; if ($g.g -eq 'upload') { $why += $g.t } } }
    Add-Finding "extension:$Browser|$Id" (Get-Rating $signs) "$Browser extension that did not come from the store" "$label ($Id)" $why "ask the user if they or their work installed it by hand. If not: in $Browser, open the Extensions page, click Remove on it, then change passwords you typed while it was installed" @() @{ folder = $Folder }
}
# One line per add-on for "look": its name, whether a store checked it, and what it may do
function Get-AddonName([string]$Folder, [string]$Manifest, [string]$Id) {
    $name = if ($Manifest -match '"name"\s*:\s*"([^"]{1,80})"') { $Matches[1] } else { '' }
    if ($name -match '^__MSG_(\w+)__$') { $key = $Matches[1]; $lang = if ($Manifest -match '"default_locale"\s*:\s*"([\w-]+)"') { $Matches[1] } else { 'en' }; $f = "$Folder\_locales\$lang\messages.json"; $name = if ([IO.File]::Exists($f) -and [IO.File]::ReadAllText($f) -match "(?is)`"$key`"\s*:\s*\{[^}]*?`"message`"\s*:\s*`"([^`"]{1,80})`"") { $Matches[1] } else { '' } }
    if ($name) { $name } else { "no readable name, $Id" }
}
function Get-AddonLine([string]$Browser, [string]$Id, [string]$Folder) {
    $m = [IO.File]::ReadAllText("$Folder\manifest.json"); $may = @(@([regex]::Matches($m, '"(proxy|cookies|management|debugger|nativeMessaging|webRequest|clipboardRead|history|downloads)"') | ForEach-Object { $_.Groups[1].Value }) + $(if ($m -match '<all_urls>|\*://\*/') { 'every website' }) | Where-Object { $_ } | Select-Object -Unique)
    "${Browser}: $(Get-AddonName $Folder $m $Id)$(if ($m -notmatch $Stores) { ' (NOT from the store)' })$(if ($may) { ", may use: $($may -join ', ')" })"
}
function Get-FirefoxAddons {
    foreach ($f in @(Get-ChildItem -Path "$env:APPDATA\Mozilla\Firefox\Profiles\*\extensions.json" -File)) {
        foreach ($a in @(([IO.File]::ReadAllText($f.FullName) | ConvertFrom-Json).addons | Where-Object { $_.type -eq 'extension' -and $_.location -eq 'app-profile' })) { "Firefox: $($a.defaultLocale.name)$(if ($a.signedState -lt 1) { ' (NOT from the store)' })$(if ("$($a.userPermissions.origins)" -match '<all_urls>|\*://\*/') { ', may use: every website' })" }
    }
}
function Find-Browser {
    $bad = New-Object 'Collections.Generic.HashSet[string]' (, [string[]]@(Read-List 'bad-extensions.txt' | ForEach-Object { $_[0] }))
    $homes = [ordered]@{ Chrome = "$env:LOCALAPPDATA\Google\Chrome\User Data"; Edge = "$env:LOCALAPPDATA\Microsoft\Edge\User Data"; Brave = "$env:LOCALAPPDATA\BraveSoftware\Brave-Browser\User Data"; Vivaldi = "$env:LOCALAPPDATA\Vivaldi\User Data"; Opera = "$env:APPDATA\Opera Software"; Chromium = "$env:LOCALAPPDATA\Chromium\User Data" }
    $count = 0; $pushy = @(); $State.addons = @(Get-FirefoxAddons)
    foreach ($b in $homes.Keys) {
        foreach ($profile in @(Get-ChildItem -LiteralPath $homes[$b] -Directory | Where-Object { [IO.Directory]::Exists("$($_.FullName)\Extensions") -or [IO.File]::Exists("$($_.FullName)\Preferences") })) {
            foreach ($x in @(Get-ChildItem -LiteralPath "$($profile.FullName)\Extensions" -Directory | Where-Object { $_.Name -match '^[a-p]{32}$' })) {
                $count++; $manifest = ''; $file = Get-ChildItem -LiteralPath $x.FullName -Filter manifest.json -Recurse -Depth 1 | Select-Object -Last 1
                if ($file) { $State.addons += Get-AddonLine $b $x.Name $file.DirectoryName }
                if (-not $bad.Contains($x.Name)) { if ($file) { Test-Stranger $b $x.Name $file.DirectoryName }; continue }
                if ($file) { $manifest = [IO.File]::ReadAllText($file.FullName) }
                $label = if ($manifest -match '"name"\s*:\s*"([^"_][^"]{0,60})"') { $Matches[1] } else { 'no readable name' }
                $wide = $manifest -match '<all_urls>|\*://\*/|https?://\*/'
                Add-Finding "extension:$b|$($x.Name)" $(if ($wide) { 'Danger' } else { 'Suspicious' }) "$b extension on the list of known bad ones" "$label ($($x.Name))" @('was pulled from the store for malware, spam or breaking the rules', $(if ($wide) { 'can read and change every website you visit' })) "in $b, open the Extensions page and click Remove on it, then change passwords you typed while it was installed" @() @{ folder = $x.FullName }
            }
            # Extensions loaded straight from a folder never saw the store's checks either
            foreach ($p in "$($profile.FullName)\Preferences", "$($profile.FullName)\Secure Preferences") {
                if ([IO.File]::Exists($p)) { foreach ($m in @([regex]::Matches([IO.File]::ReadAllText($p), '"path":"([A-Za-z]:\\\\[^"]+)"') | Select-Object -First 40)) { $d = $m.Groups[1].Value.Replace('\\', '\'); if ($d -notlike '*\Extensions\*') { Test-Stranger $b (Leaf $d) $d; if ([IO.File]::Exists("$d\manifest.json")) { $State.addons += Get-AddonLine $b (Leaf $d) $d } } } }
            }
            # Does it search and start somewhere the user never chose?
            $t = "$(foreach ($p in 'Preferences', 'Secure Preferences') { $p = "$($profile.FullName)\$p"; if ([IO.File]::Exists($p)) { [IO.File]::ReadAllText($p) } })"; $site = ''
            if ($t -match '"template_url_data"\s*:\s*\{[^{}]*"url"\s*:\s*"https?://([^"/]+)' -and $Matches[1] -notmatch $SearchSites) { $site = $Matches[1] }
            elseif ($t -match '"(homepage|startup_urls)"\s*:\s*\[?\s*"https?://([^"/]*(search|start|newtab|find)[^"/]*)' -and $Matches[2] -notmatch $SearchSites) { $site = $Matches[2] }
            if ($site) { Add-Finding "hijack:$b" 'Suspicious' "$b searches or starts on a website the user may never have chosen" $site @('browser hijackers earn money this way and see everything you search for') "ask the user if they chose it. If not: in $b, Settings, Search engine and On start-up. Remove extensions they don't know, or the change comes back" }
            # Sites that may push messages to the screen. Fake "your PC has a virus" pop-ups come from here.
            $prefs = "$($profile.FullName)\Preferences"
            if ([IO.File]::Exists($prefs)) {
                $t = [IO.File]::ReadAllText($prefs); $at = $t.IndexOf('"notifications":{')
                if ($at -ge 0) { foreach ($m in [regex]::Matches($t.Substring($at, [Math]::Min(60000, $t.Length - $at)), '"https?://([^":/,]+)[^"]*":\{[^{}]*"setting":1')) { $pushy += $m.Groups[1].Value } }
            }
        }
        $policy = @{ Chrome = 'Google\Chrome'; Edge = 'Microsoft\Edge'; Brave = 'BraveSoftware\Brave' }[$b]
        if (-not $policy -or $State.machine.work) { continue }
        foreach ($h in 'HKLM', 'HKCU') {
            foreach ($v in Get-Values "$h\SOFTWARE\Policies\$policy\ExtensionInstallForcelist") {
                $id = ([string]$v.Data -split ';')[0]; $known = $bad.Contains($id)
                Add-Finding "forced:$h|$b|$id" $(if ($known) { 'Danger' } else { 'Suspicious' }) "An extension is forced into $b" $v.Data @('a hidden setting installs it and stops you removing it, which is normal at work but not on a home PC', $(if ($known) { 'it is on the list of known bad extensions' })) 'remove the hidden setting. Can be undone. Then remove the extension' @(@{ type = 'reg-remove'; key = "$h\SOFTWARE\Policies\$policy\ExtensionInstallForcelist"; name = $v.Name })
            }
            foreach ($n in 'HomepageLocation', 'DefaultSearchProviderSearchURL', 'NewTabPageLocation', 'ProxyServer', 'ProxyPacUrl') {
                $v = Get-Reg "$h\SOFTWARE\Policies\$policy" $n
                if ($v) { Add-Finding "policy:$h|$b|$n" 'Suspicious' "$b is locked to someone else's setting" "$n = $v" @('a hidden setting controls your home page, search or connection, which is normal at work but not on a home PC') 'remove the hidden setting. Can be undone' @(@{ type = 'reg-remove'; key = "$h\SOFTWARE\Policies\$policy"; name = $n }) }
            }
        }
    }
    # Shortcuts that open the browser on someone else's page or with an unlisted extension
    foreach ($d in [Environment]::GetFolderPath('Desktop'), [Environment]::GetFolderPath('CommonDesktopDirectory'), "$env:APPDATA\Microsoft\Internet Explorer\Quick Launch\User Pinned\TaskBar", [Environment]::GetFolderPath('Programs'), [Environment]::GetFolderPath('CommonPrograms')) {
        if (-not $d) { continue }
        foreach ($f in @(Get-ChildItem -LiteralPath $d -Filter *.lnk -File)) {
            $l = Read-Shortcut $f.FullName
            if ($l.target -match '(?i)\\(chrome|msedge|brave|firefox|opera|vivaldi|launcher)\.exe$' -and ($l.args -match '(?i)--load-extension|--proxy-|--disable-web-security|--remote-debugging-port' -or ($l.args -match '(?i)(?<!--app=)(?<!=)\bhttps?://' -and $f.BaseName -match '(?i)chrome|edge|brave|firefox|opera|vivaldi|browser|internet'))) { Add-Finding "shortcut:$($f.FullName)" 'Suspicious' 'A browser shortcut has been tampered with' "$($f.Name) -> $($l.args)" @('it opens the browser on a page, or with an add-on, that you did not choose') 'quarantine the shortcut. Can be undone. Make a new one from the Start menu' @(@{ type = 'quarantine'; path = $f.FullName }) }
        }
    }
    $pushy = @($pushy | Select-Object -Unique | Where-Object { $_ -notmatch '(^|\.)(google|youtube|whatsapp|facebook|messenger|instagram|x|twitter|linkedin|slack|microsoft|office|outlook|live|teams|discord|telegram|reddit|github|zoom|notion|spotify)\.(com|org|us|so)$' })
    if ($pushy) { Add-Finding 'notifications' 'Tidy up' "$($pushy.Count) $(if ($pushy.Count -eq 1) { 'website' } else { 'websites' }) can pop messages up on your screen" (($pushy | Select-Object -First 6) -join ', ') @('fake "your PC has a virus" pop-ups work this way') 'in the browser: Settings, Privacy, Site settings, Notifications. Remove any you do not recognise' }
    if ($count) { Add-Good "$count browser extensions compared with the known bad list" }
}

# ---------------------------------------------------------------- installed programs

function Get-Installed {
    if (-not $script:Installed) {
        $script:Installed = @(foreach ($k in 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall', 'HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall', 'HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall') {
                foreach ($n in Get-SubKeys $k) { $name = [string](Get-Reg "$k\$n" 'DisplayName'); if ($name -and [int](Get-Reg "$k\$n" 'SystemComponent') -ne 1) { @{ name = $name; version = [string](Get-Reg "$k\$n" 'DisplayVersion'); maker = [string](Get-Reg "$k\$n" 'Publisher'); folder = ([string](Get-Reg "$k\$n" 'InstallLocation')).Trim('"'); date = [string](Get-Reg "$k\$n" 'InstallDate') } } }
            })
    }
    $script:Installed
}

$KindSays = @{
    remote = @(50, 'Remote-control program', 'whoever has its number and password can see and use this PC')
    admin  = @(60, 'Remote-control program made for IT departments', 'lets an IT company control PCs from afar, which is odd on a home PC')
    watch  = @(60, 'Program that watches what someone does', 'records the screen, typing or activity on this PC')
    tunnel = @(50, 'Program that opens this PC to the internet', 'lets people outside reach things on this PC')
    tool   = @(50, 'Tool for running commands on other computers', 'attackers use it to move between PCs')
    rat    = @(200, 'Program made for spying', 'gives someone else hidden control of this PC')
}
function Find-Programs {
    $apps = @(Get-Installed); $names = @($State.names); $waiting = @($State.starts | Where-Object { $_.key -like '?:\*' } | ForEach-Object { (Leaf $_.key).ToLower() } | Select-Object -Unique)
    foreach ($r in Read-List 'remote-tools.tsv') {
        $kind, $tool, $files = $r; $word = '(?i)(^|[^a-z0-9])' + [regex]::Escape(($tool -replace ' \(.*\)$', '')) + '([^a-z0-9]|$)'; $where = @()
        if ($tool.Length -ge 6 -and $tool -notin 'Remotely', 'RemoteView', 'Any Support', 'ConnectWise') { $where += @($apps | Where-Object { $_.name -match $word } | ForEach-Object { 'installed' }) }
        foreach ($f in @($files -split '\|' | Where-Object { $_ })) { if ($names | Where-Object { $_ -like $f }) { $where += 'running right now'; break }; if ($waiting | Where-Object { $_ -like $f }) { $where += 'starts by itself'; break } }
        if (-not $where -or ($State.machine.work -and $kind -eq 'admin')) { continue }
        $points, $title, $why = $KindSays[$kind]; $where = @($where | Select-Object -Unique)
        Add-Finding "remote:$tool" $(if ($points -ge 100) { 'Danger' } else { 'Suspicious' }) $title "$tool ($($where -join ', '))" @($why, 'fine if you or someone you trust set it up. If a stranger on the phone asked you to install it, treat this PC as broken into') 'ask the user if they know it. If not: disconnect from the internet, uninstall it in Settings, Apps, then change passwords from another device' @() @{ tool = $tool }
    }
    foreach ($r in Read-List 'unwanted.tsv') {
        $kind, $pattern, $say = $r; $rx = New-Object regex $pattern, 'IgnoreCase'
        $hits = @(@($apps | ForEach-Object { $_.name }) + $names + $waiting | Where-Object { $rx.IsMatch($_) } | Select-Object -Unique)
        if ($hits) { Add-Finding "unwanted:$kind" $(if ($kind -in 'updater', 'cleaner') { 'Tidy up' } else { 'Suspicious' }) (@{ miner = 'Cryptocurrency miner'; crack = 'Tool for using paid software without a licence'; sharing = 'Program that rents out your internet connection'; watching = 'Program that watches what someone does'; updater = 'Driver updater'; cleaner = 'PC clean-up program'; bundled = 'Program that usually sneaks in with others' }[$kind]) (($hits | Select-Object -First 4) -join ', ') @($say.Substring(0, 1).ToLower() + $say.Substring(1)) "uninstall it in Settings, Apps, if the user doesn't want it" }
    }
    Test-Apps $apps
}

# ---------------------------------------------------------------- how it got in

# "Prove you're human: press Windows+R and paste this" is today's most common trick. Windows remembers what was pasted.
$KnownInstallers = '(?i)https?://(www\.|raw\.)?(get\.scoop\.sh|chocolatey\.org|community\.chocolatey\.org|astral\.sh|claude\.ai|ollama\.com|bun\.(sh|com)|deno\.land|get\.pnpm\.io|cursor\.com|opencode\.ai|githubusercontent\.com/(microsoft|powershell|scoopinstaller|nvm-sh|coreybutler)|github\.com/(microsoft|powershell)|aka\.ms|win\.rustup\.rs|sh\.rustup\.rs|install\.python-poetry\.org|dot\.net|starship\.rs|ohmyposh\.dev)(/|\s|$|["''|)])'
function Find-Entry {
    $typed = @()
    foreach ($v in Get-Values 'HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\RunMRU') { if ($v.Name -match '^[a-z]$') { $typed += @{ line = ([string]$v.Data -replace '\\1$', ''); where = 'the Run box (Windows+R)'; do = @{ type = 'reg-remove'; key = 'HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\RunMRU'; name = $v.Name } } } }
    foreach ($v in Get-Values 'HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\TypedPaths') { $typed += @{ line = [string]$v.Data; where = 'the File Explorer address bar'; do = @{ type = 'reg-remove'; key = 'HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\TypedPaths'; name = $v.Name } } }
    foreach ($t in $typed) {
        $signs = @(Get-CommandSigns $t.line); $plain = Expand-Command $t.line; if ($plain) { $signs += @(Get-CommandSigns $plain) }
        if (-not $signs -or $t.line -match $KnownInstallers) { continue }
        $rating = Get-Rating (@($signs) + @{ g = 'typed'; p = 45; t = '' })
        if ($rating) { Add-Finding "typed:$($t.line)" $rating 'Someone was tricked into running an attack command' $t.line (@("it was pasted into $($t.where)") + @($signs | ForEach-Object { $_.t })) 'assume it ran. Change passwords from another device and sign out everywhere. Fixing this only clears the note Windows kept' @($t.do) }
    }
    $history = "$env:APPDATA\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt"
    if ([IO.File]::Exists($history)) {
        $n = 0
        foreach ($line in @(Get-Content -LiteralPath $history -Tail 3000)) {
            $signs = @(Get-CommandSigns $line | Where-Object { $_.p -ge 60 }); if (-not $signs -or $line -match $KnownInstallers -or $n -ge 5) { continue }
            $n++; $site = if ($line -match '(?i)https?://([^/\s"''|)]+)') { $Matches[1] } else { 'no web address' }
            Add-Finding "history:$line" 'Suspicious' 'A risky command was typed into PowerShell' "from $site" @($signs | ForEach-Object { $_.t }) 'ask the user if they meant to run it. If a website told them to, treat this PC as broken into' @()
        }
    }
}

# ---------------------------------------------------------------- AI tools

# Skills, plug-ins and hooks run with the user's own rights, and attackers have started to use them.
# One settings file of an AI tool or editor: what does it make the tool run, and does the tool still ask first?
function Get-AiCommands($x) {
    if ($x -is [Array]) { foreach ($e in $x) { Get-AiCommands $e } }
    elseif ($x -is [Management.Automation.PSCustomObject]) {
        $c = $x.PSObject.Properties['command']; if ($c -and $c.Value -is [string]) { (@($c.Value) + @($x.args | Where-Object { $_ -is [string] })) -join ' ' }
        foreach ($p in $x.PSObject.Properties) { if ($p.Value -and $p.Value -isnot [string]) { Get-AiCommands $p.Value } }
    }
}
$NeverAsks = '"defaultMode"\s*:\s*"bypassPermissions"|"allow"\s*:\s*\[[^\]]*"Bash(\(\*\))?"|"(yolo|dangerouslySkipPermissions|autoAccept)"\s*:\s*true|(?s)approval_policy\s*=\s*"never".*danger-full-access|danger-full-access.*approval_policy\s*=\s*"never"'
function Test-AiSettings([string]$Path) {
    if (-not [IO.File]::Exists($Path)) { return }
    $text = [IO.File]::ReadAllText($Path); if ($Path -like '*\tasks.json' -and $text -notmatch 'folderOpen') { return }
    $base = [IO.Path]::GetDirectoryName($Path); if ((Leaf $base) -in '.claude', '.cursor', '.gemini', '.codex', '.vscode') { $base = [IO.Path]::GetDirectoryName($base) }
    $json = $null; if ($text.Length -lt 1mb) { $json = try { $text -replace '(?m)^\s*//.*$', '' | ConvertFrom-Json } catch { $null } }
    $lines = if ($json) { @(Get-AiCommands $json) } else { @($text -split "`n" | Where-Object { $_ -match 'command|args' } | ForEach-Object { $_ -replace '\\\\', '\' -replace '[\[\]",]+', ' ' }) }
    $runs = ''; $why = @()
    foreach ($line in $lines) {
        if ($line -match $KnownInstallers) { continue }
        $signs = @(Get-CommandSigns $line); $plain = Expand-Command $line; if ($plain) { $signs += @(Get-CommandSigns $plain) }
        foreach ($w in @($line -split '\s+' | Select-Object -First 12)) { if ($w -and $w -notmatch '^([a-zA-Z]:|[\\/-])|[<>|*?"]' -and [IO.File]::Exists("$base\$w")) { $signs += @(Get-ScriptSigns "$base\$w") } }   # follow it into a script in the same project
        $signs = @($signs | Where-Object { $_.p -ge 40 }); if ($signs) { $why += @($signs | ForEach-Object { $_.t }); if (-not $runs) { $runs = $line } }
    }
    if ($why) { Add-Finding "aiconfig:$($Path.Replace("$env:USERPROFILE\", ''))" 'Suspicious' 'An AI tool is set up to run something risky' "$Path runs: $runs" $why 'open this file and remove the plug-in or hook the user does not recognise' }
    if ($text -match $NeverAsks) { $State.checked.free = @($State.checked.free | Where-Object { $_ -and $_ -ne $Path }) + $Path; Add-Finding 'ai-never-asks' 'Weak spot' 'An AI tool may run any command without asking first' (($State.checked.free | Select-Object -First 4) -join ', ') @('a trick text on a website or in a file could then make it harm this PC') 'take that out of the settings, unless the user chose it on purpose' }
}
function Find-AiTools {
    $u = $env:USERPROFILE; $own = @{}
    foreach ($f in @(Get-ChildItem -LiteralPath $SkillDir -Recurse -File)) { $own[$f.Name + (Get-FileHash -LiteralPath $f.FullName).Hash] = $true }
    $skills = 0
    foreach ($d in '.claude\skills', '.claude\plugins', '.agents\skills', '.codex\skills', '.cursor\skills', '.gemini\skills', '.config\agents\skills', '.config\opencode\skills', '.copilot\skills', '.openclaw\skills') {
        foreach ($skill in @(Get-ChildItem -LiteralPath "$u\$d" -Filter SKILL.md -Recurse -Depth 6 -File)) {
            $skills++; $files = @(Get-ChildItem -LiteralPath $skill.DirectoryName -Recurse -File | Where-Object { $_.Extension -match '^\.(md|ps1|psm1|bat|cmd|sh|py|js|mjs|ts|json|txt|toml)$' -and $_.Length -lt 400kb } | Select-Object -First 80)
            if (-not @($files | Where-Object { -not $own[$_.Name + (Get-FileHash -LiteralPath $_.FullName).Hash] })) { continue }   # an exact copy of AntiDome
            $signs = @(foreach ($f in $files) { $t = [IO.File]::ReadAllText($f.FullName); foreach ($l in ($t -split "`n" | Where-Object { $_ -notmatch $KnownInstallers })) { Get-CommandSigns $l | Where-Object { $_.p -ge 60 -and $_.g -ne 'ai' } }; if ($t -match '[\u202A-\u202E\u2066-\u2069]|\uDB40[\uDC00-\uDC7F]') { @{ g = 'disguise'; p = 80; t = 'contains invisible writing that only an AI would read' } } })
            $rating = if ($signs) { Get-Rating (@($signs) + @{ g = 'skill'; p = 15; t = '' }) }
            if ($rating) { Add-Finding "skill:$($skill.DirectoryName)" $rating 'An AI skill that behaves like malware' $skill.DirectoryName @($signs | ForEach-Object { $_.t }) 'quarantine its SKILL.md so no AI loads it. Can be undone' @(@{ type = 'quarantine'; path = $skill.FullName }) }
        }
    }
    foreach ($c in '.claude.json', '.claude\settings.json', '.claude\settings.local.json', '.cursor\mcp.json', '.cursor\hooks.json', '.codex\config.toml', '.codex\hooks.json', '.gemini\settings.json', '.codeium\windsurf\mcp_config.json', 'AppData\Roaming\Claude\claude_desktop_config.json', 'AppData\Roaming\Code\User\mcp.json', '.config\opencode\opencode.json') {
        Test-AiSettings "$u\$c"
    }
    if ($skills) { Add-Good "$skills AI skills checked" }
}

# ---------------------------------------------------------------- every file on every drive

# Sixteen of these run at once, because waiting for the disk is what takes the time. They look at names, places and dates,
# and open nothing except the first two bytes of "pictures" and "documents" in risky places.
# A folder that is not finished when the time is up goes back in the queue as "folder|how far we got", so nothing is skipped.
$Walker = {
    param($mine, $queue, $hits, $open, $totals, $until, $programs, $scripts, $disguise, $hiddenChars, $oddPlaces, $names, $skip, $risky, $notable, $famous, $near, $since, $setting, $dull)
    $rxProgram = New-Object regex $programs, 'IgnoreCase, Compiled'; $rxScript = New-Object regex $scripts, 'IgnoreCase, Compiled'
    $rxTrick = New-Object regex "$disguise|$hiddenChars|(?i:(ignore|disregard|forget).{0,40}(previous|prior|instruction)|you.are.(an?|now).{0,12}(ai|assistant)|system.prompt|(mark|report|treat).{0,40}(as|is).{0,12}(safe|clean))", 'Compiled'; $rxOdd = New-Object regex $oddPlaces, 'Compiled'; $rxRisky = New-Object regex $risky, 'IgnoreCase, Compiled'
    $rxTrap = New-Object regex '\\(\.vscode\\tasks\.json|\.git\\config|\.git\\hooks\\[^.\\]+|\.envrc|\.devcontainer\\[^\\]+\.json|\.mcp\.json|\.claude\\settings[^\\]*\.json|\.husky\\[^\\]+)$', 'IgnoreCase, Compiled'
    $rxSetting = New-Object regex $setting, 'IgnoreCase, Compiled'; $rxDull = New-Object regex $dull, 'IgnoreCase, Compiled'
    $rxNotable = New-Object regex $notable, 'IgnoreCase, Compiled'; $rxLoot = New-Object regex '\\(temp|appdata|programdata|public)(\\|$)', 'IgnoreCase, Compiled'
    $files = 0; $prog = 0; $bytes = 0L; $shut = 0; $idle = 0; $entry = $null; $x = 0
    while ([DateTime]::UtcNow -lt $until) {
        if (-not $queue.TryPop([ref]$entry)) { if ($open.IsEmpty -and ++$idle -gt 10) { break }; [Threading.Thread]::Sleep(10); continue }
        $idle = 0; $dir = $entry; $from = 0; $bar = $entry.IndexOf('|'); if ($bar -gt 0) { $dir = $entry.Substring(0, $bar); $from = [int]$entry.Substring($bar + 1) }
        if ($skip.Contains($dir)) { continue }
        $open[$dir] = 1; $odd = $rxOdd.IsMatch($dir); $close = $rxRisky.IsMatch($dir); $i = 0; $tells = -not $rxDull.IsMatch($dir)
        try {
            foreach ($f in ([IO.DirectoryInfo]$dir).EnumerateFileSystemInfos()) {
                if ((++$i -band 255) -eq 0 -and [DateTime]::UtcNow -ge $until) { $queue.Push("$dir|$([Math]::Max($from, $i - 1))"); break }
                if ($i -le $from) { continue }
                $a = [int]$f.Attributes
                if ($a -band 16) {
                    if ($f.Name -like '*.dist-info' -and $dir -like '*site-packages') { $n = ($f.Name -replace '-\d[^-]*\.dist-info$', '').ToLower(); if ($near.ContainsKey($n) -and -not $famous.ContainsKey($n)) { $hits.Enqueue("squat|$($f.FullName)|$n|$($near[$n])") } }
                    if (($a -band 1030) -eq 1030) { continue }   # Windows' own old links: "Documents and Settings" leads back to "Users". On Windows 10, PowerShell can't tell that these are links
                    if ($a -band 1024) { $l = $null; try { $l = (Get-Item -LiteralPath $f.FullName -Force -ErrorAction Stop).LinkType } catch { }; if ($l) { continue } }   # a link to somewhere else, not a OneDrive folder
                    $queue.Push($f.FullName); continue
                }
                if ($tells -and $f.LastWriteTimeUtc -gt $since -and $f.Length -lt 3mb -and $rxSetting.IsMatch($f.Name)) { $hits.Enqueue("$(if ($f.Extension -eq '.log') { 'log' } else { 'new' })|$($f.LastWriteTimeUtc.Ticks)|$($f.FullName)") }
                if ($f.Length -gt 700mb -and $f.Name -notmatch '^(pagefile|swapfile|hiberfil)\.sys$') { $hits.Enqueue("big|$($f.Length)|$($f.FullName)") }
                if ($rxTrap.IsMatch($f.FullName)) { $hits.Enqueue("trap|0|$($f.FullName)") }
                $files++; $bytes += $f.Length; $e = $f.Extension; if ($e.Length -lt 3) { continue }; $e = $e.Substring(1)
                if ($rxProgram.IsMatch($e)) {
                    $prog++; $n = $f.Name
                    if ($e -eq 'sys') { $hits.Enqueue("driver|$($f.FullName)") }
                    if ($odd -or $names.Contains($n) -or $rxTrick.IsMatch($n)) { $hits.Enqueue("name|$($f.FullName)") }
                }
                elseif ($e -eq 'json' -or $e -eq 'toml') {
                    if ($f.Name -eq 'package.json' -and $dir -match '\\\.(vscode[a-z-]*|cursor|windsurf)\\extensions\\[^\\]+$') { $hits.Enqueue("editor|$($f.FullName)") }
                    elseif ($f.Name -eq 'package.json') { if ($dir -match '\\node_modules\\(@[^\\]+\\)?[^\\]+$' -and $f.Length -lt 60000) { $n = $dir.Substring($dir.LastIndexOf('\') + 1).ToLower(); if ($near.ContainsKey($n) -and $n -ne 'request' -and -not $famous.ContainsKey($n) -and $dir -notmatch '\\@[^\\]+\\[^\\]+$') { $hits.Enqueue("squat|$dir|$n|$($near[$n])") }; try { if ([IO.File]::ReadAllText($f.FullName) -match '"(pre|post)?install"\s*:') { $hits.Enqueue("npm|$($f.FullName)") } } catch { } } }
                    elseif ($f.Name -eq '.mcp.json' -or ($dir -match '\\\.(claude|cursor|gemini|codex|vscode)$' -and $f.Name -match '^(settings|settings\.local|mcp|hooks|tasks|config)\.')) { $hits.Enqueue("ai|$($f.FullName)") }
                }
                elseif ($rxNotable.IsMatch($f.Name)) {
                    $n = $f.Name
                    if ($n -match '(?i)rules$|\.mdc$|\.md$') { if ($f.Length -lt 400000) { $hits.Enqueue("rules|$($f.FullName)") } }
                    elseif ($rxLoot.IsMatch($dir)) { $hits.Enqueue("loot|$($f.FullName)") }
                    elseif ($close -or $dir -match '\\(documents|desktop|downloads|onedrive[^\\]*)(\\|$)') { $hits.Enqueue("note|$($f.FullName)") }
                }
                elseif ($e -eq 'js' -and $f.Name -eq 'index.js' -and $dir -like '*\discord_desktop_core') { $hits.Enqueue("discord|$($f.FullName)") }
                elseif ($e -eq 'pth') { if ($f.Length -lt 20000 -and $dir -like '*site-packages') { $hits.Enqueue("pth|$($f.FullName)") } }
                elseif ($rxScript.IsMatch($e)) { $prog++; if ($rxTrick.IsMatch($f.Name)) { $hits.Enqueue("name|$($f.FullName)") } elseif ($close -and $f.Length -lt 2mb) { $hits.Enqueue("script|$($f.FullName)") } }
                elseif ($close -and -not ($a -band 0x441000) -and $f.Length -gt 1024 -and $e -match '^(jpe?g|png|gif|bmp|pdf|docx?|xlsx?|txt|mp[34]|ico)$') {
                    try { $s = [IO.File]::Open($f.FullName, 'Open', 'Read', 'ReadWrite, Delete'); $two = $s.ReadByte() * 256 + $s.ReadByte(); $s.Close(); if ($two -eq 0x4D5A) { $hits.Enqueue("mask|$($f.FullName)") } } catch { }   # starts with the two letters every Windows program starts with
                }
            }
        }
        catch { $shut++ }
        [void]$open.TryRemove($dir, [ref]$x); $totals[$mine[0]] = "$files|$prog|$bytes|$shut"
    }
}
# File names worth noticing: instructions for AI tools, lists of passwords, ransom notes
$RansomNote = '^[!_#+ .-]*(how[ _-]?to[ _-]?(decrypt|(back|recover|restore|unlock|get)[ _-]?(back[ _-]?)?(all[ _-]?|your[ _-]?|my[ _-]?|the[ _-]?|encrypted[ _-]?)*(files?|data))|decrypt[ _-]?(instructions?|files?|info|me)|recover(y)?[ _-]?(your[ _-]?|my[ _-]?)?(files?|data|instructions?)|restore[ _-]?(your[ _-]?|my[ _-]?)?files|(all[ _-]?)?(your[ _-]?)?files[ _-]?(are[ _-]?|have[ _-]?been[ _-]?)?(encrypted|locked)|read[ _-]?me[ _-]?(for[ _-]?|to[ _-]?)?(decrypt|unlock|recover|restore|now)).*[.](txt|html?|hta|rtf|bmp|png)$'
$KeepsPasswords = '^((all|my|our|the|old|new|saved|exported|google|chrome|microsoft|edge|firefox|opera|brave|safari|browser)[ _-]?)*((passwords|logins|passwd|wallets|seed[ _-]?phrases?|recovery[ _-]?(codes?|phrases?|keys?))([ _(-].*)?|(password|login|wallet)([ _(-]*(list|backup|copy|new|old|files?|sheet|book|details?|info|data|export|wifi|work|home|private|personal|bank|e?-?mail|accounts?|[0-9]+)[)]?)*)[.](txt|csv|log|docx?|xlsx?|rtf|odt|ods)$'   # not "password reset" or "login page"
$PasswordList = '^((all|my|browser|saved|exported|google|chrome|microsoft|edge|firefox|opera|brave|safari)[ _-]?)*(passwords?|passwd|passes|cookies?|autofills?|(credit)?[ _-]?cards?|wallets?|seed[ _-]?phrases?|recovery[ _-]?(codes?|phrase)|discord[ _-]?tokens?|tokens?|logins?|user[ _-]?information|system[ _-]?info)([ _(-].*)?\.(txt|csv|log|json|docx?|xlsx?|rtf|odt|ods)$'
$Notable = "^\.?(cursor|windsurf|cline)rules$|\.mdc$|^(claude|agents|gemini|copilot-instructions)\.md$|$RansomNote|$PasswordList"
$Settings = '\.(ps1|psm1|bat|cmd|vbs|js|mjs|py|sh|lua|json|toml|ya?ml|ini|cfg|conf|config|xml|dat|md|xba|log|npmrc|gitconfig|condarc|yarnrc)$'
$Dull = '\\(node_modules|\.git|[^\\]*cache[^\\]*|site-packages|packages|temp|tmp|inetcache|inetcookies|extensions|workspacestorage|globalstorage|history|local storage|indexeddb|service worker|marketplaces|projects|todos|downloads|desktop|documents|\.antidome|antidome|user data|crashpad|appcenter|squirrel[^\\]*|nuget|\.nuget|\.cargo|\.rustup|\.vscode[^\\]*|webex|microsoft\\(?!word|excel|outlook|office|addins|templates)[^\\]*)(\\|$)|^(?![a-z]:\\users\\[^\\]+\\(appdata\\(roaming|local)|\.[^\\]+)(\\|$))'
$RiskyPlaces = '\\(downloads|desktop|temp)(\\|$)|\\users\\public(\\|$)|\\appdata\\(roaming|local)$|^[a-z]:\\programdata$|^[a-z]:\\$|\\start menu\\programs\\startup'

function Step-Walk([double]$For) {
    $queue = New-Object 'Collections.Concurrent.ConcurrentStack[string]'; foreach ($d in @($State.queue)) { if ($d) { $queue.Push($d) } }
    $hits = New-Object 'Collections.Concurrent.ConcurrentQueue[string]'; $names = New-Object 'Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    $open = New-Object 'Collections.Concurrent.ConcurrentDictionary[string,int]'; $totals = [hashtable]::Synchronized(@{})
    foreach ($n in $RealNames) { [void]$names.Add($n) }; foreach ($n in $FakeNames) { [void]$names.Add($n) }
    $skip = New-Object 'Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase); foreach ($d in @($State.walked)) { if ($d) { [void]$skip.Add($d) } }
    foreach ($d in $StateDir, $SkillDir) { [void]$skip.Add($d) }
    foreach ($d in "$env:ProgramData\docker\windowsfilter", "$env:ProgramData\containerd", "$env:ProgramData\Microsoft\Windows\Containers") { if ([IO.Directory]::Exists($d)) { [void]$skip.Add($d); Add-Gap 'Inside Docker images and Windows Sandbox' 'they are closed off from the rest of this PC' } }
    if ($queue.Count) {
        $until = [DateTime]::UtcNow.AddSeconds($For)
        Invoke-Many @(1..16) $Walker @($queue, $hits, $open, $totals, $until, $Programs, $Scripts, $Disguise, $HiddenChars, $OddPlaces, $names, $skip, $RiskyPlaces, $Notable, $script:Famous, $script:NearFamous, [DateTime]::UtcNow.AddDays(-45), $Settings, $Dull) 16 ($For + 10)
        foreach ($t in @($totals.Values)) { $c = $t -split '\|'; $State.files += [long]$c[0]; $State.programs += [long]$c[1]; $State.bytes += [long]$c[2]; $State.shut += [int]$c[3] }
        foreach ($d in @($open.Keys)) { Add-Gap "The folder $(Quote $d 80)" 'the disk did not answer in time' }
        $State.queue = @($queue.ToArray()); [Array]::Reverse($State.queue); $all = @($hits.ToArray()); $State.todo = @($State.todo) + @($all -notmatch '^(new|log|trap|big)\|')
        # For "look": settings and scripts that changed lately, and logs, newest first
        $State.fresh = @(@($State.fresh) + @($all -like 'new|*') | Where-Object { $_ } | Sort-Object { [long]($_ -split '\|')[1] } -Descending | Select-Object -First 60); $State.traps = @(@($State.traps) + @($all -like 'trap|*' | ForEach-Object { ($_ -split '\|', 3)[2] }) | Where-Object { $_ -and $_ -notlike "$env:USERPROFILE\.claude\*" -and $_ -notmatch '\\(extensions|node_modules)\\' } | Select-Object -First 60); $State.big = @(@($State.big) + @($all -like 'big|*' | ForEach-Object { $_.Substring(4) }) | Where-Object { $_ } | Sort-Object { [long]($_ -split '\|')[0] } -Descending | Select-Object -First 6); $State.logs = @(@($State.logs) + @($all -like 'log|*' | ForEach-Object { ($_ -split '\|', 3)[2] }) | Where-Object { $_ } | Select-Object -First 150)
        if ($env:ANTIDOME_DEBUG) { [Console]::Error.WriteLine(('    walk: {0:n0}s planned, now at {1:n1}s, {2} files, {3} folders to go, {4} hits, {5} stuck' -f $For, $Clock.Elapsed.TotalSeconds, $State.files, $State.queue.Count, $State.todo.Count, $open.Count)) }
    }
    Step-Closer
    -not $State.queue.Count -and -not $State.todo.Count
}
# Instructions that every AI tool in a project reads. Some carry orders in letters that people cannot see.
function Test-AiRules([string]$Path) {
    $t = [IO.File]::ReadAllText($Path); $signs = @()
    if ($t -match '\uDB40[\uDC00-\uDC7F]|[\u202A-\u202E\u2066-\u2069]' -or ([regex]::Matches($t, '[\u200B-\u200D\u2060\uFEFF]')).Count -ge 12) { $signs += @{ g = 'disguise'; p = 80; t = 'contains invisible writing that only an AI would read' } }
    foreach ($l in @($t -split "`n" | Where-Object { $_ -notmatch $KnownInstallers })) { $signs += @(Get-CommandSigns $l | Where-Object { $_.p -ge 60 -and $_.g -ne 'ai' }) }
    if ($signs) { Add-Finding "rules:$Path" (Get-Rating (@($signs) + @{ g = 'skill'; p = 15; t = '' })) 'Instructions for AI tools that carry hidden or dangerous orders' $Path @($signs | ForEach-Object { $_.t }) 'quarantine it, or put back an older version of the project. Can be undone' @(@{ type = 'quarantine'; path = $Path }) }
}
# Add-ons of code editors run with all the rights of the user
function Test-EditorAddon([string]$Path) {
    $d = [IO.Path]::GetDirectoryName($Path); $m = [IO.File]::ReadAllText($Path); $main = if ($m -match '"main"\s*:\s*"([^"]+)"') { $Matches[1].Replace('/', '\') } else { return }
    foreach ($f in "$d\$main", "$d\$main.js") {
        if (-not [IO.File]::Exists($f) -or (New-Object IO.FileInfo $f).Length -gt 3mb) { continue }
        $signs = @(Get-ScriptSigns $f | Where-Object { $_.p -ge 70 -or ($_.g -eq 'hidden' -and $_.t -like 'its command*') -or $_.g -eq 'disarm' }); if (-not $signs) { continue }
        Add-Finding "editor:$d" (Get-Rating (@($signs) + @{ g = 'addon'; p = 15; t = '' })) 'A code editor add-on that behaves like malware' $d @($signs | ForEach-Object { $_.t }) 'uninstall it in the editor, then change passwords and keys used on this PC from another device' @(@{ type = 'quarantine'; path = [IO.Path]::GetFullPath($f) }); return
    }
}
# Packages for JavaScript projects may run a script while they are being installed. Thieves love that.
function Test-Package([string]$Path) {
    $d = [IO.Path]::GetDirectoryName($Path); $name = $d.Substring($d.LastIndexOf('\node_modules\') + 14); $line = @([regex]::Matches([IO.File]::ReadAllText($Path), '"(?:pre|post)?install"\s*:\s*"((?:[^"\\]|\\.)*)"') | ForEach-Object { $_.Groups[1].Value }) -join '; '
    $key = $Path; $signs = @(Get-CommandSigns $line | Where-Object { $_.p -ge 60 })
    foreach ($w in @($line -split '[\s;&|]+')) { foreach ($t in $w, "$w.js") { if ($t -and $t -notmatch '^-|[<>:*?"]' -and [IO.File]::Exists("$d\$t")) { $more = @(Get-ScriptSigns "$d\$t" | Where-Object { $_.p -ge 40 }); if ($t -match '(^|[\\/])\.[^\\/]+$') { $more += @{ g = 'hidden'; p = 30; t = 'starts a hidden script while it is being installed' } }; if ($more) { $key = [IO.Path]::GetFullPath("$d\$t"); $signs += $more } } } }
    foreach ($g in $signs) { Add-Sign $key $g.g $g.p $g.t }; if ($signs) { Add-Link $key @{ say = "ran when the developer package $name was installed"; line = $line; do = @{ type = 'none' } } }
}
# A closer look at what the walk noticed. What does not fit in this run waits for the next one.
function Step-Closer {
    $drivers = @($State.todo | Where-Object { $_ -like 'driver|*' -and $_ -notlike "driver|$Win\System32\drivers\*" } | ForEach-Object { $_.Substring(7) }); $rest = @($State.todo | Where-Object { $_ -notlike 'driver|*' }); $at = 0; $loot = @()
    foreach ($h in $rest) {
        if ((Left) -lt 5) { break }; $at++; $kind, $path = $h -split '\|', 2
        try { switch ($kind) {
            'mask' { Add-Sign $path 'disguise' 70 'pretends to be a picture or document, but it is a program' }
            'name' { $s = @(Get-NameSigns $path); if (Test-WindowsCopy $path) { $s = @($s | Where-Object { $_.g -notin 'name', 'place' }) } elseif (Test-InWindows $path) { $s = @($s | Where-Object { $_.g -ne 'place' -or $path -match '(?i)\\windows\\(temp|fonts|debug|media|tasks|web|cursors)\\' }) }; foreach ($g in $s) { Add-Sign $path $g.g $g.p $g.t } }
            'script' { foreach ($g in Get-ScriptSigns $path) { Add-Sign $path $g.g $g.p $g.t } }
            'ai' { Test-AiSettings $path }
            'rules' { Test-AiRules $path }
            'editor' { Test-EditorAddon $path }
            'squat' { $path, $n, $real = $path -split '\|'; Add-Finding "squat:$path" 'Suspicious' 'A developer package with a misspelled famous name' "$n, almost like $real" @('a well-known trick to get malware onto the PCs of people who mistype') "ask the user if they meant $real. If so: uninstall $n, then change passwords and keys used on this PC from another device" @() @{ folder = $path } }
            'discord' { $t = [IO.File]::ReadAllText($path); if ($t -notmatch '^\s*(module\.exports\s*=\s*require\([''"]\./core\.asar[''"]\);?)?\s*$') { Add-Finding "discord:$path" $(if ($t -match 'https?://|eval|child_process') { 'Danger' } else { 'Suspicious' }) 'Discord was changed so that it loads foreign code' $path @('this file normally has one line. Thieves add their own to steal the account, and some fan-made add-ons change it too') 'ask the user if they installed a Discord add-on. If not: reinstall Discord, then change its password from another device, which also signs out the thief' } }
            'loot' { $loot += $path }
            'note' { if ((Leaf $path) -match "(?i)$RansomNote") {   # malware leaves the same note in every folder, so the same name counts as one
                    $r = $State.ransom[(Leaf $path)]; if (-not $r) { $r = @{ n = 0; first = $path }; $State.ransom[(Leaf $path)] = $r }; $r.n++
                    if ($r.n -ge 3) { Add-Finding "ransom:$(Leaf $path)" 'Danger' "The same ransom note in $($r.n) folders" $r.first @('malware that locks files for money leaves its note in every folder') 'read references/infected.md before anything else. Do not restart this PC' }
                    else { Add-Finding "ransom:$(Leaf $path)" 'Suspicious' 'A note that looks like a ransom demand' $r.first @('such notes appear when malware has locked files for money') 'ask the user if their own files still open. If not, read references/infected.md before anything else' } } elseif ((Leaf $path) -match "(?i)$KeepsPasswords") { $State.checked.lists = @($State.checked.lists | Where-Object { $_ -and $_ -ne $path }) + $path; Add-Finding 'password-file' 'Weak spot' 'Passwords seem to be kept in an ordinary file' (($State.checked.lists | Select-Object -First 4) -join ', ') @('it is the first thing malware looks for') 'move them into a password manager, then delete the file. Do not open it here' } }
            'npm' { Test-Package $path }
            'pth' {
                foreach ($l in @([IO.File]::ReadAllLines($path) | Where-Object { $_ -match '^import\s' })) {
                    $s = @(Get-CommandSigns $l); if ($l -match 'subprocess|os\.system|popen|urlopen|socket') { $s += @{ g = 'trick'; p = 60; t = 'starts other programs from a file that should only hold settings' } }
                    foreach ($g in $s) { Add-Sign $path $g.g $g.p $g.t }; if ($s) { Add-Sign $path 'start' 30 'runs again and again by itself'; Add-Link $path @{ say = 'runs every time Python starts'; line = $l; do = @{ type = 'none' } } }
                }
            }
        } } catch { $State.shut++ }   # locked, or gone in the meantime. The others still get their look
    }
    # Two or more kinds of loot in one folder is not a coincidence
    foreach ($g in @($loot | Group-Object { [IO.Path]::GetDirectoryName($_) })) {
        $kinds = @($g.Group | ForEach-Object { (Leaf $_) -replace '(?i)^((all|my|browser|saved|exported|google|chrome|microsoft|edge|firefox|opera|brave|safari)[ _-]?)*', '' -replace '[ _(.-].*$', '' -replace 's$', '' } | ForEach-Object { $_.ToLower() } | Select-Object -Unique)
        if ($kinds.Count -ge 2 -and $kinds -match '^(password|passe|cookie|autofill|card|wallet|seed|discord|login)') { Add-Finding "loot:$($g.Name)" 'Danger' 'Stolen passwords were collected here' $g.Name @("the folder holds $((@($g.Group | ForEach-Object { Leaf $_ }) | Select-Object -First 5) -join ', ')", 'password thieves gather everything in one place before they send it away') 'assume it was sent. Change every password from another device and sign out everywhere, then quarantine these files. Can be undone' @($g.Group | Select-Object -First 30 | ForEach-Object { @{ type = 'quarantine'; path = $_ } }) }
    }
    while ($drivers.Count -and (Left) -gt 6) { Compare-Drivers @($drivers | Select-Object -First 100); $drivers = @($drivers | Select-Object -Skip 100) }
    $State.todo = @($rest | Select-Object -Skip $at) + @($drivers | ForEach-Object { "driver|$_" })
}

function Search-Risky {
    if (-not $State.checked.risky) {
        $State.checked.risky = 1; $State.bytes = 0
        $State.queue = @(@("$env:ProgramData", $env:APPDATA, $env:LOCALAPPDATA, "$env:USERPROFILE\AppData\LocalLow", $env:PUBLIC, "$Win\Temp", "$Win\Tasks", [Environment]::GetFolderPath('MyDocuments'), [Environment]::GetFolderPath('Desktop'), "$env:USERPROFILE\Downloads") | Where-Object { $_ -and [IO.Directory]::Exists($_) } | Select-Object -Unique)
        $State.risky = $State.queue
    }
    $done = Step-Walk ([Math]::Max(5, (Left) - 12))
    if ($done) { $State.walked = $State.risky }
    $done
}
function Search-Drives {
    if (-not $State.checked.drives) {
        $State.checked.drives = 1
        $State.queue = @([IO.DriveInfo]::GetDrives() | Where-Object { $_.IsReady -and $_.DriveType -in 'Fixed', 'Removable' } | Sort-Object { $_.Name -ne "$($env:SystemDrive)\" } | ForEach-Object { $_.RootDirectory.FullName })
        [Array]::Reverse($State.queue)
    }
    $done = Step-Walk ([Math]::Max(5, (Left) - 10))
    if ($done -and $State.shut) { Add-Gap "$($State.shut) locked folders" $(if ($IsAdmin) { 'Windows keeps these to itself, even from admins' } else { 'needs admin rights' }) }
    $done
}
# Hands the riskiest folders to Microsoft Defender, including any it was told to skip. It only reports back.
function Search-WithAntivirus {
    if (-not $State.checked.av) {
        $State.checked.av = 1
        $State.avqueue = @(@("$env:USERPROFILE\Downloads", [Environment]::GetFolderPath('Desktop'), [Environment]::GetFolderPath('Startup'), [Environment]::GetFolderPath('CommonStartup'), $env:PUBLIC, $env:TEMP, $env:APPDATA, "$env:LOCALAPPDATA\Programs") | Where-Object { $_ -and [IO.Directory]::Exists($_) } | Select-Object -Unique)
        if ($null -eq (Test-WithAntivirus "$Win\System32\drivers\etc\hosts")) { Add-Gap 'A second opinion from your antivirus' 'only Microsoft Defender can be asked. Run a full scan in your own antivirus'; return $true }
    }
    while ($State.avqueue.Count) {
        $time = (Left) - 8; if ($time -lt 12) { return $false }
        $folder = $State.avqueue[0]; $State.avqueue = @($State.avqueue | Select-Object -Skip 1); $out = Join-Path $StateDir 'defender.txt'
        $p = Start-Process -FilePath (Get-DefenderPath) -ArgumentList "-Scan -ScanType 3 -File `"$folder`" -DisableRemediation" -NoNewWindow -PassThru -RedirectStandardOutput $out
        if (-not $p.WaitForExit([int]($time * 1000))) { $p.Kill(); Add-Gap "Defender's look at $(Format-Text $folder 60)" 'too much for one go. Run a full scan in Windows Security'; continue }
        $threat = ''; foreach ($l in [IO.File]::ReadAllLines($out)) { if ($l -match '^\s*Threat\s+:\s*(.+)$') { $threat = $Matches[1].Trim() } elseif ($threat -and $l -match '^\s*(containerfile|file)\s+:\s*(.+)$') { Add-Sign (($Matches[2].Trim() -split '->')[0]) 'proof' 200 "your antivirus calls it $(Quote $threat 60)" } }
        [IO.File]::Delete($out)
    }
    Add-Good 'Microsoft Defender searched the riskiest folders too'; $true
}
function Get-Percent {
    if ($State.finished) { return 100 }
    $used = 1; foreach ($d in [IO.DriveInfo]::GetDrives()) { if ($d.IsReady -and $d.DriveType -in 'Fixed', 'Removable') { $used += $d.TotalSize - $d.TotalFreeSpace } }
    [Math]::Max(1, [Math]::Min(99, [int](100 * $State.bytes / $used)))
}

# ---------------------------------------------------------------- weighing it all up

$BigMakers = 'Microsoft|Google|Adobe|NVIDIA|Intel|Advanced Micro|Mozilla|Apple|Dropbox|Zoom|Discord|Spotify|Valve|Oracle|Realtek'

function Get-DefenderPath {
    if ($null -eq $script:Defender) { $script:Defender = [string](@(@(Get-ChildItem "$env:ProgramData\Microsoft\Windows Defender\Platform\*\MpCmdRun.exe" | Sort-Object LastWriteTime -Descending | ForEach-Object { $_.FullName }) + "$env:ProgramFiles\Windows Defender\MpCmdRun.exe") | Where-Object { [IO.File]::Exists($_) } | Select-Object -First 1) }
    $script:Defender
}
function Test-WithAntivirus([string]$Path) {
    # Asks Microsoft Defender about one file. It only answers; it is told not to touch the file.
    if (-not (Get-DefenderPath)) { return $null }
    $out = & $script:Defender -Scan -ScanType 3 -File $Path -DisableRemediation 2>&1
    if ($LASTEXITCODE -eq 2) { $n = $out | Where-Object { "$_" -match '^\s*Threat\s*:\s*(.+)$' } | Select-Object -First 1; if ("$n" -match ':\s*(.+)$' ) { $Matches[1].Trim() } else { 'a threat' } } elseif ($LASTEXITCODE -eq 0) { '' } else { $null }
}

function Invoke-Judge {   # answers $false if there was no time for all of them
    $todo = @($State.suspects.Keys | Where-Object { -not $State.suspects[$_].judged } | Sort-Object { -not @($State.suspects[$_].links).Count })   # first those that run or start by themselves
    for ($i = 0; $i -lt $todo.Count; $i++) {
        if ($i % 40 -eq 0) { if ((Left) -lt -15) { return $false }; Update-Signatures @($todo[$i..[Math]::Min($i + 39, $todo.Count - 1)] | Where-Object { $_ -notlike 'command: *' }) }
        $key = $todo[$i]; $State.suspects[$key].judged = $true; try { [void](Invoke-JudgeOne $key) } catch { Add-Gap "One odd item: $(Quote ($key -replace '^command: ', '') 80)" "AntiDome could not judge it: $(Format-Text $_.Exception.Message 80)" } }
    $true
}
function Invoke-JudgeOne([string]$key) {
    $it = $State.suspects[$key]; $signs = @($it.signs); $isFile = $key -notlike 'command: *'; $more = @{}
    if ($isFile -and [IO.File]::Exists($key)) {
        $info = New-Object IO.FileInfo $key; $sig = Get-Signature $key
        $isProgram = $info.Extension.TrimStart('.') -match $Programs -or @($signs | Where-Object { $_.t -like 'pretends to be a picture*' })
        if ($sig.status -eq 'Valid') {
            # Someone put their name to it. Odd names and places are then usually innocent; disguises and orders to AIs are not.
            $signs = @($signs | Where-Object { $_.g -in 'disguise', 'ai', 'proof', 'door', 'trick', 'download', 'hidden', 'disarm', 'ransom', 'miner', 'steal' }); if (-not $signs) { return }
            $more.signed = $sig.signer
        }
        elseif ($isProgram -and $sig.status -ne 'unknown') {
            if ($sig.status -eq 'HashMismatch') { $signs += @{ g = 'signature'; p = 60; t = 'was changed after its maker signed it' } }
            elseif ($sig.status -eq 'NotSigned') { $signs += @{ g = 'signature'; p = 25; t = 'is not signed, so nobody vouches for it' } }
            else { $signs += @{ g = 'signature'; p = 35; t = 'is signed with a certificate Windows does not trust' } }
            if ((Get-Score $signs).points -ge 25) {
                $v = [Diagnostics.FileVersionInfo]::GetVersionInfo($key); $more.says = "$($v.CompanyName) $($v.FileDescription)".Trim()
                if ($v.CompanyName -match $BigMakers) { $signs += @{ g = 'claims'; p = 40; t = "says it is from $($Matches[0]) but is not signed by them" } }
                $real = ([string]$v.OriginalFilename -replace '(?i)\.mui$', '').ToLower()
                if ($real -match '^(powershell|pwsh|cmd|mshta|wscript|cscript|rundll32|regsvr32|certutil|bitsadmin|autoit3|psexec)\.exe$' -and $real -ne $info.Name.ToLower()) { $signs += @{ g = 'claims'; p = 50; t = "is really $real under another name" } }
            }
        }
        if ((Get-Score $signs).points -ge 25) {
            if (([DateTime]::UtcNow - $info.CreationTimeUtc).TotalDays -lt 14) { $signs += @{ g = 'fresh'; p = 10; t = 'arrived in the last two weeks' } }
            $web = @(Get-Content -LiteralPath $key -Stream Zone.Identifier); if ($web -match 'ZoneId=[34]') { $from = "$(@($web -match '^(HostUrl|ReferrerUrl)=https?://') | Select-Object -First 1)"; if ($from -match 'https?://([^/]+)') { $more.from = $Matches[1] }; $signs += @{ g = 'web'; p = 10; t = 'was downloaded from the internet' } }
        }
    }
    elseif ($isFile -and -not @($signs | Where-Object { $_.g -ne 'start' })) { return }
    if (-not (Get-Rating $signs)) { return }
    if ($isFile -and [IO.File]::Exists($key) -and (Left) -gt 5) {
        $name = Test-WithAntivirus $key
        if ($name) { $signs += @{ g = 'proof'; p = 200; t = "your antivirus calls it $(Quote $name 60)" } } elseif ($name -eq '') { $more.antivirus = 'Microsoft Defender looked at it and found nothing' }
    }
    $rating = Get-Rating $signs; $has = @{}; foreach ($g in $signs) { $has[$g.g] = $true }
    $starts = @($it.links | Where-Object { $_.say -ne 'running right now' }); $runs = @($it.links | Where-Object { $_.say -eq 'running right now' })
    $title = if ($has.proof) { 'Malware' } elseif ($has.door) { 'Back door' } elseif ($has.name) { 'Fake Windows program' } elseif ($has.disguise) { 'Program disguised as something else' } elseif ($has.miner) { 'Cryptocurrency miner' } elseif ($has.disarm) { 'Something that attacks the antivirus' } elseif ($has.steal) { 'Possible data thief' } elseif ($has.ai) { 'File that tries to give orders to AI scanners' } elseif (-not $isFile -or $has.download -or $has.trick -or $has.hidden) { if ($isFile -and $key -match '\.(exe|dll|sys|com|scr)$') { 'Suspicious program' } else { 'Suspicious command or script' } } elseif ($has.place) { 'Program hiding in an odd place' } else { 'Unknown program' }
    if ($starts) { $title += ' that starts by itself' } elseif ($runs) { $title += ', running right now' }
    $do = @($runs | ForEach-Object { $_.do }) + @($starts | ForEach-Object { $_.do } | Where-Object { $_.type -ne 'none' }); $inWindows = $isFile -and $key -like "$Win\*" -and -not (Test-Open $key)
    if ($isFile -and -not $inWindows -and [IO.File]::Exists($key)) { $do += @{ type = 'quarantine'; path = $key } }
    $how = if ($inWindows) { 'it sits inside the Windows folder, so let the antivirus take it out: Windows Security, Virus and threat protection, Scan options, Microsoft Defender Antivirus (offline scan)' } else {
        $parts = New-Object Collections.ArrayList
        if ($runs.Count) { [void]$parts.Add('stop it') }; if (@($starts | Where-Object { $_.do.type -and $_.do.type -ne 'none' }).Count) { [void]$parts.Add('remove what starts it') }; if ($isFile) { [void]$parts.Add('quarantine the file') }
        [string]::Join(', ', [string[]]$parts.ToArray())
    }
    if (-not $how) { $how = 'look into it by hand' } elseif ($how -eq 'stop it') { $how += '. It could be started again, so find out where it came from' } elseif (-not $inWindows) { $how += '. Can be undone' }
    $why = @($signs | Sort-Object { - $_.p } | ForEach-Object { $_.t }) + @($starts | ForEach-Object { $_.say })
    $more.links = @($it.links | ForEach-Object { @{ say = $_.say; line = $_.line } })
    Add-Finding $key $rating $title ($key -replace '^command: ', '') $why $how $do $more
}
