# Health: is something broken or slow?

# ---------------------------------------------------------------- drivers

$DeviceProblem = @{
    1 = 'is not set up properly'; 3 = 'has a damaged driver'; 10 = 'will not start'; 12 = 'is fighting another device for the same resources'; 14 = 'needs a restart'; 18 = 'needs its driver reinstalled'
    19 = 'has damaged settings'; 21 = 'is being removed by Windows'; 28 = 'has no driver'; 29 = 'is switched off in the BIOS'; 31 = 'is not working properly'; 32 = 'has its driver switched off'; 33 = 'needs a different driver'
    35 = 'needs a BIOS update'; 37 = 'has a driver that failed'; 38 = 'has an old copy of its driver stuck in memory. Restart'; 39 = 'has a damaged or missing driver'; 40 = 'has a damaged driver entry'; 43 = 'stopped because it reported a problem'
    48 = 'has a driver Windows blocked because it causes trouble'; 50 = 'is not working properly'; 52 = 'has a driver Windows cannot verify'
}

function Get-Events([hashtable]$Filter, [int]$Days = 30, [int]$Max = 200) { Use Microsoft.PowerShell.Diagnostics; try { @(Get-WinEvent -FilterHashtable ($Filter + @{ StartTime = (Get-Date).AddDays(-$Days) }) -MaxEvents $Max -ErrorAction Stop) } catch { @() } }

# Fingerprints driver files and compares them with the list of known dangerous ones.
function Compare-Drivers([string[]]$Paths) {
    if (-not $Paths) { return }
    if (-not $script:BadDrivers) { $script:BadDrivers = @{}; foreach ($r in Read-List 'bad-drivers.tsv') { $script:BadDrivers[$r[0]] = $r } }
    $hash = { param($list) $sha = [Security.Cryptography.SHA256]::Create(); foreach ($p in $list) { try { $f = New-Object IO.FileInfo $p; if ([int]$f.Attributes -band 0x441000) { continue }; $s = [IO.File]::Open($p, 'Open', 'Read', 'ReadWrite, Delete'); $h = [BitConverter]::ToString($sha.ComputeHash($s)).Replace('-', '').ToLower(); $s.Close(); "$h|$p" } catch { } } }
    foreach ($line in Invoke-Many $Paths $hash) {
        $h, $p = "$line" -split '\|', 2; $State.drivers = [int]$State.drivers + 1; $r = $script:BadDrivers[$h]; if (-not $r) { continue }
        if ($r[1] -eq 'malicious') { Add-Sign $p 'proof' 200 'is on the list of drivers made by attackers' }
        elseif ($p -like "$Win\WinSxS\*" -or (Get-Signature $p).windows) { continue }   # a spare part Windows keeps in storage and does not use
        else { Add-Finding "driver:$h" 'Weak spot' 'A driver with a hole that attackers use to switch off antivirus' $p @("it came with an honest program$(if ($r[3]) { ' by ' + (Quote $r[3] 40) }), but this version is dangerous to keep", "known file: $($r[2])") 'update the program it belongs to, or uninstall it if it is not needed' @() @{ sha256 = $h; first = 1 } }
    }
}

function Test-Drivers {
    $broken = @(Get-CimInstance Win32_PnPEntity -Filter 'ConfigManagerErrorCode <> 0' | Where-Object { [int]$_.ConfigManagerErrorCode -notin 0, 22, 24, 45, 46, 47 })
    foreach ($d in $broken | Select-Object -First 8) {
        $say = $DeviceProblem[[int]$d.ConfigManagerErrorCode]; if (-not $say) { $say = 'is not working properly' }
        $label = if ($d.Name) { $d.Name } else { "unknown device $(($d.PNPDeviceID -split '\\')[0..1] -join '\')" }
        Add-Finding "device:$($d.PNPDeviceID)" 'Weak spot' 'A part of this PC has a driver problem' $label @("it $say (code $($d.ConfigManagerErrorCode))") 'Settings, Windows Update, Advanced options, Optional updates. If nothing is offered there, get the driver from the PC maker''s support page' @() @{ hardware = @($d.HardwareID | Select-Object -First 2) }
    }
    if (-not $broken) { Add-Good 'every device has a working driver' }

    Compare-Drivers @(Get-ChildItem "$Win\System32\drivers" -Filter *.sys -File | ForEach-Object { $_.FullName })
    if ($State.drivers) { Add-Good "$($State.drivers) drivers compared with the known dangerous list" }

    # Is the graphics card running on the plain stand-in driver? A common reason for a slow, blurry PC.
    $basic = @(Get-CimInstance Win32_VideoController | Where-Object { $_.Name -match 'Basic (Display|Render)' })
    if ($basic) { Add-Finding 'graphics-basic' 'Weak spot' 'The graphics card is running without its real driver' $basic[0].Name @('Windows is using a slow stand-in, so video, games and scrolling suffer') 'Settings, Windows Update, Optional updates. Otherwise get it from NVIDIA, AMD, Intel or the PC maker' }

    # What the last 30 days of crash notes say
    $blue = @(Get-Events @{ LogName = 'System'; ProviderName = 'Microsoft-Windows-WER-SystemErrorReporting'; Id = 1001 })
    if ($blue) { $codes = @($blue | ForEach-Object { if ($_.Message -match '0x[0-9a-fA-F]{8,16}') { '0x' + $Matches[0].Substring(2).TrimStart('0').PadLeft(2, '0').ToUpper() } } | Group-Object | Sort-Object Count -Descending | ForEach-Object { "$($_.Name) ($($_.Count)x)" }); Add-Finding 'blue-screens' 'Weak spot' "Windows crashed with a blue screen $($blue.Count) $(if ($blue.Count -eq 1) { 'time' } else { 'times' }) in 30 days" "stop codes: $($codes -join ', ')" @('usually a faulty driver, sometimes failing memory or disk') 'explain the stop code to the user, then update the driver it points to' @() @{ first = 1 } }
    $screen = @(Get-Events @{ LogName = 'System'; ProviderName = 'Display'; Id = 4101 }); if ($screen.Count -ge 3) { Add-Finding 'graphics-crash' 'Weak spot' "The graphics driver crashed $($screen.Count) times in 30 days" '' @('the screen goes black for a moment when this happens') 'update the graphics driver from NVIDIA, AMD, Intel or the PC maker' }
    $load = @(Get-Events @{ LogName = 'System'; ProviderName = 'Microsoft-Windows-Kernel-PnP'; Id = 219 } | ForEach-Object { if ($_.Message -match '\\Driver\\(\S+)') { $Matches[1].TrimEnd('.') } } | Group-Object | Where-Object { $_.Count -ge 3 } | Sort-Object Count -Descending)
    if ($load) { Add-Finding 'driver-load' 'Tidy up' 'A driver keeps failing to start' (($load | Select-Object -First 3 | ForEach-Object { "$($_.Name) ($($_.Count)x)" }) -join ', ') @('Windows notes this each time it starts') 'if everything plugged in works, this is harmless. If not, update the driver of the device that misbehaves' }

    $searcher = (New-Object -ComObject Microsoft.Update.Session).CreateUpdateSearcher(); $searcher.Online = $false
    $new = @($searcher.Search("IsInstalled=0 and Type='Driver'").Updates)
    if ($new) { Add-Finding 'driver-updates' 'Tidy up' "Windows Update has $($new.Count) newer $(if ($new.Count -eq 1) { 'driver' } else { 'drivers' }) ready" (($new | Select-Object -First 4 | ForEach-Object { $_.Title }) -join '; ') @('tested and signed. Worth it if the part they belong to misbehaves') 'install from Windows Update. Cannot be undone from here, but Device Manager can roll a driver back' @(@{ type = 'update-install'; ids = @($new | ForEach-Object { $_.Identity.UpdateID }) }) }
}

# ---------------------------------------------------------------- hardware

function Test-Hardware {
    Use Storage
    $sick = @(Get-PhysicalDisk | Where-Object { "$($_.HealthStatus)" -in 'Warning', 'Unhealthy' }); $wear = @()
    if ($IsAdmin) { foreach ($d in @(Get-PhysicalDisk)) { $r = $d | Get-StorageReliabilityCounter; if ($r.Wear -ge 90) { $wear += "$($d.FriendlyName): $($r.Wear)% worn" }; if ($r.ReadErrorsUncorrected -gt 0) { $wear += "$($d.FriendlyName): $($r.ReadErrorsUncorrected) places it can no longer read" } } } else { Add-Gap 'Disk wear' 'needs admin rights' }
    $errors = @(Get-Events @{ LogName = 'System'; ProviderName = 'disk'; Id = 7, 11, 51, 153 })
    if ($sick -or $wear -or $errors.Count -ge 5) { Add-Finding 'disk-failing' 'Weak spot' 'A disk may be failing' ((@($sick | ForEach-Object { $_.FriendlyName }) + $wear) -join '; ') @($(if ($sick) { 'the disk itself reports trouble' }), $(if ($errors.Count -ge 5) { "Windows had $($errors.Count) disk errors in 30 days" })) 'copy important files somewhere else today, then replace the disk' @() @{ first = 1 } } else { Add-Good 'disks healthy' }

    foreach ($d in [IO.DriveInfo]::GetDrives() | Where-Object { $_.IsReady -and $_.DriveType -eq 'Fixed' -and $_.TotalSize -gt 20gb }) {
        $free = $d.TotalFreeSpace / 1gb; $share = 100 * $d.TotalFreeSpace / $d.TotalSize
        if ($share -lt 5 -or ($d.Name[0] -eq $env:SystemDrive[0] -and ($share -lt 10 -and $free -lt 25))) { Add-Finding "space:$($d.Name)" 'Weak spot' "Drive $($d.Name.TrimEnd('\')) is nearly full" ('{0:n1} GB free of {1:n0} GB' -f $free, ($d.TotalSize / 1gb)) @('Windows slows down and updates fail when space runs out') 'Settings, System, Storage shows what is using it. See also any clean-up item in this list' }
    }
    $mem = @(Get-Events @{ LogName = 'System'; ProviderName = 'Microsoft-Windows-WHEA-Logger' }); if ($mem) { Add-Finding 'hardware-errors' 'Weak spot' "The hardware reported $($mem.Count) $(if ($mem.Count -eq 1) { 'error' } else { 'errors' }) in 30 days" $mem[0].Message @('memory, processor or motherboard trouble. Overclocking causes it too') 'undo any overclocking. Then search the Start menu for Windows Memory Diagnostic and run it' }
    $hot = @(Get-Events @{ LogName = 'System'; ProviderName = 'Microsoft-Windows-Kernel-Processor-Power'; Id = 37 } 7); if ($hot.Count -ge 5) { Add-Finding 'overheating' 'Weak spot' 'The processor keeps being slowed down' "$($hot.Count) times in 7 days" @('usually heat: dust, a blocked vent or a tired fan. On laptops, sometimes a weak charger') 'clean the vents and use the original charger' }
    $off = @(Get-Events @{ LogName = 'System'; ProviderName = 'Microsoft-Windows-Kernel-Power'; Id = 41 }); if ($off.Count -ge 3) { Add-Finding 'sudden-off' 'Weak spot' "This PC switched off without warning $($off.Count) times in 30 days" '' @('power, heat, a crash, or someone holding the power button') 'if nobody held the button: check the charger or power supply and the temperature' }
    if ($State.machine.laptop) {
        $full = (Get-CimInstance -Namespace root\wmi -ClassName BatteryFullChargedCapacity | Select-Object -First 1).FullChargedCapacity; $was = (Get-CimInstance -Namespace root\wmi -ClassName BatteryStaticData | Select-Object -First 1).DesignedCapacity
        if ($full -and $was -and $full -lt $was * 0.6) { Add-Finding 'battery' 'Tidy up' 'The battery is worn out' ('holds {0:n0}% of what it did when new' -f (100 * $full / $was)) @('the laptop runs shorter and may slow itself down') 'have the battery replaced' }
    }
}

# ---------------------------------------------------------------- speed

function Test-Speed {
    Use Storage
    # Two looks at every program, some time apart, show who is really busy. No guessing from one moment.
    $a = $script:FirstSnapshot; if (-not $a) { $a = @{ at = $Clock.Elapsed.TotalSeconds; list = @(Get-CimInstance Win32_Process) } }
    if ($Clock.Elapsed.TotalSeconds - $a.at -lt 6) { Start-Sleep -Seconds 6 }
    $b = @(Get-CimInstance Win32_Process); $gap = $Clock.Elapsed.TotalSeconds - $a.at; $before = @{}; foreach ($p in $a.list) { $before["$($p.ProcessId)|$($p.CreationDate)"] = $p }
    $os = Get-CimInstance Win32_OperatingSystem; $cores = [Environment]::ProcessorCount; $ram = $os.TotalVisibleMemorySize * 1kb; $use = @{}
    foreach ($p in $b) {
        $old = $before["$($p.ProcessId)|$($p.CreationDate)"]; $n = $p.Name -replace '\.exe$', ''; if (-not $use[$n]) { $use[$n] = @{ cpu = 0.0; ram = 0.0; disk = 0.0 } }
        $use[$n].ram += $p.WorkingSetSize
        if ($old) { $use[$n].cpu += (($p.KernelModeTime + $p.UserModeTime) - ($old.KernelModeTime + $old.UserModeTime)) / 1e7 / $gap / $cores * 100; $use[$n].disk += (($p.ReadTransferCount + $p.WriteTransferCount) - ($old.ReadTransferCount + $old.WriteTransferCount)) / $gap }
    }
    foreach ($skip in 'System Idle Process', 'System', 'Idle', 'powershell', 'pwsh', 'WmiPrvSE', 'MsMpEng', 'MpCmdRun', 'svchost', 'Memory Compression', 'Registry') { $use.Remove($skip) }   # Windows itself, and work this scan causes
    $busy = @($use.GetEnumerator() | Where-Object { $_.Value.cpu -ge 12 } | Sort-Object { - $_.Value.cpu } | Select-Object -First 3)
    if ($busy) { Add-Finding 'busy-cpu' 'Tidy up' 'Some programs are keeping the processor busy' (($busy | ForEach-Object { '{0} {1:n0}%' -f $_.Key, $_.Value.cpu }) -join ', ') @("measured over $([int]$gap) seconds") 'if the user is not using them, close them. If one always does this, update or reinstall it' }
    $disk = @($use.GetEnumerator() | Where-Object { $_.Value.disk -ge 30mb } | Sort-Object { - $_.Value.disk } | Select-Object -First 3)
    if ($disk) { Add-Finding 'busy-disk' 'Tidy up' 'Some programs are keeping the disk busy' (($disk | ForEach-Object { '{0} {1:n0} MB a second' -f $_.Key, ($_.Value.disk / 1mb) }) -join ', ') @("measured over $([int]$gap) seconds") 'normal during a download, backup or update. Otherwise update or reinstall the program' }
    $full = 100 * (1 - $os.FreePhysicalMemory * 1kb / $ram); $big = @($use.GetEnumerator() | Sort-Object { - $_.Value.ram } | Select-Object -First 4 | ForEach-Object { '{0} {1:n1} GB' -f $_.Key, ($_.Value.ram / 1gb) }) -join ', '
    if ($full -ge 85) { Add-Finding 'memory' 'Tidy up' ('Memory is {0:n0}% full' -f $full) "biggest: $big" @(('this PC has {0:n0} GB. When it runs out, everything slows down' -f ($ram / 1gb))) $(if ($ram -lt 9gb) { 'close what is not needed. Adding memory would help this PC a lot' } else { 'close what is not needed, or restart the program that uses the most' }) } else { Add-Good ('memory {0:n0}% used' -f $full) }

    if (@($State.antivirus).Count -ge 2) { Add-Finding 'two-antiviruses' 'Weak spot' 'Two antivirus programs are running at once' ($State.antivirus -join ', ') @('they fight over every file, which slows the PC and lets things slip through') 'keep one and uninstall the other' }
    $days = [int]((Get-Date) - $os.LastBootUpTime).TotalDays; if ($days -ge 14) { Add-Finding 'uptime' 'Tidy up' "This PC has not been restarted for $days days" '' @('shutting down does not count: Windows keeps its old state. Restart does') 'restart the PC (Restart, not Shut down)' }
    if ((Get-Reg 'HKLM\SYSTEM\CurrentControlSet\Control\Power\User\PowerSchemes' 'ActivePowerScheme') -eq 'a1841308-3541-4fab-bc81-f71556f20b4a') { Add-Finding 'power-saver' 'Tidy up' 'Windows is set to save power, which makes it slow' '' @('the Power saver plan holds the processor back') 'Settings, System, Power: choose Balanced' }
    $drive = Get-Partition -DriveLetter $env:SystemDrive[0]; if ($drive -and "$((Get-PhysicalDisk | Where-Object { $_.DeviceId -eq $drive.DiskNumber }).MediaType)" -eq 'HDD') { Add-Finding 'old-disk' 'Tidy up' 'Windows runs from an old-style spinning disk' '' @('this is the biggest reason a PC feels slow') 'moving Windows to an SSD is the best speed-up money can buy for this PC' }

    # What starts with Windows
    $names = @(foreach ($k in 'HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run', 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run', 'HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run') {
            $list = if ($k -match 'WOW') { 'Run32' } else { 'Run' }
            foreach ($v in Get-Values $k) { $flag = Get-Reg "$($k.Substring(0,4))\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\$list" $v.Name; if ($v.Name -and -not ($flag -is [byte[]] -and $flag.Count -and ($flag[0] -band 1)) -and $v.Name -notmatch '(?i)^securityhealth') { $v.Name } }
        }) | Select-Object -Unique
    if ($names.Count -ge 8) { Add-Finding 'startup-many' 'Tidy up' "$($names.Count) programs start with Windows" (($names | Select-Object -First 12) -join ', ') @('each one makes start-up longer and stays in memory') 'press Ctrl+Shift+Esc, open Startup apps, and disable the ones not needed every day' }
    if ($IsAdmin) {
        $boot = @(Get-Events @{ LogName = 'Microsoft-Windows-Diagnostics-Performance/Operational'; Id = 100 } 30 5)[0]
        if ($boot) {
            $x = @{}; foreach ($d in ([xml]$boot.ToXml()).Event.EventData.Data) { $x[$d.Name] = $d.'#text' }; $sec = [int]([long]$x.BootTime / 1000)
            if ($sec -ge 90) { $slow = @(Get-Events @{ LogName = 'Microsoft-Windows-Diagnostics-Performance/Operational'; Id = 101, 102, 103 } 30 20 | ForEach-Object { $d = ([xml]$_.ToXml()).Event.EventData.Data | Where-Object { $_.Name -in 'FriendlyName', 'Name' } | Select-Object -First 1; $d.'#text' } | Where-Object { $_ } | Select-Object -Unique -First 4); Add-Finding 'slow-boot' 'Tidy up' "Windows takes $sec seconds to start" $(if ($slow) { "slowest: $($slow -join ', ')" }) @('Windows timed its own last start') 'turn off start-up programs that are not needed, starting with the slowest' }
        }
    }
    else { Add-Gap 'How long Windows takes to start' 'needs admin rights' }
}

# ---------------------------------------------------------------- clutter

$JunkDays = 7
function Get-OldFiles([string]$Folder) {
    # Only files nobody has touched for a week. Programs may still be using newer ones.
    $limit = [DateTime]::UtcNow.AddDays(-$JunkDays); $stack = New-Object Collections.Stack; $stack.Push($Folder)
    while ($stack.Count) { try { foreach ($f in ([IO.DirectoryInfo]$stack.Pop()).EnumerateFileSystemInfos()) { $a = [int]$f.Attributes; if ($a -band 1024) { continue }; if ($a -band 16) { $stack.Push($f.FullName) } elseif ($f.LastWriteTimeUtc -lt $limit -and $f.CreationTimeUtc -lt $limit) { $f } } } catch { } }
}
function Test-Clutter {
    $places = @($env:TEMP, "$env:LOCALAPPDATA\Temp", "$env:LOCALAPPDATA\CrashDumps", "$Win\Temp", "$Win\SoftwareDistribution\Download") | Where-Object { $_ -and [IO.Directory]::Exists($_) } | ForEach-Object { (Get-Item -LiteralPath $_).FullName } | Select-Object -Unique
    $sizes = @(foreach ($p in $places) { if ((Left) -lt 4) { break }; $sum = 0; foreach ($f in Get-OldFiles $p) { $sum += $f.Length }; if ($sum -gt 50mb) { @{ path = $p; size = $sum } } })
    $total = 0; foreach ($x in $sizes) { $total += $x.size }
    if ($total -ge 1gb) { Add-Finding 'junk' 'Tidy up' ('{0:n1} GB of leftover files can be cleared' -f ($total / 1gb)) (($sizes | ForEach-Object { '{0} {1:n1} GB' -f $_.path, ($_.size / 1gb) }) -join '; ') @("only temporary files nobody has touched for $JunkDays days") 'delete them. Cannot be undone' @(@{ type = 'junk'; paths = @($sizes | ForEach-Object { $_.path }) }) }
    if ([IO.Directory]::Exists("$($env:SystemDrive)\Windows.old")) { Add-Finding 'windows-old' 'Tidy up' 'The previous version of Windows is still taking up space' "$($env:SystemDrive)\Windows.old" @('often 10 to 30 GB. It is only needed to go back to the old version') 'Settings, System, Storage, Temporary files: tick Previous Windows installation' }
}
