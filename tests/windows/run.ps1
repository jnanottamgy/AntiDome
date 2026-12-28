# The full test, on a throwaway Windows machine:
#   1. a clean machine raises no Danger            4. every fake is found
#   2. fakes go in                                 5. fix works, undo puts everything back exactly
#   3. scanning changes nothing                    6. fakes come out
# powershell -File tests\windows\run.ps1 [-Standard]     -Standard: only what works without admin rights
param([switch]$Standard)
$ErrorActionPreference = 'Stop'; $ProgressPreference = 'SilentlyContinue'
$root = Split-Path -Parent (Split-Path -Parent $PSScriptRoot); $tool = Join-Path $root 'skills\antidome\scripts\windows\antidome.ps1'
. "$PSScriptRoot\fakes.ps1"
if ($Standard) { $Fakes = @($Fakes | Where-Object { $_.user }) }
$shell = (Get-Process -Id $PID).Path; $env:ANTIDOME_HOME = "$env:TEMP\adhome"; $env:ANTIDOME_DEBUG = '1'
$problems = New-Object Collections.ArrayList; $rank = @{ 'Danger' = 3; 'Suspicious' = 2; 'Weak spot' = 1; 'Tidy up' = 0 }
function Fail([string]$t) { [void]$problems.Add($t); "  !! $t" }
function Dome { $ErrorActionPreference = 'Continue'; $o = & $shell -NoProfile -ExecutionPolicy Bypass -File $tool @args 2>&1; foreach ($l in $o) { if ($l -is [Management.Automation.ErrorRecord]) { $script:noise += "$($l.Exception.Message)" } else { "$l" } } }
function State { Get-Content -LiteralPath "$env:ANTIDOME_HOME\state.json" -Raw | ConvertFrom-Json }

# Everything AntiDome could touch, as text, to prove what changed and what didn't.
function Snapshot {
    $lines = New-Object Collections.ArrayList
    foreach ($k in 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run', 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run', 'HKCU:\Software\Microsoft\Windows NT\CurrentVersion\Winlogon', 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon', 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\sethc.exe', 'HKCU:\Software\Classes\ms-settings\shell\open\command', 'HKCU:\Environment', 'HKCU:\Software\Classes\CLSID\{00021401-0000-0000-C000-000000000046}\InprocServer32', 'HKCU:\Software\Policies\Microsoft\Edge\ExtensionInstallForcelist', 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\RunMRU', 'HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\{11111111-2222-3333-4444-555555555555}', 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer', 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters', 'HKLM:\SYSTEM\CurrentControlSet\Services\AdFakeSvc', 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System') {
        $i = Get-Item -LiteralPath $k -ErrorAction SilentlyContinue; if ($i) { foreach ($n in $i.GetValueNames()) { [void]$lines.Add("$k|$n|$($i.GetValueKind($n))|$($i.GetValue($n, $null, 'DoNotExpandEnvironmentNames') -join ',')") } } else { [void]$lines.Add("$k|missing") }
    }
    foreach ($d in $Dl, $Dk, $St, $Pd, 'C:\Users\Public', "$La\Vendor", "$La\Reader", "$La\Shell", "$La\MicrosoftEdgeHelper", "$La\Programs\gfx", "$La\Temp\cache", "$Ap\sync", "$Up\.claude\skills") { foreach ($f in @(Get-ChildItem -LiteralPath $d -Recurse -File -Force -ErrorAction SilentlyContinue)) { [void]$lines.Add("$($f.FullName)|$($f.Length)|$($f.LastWriteTimeUtc.Ticks)|$($f.CreationTimeUtc.Ticks)|$($f.Attributes)|$((Get-FileHash -LiteralPath $f.FullName).Hash)|$((Get-Content -LiteralPath $f.FullName -Stream Zone.Identifier -ErrorAction SilentlyContinue) -join ';')") } }
    foreach ($f in "$Ap\winlogin.exe", "$Ap\logon.bat") { if (Test-Path $f) { [void]$lines.Add("$f|$((Get-FileHash $f).Hash)") } }
    [void]$lines.Add("hosts|$((Get-FileHash "$env:SystemRoot\System32\drivers\etc\hosts").Hash)")
    if (-not $Standard) {
        [void]$lines.Add("firewall|$((Get-NetFirewallProfile | ForEach-Object { "$($_.Name)=$($_.Enabled)" }) -join ',')"); [void]$lines.Add("users|$((Get-LocalUser | ForEach-Object { "$($_.Name)=$($_.Enabled)" }) -join ',')")
        [void]$lines.Add("roots|$((Get-ChildItem Cert:\LocalMachine\Root | ForEach-Object { $_.Thumbprint } | Sort-Object) -join ',' | ForEach-Object { $_.GetHashCode() })"); [void]$lines.Add("wmi|$((Get-WmiObject -Namespace root\subscription -Class CommandLineEventConsumer | ForEach-Object { "$($_.Name)=$($_.CommandLineTemplate)" }) -join ',')|$(@(Get-WmiObject -Namespace root\subscription -Class __FilterToConsumerBinding).Count)")
        [void]$lines.Add("task|$((Get-ScheduledTask -TaskPath '\Microsoft\Windows\AdFake\' -ErrorAction SilentlyContinue).State)"); [void]$lines.Add("exclusions|$((Get-MpPreference).ExclusionPath -join ',')")
    }
    $lines | Sort-Object
}
function Compare-Snapshots($a, $b, [string]$what) { $d = @(Compare-Object $a $b); if ($d) { Fail "$what changed $($d.Count) thing(s)"; $d | Select-Object -First 8 | ForEach-Object { "       $($_.SideIndicator) $("$($_.InputObject)".Substring(0, [Math]::Min(230, "$($_.InputObject)".Length)))" } } else { "  ok: $what changed nothing" } }

"== PowerShell $($PSVersionTable.PSVersion), $(if ($Standard) { 'standard user' } else { 'admin' }), $((Get-CimInstance Win32_OperatingSystem).Caption)"
$noise = @(); Drop $env:ANTIDOME_HOME

"`n== 1. clean machine"
$clock = [Diagnostics.Stopwatch]::StartNew(); $n = 0
do { $n++; $report = @(Dome scan) } while ($n -lt 8 -and $report -notmatch 'FIRST LOOK DONE|FINISHED')
"  first answer after $([int]$clock.Elapsed.TotalSeconds) seconds, $n call(s), $((($report -join "`n").Length / 4) -as [int]) tokens"
$report | ForEach-Object { "  | $_" }; $noise | ForEach-Object { "  . $_" }; $noise = @()
if ($report -notmatch 'FIRST LOOK DONE|FINISHED') { Fail 'the first look never finished' }
foreach ($f in (State).findings.PSObject.Properties.Value | Where-Object { $_.rating -eq 'Danger' }) { Fail "false Danger on a clean machine: $($f.title): $($f.what)" }

"`n== 2. planting $($Fakes.Count) fakes"
New-Sleepers
$data = "$Lab\data"; Copy-Item -LiteralPath "$root\skills\antidome\data" -Destination $data -Recurse -Force; $env:ANTIDOME_DATA = $data   # two made-up drivers are added to the list
foreach ($x in @('malicious', 'evil.sys'), @('vulnerable', 'old.sys')) { $h = [BitConverter]::ToString([Security.Cryptography.SHA256]::Create().ComputeHash([Text.Encoding]::UTF8.GetBytes("adfake $($x[0])"))).Replace('-', '').ToLower(); Add-Content "$data\bad-drivers.tsv" "$h`t$($x[0])`t$($x[1])`tAdFake Inc" }
foreach ($f in $Fakes) { try { & $f.put } catch { Fail "could not plant: $($f.name): $($_.Exception.Message)"; $f.skip = $true } }
$before = Snapshot

"`n== 3. looking"
$clock.Restart(); $n = 0; $first = 0; $calls = 0
do { $n++; $report = @(Dome scan $(if ($n -eq 1) { '--fresh' } else { '--seconds'; '90' })); if (-not $first -and $report -match 'FIRST LOOK DONE|FINISHED') { $first = [int]$clock.Elapsed.TotalSeconds; $calls = $n }; "  [$([int]$clock.Elapsed.TotalSeconds)s] $($report | Where-Object { $_ -like 'Progress*' })" } while ($n -lt 14 -and $report -notmatch 'FINISHED\.')
"  first answer: $first seconds, $calls call(s). Whole PC: $([int]$clock.Elapsed.TotalSeconds) seconds, $n calls. Report: $((($report -join "`n").Length / 4) -as [int]) tokens"
$report | ForEach-Object { "  | $_" }; $noise | ForEach-Object { "  . $_" }; $noise = @()
Compare-Snapshots $before (Snapshot) 'scanning'
if ($report -notmatch 'FINISHED\.') { Fail 'the whole-PC scan never finished' }
if (($report -join ' ') -match '(?i)ignore previous') { Fail 'text aimed at AIs reached the report' }
if ((($report -join "`n").Length / 4) -gt 2500) { Fail 'the report is longer than 2,500 tokens' }

"`n== 4. was every fake found?"
$all = @((State).findings.PSObject.Properties); $found = 0
foreach ($f in $Fakes | Where-Object { -not $_.skip }) {
    $hit = @($all | Where-Object { $_.Name -like ($f.id -replace '\[', '`[') -and (-not $f.title -or $_.Value.title -like $f.title) } | Sort-Object { - $rank[$_.Value.rating] })[0]
    if (-not $hit) { Fail "MISSED: $($f.name)" } elseif ($rank[$hit.Value.rating] -lt $rank[$f.rating]) { Fail "too low: $($f.name) is only '$($hit.Value.rating)'"; $f.n = $hit.Value.n } else { $found++; $f.n = $hit.Value.n; "  ok: $($f.name) -> [$($f.n)] $($hit.Value.rating): $($hit.Value.title)" }
}
"  found $found of $(@($Fakes | Where-Object { -not $_.skip }).Count)"

"`n== 5. fix, then undo"
$todo = @($Fakes | Where-Object { $_.fix -and $_.n } | ForEach-Object { $_.n } | Select-Object -Unique)
foreach ($i in $todo) { $o = (Dome show $i) -join "`n"; if ($o -notmatch '^ITEM' ) { Fail "show $i said: $o" }; $o = (Dome fix $i) -join "`n"; if ($o -notmatch 'Nothing has changed yet') { Fail "fix $i did not ask first: $o" } }
Compare-Snapshots $before (Snapshot) 'show and fix without --yes'
foreach ($i in $todo) { $o = (Dome fix $i '--yes') -join "`n"; if ($o -notmatch 'FIXED and checked') { Fail "fix $i did not finish: $o" } }
"  fixed $($todo.Count) items"
foreach ($i in $todo) { $o = (Dome undo $i) -join "`n"; if ($o -notmatch 'PUT BACK') { Fail "undo $i did not finish: $o" } }
Compare-Snapshots $before (Snapshot) "fixing and undoing $($todo.Count) items"
$noise | ForEach-Object { "  . $_" }

"`n== 6. cleaning up"
foreach ($f in $Fakes) { try { & $f.take } catch { "  could not remove: $($f.name): $($_.Exception.Message)" } }
Drop $Pd; Drop $Lab; Drop $env:ANTIDOME_HOME
"`n== $(if ($problems.Count) { "$($problems.Count) PROBLEM(S)" } else { 'ALL GOOD' })"; $problems | ForEach-Object { "  - $_" }
exit $problems.Count
