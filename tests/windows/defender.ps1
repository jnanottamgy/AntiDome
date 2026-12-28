# Does Microsoft Defender leave AntiDome alone? For a throwaway Windows 11 machine with every protection on.
$root = Split-Path -Parent (Split-Path -Parent $PSScriptRoot); $bad = 0
function Check([string]$What, [bool]$Ok) { if ($Ok) { "ok: $What" } else { "FAIL: $What"; $script:bad++ } }
foreach ($p in @((Get-MpPreference).ExclusionPath)) { if ($p) { Remove-MpPreference -ExclusionPath $p } }   # GitHub tells Defender to ignore the whole disk. People at home don't
$s = Get-MpComputerStatus; Check 'protection is fully on and nothing is excluded' ($s.RealTimeProtectionEnabled -and $s.BehaviorMonitorEnabled -and -not @((Get-MpPreference).ExclusionPath | Where-Object { $_ }).Count)

$skill = "$env:USERPROFILE\.agents\skills\antidome"; Copy-Item "$root\skills\antidome" $skill -Recurse   # each file is checked as it arrives
$mp = @(Get-ChildItem "$env:ProgramData\Microsoft\Windows Defender\Platform\*\MpCmdRun.exe" | ForEach-Object { $_.FullName })[-1]; if (-not $mp) { $mp = "$env:ProgramFiles\Windows Defender\MpCmdRun.exe" }
foreach ($folder in $skill, $root) { & $mp -Scan -ScanType 3 -File $folder -DisableRemediation | Out-Null; Check "Defender finds nothing in $folder" ($LASTEXITCODE -eq 0) }

$n = 0; do { $n++; $t = Get-Date; $report = @(& powershell -NoProfile -ExecutionPolicy Bypass -File "$skill\scripts\windows\antidome.ps1" scan); "  scan $n took $([int]((Get-Date) - $t).TotalSeconds) seconds: $($report | Where-Object { $_ -like 'Progress*' })" } while ($n -lt 5 -and "$report" -notmatch 'FIRST LOOK DONE')
Check 'the scan works' ("$report" -match 'FIRST LOOK DONE'); Start-Sleep -Seconds 15
$about = @(Get-MpThreatDetection | Where-Object { "$($_.Resources) $($_.ProcessName)" -match 'antidome' }); $about | ForEach-Object { "  $($_.Resources -join '; ')" }; Check 'Defender raised no alarm about AntiDome' (-not $about)
Check 'every file is still there' (@(Get-ChildItem $skill -Recurse -File).Count -eq @(Get-ChildItem "$root\skills\antidome" -Recurse -File).Count)
exit $bad
