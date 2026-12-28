# Installs into an empty home, checks that it works from there, and takes it out again.
$root = Split-Path -Parent $PSScriptRoot; $home2 = Join-Path $env:TEMP "adinstall$(Get-Random)"; $env:USERPROFILE = $home2; $shell = (Get-Process -Id $PID).Path; $bad = 0
function Check([string]$What, [bool]$Ok) { if ($Ok) { "ok: $What" } else { "FAIL: $What"; $script:bad++ } }
function Setup { & $shell -NoProfile -ExecutionPolicy Bypass -File "$root\install.ps1" @args }
[void](New-Item -ItemType Directory -Force "$home2\.claude\skills\other", "$home2\.trae\skills\antidome"); Set-Content "$home2\.trae\skills\antidome\notes.txt" 'mine'
[void](Setup -Yes); $a = "$home2\.agents\skills\antidome"
Check 'shared folder' (Test-Path "$a\SKILL.md"); Check 'Claude Code folder' (Test-Path "$home2\.claude\skills\antidome\data\signs.tsv"); Check "someone else's folder is left alone" (@(Get-ChildItem "$home2\.trae\skills\antidome").Count -eq 1)
Set-Content "$a\stale.txt" 'old'; [void](Setup -Yes); Check 'updating removes old files' (-not (Test-Path "$a\stale.txt"))
Check 'it runs from there' ([bool]((& $shell -NoProfile -ExecutionPolicy Bypass -File "$a\scripts\windows\antidome.ps1" scan --seconds 15) -match '^ANTIDOME'))
[void](Setup -Uninstall); Check 'uninstall' (-not (Test-Path $a) -and -not (Test-Path "$home2\.claude\skills\antidome")); Check 'other skills are untouched' ((Test-Path "$home2\.claude\skills\other") -and (Test-Path "$home2\.trae\skills\antidome\notes.txt"))
exit $bad
