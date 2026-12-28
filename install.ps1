# Copies the AntiDome skill into the AI tools on this Windows PC. Uses no internet.
#   Right-click this file and choose "Run with PowerShell", or in a terminal:
#   powershell -ExecutionPolicy Bypass -File install.ps1              install or update (asks first)
#   powershell -ExecutionPolicy Bypass -File install.ps1 -Yes         don't ask
#   powershell -ExecutionPolicy Bypass -File install.ps1 -Uninstall   take it out again
param([switch]$Yes, [switch]$Uninstall)
$ErrorActionPreference = 'Stop'; $from = Join-Path $PSScriptRoot 'skills\antidome'; $me = $env:USERPROFILE
if (-not (Test-Path "$from\SKILL.md")) { "Can't find skills\antidome next to this file. Download the whole project first."; exit 1 }

# One shared folder serves Codex, Cursor, Copilot, Gemini CLI, OpenCode, Goose, Windsurf and many more.
# Claude Code and a few others only read their own folder, so they get a copy if they are installed.
$places = @("$me\.agents\skills")
if ((Test-Path "$me\.claude") -or (Get-Command claude -ErrorAction SilentlyContinue)) { $places += "$me\.claude\skills" }
foreach ($d in '.gemini\config', '.continue', '.openclaw', '.trae', '.trae-cn', '.codebuddy', '.kode', '.hermes', '.bob', '.aider-desk', '.lingma', '.neovate', '.snowflake\cortex', '.ona', '.adal') { if (Test-Path "$me\$d") { $places += "$me\$d\skills" } }
function Test-Ours([string]$p) { (Test-Path "$p\antidome\SKILL.md") -and [bool](Select-String -LiteralPath "$p\antidome\SKILL.md" -Pattern '^name: antidome$' -Quiet) }   # never touch a folder that isn't ours
function Short([string]$p) { $p.Replace($me, '~') }

if ($Uninstall) {
    $n = 0; foreach ($p in $places) { if (Test-Ours $p) { Remove-Item -LiteralPath "$p\antidome" -Recurse -Force; "removed from $(Short $p)"; $n++ } }
    if (-not $n) { 'AntiDome was not installed.' }
    if (Test-Path "$me\.antidome") { 'Your notes and quarantined files are still in ~\.antidome. Delete that folder yourself if you no longer need them.' }
    exit 0
}
'AntiDome will be copied to:'; foreach ($p in $places) { "  $(Short $p)\antidome" }
if (-not $Yes) { $a = Read-Host 'Go ahead? [Y/n]'; if ($a -and $a -notmatch '^[Yy]') { 'Nothing was changed.'; exit 0 } }
foreach ($p in $places) {
    if ((Test-Path "$p\antidome") -and -not (Test-Ours $p)) { "skipped $(Short $p): something else is already called antidome there"; continue }
    if (Test-Ours $p) { Remove-Item -LiteralPath "$p\antidome" -Recurse -Force }
    [void](New-Item -ItemType Directory -Force "$p\antidome"); Copy-Item -Path "$from\*" -Destination "$p\antidome" -Recurse -Force; "installed in $(Short $p)"
}
''; 'Done. Open your AI and say:  check my PC with AntiDome'; '(If it was already open, start a new chat first.)'
if (-not $Yes) { [void](Read-Host 'Press Enter to close') }
