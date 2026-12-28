#!/bin/bash
# Installs into an empty home, checks that it works from there, and takes it out again.
cd "$(dirname "$0")/.." || exit 9; HOME=$(mktemp -d); export HOME; bad=0
check() { if eval "$2"; then echo "ok: $1"; else echo "FAIL: $1"; bad=1; fi; }
mkdir -p "$HOME/.claude/skills/other" "$HOME/.trae/skills/antidome"; echo mine >"$HOME/.trae/skills/antidome/notes.txt"
echo n | bash install.sh >/dev/null; check 'saying no changes nothing' '[ ! -e "$HOME/.agents" ]'
bash install.sh --yes >"$HOME/out"; check 'shared folder' 'cmp -s skills/antidome/SKILL.md "$HOME/.agents/skills/antidome/SKILL.md"'; check 'Claude Code folder' '[ -f "$HOME/.claude/skills/antidome/data/signs.tsv" ]'
check "someone else's folder is left alone" '[ "$(ls "$HOME/.trae/skills/antidome")" = notes.txt ]'
echo old >"$HOME/.agents/skills/antidome/stale.txt"; bash install.sh --yes >/dev/null; check 'updating removes old files' '[ ! -e "$HOME/.agents/skills/antidome/stale.txt" ]'
check 'it runs from there' 'bash "$HOME/.agents/skills/antidome/scripts/unix/antidome.sh" scan --seconds 15 | grep -q "^ANTIDOME"'
bash install.sh --uninstall >/dev/null; check 'uninstall' '[ ! -e "$HOME/.agents/skills/antidome" ] && [ ! -e "$HOME/.claude/skills/antidome" ]'; check 'other skills are untouched' '[ -d "$HOME/.claude/skills/other" ] && [ -f "$HOME/.trae/skills/antidome/notes.txt" ]'
exit $bad
