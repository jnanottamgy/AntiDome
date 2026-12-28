#!/bin/bash
# Copies the AntiDome skill into the AI tools on this Mac or Linux computer. Uses no internet.
#   bash install.sh              install or update (asks first)
#   bash install.sh --yes        don't ask
#   bash install.sh --uninstall  take it out again
here=$(cd "$(dirname "$0")" && pwd); from=$here/skills/antidome; yes='' out=''
for a in "$@"; do case $a in --yes | -y) yes=1 ;; --uninstall) out=1 ;; *) sed -n '2,5p' "$0" | sed 's/^# \{0,1\}//'; exit 2 ;; esac; done
[ -f "$from/SKILL.md" ] || { echo "Can't find skills/antidome next to this file. Download the whole project first."; exit 1; }

# One shared folder serves Codex, Cursor, Copilot, Gemini CLI, OpenCode, Goose, Windsurf and many more.
# Claude Code and a few others only read their own folder, so they get a copy if they are installed.
places=("$HOME/.agents/skills")
{ [ -d "$HOME/.claude" ] || command -v claude >/dev/null 2>&1; } && places+=("$HOME/.claude/skills")
for d in .gemini/config .continue .openclaw .trae .trae-cn .codebuddy .kode .hermes .bob .aider-desk .lingma .neovate .snowflake/cortex .ona .adal; do [ -d "$HOME/$d" ] && places+=("$HOME/$d/skills"); done
ours() { grep -qs '^name: antidome$' "$1/antidome/SKILL.md"; }   # never touch a folder that isn't ours

if [ -n "$out" ]; then
  n=0; for p in "${places[@]}"; do if ours "$p"; then find "${p:?}/antidome" -depth -delete && echo "removed from ${p/#$HOME/~}" && n=$((n + 1)); fi; done
  [ $n = 0 ] && echo 'AntiDome was not installed.'
  [ -d "$HOME/.antidome" ] && echo 'Your notes and quarantined files are still in ~/.antidome. Delete that folder yourself if you no longer need them.'
  exit 0
fi
echo "AntiDome will be copied to:"; for p in "${places[@]}"; do echo "  ${p/#$HOME/~}/antidome"; done
if [ -z "$yes" ]; then printf 'Go ahead? [Y/n] '; read -r a || a=n; case $a in '' | [Yy]*) ;; *) echo 'Nothing was changed.'; exit 0 ;; esac; fi
for p in "${places[@]}"; do
  if [ -e "$p/antidome" ] && ! ours "$p"; then echo "skipped ${p/#$HOME/~}: something else is already called antidome there"; continue; fi
  ours "$p" && find "${p:?}/antidome" -depth -delete
  mkdir -p "$p/antidome" && cp -R "$from/." "$p/antidome/" && echo "installed in ${p/#$HOME/~}"
done
echo; echo 'Done. Open your AI and say:  check my PC with AntiDome'; echo '(If it was already open, start a new chat first.)'
