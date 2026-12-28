#!/bin/bash
# Other Linux families, each in a throwaway container: a clean system raises no suspicion, and a fake is found, fixed and put back.
#   bash tests/unix/families.sh [IMAGE ...]      needs Docker
if [ "$1" = --inside ]; then
  export HOME=/root ANTIDOME_HOME=/tmp/home ANTIDOME_DEBUG=1; cp -r /src/skills/antidome /tmp/antidome; tool=/tmp/antidome/scripts/unix/antidome.sh
  dome() { bash $tool "$@" 2>>/tmp/errors; }; all() { dome scan $1 >/tmp/report; for n in 1 2 3 4 5 6; do grep -q '^Progress: FINISHED' /tmp/report && return; dome scan >/tmp/report; done; echo '  !! the scan never finished'; }
  all; head -1 /tmp/report | cut -d'|' -f2; awk -F'\t' '$3 == "Danger" || $3 == "Suspicious" { print "  !! false alarm on a clean system: " $4 " | " $5 }' /tmp/home/findings | cut -c1-200
  me=$(ls -dt /home/*/ 2>/dev/null | head -1); f=${me:-/root/}Downloads/invoice.pdf.sh; mkdir -p "${f%/*}"; [ -n "$me" ] && chown "$(stat -c %u "$me")" "${f%/*}"; printf '#!/bin/bash\n:\n' >"$f"; chmod 755 "$f"
  dome look >/dev/null; all --fresh; n=$(K=$f awk -F'\t' '$1 == ENVIRON["K"] { print $2 }' /tmp/home/findings)
  if [ -z "$n" ]; then echo '  !! the fake was not found'; else dome fix "$n" --yes >/tmp/o; [ -e "$f" ] && echo "  !! the fix did nothing: $(tail -1 /tmp/o)"; dome undo "$n" >/tmp/o; [ -x "$f" ] || echo "  !! undo did nothing: $(tail -1 /tmp/o)"; fi
  grep -v '^\[' /tmp/errors | sort | uniq -c | sort -rn | head -3 | cut -c1-200 | sed 's/^/  !! the engine complained:/'; exit
fi
cd "$(dirname "$0")/../.." || exit 1; bad=''
[ $# -gt 0 ] || set -- archlinux manjarolinux/base fedora:44 rockylinux/rockylinux:10 debian:13 debian:11 linuxmintd/mint22-amd64 kalilinux/kali-rolling
for image in "$@"; do
  o=$(docker run --rm --network none --user root -v "$PWD:/src:ro" --entrypoint bash "$image" /src/tests/unix/families.sh --inside 2>&1)
  case $o in *'!!'* | '') bad="$bad $image"; echo "$image:"; printf '%s\n' "${o:-  !! no answer}" ;; *) echo "ok: $image,$(printf '%s\n' "$o" | grep -v '^Unable\|^latest\|Pull\|Digest\|Status\|: ' | tail -1)" ;; esac
done
[ -z "$bad" ] && echo '== ALL GOOD' || { echo "== PROBLEMS:$bad"; exit 1; }
