# The tests

**Don't run these on your own computer.** They plant fake malware (harmless, but it looks real), change settings, and only clean up after themselves on throwaway machines. GitHub runs all of them for every change.

| File | What it checks |
|---|---|
| `windows/run.ps1`, `unix/run.sh` | The full test, below |
| `windows/as-standard-user.ps1` | The same, as a user without admin rights |
| `unix/families.sh` | Arch, Manjaro, Fedora, Rocky, Debian, Mint and Kali: no false alarm on a clean system, and a fake is found, fixed and put back |
| `windows/unit.ps1` | The logic alone: reading commands, spotting signs, cleaning text. Safe to run anywhere |
| `windows/defender.ps1` | Microsoft Defender leaves AntiDome alone and lets it work |
| `install.ps1`, `install.sh` | The installers |

## The full test

1. Scan a clean machine. Nothing may be rated Danger.
2. Plant the fakes, listed in `windows/fakes.ps1` and at the top of `unix/run.sh`.
3. Scan again. Compare everything before and after: looking must change nothing.
4. Every fake must be found, with at least the rating it deserves. Some can't be judged by rules, such as a mail rule that forwards invoices. `look` has to show those, so the AI can judge them.
5. Fix the ones that can be undone, check that each is gone, undo them all, and compare again: every file, date and setting must be exactly as it was.
6. A flood: hundreds of bad files and ransom notes at once, scanned in short runs so that time runs out in the middle. All must be found, fixed with one command and put back with one command.
7. Clean up.

If you add a check to AntiDome, add a fake for it.
