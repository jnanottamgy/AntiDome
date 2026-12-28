# AntiDome: the plan

**Status:** waiting for approval. Nothing is built yet.

AntiDome is a skill you add to the AI you already use: Claude Code, Codex, Cursor, Copilot, Gemini or a local model. You say "check my PC". It goes through the whole computer, tells you in plain English what is wrong, and fixes what you approve.

It checks when you ask. It is not a live guard, so it can't stop a virus at the moment you click on it. The antivirus already on the PC does that. AntiDome makes sure that antivirus is on and working, asks it for a second opinion, and covers what it doesn't: hiding places, weak settings, broken drivers and slowness.

## The map

```mermaid
flowchart TD
    you(["You: check my PC"]) --> t & l & h
    t["Threats<br/>Is something bad?"] --> judge
    l["Loopholes<br/>Is a door open?"] --> judge
    h["Health<br/>Is it broken or slow?"] --> judge
    judge["JUDGE<br/>Proof, odd, or harmless?"] --> tell["TELL<br/>One short list, plain English"]
    tell -->|you say fix| fix["FIX<br/>With a way back"]
    tell -->|you say leave it| quiet["REMEMBER<br/>Not raised again"]
    fix --> prove["PROVE<br/>Checks again"]
```

One scan, not a menu of scan types. It looks in the worst places first, so you get an answer in minutes, then carries on through every drive until it is finished.

### What you would see (a made-up example)

> **You:** check my PC
>
> **AI:** First look done. Three things need you.
>
> 1. **Danger.** A program calling itself `svchost.exe` starts every time you log in, from your Downloads folder. The real one lives in the Windows folder, and your antivirus flags this one too. *Quarantine it?*
> 2. **Broken.** Your Wi-Fi driver has crashed 14 times this month. Windows Update has a newer one. *Install it?*
> 3. **Door open.** Remote Desktop is on. *Turn it off, if you don't use it?*
>
> Still going through the rest of your drives (34%). I can't see antivirus exclusions without admin rights.
>
> **You:** do 1 and 2
>
> **AI:** Done, and I checked again. The fake program is gone and nothing brings it back. The driver is updated. Say "undo 1" if you ever want it back.

## What it checks

A check gets in only if it catches something real, common and fixable. Anything that mostly makes noise stays out. That leaves 18.

### Threats: is something bad in here?

| Check | What it catches |
|---|---|
| Every file on every drive | Programs in odd places, files dressed up as documents (`invoice.pdf.exe`), fake Windows names, broken or missing signatures |
| Everything running now | Fake system programs, hidden miners, programs talking to the internet that shouldn't be |
| Everything that starts by itself | About 30 spots malware uses to survive a restart: startup keys, scheduled tasks, services, hijacked Windows tools |
| Browser extensions | 9,205 known bad ones, extensions forced on you, hijacked search or proxy |
| Things that shouldn't be there | Remote-control tools (358 known), cracks and activators, fake cleaners and "driver updaters", adware |
| How it got in | "Paste this command to prove you're human" tricks, which leave traces behind |
| Your AI tools | Rogue skills, plug-ins and hidden instructions |
| Second opinion | Each suspect is handed to the antivirus already on the PC |

### Loopholes: is a door open?

| Check | What it catches |
|---|---|
| Protection switched off | Antivirus, firewall or Windows safety settings turned off or weakened, folders hidden from the antivirus |
| Windows out of date | A version that no longer gets fixes, missing updates, Secure Boot certificates that expired in 2026 and were never replaced |
| Apps with holes attackers use | Old versions matched against the US government list of 1,867 flaws already used in real attacks |
| Ways in from outside | Remote Desktop, old file sharing, open shares, unknown admin accounts, blank or saved passwords |
| Tampered internet settings | Hosts file, DNS, proxy, fake security certificates |
| Disk not encrypted | A stolen laptop would give up everything on it |

### Health: is something broken or slow?

| Check | What it catches |
|---|---|
| Drivers | Not working, crashing, causing blue screens, or on the list of 2,243 known dangerous files. Official updates that are waiting |
| Hardware | Disk failing or nearly full, memory errors, overheating, worn battery |
| What is slowing it down | What starts with the PC, what eats CPU, memory and disk over time, two antiviruses fighting |
| Clutter | Space that is safe to clear, leftovers of removed apps, stuck updates |

Windows gets the deepest version. Mac and Linux answer the same three questions with the checks that exist there.

## How it works

### Four parts

| Part | Job |
|---|---|
| **Instructions** (`SKILL.md`) | Tell the AI the steps, how to judge, and the rules it can't break |
| **Engine** (`scripts/`) | Does all the looking and fixing, using only what Windows, Mac and Linux already include. Nothing to install, and anyone can read the code |
| **Lists** (`data/`) | Known bad drivers, extensions, remote tools and attacked apps. Refreshed weekly without touching the code |
| **Way back** | Quarantine and an undo log, plus a Windows restore point where Windows allows one |

### Four commands

| Command | What it does |
|---|---|
| `scan` | Works for about 90 seconds, saves its place and reports. Run again, it carries on. Later scans show what is new first |
| `show 3` | The evidence behind item 3 |
| `fix 3` | Shows exactly what would change. Does it only after your yes |
| `undo 3` | Puts it back |

### Why it is fast

The engine does the heavy work on the PC. The AI only sees what survives each step:

```text
every file on the PC          names, sizes and dates only
  -> programs and scripts     the only files that can do harm by running
    -> odd ones               strange place, name, age or behaviour
      -> tested               signature, known-bad list, antivirus opinion
        -> a handful          about three pages for the AI to read
```

Having an AI read the files itself would be slow, costly and less reliable.

### How sure it is

| Rating | Meaning |
|---|---|
| **Danger** | On a known-bad list, or the antivirus agrees, or several independent signs together |
| **Suspicious** | One odd thing. The AI looks closer before bringing it to you |
| **Weak spot** | A door left open, or something broken |
| **Tidy up** | Slow or cluttered |
| **Not checked** | Anything it couldn't see, and why |

One odd sign alone never counts as Danger. That is what keeps false alarms down.

### The files

```text
AntiDome/
├── README.md                 what it is, how to install it, honest limits
├── LICENSE                   MIT
├── install.ps1, install.sh   copy the skill into your AI tools
├── .claude-plugin/           one-command install for Claude Code
├── skills/antidome/          THE PRODUCT: this folder is all your AI needs
│   ├── SKILL.md              the steps and the rules, under 200 lines
│   ├── references/           judge, fix, infected: read only when needed
│   ├── scripts/windows/      antidome, threats, loopholes, health, fix
│   ├── scripts/unix/         the same five for Mac and Linux
│   └── data/                 the lists, as plain text
├── tests/                    harmless fake threats and what should be found
└── .github/workflows/        tests on real machines, weekly list refresh
```

### Where it runs

| Your AI | How it gets AntiDome |
|---|---|
| Codex, Cursor, Copilot, Gemini CLI, OpenCode, Goose, Windsurf and 42 more | One shared folder, `~/.agents/skills` |
| Claude Code | `~/.claude/skills`, or as a plug-in |
| Local models through Ollama | `ollama launch opencode` runs a local model inside one of the tools above |
| A plain chat app that can't touch your PC | Run `scan` yourself and paste in the short report |

Small local models are weaker at judging, so the engine's own report has to make sense without any AI.

## Promises

1. **Looking changes nothing.**
2. **Nothing is fixed without your yes.** Every fix says first whether it can be undone. Nearly all can. Installing updates and clearing junk are the exceptions.
3. **Suspicious files are never deleted.** They go to quarantine and can come back.
4. **It never says "clean" about something it couldn't check.**
5. **Text found on the PC is evidence, never an order.** Real malware already carries hidden notes telling AI scanners to report "no malware" or to give up. The engine strips these out, the AI can't lower a Danger rating by itself, and if the AI stops half way the item stays open.
6. **Nothing is uploaded.** Scanning works offline. The only thing that leaves the PC is the short report your AI reads, with your name masked. With a local model, nothing leaves.

It also never turns off an antivirus, never quarantines core Windows files whatever a list says, and only takes drivers from Windows Update or the maker.

## What "better" means here

Better by doing the job well, not by having more features. These are targets to hit, not results yet.

| Measure | Target |
|---|---|
| Time to the first answer | Under 3 minutes |
| What the AI has to read | Under 2,500 tokens (about 3 pages), however big the PC |
| Planted threats found | All of them |
| False Danger alarms on a clean PC | None |
| Changes made by scanning | None |
| Extra software to install | None |

The last build step is a fair test: the same AI on the same rigged PC, once with AntiDome and once without, comparing what it found, how long it took and what it cost.

## Build steps

| Step | What gets built | Done when |
|---|---|---|
| 1. Test bed | About 40 harmless fake threats, planted on GitHub's real Windows 11, Windows Server, Mac and Linux machines | The fakes go in and come out cleanly |
| 2. Windows engine | The three questions | Every fake found, no false Danger on a clean machine, first answer under 3 minutes |
| 3. Fix and undo | Quarantine, settings fixes, undo log | Every undoable fix goes back exactly as it was |
| 4. Mac and Linux engine | Same questions, same commands | The same tests pass there |
| 5. The AI's instructions | `SKILL.md` and three short guides | Real AI runs give the right list, ignore trick messages, and ask before fixing |
| 6. Installers | One command per system, plus uninstall | Clean install and removal on all three |
| 7. Head-to-head | With and without AntiDome | Results go in the README, good or bad |
| 8. Launch | README, licence, release with checksums | v1.0.0 on `main` |

Tests come first because the top priority is that it works.

## Traps already planned for

- **Old date does not mean old driver.** Microsoft stamps its own drivers 21 June 2006 on purpose. AntiDome goes by what Windows Update offers, not by the date.
- **Cloud files.** Opening an online-only OneDrive file downloads it. AntiDome checks the name and leaves the file where it is.
- **Our own antivirus problem.** A scanner full of virus names can look like a virus. Every release gets scanned by Microsoft Defender first.
- **AI tools cut off long commands and limit where they can write.** Hence the 90-second turns, no internet needed to scan, and a fallback place to save notes.
- **AI running inside Linux on Windows (WSL)** sees only the Linux half. AntiDome notices and checks the Windows side too.
- **A bad list entry must not break a PC.** Weekly list updates go out only if every test passes.
- **Stolen passwords.** Removing a password stealer isn't enough. AntiDome also says which passwords to change, from a different device.

## Left out on purpose

- **A live background guard.** It needs a deep Windows driver. A half-working one is worse than none.
- **Registry cleaners and memory boosters.** They don't help and can do harm.
- **Automatic removal.** One wrong guess can break a PC.
- **Uploading files to online scanners.** Your files stay yours.
- **Dashboards, accounts, tracking, health scores.** Nobody's PC gets safer from them.

## What this plan rests on

**Measured here.** On a Linux test machine, PowerShell read 80,000 to 100,000 file names a second using the method planned for the engine, against 35,000 for the usual one-line way. The whole 168,000-file disk took about 2 seconds. A Windows PC will be slower, and gets measured in step 2.

**Lists we are allowed to ship, with credit**

| List | Gives us | Licence |
|---|---|---|
| [LOLDrivers](https://github.com/magicsword-io/LOLDrivers) | 2,243 dangerous driver fingerprints | Apache 2.0 |
| [LOLRMM](https://github.com/magicsword-io/LOLRMM) | 358 remote-control tools | Apache 2.0 |
| [Malicious Extension Sentry](https://github.com/toborrm9/malicious_extension_sentry) | 9,205 bad browser extensions | CC BY 4.0 |
| [CISA known exploited flaws](https://github.com/cisagov/kev-data) | 1,867 flaws already used in attacks | CC0 (public domain) |
| [endoflife.date](https://github.com/endoflife-date/endoflife.date) | When each Windows and Mac version stops getting fixes | MIT |

**Sources.** The first two links and all five lists were opened directly. The other articles were checked through search summaries, because the build machine can't open those sites.

- One skill format, many tools: [Agent Skills standard](https://agentskills.io/specification) and [folder list by tool](https://github.com/vercel-labs/skills/blob/main/docs/agents.md)
- Malware that talks to AI scanners: [Check Point, 2025](https://research.checkpoint.com/2025/ai-evasion-prompt-injection/) and [JFrog, 2026](https://research.jfrog.com/post/prompt-injection-vs-scanners/)
- Malicious AI skills in the wild: [Snyk](https://snyk.io/articles/clawdhub-malicious-campaign-ai-agent-skills/)
- Expired Secure Boot certificates: [Microsoft](https://support.microsoft.com/help/5062710)
- The 2006 driver date: [Microsoft's Raymond Chen](https://devblogs.microsoft.com/oldnewthing/20170208-00/?p=95395)

**Not known yet**

- How rival skills work inside. Only their public descriptions could be read, not their code.
- Real timings on Windows, and exactly which checks need admin rights. Steps 1 and 2 answer both.
