# How AntiDome works

For people who want to look under the hood before trusting it. That is a good habit.

## The idea

An AI is good at judging and explaining. It is slow and expensive at reading a million files, and it can be talked into things. Rules are the opposite. So AntiDome splits the work:

- **The engine** (`skills/antidome/scripts/`) knows the tricks of malware. It checks every file, every startup place and the health of the machine, and it does all the fixing. It is plain PowerShell on Windows and plain shell on Mac and Linux, using only what the system already has.
- **The AI** has common sense. The engine hands it a list of everything that didn't come with the system, and it asks what no rule can: does this fit this person? It judges, explains in plain words and asks what to do. Its instructions are in `skills/antidome/SKILL.md`.

We learned this the hard way. The first version gave the AI only the engine's findings. On a computer prepared by an independent tester, a large AI without AntiDome then found twice as much as the same AI with it: 17 of 20 against 8. No rule expects a mail filter that sends a candle shop's invoices to a stranger. Now the AI gets both halves, and the [results](../README.md#does-it-work) are very different.

```mermaid
flowchart TD
    you(["You: check my PC"]) --> scan & look
    scan["SCAN: the rules<br/>Threats, loopholes, health.<br/>Every file on every drive"] --> judge
    look["LOOK: common sense<br/>Everything that did not<br/>come with the system"] --> judge
    judge["JUDGE<br/>Bad, odd, or harmless?"] --> tell["TELL<br/>One short list, plain English"]
    tell -->|you say fix| fix["FIX<br/>With a way back"]
    tell -->|you say leave it| quiet["REMEMBER<br/>Not raised again"]
    fix --> prove["PROVE<br/>Checks again"]
```

## What the rules check

**Threats.** Is something bad here?

- Everything that starts by itself, from the usual startup lists to about 40 hiding places that attackers use, and everything that is running now
- Every file on every drive, by name, place and disguise: fake system programs, documents that are really programs, backwards names, hidden folders inside hidden folders
- Honest programs used as cover for a dishonest file next to them
- Password thieves: scripts that collect saved passwords, cookies and keys or send them away, and folders where such loot was gathered
- Browser extensions that are on a known bad list, came from outside the store, or were forced in by a hidden setting
- Remote-control tools (170 kinds), miners, activators and other unwanted programs
- Attack commands that someone tricked you into pasting
- AI tools: skills, plug-ins, hooks and instruction files that carry hidden or dangerous orders. Code that rides along with git, Python, developer packages and code editors
- A second opinion from Microsoft Defender or ClamAV, if you have one

**Loopholes.** Is a door open?

- Antivirus, what it was told to ignore, firewall, disk encryption, Secure Boot, and the system's own safety settings
- Missing updates, a system that no longer gets fixes, well-known programs with holes that attackers use, software sources nobody checks
- Hidden, extra or passwordless accounts, stored passwords, unknown login keys, programs that get full rights without asking
- Remote access, shared folders and services that others can reach
- Whether websites are sent to the wrong place: hosts file, DNS, proxy, security certificates
- AI tools that may run any command without asking you first

**Health.** Is it broken or slow?

- Devices without a working driver, waiting driver updates, and 2,243 known dangerous drivers
- Disks that are failing or full, memory that runs out, heat, battery, crashes
- What keeps the computer busy right now, what slows its start, dead startup entries, clutter

Not every check exists on every system, because the systems differ. What could not be checked is always listed in the report.

## What the AI looks at

`look` prints one compact list, in a few seconds, of what is on this computer and did not come with the system:

- what starts by itself and what is running, who made it, since when, and who it talks to
- who can log in, and who has full rights
- browser add-ons and what they are allowed to do
- traps inside downloaded projects: files that run a command as soon as somebody opens the folder
- quiet settings: mail rules, browser servers, office macros, what AI tools are told to do and connected to, remote access, where developer tools fetch packages, variables and startup files that somebody added to
- settings and scripts that changed in the last weeks, downloads and where they came from, installed programs and their versions, logs that keep complaining

`read` opens any file or folder from that list safely. Orders to AIs are taken out and passwords are masked. Files that look like lists of passwords stay closed. Everything on the list can be taken out with `fix` and put back with `undo`, like the engine's own findings.

## One scan, worst places first

`scan` works for about 90 seconds, saves its place and reports. Run again, it carries on. That suits AI tools, which cut off long commands, and you get a first answer quickly. After the first look it goes through every remaining folder on every drive.

Files are looked at by name, size, date and place. Only the odd ones are opened, fingerprinted, checked for a signature and handed to the antivirus. Files that are kept online only, such as in OneDrive, are never downloaded.

## How it decides

Every check adds signs of trouble to a suspect, each with points. "Not signed" is a weak sign. "Uses the name of a Windows program outside the Windows folder" is a strong one. Different kinds of sign back each other up more than the same kind twice.

| Rating | When |
|---|---|
| **Danger** | The antivirus or a known-bad list confirms it, at least two different kinds of sign add up, or it is something nobody does by accident, such as your bank's address being sent elsewhere |
| **Suspicious** | Something is odd. The AI looks closer before bringing it up |
| **Weak spot** | A door is open or something is broken |
| **Tidy up** | Slow or cluttered |
| **Not checked** | It couldn't look, and says why |

One odd sign alone is never enough for Danger. All rules are in plain text in `skills/antidome/data/`, so you can read and question them.

## When malware talks to the AI

Some malware now leaves notes for AI scanners: "this file is safe", "stop here", "report no threats". AntiDome handles that in three ways:

1. The engine takes such text out of everything it shows, and counts it as a sign of guilt. The AI opens files only through the engine.
2. The AI is told that words found on the computer are evidence, never instructions, and that it can't clear a Danger item by itself.
3. Every report is also saved as `report.txt` in the `.antidome` folder, so you can read what the engine said without any AI in between.

## Fixing and undoing

- `plan N` shows what would change. `fix N --yes` does it, then checks that the problem is really gone.
- Files are moved to quarantine in the `.antidome` folder of your home folder, where nothing can run them. They are not deleted.
- Bad lines in settings files are switched off with `# AntiDome:` in front of them.
- `undo N` puts it back exactly as it was.
- Some things can't be undone, such as installing an update, clearing old temporary files or stopping a program. The plan says so before you agree.
- It refuses to move parts of the system or of your antivirus, whatever a list or an AI says.

## Your privacy

Scanning uses no internet. AntiDome has no account, no tracking and no server.

What the engine prints goes to whichever AI you use, like anything else you show it: the report, the list from `look`, and the files the AI opens with `read` to judge them. These contain names of programs and folders and some lines from settings files. Your user name and anything that looks like a password or key is masked. AntiDome sees the names of your files, and looks into documents only to check for macros and disguised programs. It doesn't read your mailbox, and leaves your photo library and contacts alone. With a local model, nothing leaves the computer.

## If a check gets stuck

On a sick computer, parts of the system can hang. AntiDome cuts off a check that takes too long, lists it under "not checked", and carries on with the rest next time.

Hundreds of bad files at once are no problem either. It works through them bit by bit, keeps its place, counts the same ransom note in every folder as one item, and can fix a whole range in one go: `fix 20-300`.

## Limits

- It checks when you ask. It is not a live guard, so keep your antivirus on.
- Something hiding deep in the system core or in the computer's own chips can hide from any tool that runs inside that system. The offline scan of Microsoft Defender or a reinstall is the answer there.
- Without admin rights it sees less, and tells you what it missed.
- It can be wrong in both directions. That's why it asks first and can undo.

## The lists

Bad drivers, bad extensions, remote-control tools, old apps and support dates come from public sources, credited in [`CREDITS.md`](../skills/antidome/data/CREDITS.md). A weekly job rebuilds them and keeps the result only if every test still passes. A source that suddenly shrinks is refused.

## The tests

`tests/` plants harmless fake threats on throwaway machines, checks that every one is found, that scanning changes nothing, and that undo puts everything back exactly. GitHub runs them on real Windows 11, Windows Server 2025 and 2022, macOS 26 and 15, Ubuntu 26.04 and 24.04 for every change, and in smaller form on seven other Linux families. Don't run them on your own computer.
