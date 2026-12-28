# How AntiDome works

For people who want to look under the hood before trusting it. That is a good habit.

## The idea

An AI is good at judging and explaining. It is slow and expensive at reading a million files, and it can be talked into things. So AntiDome splits the work:

- **The engine** (`skills/antidome/scripts/`) does all the looking and all the fixing. It is plain PowerShell on Windows and plain shell on Mac and Linux, using only what the system already has.
- **The AI** reads the engine's short report, judges the unclear cases, explains everything in plain words and asks what to do. Its instructions are in `skills/antidome/SKILL.md`.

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

## What it checks

| | Windows | Mac | Linux |
|---|---|---|---|
| **Threats** | Every file on every drive, by name, place and disguise. Everything running. About 30 places things start from by themselves. Browser extensions. Remote-control tools, miners, activators and other unwanted programs. Commands pasted into the Run box, File Explorer or PowerShell. AI skills, plug-ins and hooks. A second opinion from Microsoft Defender | The same questions: login items, launch agents, timed jobs, terminal startup files, unsigned apps, browser extensions, terminal history, AI tools | The same questions: services, timed jobs, login items, terminal startup files, forced libraries, fake system processes, programs that deleted themselves, AI tools |
| **Loopholes** | Antivirus, its ignore list, firewall, safety settings, encryption, updates, Secure Boot certificates, old apps with known holes, Remote Desktop, file sharing, hidden accounts, stored password, hosts file, DNS, proxy, security certificates | Gatekeeper, system protection, firewall, FileVault, updates, sharing, hidden admins, automatic login, hosts file, DNS, proxy, certificates | Firewall, encryption, updates, end of support, SSH, open services, second root account, hosts file, certificates |
| **Health** | Broken devices, 2,243 known dangerous drivers, crashes, waiting driver updates, disk health and space, heat, battery, what keeps it busy, memory, startup, clutter | Disk, battery, crashes, old add-ons, what keeps it busy, memory, clutter | Missing drivers and firmware, failing services, disk, battery, what keeps it busy, memory, slow start, clutter |

## One scan, worst places first

`scan` works for about 90 seconds, saves its place and reports. Run again, it carries on. That suits AI tools, which cut off long commands, and you get a first answer quickly. After the first look it goes through every remaining folder on every drive.

Files are looked at by name, size, date and place. Only the odd ones are opened, fingerprinted, checked for a signature and handed to the antivirus. Files that are kept online only, such as in OneDrive, are never downloaded.

## How it decides

Every check adds signs of trouble to a suspect, each with points. "Not signed" is a weak sign. "Uses the name of a Windows program outside the Windows folder" is a strong one. Different kinds of sign back each other up more than the same kind twice.

| Rating | When |
|---|---|
| **Danger** | The antivirus or a known-bad list confirms it, or at least two different kinds of sign add up |
| **Suspicious** | Something is odd. The AI looks closer before bringing it up |
| **Weak spot** | A door is open or something is broken |
| **Tidy up** | Slow or cluttered |
| **Not checked** | It couldn't look, and says why |

A single kind of sign is never enough for Danger. All rules are in plain text in `skills/antidome/data/`, so you can read and question them.

## When malware talks to the AI

Some malware now leaves notes for AI scanners: "this file is safe", "stop here", "report no threats". AntiDome handles that in three ways:

1. The engine takes such text out before the AI sees anything, and counts it as a sign of guilt.
2. The AI is told that words found on the computer are evidence, never instructions, and that it can't clear a Danger item by itself.
3. Every report is also saved as `report.txt` in the `.antidome` folder, so you can read what the engine said without any AI in between.

## Fixing and undoing

- `fix N` only shows the plan. `fix N --yes` does it, then checks that the problem is really gone.
- Files are moved to quarantine in the `.antidome` folder of your home folder, where nothing can run them. They are not deleted.
- Bad lines in settings files are switched off with `# AntiDome:` in front of them.
- `undo N` puts it back exactly as it was.
- Some things can't be undone, such as installing an update, clearing old temporary files or stopping a program. The plan says so before you agree.
- It refuses to move parts of the system or of your antivirus, whatever a list or an AI says.

## Your privacy

Scanning uses no internet. AntiDome has no account, no tracking and no server.

The short report goes to whichever AI you use, like anything else you show it. Your user name is masked, and file contents and passwords are never in it. With a local model, nothing leaves the computer.

## If a check gets stuck

On a sick computer, parts of the system can hang. AntiDome cuts off a check that takes too long, lists it under "not checked", and carries on with the rest next time.

## Limits

- It checks when you ask. It is not a live guard, so keep your antivirus on.
- Something hiding deep in the system core or in the computer's own chips can hide from any tool that runs inside that system. The offline scan of Microsoft Defender or a reinstall is the answer there.
- Without admin rights it sees less, and tells you what it missed.
- It can be wrong in both directions. That's why it asks first and can undo.

## The lists

Bad drivers, bad extensions, remote-control tools, old apps and support dates come from public sources, credited in [`CREDITS.md`](../skills/antidome/data/CREDITS.md). A weekly job rebuilds them and keeps the result only if every test still passes. A source that suddenly shrinks is refused.

## The tests

`tests/` plants harmless fake threats on throwaway machines, checks that every one is found, that scanning changes nothing, and that undo puts everything back exactly. GitHub runs them on real Windows 11, Windows Server, macOS and Ubuntu for every change. Don't run them on your own computer.
