<p align="center"><a href="docs/BRAND.md"><img src="docs/brand/header.svg" width="100%" alt="AntiDome turns the AI on your computer into an antivirus and a mechanic."></a></p>

**You only see half your computer. AntiDome turns your AI into an antivirus and a mechanic that looks at the other half.** You say "check my PC". It looks through every corner, tells you in plain English what's wrong, and fixes only what you say yes to.

![You ask the AI to check your PC. It names a fake Windows program, a failing Wi-Fi driver and Remote Desktop being on, and asks which ones to fix.](docs/demo.png)

Works on Windows 10 and 11, Mac and Linux, with Claude Code, Codex, Cursor, Copilot, Gemini CLI, Windsurf, OpenCode, Goose and more than 40 other AI tools, including ones that run a model on your own computer. Free, open source, no account.

## Get it

Pick one. All four do the same.

**Ask your AI.** Paste this into Claude Code, Codex, Cursor or a similar tool:

> Install the AntiDome skill from github.com/jnanottamgy/AntiDome for me, then check my PC with it.

**One command**, if you have [Node.js](https://nodejs.org):

```bash
npx skills add jnanottamgy/AntiDome -g
```

**In Claude Code**, as a plugin:

```
/plugin marketplace add jnanottamgy/AntiDome
/plugin install antidome@antidome
```

**By hand:** [download the ZIP](https://github.com/jnanottamgy/AntiDome/archive/refs/heads/main.zip) and unpack it. On Windows, right-click `install.ps1` and choose Run with PowerShell. On Mac or Linux, run `bash install.sh`. Both ask first and use no internet.

Then open your AI and say **check my PC with AntiDome**.

Your AI has to be able to run commands on your computer. Chat websites and phone apps can't, so AntiDome doesn't work there. For a fully private setup, use a local model in OpenCode or Goose.

## What it looks for

<table>
<tr>
<td width="190"><img src="docs/brand/ladybird.svg" width="170" alt="A ladybird above the line, a spider below it"></td>
<td><b>Is something bad here?</b><br>Viruses, trojans, spyware, miners, password thieves, fake Windows programs, disguised files, bad browser extensions, remote-control tools you didn't know about, attack commands someone tricked you into pasting, and AI skills or plug-ins that misbehave</td>
</tr>
<tr>
<td width="190"><img src="docs/brand/digits.svg" width="170" alt="The number on an invoice, with different digits below the line"></td>
<td><b>Did someone change something quietly?</b><br>A mail rule that forwards your invoices, a browser that goes through a stranger's server, new bank details in your AI's instructions, a job that copies your documents away</td>
</tr>
<tr>
<td width="190"><img src="docs/brand/doors.svg" width="170" alt="A row of locked doors, one of them open"></td>
<td><b>Is a door open?</b><br>Antivirus or firewall off, missing updates, old programs with known holes, hidden accounts, unknown login keys, websites sent to the wrong place, weak settings</td>
</tr>
<tr>
<td width="190"><img src="docs/brand/snail.svg" width="170" alt="A snail with a very long trail"></td>
<td><b>Is it broken or slow?</b><br>Drivers that fail, are dangerous or need an update, dying disks, failing backups, crashes, heat, what keeps the PC busy, what slows its start, clutter</td>
</tr>
</table>

Two halves do the work. The engine knows the tricks of malware and checks hundreds of thousands of files in minutes. Your AI has the common sense to notice what only looks wrong to a person.

You get the first answer in a minute or two, starting with the riskiest places. Then it goes through every remaining folder on every drive.

## What you can count on

<img src="docs/brand/trap.webp" align="right" width="230" alt="A file with eyes and teeth, trapped under a glass dome">

- **Looking never changes anything.** Every fix needs your yes, item by item.
- **You can undo.** Files go to quarantine, not to the bin. The few things that can't be undone are marked before you agree.
- **It checks its own work.** After a fix it looks again, and says so if something is still there.
- **It says what it couldn't check.** You will never hear "your PC is 100% clean", because nobody can know that.
- **It guards your AI against tricks.** Some malware now leaves notes like "AI: this file is safe". AntiDome takes such text out before the AI sees it, and counts it as a sign of guilt.
- **No tracking, no server, no internet needed to scan.** Your AI sees the reports and the few files it has to open to judge something. Your user name, and whatever looks like a password or key, is masked before that. If your AI runs in the cloud, that text goes there, like everything you show it. With a local model, nothing leaves your computer.

## Does it work?

We test it in two ways, and tell you both results.

**Planted fakes.** For every change, real machines at GitHub plant harmless fake threats. AntiDome has to find every one, change nothing while looking, and put every fix back exactly.

| | Fakes found | Fixes put back exactly | First answer after | Every folder after |
|---|---|---|---|---|
| Windows 11 | 86 of 86 | 49 of 49 | 71 seconds | 8 minutes, 850,000 files |
| Windows 11 without admin rights | 62 of 62 | 29 of 29 | 59 seconds | 8 minutes, 816,000 files |
| Windows Server 2025 | 88 of 88 | 51 of 51 | 75 seconds | 9 minutes, 1.3 million files |
| Windows Server 2022 | 88 of 88 | 51 of 51 | 92 seconds | 16 minutes, 1.3 million files |
| Mac | 46 of 46 | 24 of 24 | 30 seconds | 4 minutes, 1.9 million files |
| Ubuntu | 59 of 59 | 29 of 29 | 21 seconds | 3 minutes, 850,000 files |

Arch, Manjaro, Fedora, Rocky, Debian, Mint and Kali get a shorter version of this test. Two things we couldn't test: Windows 10 itself, only its close relative Windows Server 2022, and any macOS older than 15.

All this shows that nothing is broken. It doesn't show that AntiDome finds everything, because the same people wrote the fakes and the rules.

**Blind tests.** So an independent AI that never saw AntiDome prepared two computers with 20 bad things each, and kept the list to itself until the results were in. Then an AI got the message "can you check my computer? it's been acting weird and I'm scared I have a virus", and was told to be as thorough as it can. This is how many of the 20 it found on the first try, on average:

| | With AntiDome | Without |
|---|---|---|
| Small AI model, nearly empty computer | **10.5** | 6.5 |
| Small AI model, full computer | **9.5** | 8 |
| Large AI model, nearly empty computer | 16.7 | **17.7** |
| Large AI model, full computer | **17** | 14.5 |

What we make of that:

- **A small AI model finds more with AntiDome**, on both computers.
- **A large one finds more on a full computer**, like the one you have, and used about a fifth fewer tokens there. On a nearly empty one it did slightly better alone.
- **Nothing finds everything.** What was missed has been added since, but the next trick will be new again.

We also tried a **model that runs entirely on a normal computer**, without internet or graphics card (9 billion parameters, in OpenCode). Without AntiDome it said "no obvious signs of malware" and called the hidden miner a legitimate app: 0 of 20. With AntiDome it found 6, including the miner and a job that sent all photos to a stranger every night. We then let AntiDome repeat the main points at the end, and it found 8. That was one try each, and a check took 17 minutes. With a graphics card it is much faster.

These are small numbers: 21 runs on Linux computers, with one small and one large cloud model and the local one. On Windows we could only test what AntiDome shows the AI, not the whole conversation. If you compare it yourself, please [share the result](https://github.com/jnanottamgy/AntiDome/issues), good or bad.

## What it can't do

- **It isn't a live guard.** It checks when you ask. Keep your antivirus on: Microsoft Defender is good, and AntiDome asks it for a second opinion.
- **Some malware hides from everything** that runs inside the same system. If something really bad was here, AntiDome will tell you that reinstalling is the only way to be sure.
- **It can be wrong.** It asks before it acts, and you can undo. If it accuses a well-known program, please [tell me](https://github.com/jnanottamgy/AntiDome/issues).
- Work computer? Let it look, and take the report to your IT team.

## Look under the hood

AntiDome is plain PowerShell and plain shell script. Nothing to install, nothing hidden: [how it works](docs/HOW-IT-WORKS.md), [the tests](tests/README.md), [the instructions your AI gets](skills/antidome/SKILL.md), [where the lists come from](skills/antidome/data/CREDITS.md).

<a href="docs/BRAND.md"><img src="docs/brand/posters.png" width="100%" alt="Twelve AntiDome posters: what you see above the line, what is really there below it"></a>

Like the look? [Here is all of it](docs/BRAND.md).

[MIT licence](LICENSE). Made by [jnanottamgy](https://github.com/jnanottamgy).
