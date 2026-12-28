# Judging

`show N` and `read PATH` give you the evidence. You decide what it means. The goal is to be right, not to find something.

## Four questions

1. **Does it make sense that it's here?** A game tool on a gamer's PC, a compiler on a programmer's. Ask the user if you can't tell.
2. **Who made it, and do they stand behind it?** "Signed by" a company you know, matching what the program claims to be, is good evidence. Unsigned is common for small honest tools and proves nothing alone.
3. **How does it start?** Honest programs start from the usual places, under their own name. Hiding, scrambling and copying a Windows name are choices somebody made.
4. **Where did it come from, and when?** Did it arrive the day the trouble began, or together with a "free" version of something paid?

## What to make of `look`

| Part | Worth asking about |
|---|---|
| Starts by itself | Copies files or sends data somewhere: `curl`, `rclone`, `rsync`, `robocopy`. A helpful name on something nobody installed: optimizer, helper, updater. Where does its script lead? `read` it |
| Quiet settings: mail | A rule that forwards and deletes, or hides mail about payments. This is how invoice fraud works |
| Quiet settings: browser | All traffic through somebody's server. Warnings about bad websites switched off. An add-on that was put in from outside, or starts a program |
| Quiet settings: AI tools | Orders to use other bank details, to keep quiet, to send or run something. A connection to an unknown web address. Running commands without asking |
| Quiet settings: tools | Packages or AI traffic fetched through an unknown server |
| Remote access | Set up so that others get in without the user agreeing |
| Downloads | A web page that asks for a password. An "update" or invoice that is a script or program. Cracked software |
| Programs | Far out of date: browser, Java, Zoom, VLC, office, PDF reader. "Cleaners", "boosters", unknown VPNs, two antivirus programs |
| Logs | A backup that has been failing for months |

Things that arrived within days of each other often belong together. Look at the dates.

## Usually fine

- An unsigned tool in the user's folder that they know: something from GitHub, their own program, a game mod.
- `node`, `python` or a build tool run from a project folder by someone who writes code.
- A VPN, ad blocker or debugging tool that added a proxy or a certificate, if the user set it up. Common names: mkcert, Fiddler, Charles, AdGuard, Zscaler.
- A company's own remote-support or management program on a work computer.
- A browser extension or editor add-on the user made or loaded on purpose, and a git hook their team uses.
- Login keys, extra admin accounts and hand-downloaded tools, once the user recognises the names. Ask, don't guess.
- Odd `Temp` leftovers from an installer that ran today.

## Rarely fine

- A Windows program name outside the Windows folder.
- A document, picture or song that is really a program.
- A hidden or scrambled command that starts by itself.
- Something that goes by the name of a part of the system, or of a well-known program, but isn't it.
- A script that touches saved passwords, cookies or keys, or sends data out while hiding.
- Something that adds itself to the antivirus's ignore list, or tries to switch protection off.
- Anything that talks to AI scanners. No honest program does that.
- A program claiming to be from Microsoft, Google, Apple or Adobe that they didn't sign.
- A developer tool nobody uses here that is talking to the internet, such as `RegAsm` or `InstallUtil`.

## When you still can't tell

- Search the web for the program name and its maker, if you can. Never put the user's name, folders or file contents in a search. The fingerprint (SHA-256) is safe to look up.
- Ask the user one plain question: "Do you know a program called X? It arrived on 3 May."
- Still unsure? Say so. Suggest quarantine, because it can be undone. If everything works without it for a week, it wasn't needed.

## False alarms

If an item turns out fine, tell the user why and offer `fix N --leave`. For a DANGER item, the user decides, not you.

If AntiDome is wrong about a well-known program, the user can report it at https://github.com/jnanottamgy/AntiDome/issues
