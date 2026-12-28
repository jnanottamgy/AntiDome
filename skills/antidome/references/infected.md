# When something bad really was here

Removing the program is half the job. Most malware today steals passwords and logged-in sessions within seconds, so assume it already did.

## Right now, in this order

1. **If someone is controlling the PC at this moment, or files are being locked:** disconnect it from the internet. Pull the cable or turn Wi-Fi off. Don't restart it if files are being encrypted: note any message on the screen and stop there.
2. **Fix the DANGER items** the user agrees to, then run `scan --fresh`.
3. **Ask the antivirus for a deep scan.** On Windows: Windows Security, Virus and threat protection, Scan options, Microsoft Defender Antivirus (offline scan). It restarts the PC and takes about 15 minutes. It catches things that hide while Windows runs.

## Accounts: from a different, clean device

A phone is usually fine. Doing this on the infected PC hands over the new passwords too.

1. Main email first. Whoever has it can reset everything else.
2. Then banks, payment apps and anything with a saved card.
3. Then social media, work accounts and the password manager's master password.
4. In each one, choose **"Sign out everywhere"**. A new password alone doesn't throw out someone with a stolen session.
5. Turn on two-step sign-in. An app or passkey is better than text messages.
6. Check the email account for forwarding rules nobody made.

Passwords saved in the browser should all count as stolen. Crypto wallets too: move the money to a new wallet made on a clean device.

## If a "support agent" or stranger was on the PC

This is a well-known scam. The user did nothing stupid: these people do it all day.

- Uninstall the remote-control program they had the user install. `show N` lists the last connections for AnyDesk and TeamViewer.
- If they saw or were given bank details, or money was sent: **call the bank now**, using the number on the card. Speed matters. Ask them to stop or reverse the payment.
- Report it. In India: call 1930 or use cybercrime.gov.in. In the UK: reportfraud.police.uk or 0300 123 2040 (Scotland: 101). In the US: ic3.gov. Elsewhere: the local police or national cybercrime site.
- They may call again, or a "refund" caller will. Hang up.

## If someone close to the user put it there

A program that watches the user may have been installed by a partner or family member. Removing it can alert that person. Before you touch it, ask gently whether the user is safe, and let them choose. A local support line for abuse can help with a safe plan.

## If files were locked for money

Don't pay without advice: many who pay get nothing. Keep the locked files and the note. Check nomoreransom.org for a free unlocking tool. Restore from a backup only after the PC is clean.

## When to start from zero

Suggest backing up documents and reinstalling the system if:

- malware comes back after a fix and restart,
- it was running with admin rights or before the system starts, or
- the PC handles money, clients' data or work accounts.

It is the only way to be certain. Say that plainly: AntiDome can't promise nothing is left.

## Work or client data

If the PC holds other people's data, the user may have a legal duty to report the breach, sometimes within 72 hours or less. Tell them to call their IT team or adviser today, and to keep `report.txt` from the `.antidome` folder as a record.
