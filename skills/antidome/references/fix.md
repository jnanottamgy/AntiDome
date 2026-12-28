# Fixes that need a person

The engine handles what it can undo. The rest needs the user's hands. Give one step at a time and wait for the result.

## Drivers

Try in this order. Stop when it works.

1. **Windows Update:** Settings, Windows Update, Advanced options, Optional updates, Driver updates.
2. **The PC maker's support page,** using the model name. For a laptop this beats the chip maker's version. Dell, HP, Lenovo, ASUS, Acer and MSI all have one.
3. **The chip maker,** for graphics and Wi-Fi on a desktop: NVIDIA, AMD, Intel, Realtek.

Never from a "driver updater" or a download site.

- **It broke after an update:** Device Manager, right-click the device, Properties, Driver, Roll Back Driver.
- **"Unknown device" or no driver (code 28):** `show N` gives the hardware id. Search the web for the part that looks like `VEN_8086&DEV_15F3`. It names the exact chip.
- **An old date means nothing.** Microsoft stamps its own drivers 21 June 2006 on purpose.
- **Driver with a hole that attackers use:** it came with an honest program, often for overclocking, lights, fans or anti-cheat. Update that program or uninstall it. Turn on Memory integrity: Windows Security, Device security, Core isolation.

## Blue screens

The stop code points the way. What to suspect first:

| Code | Suspect |
|---|---|
| 0x9F, 0xD1, 0x7E, 0x3B, 0x50 | A driver. Ask what was added or updated just before it began |
| 0x116, 0x117, 0x119 | The graphics driver, or an overheating graphics card |
| 0x124 | Hardware: heat, overclocking, power supply, processor |
| 0x1A, 0x4E, 0x12B | Memory. Run Windows Memory Diagnostic from the Start menu |
| 0x7A, 0xF4, 0x24 | The disk. Copy important files elsewhere first |
| 0x133 | A disk or Wi-Fi driver that takes too long |

Damaged Windows files can cause any of them. In Terminal (Admin): `DISM /Online /Cleanup-Image /RestoreHealth`, then `sfc /scannow`.

## A slow PC

Work down the list. The first one that applies usually explains most of it.

1. **Malware or a miner.** Fix DANGER items first.
2. **Windows on a spinning disk.** An SSD helps more than anything else.
3. **Memory full.** Fewer browser tabs and startup programs. With 8 GB or less, adding memory is worth it.
4. **Disk nearly full.** See below.
5. **Two antivirus programs.** Keep one.
6. **Too much starting with the PC.** Ctrl+Shift+Esc, Startup apps. Disable what isn't needed daily. Leave the antivirus, touchpad and sound entries alone.
7. **Weeks without a restart.** Use Restart. Shut down doesn't clear it.
8. **Heat.** Clean the vents. A laptop on a bed or cushion can't breathe.
9. **A bad driver or a failing disk.** Both show up in the report.

"PC cleaners", registry cleaners and memory boosters don't help. Suggest removing them.

## Disk full

- **Windows:** Settings, System, Storage. Turn on Storage Sense. Temporary files and Previous Windows installation are safe to clear.
- **Mac:** System Settings, General, Storage.
- **Linux:** the Disk Usage app, or `du -xh ~ --max-depth=2 | sort -h | tail`.
- The Downloads folder is usually the biggest win. Let the user choose what goes. Never delete their files for them.

## Wear and hardware

- **A disk reports trouble:** back up today, before anything else. Then replace it.
- **Battery under 60%:** the maker can replace it. A swollen battery is dangerous: stop using the laptop.
- **Slowed down by heat:** dust, a tired fan, or a charger that is too weak.

## Settings that need care

- **BitLocker or FileVault:** save the recovery key somewhere else first. Without it, a repair can lock the user out for good.
- **Secure Boot:** the menu differs by maker. If BitLocker is on, pause it before changing BIOS settings.
- **Memory integrity:** may slow some games a little, and won't turn on while an old driver is loaded.
