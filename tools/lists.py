#!/usr/bin/env python3
"""Rebuild AntiDome's threat lists from their public sources.

Only maintainers and the weekly GitHub job run this. People's PCs never do.

    python3 tools/lists.py <folder holding the source checkouts> [--date YYYY-MM-DD]

Expected checkouts (see .github/workflows/lists.yml):
    loldrivers, lolrmm, malicious_extension_sentry, endoflife.date
"""
import datetime
import pathlib
import re
import sys

import yaml

LOADER = getattr(yaml, "CSafeLoader", yaml.SafeLoader)
DATA = pathlib.Path(__file__).resolve().parent.parent / "skills" / "antidome" / "data"

# Remote-control tools worth telling someone about, sorted by what they are.
# LOLRMM also lists SSH clients, backup apps, a screen reader and so on. Those
# don't hand a stranger your screen, so they stay out on purpose.
KINDS = {
    "remote": """Access Remote PC; Acronis Cyber Protect (Remotix); AeroAdmin; Alpemix; Ammyy Admin; Any Support;
        AnyDesk; Anyplace Control; AnyViewer; Aspia; AweRay; BeamYourScreen; BeAnyWhere; BeyondTrust (Bomgar);
        Chrome Remote Desktop; ConnectWise Control; ControlR; CrossLoop; DameWare; DesktopNow; Distant Desktop;
        DW Service; ezHelp; FastViewer; FixMe.it; GetScreen; GoToAssist; GoToAssist (GoTo Resolve); GotoHTTP;
        GoToMyPC; HelpU; HelpWire; HopToDesk; I'm InTouch; Instant Housecall; IntelliAdmin Remote Control;
        Iperius Remote; ISL Light; ISL Online; Jump Desktop; KHelpDesk; Laplink Everywhere; LiteManager; LogMeIn;
        LogMeIn rescue; MeshCentral; Mikogo; MioNet (WD Anywhere Access); Netviewer; NoMachine; NTR Remote; Parsec;
        pcAnywhere; PChelpware; Pcvisit; RAdmin; rdpwrap; RealVNC; Remobo; Remote Manipulator System;
        RemoteUtilities; RemoteCall; Remotely; RemotePass; RemotePC; RemoteView; Rocket Remote Desktop; RuDesktop;
        RustDesk; ScreenConnect; ScreenMeet; Seetrol; SetMe PRO; ShowMyPC; SimpleHelp; Splashtop; SunLogin; Supremo;
        TeamViewer; TightVNC; TigerVNC; ToDesk; TurboMeeting; UltraViewer; Ultra VNC; VNC; Weezo; Zoho Assist""",
    "admin": """247ithelp.com (ConnectWise); Action1; Atera; baramundi Management Suite; Basic RMM Agent;
        BlackCrypt RMM Agent; Bluetrait; BreezeRMM; CentraStage (Now Datto); Comodo RMM; ConnectWise;
        Connectwise Automate (LabTech); Domotz; FleetDeck.io; Gorelo RMM; GxM RMM Agent; HeartbeatRM; ImmyBot;
        Itarian; ITSupport247 (ConnectWise); Kabuto; Kaseya (VSA); Komari; LANDesk; Lavawall; Level; LightRmmAgent;
        LS RMM; Lunixar; ManageEngine; Mini RMM Agent; MSP360; N-Able Advanced Monitoring Agent; N-able N-central;
        Naverisk; NetLock RMM; NetSupport Manager; Nexus RMM (Scogo); Nezha; NinjaRMM; Obliance;
        OpenDesk RMM Agent; OptiTune; Pandora RC (eHorus); Panorama9; PDQ Connect; Pilixo; Pulseway;
        Quest KACE Agent (formerly Dell KACE); RemSupp; RMMmax; Rodex RMM; Senso.cloud; Sentinel RMM; ServerEye;
        SuperOps; Syncro; SysAid; Syspectr; Tactical RMM; Tanium; TiFLUX; TrustConnect; UniSystem RMM; Xeox;
        Zecurit""",
    "watch": "Net Monitor for Employees; Teramind; SpyAnywhere; Ping32; KickIdler; Controlio",
    "tunnel": "CloudFlare Tunnel; LocalXpose; ngrok; ProxiPort; rdp2tcp; RPort; Remote.it",
    "tool": "PSEXEC (Clone)",
    "rat": "Remcos; Sorillus",
}

# Names too ordinary to prove anything on their own.
GENERIC = set("""agent.exe agent32.exe agent64.exe agentu.exe agentmon.exe agentmaint.exe agentmonitor.exe amon.exe appcore.exe
    autoupdate.exe avcore.exe baseclient.exe bbl.exe bma.exe cbb.exe clm.exe closeapp.exe connect.exe cpuchk.exe
    dashboard-windows-amd64.exe dd.exe ddsystem.exe dephlp.exe dsguest.exe dwm.exe era.exe goto.exe gp3.exe gp4.exe gp5.exe
    httpget.exe httppush.exe hsloader.exe ihcserver.exe ilias.exe installcore.exe installer.exe installshield setup.exe
    iprangecalculator.exe konea.exe level.exe manuallauncher.exe mgntsvc.exe monitoringagent.exe notificationhelper.exe
    nuke32.exe prep64.exe pservice.exe pstlaunch.exe raccess.exe rcclient.exe rcservice.exe rd.exe rdclient.exe rdp.exe
    rdserver.exe rdservice.exe rdconsole.exe recycler.exe regapps.exe remote access.exe remote desktop.exe remoteconsole.exe
    rhost.exe rmm.exe rmmservice.exe routernt.exe rv.exe rviewer.exe screancap.exe selfupdater.exe setup.exe si.exe
    softmon.exe stahelper.exe studentsvc.exe supporttool.exe svchost.exe sysdiag.exe takecontrol.exe tiagent.exe topiad.exe
    toolsiq.exe tsclient.exe tsh.exe uninstall remsupp.exe upload.exe usernotificationhelper.exe vecwait.exe vhost.exe
    vncviewer.exe tvnviewer.exe windowslauncher.exe winpty-agent.exe winpty-agent64.exe winagent.exe xcmd.exe zmagent.exe
    luedit.exe lulogon.exe luguard.exe lusmbios32.exe lutinfow32.exe hypersnap.exe strwinclt.exe wmc.exe wmcsvc.exe
    pcstarter.exe otservice.exe hostd.exe ultimate_*.exe agent-*.exe agent_*_rw.exe""".split("\n"))
GENERIC = {w for line in GENERIC for w in re.findall(r"[^ ]+(?: [^ .]+)*?\.exe", line)}


def clean(text, limit=60):
    text = re.sub(r"[^\x20-\x7e]", "", str(text or "")).replace("\t", " ").strip(" ,.;")
    return re.sub(r" +", " ", text)[:limit].strip()


def write(name, source, licence, date, columns, rows):
    head = [f"# AntiDome list: {name}", f"# Source: {source}", f"# Licence: {licence}", f"# Built: {date}", "# " + "\t".join(columns)]
    body = ["\t".join(r) if isinstance(r, (tuple, list)) else r for r in rows]
    (DATA / name).write_text("\n".join(head + body) + "\n", encoding="ascii", newline="\n")
    print(f"{name:22} {len(body):6} rows")
    return len(body)


def drivers(src, date):
    rows = {}
    for path in sorted((src / "loldrivers" / "yaml").glob("*.yaml")):
        d = yaml.load(path.read_text(encoding="utf-8", errors="replace"), Loader=LOADER)
        kind = "malicious" if "malicious" in str(d.get("Category")).lower() else "vulnerable"
        tag = clean((d.get("Tags") or [""])[0], 40)
        for s in d.get("KnownVulnerableSamples") or []:
            sha = str(s.get("SHA256") or "").strip().lower()
            if re.fullmatch(r"[0-9a-f]{64}", sha):
                rows[sha] = (sha, kind, clean(s.get("OriginalFilename") or s.get("Filename") or tag, 40) or tag, clean(s.get("Company"), 40))
    return write("bad-drivers.tsv", "https://github.com/magicsword-io/LOLDrivers", "Apache-2.0", date, ("sha256", "kind", "file", "maker"), sorted(rows.values()))


def extensions(src, date):
    text = (src / "malicious_extension_sentry" / "Malicious-Extensions.csv").read_text(encoding="utf-8", errors="replace")
    ids = sorted(set(re.findall(r"\b[a-p]{32}\b", text)))
    return write("bad-extensions.txt", "https://github.com/toborrm9/malicious_extension_sentry", "CC-BY-4.0", date, ("extension id",), ids)


def remote_tools(src, date):
    entries = {}
    for path in sorted((src / "lolrmm" / "yaml").glob("*.y*ml")):
        d = yaml.load(path.read_text(encoding="utf-8", errors="replace"), Loader=LOADER)
        det = d.get("Details") or {}
        meta = det.get("PEMetadata") or []
        meta = meta if isinstance(meta, list) else [meta]
        text = [str(m.get("Filename")) for m in meta if isinstance(m, dict) and m.get("Filename")] + [str(p) for p in det.get("InstallationPaths") or []]
        exes = {e.strip().lower() for t in text for e in re.findall(r'[^\\/:"<>|]+\.exe', t, flags=re.I)}
        entries.setdefault(str(d.get("Name")), set()).update(e for e in exes if e not in GENERIC and len(e.replace("*", "")) >= 9 and "[" not in e)
    rows, missing = [], []
    for kind, names in KINDS.items():
        for name in (clean(n) for n in names.replace("\n", " ").split(";")):
            if name not in entries:
                missing.append(name)
                continue
            rows.append((kind, re.sub(r" \((?!Bomgar|Clone).*\)$", "", name), "|".join(sorted(entries[name]))))
    if missing:
        sys.exit("These tools are no longer in LOLRMM, fix KINDS: " + ", ".join(missing))
    return write("remote-tools.tsv", "https://github.com/magicsword-io/LOLRMM (selected)", "Apache-2.0", date, ("kind", "name", "program files"), sorted(rows, key=lambda r: (r[0], r[1].lower())))


def support(src, date):
    def cycles(product):
        text = (src / "endoflife.date" / "products" / f"{product}.md").read_text(encoding="utf-8")
        return yaml.load(text.split("---")[1], Loader=LOADER)["releases"]

    rows = []
    for r in cycles("windows"):
        label = str(r["releaseCycle"])
        if not re.match(r"1[01]-", label) or "lts" in label:
            continue
        edition = {"e": "business", "w": "home-pro"}.get(label[-1], "any") if re.search(r"-[ew]$", label) else "any"
        rows.append(("windows", str(r["latest"]).split(".")[-1], edition, "Windows " + label.split("-")[0] + " " + label.split("-")[1].upper(), str(r["eol"])))
    for r in cycles("macos"):
        eol = r["eol"]
        rows.append(("macos", str(r["releaseCycle"]), "any", f"macOS {r['releaseCycle']}" + (f" {r['codename']}" if r.get("codename") else ""), "supported" if eol is False else str(eol)))
    for product, name in (("ubuntu", "Ubuntu"), ("debian", "Debian"), ("fedora", "Fedora"), ("linuxmint", "Linux Mint")):
        for r in cycles(product):
            rows.append((product, str(r["releaseCycle"]), "any", f"{name} {r['releaseCycle']}", "supported" if r["eol"] is False else str(r["eol"])))
    return write("support-dates.tsv", "https://endoflife.date", "MIT", date, ("system", "version", "edition", "name", "fixes end"), rows)


# Everyday apps with a hole that attackers are known to use, or that no longer
# get fixes. Checked by hand against CISA's list and the makers' notes.
# name pattern; what to call it; attacked below; the flaw; safe from; where to get it
APPS = """
^winrar ;WinRAR ;7.13 ;CVE-2025-8088 ;7.23 ;rarlab.com
^7-zip ;7-Zip ;24.09 ;CVE-2025-0411 ;25.01 ;7-zip.org
^notepad\\+\\+ ;Notepad++ ;8.8.9 ;CVE-2025-15556 ;8.9.6.4 ;notepad-plus-plus.org
^adobe acrobat( reader)?( dc)?( \\(64-bit\\))?$ ;Adobe Acrobat or Reader ;26.001.21411 ;CVE-2026-34621 ;26.001.21411 ;Help menu, Check for updates
^wps office ;WPS Office ;12.2.0.16412 ;CVE-2024-7262 ;12.2.0.17153 ;wps.com
^adobe flash player ;Adobe Flash Player ;gone ;CVE-2014-0502 ;gone ;
^adobe shockwave ;Adobe Shockwave Player ;gone ; ;gone ;
^microsoft silverlight ;Microsoft Silverlight ;gone ;CVE-2016-0034 ;gone ;
^quicktime ;Apple QuickTime for Windows ;gone ; ;gone ;
^java(\\(tm\\))? (se )?[67]( |$) ;An old version of Java ;gone ;CVE-2013-2423 ;gone ;
^microsoft office .*20(03|07|10|13|16|19|21)( |$) ;A version of Office that no longer gets fixes ;gone ; ;gone ;
"""


def apps(src, date):
    rows = [tuple(c.strip() for c in line.split(" ;")) for line in APPS.strip().splitlines()]

    def newest(product):
        text = (src / "endoflife.date" / "products" / f"{product}.md").read_text(encoding="utf-8")
        return max(int(str(r["releaseCycle"])) for r in yaml.load(text.split("---")[1], Loader=LOADER)["releases"] if str(r["releaseCycle"]).isdigit())

    # Browsers update themselves. Two versions behind means that has stopped.
    chrome, firefox = newest("chrome") - 2, newest("firefox") - 2
    rows += [
        ("^google chrome$", "Google Chrome", "", "", f"{chrome}.0", "Help menu, About Google Chrome"),
        ("^microsoft edge$", "Microsoft Edge", "", "", f"{chrome}.0", "Help menu, About Microsoft Edge"),
        ("^mozilla firefox( \\(x(64|86) [a-z-]+\\))?$", "Mozilla Firefox", "", "", f"{firefox}.0", "Help menu, About Firefox"),
    ]
    return write("apps.tsv", "https://github.com/cisagov/kev-data, makers' notes, https://endoflife.date", "CC0-1.0, MIT", date, ("name pattern", "name", "attacked below", "flaw", "safe from", "where"), rows)


def main():
    if len(sys.argv) < 2:
        sys.exit(__doc__)
    src = pathlib.Path(sys.argv[1])
    date = sys.argv[sys.argv.index("--date") + 1] if "--date" in sys.argv else datetime.date.today().isoformat()
    counts = {"drivers": drivers(src, date), "extensions": extensions(src, date), "remote tools": remote_tools(src, date), "support dates": support(src, date), "apps": apps(src, date)}
    # A source that suddenly shrinks is broken or tampered with. Refuse it.
    floor = {"drivers": 2000, "extensions": 8000, "remote tools": 140, "support dates": 40, "apps": 14}
    bad = [f"{k}: {counts[k]} < {floor[k]}" for k in floor if counts[k] < floor[k]]
    if bad:
        sys.exit("Refusing to update, lists look wrong: " + "; ".join(bad))


if __name__ == "__main__":
    main()
