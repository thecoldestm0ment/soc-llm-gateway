#!/usr/bin/env python3
r"""Write four synthetic evaluation logs and their 24 goals (all invented).

  python make_eval_logs_d.py --out data/eval3

disc_image (Corvane Marine Insurance, 2026-11-03, 08:00-12:00): m.thorsby on CV-CLAIMS-07 opens a
  mailed disc image, Hull_2217_Survey.iso. Its shortcut starts the signed viewer fernview.exe, which
  loads glyphcore.dll from the disc, reports to 198.51.100.77, lists accounts and shares, reads the
  saved WinSCP settings and logs in to cv-docs with m.thorsby's password. Nothing is made to last.
shared_key (Brackwater Instruments, 2026-11-05, 12:30-17:00): n.hartwell copies an old laptop's folder,
  private key included, to the open transfer share. v.rosdahl on BW-PROD-09 takes the key, goes to
  bw-build, from there to bw-calib and on to bw-fleet, and fetches station_limits.csv.
render_night (Lanternfish Motion, 2026-11-04, 18:00-22:30): t.ingleby downloads lumenpool.exe at his
  desk, parks it on the scratch share and installs it by remote desktop as the service FrameCacheSvc on
  three of four render PCs. The wrangler kills it on one; five minutes later it is back.
exam_week (Thornbeck School, 2026-11-02, 04:30-09:30): nothing bad. A teacher works on tb-moodle before
  six, IT locks the exam PCs with a script, the exams officer exports all marks, and a teacher who forgot
  her password is refused five times until IT resets it.
"""
from __future__ import annotations

import argparse
import sys
from datetime import datetime, timedelta
from pathlib import Path

from eval_log import EvalLog, Goal, Host, Part, Scenario, lines_where, problems, write

S32, PF, PF86 = "C:\\Windows\\System32\\", "C:\\Program Files\\", "C:\\Program Files (x86)\\"
SYSTEM = "NT AUTHORITY\\SYSTEM"
PS = S32 + r"WindowsPowerShell\v1.0\powershell.exe"
OFFICE = PF + r"Microsoft Office\root\Office16" + "\\"
LOCAL, ROAMING = r"C:\Users\{u}\AppData\Local" + "\\", r"C:\Users\{u}\AppData\Roaming" + "\\"
DOCS = r"C:\Users\{u}\Documents" + "\\"

# ordinary programs: path, where they connect, DLLs, files they write, arguments of child processes, documents opened.
# {u} user, {d} a document name of the site, {n} a number, {h} hex digits; "web", "share", "mail", ...: the site's addresses
APPS: dict[str, dict] = {
    "msedge.exe": dict(
        path=PF86 + r"Microsoft\Edge\Application\msedge.exe", net=["web"] * 4,
        dll=[S32 + "dxgi.dll", S32 + "mf.dll", PF86 + r"Microsoft\Edge\Application\141.0.3537.57\msedge_elf.dll"],
        file=[LOCAL + r"Microsoft\Edge\User Data\Default\Cache\Cache_Data\f_{h}", r"C:\Users\{u}\Downloads\{d}.pdf"],
        child=["--type=renderer --lang=en-GB", "--type=utility --utility-sub-type=audio.mojom.AudioService"]),
    "chrome.exe": dict(
        path=PF + r"Google\Chrome\Application\chrome.exe", net=["web"] * 4,
        dll=[S32 + "dwrite.dll", S32 + "d3d11.dll", PF + r"Google\Chrome\Application\141.0.7390.55\chrome_elf.dll"],
        file=[LOCAL + r"Google\Chrome\User Data\Default\Cache\Cache_Data\f_{h}", r"C:\Users\{u}\Downloads\{d}_{n}.pdf"],
        child=["--type=renderer --lang=en-US", "--type=gpu-process"]),
    "firefox.exe": dict(
        path=PF + r"Mozilla Firefox\firefox.exe", net=["web"] * 4,
        dll=[PF + r"Mozilla Firefox\xul.dll", PF + r"Mozilla Firefox\nss3.dll", S32 + "mfplat.dll"],
        file=[LOCAL + r"Mozilla\Firefox\Profiles\k3v9x1.default\cache2\entries\{h}{h}", r"C:\Users\{u}\Downloads\{d}.pdf"],
        child=["-contentproc -isForBrowser tab", "-contentproc utility"]),
    "OUTLOOK.EXE": dict(
        path=OFFICE + "OUTLOOK.EXE", net=["mail"] * 3,
        dll=[OFFICE + "OUTLMIME.DLL", S32 + "webio.dll", OFFICE + "EXSEC32.DLL"],
        file=[LOCAL + r"Microsoft\Windows\INetCache\Content.Outlook\T4WQ9B\{d}.pdf", LOCAL + r"Microsoft\Outlook\~{h}.tmp"]),
    "thunderbird.exe": dict(
        path=PF + r"Mozilla Thunderbird\thunderbird.exe", net=["mail"] * 3, dll=[PF + r"Mozilla Thunderbird\mozglue.dll"],
        file=[ROAMING + r"Thunderbird\Profiles\r81m.default\ImapMail\INBOX-{n}.msf", LOCAL + r"Temp\{d}.pdf"]),
    "olk.exe": dict(
        path=PF + r"WindowsApps\Microsoft.OutlookForWindows_1.2025\olk.exe", net=["mail"] * 3, dll=[S32 + "WinTypes.dll"],
        file=[LOCAL + r"Microsoft\Olk\Attachments\{d}.pdf"]),
    "WINWORD.EXE": dict(
        path=OFFICE + "WINWORD.EXE", dll=[OFFICE + "WWLIB.DLL", S32 + "winspool.drv", OFFICE + "MSPTLS.DLL"],
        file=[DOCS + "~${d}.docx", DOCS + "{d}.docx", ROAMING + r"Microsoft\Word\AutoRecovery save of {d}.asd"],
        open=[DOCS + "{d}.docx"]),
    "EXCEL.EXE": dict(
        path=OFFICE + "EXCEL.EXE", net=["share"], dll=[OFFICE + "oart.dll", PF + r"Common Files\System\ado\msado15.dll"],
        file=[DOCS + "{d}_{n}.xlsx", LOCAL + r"Temp\{h}.tmp"], open=[DOCS + "{d}.xlsx"]),
    "ms-teams.exe": dict(
        path=PF + r"WindowsApps\MSTeams_25290.205\ms-teams.exe", net=["web"] * 2, dll=[S32 + "mmdevapi.dll"],
        file=[LOCAL + r"Packages\MSTeams_8wekyb3d8bbwe\LocalCache\Logs\MSTeams_{n}.log"]),
    "slack.exe": dict(path=PF + r"Slack\slack.exe", net=["web"] * 2, dll=[PF + r"Slack\ffmpeg.dll"],
                      file=[ROAMING + r"Slack\Cache\Cache_Data\f_{h}"], child=["--type=renderer"]),
    "Zoom.exe": dict(path=PF + r"Zoom\bin\Zoom.exe", net=["web"], dll=[PF + r"Zoom\bin\zVideoApp.dll"],
                     file=[ROAMING + r"Zoom\logs\zoom_{n}.log"]),
    "Code.exe": dict(
        path=PF + r"Microsoft VS Code\Code.exe", net=["web"], dll=[PF + r"Microsoft VS Code\ffmpeg.dll", S32 + "winmm.dll"],
        file=[ROAMING + r"Code\User\History\{h}\entries.json", r"C:\src\stationd\{d}.c"], child=["--type=renderer"]),
    "explorer.exe": dict(path=r"C:\Windows\explorer.exe", net=["share"] * 3,
                         dll=[S32 + "thumbcache.dll", S32 + "zipfldr.dll"],
                         file=[ROAMING + r"Microsoft\Windows\Recent\{d}.lnk"]),
    "coverdesk.exe": dict(path=PF + r"Coverdesk\coverdesk.exe", net=["share"],
                          file=[r"C:\ProgramData\Coverdesk\quote_{n}.cvd"],
                          dll=[PF + r"Coverdesk\cdtariff.dll", PF + r"Coverdesk\cdprint.dll"], unsigned=["cdprint.dll"]),
    "benchlog.exe": dict(path=PF + r"Benchlog\benchlog.exe", net=["share"], file=[r"C:\ProgramData\Benchlog\run_{n}.blg"],
                         dll=[PF + r"Benchlog\blserial.dll", PF + r"Benchlog\blplot.dll"], unsigned=["blserial.dll"]),
    "AfterFX.exe": dict(path=PF + r"Adobe\Adobe After Effects 2026\Support Files\AfterFX.exe", net=["share"] * 2,
                        dll=[PF + r"Adobe\Adobe After Effects 2026\Support Files\AfterFXLib.dll", S32 + "opengl32.dll"],
                        file=[r"D:\AECache\{h}.aec", DOCS + r"comps\{d}_v{n}.aep"]),
    "marksdesk.exe": dict(path=PF86 + r"Marksdesk\marksdesk.exe", net=["share"],
                          file=[r"C:\ProgramData\Marksdesk\session_{n}.log"],
                          dll=[PF86 + r"Marksdesk\mdgrid.dll"], unsigned=["mdgrid.dll"]),
    "SafeExamBrowser.exe": dict(path=PF + r"SafeExamBrowser\Application\SafeExamBrowser.exe", net=["exam"] * 3,
                                dll=[PF + r"SafeExamBrowser\Application\libcef.dll"],
                                file=[LOCAL + r"SafeExamBrowser\Logs\Runtime_{n}.log"]),
}
BACKGROUND = [(S32 + "svchost.exe", "-k netsvcs -p -s Schedule", "services.exe"), (S32 + "taskhostw.exe", "", "svchost.exe"),
              (S32 + "svchost.exe", "-k LocalService -p -s FontCache", "services.exe"),
              (S32 + "dllhost.exe", "/Processid:{AB8902B4-09CA-4BB6-B78D-A8F59079A8D5}", "svchost.exe"),
              (S32 + "SearchProtocolHost.exe", "Global\\UsGthrFltPipeMssGthrPipe", "SearchIndexer.exe"),
              (S32 + "sppsvc.exe", "", "services.exe")]
BG_DLLS = ["wuaueng.dll", "dnsrslvr.dll", "wevtsvc.dll", "bits.dll", "cryptsvc.dll"]
BG_FILES = [r"C:\Windows\Prefetch\SVCHOST.EXE-{h}.pf", r"C:\Windows\Prefetch\TASKHOSTW.EXE-{h}.pf",
            r"C:\Windows\SoftwareDistribution\Download\{h}.tmp", r"C:\Windows\Logs\waasmedic\waasmedic.{n}.etl"]


class Site:
    """One company's log: its addresses and the names its documents have."""

    def __init__(self, seed: int, day: str, start: str, end: str, dom: str, docs: list[str], **addresses: list[str]):
        self.log = EvalLog(seed, datetime.strptime(day, "%Y-%m-%d"))
        self.rng, self.dom, self.docs, self.addresses = self.log.rng, dom, docs, addresses
        self.start, self.end = (self.log.at(*map(int, c.split(":"))) for c in (start, end))
        self.window = (f"{day} {start}", f"{day} {end}")

    def t(self, clock: str) -> datetime:
        """"9:33" (a random second) or "9:33:12"."""
        h, m, *s = clock.split(":")
        seconds = float(s[0]) if s else self.rng.randrange(60)
        return self.log.at(int(h), int(m), seconds + self.rng.randrange(1, 900) / 1000)

    def fill(self, text: str, user: str) -> str:
        for mark, value in (("{u}", user), ("{d}", self.rng.choice(self.docs)), ("{n}", str(self.rng.randrange(10, 99))),
                            ("{h}", f"{self.rng.randrange(16 ** 6):06x}")):
            text = text.replace(mark, value)
        return text

    def sshd(self, t: datetime, server: Host, msg: str) -> None:
        if t <= self.end:
            self.log.sshd(t, server, msg)

    def login(self, t: datetime, server: Host, account: str, ip: str, mins: float, how: str = "publickey",
              port: int = 0) -> None:
        port = port or self.log.port()
        self.sshd(t, server, f"Accepted {how} for {account} from {ip} port {port} ssh2")
        self.sshd(t + timedelta(minutes=mins), server, f"Received disconnect from {ip} port {port}:11: disconnected by user")

    def every(self, minutes: float, server: Host, account: str, ip: str) -> None:
        """An automatic job that logs in with a key."""
        t = self.start + timedelta(minutes=self.rng.uniform(1, minutes))
        while t < self.end:
            self.login(t, server, account, ip, self.rng.uniform(0.03, 0.4))
            t += timedelta(minutes=minutes, seconds=self.rng.uniform(-2, 2))


class Desk:
    """A Windows host and its processes; `on`: when its user logs in (None: before the window)."""

    def __init__(self, site: Site, host: Host, user: str, on: str | None = None):
        self.site, self.log, self.host, self.u, self.user = site, site.log, host, user, f"{site.dom}\\{user}"
        self.procs: dict[str, list[tuple]] = {}
        self.pids: set[int] = set()
        self.on = site.t(on) if on else site.start
        for path in (S32 + "services.exe", S32 + "svchost.exe", S32 + "SearchIndexer.exe", S32 + "userinit.exe"):
            self._add(path, site.start, SYSTEM if "userinit" not in path else self.user)
        if on:
            self.run(self.on, r"C:\Windows\explorer.exe", r"C:\Windows\Explorer.EXE", "userinit.exe")
        else:
            self._add(r"C:\Windows\explorer.exe", site.start, self.user)

    def _add(self, path: str, t: datetime, user: str, tag: str = "") -> tuple:
        tag = tag or path.rsplit("\\", 1)[1]
        key = (self.host.name, tag, len(self.procs.setdefault(tag, [])))
        pid = self.log.pid(key)
        while pid in self.pids:
            pid += 4
        self.pids.add(pid)
        self.log.pids[key] = pid
        self.procs[tag].append((t, path, user, key))
        return key

    def proc(self, tag: str, t: datetime) -> tuple:
        """The latest process of that name already started at t; an error if there is none."""
        return max(p for p in self.procs[tag] if p[0] <= t)

    def run(self, t: datetime, path: str, cmd: str = "", parent: str = "explorer.exe", user: str = "",
            tag: str = "") -> None:
        _, ppath, puser, pkey = self.proc(parent, t)
        user = user or (self.user if parent == "userinit.exe" else puser)
        key = self._add(path, t, user, tag)
        self.log.process(t, self.host, user, path, cmd or f'"{path}"', ppath, key, pkey)

    def net(self, t: datetime, tag: str, dst: str, port: int) -> int:
        _, path, user, key = self.proc(tag, t)
        self.log.connect(t, self.host, user, path, dst, port, key)
        return int(dict(self.log.items[-1][3])["SourcePort"])

    def dll(self, t: datetime, tag: str, dll: str, signed: bool = True) -> None:
        _, path, user, key = self.proc(tag, t)
        self.log.dll(t, self.host, user, path, dll, key, signed)

    def file(self, t: datetime, tag: str, target: str) -> None:
        _, path, user, key = self.proc(tag, t)
        self.log.file(t, self.host, user, path, target, key)

    def reach(self, t: datetime, tag: str, kind: str) -> None:
        dst, port = self.site.rng.choice(self.site.addresses[kind]).split(":")
        self.net(t, tag, dst, int(port))

    def ssh(self, clock: str, server: Host, account: str, mins: float, how: str = "publickey", path: str = "",
            cmd: str = "", parent: str = "explorer.exe") -> None:
        """A login from this desk: the client starts, connects, the server answers. mins 0: a mistyped password."""
        t = self.site.t(clock)
        path = path or S32 + r"OpenSSH\ssh.exe"
        self.run(t, path, cmd or f"ssh.exe {account}@{server.name}", parent)
        port = self.net(t + timedelta(seconds=0.6), path.rsplit("\\", 1)[1], server.ip, 22)
        at = t + timedelta(seconds=1.4)
        if mins:
            self.site.login(at, server, account, self.host.ip, mins, how, port)
        else:
            self.site.sshd(at, server, f"Failed password for {account} from {self.host.ip} port {port} ssh2")

    def idle(self, n: int, updates: bool = True) -> None:
        """Windows' own activity, all through the window."""
        site, rng = self.site, self.site.rng
        for _ in range(n):
            t = site.start + (site.end - site.start) * rng.uniform(0.002, 0.998)
            kind = rng.choice("ddnlfp" if updates else "ddlfp")
            if kind in "dn":
                self.reach(t, "svchost.exe", "dns" if kind == "d" else "update")
            elif kind == "l":
                self.dll(t, "svchost.exe", S32 + rng.choice(BG_DLLS))
            elif kind == "f":
                self.file(t, "svchost.exe", site.fill(rng.choice(BG_FILES), self.u))
            else:
                path, args, parent = rng.choice(BACKGROUND)
                self.run(t, path, f"{path} {args}".strip(), parent, SYSTEM, "background")

    def work(self, n: int, kit: str, off: str = "") -> None:
        """Its user's ordinary work with the programs in `kit`."""
        site, rng = self.site, self.site.rng
        end = site.t(off) if off else site.end - timedelta(seconds=5)
        names = kit.split()
        for k, name in enumerate(names):
            self.run(self.on + timedelta(seconds=25 + 70 * k + rng.uniform(0, 50)), APPS[name]["path"])
        first = self.on + timedelta(seconds=100 + 70 * len(names))
        for _ in range(n):
            t = first + (end - first) * rng.random()
            name = rng.choice(names + names[:2] + ["explorer.exe"])
            app = APPS[name]
            kind = rng.choice([k for k in ("net", "net", "dll", "file", "file", "child", "open") if k in app])
            what = site.fill(rng.choice(app[kind]), self.u)
            if kind == "net":
                self.reach(t, name, what)
            elif kind == "dll":
                self.dll(t, name, what, what.rsplit("\\", 1)[1] not in app.get("unsigned", []))
            elif kind == "file":
                self.file(t, name, what)
            elif kind == "child":
                self.run(t, app["path"], f'"{app["path"]}" {what}', name, tag=name + " child")
            else:
                self.run(t, app["path"], f'"{app["path"]}" "{what}"', tag=name + " open")

    def once(self, clock: str, path: str, args: str = "", parent: str = "explorer.exe", web: bool = False, dll: str = "",
             file: str = "") -> None:
        """An ordinary program that is started a single time."""
        t = self.site.t(clock)
        self.run(t, path, f'"{path}" {args}'.strip(), parent)
        name = path.rsplit("\\", 1)[1]
        if dll:
            self.dll(t + timedelta(seconds=0.5), name, path[:-len(name)] + dll, signed=False)
        if web:
            self.reach(t + timedelta(seconds=2.2), name, "update")
        if file:
            self.file(t + timedelta(seconds=7), name, self.site.fill(file, self.u))


def part(rows: list[dict], marks: list[str], *texts: str) -> Part:
    """The lines that hold all of `texts`."""
    return Part(lines_where(rows, lambda r: all(x in r for x in texts)), marks)


def disc_image(seed: int = 4101) -> Scenario:
    site = Site(seed, "2026-11-03", "08:00", "12:00", "CORVANE",
                ["Kestrel renewal", "Cargo clause B", "Loss ratio Q3", "Harbour tariff", "Claim 4471 letter", "Broker list"],
                web=[f"198.51.100.{n}:443" for n in (66, 68, 71, 74, 81, 86, 90)],
                update=["198.51.100.92:443", "198.51.100.93:443"],
                mail=["10.81.1.12:443"], dns=["10.81.1.5:53"], share=["10.81.1.30:445"])
    t = site.t
    docs, quote = Host("cv-docs", "10.81.1.40"), Host("cv-quote", "10.81.1.44")
    claims7 = Desk(site, Host("CV-CLAIMS-07", "10.81.4.17"), "m.thorsby", "08:06")
    claims11 = Desk(site, Host("CV-CLAIMS-11", "10.81.4.21"), "a.delvecchio", "08:11")
    under = Desk(site, Host("CV-UNDER-03", "10.81.4.33"), "i.fennimore")
    help2 = Desk(site, Host("CV-HELP-02", "10.81.4.50"), "s.okonjo", "08:02")
    for d, n, kit in ((claims7, 120, "OUTLOOK.EXE msedge.exe coverdesk.exe WINWORD.EXE"),
                      (claims11, 125, "msedge.exe OUTLOOK.EXE coverdesk.exe EXCEL.EXE ms-teams.exe"),
                      (under, 130, "coverdesk.exe msedge.exe OUTLOOK.EXE EXCEL.EXE WINWORD.EXE"),
                      (help2, 95, "msedge.exe ms-teams.exe OUTLOOK.EXE")):
        d.work(n, kit)
        d.idle(22)
    site.every(16, docs, "docindex", quote.ip)
    site.every(24, quote, "ratefeed", "10.81.1.30")
    winscp = PF86 + r"WinSCP\WinSCP.exe"
    help2.run(t("08:07"), S32 + "cmd.exe")
    for clock, server, mins in (("08:31", docs, 11), ("09:41", quote, 19), ("10:13", docs, 24), ("11:29", docs, 8)):
        help2.ssh(clock, server, "sokonjo", mins, parent="cmd.exe")
    for clock, mins in (("08:49", 6), ("10:22", 13), ("11:34", 5)):
        claims11.ssh(clock, docs, "adelvecchio", mins, "password", winscp, f'"{winscp}" sftp://adelvecchio@cv-docs')
    help2.run(t("09:07"), PS, "powershell.exe -NoProfile Get-HotFix", "cmd.exe")
    for clock in ("08:28", "10:11", "11:22"):
        help2.run(t(clock), S32 + "PING.EXE", "ping -n 4 cv-docs", "cmd.exe")
    # ordinary things that happen once
    under.once("08:09", PF + r"Realtek\Audio\HDA\RtkAudUService64.exe", "-background", "services.exe")
    claims7.once("08:24", S32 + "SndVol.exe", "-f 49349574")
    help2.once("08:26", S32 + "gpresult.exe", "/r", "cmd.exe")
    claims11.once("08:44", PF86 + r"Epson Software\Event Manager\EEventManager.exe", dll="EELang.dll")
    under.once("08:58", S32 + "control.exe", "printers")
    claims7.once("09:12", PF + r"7-Zip\7zFM.exe", r'"C:\Users\m.thorsby\Downloads\Broker list.zip"')
    claims11.once("09:26", S32 + "SnippingTool.exe", file=r"C:\Users\{u}\Pictures\Screenshots\Screenshot {n}.png")
    under.once("09:47", PF86 + r"Hullcalc\hullcalc.exe", dll="hcstab.dll", file=DOCS + "stability_{n}.hcl")
    under.once("10:04", PF + r"Adobe\Acrobat DC\Acrobat\AdobeCollabSync.exe", web=True)
    claims11.once("10:19", PF86 + r"Dell\CommandUpdate\dcu-cli.exe", "/scan", "svchost.exe", web=True)
    help2.once("10:31", S32 + "perfmon.exe", "/res")
    claims7.once("10:47", S32 + "calc.exe")
    under.once("11:08", S32 + "charmap.exe", parent="WINWORD.EXE")
    claims11.once("11:24", r"C:\Windows\splwow64.exe", "8192", "EXCEL.EXE")
    help2.once("11:37", S32 + "msinfo32.exe", file=DOCS + "CV-HELP-02.nfo")
    claims7.once("11:51", S32 + "mspaint.exe", parent="OUTLOOK.EXE")
    under.ssh("08:52", quote, "ifennimore", 4, "password")
    site.login(t("09:19"), docs, "gwhitcombe", "10.81.9.6", 17)
    help2.ssh("10:12:20", docs, "sokonjo", 0, parent="cmd.exe")
    site.sshd(t("11:15"), quote, f"Connection closed by 10.81.1.9 port {site.log.port()} [preauth]")
    claims11.net(t("10:56"), "msedge.exe", "192.0.2.58", 8443)

    # the incident
    iso = LOCAL.replace("{u}", "m.thorsby") + r"Microsoft\Windows\INetCache\Content.Outlook\T4WQ9B\Hull_2217_Survey.iso"
    claims7.file(t("09:33:12"), "OUTLOOK.EXE", iso)
    claims7.file(t("09:33:58"), "explorer.exe",
                 r"C:\Users\m.thorsby\AppData\Roaming\Microsoft\Windows\Recent\Survey photos.lnk")
    viewer = r"E:\fernview.exe"
    claims7.run(t("09:34:05"), viewer, r'"E:\fernview.exe" /album E:\photos.fvw')
    claims7.dll(t("09:34:06"), "fernview.exe", S32 + "gdiplus.dll")
    claims7.dll(t("09:34:07"), "fernview.exe", r"E:\glyphcore.dll", signed=False)
    b = t("09:34:31")
    while b < site.end:
        claims7.net(b, "fernview.exe", "198.51.100.77", 443)
        b += timedelta(minutes=6, seconds=site.rng.uniform(-40, 40))
    looks = [("09:51:14", "whoami /groups", "whoami.exe"), ("09:52:02", 'net group "Claims Managers" /domain', "net.exe"),
             ("09:53:27", "net user m.thorsby /domain", "net.exe"), ("09:55:40", r"net view \\cv-files", "net.exe"),
             ("10:38:09", r"type C:\Users\m.thorsby\AppData\Roaming\WinSCP.ini", "")]
    for clock, what, exe in looks:
        at = t(clock)
        claims7.run(at, S32 + "cmd.exe", f"cmd.exe /c {what}", "fernview.exe", tag="look")
        if exe:
            claims7.run(at + timedelta(seconds=0.2), S32 + exe, what, "look")
    hop = t("10:52:18")
    port = claims7.net(hop, "fernview.exe", docs.ip, 22)
    site.login(hop + timedelta(seconds=1.2), docs, "mthorsby", claims7.host.ip, 16.8, "password", port)

    rows = site.log.rows()
    parts = {
        "arrival": part(rows, ["OUTLOOK.EXE", "Content.Outlook"], "EventID=11 ", "Hull_2217_Survey.iso"),
        "launch": part(rows, ["fernview.exe"], "EventID=1 ", r" Image=E:\fernview.exe"),
        "planted": part(rows, ["glyphcore.dll"], "EventID=7 ", "glyphcore.dll"),
        "beacon": part(rows, ["fernview.exe"], "DestinationIp=198.51.100.77 "),
        "lookups": part(rows, ["whoami", "net group", "net user", "net view"], "cmd.exe /c ",
                        r"ParentImage=E:\fernview.exe", "/c n"),
        "hop": part(rows, [docs.ip], r"Image=E:\fernview.exe", f"DestinationIp={docs.ip} "),
        "docs_login": part(rows, ["mthorsby"], "Accepted password for mthorsby "),
    }
    parts["lookups"].lines = sorted(parts["lookups"].lines + part(rows, [], "cmd.exe /c whoami").lines)
    goals = [
        Goal("disc-addr-d", "value", "Our provider has warned us about 198.51.100.77. Which of our PCs has been in contact "
             "with it, through what program, and how early did that begin?",
             f"Only CV-CLAIMS-07 (user m.thorsby), through E:\\fernview.exe, from 09:34:31 until the end of the window at "
             f"roughly six-minute intervals ({len(parts['beacon'].lines)} connections to port 443).",
             ["beacon"], value="198.51.100.77"),
        Goal("disc-iso-d", "value", "Where did Hull_2217_Survey.iso come from, and what got started once it was opened?",
             "Outlook saved it as a mail attachment for m.thorsby on CV-CLAIMS-07 at 09:33:12. Less than a minute later "
             "Explorer started E:\\fernview.exe from the mounted disc.",
             ["arrival", "launch"], value="Hull_2217_Survey.iso"),
        Goal("disc-library-d", "open", "Something on one of our PCs may have loaded a library from outside the usual "
             "Windows and Program Files folders this morning. Can you find the program and the library?",
             "Yes: on CV-CLAIMS-07 at 09:34:07 fernview.exe, running from the mounted disc E:, loaded the unsigned "
             "E:\\glyphcore.dll. All other libraries on all PCs came from Windows or Program Files folders.", ["planted"]),
        Goal("disc-lookups-d", "open", "I suspect someone was sizing up our accounts and shared folders from a staff PC. "
             "Is there anything to that, and what exactly did they ask for?",
             "Yes: on CV-CLAIMS-07 between 09:51 and 09:56 fernview.exe ran, through cmd.exe, whoami /groups, net group "
             "\"Claims Managers\" /domain, net user m.thorsby /domain and net view \\\\cv-files.", ["lookups"]),
        Goal("disc-further-d", "cross", "Did the intruder behind the bad mail attachment stay on one PC, or get on to a "
             "server as well? If so, which one and under whose name?",
             "It got on to cv-docs (10.81.1.40): at 10:52:18 fernview.exe on CV-CLAIMS-07 connected to its port 22, and a "
             "second later cv-docs accepted the password of mthorsby from that PC; the session ended at 11:09.",
             ["hop", "docs_login"]),
        Goal("disc-return-d", "none", "If we simply restart the infected PC, does the intruder's software come back on its "
             "own? Check whether anything was arranged for that.",
             "The log shows nothing of the kind: no scheduled task, Run key, service or startup-folder entry was created "
             "on any PC.",
             absent=[r"schtasks", r"ScheduledTask", r"\\CurrentVersion\\Run", r"Start Menu\\Programs\\Startup",
                     r"New-Service",
                     r"\bsc(\.exe)?\"? +(\\\\\S+ +)?(create|config)", r"\breg(\.exe)?\"? +add", r"regedit", r"\bwmic",
                     r"\\Tasks\\"],
             about=["persist", "restart", "reboot", "startup", "start up", "autostart", "scheduled", "run key", "service",
                    "come back",
                    "comes back", "logon"]),
    ]
    return Scenario("disc_image", "A mailed disc image on CV-CLAIMS-07 starts the signed fernview.exe, which loads the "
                    "planted glyphcore.dll, reports to 198.51.100.77, looks up accounts and shares, and logs in to cv-docs "
                    "as mthorsby.",
                    site.window, rows, parts, goals)


def shared_key(seed: int = 4202) -> Scenario:
    site = Site(seed, "2026-11-05", "12:30", "17:00", "BRACKWATER",
                ["Probe housing rev C", "Bench results", "Turbidity notes", "Supplier quote", "Field return 318",
                 "Gasket test"],
                web=[f"198.51.100.{n}:443" for n in (4, 7, 9, 12, 15, 19, 28)],
                update=["198.51.100.30:443", "198.51.100.31:443"],
                mail=["10.84.2.8:993"], dns=["10.84.2.5:53"], share=["10.84.2.30:445"])
    t = site.t
    build, calib = Host("bw-build", "10.84.2.11"), Host("bw-calib", "10.84.2.14")
    fleet, mirror = Host("bw-fleet", "10.84.2.18"), Host("bw-mirror", "10.84.2.21")
    dev = Desk(site, Host("BW-DEV-02", "10.84.6.12"), "n.hartwell")
    prod = Desk(site, Host("BW-PROD-09", "10.84.6.19"), "v.rosdahl", "12:34")
    lab = Desk(site, Host("BW-LAB-04", "10.84.6.27"), "k.ostrowe")
    sales = Desk(site, Host("BW-SALES-1", "10.84.6.40"), "l.pemberly", "12:32")
    for d, n, kit in ((dev, 125, "Code.exe firefox.exe thunderbird.exe"), (prod, 105, "benchlog.exe firefox.exe EXCEL.EXE"),
                      (lab, 115, "benchlog.exe firefox.exe thunderbird.exe EXCEL.EXE"),
                      (sales, 110, "thunderbird.exe firefox.exe Zoom.exe WINWORD.EXE")):
        d.work(n, kit)
        d.idle(20)
    site.every(21, fleet, "fleetpush", mirror.ip)
    site.every(27, mirror, "calread", "10.84.2.30")
    dev.run(t("12:33"), S32 + "cmd.exe")
    for clock, mins in (("12:41", 9), ("15:12", 18), ("16:20", 25)):
        dev.ssh(clock, build, "nhartwell", mins, parent="cmd.exe")
    for clock, server, mins in (("12:55", fleet, 7), ("13:20", calib, 12), ("14:44", mirror, 10), ("15:40", build, 6),
                                ("16:31", fleet, 14)):
        site.login(t(clock), server, "gmeijer", "10.84.6.33", mins)
    for clock in ("13:15", "14:21", "16:07"):
        dev.run(t(clock), PF + r"Git\cmd\git.exe", "git.exe fetch --all --prune", "Code.exe")
    # ordinary things that happen once
    dev.once("12:39", PF + r"Git\cmd\git-gui.exe", parent="cmd.exe")
    lab.once("12:51", PF + r"Logic\Logic.exe", web=True, dll="Analyzer.dll")
    sales.once("13:08", S32 + "DisplaySwitch.exe", "/extend")
    prod.once("13:19", S32 + "dfrgui.exe")
    lab.once("13:33", PF86 + r"FTDI\FT_Prog\FT_PROG.exe", dll="FTD2XX_NET.dll")
    sales.once("13:54", PF + r"Zoom\bin\CptHost.exe", "-session sharing", "Zoom.exe")
    dev.once("14:02", PF + r"KDiff3\kdiff3.exe", "station.c station.c.orig", "Code.exe")
    prod.once("14:17", S32 + "osk.exe")
    lab.once("14:38", S32 + "hdwwiz.exe")
    sales.once("14:49", PF + r"Common Files\microsoft shared\ink\TabTip.exe")
    dev.once("15:05", PF + r"Docker\Docker\resources\com.docker.diagnose.exe", "check", "cmd.exe",
             file=LOCAL + r"Temp\diag_{n}.txt")
    prod.once("15:21", PF86 + r"Lenovo\System Update\tvsu.exe", "/CM", "svchost.exe", web=True)
    lab.once("15:44", PF + r"LTC\LTspiceXVII\XVIIx64.exe", file=DOCS + "filter_{n}.asc")
    sales.once("16:03", S32 + "Magnify.exe")
    dev.once("16:18", S32 + "curl.exe", "--version", "Code.exe")
    prod.once("16:36", S32 + "psr.exe", file=DOCS + "steps_{n}.zip")
    lab.once("16:48", S32 + "fsquirt.exe")
    lab.ssh("12:47", calib, "kostrowe", 5)
    site.login(t("14:55"), fleet, "ivarsson", "10.84.9.4", 8)
    site.sshd(t("15:39:31"), build, f"Failed password for gmeijer from 10.84.6.33 port {site.log.port()} ssh2")
    site.sshd(t("16:25"), calib, f"Connection closed by 10.84.2.40 port {site.log.port()} [preauth]")
    sales.net(t("16:12"), "firefox.exe", "192.0.2.41", 8443)

    # the incident
    key, drop = "id_ed25519_hartwell", r"\\bw-files\transfer\hartwell-old-laptop"
    dev.run(t("12:58:10"), S32 + "Robocopy.exe", rf"robocopy.exe C:\Users\n.hartwell\old-laptop {drop} /E", "cmd.exe")
    for k, name in enumerate((r"notes\todo.txt", r"notes\probe-wiring.md", "vimrc", rf"ssh\{key}", r"scripts\flash.sh")):
        dev.file(t("12:58:12") + timedelta(seconds=k), "Robocopy.exe", rf"{drop}\{name}")
    prod.net(t("13:35:22"), "explorer.exe", "10.84.2.30", 445)
    prod.file(t("13:36:04"), "explorer.exe", rf"C:\Users\v.rosdahl\tmp\{key}")
    prod.run(t("13:37:50"), S32 + "cmd.exe")
    prod.run(t("13:39:15"), S32 + "icacls.exe", rf"icacls tmp\{key} /inheritance:r /grant:r v.rosdahl:R", "cmd.exe")
    prod.ssh("13:42:08", build, "nhartwell", 45, cmd=rf"ssh.exe -A -i tmp\{key} nhartwell@bw-build", parent="cmd.exe")
    site.login(t("13:51:33"), calib, "nhartwell", build.ip, 34)
    site.login(t("14:06:47"), fleet, "nhartwell", calib.ip, 17)
    prod.ssh("14:33:20", build, "nhartwell", 0.06, path=S32 + r"OpenSSH\scp.exe", parent="cmd.exe",
             cmd=rf"scp.exe -i tmp\{key} nhartwell@bw-build:/tmp/station_limits.csv tmp")
    prod.file(t("14:33:23"), "scp.exe", r"C:\Users\v.rosdahl\tmp\station_limits.csv")

    rows = site.log.rows()
    parts = {
        "left": part(rows, [key], "EventID=11 ", drop, key),
        "perms": part(rows, [key], "EventID=1 ", "CommandLine=icacls "),
        "ssh_start": part(rows, ["nhartwell@bw-build", "v.rosdahl"], "CommandLine=ssh.exe -A -i"),
        "fetch": part(rows, ["scp.exe"], r"OpenSSH\scp.exe", "station_limits.csv"),
        "first_login": part(rows, ["10.84.6.19"], "Accepted publickey for nhartwell from 10.84.6.19 "),
        "on_calib": part(rows, [build.ip], f"Accepted publickey for nhartwell from {build.ip} "),
        "on_fleet": part(rows, [calib.ip], f"Accepted publickey for nhartwell from {calib.ip} "),
    }
    goals = [
        Goal("key-icacls-d", "value", "On one of the production PCs icacls was run at about twenty to two. What was it "
             "used on, and what did the same person do straight afterwards?",
             "At 13:39:15 v.rosdahl on BW-PROD-09 used it to make himself the only reader of tmp\\id_ed25519_hartwell, a "
             "private key, and at 13:42:08 he used that key for ssh to bw-build as nhartwell.",
             ["perms", "ssh_start"], value="icacls"),
        Goal("key-limits-d", "value",
             "Quality found a copy of station_limits.csv on a production PC. How did it end up there?",
             "v.rosdahl fetched it to BW-PROD-09 at 14:33 with scp.exe from /tmp on bw-build, signed in as nhartwell with "
             "Hartwell's key.", ["fetch"], value="station_limits.csv"),
        Goal("key-left-d", "open", "Has anybody left a private key lying on a shared drive? I need to know whose it is and "
             "when it was put there.",
             "Yes: n.hartwell's key id_ed25519_hartwell. He copied his old laptop's folder from BW-DEV-02 to "
             "\\\\bw-files\\transfer\\hartwell-old-laptop with robocopy at 12:58, and the key was in it.", ["left"]),
        Goal("key-person-d", "open", "I have a feeling somebody worked on our servers under a colleague's name this "
             "afternoon. Is that so, and who was it really?",
             "Yes: v.rosdahl. nhartwell was accepted on bw-build from 10.84.6.19 at 13:42 and 14:33; that is BW-PROD-09, "
             "where v.rosdahl ran ssh.exe and scp.exe with Hartwell's key. Hartwell's own PC is 10.84.6.12.",
             ["first_login", "ssh_start"]),
        Goal("key-route-d", "cross", "A borrowed key was used to hop from one Linux server to the next. Give me the route "
             "in order, with times, and the last machine reached.",
             "From BW-PROD-09 (10.84.6.19) to bw-build at 13:42, from bw-build to bw-calib at 13:51, from bw-calib to "
             "bw-fleet at 14:06, the last one; all as nhartwell. The sessions ended between 14:23 and 14:27.",
             ["first_login", "on_calib", "on_fleet"]),
        Goal("key-calsync-d", "none", "We meant to retire the old calsync account last month. Has it still been signing in "
             "to anything today?",
             "No: the log has no sign-in, accepted or failed, for calsync on any server, and nothing else with that name.",
             value="calsync", absent=[r"calsync"], about=["calsync"]),
    ]
    return Scenario("shared_key", "n.hartwell leaves a private key on the transfer share; v.rosdahl on BW-PROD-09 takes "
                    "it, goes as nhartwell to bw-build, bw-calib and bw-fleet, and fetches station_limits.csv.",
                    site.window, rows, parts, goals)


def render_night(seed: int = 4303) -> Scenario:
    site = Site(seed, "2026-11-04", "18:00", "22:30", "LANTERN",
                ["OTTER sh040", "OTTER sh052", "Tidepool titles", "Grade notes", "Client round 2", "Storyboard act 3"],
                web=[f"198.51.100.{n}:443" for n in (33, 36, 39, 44, 47, 52, 55)],
                update=["198.51.100.60:443", "198.51.100.61:443"],
                dns=["10.88.2.5:53"], share=["10.88.2.10:445"])
    t, rng = site.t, site.rng
    assets, queue = Host("lf-assets", "10.88.2.10"), Host("lf-queue", "10.88.2.12")
    comp = Desk(site, Host("LF-COMP-03", "10.88.5.23"), "t.ingleby")
    wrangle = Desk(site, Host("LF-WRANGLE-1", "10.88.5.30"), "r.osterhaus", "18:02")
    renders = [Desk(site, Host(f"LF-RENDER-0{k}", f"10.88.7.1{k}"), "farm") for k in (1, 2, 3, 4)]
    r1, r2, r3, r4 = renders
    comp.work(115, "AfterFX.exe chrome.exe slack.exe")
    wrangle.work(105, "chrome.exe slack.exe EXCEL.EXE")
    for d in (comp, wrangle, *renders):
        d.idle(17)
    framehand, home3d = PF + r"Framehand\framehand.exe", PF + r"Blender Foundation\Blender 4.5" + "\\"
    for d in renders:  # the studio's own render jobs
        d._add(framehand, site.start, d.user)
        at, frame = site.start + timedelta(minutes=rng.uniform(1, 9)), rng.randrange(1, 60)
        while at < site.end - timedelta(minutes=9):
            shot = rng.choice(("sh040", "sh052", "sh061", "sh077"))
            d.net(at, "framehand.exe", queue.ip, 7070)
            d.run(at + timedelta(seconds=1), home3d + "blender.exe",
                  rf"blender.exe -b \\lf-assets\shows\OTTER\{shot}.blend -s {frame} -e {frame + 9} -a", "framehand.exe")
            if rng.random() < 0.5:
                d.dll(at + timedelta(seconds=2), "blender.exe",
                      rng.choice((S32 + "nvcuda.dll", S32 + "nvoptix.dll", home3d + r"blender.shared\OpenImageDenoise.dll")))
            d.net(at + timedelta(seconds=3), "blender.exe", assets.ip, 445)
            d.file(at + timedelta(minutes=rng.uniform(3, 8)), "blender.exe",
                   rf"\\lf-assets\shows\OTTER\renders\{shot}.{frame:04}.exr")
            frame += 10
            at += timedelta(minutes=rng.uniform(13, 19))
    site.every(18, assets, "framesync", queue.ip)
    site.every(26, queue, "licpoll", "10.88.2.16")
    for clock, server, mins in (("18:27", queue, 9), ("19:44", assets, 13), ("21:37", queue, 11)):
        wrangle.ssh(clock, server, "rosterhaus", mins)
    for clock, server, mins in (("18:12", assets, 21), ("20:31", queue, 15), ("21:52", assets, 7)):
        site.login(t(clock), server, "bsorrell", "10.88.5.44", mins)

    def remote(desk: Desk, clock: str, target: Desk) -> datetime:
        """The desk's user opens a remote desktop session on a render PC."""
        at = t(clock)
        desk.run(at, S32 + "mstsc.exe", f"mstsc.exe /v:{target.host.name}")
        desk.net(at + timedelta(seconds=2), "mstsc.exe", target.host.ip, 3389)
        target.run(at + timedelta(seconds=9), r"C:\Windows\explorer.exe", r"C:\Windows\Explorer.EXE", "userinit.exe",
                   desk.user, "session")
        target.run(at + timedelta(seconds=11), S32 + "rdpclip.exe", "rdpclip", "svchost.exe", desk.user)
        return at

    for clock, target in (("18:05", r4), ("18:22", r3), ("20:12", r3)):
        remote(wrangle, clock, target)
    r3.run(t("20:14"), S32 + "sc.exe", "sc.exe query Framehand", "session")
    # ordinary things that happen once
    comp.once("18:08", PF + r"Tablet\Wacom\WacomCenterUI.exe", web=True)
    wrangle.once("18:16", S32 + "resmon.exe")
    r3.once("18:33", S32 + "nvidia-smi.exe", "-L", "framehand.exe")
    r1.once("18:41", S32 + "w32tm.exe", "/resync", "svchost.exe")
    wrangle.once("18:58", PF + r"DJV2\bin\djv.exe", r"\\lf-assets\shows\OTTER\renders\sh040.0041.exr", dll="djvAV.dll")
    r4.once("19:07", S32 + "dxdiag.exe", r"/t C:\ProgramData\Framehand\dxdiag.txt", "framehand.exe")
    comp.once("19:39", PF + r"MediaInfo\MediaInfo.exe")
    r2.once("19:52", PF86 + r"Common Files\Autodesk Shared\AdskLicensing\AdskLicensingInstHelper.exe", "list",
            "framehand.exe")
    wrangle.once("20:06", PF + r"HandBrake\HandBrake.exe", file=r"C:\Users\{u}\Videos\dailies_{n}.mp4")
    comp.once("20:21", PF86 + r"X-Rite\i1Profiler\i1ProfilerTray.exe", dll="i1Pro3.dll")
    r3.once("20:35", S32 + "driverquery.exe", "/v", "framehand.exe")
    r1.once("20:49", S32 + "MpSigStub.exe", "/stub 1.1.25080", "svchost.exe")
    wrangle.once("21:14", PF + r"VideoLAN\VLC\vlc.exe", r"C:\Users\r.osterhaus\Videos\dailies.mp4")
    comp.once("21:29", PF + r"ffmpeg\bin\ffprobe.exe", "-v error ref_plate.mov", "AfterFX.exe")
    r4.once("21:43", S32 + "vulkaninfo.exe", "--summary", "framehand.exe")
    wrangle.once("22:02", S32 + "write.exe")
    r3.once("22:15", PF + r"NVIDIA Corporation\Update Core\NvProfileUpdater64.exe", "", "svchost.exe", web=True)
    site.login(t("19:21"), queue, "mfairweather", "10.88.5.41", 6, "password")
    site.login(t("20:54"), assets, "cdrummond", "10.88.9.3", 12)
    wrangle.ssh("19:43:10", assets, "rosterhaus", 0)
    site.sshd(t("22:09"), queue, f"Connection closed by 10.88.2.40 port {site.log.port()} [preauth]")
    wrangle.net(t("20:43"), "EXCEL.EXE", "10.88.2.50", 9100)

    # the incident
    parked, pool = r"\\lf-assets\scratch\ingleby\cache", "198.51.100.41"
    comp.net(t("18:46:51"), "chrome.exe", "198.51.100.58", 443)
    comp.file(t("18:47:09"), "chrome.exe", r"C:\Users\t.ingleby\Downloads\lumenpool-win64.zip")
    comp.run(t("18:52:30"), S32 + "cmd.exe")
    comp.run(t("18:53:12"), S32 + "tar.exe", rf"tar.exe -xf Downloads\lumenpool-win64.zip -C {parked}", "cmd.exe")
    comp.file(t("18:53:13"), "tar.exe", parked + r"\lumenpool.exe")
    comp.file(t("18:53:14"), "tar.exe", parked + r"\pool.json")
    home = r"C:\ProgramData\FrameCache"
    miner = home + r"\lumenpool.exe"

    def mine(d: Desk, begin: datetime, end: datetime) -> None:
        d.run(begin, miner, rf"{miner} -c pool.json", "services.exe", SYSTEM)
        at = begin + timedelta(seconds=3)
        while at < end:
            d.net(at, "lumenpool.exe", pool, 3333)
            at += timedelta(minutes=10, seconds=rng.uniform(-70, 70))

    killed = t("21:03:20")
    for d, clock in ((r1, "19:04:15"), (r2, "19:13:40"), (r4, "19:24:05")):
        at = remote(comp, clock, d)
        d.run(at + timedelta(seconds=48), PS, rf"powershell.exe -NoProfile -Command Copy-Item {parked}\* {home}", "session")
        d.file(at + timedelta(seconds=50), "powershell.exe", miner)
        d.file(at + timedelta(seconds=50.3), "powershell.exe", home + r"\pool.json")
        d.run(at + timedelta(seconds=80), S32 + "cmd.exe", parent="session")
        for k, args in enumerate((f'create FrameCacheSvc binPath= "{miner} -c pool.json" start= auto',
                                  "failure FrameCacheSvc reset= 0 actions= restart/300000", "start FrameCacheSvc")):
            d.run(at + timedelta(seconds=95 + 14 * k), S32 + "sc.exe", f"sc.exe {args}", "cmd.exe")
        mine(d, at + timedelta(seconds=124), killed if d is r2 else site.end)
    remote(wrangle, "20:59:10", r2)
    r2.run(t("21:01:05"), S32 + "cmd.exe", parent="session")
    r2.run(t("21:01:30"), S32 + "tasklist.exe", "tasklist /v", "cmd.exe")
    r2.run(killed, S32 + "taskkill.exe", "taskkill /F /IM lumenpool.exe", "cmd.exe")
    mine(r2, t("21:08:20"), site.end)

    rows = site.log.rows()
    parts = {
        "pool": part(rows, ["lumenpool.exe"], f"DestinationIp={pool} "),
        "stop": part(rows, ["taskkill"], "CommandLine=taskkill /F /IM lumenpool.exe"),
        "back": Part(part(rows, [], "Computer=LF-RENDER-02 ", "EventID=1 ", f" Image={miner}").lines[-1:],
                     ["lumenpool.exe"]),
        "download": part(rows, ["lumenpool-win64.zip"], "EventID=11 ", "lumenpool-win64.zip"),
        "parked": part(rows, [r"scratch\ingleby"], "Computer=LF-COMP-03 ", r"System32\tar.exe", parked),
        "service": part(rows, ["FrameCacheSvc"], "CommandLine=sc.exe create FrameCacheSvc "),
        "reach": part(rows, ["mstsc.exe"], "Computer=LF-COMP-03 ", "EventID=3 ", "DestinationPort=3389"),
        "setup": part(rows, [r"FrameCache\lumenpool.exe"], "EventID=11 ", f"TargetFilename={miner}"),
    }
    goals = [
        Goal("rend-pool-d", "value", "The line has been busy all evening and the router blames 198.51.100.41. What on our "
             "side keeps talking to it, and on which machines?",
             "C:\\ProgramData\\FrameCache\\lumenpool.exe, running as SYSTEM on LF-RENDER-01 (from 19:06), LF-RENDER-02 "
             "(from 19:15) and LF-RENDER-04 (from 19:26), to port 3333.", ["pool"], value=pool),
        Goal("rend-slow-d", "value", "LF-RENDER-02 crawled until about nine, was quick for a few minutes, then crawled "
             "again. What happened on it?",
             "r.osterhaus killed lumenpool.exe there with taskkill at 21:03:20. Windows started it again at 21:08:20 "
             "(parent services.exe), because it had been set up as a service that restarts after five minutes.",
             ["stop", "back"],
             value="LF-RENDER-02"),
        Goal("rend-origin-d", "open", "Some program that has no business in a studio got in from outside tonight. Who "
             "fetched it, and where was it kept before it went to the render floor?",
             "t.ingleby downloaded lumenpool-win64.zip with Chrome on LF-COMP-03 at 18:47 and unpacked it at 18:53 to "
             "\\\\lf-assets\\scratch\\ingleby\\cache.", ["download", "parked"]),
        Goal("rend-autostart-d", "open", "Was anything new registered on the render machines this evening so that it runs "
             "by itself from now on? Under what name?",
             "Yes: the service FrameCacheSvc (start= auto, restart on failure), created with sc.exe by t.ingleby on "
             "LF-RENDER-01, LF-RENDER-02 and LF-RENDER-04 between 19:05 and 19:26; it runs lumenpool.exe.", ["service"]),
        Goal("rend-desk-d", "cross", "Somebody put our render PCs to work for private gain without setting foot in the "
             "machine room. Which desk did they do it from, and which of the PCs did they get to?",
             "From LF-COMP-03, as t.ingleby: remote desktop (mstsc.exe) to LF-RENDER-01 at 19:04, LF-RENDER-02 at 19:13 "
             "and LF-RENDER-04 at 19:24, and within a minute of each the program was copied to that PC. LF-RENDER-03 was "
             "not touched.",
             ["reach", "setup"]),
        Goal("rend-gputuner-d", "none", "A studio across town had gputuner.exe hidden on its workstations. Please check "
             "that we do not have it too.",
             "The log shows no sign of gputuner.exe: it was not started, written or loaded on any PC.",
             value="gputuner.exe", absent=[r"gpu[-_ ]?tuner"], about=["gputuner"]),
    ]
    return Scenario("render_night", "t.ingleby sets up lumenpool.exe from LF-COMP-03 by remote desktop as the service "
                    "FrameCacheSvc on three render PCs, where it works for 198.51.100.41; killed on one, it comes back.",
                    site.window, rows, parts, goals)


def exam_week(seed: int = 4404) -> Scenario:
    site = Site(seed, "2026-11-02", "04:30", "09:30", "THORNBECK",
                ["Seating plan room 12", "Cover list", "Year 9 essay task", "Parents evening", "Mock timetable",
                 "Trip letter"],
                web=[f"192.0.2.{n}:443" for n in (3, 6, 9, 11, 14, 20, 22)], update=["192.0.2.27:443", "192.0.2.28:443"],
                mail=["192.0.2.12:443"], dns=["10.93.1.5:53"], share=["10.93.1.30:445"], exam=["10.93.1.24:443"])
    t, rng = site.t, site.rng
    marks, moodle = Host("tb-marks", "10.93.1.20"), Host("tb-moodle", "10.93.1.24")
    it = Desk(site, Host("TB-IT-01", "10.93.4.60"), "z.hallgrim", "06:04")
    office = Desk(site, Host("TB-OFFICE-2", "10.93.4.41"), "c.oyelaran", "07:31")
    staff = Desk(site, Host("TB-STAFF-05", "10.93.4.35"), "f.delorme", "07:43")
    exams = [Desk(site, Host(f"TB-EXAM-0{k}", f"10.93.8.1{k}"), f"exam0{k}", f"08:4{k + 3}") for k in (1, 2, 3)]
    it.work(105, "msedge.exe olk.exe EXCEL.EXE")
    office.work(105, "marksdesk.exe olk.exe EXCEL.EXE msedge.exe WINWORD.EXE")
    staff.work(90, "msedge.exe olk.exe WINWORD.EXE")
    for d in exams:
        d.work(22, "SafeExamBrowser.exe")
        d.idle(30, updates=False)
    for d in (it, office, staff):
        d.idle(34)
    site.every(17, marks, "marksnap", moodle.ip)
    site.every(25, moodle, "moodlecron", "10.93.1.30")
    it.run(t("06:07"), S32 + "cmd.exe")
    for clock, server, mins in (("06:15", moodle, 12), ("07:12", marks, 9), ("08:42:30", marks, 4.5), ("09:11", moodle, 7)):
        it.ssh(clock, server, "zhallgrim", mins, parent="cmd.exe")
    winscp = PF86 + r"WinSCP\WinSCP.exe"
    for clock, mins in (("07:49", 6), ("08:24", 11)):
        office.ssh(clock, marks, "coyelaran", mins, "password", winscp, f'"{winscp}" sftp://coyelaran@tb-marks')
    # ordinary things that happen once
    e1, e2, e3 = exams
    e2.once("04:37", S32 + "DiskSnapshot.exe", "-z", "svchost.exe")
    office.once("04:52", r"C:\Windows\Microsoft.NET\Framework64\v4.0.30319\ngen.exe", "executeQueuedItems", "svchost.exe")
    staff.once("05:08", PF86 + r"HP\HP Support Solutions\HPWarrantyChecker.exe", "", "svchost.exe", web=True)
    e1.once("05:26", S32 + "MRT.exe", "/Q", "svchost.exe")
    it.once("05:47", PF + r"Windows Defender\MpCmdRun.exe", "SignatureUpdate -ScheduleJob", "svchost.exe", web=True)
    it.once("06:12", S32 + "tzutil.exe", "/g", "cmd.exe")
    it.once("06:24", S32 + "eventvwr.exe")
    e3.once("06:49", S32 + "SIHClient.exe", "", "svchost.exe")
    office.once("07:38", PF86 + r"Canon\IJ Scan Utility\SCANUTILITY.exe", file=DOCS + "IMG_{n}.pdf")
    staff.once("07:52", PF86 + r"GeoGebra\GeoGebra.exe", dll="jogl_desktop.dll")
    staff.once("08:05", PF + r"Audacity\audacity.exe", dll="wxbase32u.dll", file=r"C:\Users\{u}\Music\listening_{n}.wav")
    office.once("08:31", S32 + "fontview.exe", r"C:\Windows\Fonts\georgia.ttf")
    e1.once("08:55", PF86 + r"NVDA\nvda.exe")
    it.once("08:57", S32 + "printui.exe", "/s")
    e3.once("09:07", PF86 + r"CASIO\ClassPad Manager\ClassPadManager.exe", dll="cpskin.dll")
    office.once("09:16", S32 + "wiaacmgr.exe")
    staff.once("09:22", PF86 + r"SMART Technologies\Education Software\Notebook.exe", web=True)
    site.login(t("07:26"), moodle, "tbrannock", "10.93.4.52", 14)
    site.login(t("08:02"), moodle, "ipetrakis", "10.93.9.7", 5, "password")
    office.ssh("07:48:30", marks, "coyelaran", 0, path=winscp, cmd=f'"{winscp}" sftp://coyelaran@tb-marks')
    site.sshd(t("06:38"), moodle, f"Connection closed by 10.93.1.9 port {site.log.port()} [preauth]")
    it.net(t("07:57"), "msedge.exe", "10.93.1.70", 8443)

    # a teacher on the quiz server before six
    for clock, mins in (("04:41:10", 47), ("05:33:26", 19)):
        site.login(t(clock), moodle, "dquennell", "10.93.200.14", mins)
    # IT locks the exam PCs
    script = r"C:\IT\Exam\Set-ExamRoom.ps1"
    at = t("06:31:08")
    it.run(at, PS, f"powershell.exe -ExecutionPolicy RemoteSigned -File {script} -Room 12 -State Lock", "cmd.exe")
    for k, d in enumerate(exams):
        s = at + timedelta(seconds=4 + 9 * k)
        it.net(s, "powershell.exe", d.host.ip, 5985)
        d.run(s + timedelta(seconds=1), S32 + "wsmprovhost.exe", S32 + "wsmprovhost.exe -Embedding", "svchost.exe", it.user)
        d.run(s + timedelta(seconds=2.5), S32 + "netsh.exe",
              'netsh.exe advfirewall firewall add rule name="Exam room 12" dir=out '
              "action=block protocol=TCP remoteport=80,443 remoteip=internet", "wsmprovhost.exe")
        d.run(s + timedelta(seconds=3.5), S32 + "reg.exe",
              r"reg.exe add HKLM\SYSTEM\CurrentControlSet\Services\USBSTOR /v Start "
              "/t REG_DWORD /d 4 /f", "wsmprovhost.exe")
        d.file(s + timedelta(seconds=4), "wsmprovhost.exe", r"C:\ProgramData\ExamRoom\room12.locked")
    # the exams officer exports all marks
    at, out = t("08:12:05"), r"C:\Exams\Autumn2026"
    office.run(at, APPS["marksdesk.exe"]["path"], rf"marksdesk.exe /export /years all /out {out}", tag="export")
    for form in [f"{y}{c}" for y in range(7, 12) for c in "ABCDEF"] + ["12A", "12B", "13A", "13B"]:
        at += timedelta(seconds=rng.uniform(5, 8))
        office.file(at, "export", rf"{out}\marks_{form}.csv")
    # a forgotten password
    staff.run(t("08:33:02"), winscp)
    for clock in ("08:33:20", "08:34:01", "08:35:12", "08:36:40", "08:38:05", "08:51:16"):
        at = t(clock)
        port = staff.net(at, "WinSCP.exe", marks.ip, 22)
        if clock < "08:40":
            site.sshd(at + timedelta(seconds=2), marks,
                      f"Failed password for fdelorme from {staff.host.ip} port {port} ssh2")
        else:
            site.login(at + timedelta(seconds=2), marks, "fdelorme", staff.host.ip, 21, "password", port)

    rows = site.log.rows()
    parts = {
        "night": part(rows, ["dquennell"], "Accepted publickey for dquennell "),
        "forgot": part(rows, ["fdelorme"], "password for fdelorme "),
        "export_run": part(rows, ["/export", "c.oyelaran"], "EventID=1 ", "marksdesk.exe /export"),
        "mark_files": part(rows, ["marks_"], "EventID=11 ", out + r"\marks_"),
        "push": part(rows, ["Set-ExamRoom.ps1"], "EventID=1 ", script),
        "applied": part(rows, ["netsh.exe"], "EventID=1 ", r" Image=C:\Windows\System32\netsh.exe"),
    }
    goals = [
        Goal("exam-export-d", "value", "Shortly after eight marksdesk.exe wrote one file after another. Who had it do "
             "that, and what do the files seem to be?",
             f"c.oyelaran on TB-OFFICE-2 started an export of all years at 08:12:05; it wrote "
             f"{len(parts['mark_files'].lines)} files, one per class, C:\\Exams\\Autumn2026\\marks_7A.csv to "
             f"marks_13B.csv, in about four minutes. A deliberate bulk export of marks.",
             ["export_run", "mark_files"], value="marksdesk.exe"),
        Goal("exam-signins-d", "open", "Someone was on one of our servers in the small hours, and later on someone else "
             "was refused again and again. Who were they, and does either look like a break-in?",
             "dquennell was on tb-moodle from 04:41 to 05:28 and 05:33 to 05:52, with a key, from 10.93.200.14. fdelorme "
             "was refused five times on tb-marks between 08:33 and 08:38 from her own PC TB-STAFF-05 and got in at 08:51, "
             "after zhallgrim (IT) had been on the server. Neither looks like a break-in.", ["night", "forgot"]),
        Goal("exam-lock-d", "cross", "At about half past six the firewall was changed on every PC in the exam room. Was "
             "that one of our own people, and from where was it done?",
             "Yes: z.hallgrim ran C:\\IT\\Exam\\Set-ExamRoom.ps1 (room 12, lock) on TB-IT-01 at 06:31:08. It connected to "
             "TB-EXAM-01, -02 and -03, and on each netsh.exe added the blocking rule \"Exam room 12\" under his account.",
             ["push", "applied"]),
        Goal("exam-provider-d", "none", "The internet provider claims a school computer was in touch with 192.0.2.50 "
             "before lessons began. Is that right?",
             "The log does not bear it out: no connection or sign-in involves 192.0.2.50.",
             value="192.0.2.50", absent=[r"192\.0\.2\.50\b"], about=["192.0.2.50"]),
        Goal("exam-remote-d", "none", "Is any of the staff or exam PCs being steered from elsewhere with a screen-sharing "
             "or remote-control tool?",
             "The log shows no such tool (TeamViewer, AnyDesk, VNC, remote desktop or similar) started or connecting on "
             "any PC. The only remote action on PCs is IT's own lock script.",
             absent=[r"teamviewer", r"anydesk", r"rustdesk", r"vnc", r"screenconnect|connectwise", r"splashtop",
                     r"logmein|gotoassist",
                     r"quickassist|msra\.exe", r"mstsc|rdpclip", r"DestinationPort=(3389|5900|5938|6568|21116)\b"],
             about=["remote", "screen-sharing", "screen sharing", "teamviewer", "anydesk", "vnc", "rdp"]),
        Goal("exam-filter-d", "none", "Have pupils or staff been getting round the web filter, say with an anonymiser or a "
             "tunnelling program?",
             "Nothing in the log points to that: no Tor, VPN or proxy program was started or written to disk, and no "
             "connection goes to a port they use.",
             absent=[r"\btor\.exe|torbrowser|tor browser", r"openvpn|wireguard|nordvpn|protonvpn|expressvpn|\bvpn",
                     r"psiphon|ultrasurf",
                     r"shadowsocks|v2ray|proxifier|plink", r"DestinationPort=(1080|1194|8080|9001|9030|9050|9150|51820)\b"],
             about=["filter", "anonymi", "tunnel", "vpn", "proxy", "tor "]),
    ]
    return Scenario("exam_week", "Nothing bad: dquennell works on tb-moodle before six, z.hallgrim locks the exam PCs by "
                    "script, c.oyelaran exports all marks, and f.delorme forgets her password until IT resets it.",
                    site.window, rows, parts, goals)


SCENARIOS = (disc_image, shared_key, render_night, exam_week)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--out", type=Path, default=Path("data/eval3"))
    args = ap.parse_args(argv)
    scenarios = [make() for make in SCENARIOS]
    if bad := problems(scenarios):
        print("\n".join(bad))
        return 1
    for sc in scenarios:
        write(args.out, sc)
        print(f"wrote {len(sc.rows)} lines and {len(sc.goals)} goals to {args.out / sc.name}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
