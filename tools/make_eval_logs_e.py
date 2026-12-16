#!/usr/bin/env python3
"""Write the third set of synthetic evaluation logs: four working days at four invented companies.

  python3 tools/make_eval_logs_e.py --out data/eval3

bad_release  (Tue 2026-11-10, a dental laboratory) Somebody outside holds the key of the release account and
    signs in to the update server at 08:16. PCs switched on after that fetch Crownbook 5.8.1, whose extra
    library makes it call an outside address every twelve minutes; PCs switched on earlier stay on 5.8.0 and
    stay quiet. On the billing PC the bad build also packs the patient statements into an archive.
slow_guess   (Thu 2026-11-12, a ferry line) One outside address tries one password, then a second, on twenty staff
    names across three servers, one try every five minutes. A crew planner's account gives way. Another outside
    address comes back with it, goes on to the booking server and, over SSH, to the Windows roster server,
    where the passport scans are searched, zipped and fetched.
lost_laptop  (Mon 2026-11-09, an auction house) A laptop reported lost on Friday wakes up, still signed in, on the
    wireless of the public viewing rooms while its owner works on a loan machine. Somebody opens reserve prices
    and phone bidders, copies consignment contracts to its disk, enters the archive server with the saved key,
    fails on the director's account, and is gone after 75 minutes.
stock_count  (Fri 2026-11-13, a catering wholesaler) Nothing bad: handheld stations join, temporary staff sign in on a
    shared terminal and mistype passwords, the full stock list is exported and sent to the ledger server, and a
    scales supplier gives remote support at the agreed time.

Each log also has ordinary work on every host and some twenty ordinary things that happen once.
Addresses are private or documentation ranges (RFC 5737); all names are made up. Deterministic.
"""
from __future__ import annotations

import argparse
import sys
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path

from eval_log import EvalLog, Goal, Host, Part, Scenario, lines_where, problems, write

SYSTEM, NETWORK = r"NT AUTHORITY\SYSTEM", r"NT AUTHORITY\NETWORK SERVICE"
S32, PF, PF86 = "C:\\Windows\\System32\\", "C:\\Program Files\\", "C:\\Program Files (x86)\\"
OFFICE = PF + "Microsoft Office\\Office16\\"
LOCAL = "C:\\Users\\{u}\\AppData\\Local\\"
DEFENDER = "C:\\ProgramData\\Microsoft\\Windows Defender\\"
RUNNING = {  # programs that run since before the window, by the name other code knows them by
    "explorer": "C:\\Windows\\explorer.exe", "services": S32 + "services.exe", "svchost": S32 + "svchost.exe",
    "userinit": S32 + "userinit.exe", "indexer": S32 + "SearchIndexer.exe", "sshd": S32 + "OpenSSH\\sshd.exe",
    "defender": DEFENDER + "Platform\\4.18.26090.11-0\\MsMpEng.exe"}
BROWSERS = {  # image, cache files, a library of its own
    "chrome": (PF + "Google\\Chrome\\Application\\chrome.exe", LOCAL + "Google\\Chrome\\User Data\\Default\\Cache\\",
               PF + "Google\\Chrome\\Application\\142.0.7444.60\\chrome.dll"),
    "edge": (PF86 + "Microsoft\\Edge\\Application\\msedge.exe", LOCAL + "Microsoft\\Edge\\User Data\\Default\\Cache\\",
             PF86 + "Microsoft\\Edge\\Application\\142.0.3595.53\\msedge.dll"),
    "firefox": (PF + "Mozilla Firefox\\firefox.exe", LOCAL + "Mozilla\\Firefox\\Profiles\\k3x9.default\\cache2\\entries\\",
                PF + "Mozilla Firefox\\xul.dll")}
OPENS = {"xlsx": OFFICE + "EXCEL.EXE", "docx": OFFICE + "WINWORD.EXE", "txt": S32 + "notepad.exe",
         "pdf": PF86 + "Adobe\\Acrobat Reader DC\\Reader\\AcroRd32.exe", "pptx": OFFICE + "POWERPNT.EXE"}
DLLS = ["uxtheme", "wininet", "urlmon", "dnsapi", "cryptnet", "winhttp", "propsys", "dwmapi", "version", "netapi32",
        "winspool.drv", "mswsock", "rasadhlp", "ntmarta", "sspicli", "userenv", "wtsapi32", "oleacc", "msimg32", "secur32"]


@dataclass(frozen=True)
class Pc(Host):
    user: str = SYSTEM

    @property
    def u(self) -> str:
        return self.user.split("\\")[1]


@dataclass(frozen=True)
class Net:
    """What the PCs of one company have in common."""
    dns: str
    proxy: str
    mail: str
    share: str
    browser: str
    chat: tuple[str, str]        # program, its service's address
    updates: str                 # where Windows updates come from
    docs: tuple[str, ...]
    tool: tuple[str, int]        # the server of the company's own program


class Day(EvalLog):
    """An EvalLog that knows each program by (host, name), so that its process id and path stay the same."""

    def __init__(self, seed: int, day: datetime):
        super().__init__(seed, day)
        self.img: dict[tuple[str, str], str] = {}
        self.loaded: set[tuple[str, str, str]] = set()

    def pid(self, key: tuple) -> int:
        taken = {p for k, p in self.pids.items() if k[0] == key[0]}
        while key not in self.pids:
            if (p := self.rng.randrange(1000, 20000) // 4 * 4) not in taken:
                self.pids[key] = p
        return self.pids[key]

    def at(self, h: int, m: int, s: float = 0.0) -> datetime:
        """A hair later than asked, so that no event stands out by a round time."""
        return super().at(h, m, s) + timedelta(seconds=self.rng.uniform(0, 0.15))

    def some(self, h: int, m: int) -> datetime:
        return self.at(h, m, self.rng.uniform(1, 58))

    def image(self, pc: Pc, name: str) -> str:
        return self.img.get((pc.name, name)) or RUNNING[name]

    def start(self, t: datetime, pc: Pc, image: str, args: str = "", parent: str = "explorer", name: str = "",
              user: str = "") -> str:
        name = name or f"{image.rsplit(chr(92), 1)[-1]}-{len(self.items)}"
        self.img[pc.name, name] = image = image.replace("{u}", pc.u)
        self.process(t, pc, user or pc.user, image, f'"{image}" {args}'.rstrip(), self.image(pc, parent), (pc.name, name),
                     (pc.name, parent))
        return name

    def call(self, t: datetime, pc: Pc, name: str, ip: str, port: int, user: str = "") -> int:
        """A connection of a running program; returns its source port."""
        self.connect(t, pc, user or pc.user, self.image(pc, name), ip, port, (pc.name, name))
        return int(dict(self.items[-1][3])["SourcePort"])

    def load(self, t: datetime, pc: Pc, name: str, dll: str = "", user: str = "", signed: bool = True) -> None:
        if not dll:
            dll = self.rng.choice(DLLS)
            dll = S32 + (dll if "." in dll else dll + ".dll")
        if (pc.name, name, dll) not in self.loaded:
            self.loaded.add((pc.name, name, dll))
            self.dll(t, pc, user or pc.user, self.image(pc, name), dll, (pc.name, name), signed)

    def make(self, t: datetime, pc: Pc, name: str, path: str, user: str = "") -> None:
        self.file(t, pc, user or pc.user, self.image(pc, name), path.replace("{u}", pc.u), (pc.name, name))


def secs(s: float) -> timedelta:
    return timedelta(seconds=s)


# ---- ordinary activity

def open_doc(log: Day, t: datetime, pc: Pc, path: str, parent: str = "explorer") -> str:
    name = log.start(t, pc, OPENS[path.rsplit(".", 1)[-1]], f'"{path}"', parent)
    if path.endswith(("xlsx", "docx", "pptx")):
        log.load(t + secs(0.4), pc, name, PF + "Common Files\\Microsoft Shared\\Office16\\MSO.DLL")
        folder, _, leaf = path.rpartition("\\")
        log.make(t + secs(1.1), pc, name, f"{folder}\\~${leaf[2:]}")
    return name


def machine(log: Day, pc: Pc, net: Net, start: datetime, end: datetime, step: float = 420) -> None:
    """What Windows does by itself."""
    rng, t = log.rng, start
    while (t := t + secs(step * rng.uniform(0.3, 1.7))) < end:
        r = rng.random()
        if r < 0.36:
            log.call(t, pc, "svchost", net.dns, 53, NETWORK)
        elif r < 0.44:
            log.call(t, pc, "svchost", net.updates, 443, SYSTEM)
        elif r < 0.52:
            log.load(t, pc, "svchost", user=SYSTEM)
        elif r < 0.60:
            log.make(t, pc, "svchost",
                     f"C:\\Windows\\SoftwareDistribution\\DataStore\\Logs\\edb{rng.randrange(4096):05X}.log",
                     SYSTEM)
        elif r < 0.68:
            log.make(t, pc, "defender", DEFENDER + f"Scans\\History\\Results\\{log.guid()}", SYSTEM)
        else:
            image, args, parent = rng.choice([
                (S32 + "svchost.exe", "-k wsappx -p", "services"), (S32 + "taskhostw.exe", "", "svchost"),
                (S32 + "SearchProtocolHost.exe", "Global\\UsGthrFltPipeMssGthrPipe", "indexer"),
                (PF + "Windows Defender\\MpCmdRun.exe", "SignatureUpdate -ScheduleJob", "svchost"),
                (S32 + "wermgr.exe", "-upload", "svchost")])
            name = log.start(t, pc, image, args, parent, user=SYSTEM)
            log.load(t + secs(0.3), pc, name, user=SYSTEM)


def desk(log: Day, pc: Pc, net: Net, start: datetime, end: datetime, step: float = 125,
         away: tuple[datetime, datetime] | None = None, signed_in: bool = False) -> None:
    """A person at a PC: signs in at `start` (unless signed_in), then browses, mails, opens documents."""
    rng = log.rng
    browser, cache, own = BROWSERS[net.browser]
    chat, chat_ip = net.chat
    main = {"browser": browser, "mail": OFFICE + "OUTLOOK.EXE", "chat": chat}
    if signed_in:
        log.img.update({(pc.name, k): v.replace("{u}", pc.u) for k, v in main.items()})
    else:
        log.start(start, pc, RUNNING["explorer"], "", "userinit", "explorer")
        t = start
        for k, v in main.items():
            log.start(t := t + secs(rng.uniform(9, 55)), pc, v, "", "explorer", k)
        log.load(start + secs(190), pc, "browser", own)
    machine(log, pc, net, start + secs(30), end)
    files = {"browser": cache + "f_{n:06x}", "chat": chat.rpartition("\\")[0] + "\\logs\\app-{n}.log",
             "mail": LOCAL + "Microsoft\\Windows\\INetCache\\Content.Outlook\\{n:06X}\\{doc}",
             "explorer": "C:\\Users\\{u}\\AppData\\Roaming\\Microsoft\\Windows\\Recent\\{doc}.lnk"}
    running = [*main, "explorer"] + ["tool"] * ((pc.name, "tool") in log.img)
    t = start + secs(240)
    while (t := t + secs(step * rng.uniform(0.25, 1.75))) < end:
        if away and away[0] <= t < away[1]:
            t = away[1] + secs(rng.uniform(5, 90))
        r, doc = rng.random(), rng.choice(net.docs)
        if r < 0.27:
            log.call(t, pc, "browser", net.proxy, 8080)
        elif r < 0.36:
            log.call(t, pc, "mail", net.mail, 443)
        elif r < 0.43:
            log.call(t, pc, "chat", chat_ip, 443)
        elif r < 0.51:
            log.call(t, pc, "explorer", net.share, 445)
        elif r < 0.58 and "tool" in running:
            log.call(t, pc, "tool", *net.tool)
        elif r < 0.68:
            log.load(t, pc, rng.choice(running))
        elif r < 0.84:
            k = rng.choice(list(files))
            log.make(t, pc, k, files[k].format(u=pc.u, doc=doc.rpartition("\\")[2], n=rng.randrange(0x100000, 0xFFFFFF)))
        elif r < 0.94:
            open_doc(log, t, pc, doc.replace("{u}", pc.u))
        else:
            image, args, parent = rng.choice([
                (S32 + "RuntimeBroker.exe", "-Embedding", "svchost"), (S32 + "SnippingTool.exe", "", "explorer"),
                (browser, "--type=utility" if net.browser != "firefox" else "-contentproc -isForBrowser", "browser"),
                (S32 + "dllhost.exe", "/Processid:{AB8902B4-09CA-4BB6-B78D-A8F59079A8D5}", "svchost"),
                (S32 + "calc.exe", "", "explorer")])
            log.start(t, pc, image, args, parent)


def session(log: Day, srv: Host, user: str, ip: str, t: datetime, minutes: float, how: str = "publickey",
            port: int = 0, fails: int = 0) -> None:
    """A login that ends by itself; `fails` mistyped passwords first."""
    port = port or log.port()
    for k in range(fails, 0, -1):
        log.sshd(t - secs(5.5 * k), srv, f"Failed password for {user} from {ip} port {port} ssh2")
    log.sshd(t, srv, f"Accepted {how} for {user} from {ip} port {port} ssh2")
    end = t + timedelta(minutes=minutes)
    log.sshd(end, srv, f"Received disconnect from {ip} port {port}:11: disconnected by user")
    log.sshd(end + secs(0.01), srv, f"Disconnected from user {user} {ip} port {port}")


def regular(log: Day, srv: Host, user: str, ip: str, start: datetime, end: datetime, every: float) -> None:
    """A job that signs in with its key every `every` minutes."""
    while start < end - timedelta(minutes=2):
        session(log, srv, user, ip, start + secs(log.rng.uniform(0, 8)), log.rng.uniform(0.1, 0.9))
        start += timedelta(minutes=every)


def from_pc(log: Day, pc: Pc, srv: Host, t: datetime, minutes: float, how: str = "publickey", parent: str = "cmd",
            tool: str = "ssh.exe", user: str = "", fails: int = 0, args: str = "") -> None:
    """A login to a server from a monitored PC, seen at both ends."""
    user = user or pc.u
    name = log.start(t, pc, S32 + "OpenSSH\\" + tool, f"{args} {user}@{srv.name}".strip(), parent)
    port = log.call(t + secs(0.4), pc, name, srv.ip, 22)
    session(log, srv, user, pc.ip, t + secs(1.5 + 7 * fails), minutes, how, port, fails)


def once(log: Day, *things: tuple) -> None:
    """Ordinary programs that are started once: (hour, minute, pc, image, arguments, parent, what follows)."""
    for h, m, pc, image, args, parent, *then in things:
        t = log.some(h, m)
        user = SYSTEM if parent in ("services", "svchost", "defender") else pc.user
        name = log.start(t, pc, image, args, parent, user=user)
        if not then:
            continue
        kind, what, *port = then
        if kind == "net":
            log.call(t + secs(2.2), pc, name, what, *port, user=user)
        elif kind == "file":
            log.make(t + secs(6.4), pc, name, what, user)
        else:  # "dll", or "dll-" for an unsigned one
            log.load(t + secs(0.5), pc, name, what, user, signed=kind == "dll")


def marked(rows: list[dict], marks: list[str], *holds: str, pred=lambda line: True) -> Part:
    """The lines that hold all of `holds` (and satisfy pred), recognised by `marks`."""
    return Part(lines_where(rows, lambda line: all(x in line for x in holds) and pred(line)), marks)


# ---- 1. the tampered release

def bad_release(seed: int = 4101) -> Scenario:
    log = Day(seed, datetime(2026, 11, 10))
    at, some, end = log.at, log.some, log.at(12, 29)
    dom = "QUILLON\\"
    bench1 = Pc("QDL-BENCH-1", "10.101.10.21", dom + "ytorvald")
    bench3 = Pc("QDL-BENCH-3", "10.101.10.23", dom + "psandoval")
    cad, bill = Pc("QDL-CAD-2", "10.101.10.32", dom + "icolbeck"), Pc("QDL-BILL-1", "10.101.12.5", dom + "dsaarinen")
    front, it = Pc("QDL-FRONT-4", "10.101.12.9", dom + "nquist"), Pc("QDL-IT-1", "10.101.5.4", dom + "hvesterby")
    updates, scans = Host("qdl-updates", "10.101.2.15"), Host("qdl-scans", "10.101.2.30")
    share = "\\\\qdl-files\\lab\\"
    net = Net("10.101.1.2", "10.101.1.8", "10.101.1.12", "10.101.2.5", "chrome",
              (LOCAL + "Microsoft\\Teams\\current\\Teams.exe", "198.51.100.136"), "198.51.100.145",
              (share + "Shade_chart.pdf", share + "Courier_list.xlsx", share + "Bridge_order_2291.docx",
               share + "Implant_stock.xlsx", share + "Bench_rota_wk46.xlsx", "C:\\Users\\{u}\\Documents\\todo.txt",
               "C:\\Users\\{u}\\Documents\\Letter_to_practice.docx"), ("10.101.2.40", 7400))
    outside, caller = "192.0.2.88", "198.51.100.171"
    book = LOCAL + "Crownbook\\"

    def crownbook(pc: Pc, t: datetime, new: bool) -> None:
        """The updater starts at sign-in, asks the update server once, then starts the program."""
        log.start(t, pc, book + "cbfetch.exe", "--from https://qdl-updates/crownbook --run", name="fetch")
        log.call(t + secs(1.2), pc, "fetch", updates.ip, 443)
        app = book + ("app-5.8.1\\" if new else "app-5.8.0\\")
        if new:
            log.make(t + secs(4.1), pc, "fetch", book + "packages\\crownbook-5.8.1.pkg")
            for k, f in enumerate(("crownbook.exe", "cbcore.dll", "cbview.dll", "cbsync.dll")):
                log.make(t + secs(6 + k * 0.2), pc, "fetch", app + f)
        t += secs(11 if new else 3)
        log.start(t, pc, app + "crownbook.exe", "", "fetch", "tool")
        for k, f in enumerate(("cbcore.dll", "cbview.dll") + (("cbsync.dll",) if new else ())):
            log.load(t + secs(0.3 + k * 0.1), pc, "tool", (app + f).replace("{u}", pc.u), signed=f != "cbsync.dll")
        log.call(t + secs(2.5), pc, "tool", *net.tool)
        t += secs(170)
        while new and t < end:
            log.call(t, pc, "tool", outside, 8443)
            t += secs(log.rng.uniform(690, 760))

    for pc, h, m, new in ((front, 8, 1, False), (bench3, 8, 6, False), (it, 8, 9, None), (bench1, 8, 41, True),
                          (cad, 8, 55, True), (bill, 9, 8, True)):
        t = some(h, m)
        if new is not None:
            crownbook(pc, t + secs(130), new)
        desk(log, pc, net, t, end, 225)
    # the outsider with the release account's key; the packing on the billing PC
    session(log, updates, "crownrel", caller, at(8, 16, 33), 12.6)
    log.start(at(10, 37, 12.4), bill, S32 + "cmd.exe", "/c dir /s /b C:\\Billing\\Statements", "tool")
    log.start(at(10, 38, 40.2), bill, S32 + "tar.exe", "-cf C:\\ProgramData\\cbtmp\\st-q4.tar C:\\Billing\\Statements",
              "tool",
              "tar")
    log.make(at(10, 38, 40.9), bill, "tar", "C:\\ProgramData\\cbtmp\\st-q4.tar")
    for s in (5, 31, 58):
        log.call(at(10, 40, s), bill, "tool", outside, 8443)

    # servers
    regular(log, updates, "probewatch", "10.101.1.9", at(8, 5), end, 60)
    regular(log, scans, "probewatch", "10.101.1.9", at(8, 3), end, 30)
    regular(log, scans, "millsync", "10.101.3.52", at(8, 12), end, 35)
    for h, m in ((9, 52), (11, 21)):
        session(log, updates, "crownrel", "10.101.3.40", some(h, m), 3.2)
    log.start(some(8, 14), it, S32 + "cmd.exe", "", name="cmd")
    for h, m, srv, n in ((8, 20, scans, 9), (9, 35, scans, 14), (10, 26, updates, 6), (11, 2, scans, 5),
                         (12, 4, updates, 17)):
        from_pc(log, it, srv, some(h, m), n)
    # things that happen once
    from_pc(log, cad, scans, some(9, 44), 7, "password", "explorer", "sftp.exe", fails=1)
    session(log, scans, "egrieve", "10.101.77.14", some(10, 12), 11)
    session(log, scans, "bmoravec", "10.101.14.3", some(11, 33), 4, "password")
    log.sshd(some(9, 21), scans, f"Connection closed by 10.101.14.60 port {log.port()} [preauth]")
    log.call(some(11, 47), front, "browser", "10.101.9.60", 80)
    once(log,
         (8, 24, front, S32 + "control.exe", "/name Microsoft.DevicesAndPrinters", "explorer"),
         (8, 33, bench3, PF + "Scanbridge\\ScanbridgeCalib.exe", "/quick", "explorer", "dll-",
          PF + "Scanbridge\\lensmap.dll"),
         (8, 47, it, S32 + "perfmon.exe", "/res", "explorer"),
         (9, 4, bench1, S32 + "Magnify.exe", "", "explorer"),
         (9, 16, cad, PF86 + "Common Files\\Java\\Java Update\\jucheck.exe", "-auto", "explorer", "net",
          "198.51.100.152", 443),
         (9, 27, bill, S32 + "charmap.exe", "", "explorer"),
         (9, 41, it, PF + "7-Zip\\7zFM.exe", "C:\\Temp\\mill_manuals.zip", "explorer", "file", "C:\\Temp\\readme_mill.txt"),
         (9, 58, front, "C:\\Windows\\splwow64.exe", "12288", "mail", "dll", S32 + "spool\\drivers\\x64\\3\\UNIDRVUI.DLL"),
         (10, 8, bench3, S32 + "SndVol.exe", "-f 46138377", "explorer"),
         (10, 19, cad, S32 + "pnputil.exe", "/scan-devices", "svchost"),
         (10, 52, bill, PF86 + "Common Files\\Adobe\\ARM\\1.0\\AdobeARM.exe", "/PRODUCT:Reader", "explorer", "net",
          "198.51.100.158", 443),
         (11, 9, bench1, PF + "Millbrook\\SpindleDiag.exe", "--port COM4", "explorer", "file",
          "C:\\ProgramData\\Millbrook\\diag.log"),
         (11, 16, it, S32 + "msinfo32.exe", "", "explorer"),
         (11, 38, front, S32 + "rundll32.exe", "printui.dll,PrintUIEntry /s", "svchost"),
         (11, 55, cad, PF + "Archwork\\PluginHost64.exe", "--load bitecheck", "explorer", "dll-",
          PF + "Archwork\\plugins\\bitecheck.dll"),
         (12, 11, bench3, S32 + "dfrgui.exe", "", "explorer"))

    rows = log.rows()
    calls = {pc: marked(rows, [pc.name], pc.name + " ", "DestinationIp=" + outside) for pc in (bench1, cad, bill)}
    n = sum(len(p.lines) for p in calls.values())
    parts = {
        "calls_bench": calls[bench1], "calls_cad": calls[cad], "calls_bill": calls[bill],
        "new_build": marked(rows, ["app-5.8.1"], "app-5.8.1\\"),
        "old_build": marked(rows, ["app-5.8.0"], "app-5.8.0\\"),
        "library": marked(rows, ["cbsync.dll"], "cbsync.dll"),
        "packed": marked(rows, ["st-q4.tar"], "st-q4.tar"),
        "fetched": marked(rows, ["cbfetch.exe"], "cbfetch.exe",
                          pred=lambda x: any(pc.name in x for pc in calls)),
        "outsider": marked(rows, [caller], caller)}
    goals = [
        Goal("bad-addr-e", "value", f"The firewall team asks about {outside}. Which of our machines have been talking to "
             f"it, and with what program?",
             f"QDL-BENCH-1, QDL-CAD-2 and QDL-BILL-1, {n} connections to port 8443 from about 08:47 until the end, all by "
             f"crownbook.exe from its app-5.8.1 folder.", ["calls_bench", "calls_cad", "calls_bill"], outside),
        Goal("bad-bill-e", "value", "Patient statements are kept on QDL-BILL-1. Has anything been done to them today that "
             "the billing clerk would not do?",
             "At 10:37 crownbook.exe listed C:\\Billing\\Statements with cmd.exe and at 10:38 had tar.exe pack it into "
             "C:\\ProgramData\\cbtmp\\st-q4.tar; three extra connections to 192.0.2.88 follow at 10:40, so they probably "
             "left.",
             ["packed"], "QDL-BILL-1"),
        Goal("bad-split-e", "open", "Some PCs keep calling the same strange outside address all morning while others that "
             "run our case-tracking program never do. What is different about them?",
             "The callers run Crownbook 5.8.1 (QDL-BENCH-1, QDL-CAD-2, QDL-BILL-1; signed in from 08:41 on), the quiet "
             "ones still 5.8.0 (QDL-FRONT-4, QDL-BENCH-3; they checked for updates before 08:10).",
             ["new_build", "old_build"]),
        Goal("bad-lib-e", "open", "Does the latest version of our own lab software bring in a component that the version "
             "before it did not have?",
             "Yes: cbsync.dll, unsigned, written by the updater into app-5.8.1 and loaded by crownbook.exe on the three "
             "updated PCs; 5.8.0 loads only cbcore.dll and cbview.dll.", ["library"]),
        Goal("bad-origin-e", "cross", "That poisoned update was handed out by something of ours. Trace it back from an "
             "affected PC and tell me who had been in there shortly before the first one picked it up.",
             "cbfetch.exe fetched it from qdl-updates (10.101.2.15), first on QDL-BENCH-1 at about 08:44. From 08:16 to "
             "08:29 the release account crownrel was signed in there with its key from the outside address 198.51.100.171; "
             "its other logins come from 10.101.3.40.", ["fetched", "outsider"]),
        Goal("bad-hop-e", "none", "From the infected PCs, did anyone move on to another workstation, say by taking over "
             "its screen remotely?",
             "No. There is no remote desktop or remote shell program, and no PC connects to another PC.",
             absent=[r"DestinationPort=(3389|5900|598[56])\b",
                     r"mstsc\.exe|psexec|winrs|wsmprovhost|vnc|rdpclip|teamviewer|anydesk",
                     r"DestinationIp=10\.101\.(5|10|12)\."],
             about=["remote desktop", "rdp", "3389", "mstsc", "lateral", "another workstation", "other workstation",
                    "another pc", "remote control", "remote access", "vnc"])]
    return Scenario("bad_release", "The update server of a dental laboratory hands out a tampered Crownbook 5.8.1 after an "
                    "outsider used the release account's key; updated PCs call 192.0.2.88, and the billing PC packs "
                    "statements.",
                    ("2026-11-10 08:00", "2026-11-10 12:30"), rows, parts, goals)


# ---- 2. slow guessing on many accounts

def slow_guess(seed: int = 4202) -> Scenario:
    log = Day(seed, datetime(2026, 11, 12))
    at, some, rng, end = log.at, log.some, log.rng, log.at(10, 59)
    dom = "SALTMERE\\"
    roster = Pc("SMF-ROSTER-1", "10.104.3.8")
    owner, clerk = Pc("SMF-DESK-17", "10.104.6.31", dom + "tkarvonen"), Pc("SMF-DESK-21", "10.104.6.35", dom + "bferreira")
    it = Pc("SMF-IT-2", "10.104.5.3", dom + "jhalloran")
    crew, booking = Host("smf-crew", "10.104.2.12"), Host("smf-booking", "10.104.2.20")
    tides = Host("smf-tides", "10.104.2.31")
    share = "\\\\smf-roster-1\\Plans\\"
    net = Net("10.104.1.3", "10.104.1.10", "10.104.1.14", roster.ip, "edge",
              (LOCAL + "slack\\slack.exe", "198.51.100.161"), "198.51.100.167",
              (share + "Sailings_wk47.xlsx", share + "Berth_plan_north.pdf", share + "Duty_rota_Nov.xlsx",
               share + "Catering_order.docx", "C:\\Users\\{u}\\Documents\\Handover.docx",
               "C:\\Users\\{u}\\Documents\\phone.txt",
               share + "Fuel_report_Oct.xlsx"), ("10.104.2.45", 8600))
    guesser, second = "198.51.100.214", "192.0.2.117"
    known = ["tkarvonen", "bferreira", "jhalloran", "gstrand", "aokonjo"]  # real accounts; the rest do not exist
    names = known + ["mhendry", "cdubois", "lsorensen", "rpatel", "ewhitmore", "nkowalski", "sdonnelly", "hlindgren",
                     "pmoreau",
                     "vromano", "kbauer", "ifitzroy", "zabadi", "ocallahan", "dmercier"]
    first, again = rng.sample(names, 20), [n for n in rng.sample(names, 20) if n != "tkarvonen"]
    again.insert(14, "tkarvonen")
    t, hit = at(6, 8, 19), None
    for k, user in enumerate(first + again):
        srv = (booking, crew, tides)[(k + k // 20) % 3]
        if k == 34:
            hit = t
            session(log, crew, user, guesser, t, 0.07, "password")
        else:
            srv = booking if user == "tkarvonen" else srv
            port, bad = log.port(), "" if user in known else "invalid user "
            if bad:
                log.sshd(t - secs(0.4), srv, f"Invalid user {user} from {guesser} port {port}")
            log.sshd(t, srv, f"Failed password for {bad}{user} from {guesser} port {port} ssh2")
            log.sshd(t + secs(1.2), srv, f"Connection closed by {guesser} port {port} [preauth]")
        t += secs(rng.uniform(250, 385))
    # somebody comes back with the account, and goes on from smf-crew
    session(log, crew, "tkarvonen", second, at(9, 34, 8), 48.3, "password")
    session(log, booking, "tkarvonen", crew.ip, at(9, 41, 26), 6.2, "password")
    port = log.port()
    log.sshd(at(9, 49, 3), tides, f"Failed password for tkarvonen from {crew.ip} port {port} ssh2")
    log.sshd(at(9, 49, 9), tides, f"Connection closed by {crew.ip} port {port} [preauth]")
    who, papers = owner.user, "D:\\Crew\\Documents\\"
    log.start(at(9, 53, 14.2), roster, S32 + "cmd.exe", f"/c dir /s {papers}", "sshd", user=who)
    log.start(at(9, 55, 41.7), roster, S32 + "cmd.exe", f"/c findstr /s /m /i passport {papers}*.txt", "sshd", "find", who)
    log.start(at(9, 55, 41.9), roster, S32 + "findstr.exe", f"/s /m /i passport {papers}*.txt", "find", user=who)
    log.start(at(10, 1, 20.3), roster, S32 + "tar.exe", f"-a -cf D:\\Crew\\cx.zip {papers}Passports", "sshd", "tar", who)
    log.make(at(10, 1, 20.8), roster, "tar", "D:\\Crew\\cx.zip", who)
    log.start(at(10, 4, 2.5), roster, S32 + "OpenSSH\\sftp-server.exe", "", "sshd", user=who)

    # ordinary work
    for pc, h, m in ((clerk, 6, 22), (owner, 7, 31), (it, 7, 46)):
        t = some(h, m)
        log.start(t + secs(150), pc, PF + "Berthline\\berthline.exe", "--site north", name="tool")
        log.load(t + secs(151), pc, "tool", PF + "Berthline\\blmaps.dll")
        desk(log, pc, net, t, end, 120)
    machine(log, roster, net, at(6, 0), end, 240)
    for k in range(10):  # the booking server leaves passenger manifests on the roster server
        t = at(6, 10, rng.uniform(2, 9)) + timedelta(minutes=29 * k)
        name = log.start(t, roster, S32 + "OpenSSH\\sftp-server.exe", "", "sshd", user=dom + "manifestsync")
        log.make(t + secs(1.4), roster, name, f"D:\\Manifests\\sailing_{111201 + k}.csv", dom + "manifestsync")
    regular(log, booking, "shipsync", "198.51.100.180", at(6, 4), end, 30)
    regular(log, tides, "tidepull", booking.ip, at(6, 13), end, 25)
    regular(log, crew, "healthping", "10.104.1.20", at(6, 1), end, 40)
    log.start(some(7, 52), it, S32 + "cmd.exe", "", name="cmd")
    for h, m, srv, n in ((7, 55, booking, 12), (8, 34, tides, 6), (9, 3, crew, 8), (9, 57, booking, 9), (10, 44, tides, 7)):
        from_pc(log, it, srv, some(h, m), n)
    name = log.start(at(8, 21, 58), it, S32 + "OpenSSH\\ssh.exe", "jhalloran@smf-roster-1", "cmd")
    log.call(at(8, 21, 58.5), it, name, roster.ip, 22)
    log.start(at(8, 22, 10.2), roster, S32 + "WindowsPowerShell\\v1.0\\powershell.exe", "-Command Get-Service", "sshd",
              user=it.user)
    log.start(at(8, 25, 31.8), roster, S32 + "cmd.exe", "/c type D:\\Manifests\\import.log", "sshd", user=it.user)
    for h, m, n in ((8, 3, 23), (10, 31, 9)):
        from_pc(log, owner, crew, some(h, m), n, parent="explorer")
    # things that happen once
    from_pc(log, clerk, booking, some(7, 18), 13, "password", "explorer", fails=1)
    session(log, tides, "aokonjo", "10.104.6.50", some(8, 47), 5)
    session(log, crew, "gstrand", "10.104.90.7", some(7, 9), 16)
    session(log, booking, "ytremblay", "10.104.6.58", some(10, 16), 3, "password")
    log.sshd(some(6, 41), tides, f"Connection reset by 10.104.1.77 port {log.port()} [preauth]")
    log.call(some(9, 22), clerk, "browser", "10.104.9.31", 631)
    once(log,
         (6, 27, roster, S32 + "w32tm.exe", "/resync", "svchost"),
         (6, 49, clerk, S32 + "DisplaySwitch.exe", "/extend", "explorer"),
         (7, 2, roster, S32 + "wbadmin.exe", "get status", "svchost"),
         (7, 27, clerk, PF + "Quayprint\\QuayprintSetupHelper.exe", "/repair", "explorer", "file",
          "C:\\ProgramData\\Quayprint\\repair.log"),
         (7, 44, owner, S32 + "osk.exe", "", "explorer"),
         (7, 59, it, PF + "KeePassXC\\KeePassXC.exe", "C:\\Users\\jhalloran\\Documents\\it.kdbx", "explorer"),
         (8, 11, clerk, S32 + "WFS.exe", "/SendTo", "explorer", "dll", S32 + "fxsapi.dll"),
         (8, 18, it, "C:\\Windows\\regedit.exe", "", "explorer"),
         (8, 39, owner, PF + "VideoLAN\\VLC\\vlc.exe", "C:\\Users\\tkarvonen\\Downloads\\safety_briefing.mp4", "browser",
          "dll",
          PF + "VideoLAN\\VLC\\libvlc.dll"),
         (8, 56, roster, S32 + "gpupdate.exe", "/target:computer", "svchost"),
         (9, 8, it, S32 + "eventvwr.exe", "", "explorer"),
         (9, 18, owner, PF + "Harbourlight\\TideGlance.exe", "--today", "explorer", "dll-",
          PF + "Harbourlight\\moonphase.dll"),
         (9, 29, clerk, PF + "Quayprint\\QuayPluginHost.exe", "--bridge", "browser", "net", "10.104.9.30", 9100),
         (10, 11, it, S32 + "SystemPropertiesAdvanced.exe", "", "explorer"),
         (10, 24, roster, S32 + "chkdsk.exe", "D: /scan", "svchost"),
         (10, 49, owner, S32 + "mspaint.exe", "", "explorer", "file", "C:\\Users\\tkarvonen\\Pictures\\gangway.png"))

    rows = log.rows()
    tried = marked(rows, names, "Failed password", guesser)
    parts = {
        "guesses": Part(tried.lines, [guesser]), "guessed_names": tried,
        "gave_way": marked(rows, ["tkarvonen"], "Accepted password for tkarvonen", guesser),
        "own_logins": marked(rows, [owner.ip], "Accepted publickey for tkarvonen", owner.ip),
        "foreign_logins": marked(rows, [guesser, second, crew.ip], "Accepted password for tkarvonen"),
        "back_in": marked(rows, [second], second),
        "onward": marked(rows, [crew.ip], "smf-booking", "tkarvonen from " + crew.ip),
        "on_roster": marked(rows, ["tkarvonen"], "SMF-ROSTER-1 ", who),
        "searched": marked(rows, ["D:\\Crew\\Documents"], "SMF-ROSTER-1 ", who,
                           pred=lambda x: "dir /s" in x or "findstr" in x),
        "zipped": marked(rows, ["cx.zip"], "cx.zip")}
    goals = [
        Goal("slow-addr-e", "value", f"{guesser} is on a block list we received. What was it after on our servers, and did "
             f"it succeed anywhere?",
             f"It tried {len(tried.lines)} passwords on twenty staff names across smf-booking, smf-crew and smf-tides from "
             f"06:08 on, and at {hit:%H:%M} got into smf-crew as tkarvonen for a few seconds.",
             ["guessed_names", "gave_way"],
             guesser),
        Goal("slow-owner-e", "value", "Please go over the server logins of tkarvonen this morning. Which ones are the "
             "planner's own, and which are not?",
             "Her own are the two key logins to smf-crew from her PC SMF-DESK-17 (10.104.6.31) at 08:03 and 10:31. The "
             "password logins are not: 198.51.100.214 and 192.0.2.117 to smf-crew, and 10.104.2.12 (smf-crew) to "
             "smf-booking.",
             ["own_logins", "foreign_logins"], "tkarvonen"),
        Goal("slow-lock-e", "open", "Is anybody working patiently through our staff list with a guess here and a guess "
             "there, so that no account ever locks?",
             f"Yes: 198.51.100.214, {len(tried.lines)} failed passwords, one about every five minutes from 06:08, at most "
             f"two for each of twenty names, spread over three servers.", ["guesses"]),
        Goal("slow-papers-e", "open", "Crew members' identity papers are stored on a Windows server. Have they been "
             "rummaged through, and was a bundle made of them?",
             "Yes: on SMF-ROSTER-1, as tkarvonen over SSH, D:\\Crew\\Documents was listed and searched for 'passport' at "
             "09:53-09:55 and the Passports folder zipped to D:\\Crew\\cx.zip at 10:01; an SFTP process for the account "
             "follows at 10:04.",
             ["searched", "zipped"]),
        Goal("slow-reach-e", "cross", "After the stolen password worked, how far did the intruder get? List every machine "
             "that was entered and the place each visit came from.",
             "smf-crew from 192.0.2.117 at 09:34 (after the guesser's own brief login), from there smf-booking at 09:41 "
             "(source 10.104.2.12), and SMF-ROSTER-1 over SSH from 09:53 as tkarvonen (its source is not logged). "
             "smf-tides refused the password at 09:49.", ["back_in", "onward", "on_roster"]),
        Goal("slow-pipe-e", "none", "A sister company found reedpipe.exe, a tunnelling tool, after a similar break-in. Do "
             "we have it too?", "No: neither that program nor any other tunnelling tool or port forwarding appears.",
             value="reedpipe.exe",
             absent=["reedpipe", r"ngrok|chisel|plink|cloudflared|frpc|portproxy|stunnel|socat", r"ssh\.exe\" .*-[RLD] "],
             about=["reedpipe", "tunnel"])]
    return Scenario("slow_guess", "An outside address guesses slowly on twenty names at a ferry line; tkarvonen's account "
                    "gives way and is used from a second address on smf-crew, smf-booking and the Windows roster server.",
                    ("2026-11-12 06:00", "2026-11-12 11:00"), rows, parts, goals)


# ---- 3. the lost laptop

def lost_laptop(seed: int = 4303) -> Scenario:
    log = Day(seed, datetime(2026, 11, 9))
    at, some, rng, end = log.at, log.some, log.rng, log.at(15, 29)
    dom = "TGAUCTION\\"
    laptop, loan = Pc("TGA-LAP-09", "10.107.40.77", dom + "mthorsen"), Pc("TGA-LOAN-02", "10.107.8.14", dom + "mthorsen")
    cat, front = Pc("TGA-CAT-05", "10.107.8.22", dom + "oberglund"), Pc("TGA-FRONT-1", "10.107.8.3", dom + "kpetrossian")
    it = Pc("TGA-IT-3", "10.107.5.6", dom + "sgallagher")
    archive, sale = Host("tga-archive", "10.107.2.10"), Host("tga-sale", "10.107.2.18")
    share = "\\\\tga-files\\office\\"
    net = Net("10.107.1.4", "10.107.1.16", "10.107.1.22", "10.107.2.5", "firefox",
              (PF + "Element\\Element.exe", "198.51.100.183"), "198.51.100.188",
              (share + "Sale_212_catalogue.docx", share + "Viewing_rota.xlsx", share + "Condition_report_lot88.docx",
               share + "Room_plan.pdf", share + "Press_list.xlsx", "C:\\Users\\{u}\\Documents\\Notes.txt",
               share + "Porter_hours_Nov.xlsx"), ("10.107.2.44", 7070))
    lotbook = PF + "Lotbook\\lotbook.exe"
    for pc in (cat, front):
        log.img[pc.name, "tool"] = lotbook
    for pc, step in ((cat, 125), (front, 130), (it, 150)):
        desk(log, pc, net, at(11, 30), end, step, signed_in=True)
    t = some(11, 34)
    log.start(t + secs(170), loan, lotbook, "", name="tool")
    desk(log, loan, net, t, end, 110, away=(at(12, 21), at(12, 49)))

    # the laptop wakes up, still signed in, and somebody uses it
    log.img.update({(laptop.name, "browser"): BROWSERS["firefox"][0], (laptop.name, "mail"): OFFICE + "OUTLOOK.EXE"})
    gone = at(14, 21)
    log.call(at(13, 5, 12), laptop, "svchost", net.dns, 53, NETWORK)
    machine(log, laptop, net, at(13, 5, 20), gone, 200)
    t = at(13, 7)
    while (t := t + secs(rng.uniform(60, 330))) < gone:
        name, ip, port = rng.choice([("browser", net.proxy, 8080), ("browser", net.proxy, 8080), ("mail", net.mail, 443),
                                     ("explorer", net.share, 445)])
        log.call(t, laptop, name, ip, port)
        if rng.random() < 0.3:
            log.load(t + secs(3), laptop, name)
    log.call(at(13, 13, 2), laptop, "explorer", net.share, 445)
    open_doc(log, at(13, 14, 37), laptop, "\\\\tga-files\\consign\\Reserves_Nov.xlsx")
    open_doc(log, at(13, 21, 5), laptop, "\\\\tga-files\\clients\\Phone_bids_212.docx")
    log.start(at(13, 32, 11), laptop, S32 + "cmd.exe", "", name="cmd")
    from_pc(log, laptop, archive, at(13, 33, 2), 18.6)
    copied = "C:\\Users\\mthorsen\\Music\\c"
    log.start(at(13, 40, 48), laptop, S32 + "Robocopy.exe", f"\\\\tga-files\\consign\\Contracts {copied} /E", "cmd", "copy")
    for k, f in enumerate(("Aldous_estate", "Brandt_silver", "Corvin_clocks", "Lady_Marsh_prints", "Oakes_library",
                           "Terms_2026")):
        log.make(at(13, 40, 50 + k * 0.8), laptop, "copy", f"{copied}\\{f}.pdf")
    for m, s, tries in ((55, 20, 3), (57, 41, 2)):
        name = log.start(at(13, m, s), laptop, S32 + "OpenSSH\\ssh.exe", "vestenmark@tga-archive", "cmd")
        port = log.call(at(13, m, s + 0.5), laptop, name, archive.ip, 22)
        for k in range(tries):
            log.sshd(at(13, m, s + 5 + 6 * k), archive, f"Failed password for vestenmark from {laptop.ip} port {port} ssh2")
        log.sshd(at(13, m, s + 8 + 6 * tries), archive, f"Connection closed by {laptop.ip} port {port} [preauth]")

    # servers
    regular(log, archive, "lotpush", sale.ip, at(11, 36), end, 20)
    regular(log, sale, "photosync", "10.107.3.7", at(11, 41), end, 25)
    regular(log, sale, "uptimebot", "10.107.1.30", at(11, 33), end, 30)
    log.start(some(11, 38), it, S32 + "cmd.exe", "", name="cmd")
    for h, m, srv, n in ((11, 43, archive, 8), (12, 27, sale, 15), (13, 24, sale, 6), (14, 9, archive, 9),
                         (14, 58, sale, 12)):
        from_pc(log, it, srv, some(h, m), n)
    for h, m, n in ((11, 53, 17), (14, 44, 8)):  # no key on the loan machine
        from_pc(log, loan, archive, some(h, m), n, "password", "explorer")
    # things that happen once
    from_pc(log, cat, archive, some(12, 38), 11, "password", "explorer", fails=1)
    session(log, archive, "vestenmark", "10.107.8.40", some(11, 48), 6)
    session(log, sale, "dpoulsen", "10.107.8.51", some(13, 9), 7, "password")
    session(log, sale, "rainsworth", "10.107.90.12", some(14, 33), 19)
    log.sshd(some(12, 14), sale, f"Connection closed by 10.107.8.60 port {log.port()} [preauth]")
    log.call(some(14, 51), front, "browser", "10.107.9.14", 80)
    once(log,
         (11, 44, front, S32 + "wiaacmgr.exe", "", "explorer"),
         (11, 57, loan, PF + "Loanready\\LoanSetupHelper.exe", "/finish", "explorer", "file",
          "C:\\ProgramData\\Loanready\\setup.log"),
         (12, 6, cat, S32 + "dccw.exe", "", "explorer"),
         (12, 11, it, S32 + "resmon.exe", "", "explorer"),
         (12, 19, front, PF + "Tillwise\\CardReaderTool.exe", "/status", "explorer", "dll-", PF + "Tillwise\\crt.dll"),
         (12, 33, cat, S32 + "fontview.exe", "C:\\Windows\\Fonts\\georgia.ttf", "explorer"),
         (12, 55, it, S32 + "dxdiag.exe", "/whql:off", "explorer"),
         (13, 2, loan, S32 + "tzutil.exe", "/g", "svchost"),
         (13, 17, front, S32 + "mspaint.exe", "", "mail"),
         (13, 29, cat, PF + "Lumenshot\\LensProfileHost.exe", "--lens 60mm", "explorer", "dll-",
          PF + "Lumenshot\\profiles.dll"),
         (13, 47, loan, S32 + "PresentationSettings.exe", "", "explorer"),
         (14, 3, it, S32 + "mstsc.exe", "/v:tga-files", "explorer", "net", "10.107.2.5", 3389),
         (14, 17, cat, "C:\\Windows\\hh.exe", "C:\\Windows\\Help\\mui\\0409\\wcs.chm", "explorer"),
         (14, 28, front, PF + "Element\\Update.exe", "--check", "chat", "net", "198.51.100.184", 443),
         (14, 47, it, PF + "Fernlea\\DiskPie.exe", "C:\\", "explorer"),
         (15, 6, loan, S32 + "bthudtask.exe", "", "svchost"),
         (15, 14, cat, S32 + "notepad.exe", "C:\\ProgramData\\Lotbook\\lotbook.log", "tool"),
         (15, 21, front, S32 + "cttune.exe", "", "explorer"))

    rows = log.rows()

    parts = {
        "reserves": marked(rows, ["Reserves_Nov"], "Reserves_Nov.xlsx"),
        "bidders": marked(rows, ["Phone_bids"], "Phone_bids_212.docx"),
        "room_machine": marked(rows, [laptop.name], "SourceIp=" + laptop.ip),
        "archive_login": marked(rows, ["mthorsen"], "mthorsen", laptop.ip, pred=lambda x: "Accepted" in x),
        "other_account": marked(rows, ["vestenmark"], "vestenmark", pred=lambda x: "Failed" in x or "ssh.exe" in x),
        "contracts": marked(rows, ["Robocopy.exe"], "Robocopy.exe"),
        "laptop_used": marked(rows, [laptop.name], laptop.name + " ", "User=" + laptop.user),
        "owner_elsewhere": marked(rows, [loan.name], loan.name + " ", "User=" + loan.user)}
    goals = [
        Goal("lost-open-e", "value", f"{laptop.name} was reported lost on Friday. Which documents have been opened on it "
             f"today?",
             "The reserve prices (\\\\tga-files\\consign\\Reserves_Nov.xlsx, in Excel at 13:14) and the phone bidders "
             "(\\\\tga-files\\clients\\Phone_bids_212.docx, in Word at 13:21); consignment contracts were also copied at "
             "13:40.",
             ["reserves", "bidders"], laptop.name),
        Goal("lost-room-e", "value", f"{laptop.ip} belongs to the wireless network of our public viewing rooms. What "
             f"computer had it this afternoon, and was it let in to any of the servers?",
             "TGA-LAP-09, from 13:05 to 14:20. It was let in to tga-archive as mthorsen with a key at 13:33, for 19 "
             "minutes (it also reached the file share 10.107.2.5).", ["room_machine", "archive_login"], laptop.ip),
        Goal("lost-boss-e", "open", "After lunch, did someone fail to get into an account that is not their own?",
             "Yes: five wrong passwords for vestenmark on tga-archive at 13:55-13:58 from 10.107.40.77, typed in ssh.exe "
             "on TGA-LAP-09, where mthorsen is signed in. None worked.", ["other_account"]),
        Goal("lost-copy-e", "open", "Have agreements with our consignors been duplicated from the file share onto a "
             "computer's own disk?",
             "Yes: at 13:40 Robocopy.exe on TGA-LAP-09 (mthorsen) copied \\\\tga-files\\consign\\Contracts to "
             "C:\\Users\\mthorsen\\Music\\c, six PDF files.", ["contracts"]),
        Goal("lost-owner-e", "cross", "Marit Thorsen's laptop is missing, yet her account is busy on it this afternoon. "
             "Could that simply be Marit herself, or was she working somewhere else at that moment?",
             "It is hardly her: while her account is used on TGA-LAP-09 (13:05 to 14:20) it is also in steady use on the "
             "loan machine TGA-LOAN-02, where she signed in at 11:34.", ["laptop_used", "owner_elsewhere"]),
        Goal("lost-stick-e", "none", "Did anybody carry files away on a memory stick or some other removable drive?",
             "There is no sign of it: no program, command or created file uses any drive but C: and the file share.",
             absent=[r"(=|[ \"])[ABD-Z]:\\", r"usbstor|removable|wpdshext|usb"],
             about=["usb", "removable", "memory stick", "stick", "drive"])]
    return Scenario("lost_laptop", "TGA-LAP-09, reported lost, is used from the public viewing rooms of an auction house "
                    "from 13:05 to 14:20 under its owner's account while she works on TGA-LOAN-02.",
                    ("2026-11-09 11:30", "2026-11-09 15:30"), rows, parts, goals)


# ---- 4. stock-taking day, nothing bad

def stock_count(seed: int = 4404) -> Scenario:
    log = Day(seed, datetime(2026, 11, 13))
    at, some, rng, end = log.at, log.some, log.rng, log.at(11, 29)
    dom = "OSTREL\\"
    count, goods = Pc("OCW-COUNT-1", "10.112.6.11", dom + "fnygaard"), Pc("OCW-GOODS-3", "10.112.6.14", dom + "lpereira")
    office, it = Pc("OCW-OFFICE-6", "10.112.7.6", dom + "cvanholt"), Pc("OCW-IT-5", "10.112.5.2", dom + "rjankowski")
    hub, ledger = Host("ocw-scanhub", "10.112.2.8"), Host("ocw-ledger", "10.112.2.14")
    share = "\\\\ocw-files\\depot\\"
    net = Net("10.112.1.5", "10.112.1.18", "10.112.1.24", "10.112.2.6", "edge",
              ("C:\\Users\\{u}\\AppData\\Roaming\\Zoom\\bin\\Zoom.exe", "198.51.100.201"), "198.51.100.206",
              (share + "Count_plan.docx", share + "Zone_map.pdf", share + "Rota_count_day.xlsx",
               share + "Damaged_goods.xlsx",
               "C:\\Users\\{u}\\Documents\\Call_back.txt", share + "Delivery_slots_wk47.xlsx", share + "Pallet_labels.docx"),
              ("10.112.2.20", 9040))
    shelfsum, entry = PF + "Shelfsum\\shelfsum.exe", PF + "Shelfsum\\countentry.exe"
    for pc, h, m, step in ((it, 7, 1, 190), (count, 7, 3, 160), (goods, 7, 8, 165), (office, 7, 34, 160)):
        t = some(h, m)
        if pc is not it:
            log.start(t + secs(160), pc, shelfsum, "", name="tool")
            log.load(t + secs(161), pc, "tool", PF + "Shelfsum\\sscore.dll")
        desk(log, pc, net, t, end, step)

    # handheld stations join the scanning server; temporary staff sign in on some of them
    stations = [f"10.112.30.{101 + k}" for k in range(14)]
    for k, ip in enumerate(stations):
        t, stay = at(7, 12, 20 + k * 72 + rng.uniform(0, 40)), rng.uniform(140, 215)
        session(log, hub, "ctstation", ip, t, stay)
        if k % 3 == 1:  # a new battery
            session(log, hub, "ctstation", ip, t + timedelta(minutes=stay + 2), 20)
    for k, (j, fails) in enumerate(((0, 0), (2, 2), (3, 0), (5, 0), (6, 1), (8, 0), (9, 3), (11, 0))):
        session(log, hub, f"tmpcount{11 + k}", stations[j], some(7, 33 + k * 2), rng.uniform(60, 100), "password",
                fails=fails)
    # the shared terminal: one temporary after the other
    kiosk = Pc("OCW-KIOSK-2", "10.112.6.30")
    machine(log, kiosk, net, at(7, 5), end, 330)
    for k in range(1, 9):
        pc, t = Pc(kiosk.name, kiosk.ip, f"{dom}tmpcount0{k}"), at(7, 20 + (k - 1) * 30, rng.uniform(0, 90))
        log.start(t, pc, RUNNING["explorer"], "", "userinit", f"explorer{k}")
        log.start(t + secs(21), pc, entry, f"--zone {k}", f"explorer{k}", f"entry{k}")
        log.load(t + secs(21.4), pc, f"entry{k}", PF + "Shelfsum\\sscore.dll")
        for j in range(5):
            log.call(t + secs(60 + 300 * j + rng.uniform(0, 200)), pc, f"entry{k}", *net.tool)
        if k % 2:
            log.start(t + secs(rng.uniform(400, 900)), pc, S32 + "calc.exe", "", f"explorer{k}")
        log.make(t + secs(1590), pc, f"entry{k}", f"C:\\Count\\zones\\zone-{k}.csv")
    # exports
    log.start(some(8, 41), office, shelfsum, "/export prices /to C:\\Users\\cvanholt\\Documents\\prices_wk46.csv",
              name="prices")
    log.make(at(8, 42, 3), office, "prices", "C:\\Users\\cvanholt\\Documents\\prices_wk46.csv")
    everything = "C:\\Count\\full_stock_2026-11-13"
    log.start(at(9, 57, 8), count, shelfsum, f"/export all /to {everything}", name="export")
    for k in range(6):
        log.make(at(9, 58, 10) + secs(95 * k), count, "export", f"{everything}\\part{k + 1}.csv")
    from_pc(log, count, ledger, at(10, 14, 31), 17.4, parent="explorer", tool="sftp.exe", user="countfeed",
            args="-b C:\\Count\\send_all.txt")
    # the scales supplier's remote support, agreed beforehand
    log.start(at(8, 52, 40), goods, OFFICE + "OUTLOOK.EXE", '/ical "C:\\Goods\\Veltrop scales support 0930.ics"', "mail")
    helper = "C:\\Users\\lpereira\\Downloads\\OarLink-Helpdesk.exe"
    log.make(at(9, 27, 12), goods, "browser", helper)
    log.start(at(9, 28, 30), goods, helper, '--join 604-118 --guest "Veltrop Scales"', name="oarlink")
    for k in range(9):
        log.call(at(9, 28, 33) + secs(250 * k + rng.uniform(0, 60) * (k > 0)), goods, "oarlink", "198.51.100.190", 443)
    log.start(at(9, 36, 15), goods, PF + "Veltrop\\ScaleCalib.exe", "/all", "oarlink", "calib")
    log.make(at(9, 49, 51), goods, "calib", "C:\\Goods\\scale_calibration.txt")

    # administration and jobs
    log.start(some(7, 9), it, S32 + "WindowsPowerShell\\v1.0\\powershell.exe", "-File C:\\IT\\Enable-Stations.ps1",
              name="cmd")
    for h, m, srv, n in ((7, 10, hub, 24), (8, 16, ledger, 7), (9, 12, hub, 5), (10, 36, hub, 8), (11, 5, ledger, 10)):
        from_pc(log, it, srv, some(h, m), n)
    regular(log, ledger, "zonefeed", hub.ip, at(7, 6), end, 30)
    regular(log, ledger, "nightbooks", "10.112.1.30", at(7, 19), end, 45)
    # things that happen once
    from_pc(log, office, ledger, some(9, 41), 12, "password", "explorer", fails=1)
    session(log, ledger, "hbystrom", "10.112.7.19", some(8, 27), 9)
    session(log, hub, "mfalkenrath", "10.112.90.3", some(10, 2), 6)
    session(log, ledger, "auditview", "10.112.7.44", some(10, 47), 21, "password")
    log.sshd(some(8, 58), hub, f"Connection closed by 10.112.30.140 port {log.port()} [preauth]")
    log.call(some(11, 12), office, "browser", "10.112.9.20", 80)
    once(log,
         (7, 16, kiosk, PF + "Padlight\\TouchCal.exe", "/auto", "svchost"),
         (7, 26, count, PF + "Padlight\\BatteryDockUtil.exe", "--slots 16", "explorer", "dll-",
          PF + "Padlight\\dockusb.dll"),
         (7, 39, goods, S32 + "hdwwiz.exe", "", "explorer"),
         (7, 52, office, OFFICE + "MSPUB.EXE", "C:\\Users\\cvanholt\\Documents\\Aisle_signs.pub", "explorer"),
         (8, 4, it, S32 + "tracert.exe", "10.112.30.109", "cmd"),
         (8, 13, count, PF + "Windows NT\\Accessories\\wordpad.exe", "C:\\Count\\readme.rtf", "tool"),
         (8, 34, goods, PF + "Yardeye\\PalletCamViewer.exe", "--cam 3", "explorer", "net", "10.112.9.41", 554),
         (8, 49, office, S32 + "xpsrchvw.exe", "", "explorer"),
         (9, 3, kiosk, S32 + "tabcal.exe", "novalidate", "svchost"),
         (9, 19, it, S32 + "mmc.exe", "services.msc", "explorer", "dll", S32 + "mmcndmgr.dll"),
         (9, 33, count, S32 + "colorcpl.exe", "", "explorer"),
         (9, 54, office, S32 + "sdclt.exe", "", "explorer"),
         (10, 7, goods, PF86 + "Stapleford\\LabelDriverUpdate.exe", "/check", "explorer", "net", "198.51.100.209", 443),
         (10, 24, it, S32 + "nslookup.exe", "ocw-ledger", "cmd"),
         (10, 39, count, S32 + "SoundRecorder.exe", "", "explorer"),
         (10, 53, kiosk, S32 + "powercfg.exe", "/batteryreport", "svchost"),
         (11, 8, office, OFFICE + "ONENOTE.EXE", "", "mail"),
         (11, 18, goods, S32 + "sndvol.exe", "", "explorer"))

    rows = log.rows()
    parts = {
        "support": marked(rows, ["lpereira", "198.51.100.190"], "Image=" + helper),
        "agreed": marked(rows, ["Veltrop scales"], "Veltrop scales support"),
        "stations": marked(rows, ["ctstation"], "Accepted publickey for ctstation"),
        "full_export": marked(rows, ["full_stock_2026-11-13"], "full_stock_2026-11-13"),
        "delivery": marked(rows, ["countfeed"], "countfeed")}
    shells = r"\\(cmd|powershell|powershell_ise|pwsh|wscript|cscript|mshta|wt|bash|wsl)\.exe"
    goals = [
        Goal("stock-help-e", "value", "OarLink-Helpdesk.exe was run on one of the warehouse PCs. Who started it, and was "
             "the visit arranged or should we worry?",
             "lpereira started it on OCW-GOODS-3 at 09:28 as a session with Veltrop Scales, and it talked to "
             "198.51.100.190 for about half an hour. It was arranged: at 08:52 the same user opened the appointment "
             "'Veltrop scales support 0930'. It only ran ScaleCalib.exe.", ["support", "agreed"], "OarLink-Helpdesk.exe"),
        Goal("stock-crowd-e", "open", "More than a dozen machines nobody has seen before signed on to a server within "
             "twenty minutes this morning. What are they, and is it an attack?",
             "No attack: they are the handheld counting stations 10.112.30.101 to .114, which each signed in to "
             "ocw-scanhub with the key of the account ctstation between 07:12 and 07:30, without a failure.", ["stations"]),
        Goal("stock-export-e", "cross", "Someone made an export of the complete stock list. On which PC, and to which "
             "other machine did it go afterwards?",
             "fnygaard made it with shelfsum.exe on OCW-COUNT-1 at 09:57 (six files in C:\\Count\\full_stock_2026-11-13); "
             "at 10:14 sftp.exe on that PC signed in to ocw-ledger as countfeed for 17 minutes, so it went there.",
             ["full_export", "delivery"]),
        Goal("stock-pay-e", "none", "Our card payment provider warns about 192.0.2.101. Did anything here get in touch "
             "with that address?", "No, the address does not occur at all.", value="192.0.2.101",
             absent=[r"192\.0\.2\.\d"], about=["192.0.2.101"]),
        Goal("stock-price-e", "none", "With this many strangers in the house I am nervous about PriceMaster_2025.mdb. Was "
             "it opened, copied or moved?", "No: neither the file nor any other database file of that kind was touched.",
             value="PriceMaster_2025.mdb", absent=[r"pricemaster", r"\.(mdb|accdb|laccdb)\b", r"msaccess\.exe"],
             about=["pricemaster", "price master", ".mdb", "price database"]),
        Goal("stock-shell-e", "none", "Has one of the temporary workers opened a command prompt or a scripting console on "
             "the shared terminal?",
             "No: on OCW-KIOSK-2 the temporary accounts ran only the desktop, countentry.exe and the "
             "calculator.",
             absent=[shells + r".* User=OSTREL\\tmpcount",
                     r"Computer=OCW-KIOSK-2 .*" + shells],
             about=["command prompt", "powershell", "cmd", "script", "console", "shell"])]
    return Scenario("stock_count", "Stock-taking day at a catering wholesaler: handheld stations, temporary staff, a full "
                    "export to the ledger server and agreed remote support by a scales supplier. Nothing bad happens.",
                    ("2026-11-13 07:00", "2026-11-13 11:30"), rows, parts, goals)


SCENARIOS = (bad_release, slow_guess, lost_laptop, stock_count)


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
        print(f"wrote {args.out / sc.name}: {len(sc.rows)} lines, {len(sc.goals)} goals")
    return 0


if __name__ == "__main__":
    sys.exit(main())
