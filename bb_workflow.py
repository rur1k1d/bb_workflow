#!/usr/bin/env python3
"""bb_workflow - automated bug-bounty recon pipeline.

One command turns a target into a triage-ready report:
subdomain discovery (multiple passive sources) -> scope filter -> wildcard
check -> DNS resolution -> parallel web probing -> tech fingerprinting.
Optional ACTIVE phases (explicit opt-in): port scan, directory busting,
nuclei vuln scan.

Everything lands in ``reports/<target>/``: subdomains.txt, resolved.txt,
ports.txt, live_hosts.json, live_urls.txt, technologies.txt, dirbust.txt,
vulns.json, report.json and summary.md — so no finding lives only in a
terminal that will scroll away.

Authorized-use only: feed ``--scope-file`` with the in-scope names from the
program's policy. The pipeline will refuse to touch anything outside it.
"""
from __future__ import annotations

import argparse
import json
import logging
import os
import random
import re
import shutil
import socket
import subprocess
import sys
import textwrap
import time
from concurrent.futures import ThreadPoolExecutor, as_completed

import requests
from requests.packages.urllib3.exceptions import InsecureRequestWarning

requests.packages.urllib3.disable_warnings(InsecureRequestWarning)

VERSION = "0.2.1"

CYAN   = "\033[36m"
GREEN  = "\033[32m"
YELLOW = "\033[1;33m"
RED    = "\033[1;31m"
DIM    = "\033[2m"
RESET  = "\033[0m"

DEFAULT_WORDLIST = "/usr/share/wordlists/dirb/common.txt"
# Passive-safe by default. Active phases (portscan, dirbust, vulnscan) are
# opt-in: they only run when added explicitly via --steps/--portscan/--vulnscan.
DEFAULT_STEPS = ["subdomains", "wildcard", "resolve", "webprobe", "techdetect"]
ACTIVE_STEPS = {"portscan", "dirbust", "vulnscan"}

USER_AGENTS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/125.0 Safari/537.36",
    "Mozilla/5.0 (X11; Linux x86_64; rv:126.0) Gecko/20100101 Firefox/126.0",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 "
    "(KHTML, like Gecko) Version/17.4 Safari/605.1.15",
]

HOST_RE = re.compile(r"^[a-z0-9._-]+$")


def err(msg):
    print(f"{RED}!! {msg}{RESET}", file=sys.stderr)


def banner(msg):
    print(f"\n{CYAN}== {msg} ==")


def phase(msg):
    print(f"\n{YELLOW}=>{RESET} {msg}")


def check_tool(name):
    if shutil.which(name) is None:
        err(f"tool not found: {name}")
        return False
    return True


def run_cmd(cmd, timeout=600, quiet=True):
    """Run cmd, return (ok, combined_output)."""
    kw = dict(timeout=timeout)
    if quiet:
        kw["stdout"] = subprocess.DEVNULL
        kw["stderr"] = subprocess.DEVNULL
        capture = False
    else:
        kw["capture_output"] = True
        kw["text"] = True
        capture = True
    try:
        p = subprocess.run(cmd, **kw)
        out = ""
        if capture:
            out = (p.stdout or "") + (p.stderr or "")
        return p.returncode == 0, out
    except FileNotFoundError:
        return False, ""
    except subprocess.TimeoutExpired:
        err(f"timeout after {timeout}s: {' '.join(cmd)}")
        return False, ""


def clean_host(raw):
    raw = raw.strip().lower()
    raw = raw.split("@")[-1]
    m = re.match(r"^[a-z0-9*._-]+(?::\d+)?$", raw)
    if not m:
        return None
    return raw.split(":")[0]


class Workflow:
    def __init__(self, args):
        self.args = args
        self.target = args.target
        out = args.report_dir or os.path.join("reports", self.target)
        self.report_dir = out
        os.makedirs(self.report_dir, exist_ok=True)
        self.rp = lambda f: os.path.join(self.report_dir, f)
        self.started = time.time()
        self.data = {
            "target": self.target,
            "started": time.time(),
            "steps_run": [],
            "wildcard": None,
            "subdomains": [],
            "resolved": [],
            "ports": [],
            "live": [],
            "technologies": [],
            "dirbust": [],
            "vulns": [],
        }
        logging.basicConfig(
            filename=self.rp("run.log"), level=logging.INFO,
            format="%(asctime)s %(levelname)s %(message)s")
        self.log = logging.getLogger("bb_workflow")
        self.log.info("start target=%s", self.target)

    # ---- helpers ------------------------------------------------------
    def _read_file(self, f):
        p = self.rp(f)
        return open(p).read() if os.path.exists(p) else ""

    def _write_file(self, f, text, append=False):
        mode = "a" if append else "w"
        with open(self.rp(f), mode) as fh:
            fh.write(text)

    def _count_lines(self, f):
        return len([l for l in self._read_file(f).splitlines() if l.strip()])

    def _scope_domains(self):
        p = self.args.scope_file
        if not p or not os.path.exists(p):
            return []
        doms = []
        for line in open(p):
            line = line.strip().lower().split("//")[-1].split("/")[0]
            line = line.lstrip("*.")
            if line and "." in line:
                doms.append(line)
        return sorted(set(doms))

    def _in_scope(self, host):
        doms = self._scope_domains()
        if not doms:
            return True
        return any(host == d or host.endswith("." + d) for d in doms)

    def _step(self, name):
        self.data["steps_run"].append(name)
        self.log.info("step=%s done", name)

    # ---- subdomains ---------------------------------------------------
    def crt_sh(self, domain):
        try:
            r = requests.get(
                f"https://crt.sh/?q=%25.{domain}&output=json",
                timeout=45, headers={"User-Agent": random.choice(USER_AGENTS)})
            if r.status_code != 200:
                return set()
            names = set()
            for entry in r.json():
                for name in str(entry.get("name_value", "")).split("\n"):
                    h = clean_host(name)
                    if h and h != "*" and h.endswith("." + domain):
                        names.add(h)
            return names
        except (requests.RequestException, ValueError):
            return set()

    def subdomains(self):
        phase("subdomain discovery (passive: crt.sh + amass + theHarvester)")
        found = {self.target}
        found |= self.crt_sh(self.target)
        found |= self.crt_sh(self.args.parent or self.target)

        if check_tool("amass"):
            am_out = self.rp("amass.txt")
            self._write_file("amass.txt", "")
            ok, _ = run_cmd(["amass", "enum", "-passive", "-d", self.target,
                             "-o", am_out, "-timeout", "5"],
                            timeout=900)
            if ok:
                for line in self._read_file("amass.txt").splitlines():
                    h = clean_host(line)
                    if h:
                        found.add(h)
            else:
                self.log.warning("amass produced no output")

        if self.args.harvest and check_tool("theHarvester"):
            ok, out = run_cmd(
                ["theHarvester", "-d", self.target, "-b", "all", "-l", "100"],
                timeout=600, quiet=True)
            if ok:
                for line in (out or "").splitlines():
                    h = clean_host(line)
                    if h and h.endswith("." + self.target):
                        found.add(h)

        before = len(found)
        found = {h for h in found if h.endswith("." + self.target)
                 or h == self.target}
        if self._scope_domains():
            found = {h for h in found if self._in_scope(h)}

        self._write_file("subdomains.txt", "")
        for h in sorted(found):
            self._write_file("subdomains.txt", h + "\n", append=True)
        self.data["subdomains"] = sorted(found)
        skipped = before - len(found)
        msg = f"  {GREEN}{len(found)}{RESET} unique in-scope hosts"
        if skipped:
            msg += f" ({YELLOW}{skipped}{RESET} dropped out-of-scope)"
        print(msg)
        self._step("subdomains")
        return found

    # ---- wildcard check -----------------------------------------------
    def wildcard(self):
        phase("wildcard DNS check")
        probe = "lorem-ipsum-" + str(os.getpid()) + "." + self.target
        found = None
        try:
            found = socket.gethostbyname(probe)
        except socket.gaierror:
            pass
        if found:
            self.data["wildcard"] = found
            print(f"  {YELLOW}WARNING{RESET} wildcard DNS -> {found}; "
                  f"subdomain outputs may contain noise")
        else:
            print(f"  {GREEN}no wildcard{RESET} (random probe did not resolve)")
        self._step("wildcard")
        return found

    # ---- DNS resolution -----------------------------------------------
    def resolve(self, hosts):
        phase("DNS resolution")
        def resolve_one(host):
            try:
                return host, sorted(set(socket.gethostbyname_ex(host)[2]))
            except socket.gaierror:
                return host, []

        rows = []
        with ThreadPoolExecutor(max_workers=self.args.threads) as pool:
            futures = {pool.submit(resolve_one, h): h for h in hosts}
            for fut in as_completed(futures):
                rows.append(fut.result())
        rows.sort()
        found = 0
        with open(self.rp("resolved.txt"), "w") as fh:
            for host, ips in rows:
                if ips:
                    found += 1
                    fh.write(f"{host}\t{','.join(ips)}\n")
                    self.data["resolved"].append({"host": host, "ips": ips})
        print(f"  {GREEN}{found}{RESET}/{len(rows)} hosts resolved")
        self._step("resolve")
        return {h for h, ips in rows if ips}

    # ---- port scan ----------------------------------------------------
    def portscan(self, hosts):
        if not check_tool("nmap"):
            return
        hosts = sorted({h for h in hosts if self._in_scope(h)})
        if not hosts:
            print(f"  {DIM}no in-scope hosts to scan{RESET}")
            return
        if not self._scope_domains():
            print(f"  {YELLOW}no --scope-file{RESET}: port scan runs "
                  f"unconstrained")
        phase(f"port scan (nmap -sV, top {self.args.top_ports}, "
              f"max {self.args.nmap_hosts} hosts)")
        limited = sorted(hosts)[:self.args.nmap_hosts]
        ok, out = run_cmd(
            ["nmap", "-Pn", "-T3", "--top-ports", str(self.args.top_ports),
             "-sV", "--open", "-oN", self.rp("ports.txt"), *limited],
            timeout=self.args.nmap_timeout, quiet=True)
        txt = self._read_file("ports.txt")
        if not ok and not txt:
            self._write_file("ports.txt", "(nmap produced no output)\n")
        for line in txt.splitlines():
            m = re.search(r"(\d+)/tcp\s+(\w+)\s+(\S+)", line)
            if m and m.group(2) == "open":
                self.data["ports"].append(
                    {"port": int(m.group(1)), "service": m.group(3)})
        print(f"  {GREEN}{len(self.data['ports'])}{RESET} open ports recorded")
        self._step("portscan")

    # ---- web probe ----------------------------------------------------
    @staticmethod
    def _hint_tech(headers, body):
        hl = {k.lower() for k in headers}
        blob = " ".join(f"{k}: {v}" for k, v in headers.items()).lower()
        body_l = body.lower()[:200_000]
        tech = []
        sigs = [
            ("cloudflare", lambda: "cf-ray" in hl or
             "cloudflare" in headers.get("server", "").lower()),
            ("nginx", lambda: "nginx" in headers.get("server", "").lower()),
            ("apache", lambda: "apache" in headers.get("server", "").lower()),
            ("wordpress", lambda: "wp-content" in body_l or "wp-json" in body_l),
            ("laravel", lambda: "laravel" in body_l or "laravel_session"
             in headers.get("set-cookie", "").lower()),
            ("next.js", lambda: "__next" in blob or "next.js" in body_l or
             "next_data" in body_l),
            ("react", lambda: "react" in body_l and "_next" not in blob),
            ("php", lambda: "php" in headers.get("set-cookie", "").lower()
             or "x-powered-by" in hl and "php" in blob),
            ("asp.net", lambda: "asp.net" in headers.get("x-powered-by", "")
             .lower()),
            ("shibboleth", lambda: "shib" in blob),
        ]
        if headers.get("server", "").lower():
            tech.append("server:" + headers["server"].lower().split()[0])
        for name, test in sigs:
            if test() and not any(name in t for t in tech):
                tech.append(name)
        if "x-powered-by" in headers:
            tech.append(headers["x-powered-by"].strip())
        return sorted(set(t for t in tech if t))

    def webprobe(self, hosts):
        phase("web probing (parallel HEAD+GET)")
        hosts = [h for h in sorted(set(hosts)) if self._in_scope(h)]
        if not self._scope_domains():
            print(f"  {YELLOW}no --scope-file{RESET}: probing everything "
                  f"the pipeline found")
        hosts = hosts[:self.args.probe_limit]
        if not hosts:
            print(f"  {DIM}no in-scope hosts to probe{RESET}")
            return []

        def probe(host):
            rec = {"host": host, "url": None, "scheme": None,
                   "status_code": None, "title": "", "webserver": "",
                   "tech": [], "redirect": ""}
            for scheme in ("https", "http"):
                try:
                    r = requests.get(
                        f"{scheme}://{host}", timeout=self.args.http_timeout,
                        verify=False, allow_redirects=True,
                        headers={"User-Agent": random.choice(USER_AGENTS)})
                except requests.RequestException:
                    continue
                rec.update(url=r.url, scheme=scheme,
                           status_code=r.status_code,
                           webserver=r.headers.get("Server", ""),
                           title=self._title_of(r.text),
                           tech=self._hint_tech(r.headers, r.text),
                           redirect=str(r.history[-1].url) if r.history else "")
                if self.args.save_bodies:
                    body = r.text[:300_000]
                    self._write_file(f"bodies/{host.replace('/', '_')}",
                                     body)
                return rec
            return rec

        live = []
        with ThreadPoolExecutor(max_workers=self.args.threads) as pool:
            futures = {pool.submit(probe, h): h for h in hosts}
            for fut in as_completed(futures):
                rec = fut.result()
                if rec.get("url"):
                    live.append(rec)

        with open(self.rp("live_hosts.json"), "w") as fh:
            for rec in sorted(live, key=lambda x: x["url"] or ""):
                fh.write(json.dumps(rec) + "\n")
        urls = sorted(r["url"] for r in live)
        self._write_file("live_urls.txt", "\n".join(urls) + ("\n" if urls else ""))
        self.data["live"] = live

        if not live:
            print(f"  {DIM}no live hosts found{RESET}")
        for r in live:
            code = r["status_code"]
            col = GREEN if 200 <= code < 400 else YELLOW
            tech = ",".join(r["tech"]) or r["webserver"]
            print(f"  {col}{code}{RESET} {r['url']} "
                  f"{DIM}[{r['title']}] [{tech}]{RESET}")
        self._step("webprobe")
        return live

    @staticmethod
    def _title_of(text):
        m = re.search(r"<title[^>]*>(.*?)</title>", text, re.I | re.S)
        return m.group(1).strip()[:100] if m else ""

    # ---- tech detect --------------------------------------------------
    def techdetect(self, live):
        if not check_tool("whatweb"):
            return
        phase("technology fingerprint (whatweb)")
        urls = [r.get("url") for r in live if r.get("url")][:self.args.whatweb_limit]
        rows = []
        for u in urls:
            ok, out = run_cmd(["whatweb", "--color=never", u],
                              timeout=120, quiet=False)
            if ok and out.strip():
                rows.append(out.strip())
                self._write_file("technologies.txt", out.strip() + "\n",
                                 append=True)
        self.data["technologies"] = rows
        print(f"  {GREEN}{len(rows)}{RESET} fingerprints -> technologies.txt")
        self._step("techdetect")

    # ---- dirbust ------------------------------------------------------
    def dirbust(self, live):
        if not self.args.dirbust:
            return
        if not check_tool("gobuster"):
            return
        if not os.path.exists(self.args.dirbust_wordlist):
            err(f"wordlist missing: {self.args.dirbust_wordlist}")
            return
        if not self._scope_domains():
            print(f"  {YELLOW}no --scope-file{RESET}: dirbust runs against "
                  f"every live URL")
        phase("directory busting (gobuster)")
        urls = [r.get("url") for r in live if r.get("url")]
        out_path = self.rp("dirbust.txt")
        for u in urls[:self.args.dirbust_hosts]:
            print(f"  -> {u}")
            self._write_file("dirbust.txt", f"### {u}", append=True)
            run_cmd(["gobuster", "dir", "-q", "-u", u,
                     "-w", self.args.dirbust_wordlist, "-t", "20", "-k",
                     "-o", out_path], timeout=self.args.dirbust_timeout)
        if not os.path.exists(out_path):
            self._write_file("dirbust.txt", "(no gobuster output)\n")
        self._step("dirbust")

    # ---- vulnscan -----------------------------------------------------
    def vulnscan(self, live):
        if not check_tool("nuclei"):
            return
        if not self._scope_domains():
            print(f"  {YELLOW}no --scope-file{RESET}: nuclei scans every live URL")
        phase(f"vulnerability scan (nuclei, rate {self.args.nuclei_rate}/s)")
        urls_file = self.rp("live_urls.txt")
        if not os.path.exists(urls_file) or not os.path.getsize(urls_file):
            print(f"  {DIM}no live URLs, skipping{RESET}")
            return
        out_path = self.rp("vulns.json")
        cmd = ["nuclei", "-l", urls_file, "-jsonl", "-o", out_path,
               "-rl", str(self.args.nuclei_rate), "-duc"]
        if self.args.vuln_severity:
            cmd += ["-severity", self.args.vuln_severity]
        if self.args.nuclei_tags:
            cmd += ["-tags", self.args.nuclei_tags]
        run_cmd(cmd, timeout=self.args.nuclei_timeout)
        if not os.path.exists(out_path) or not os.path.getsize(out_path):
            self._write_file("vulns.json", "(no findings)\n")
            return
        for line in open(out_path):
            line = line.strip()
            if not line or line == "(no findings)":
                continue
            try:
                v = json.loads(line)
                if v:
                    self.data["vulns"].append(v)
            except json.JSONDecodeError:
                pass
        bysev = {}
        for v in self.data["vulns"]:
            s = (v.get("info", {}).get("severity", "unknown") or "unknown")
            bysev[s] = bysev.get(s, 0) + 1
        print(f"  {GREEN}{len(self.data['vulns'])}{RESET} findings: "
              + ", ".join(f"{k}={v}" for k, v in sorted(bysev.items())))
        self._step("vulnscan")

    # ---- summary ------------------------------------------------------
    def _read_vulns(self):
        return self.data["vulns"]

    def summary(self):
        banner("summary")
        d = self.data
        lines = [f"# bb_workflow report — {d['target']}", ""]
        lines.append(f"> Generated by bb_workflow {VERSION} | "
                     f"duration {time.time() - self.started:.0f}s")

        lines += ["", "## Surface",
                  f"- Hosts in scope: `{len(d['subdomains'])}`",
                  f"- Resolved to IP: `{len(d['resolved'])}`",
                  f"- Live web endpoints: `{len(d['live'])}`"]
        if d.get("wildcard"):
            lines.append(f"- Wildcard DNS: `{d['wildcard']}` "
                         "(subdomain noise possible)")

        if d["ports"]:
            byport = {}
            for p in d["ports"]:
                byport.setdefault(p["port"], set()).add(p["service"])
            top = sorted(byport, key=lambda k: -len(byport[k]))[:12]
            lines += ["", "## Top ports (by footprint)",
                      ", ".join(f"{p}/{', '.join(sorted(byport[p]))}"
                                for p in top)]

        if d["live"]:
            lines += ["", "## Live endpoints (webprobe)"]
            for r in d["live"]:
                tech = ",".join(r["tech"]) or r["webserver"]
                lines.append(f"- {r['status_code']} `{r['url']}` "
                             f"`[{r['title']}]` `[{tech}]`")

        if d["vulns"]:
            lines += ["", "## Candidate findings (triage manually!)"]
            seen = set()
            for v in d["vulns"]:
                info = v.get("info", {})
                key = (info.get("name", ""), v.get("matched-at", ""))
                if key in seen:
                    continue
                seen.add(key)
                sev = (info.get("severity", "?") or "?").upper()
                desc = info.get("description", "")[:140]
                lines.append(f"- [{sev}] `{info.get('name','')}` at "
                             f"`{v.get('matched-at','')}` — {desc}")
                aux = info.get("reference", "")
                if isinstance(aux, str) and aux.strip():
                    lines.append(f"  ref: {aux.strip()[:160]}")
        else:
            lines += ["", "_No nuclei findings recorded._"]

        lines += ["", "## Rules reminder"]
        if self._scope_domains():
            lines.append("- In-scope: " + ", ".join(self._scope_domains()))
        lines.append("- Only test what the program lists IN SCOPE.")
        lines.append("- No DoS, no mass scanning beyond scope, no exfiltration "
                     "of real user data.")
        lines.append("- Report through the program's official channel; "
                     "downgrade = don't argue in the report, append a note.")

        self._write_file("summary.md", "\n".join(lines) + "\n")

        report = {k: v for k, v in d.items() if k != "technologies"}
        report["technologies"] = d["technologies"]
        report["duration_sec"] = round(time.time() - self.started, 1)
        report["version"] = VERSION
        with open(self.rp("report.json"), "w") as fh:
            json.dump(report, fh, indent=2, default=str)
        self.log.info("finished, wrote summary.md and report.json")
        print(f"  report written: {YELLOW}{self.rp('summary.md')}{RESET}")
        print(f"  machine data:   {YELLOW}{self.rp('report.json')}{RESET}")


def build_parser():
    p = argparse.ArgumentParser(
        prog="bb_workflow",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        description=textwrap.dedent("""\
            One-command bug-bounty recon pipeline (v%s).

            Phases:
              subdomains  passive subdomain discovery (crt.sh + amass [+theHarvester])
              wildcard    check the domain for wildcard DNS
              resolve     resolve every host to its IPs
              portscan    nmap top-ports against resolved hosts (ACTIVE, opt-in)
              webprobe    parallel HTTP(S) probing, title + tech + status
              techdetect  whatweb fingerprinting of live endpoints
              dirbust     gobuster directory busting (ACTIVE, opt-in)
              vulnscan    nuclei scan of live endpoints (ACTIVE, opt-in)

            Default run is passive: subdomains + wildcard + resolve + webprobe +
            techdetect. Active phases need an explicit --steps/--portscan/--vulnscan.

            Always launch with the program's in-scope names in --scope-file.
            """ % VERSION))
    p.add_argument("target", help="root domain, e.g. example.com")
    p.add_argument("--steps", nargs="*", default=None,
                   help="phases to run explicitly (default: passive set); "
                        "e.g. '--steps subdomains portscan vulnscan'")
    p.add_argument("--skip", nargs="*", default=[],
                   help="phases to skip")
    p.add_argument("--passive-only", action="store_true",
                   help="force passive phases only; strips any active "
                        "phase from the run")
    p.add_argument("--portscan", action="store_true",
                   help="opt-in: run the nmap port scan")
    p.add_argument("--vulnscan", action="store_true",
                   help="opt-in: run the nuclei vuln scan")
    p.add_argument("--dirbust", action="store_true", help="opt-in: gobuster")
    p.add_argument("--scope-file", help="file with in-scope domain names "
                                        "(one per line)")
    p.add_argument("--report-dir", help="override reports/<target> output dir")
    p.add_argument("--threads", type=int, default=20)
    p.add_argument("--probe-limit", type=int, default=256,
                   help="max hosts to web-probe")
    p.add_argument("--http-timeout", type=int, default=8)
    p.add_argument("--save-bodies", action="store_true",
                   help="save first 300KB of each page to reports/<t>/bodies/")
    p.add_argument("--top-ports", type=int, default=1000)
    p.add_argument("--nmap-hosts", type=int, default=128)
    p.add_argument("--nmap-timeout", type=int, default=1800)
    p.add_argument("--whatweb-limit", type=int, default=30)
    p.add_argument("--dirbust-wordlist", default=DEFAULT_WORDLIST)
    p.add_argument("--dirbust-hosts", type=int, default=3)
    p.add_argument("--dirbust-timeout", type=int, default=600)
    p.add_argument("--vuln-severity", default=None,
                   help="nuclei severity filter, e.g. low,medium,high,critical")
    p.add_argument("--nuclei-tags", default=None, help="nuclei -tags filter")
    p.add_argument("--nuclei-rate", type=int, default=150,
                   help="nuclei max requests/second (default: 150)")
    p.add_argument("--nuclei-timeout", type=int, default=1800)
    p.add_argument("--harvest", action="store_true",
                   help="also run theHarvester (slow)")
    p.add_argument("--parent", default=None,
                   help="additional parent domain for crt.sh (rarely needed)")
    p.add_argument("-V", "--version", action="version",
                   version=f"%(prog)s {VERSION}")
    p.epilog = textwrap.dedent("""\
        ETHICAL USE DISCLAIMER
        ----------------------
        - Use only against systems the target program lists IN SCOPE or that
          you own / are explicitly authorized to test.
        - Respect the program's rules: no DoS, no aggressive mass scanning
          beyond scope, no exfiltration of real user data.
        - Report findings only through the official channel; never log,
          print or commit credentials, tokens or private data.
        - This tool makes no action legal — the program's terms do.
        """)
    return p


def main(argv):
    args = build_parser().parse_args(argv)

    if args.steps:
        args.steps = list(args.steps)
    else:
        args.steps = list(DEFAULT_STEPS)
    if args.portscan and "portscan" not in args.steps:
        args.steps.append("portscan")
    if args.vulnscan and "vulnscan" not in args.steps:
        args.steps.append("vulnscan")
    if args.passive_only:
        args.steps = [s for s in args.steps if s not in ACTIVE_STEPS]
    args.steps = [s for s in args.steps if s not in args.skip]

    print(f"{CYAN}bb_workflow{RESET} v{VERSION} "
          f"-> target {YELLOW}{args.target}{RESET}")
    print(f"  report dir: {DIM}{args.report_dir or 'reports/'+args.target}"
          f"{RESET}")
    print(f"  steps: {', '.join(args.steps)}")

    wf = Workflow(args)
    if wf._scope_domains() and not wf._in_scope(wf.target):
        err(f"target {args.target} is OUT OF SCOPE per {args.scope_file}")
        sys.exit(2)
    subs = {args.target}
    live = []

    for step in args.steps:
        if step == "subdomains":
            subs = wf.subdomains()
        elif step == "wildcard":
            wf.wildcard()
        elif step == "resolve":
            subs = wf.resolve(subs) or subs
        elif step == "portscan":
            wf.portscan(subs)
        elif step == "webprobe":
            live = wf.webprobe(subs)
        elif step == "techdetect":
            wf.techdetect(live)
        elif step == "dirbust":
            wf.dirbust(live)
        elif step == "vulnscan":
            wf.vulnscan(live)
        else:
            err(f"unknown step: {step}")

    wf.summary()
    print(f"\n{DIM}done. results in {CYAN}{wf.report_dir}/{RESET}")


if __name__ == "__main__":
    main(sys.argv[1:])