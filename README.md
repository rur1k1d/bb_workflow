# bb_workflow

One-command bug-bounty reconnaissance pipeline. Point it at an
in-scope domain and it runs the repetitive recon loop for you:
passive subdomain discovery, wildcard-DNS detection, DNS resolution,
port scanning, parallel web probing, tech fingerprinting, optional
directory busting and nuclei scanning — then writes a triage-ready
markdown summary plus a machine-readable JSON report.

No findings live only in the terminal. Everything lands in
`reports/<target>/`.

## Features

- **Multi-source passive subdomains** — crt.sh (pure HTTP, no tool
  dependency), amass, and optionally theHarvester; merged and deduped.
- **Scope enforcement** — feed the program's in-scope names via
  `--scope-file`; anything outside is dropped and never scanned.
- **Wildcard-DNS detection** — flags domains where fake subdomains
  resolve, so you know subdomain lists may contain noise.
- **Parallel web probing** — status code, final URL, title, headers and
  a built-in tech signature detector (no heavy tooling required).
- **Structured output** — `report.json` for scripting + `summary.md`
  for humans + `run.log` for audit.
- **Passive by default** — the default run is quiet recon: subdomains,
  wildcard check, DNS resolve, web probing and tech fingerprinting.
  Active phases (`portscan`, `dirbust`, `vulnscan`) are strict **opt-in**
  flags and never run unless you ask for them.
- **Zero install friction** — stdlib + `requests` only; external tools
  (amass, nmap, whatweb, gobuster, nuclei) are detected and used when
  present, gracefully skipped otherwise.

## Install

Needs Python 3.9+ and `requests`:

```bash
pip install -r requirements.txt
```

Recommended external tools (each optional, auto-detected):

```bash
sudo apt install amass nmap whatweb gobuster
# nuclei: https://github.com/projectdiscovery/nuclei
```

## Usage

```bash
# passive recon + web probing only (quiet, default-safe)
python3 bb_workflow.py example.com

# explicitly add an active phase (never runs by default)
python3 bb_workflow.py example.com \
    --scope-file scope.txt --portscan --vulnscan

# force-pure passive even if flags for active phases were passed
python3 bb_workflow.py example.com --passive-only \
    --scope-file scope.txt --portscan --vulnscan

# target a specific phase
python3 bb_workflow.py example.com --steps subdomains webprobe
python3 bb_workflow.py example.com --skip portscan
```

### scope.txt example

```
example.com
okta.example.com
*.dev.example.com
```

## Output layout

```
reports/example.com/
├── subdomains.txt      # unique in-scope hosts
├── resolved.txt        # host -> IPs
├── ports.txt           # nmap result (if run)
├── live_hosts.json     # one probe record per line
├── live_urls.txt       # ready for nuclei -l
├── technologies.txt    # whatweb fingerprints (if run)
├── dirbust.txt         # gobuster output (if run)
├── vulns.json          # nuclei JSONL (if run)
├── report.json         # everything, machine-readable
├── summary.md          # triage summary for the hunter
└── run.log             # phase audit trail
```

## Rules reminder

Only test what the bug-bounty program lists **in scope**. No DoS, no
mass scanning outside scope, no exfiltration of real user data. Report
through the official channel. This tool does not make that legal — the
program's terms do.

## Ethical use disclaimer

- Run only against assets the program lists **in scope**, or systems you
  own / are explicitly authorized to test.
- Default run is passive; active phases require an explicit opt-in flag.
  Scope is enforced at every phase when `--scope-file` is given, and the
  run aborts if the target itself is out of scope.
- Be polite: respect rate limits, keep thread counts sane, never DoS.
- Never log, print or commit credentials, tokens or other private data.
- Report through the program's official channel only.
- This is a recon aid for authorized security testing — it grants no
  permission by itself.

## License

MIT — see [LICENSE](LICENSE).