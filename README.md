# autovuln

Authorized-use vulnerability scan orchestrator: `netrecon` (port discovery)
→ `nuclei` (template scan) → structured JSON report.

## Problem
Running recon and a template scanner separately means manual copy-paste
between tools and no machine-readable output. autovuln chains them and
produces a report a reviewer can read.

## Pipeline
1. **netrecon** — host/port discovery with structured JSON output
2. **nuclei** — template-based vulnerability scan against discovered web ports
3. **report** — severity-grouped JSON + human-readable console summary

## Requirements
- Python 3.10+
- `netrecon` cloned at `~/netrecon`
- `nuclei` in PATH (binary release)
- nuclei templates (`nuclei -update-templates` once)

## Usage
```bash
python3 autovuln.py <target> -p <ports> -o <report.json>
```
Example:

```bash
python3 autovuln.py 127.0.0.1 -p 80
```

Sample output

```
[*] Target: 127.0.0.1  Ports: 80
[*] Running netrecon: /usr/bin/python3 /home/kali/netrecon/netrecon.py 127.0.0.1 -p 80 -o output/netrecon.json
[*] Target 127.0.0.1 (127.0.0.1)  ports=1  workers=100
[+] 80/tcp open  HTTP/1.0 200 OK
[*] 1 open port(s). Report: output/netrecon.json
[*] netrecon found 1 open port(s)
[*] Running nuclei: nuclei -u http://127.0.0.1:80 -jsonl -silent -no-color -duc -ni -t http/technologies/tech-detect.yaml -rl 10 -c 5 -timeout 10
[*] nuclei returned 2 finding(s)

============================================================
  autovuln report — 127.0.0.1
============================================================

Open ports (1):
  80/tcp  HTTP/1.0 200 OK

Findings (2 total):
  INFO: 2

============================================================
[*] Wrote report: output/report.json
```
### Sample output — real vulnerability finding (DVWA)

Against a deliberately vulnerable target (`vulnerables/web-dvwa` container):

```
[] netrecon found 1 open port(s)
[] Running nuclei: nuclei -u http://127.0.0.1:8080 -jsonl -silent -no-color -duc -ni -t http/cves/2024/ -t http/misconfiguration/ -s critical,high -ss host-spray -rl 10 -c 5 -timeout 10
[*] nuclei returned 1 finding(s)

============================================================
autovuln report — 127.0.0.1
============================================================

Open ports (1):
8080/tcp

Findings (1 total):
HIGH: 1

HIGH findings:

dvwa-setup: http://127.0.0.1:8080/setup.php

============================================================
[*] Wrote report: output/report.json
```
## Scan profiles

| Profile | Templates | Severity | Typical time |
|---------|-----------|----------|--------------|
| `fast` | tech-detect + misconfiguration | critical, high | ~30–60s |
| `standard` | cves/2024 + misconfiguration + OWASP Top 10 2025 templates | critical, high | ~160s |
| `deep` | OWASP templates only, slower rate | critical, high, medium | 5+ min |

Example:
```bash
python3 autovuln.py 127.0.0.1 -p 8080 --profile standard
```
## Template selection

Nuclei is restricted to an explicit fast template set (http/technologies/tech-detect.yaml)
rather than the full library — loading 12,000+ templates against a small target
is slow and noisy. -duc disables update checks, -ni disables interactsh/OAST
(which can hang when outbound OAST traffic is blocked).

## Scope / authorized use
Only run against systems you own or have written permission to test.
Intended for home labs and explicitly authorized engagements.

## Status
v0.1 — pipeline stages tracked on the Project board.
