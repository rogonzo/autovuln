# autovuln

Authorized-use vulnerability scan orchestrator: `netrecon` (port discovery)
→ `nuclei` (template scan) → structured JSON report.

## Problem
Running recon and a template scanner separately means manual copy-paste
between tools and no machine-readable output. autovuln chains them and
produces a report a reviewer can read.

## Status
v0.1 skeleton — pipeline stages tracked on the [Project board](https://github.com/rogonzo/autovuln/projects).

## Scope / authorized use
**Only run against systems you own or have written permission to test.**
Intended for home labs and explicitly authorized engagements.

## Usage
```bash
python3 autovuln.py <target> -p 1-1024 -o output/report.json
```
