#!/usr/bin/env python3
"""
autovuln - authorized-use vulnerability scan orchestrator.

Pipeline: netrecon (port discovery) -> nuclei (template scan) -> structured report.

Only run against systems you own or have explicit written permission to test.
"""
import argparse
import json
import subprocess
import sys
from pathlib import Path


def parse_args():
    p = argparse.ArgumentParser(
        description="Authorized-use vulnerability scan orchestrator. "
                    "Only scan systems you own or have permission to test."
    )
    p.add_argument("target", help="Hostname or IP (authorized scope only)")
    p.add_argument("-p", "--ports", default="1-1024", help="Port range for netrecon")
    p.add_argument("-o", "--output", default="output/report.json", help="JSON report path")
    return p.parse_args()


def run_netrecon(target: str, ports: str, out: Path) -> dict:
    """Run netrecon and return its parsed JSON output."""
    # TODO: call netrecon.py, read out/results.json
    raise NotImplementedError("netrecon integration - issue #1")


def run_nuclei(target: str, ports: list[int]) -> list[dict]:
    """Run nuclei against discovered ports and return parsed findings."""
    # TODO: run nuclei, parse JSONL output
    raise NotImplementedError("nuclei wrapper - issue #2")


def build_report(ports: dict, findings: list[dict]) -> dict:
    """Group findings by severity into a report dict."""
    # TODO: severity summary - issue #3
    raise NotImplementedError("report parser - issue #3")


def main() -> int:
    args = parse_args()
    out = Path(args.output)
    out.parent.mkdir(parents=True, exist_ok=True)

    print(f"[*] Target: {args.target}  Ports: {args.ports}")
    print("[!] v0.1 skeleton - pipeline stages not implemented yet")
    print("[!] See issues #1-#4 on the autovuln Project board")

    report = {"target": args.target, "status": "skeleton"}
    out.write_text(json.dumps(report, indent=2))
    print(f"[*] Wrote placeholder report: {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
