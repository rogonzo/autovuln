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
    p.add_argument("--profile", choices=["fast", "standard", "deep"], default="standard",
                   help="Scan profile: fast / standard / deep")
    p.add_argument("--auth-config", default=None,
                   help="Path to nuclei Secret File (YAML) for authenticated scans")
    return p.parse_args()

def run_netrecon(target: str, ports: str, out: Path) -> dict:
    """Run netrecon and return its parsed JSON output."""
    netrecon_path = Path.home() / "netrecon" / "netrecon.py"
    if not netrecon_path.exists():
        raise FileNotFoundError(
            f"netrecon.py not found at {netrecon_path} — clone rogonzo/netrecon first"
        )

    scan_out = out.parent / "netrecon.json"
    cmd = [
        sys.executable,
        str(netrecon_path),
        target,
        "-p", ports,
        "-o", str(scan_out),
    ]
    print(f"[*] Running netrecon: {' '.join(cmd)}")
    result = subprocess.run(cmd, capture_output=True, text=True)

    if result.returncode != 0:
        raise RuntimeError(f"netrecon failed:\n{result.stderr}")

    if result.stdout.strip():
        print(result.stdout.strip())

    if not scan_out.exists():
        raise FileNotFoundError(f"netrecon did not write {scan_out}")

    return json.loads(scan_out.read_text())

def run_nuclei(target: str, ports: list[int], profile: str = "standard", auth_config: str = None) -> list[dict]:
    """Run nuclei against discovered web ports and return parsed findings."""
    if not ports:
        print("[*] No open ports — skipping nuclei")
        return []

    if subprocess.run(["which", "nuclei"], capture_output=True).returncode != 0:
        raise FileNotFoundError("nuclei not found in PATH")

    web_ports = [p for p in ports if p in (80, 443, 8000, 8080, 8443, 8888)]
    if not web_ports:
        print("[*] No web ports among open ports — skipping nuclei")
        return []

    findings: list[dict] = []
    for port in web_ports:
        scheme = "https" if port in (443, 8443) else "http"
        url = f"{scheme}://{target}:{port}"
        owasp_dir = Path.home() / "owasp-templates"
        base = ["nuclei", "-u", url, "-jsonl", "-silent", "-no-color", "-duc", "-ni", "-ss", "host-spray"]

        if auth_config:
            base.extend(["-sf", auth_config])

        if profile == "fast":
            cmd = base + [
                "-t", "http/technologies/tech-detect.yaml",
                "-t", "http/misconfiguration/",
                "-s", "critical,high",
                "-rl", "10", "-c", "5", "-timeout", "10",
            ]
        elif profile == "deep":
            cmd = base + [
                "-t", str(owasp_dir),
                "-s", "critical,high,medium",
                "-rl", "5", "-c", "3", "-timeout", "10",
            ]

        else:  # standard
            cmd = base + [
                "-t", "http/cves/2024/",
                "-t", "http/misconfiguration/",
                "-t", str(owasp_dir),
                "-s", "critical,high",
                "-rl", "10", "-c", "5", "-timeout", "10",
            ]

        print(f"[*] Running nuclei ({profile}): {' '.join(cmd)}")
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=420)
        for line in result.stdout.strip().splitlines():
            try:
                findings.append(json.loads(line))
            except json.JSONDecodeError:
                continue
    return findings
def build_report(open_ports: list[dict], findings: list[dict]) -> dict:
    """Group findings by severity into a structured summary."""
    seen = set()
    unique_findings = []
    for f in findings:
        key = (f.get("template-id"), f.get("matched-at"))
        if key not in seen:
            seen.add(key)
            unique_findings.append(f)

    severity_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    by_severity: dict[str, list[dict]] = {k: [] for k in severity_counts}

    for f in unique_findings:
        sev = (f.get("info", {}).get("severity") or "unknown").lower()
        if sev in severity_counts:
            severity_counts[sev] += 1
            by_severity[sev].append({
                "template-id": f.get("template-id"),
                "name": f.get("info", {}).get("name"),
                "matched-at": f.get("matched-at"),
                "host": f.get("host"),
                "port": f.get("port"),
            })
        else:
            severity_counts["info"] += 1

    return {
        "open_ports": open_ports,
        "findings_total": len(findings),
        "severity_counts": severity_counts,
        "by_severity": by_severity,
    }

def print_report(parsed: dict, target: str) -> None:
    """Print a human-readable summary report to the console."""
    print()
    print("=" * 60)
    print(f"  autovuln report — {target}")
    print("=" * 60)

    ports = parsed.get("open_ports", [])
    print(f"\nOpen ports ({len(ports)}):")
    if ports:
        for p in ports:
            banner = f"  {p.get('banner')}" if p.get("banner") else ""
            print(f"  {p['port']}/tcp{banner}")
    else:
        print("  (none)")

    counts = parsed.get("severity_counts", {})
    total = parsed.get("findings_total", 0)
    print(f"\nFindings ({total} total):")
    for sev in ("critical", "high", "medium", "low", "info"):
        n = counts.get(sev, 0)
        if n:
            print(f"  {sev.upper()}: {n}")

    by_sev = parsed.get("by_severity", {})
    for sev in ("critical", "high", "medium", "low"):
        items = by_sev.get(sev, [])
        if items:
            print(f"\n  {sev.upper()} findings:")
            for item in items:
                print(f"    - {item.get('template-id')}: {item.get('matched-at')}")

    print("\n" + "=" * 60)


def main() -> int:
    args = parse_args()
    out = Path(args.output)
    out.parent.mkdir(parents=True, exist_ok=True)

    print(f"[*] Target: {args.target}  Ports: {args.ports}")

    netrecon_result = run_netrecon(args.target, args.ports, out)
    open_ports = netrecon_result.get("open_ports", [])
    print(f"[*] netrecon found {len(open_ports)} open port(s)")

    port_numbers = [p["port"] for p in open_ports]
    findings = run_nuclei(args.target, port_numbers, args.profile, args.auth_config)
    print(f"[*] nuclei returned {len(findings)} finding(s)")

    parsed = build_report(open_ports, findings)
    report = {
        "target": args.target,
        "resolved": netrecon_result.get("resolved"),
        **parsed,
    }
    out.write_text(json.dumps(report, indent=2))

    print_report(parsed, args.target)
    print(f"[*] Wrote report: {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
