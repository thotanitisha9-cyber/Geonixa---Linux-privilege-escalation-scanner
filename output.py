"""
Terminal, Text, and JSON output formatting utilities.
Handles scan timing, ANSI TTY detection, and structured reports.
"""

import sys
import json
import os
from datetime import datetime, timezone
from typing import List, Dict, Any, Optional

# ANSI Colors
COLORS = {
    "HEADER": "\033[95m",
    "BLUE": "\033[94m",
    "CYAN": "\033[96m",
    "GREEN": "\033[92m",
    "WARNING": "\033[93m",
    "FAIL": "\033[91m",
    "ENDC": "\033[0m",
    "BOLD": "\033[1m",
    "UNDERLINE": "\033[4m",
    "HIGH": "\033[91m\033[1m",    # Bold Red
    "MEDIUM": "\033[93m\033[1m",  # Bold Yellow
    "LOW": "\033[96m",           # Cyan
    "INFO": "\033[92m",          # Green
}

def is_tty() -> bool:
    """Checks if standard output is an interactive terminal TTY."""
    return hasattr(sys.stdout, "isatty") and sys.stdout.isatty()

def colorize(text: str, color_key: str, use_color: bool = True) -> str:
    """Applies ANSI color coding if enabled and TTY is active."""
    if not use_color or not is_tty():
        return text
    return f"{COLORS.get(color_key, '')}{text}{COLORS['ENDC']}"

def print_banner(version: str, use_color: bool = True) -> None:
    """Prints tool banner."""
    banner = f"""===============================================================
 Linux Privilege Escalation Enumeration Scanner
 Version: {version} (Non-Exploitative Security Audit Tool)
==============================================================="""
    print(colorize(banner, "CYAN", use_color))

def print_findings_summary(
    findings: List[Dict[str, Any]],
    duration: float,
    modules_requested: List[str],
    modules_completed: List[str],
    modules_failed: List[str],
    use_color: bool = True
) -> None:
    """Prints summary breakdown by severity and execution status."""
    counts = {"HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
    for f in findings:
        sev = f.get("severity", "INFO").upper()
        counts[sev] = counts.get(sev, 0) + 1

    print("\n" + "=" * 63)
    print(colorize(" Scan Summary", "BOLD", use_color))
    print("=" * 63)
    print(f" Total Findings : {len(findings)}")
    print(f" - HIGH         : {colorize(str(counts['HIGH']), 'HIGH', use_color)}")
    print(f" - MEDIUM       : {colorize(str(counts['MEDIUM']), 'MEDIUM', use_color)}")
    print(f" - LOW          : {colorize(str(counts['LOW']), 'LOW', use_color)}")
    print(f" - INFO         : {colorize(str(counts['INFO']), 'INFO', use_color)}")
    print("-" * 63)
    print(f" Modules Ran    : {len(modules_completed)} / {len(modules_requested)}")
    if modules_failed:
        print(f" Modules Failed : {colorize(', '.join(modules_failed), 'FAIL', use_color)}")
    print(f" Duration       : {duration:.2f} seconds")
    print("=" * 63 + "\n")

def print_terminal_findings(findings: List[Dict[str, Any]], use_color: bool = True) -> None:
    """Prints formatted findings to terminal output."""
    if not findings:
        print(colorize("[+] No issues or findings recorded.", "GREEN", use_color))
        return

    for f in findings:
        sev = f.get("severity", "INFO").upper()
        sev_colored = colorize(f"[{sev}]", sev, use_color)
        print(f"\n{sev_colored} {colorize(f['title'], 'BOLD', use_color)} ({f['finding_id']})")
        print(f"  Category    : {f['category']}")
        print(f"  Resource    : {f['affected_resource']}")
        print(f"  Description : {f['description']}")
        if f.get("evidence"):
            print(f"  Evidence    : {f['evidence']}")
        print(f"  Remediation : {f['recommendation']}")

def export_text_report(
    findings: List[Dict[str, Any]],
    system_info: Dict[str, Any],
    scan_meta: Dict[str, Any],
    filepath: str
) -> None:
    """Writes findings, execution timing, and system summary to plain text report."""
    os.makedirs(os.path.dirname(os.path.abspath(filepath)), exist_ok=True)
    with open(filepath, "w", encoding="utf-8") as f:
        f.write("=" * 70 + "\n")
        f.write(" Linux Privilege Escalation Enumeration Scanner Report\n")
        f.write("=" * 70 + "\n\n")
        f.write(f"Timestamp        : {scan_meta.get('timestamp')}\n")
        f.write(f"Scan Duration    : {scan_meta.get('duration_seconds', 0):.2f} seconds\n")
        f.write(f"Modules Requested: {', '.join(scan_meta.get('modules_requested', []))}\n")
        f.write(f"Modules Completed: {', '.join(scan_meta.get('modules_completed', []))}\n")
        f.write(f"Modules Failed   : {', '.join(scan_meta.get('modules_failed', [])) or 'None'}\n")
        f.write("\nSYSTEM INFORMATION:\n")
        for k, v in system_info.items():
            f.write(f"  {k}: {v}\n")
        f.write("\n" + "=" * 70 + "\n")
        f.write(f"FINDINGS SUMMARY ({len(findings)} Total):\n")
        f.write("=" * 70 + "\n\n")
        
        for item in findings:
            f.write(f"[{item['severity']}] {item['title']} ({item['finding_id']})\n")
            f.write(f"  Category: {item['category']}\n")
            f.write(f"  Resource: {item['affected_resource']}\n")
            f.write(f"  Description: {item['description']}\n")
            if item.get("evidence"):
                f.write(f"  Evidence: {item['evidence']}\n")
            f.write(f"  Recommendation: {item['recommendation']}\n")
            f.write("-" * 50 + "\n")

def export_json_report(
    findings: List[Dict[str, Any]],
    system_info: Dict[str, Any],
    scan_meta: Dict[str, Any],
    filepath: str
) -> None:
    """Exports findings, timing, and metadata to structured JSON document."""
    os.makedirs(os.path.dirname(os.path.abspath(filepath)), exist_ok=True)
    data = {
        "scanner": {
            "name": "Linux Privilege Escalation Enumeration Scanner",
            "version": scan_meta.get("version", "1.1.0")
        },
        "scan": {
            "timestamp": scan_meta.get("timestamp"),
            "duration_seconds": round(scan_meta.get("duration_seconds", 0.0), 2),
            "modules_requested": scan_meta.get("modules_requested", []),
            "modules_completed": scan_meta.get("modules_completed", []),
            "modules_failed": scan_meta.get("modules_failed", [])
        },
        "system": system_info,
        "summary": {
            "total": len(findings),
            "high": sum(1 for f in findings if f.get("severity") == "HIGH"),
            "medium": sum(1 for f in findings if f.get("severity") == "MEDIUM"),
            "low": sum(1 for f in findings if f.get("severity") == "LOW"),
            "info": sum(1 for f in findings if f.get("severity") == "INFO"),
        },
        "findings": findings
    }
    with open(filepath, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)
