#!/usr/bin/env python3
"""
Linux Privilege Escalation Enumeration Scanner
CLI Entry point and orchestrator.
"""

import sys
import time
import argparse
from datetime import datetime, timezone
from typing import List, Dict, Any

from utils.logger import setup_logger, get_logger
from utils.output import (
    print_banner,
    print_findings_summary,
    print_terminal_findings,
    export_text_report,
    export_json_report,
    colorize
)

from checks.system import SystemCheck
from checks.users import UserCheck
from checks.groups import GroupCheck
from checks.sudo import SudoCheck
from checks.suid import SuidCheck
from checks.sgid import SgidCheck
from checks.permissions import PermissionsCheck
from checks.writable import WritableCheck
from checks.cron import CronCheck
from checks.capabilities import CapabilitiesCheck
from checks.processes import ProcessesCheck
from checks.services import ServicesCheck
from checks.path import PathCheck
from checks.ssh import SshCheck
from checks.sensitive import SensitiveCheck
from checks.network import NetworkCheck

VERSION = "1.1.0"

CHECK_MAPPING = {
    "system": SystemCheck,
    "users": UserCheck,
    "groups": GroupCheck,
    "sudo": SudoCheck,
    "suid": SuidCheck,
    "sgid": SgidCheck,
    "permissions": PermissionsCheck,
    "writable": WritableCheck,
    "cron": CronCheck,
    "capabilities": CapabilitiesCheck,
    "processes": ProcessesCheck,
    "services": ServicesCheck,
    "path": PathCheck,
    "ssh": SshCheck,
    "sensitive": SensitiveCheck,
    "network": NetworkCheck,
}

def parse_args():
    parser = argparse.ArgumentParser(
        description="Linux Privilege Escalation Enumeration Scanner (Non-Exploitative Audit Tool)",
        formatter_class=argparse.RawDescriptionHelpFormatter
    )
    
    parser.add_argument("--version", action="version", version=f"Linux PrivEsc Scanner v{VERSION}")
    parser.add_argument("--list-checks", action="store_true", help="List all available security check modules and exit")
    parser.add_argument("--full", action="store_true", help="Run all available security enumeration checks")
    
    # Module flags
    for name in CHECK_MAPPING.keys():
        parser.add_argument(f"--{name}", action="store_true", help=f"Run {name} enumeration check")

    # Output options
    parser.add_argument("--output", type=str, metavar="FILE", help="Save plain text report to specified filepath")
    parser.add_argument("--json", type=str, metavar="FILE", help="Save machine-readable JSON report to specified filepath")
    parser.add_argument("--quiet", "-q", action="store_true", help="Suppress terminal progress output")
    parser.add_argument("--verbose", "-v", action="store_true", help="Enable detailed debug logging")

    return parser.parse_args()

def main():
    args = parse_args()

    if args.list_checks:
        print("Available Security Check Modules:")
        for name in CHECK_MAPPING.keys():
            print(f" - {name}")
        sys.exit(0)

    logger = setup_logger(verbose=args.verbose, quiet=args.quiet)

    if not args.quiet:
        print_banner(version=VERSION, use_color=True)

    # Determine checks to run
    checks_to_run = []
    if args.full:
        checks_to_run = list(CHECK_MAPPING.keys())
    else:
        for name in CHECK_MAPPING.keys():
            if getattr(args, name, False):
                checks_to_run.append(name)

    # Default to full scan if no specific check flag was selected
    if not checks_to_run:
        checks_to_run = list(CHECK_MAPPING.keys())

    start_time = time.time()
    timestamp_str = datetime.now(timezone.utc).isoformat()

    logger.info(f"Starting Linux Privilege Escalation Audit v{VERSION}")
    logger.info(f"Requested Modules: {', '.join(checks_to_run)}")

    all_findings = []
    modules_completed = []
    modules_failed = []

    # System metadata collection
    sys_checker = SystemCheck()
    system_info = sys_checker.get_system_details()

    if not args.quiet:
        print(f"[+] Target: {system_info.get('hostname', 'local host')}")
        print(f"[+] User: {system_info.get('user', 'unknown')} (UID {system_info.get('uid', 'N/A')})")
        print("[+] Executing checks...\n")

    for check_name in checks_to_run:
        check_class = CHECK_MAPPING[check_name]
        try:
            instance = check_class()
            findings = instance.run()
            for f in findings:
                all_findings.append(f.to_dict())
            modules_completed.append(check_name)
            if not args.quiet:
                print(f"[{colorize('OK', 'GREEN', True)}] {check_name.capitalize()}")
        except Exception as e:
            modules_failed.append(check_name)
            logger.warning(f"Module '{check_name}' failed to complete cleanly: {str(e)}")
            if not args.quiet:
                print(f"[{colorize('WARN', 'WARNING', True)}] {check_name.capitalize()} ({str(e)})")

    duration = time.time() - start_time

    scan_meta = {
        "version": VERSION,
        "timestamp": timestamp_str,
        "duration_seconds": duration,
        "modules_requested": checks_to_run,
        "modules_completed": modules_completed,
        "modules_failed": modules_failed
    }

    # Console summary display
    if not args.quiet:
        print_terminal_findings(all_findings, use_color=True)
        print_findings_summary(
            all_findings,
            duration,
            checks_to_run,
            modules_completed,
            modules_failed,
            use_color=True
        )

    # File exports
    if args.output:
        logger.info(f"Exporting plain text report to {args.output}")
        export_text_report(all_findings, system_info, scan_meta, args.output)

    if args.json:
        logger.info(f"Exporting JSON report to {args.json}")
        export_json_report(all_findings, system_info, scan_meta, args.json)

    logger.info(f"Scan completed in {duration:.2f} seconds. (Completed: {len(modules_completed)}, Failed: {len(modules_failed)})")

if __name__ == "__main__":
    main()
