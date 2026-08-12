"""
Cron and Scheduled Tasks Check Module.
Inspects cron locations and checks ownership/write permissions of configuration files AND referenced scripts.
Does not execute or modify jobs.
"""

import os
import re
from typing import List, Set
from checks import BaseCheck, Finding
from utils.permissions import (
    is_world_writable,
    is_group_writable,
    is_current_user_writable,
    get_file_owner_group,
    get_octal_permissions
)

CRON_LOCATIONS = [
    "/etc/crontab",
    "/etc/cron.d",
    "/etc/cron.daily",
    "/etc/cron.hourly",
    "/etc/cron.monthly",
    "/etc/cron.weekly",
    "/var/spool/cron",
    "/var/spool/cron/crontabs"
]

class CronCheck(BaseCheck):
    category = "Cron & Scheduled Tasks"

    def run(self) -> List[Finding]:
        findings = []
        writable_cron_files = []
        writable_referenced_scripts = []
        total_jobs_found = 0

        for loc in CRON_LOCATIONS:
            if not os.path.exists(loc):
                continue

            targets = []
            if os.path.isfile(loc):
                targets.append(loc)
            elif os.path.isdir(loc):
                try:
                    for root, _, files in os.walk(loc):
                        for f in files:
                            targets.append(os.path.join(root, f))
                except (OSError, PermissionError):
                    continue

            for target in targets:
                total_jobs_found += 1

                # 1. Check permission of the cron file itself
                if is_world_writable(target) or is_current_user_writable(target):
                    owner, group = get_file_owner_group(target)
                    perms = get_octal_permissions(target)
                    writable_cron_files.append(f"{target} (Owner: {owner}, Group: {group}, Perms: {perms})")

                # 2. Inspect referenced executable paths in cron file
                try:
                    with open(target, "r", encoding="utf-8", errors="ignore") as cf:
                        for line in cf:
                            line = line.strip()
                            if not line or line.startswith("#"):
                                continue

                            # Look for file path references in cron line
                            matches = re.findall(r'(/[a-zA-Z0-9_\-\./]+)', line)
                            for ref_path in matches:
                                if os.path.isfile(ref_path) and not ref_path.startswith("/dev/"):
                                    if is_world_writable(ref_path) or is_current_user_writable(ref_path):
                                        owner, group = get_file_owner_group(ref_path)
                                        perms = get_octal_permissions(ref_path)
                                        writable_referenced_scripts.append(
                                            f"Script: {ref_path} (Referenced in {target}, Owner: {owner}, Perms: {perms})"
                                        )
                except Exception:
                    pass

        if writable_cron_files:
            findings.append(
                Finding(
                    finding_id="CRON-001",
                    category=self.category,
                    severity="HIGH",
                    title="Writable Cron Job Configuration File Detected",
                    description="Privileged cron configuration file is writable by non-root users.",
                    affected_resource="Cron Configuration",
                    evidence="\n".join(writable_cron_files[:10]),
                    recommendation="Ensure cron configuration files are owned by root and readable/writable only by root (`chmod 644`)."
                )
            )

        if writable_referenced_scripts:
            findings.append(
                Finding(
                    finding_id="CRON-002",
                    category=self.category,
                    severity="HIGH",
                    title="Writable Script Referenced in Cron Job",
                    description="Identified executable scripts executed by scheduled cron jobs that are writable by non-root users.",
                    affected_resource="Cron Executable Script",
                    evidence="\n".join(writable_referenced_scripts[:10]),
                    recommendation="Restrict write permissions on scripts executed by scheduled cron jobs (`chmod 755 <script>`)."
                )
            )

        if not writable_cron_files and not writable_referenced_scripts:
            findings.append(
                Finding(
                    finding_id="CRON-OK",
                    category=self.category,
                    severity="INFO",
                    title="Cron Configuration Audit Completed",
                    description=f"Audited standard cron locations ({total_jobs_found} job definitions checked). File permissions and referenced scripts appear standard.",
                    affected_resource="/etc/cron*",
                    recommendation="Maintain periodic audits of scheduled jobs and script write permissions."
                )
            )

        return findings
