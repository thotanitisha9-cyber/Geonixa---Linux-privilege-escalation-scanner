"""
World-Writable Detection Check Module.
Scans system directories while avoiding pseudo filesystems (/proc, /sys, /dev, /run).
Deduplicates findings, excludes standard sticky bit /tmp, and checks user write access.
"""

import os
from typing import List
from checks import BaseCheck, Finding
from utils.permissions import (
    is_world_writable,
    is_group_writable,
    is_current_user_writable,
    safe_walk,
    get_file_owner_group,
    get_octal_permissions
)

TARGET_DIRS = ["/etc", "/opt", "/srv", "/var/www", "/var/log", "/usr/local"]

class WritableCheck(BaseCheck):
    category = "World-Writable Detection"

    def run(self) -> List[Finding]:
        findings = []
        ww_dirs = []
        ww_files = []
        user_writable_configs = []

        for target in TARGET_DIRS:
            if not os.path.exists(target):
                continue

            for root, dirs, files in safe_walk(target):
                # Check root directory
                if is_world_writable(root) and root not in ["/tmp", "/var/tmp"]:
                    owner, group = get_file_owner_group(root)
                    perms = get_octal_permissions(root)
                    ww_dirs.append(f"DIR: {root} (Owner: {owner}, Group: {group}, Perms: {perms})")

                for f in files:
                    fp = os.path.join(root, f)
                    if is_world_writable(fp):
                        owner, group = get_file_owner_group(fp)
                        perms = get_octal_permissions(fp)
                        entry = f"FILE: {fp} (Owner: {owner}, Group: {group}, Perms: {perms})"
                        ww_files.append(entry)

                        if is_current_user_writable(fp) and (fp.startswith("/etc") or fp.startswith("/opt")):
                            user_writable_configs.append(entry)

                        if len(ww_files) >= 50:
                            break
                if len(ww_files) >= 50:
                    break

        if user_writable_configs:
            findings.append(
                Finding(
                    finding_id="WRITE-001",
                    category=self.category,
                    severity="HIGH",
                    title="Current User Writable Configuration / Executable File Detected",
                    description="Identified sensitive system configuration or executable files writable by the current user context.",
                    affected_resource="System Files",
                    evidence="\n".join(user_writable_configs[:10]),
                    recommendation="Restrict write permissions on configuration files (`chmod o-w <file>`)."
                )
            )

        if ww_dirs:
            findings.append(
                Finding(
                    finding_id="WRITE-002",
                    category=self.category,
                    severity="MEDIUM",
                    title="World-Writable System Directory Detected",
                    description="Potentially insecure permissions detected on system directories outside standard temporary paths.",
                    affected_resource="System Directories",
                    evidence="\n".join(ww_dirs[:10]),
                    recommendation="Remove world write privileges or apply sticky bit where applicable (`chmod o-w <dir>`)."
                )
            )

        if ww_files:
            findings.append(
                Finding(
                    finding_id="WRITE-003",
                    category=self.category,
                    severity="MEDIUM",
                    title="World-Writable Files Detected",
                    description="Identified world-writable files in system directory structures.",
                    affected_resource="Filesystem Files",
                    evidence="\n".join(ww_files[:10]) + ("\n..." if len(ww_files) > 10 else ""),
                    recommendation="Audit world-writable files and restrict write permissions."
                )
            )

        if not findings:
            findings.append(
                Finding(
                    finding_id="WRITE-OK",
                    category=self.category,
                    severity="INFO",
                    title="World-Writable Scan Completed",
                    description="No non-standard world-writable system files or directories detected.",
                    affected_resource="System Paths",
                    recommendation="Maintain standard permission controls on system paths."
                )
            )

        return findings
