"""
File Permissions Check Module.
Audits security-sensitive Linux configuration files and directories.
"""

import os
from typing import List

from checks import BaseCheck, Finding
from utils.permissions import (
    get_file_owner_group,
    get_octal_permissions,
    is_world_writable,
    is_world_readable,
    is_current_user_writable,
)


TARGETS = [
    "/etc/passwd",
    "/etc/shadow",
    "/etc/group",
    "/etc/gshadow",
    "/etc/sudoers",
    "/etc/sudoers.d",
    "/etc/crontab",
]


class PermissionsCheck(BaseCheck):
    category = "File Permissions"

    def run(self) -> List[Finding]:
        findings = []

        world_writable = []
        world_readable_sensitive = []
        user_writable = []

        for path in TARGETS:
            if not os.path.exists(path):
                continue

            try:
                owner, group = get_file_owner_group(path)
                perms = get_octal_permissions(path)

                if is_world_writable(path):
                    world_writable.append(
                        f"{path} (Owner: {owner}, Group: {group}, Perms: {perms})"
                    )

                if is_world_readable(path):
                    world_readable_sensitive.append(
                        f"{path} (Owner: {owner}, Group: {group}, Perms: {perms})"
                    )

                if is_current_user_writable(path):
                    user_writable.append(
                        f"{path} (Owner: {owner}, Group: {group}, Perms: {perms})"
                    )

            except (PermissionError, OSError):
                continue

        if world_writable:
            findings.append(
                Finding(
                    finding_id="PERM-001",
                    category=self.category,
                    severity="HIGH",
                    title="World-Writable Sensitive File Detected",
                    description="A security-sensitive system file or directory is writable by all users.",
                    affected_resource="Sensitive System Files",
                    evidence="\n".join(world_writable),
                    recommendation="Remove unnecessary world-write permissions and restrict access to authorized users."
                )
            )

        if user_writable:
            findings.append(
                Finding(
                    finding_id="PERM-002",
                    category=self.category,
                    severity="HIGH",
                    title="Current User Can Modify Sensitive Configuration",
                    description="The current user can write to one or more security-sensitive system files or directories.",
                    affected_resource="Sensitive System Configuration",
                    evidence="\n".join(user_writable),
                    recommendation="Restrict write access to privileged configuration files and directories."
                )
            )

        if world_readable_sensitive:
            findings.append(
                Finding(
                    finding_id="PERM-003",
                    category=self.category,
                    severity="MEDIUM",
                    title="Sensitive File Readable by All Users",
                    description="One or more sensitive system files are readable by all users.",
                    affected_resource="Sensitive System Files",
                    evidence="\n".join(world_readable_sensitive),
                    recommendation="Review file permissions and restrict read access where sensitive information is exposed."
                )
            )

        if not findings:
            findings.append(
                Finding(
                    finding_id="PERM-OK",
                    category=self.category,
                    severity="INFO",
                    title="Sensitive File Permission Audit Completed",
                    description="No obvious insecure permissions were detected on the checked sensitive system paths.",
                    affected_resource="Linux Security Configuration",
                    recommendation="Continue maintaining restrictive permissions on security-sensitive files."
                )
            )

        return findings
