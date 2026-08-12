"""
PATH Environment Variable Security Check Module.
Analyzes PATH directories for relative entries, missing paths, and current user write access.
"""

import os
from typing import List
from checks import BaseCheck, Finding
from utils.permissions import is_current_user_writable, is_world_writable, get_file_owner_group, get_octal_permissions

class PathCheck(BaseCheck):
    category = "PATH Security"

    def run(self) -> List[Finding]:
        findings = []
        path_var = os.environ.get("PATH", "")

        if not path_var:
            findings.append(
                Finding(
                    finding_id="PATH-000",
                    category=self.category,
                    severity="HIGH",
                    title="PATH Environment Variable Empty or Undefined",
                    description="The PATH environment variable is empty or undefined.",
                    affected_resource="Environment PATH",
                    recommendation="Define standard PATH environment variable in shell startup scripts."
                )
            )
            return findings

        entries = path_var.split(os.pathsep)
        user_writable_paths = []
        relative_paths = []
        missing_paths = []

        for entry in entries:
            clean_entry = entry.strip()
            if not clean_entry or clean_entry == ".":
                relative_paths.append("'.' (Current Directory)")
                continue

            if not os.path.isabs(clean_entry):
                relative_paths.append(clean_entry)
                continue

            if not os.path.exists(clean_entry):
                missing_paths.append(clean_entry)
                continue

            # Check if current user can write to this directory
            if is_current_user_writable(clean_entry):
                owner, group = get_file_owner_group(clean_entry)
                perms = get_octal_permissions(clean_entry)
                user_writable_paths.append(f"{clean_entry} (Owner: {owner}, Group: {group}, Perms: {perms})")

        if relative_paths:
            findings.append(
                Finding(
                    finding_id="PATH-001",
                    category=self.category,
                    severity="MEDIUM",
                    title="Relative Directory or Current Directory '.' Found in PATH",
                    description="PATH includes relative directories like '.' or empty entries, creating executable binary hijacking risk.",
                    affected_resource="PATH Environment Variable",
                    evidence=f"Relative Entries: {', '.join(relative_paths)}",
                    recommendation="Remove '.' and relative paths from system and user PATH environment variables."
                )
            )

        if user_writable_paths:
            findings.append(
                Finding(
                    finding_id="PATH-002",
                    category=self.category,
                    severity="HIGH",
                    title="Current User Writable Directory Included in PATH",
                    description="One or more directories in execution PATH are writable by the current user context.",
                    affected_resource="PATH Directory Entries",
                    evidence="\n".join(user_writable_paths[:10]),
                    recommendation="Remove user write privileges on PATH directories (`chmod 755 <dir>`)."
                )
            )

        if missing_paths and not relative_paths and not user_writable_paths:
            findings.append(
                Finding(
                    finding_id="PATH-003",
                    category=self.category,
                    severity="LOW",
                    title="Missing Directory Configured in PATH",
                    description="Identified non-existent directory entries configured in PATH variable.",
                    affected_resource="PATH Environment Variable",
                    evidence=f"Missing Paths: {', '.join(missing_paths[:5])}",
                    recommendation="Clean up non-existent directory entries from PATH definitions."
                )
            )

        if not relative_paths and not user_writable_paths:
            findings.append(
                Finding(
                    finding_id="PATH-OK",
                    category=self.category,
                    severity="INFO",
                    title="PATH Security Configuration Valid",
                    description="Execution PATH directories consist of standard non-writable absolute paths.",
                    affected_resource="Environment PATH",
                    recommendation="Maintain clean PATH definitions in shell configuration files."
                )
            )

        return findings
