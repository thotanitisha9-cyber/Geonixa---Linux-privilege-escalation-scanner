"""
SUID File Enumeration Check Module.
Traverses filesystem cleanly while skipping pseudo directories (/proc, /sys, /dev, /run).
Deduplicates symlinked search paths and performs conservative risk classification.
Never executes discovered binaries.
"""

import os
from typing import List, Set
from checks import BaseCheck, Finding
from utils.permissions import is_suid, safe_walk, get_file_owner_group, get_octal_permissions, is_current_user_writable

DEFAULT_SEARCH_ROOTS = ["/usr", "/bin", "/sbin", "/opt", "/usr/local", "/home", "/var"]

# Binaries that warrant manual security review when SUID is set
POTENTIALLY_INTERESTING_SUID = {
    "find", "nmap", "vim", "vi", "nano", "cp", "mv", "bash", "sh", "dash",
    "python", "python3", "perl", "ruby", "lua", "php", "gdb", "awk", "sed",
    "env", "exec", "taskset", "pkexec", "doas", "base64", "curl", "wget"
}

class SuidCheck(BaseCheck):
    category = "SUID Enumeration"

    def run(self) -> List[Finding]:
        findings = []
        standard_suid = []
        interesting_suid = []
        user_writable_suid = []
        seen_files: Set[str] = set()

        resolved_roots: Set[str] = set()
        for r in DEFAULT_SEARCH_ROOTS:
            if os.path.exists(r):
                try:
                    resolved_roots.add(os.path.realpath(r))
                except (OSError, PermissionError):
                    resolved_roots.add(r)

        if not resolved_roots and os.path.exists("/") and os.name != "nt":
            resolved_roots.add("/")

        for root_path in sorted(list(resolved_roots)):
            for root, _, files in safe_walk(root_path):
                for filename in files:
                    filepath = os.path.join(root, filename)
                    try:
                        canonical_path = os.path.realpath(filepath)
                    except (OSError, PermissionError):
                        canonical_path = filepath

                    if canonical_path in seen_files:
                        continue
                    seen_files.add(canonical_path)

                    if is_suid(filepath):
                        owner, group = get_file_owner_group(filepath)
                        perms = get_octal_permissions(filepath)
                        file_type = "Binary executable" if not os.path.islink(filepath) else "Symlink"
                        entry = f"{filepath} (Owner: {owner}, Group: {group}, Perms: {perms}, Type: {file_type})"

                        if is_current_user_writable(filepath):
                            user_writable_suid.append(entry)
                        elif filename.lower() in POTENTIALLY_INTERESTING_SUID:
                            interesting_suid.append(entry)
                        else:
                            standard_suid.append(entry)

        # 1. User-writable SUID binaries (HIGH)
        if user_writable_suid:
            findings.append(
                Finding(
                    finding_id="SUID-001",
                    category=self.category,
                    severity="HIGH",
                    title="User-Writable SUID Binary Detected",
                    description="Found SUID executable files that are writable by the current user context, presenting a security misconfiguration.",
                    affected_resource="SUID Binary Files",
                    evidence="\n".join(user_writable_suid[:10]),
                    recommendation="Remove write privileges for non-root users or revoke SUID bit (`chmod u-s <file>`)."
                )
            )

        # 2. Potentially Security-Relevant SUID binaries (MEDIUM)
        if interesting_suid:
            findings.append(
                Finding(
                    finding_id="SUID-002",
                    category=self.category,
                    severity="MEDIUM",
                    title="Potentially Security-Relevant SUID Binary Detected",
                    description="Potentially security-relevant SUID binary detected; manual security review is recommended to verify administrative use.",
                    affected_resource="SUID Executables",
                    evidence="\n".join(interesting_suid[:15]) + ("\n..." if len(interesting_suid) > 15 else ""),
                    recommendation="Audit necessity of SUID permissions on listed utilities."
                )
            )

        # 3. Standard System SUID Binaries (INFO)
        total_suid = len(standard_suid) + len(interesting_suid) + len(user_writable_suid)
        if total_suid > 0:
            findings.append(
                Finding(
                    finding_id="SUID-003",
                    category=self.category,
                    severity="INFO",
                    title="Standard SUID Binaries Enumerated",
                    description=f"Identified {total_suid} total SUID binary files across scanned system paths.",
                    affected_resource="System Filesystem",
                    evidence="\n".join(standard_suid[:10]) + ("\n..." if len(standard_suid) > 10 else ""),
                    recommendation="Maintain an authorized inventory of system SUID binaries."
                )
            )

        if not findings:
            findings.append(
                Finding(
                    finding_id="SUID-INFO",
                    category=self.category,
                    severity="INFO",
                    title="SUID Binary Audit Completed",
                    description="No non-standard or user-writable SUID binaries were identified.",
                    affected_resource="System Filesystem",
                    recommendation="Periodically audit SUID bit configurations."
                )
            )

        return findings
