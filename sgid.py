"""
SGID File Enumeration Check Module.
Traverses filesystem cleanly while skipping pseudo directories (/proc, /sys, /dev, /run).
Deduplicates search paths and performs conservative risk classification. Never executes discovered binaries.
"""

import os
from typing import List, Set
from checks import BaseCheck, Finding
from utils.permissions import (
    is_sgid_executable,
    is_sgid_directory,
    is_sgid_non_executable_file,
    safe_walk,
    get_file_owner_group,
    get_octal_permissions,
    is_current_user_writable
)

DEFAULT_SEARCH_ROOTS = ["/usr", "/bin", "/sbin", "/opt", "/usr/local", "/var"]

class SgidCheck(BaseCheck):
    category = "SGID Enumeration"

    def run(self) -> List[Finding]:
        findings = []
        sgid_executables = []
        user_writable_sgid_exec = []
        sgid_directories = []
        sgid_non_exec_files = []
        seen_paths: Set[str] = set()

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
            for root, dirs, files in safe_walk(root_path):
                # 1. Check directories for SGID
                for d in dirs:
                    dirpath = os.path.join(root, d)
                    try:
                        canonical_path = os.path.realpath(dirpath)
                    except (OSError, PermissionError):
                        canonical_path = dirpath

                    if canonical_path in seen_paths:
                        continue
                    seen_paths.add(canonical_path)

                    if is_sgid_directory(dirpath):
                        owner, group = get_file_owner_group(dirpath)
                        perms = get_octal_permissions(dirpath)
                        entry = f"{dirpath} (Owner: {owner}, Group: {group}, Perms: {perms}, Type: SGID Directory)"
                        sgid_directories.append(entry)

                # 2. Check files for SGID executable vs SGID non-executable
                for filename in files:
                    filepath = os.path.join(root, filename)
                    try:
                        canonical_path = os.path.realpath(filepath)
                    except (OSError, PermissionError):
                        canonical_path = filepath

                    if canonical_path in seen_paths:
                        continue
                    seen_paths.add(canonical_path)

                    if is_sgid_executable(filepath):
                        owner, group = get_file_owner_group(filepath)
                        perms = get_octal_permissions(filepath)
                        file_type = "SGID Executable" if not os.path.islink(filepath) else "Symlink"
                        entry = f"{filepath} (Owner: {owner}, Group: {group}, Perms: {perms}, Type: {file_type})"

                        if is_current_user_writable(filepath):
                            user_writable_sgid_exec.append(entry)
                        else:
                            sgid_executables.append(entry)
                    elif is_sgid_non_executable_file(filepath):
                        owner, group = get_file_owner_group(filepath)
                        perms = get_octal_permissions(filepath)
                        entry = f"{filepath} (Owner: {owner}, Group: {group}, Perms: {perms}, Type: SGID Non-Executable File)"
                        sgid_non_exec_files.append(entry)

        if user_writable_sgid_exec:
            findings.append(
                Finding(
                    finding_id="SGID-001",
                    category=self.category,
                    severity="MEDIUM",
                    title="User-Writable SGID Executable Detected",
                    description="Identified SGID executable files that are writable by the current user context.",
                    affected_resource="SGID Executable Files",
                    evidence="\n".join(user_writable_sgid_exec[:10]),
                    recommendation="Restrict user write permissions on SGID executables (`chmod g-w <file>`)."
                )
            )

        if sgid_executables:
            findings.append(
                Finding(
                    finding_id="SGID-002",
                    category=self.category,
                    severity="INFO",
                    title="SGID Executables Enumerated",
                    description=f"Identified {len(sgid_executables) + len(user_writable_sgid_exec)} total SGID executable files across scanned paths.",
                    affected_resource="Filesystem SGID Executables",
                    evidence="\n".join(sgid_executables[:15]) + ("\n..." if len(sgid_executables) > 15 else ""),
                    recommendation="Review SGID executables to confirm appropriate group privilege assignments."
                )
            )

        if sgid_directories:
            findings.append(
                Finding(
                    finding_id="SGID-003",
                    category=self.category,
                    severity="INFO",
                    title="SGID Directories Detected",
                    description=f"Identified {len(sgid_directories)} SGID directories across scanned paths.",
                    affected_resource="Filesystem SGID Directories",
                    evidence="\n".join(sgid_directories[:10]) + ("\n..." if len(sgid_directories) > 10 else ""),
                    recommendation="Review SGID directory group inheritance permissions."
                )
            )

        if sgid_non_exec_files:
            findings.append(
                Finding(
                    finding_id="SGID-004",
                    category=self.category,
                    severity="INFO",
                    title="SGID Non-Executable Files Detected",
                    description=f"Identified {len(sgid_non_exec_files)} SGID non-executable files across scanned paths.",
                    affected_resource="Filesystem SGID Non-Executable Files",
                    evidence="\n".join(sgid_non_exec_files[:10]) + ("\n..." if len(sgid_non_exec_files) > 10 else ""),
                    recommendation="Review whether SGID bit is intended on non-executable files."
                )
            )

        if not findings:
            findings.append(
                Finding(
                    finding_id="SGID-INFO",
                    category=self.category,
                    severity="INFO",
                    title="SGID Enumeration Completed",
                    description="No non-standard or writable SGID files detected.",
                    affected_resource="Filesystem SGID Files",
                    recommendation="Periodically monitor system SGID files."
                )
            )

        return findings
