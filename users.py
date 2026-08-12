"""
User Enumeration Check Module.
"""

import os
from typing import List
from checks import BaseCheck, Finding

try:
    import pwd
    HAS_PWD = True
except ImportError:
    HAS_PWD = False

class UserCheck(BaseCheck):
    category = "User Enumeration"

    def run(self) -> List[Finding]:
        findings = []

        if not HAS_PWD or not os.path.exists("/etc/passwd"):
            findings.append(
                Finding(
                    finding_id="USR-000",
                    category=self.category,
                    severity="INFO",
                    title="User Check Limited",
                    description="Standard Linux pwd database or /etc/passwd not directly available.",
                    affected_resource="/etc/passwd",
                    recommendation="Run scanner on Linux system with accessible /etc/passwd."
                )
            )
            return findings

        try:
            users_with_uid_0 = []
            users_with_shell = []
            
            with open("/etc/passwd", "r", encoding="utf-8", errors="ignore") as f:
                for line in f:
                    line = line.strip()
                    if not line or line.startswith("#"):
                        continue
                    parts = line.split(":")
                    if len(parts) >= 7:
                        username, _, uid_str, _, _, _, shell = parts[:7]
                        try:
                            uid = int(uid_str)
                            if uid == 0 and username != "root":
                                users_with_uid_0.append(username)
                            if any(sh in shell for sh in ["bash", "sh", "zsh", "fish", "ksh"]):
                                users_with_shell.append((username, uid, shell))
                        except ValueError:
                            continue

            if users_with_uid_0:
                findings.append(
                    Finding(
                        finding_id="USR-001",
                        category=self.category,
                        severity="HIGH",
                        title="Non-Root User Account with UID 0",
                        description="Found non-root user accounts configured with Superuser privileges (UID 0).",
                        affected_resource="/etc/passwd",
                        evidence=f"Accounts: {', '.join(users_with_uid_0)}",
                        recommendation="Remove unauthorized UID 0 accounts immediately and enforce standard root access via sudo."
                    )
                )

            findings.append(
                Finding(
                    finding_id="USR-002",
                    category=self.category,
                    severity="INFO",
                    title="Interactive Shell Users Enumerated",
                    description=f"Identified {len(users_with_shell)} user accounts configured with interactive login shells.",
                    affected_resource="/etc/passwd",
                    evidence=", ".join([u[0] for u in users_with_shell[:15]]) + ("..." if len(users_with_shell) > 15 else ""),
                    recommendation="Ensure unnecessary accounts use /nologin or /bin/false."
                )
            )

        except Exception as e:
            findings.append(
                Finding(
                    finding_id="USR-ERR",
                    category=self.category,
                    severity="INFO",
                    title="User Enumeration Warning",
                    description=f"Encountered error reading user account information: {str(e)}",
                    affected_resource="/etc/passwd",
                    recommendation="Verify read access to user database."
                )
            )

        return findings
