"""
Sudo Enumeration Check Module.
Safely inspects sudo configuration non-interactively without executing privileged commands.
"""

from typing import List
from checks import BaseCheck, Finding
from utils.system import command_exists, run_command

class SudoCheck(BaseCheck):
    category = "Sudo Enumeration"

    def run(self) -> List[Finding]:
        findings = []

        if not command_exists("sudo"):
            findings.append(
                Finding(
                    finding_id="SUDO-000",
                    category=self.category,
                    severity="INFO",
                    title="Sudo Utility Not Available",
                    description="The 'sudo' command line utility is not installed or available on PATH.",
                    affected_resource="sudo utility",
                    recommendation="Install sudo if administrative elevation is required."
                )
            )
            return findings

        # Run non-interactive sudo listing: sudo -n -l
        code, stdout, stderr = run_command(["sudo", "-n", "-l"])

        if code == 0:
            lines = [line.strip() for line in stdout.splitlines() if line.strip()]
            nopasswd_entries = [l for l in lines if "NOPASSWD" in l]
            broad_all_entries = [l for l in lines if "(ALL" in l or "(ALL : ALL)" in l]
            restricted_entries = [l for l in lines if l.startswith("(") and l not in broad_all_entries and "NOPASSWD" not in l]

            if nopasswd_entries:
                findings.append(
                    Finding(
                        finding_id="SUDO-001",
                        category=self.category,
                        severity="HIGH",
                        title="Sudo NOPASSWD Rule Configured",
                        description="User is permitted to run specific commands via sudo without password authentication.",
                        affected_resource="sudoers configuration",
                        evidence="\n".join(nopasswd_entries[:5]),
                        recommendation="Audit sudoers file and restrict NOPASSWD entries to absolute essential binaries."
                    )
                )

            if broad_all_entries and not nopasswd_entries:
                findings.append(
                    Finding(
                        finding_id="SUDO-002",
                        category=self.category,
                        severity="HIGH",
                        title="Broad Unrestricted Sudo Privilege Assigned",
                        description="User is configured with broad administrative sudo privileges.",
                        affected_resource="sudoers configuration",
                        evidence="\n".join(broad_all_entries[:5]),
                        recommendation="Ensure strong user password policies and multi-factor authentication where applicable."
                    )
                )

            if restricted_entries and not nopasswd_entries and not broad_all_entries:
                findings.append(
                    Finding(
                        finding_id="SUDO-003",
                        category=self.category,
                        severity="MEDIUM",
                        title="Specific Restricted Sudo Rule Assigned",
                        description="Specific restricted sudo commands are assigned to the current user context.",
                        affected_resource="sudoers configuration",
                        evidence="\n".join(restricted_entries[:5]),
                        recommendation="Periodically review assigned restricted sudo commands for minimum required privileges."
                    )
                )

            if not nopasswd_entries and not broad_all_entries and not restricted_entries:
                findings.append(
                    Finding(
                        finding_id="SUDO-004",
                        category=self.category,
                        severity="INFO",
                        title="Sudo Privilege Enumerated",
                        description="Sudo configuration permits non-interactive command listing.",
                        affected_resource="sudoers configuration",
                        evidence=stdout[:300],
                        recommendation="Regularly review user sudo privilege assignments."
                    )
                )
        else:
            err_lower = stderr.lower() + stdout.lower()
            if "password is required" in err_lower or "a password is required" in err_lower:
                findings.append(
                    Finding(
                        finding_id="SUDO-INFO",
                        category=self.category,
                        severity="INFO",
                        title="Sudo Privilege Requires Authentication",
                        description="Non-interactive sudo check (sudo -n -l) indicated password authentication is required.",
                        affected_resource="sudo binary",
                        recommendation="Standard password protection is active for sudo elevation."
                    )
                )
            elif "not allowed to run sudo" in err_lower or "is not in the sudoers file" in err_lower:
                findings.append(
                    Finding(
                        finding_id="SUDO-USER-INFO",
                        category=self.category,
                        severity="INFO",
                        title="Sudo Unavailable to Current User",
                        description="Current user is not authorized in sudoers file.",
                        affected_resource="sudoers configuration",
                        recommendation="No action required if administrative rights are not intended for this account."
                    )
                )
            else:
                findings.append(
                    Finding(
                        finding_id="SUDO-ERR",
                        category=self.category,
                        severity="INFO",
                        title="Sudo Inspection Completed",
                        description=f"Sudo privilege inspection returned standard status: {stderr.strip() or stdout.strip() or 'No sudo rights listed.'}",
                        affected_resource="sudo binary",
                        recommendation="Verify user sudoers configuration if sudo access was expected."
                    )
                )

        return findings
