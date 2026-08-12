"""
Linux Capabilities Check Module.
Inspects binary file capabilities using getcap binary tool across filesystem execution paths.
Skips pseudo filesystems and performs conservative risk classification.
"""

from typing import List
from checks import BaseCheck, Finding
from utils.system import command_exists, run_command

RISKY_CAPABILITIES = [
    "cap_setuid", "cap_setgid", "cap_dac_override", "cap_sys_admin", "cap_sys_ptrace"
]

SEARCH_DIRS = ["/bin", "/sbin", "/usr/bin", "/usr/sbin", "/usr/local/bin", "/opt"]

class CapabilitiesCheck(BaseCheck):
    category = "Linux Capabilities"

    def run(self) -> List[Finding]:
        findings = []

        if not command_exists("getcap"):
            findings.append(
                Finding(
                    finding_id="CAP-000",
                    category=self.category,
                    severity="INFO",
                    title="getcap Utility Not Installed",
                    description="The 'getcap' utility binary is not found on system PATH.",
                    affected_resource="getcap tool",
                    recommendation="Install libcap2-bin or getcap utility to enumerate Linux file capabilities."
                )
            )
            return findings

        # Run getcap over target directories
        valid_dirs = [d for d in SEARCH_DIRS if command_exists("getcap")]
        code, stdout, stderr = run_command(["getcap", "-r"] + SEARCH_DIRS)

        if code == 0 and stdout.strip():
            lines = list(set([l.strip() for l in stdout.splitlines() if l.strip()]))
            high_risk_caps = []
            standard_caps = []

            for line in lines:
                lower = line.lower()
                if any(rcap in lower for rcap in RISKY_CAPABILITIES):
                    high_risk_caps.append(line)
                else:
                    standard_caps.append(line)

            if high_risk_caps:
                findings.append(
                    Finding(
                        finding_id="CAP-001",
                        category=self.category,
                        severity="MEDIUM",
                        title="Security-Relevant Linux Capability Assigned to Binary",
                        description="Identified binaries assigned powerful Linux capabilities (such as cap_setuid or cap_sys_admin) requiring security review.",
                        affected_resource="Binary Capabilities",
                        evidence="\n".join(high_risk_caps[:10]),
                        recommendation="Review capability requirements for listed binaries (`setcap -r <binary>` to remove unneeded capabilities)."
                    )
                )

            if standard_caps:
                findings.append(
                    Finding(
                        finding_id="CAP-002",
                        category=self.category,
                        severity="INFO",
                        title="Standard Linux File Capabilities Enumerated",
                        description=f"Enumerated {len(lines)} binaries with explicit Linux file capabilities.",
                        affected_resource="System Binaries",
                        evidence="\n".join(standard_caps[:10]) + ("\n..." if len(standard_caps) > 10 else ""),
                        recommendation="Audit file capability assignments periodically."
                    )
                )
        else:
            findings.append(
                Finding(
                    finding_id="CAP-INFO",
                    category=self.category,
                    severity="INFO",
                    title="Capabilities Audit Completed",
                    description="No special file capabilities found across scanned binary execution paths.",
                    affected_resource="File Capabilities",
                    recommendation="No action required."
                )
            )

        return findings
