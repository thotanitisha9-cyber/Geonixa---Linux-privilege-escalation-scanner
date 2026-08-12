"""
Group Enumeration Check Module.
Inspects group memberships and highlights security-relevant group assignments.
"""

import os
from typing import List
from checks import BaseCheck, Finding

try:
    import grp
    import pwd
    HAS_GRP = True
except ImportError:
    HAS_GRP = False

# Security-relevant groups on Linux distributions
RISKY_GROUPS = {
    "sudo": ("HIGH", "Administrative group providing broad command elevation via sudo."),
    "wheel": ("HIGH", "Traditional administrative group providing root access or sudo elevation."),
    "docker": ("HIGH", "Container management group privileges allow host filesystem mounts via Docker daemon socket."),
    "lxd": ("HIGH", "LXD container manager membership permits root-equivalent host container mounts."),
    "lxc": ("HIGH", "LXC container manager access permits elevated host interaction."),
    "disk": ("HIGH", "Provides direct raw block device read/write access to system storage."),
    "shadow": ("HIGH", "Provides read access to password shadow hash database file /etc/shadow."),
    "libvirt": ("HIGH", "Virtual machine management group providing VM configuration and host access."),
    "adm": ("MEDIUM", "Access to system log files under /var/log; review whether membership is required.")
}

class GroupCheck(BaseCheck):
    category = "Group Enumeration"

    def run(self) -> List[Finding]:
        findings = []

        if not HAS_GRP:
            findings.append(
                Finding(
                    finding_id="GRP-000",
                    category=self.category,
                    severity="INFO",
                    title="Group Check Limited",
                    description="Standard Linux grp database not available on host environment.",
                    affected_resource="grp database",
                    recommendation="Run scanner on POSIX Linux environment."
                )
            )
            return findings

        try:
            current_uid = os.getuid() if hasattr(os, "getuid") else None
            if current_uid is None:
                return findings

            current_user = pwd.getpwuid(current_uid).pw_name
            user_groups = [g.gr_name for g in grp.getgrall() if current_user in g.gr_mem]

            # Primary group
            primary_gid = pwd.getpwuid(current_uid).pw_gid
            try:
                primary_gname = grp.getgrgid(primary_gid).gr_name
                if primary_gname not in user_groups:
                    user_groups.append(primary_gname)
            except KeyError:
                pass

            matched_risky = []
            for gname in user_groups:
                if gname in RISKY_GROUPS:
                    sev, desc = RISKY_GROUPS[gname]
                    matched_risky.append((gname, sev, desc))

            for gname, sev, desc in matched_risky:
                findings.append(
                    Finding(
                        finding_id=f"GRP-{gname.upper()}",
                        category=self.category,
                        severity=sev,
                        title=f"Security-Relevant Group Membership Detected: {gname}",
                        description=f"Current user '{current_user}' is a member of group '{gname}'. {desc}",
                        affected_resource=f"Group: {gname}",
                        evidence=f"User: {current_user}, Member Groups: {', '.join(user_groups)}",
                        recommendation=f"Review whether user '{current_user}' requires ongoing membership in group '{gname}'."
                    )
                )

            if not matched_risky:
                findings.append(
                    Finding(
                        finding_id="GRP-INFO",
                        category=self.category,
                        severity="INFO",
                        title="Group Membership Audit Completed",
                        description=f"Current user '{current_user}' group assignments evaluated without high-risk group findings.",
                        affected_resource=f"User: {current_user}",
                        evidence=f"Groups: {', '.join(user_groups)}",
                        recommendation="Maintain principle of least privilege for group assignments."
                    )
                )

        except Exception as e:
            findings.append(
                Finding(
                    finding_id="GRP-ERR",
                    category=self.category,
                    severity="INFO",
                    title="Group Enumeration Error",
                    description=f"Error inspecting group membership: {str(e)}",
                    affected_resource="grp module",
                    recommendation="Ensure user database is readable."
                )
            )

        return findings
