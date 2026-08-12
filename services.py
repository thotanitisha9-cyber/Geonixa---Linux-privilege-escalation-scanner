"""
Service Enumeration Check Module.
Inspects running systemd unit files and service executable permissions.
Never modifies, restarts, or disables system services.
"""

import os
import re
from typing import List
from checks import BaseCheck, Finding
from utils.permissions import is_current_user_writable, get_file_owner_group, get_octal_permissions
from utils.system import command_exists, run_command

class ServicesCheck(BaseCheck):
    category = "Service Enumeration"

    def run(self) -> List[Finding]:
        findings = []
        writable_service_execs = []

        if command_exists("systemctl"):
            code, stdout, stderr = run_command(["systemctl", "list-units", "--type=service", "--state=running", "--no-pager"])
            if code == 0 and stdout.strip():
                lines = [l.strip() for l in stdout.splitlines() if ".service" in l]
                
                # Check permissions of service binary paths
                for line in lines[:20]:
                    service_name = line.split()[0]
                    c_code, c_out, _ = run_command(["systemctl", "show", service_name, "-p", "ExecStart", "-p", "FragmentPath"])
                    if c_code == 0 and c_out.strip():
                        for p in c_out.splitlines():
                            if p.startswith("FragmentPath=") or p.startswith("ExecStart="):
                                matches = re.findall(r'path=([^\s;]+)', p) or re.findall(r'=/([^\s;]+)', p)
                                for match_path in matches:
                                    full_path = match_path if match_path.startswith("/") else "/" + match_path
                                    if os.path.isfile(full_path) and is_current_user_writable(full_path):
                                        owner, group = get_file_owner_group(full_path)
                                        perms = get_octal_permissions(full_path)
                                        writable_service_execs.append(
                                            f"Service: {service_name}, Executable: {full_path} (Owner: {owner}, Perms: {perms})"
                                        )

                if writable_service_execs:
                    findings.append(
                        Finding(
                            finding_id="SVC-001",
                            category=self.category,
                            severity="HIGH",
                            title="Writable Service Executable / Configuration Detected",
                            description="Active systemd service executable binary or unit file is writable by the current user context.",
                            affected_resource="Systemd Service",
                            evidence="\n".join(writable_service_execs[:10]),
                            recommendation="Restrict write access on service executable files and unit definitions (`chmod 755 <executable>`)."
                        )
                    )

                findings.append(
                    Finding(
                        finding_id="SVC-002",
                        category=self.category,
                        severity="INFO",
                        title="Active Systemd Services Enumerated",
                        description=f"Identified {len(lines)} active systemd service units running on host.",
                        affected_resource="Systemd Service Manager",
                        evidence="\n".join(lines[:10]) + ("\n..." if len(lines) > 10 else ""),
                        recommendation="Review whether the service is required according to system administration policy."
                    )
                )

        elif command_exists("service"):
            code, stdout, stderr = run_command(["service", "--status-all"])
            if code == 0 and stdout.strip():
                findings.append(
                    Finding(
                        finding_id="SVC-003",
                        category=self.category,
                        severity="INFO",
                        title="SysV init Services Enumerated",
                        description="Enumerated SysV init services status list.",
                        affected_resource="SysV init service framework",
                        evidence=stdout[:300],
                        recommendation="Review whether the service is required according to system administration policy."
                    )
                )

        if not findings:
            findings.append(
                Finding(
                    finding_id="SVC-INFO",
                    category=self.category,
                    severity="INFO",
                    title="Service Audit Completed",
                    description="Service management utilities (systemctl / service) not available or yielded no active units.",
                    affected_resource="Service Subsystem",
                    recommendation="No action required."
                )
            )

        return findings
