"""
Network Security & Interfaces Enumeration Check Module.
Passive local network interface, IP address, and listening socket audit.
Does not perform external port scans or active network traffic probes.
"""

import socket
from typing import List
from checks import BaseCheck, Finding
from utils.system import command_exists, run_command

class NetworkCheck(BaseCheck):
    category = "Network Enumeration"

    def run(self) -> List[Finding]:
        findings = []
        listeners = []

        # 1. Passive listening ports audit using ss or netstat
        if command_exists("ss"):
            code, stdout, stderr = run_command(["ss", "-tuln"])
            if code == 0 and stdout.strip():
                listeners = [l.strip() for l in stdout.splitlines() if l.strip()]
        elif command_exists("netstat"):
            code, stdout, stderr = run_command(["netstat", "-tuln"])
            if code == 0 and stdout.strip():
                listeners = [l.strip() for l in stdout.splitlines() if l.strip()]

        if listeners:
            findings.append(
                Finding(
                    finding_id="NET-001",
                    category=self.category,
                    severity="INFO",
                    title="Active Listening Network Sockets Enumerated",
                    description=f"Enumerated {len(listeners)-1 if len(listeners)>1 else len(listeners)} listening TCP/UDP sockets on local host.",
                    affected_resource="Local Network Subsystem",
                    evidence="\n".join(listeners[:12]) + ("\n..." if len(listeners) > 12 else ""),
                    recommendation="Ensure listening services are bound to loopback interface (127.0.0.1) unless external exposure is explicitly required."
                )
            )

        # 2. Local interface IP information
        try:
            hostname = socket.gethostname()
            local_ip = socket.gethostbyname(hostname)
            findings.append(
                Finding(
                    finding_id="NET-002",
                    category=self.category,
                    severity="INFO",
                    title="Local Host Network Interface Info",
                    description=f"Hostname '{hostname}' resolves locally to IP address {local_ip}.",
                    affected_resource=hostname,
                    evidence=f"Hostname: {hostname}, Local IP: {local_ip}",
                    recommendation="Verify local host interface binding configurations."
                )
            )
        except Exception:
            pass

        return findings
