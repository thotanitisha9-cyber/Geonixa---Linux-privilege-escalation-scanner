"""
System Information Check Module.
Collects basic Linux system and user information.
"""

import os
import platform
import pwd
from typing import List, Dict, Any

from checks import BaseCheck, Finding
from utils.system import command_exists, run_command


class SystemCheck(BaseCheck):
    category = "System Information"

    def get_system_details(self) -> Dict[str, Any]:
        """Collect system metadata used by the scanner and reports."""

        details = {
            "os": platform.system(),
            "distribution": self._get_distribution(),
            "kernel": platform.release(),
            "hostname": platform.node(),
            "user": self._get_current_user(),
            "uid": os.getuid() if hasattr(os, "getuid") else None,
            "gid": os.getgid() if hasattr(os, "getgid") else None,
            "shell": os.environ.get("SHELL", ""),
            "uptime": self._get_uptime(),
        }

        return details

    def _get_current_user(self) -> str:
        try:
            if hasattr(os, "getuid"):
                return pwd.getpwuid(os.getuid()).pw_name
        except Exception:
            pass

        return os.environ.get("USER", "unknown")

    def _get_distribution(self) -> str:
        try:
            if os.path.exists("/etc/os-release"):
                data = {}

                with open("/etc/os-release", "r", encoding="utf-8", errors="ignore") as f:
                    for line in f:
                        if "=" in line:
                            key, value = line.strip().split("=", 1)
                            data[key] = value.strip('"')

                return data.get("PRETTY_NAME", data.get("NAME", "Unknown"))
        except Exception:
            pass

        return platform.platform()

    def _get_uptime(self) -> str:
        try:
            if os.path.exists("/proc/uptime"):
                with open("/proc/uptime", "r", encoding="utf-8") as f:
                    seconds = float(f.read().split()[0])
                    return f"{seconds:.0f} seconds"
        except Exception:
            pass

        if command_exists("uptime"):
            code, stdout, _ = run_command(["uptime"])
            if code == 0:
                return stdout.strip()

        return "Unknown"

    def run(self) -> List[Finding]:
        details = self.get_system_details()

        evidence = (
            f"OS: {details.get('os', 'Unknown')}\n"
            f"Distribution: {details.get('distribution', 'Unknown')}\n"
            f"Kernel: {details.get('kernel', 'Unknown')}\n"
            f"Hostname: {details.get('hostname', 'Unknown')}\n"
            f"User: {details.get('user', 'Unknown')}\n"
            f"UID: {details.get('uid', 'Unknown')}\n"
            f"GID: {details.get('gid', 'Unknown')}\n"
            f"Shell: {details.get('shell', 'Unknown')}\n"
            f"Uptime: {details.get('uptime', 'Unknown')}"
        )

        return [
            Finding(
                finding_id="SYS-001",
                category=self.category,
                severity="INFO",
                title="System Information Collected",
                description="Collected operating system, kernel, host, user, and environment information.",
                affected_resource="Local Linux System",
                evidence=evidence,
                recommendation="Review the collected system information as part of the security assessment."
            )
        ]
