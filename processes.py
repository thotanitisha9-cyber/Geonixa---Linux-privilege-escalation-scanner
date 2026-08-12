"""
Process Enumeration Check Module.
Collects running process metadata via /proc direct inspection or ps parsing.
Highlights root/privileged processes without modifying or injecting into processes.
"""

import os
import glob
from typing import List, Dict, Any
from checks import BaseCheck, Finding
from utils.system import command_exists, run_command

class ProcessesCheck(BaseCheck):
    category = "Process Enumeration"

    def run(self) -> List[Finding]:
        findings = []
        processes = self.get_process_list()

        if not processes:
            findings.append(
                Finding(
                    finding_id="PROC-000",
                    category=self.category,
                    severity="INFO",
                    title="Process Enumeration Unavailable",
                    description="Could not enumerate active system processes via /proc or ps utility.",
                    affected_resource="Process Table",
                    recommendation="Ensure procfs is mounted or ps is available."
                )
            )
            return findings

        root_procs = [p for p in processes if p.get("user") in ["root", "0"]]

        findings.append(
            Finding(
                finding_id="PROC-001",
                category=self.category,
                severity="INFO",
                title="Running Processes Enumerated",
                description=f"Enumerated {len(processes)} active system processes ({len(root_procs)} executing under root user context).",
                affected_resource="System Process Table",
                evidence=self.format_process_evidence(processes[:12]),
                recommendation="Review unexpected root processes or non-standard background daemons."
            )
        )

        return findings

    def get_process_list(self) -> List[Dict[str, str]]:
        """Collects structured list of processes using /proc or ps fallback."""
        procs = []

        # 1. Direct /proc inspection where accessible
        if os.path.exists("/proc"):
            try:
                for pid_dir in glob.glob("/proc/[0-9]*"):
                    pid = os.path.basename(pid_dir)
                    cmdline_file = os.path.join(pid_dir, "cmdline")
                    status_file = os.path.join(pid_dir, "status")
                    
                    cmd = ""
                    user = "unknown"

                    if os.path.exists(cmdline_file):
                        try:
                            with open(cmdline_file, "r", encoding="utf-8", errors="ignore") as f:
                                cmd = f.read().replace("\x00", " ").strip()
                        except Exception:
                            pass

                    if os.path.exists(status_file):
                        try:
                            with open(status_file, "r", encoding="utf-8", errors="ignore") as f:
                                for line in f:
                                    if line.startswith("Uid:"):
                                        uid = line.split()[1]
                                        user = "root" if uid == "0" else uid
                                        break
                        except Exception:
                            pass

                    if pid and (cmd or user):
                        procs.append({"pid": pid, "user": user, "command": cmd or f"[PID {pid}]"})
                
                if procs:
                    return procs
            except Exception:
                pass

        # 2. Robust fallback via ps aux
        if command_exists("ps"):
            code, stdout, stderr = run_command(["ps", "-eo", "user,pid,comm,args"])
            if code == 0 and stdout.strip():
                lines = [l.strip() for l in stdout.splitlines() if l.strip()]
                for l in lines[1:]:
                    parts = l.split(None, 3)
                    if len(parts) >= 3:
                        u, p, c = parts[0], parts[1], parts[2]
                        cmd_full = parts[3] if len(parts) >= 4 else c
                        procs.append({"pid": p, "user": u, "command": cmd_full})

        return procs

    def format_process_evidence(self, procs: List[Dict[str, str]]) -> str:
        lines = []
        for p in procs:
            lines.append(f"PID {p['pid']} ({p['user']}): {p['command'][:70]}")
        return "\n".join(lines)
